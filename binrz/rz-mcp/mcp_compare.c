// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#include "rz-mcp.h"

typedef struct {
	PJ *json;
	ut64 offset;
	size_t limit;
	size_t emitted;
	ut64 total;
	ut64 differing;
} ComparisonPage;

/** Count every run, but serialize only the selected page of maximal file ranges. */
static void difference(ComparisonPage *page, ut64 start, ut64 end, const char *kind) {
	page->differing += end - start;
	if (page->total++ < page->offset || page->emitted == page->limit) {
		return;
	}
	pj_o(page->json);
	pj_ks(page->json, "kind", kind);
	pj_kn(page->json, "offset", start);
	pj_kn(page->json, "size", end - start);
	pj_end(page->json);
	page->emitted++;
}

static bool read_block(FILE *file, RzHashCfg *hash, ut8 *block, size_t bytes) {
	return !bytes || (fread(block, 1, bytes, file) == bytes && rz_hash_cfg_update(hash, block, bytes));
}

/** Hash exactly the bytes that contributed to the comparison, including the unmatched tail. */
static bool compare_streams(ComparisonPage *page, FILE *left, FILE *right, ut64 ls, ut64 rs,
	RzHashCfg *lh, RzHashCfg *rh) {
	ut8 a[65536], b[65536];
	ut64 common = RZ_MIN(ls, rs);
	ut64 start = UT64_MAX;
	for (ut64 pos = 0; pos < RZ_MAX(ls, rs); pos += sizeof(a)) {
		size_t ln = pos < ls ? RZ_MIN(ls - pos, sizeof(a)) : 0;
		size_t rn = pos < rs ? RZ_MIN(rs - pos, sizeof(b)) : 0;
		if (!read_block(left, lh, a, ln) || !read_block(right, rh, b, rn)) {
			return false;
		}
		size_t n = RZ_MIN(ln, rn);
		if (!n || (start == UT64_MAX && !memcmp(a, b, n))) {
			continue;
		}
		for (size_t i = 0; i < n; i++) {
			if (a[i] != b[i]) {
				if (start == UT64_MAX) {
					start = pos + i;
				}
			} else if (start != UT64_MAX) {
				difference(page, start, pos + i, "changed");
				start = UT64_MAX;
			}
		}
	}
	if (start != UT64_MAX) {
		difference(page, start, common, "changed");
	}
	if (ls != rs) {
		difference(page, common, RZ_MAX(ls, rs), ls > rs ? "left_only" : "right_only");
	}
	return fgetc(left) == EOF && fgetc(right) == EOF && !ferror(left) && !ferror(right) &&
		rz_hash_cfg_final(lh) && rz_hash_cfg_final(rh);
}

/** The active, verified stream is always the left side. A continuation pins both identities. */
RZ_IPI const char *rz_mcp_compare_targets(PJ *j, RzMcp *mcp, FILE *left, const RzJson *args) {
	const char *path = json_string(args, "right");
	const char *expected = json_string(args, "sha256");
	const RzJson *offset = json_get(args, "offset");
	const RzJson *limit = json_get(args, "limit");
	ComparisonPage page = {
		.json = j,
		.offset = offset ? offset->num.u_value : 0,
		.limit = limit ? limit->num.u_value : 20
	};
	if (page.offset && !expected) {
		return "comparison_digest_required";
	}
	struct stat st;
	if (!rz_mcp_absolute_path(path) || rz_mcp_project_reserved(path) ||
		stat(path, &st) || !S_ISREG(st.st_mode) || st.st_size < 0) {
		return "invalid_comparison_paths";
	}
	ut64 ls = rz_io_fd_size(mcp->core->io, mcp->source_fd);
	ut64 rs = st.st_size;
	if (RZ_MAX(ls, rs) > MCP_TARGET_MAX) {
		return "comparison_budget_exceeded";
	}
	FILE *right = fopen(path, "rb");
	if (!right) {
		return "comparison_source_unavailable";
	}
	RzHashCfg *lh = rz_hash_cfg_new_with_algo(mcp->core->hash, "sha256", NULL, 0);
	RzHashCfg *rh = rz_hash_cfg_new_with_algo(mcp->core->hash, "sha256", NULL, 0);
	pj_o(j);
	pj_ka(j, "ranges");
	bool ok = lh && rh && compare_streams(&page, left, right, ls, rs, lh, rh);
	pj_end(j);
	fclose(right);
	char *a = ok ? rz_hash_cfg_get_result_string(lh, "sha256", NULL, false) : NULL;
	char *b = ok ? rz_hash_cfg_get_result_string(rh, "sha256", NULL, false) : NULL;
	if (lh) {
		rz_hash_cfg_free(lh);
	}
	if (rh) {
		rz_hash_cfg_free(rh);
	}
	char checked[65];
	const char *error = NULL;
	if (!a || !b || strcmp(a, mcp->sha256) ||
		!rz_mcp_file_sha256(mcp->path, checked) || strcmp(checked, a) ||
		!rz_mcp_file_sha256(path, checked) || strcmp(checked, b)) {
		error = "comparison_source_changed_or_unavailable";
	} else if (expected && strcasecmp(expected, b)) {
		error = "comparison_digest_mismatch";
	} else {
		pj_ks(j, "provider", "rizin");
		pj_ks(j, "operation", "compare_targets");
		pj_ks(j, "provenance", "File offsets in two SHA-256 verified byte streams");
		pj_ks(j, "left_sha256", a);
		pj_ks(j, "right_sha256", b);
		pj_kn(j, "left_size", ls);
		pj_kn(j, "right_size", rs);
		pj_kb(j, "same_bytes", !page.differing);
		pj_kb(j, "same_size", ls == rs);
		pj_kn(j, "differing_bytes", page.differing);
		pj_kn(j, "total", page.total);
		pj_kn(j, "offset", page.offset);
		pj_kn(j, "limit", page.limit);
		if (page.offset + page.emitted < page.total) {
			pj_kn(j, "next_offset", page.offset + page.emitted);
		} else {
			pj_knull(j, "next_offset");
		}
		pj_ks(j, "status", page.total ? "ok" : "no_match");
		pj_ks(j, "limitations", "Positional bytes only; no alignment, relocation or semantic equivalence inferred");
		pj_end(j);
	}
	free(a);
	free(b);
	return error;
}

/** Check the worker's page against the committed left identity and requested right identity.
 * The registry already checked the types of all required top-level fields. */
RZ_IPI bool rz_mcp_valid_target_diff(const RzJson *result, const RzJson *args, const char *target) {
	const char *a = json_string(result, "left_sha256");
	const char *b = json_string(result, "right_sha256");
	const char *expected = json_string(args, "sha256");
	ut64 ls = json_get(result, "left_size")->num.u_value;
	ut64 rs = json_get(result, "right_size")->num.u_value;
	ut64 diff = json_get(result, "differing_bytes")->num.u_value;
	ut64 total = json_get(result, "total")->num.u_value;
	ut64 common = RZ_MIN(ls, rs);
	ut64 length = RZ_MAX(ls, rs);
	if (strcmp(a, target) || strlen(b) != 64 || strspn(b, "0123456789abcdef") != 64 ||
		(expected && strcasecmp(expected, b)) || length > MCP_TARGET_MAX ||
		diff > length || diff < length - common || total > diff || !!total != !!diff ||
		!strcmp(a, b) != !diff || json_get(result, "same_bytes")->num.u_value != !diff ||
		json_get(result, "same_size")->num.u_value != (ls == rs) ||
		strcmp(json_string(result, "status"), total ? "ok" : "no_match")) {
		return false;
	}
	const RzJson *offset = json_get(args, "offset");
	const RzJson *limit = json_get(args, "limit");
	const RzJson *ranges = json_get(result, "ranges");
	const RzJson *next = json_get(result, "next_offset");
	ut64 start = offset ? offset->num.u_value : 0;
	ut64 count = limit ? limit->num.u_value : 20;
	ut64 remaining = start < total ? total - start : 0;
	if ((start && !expected) || start != json_get(result, "offset")->num.u_value ||
		count != json_get(result, "limit")->num.u_value || ranges->children.count != RZ_MIN(count, remaining) ||
		!next || (remaining > count ? next->type != RZ_JSON_INTEGER || next->num.u_value != start + count : next->type != RZ_JSON_NULL)) {
		return false;
	}
	// A one-sided tail is a separate final row, never a changed run.
	ut64 runs = total - (ls != rs);
	ut64 changed = diff - (length - common);
	if (!!runs != !!changed || runs > changed || (runs && runs - 1 > common - changed)) {
		return false;
	}
	ut64 bytes = 0, end = 0, first = 0, visible = 0;
	for (const RzJson *row = ranges->children.first; row; row = row->next) {
		const RzJson *pos = json_get(row, "offset");
		const RzJson *size = json_get(row, "size");
		if (!pos || !size || pos->type != RZ_JSON_INTEGER || size->type != RZ_JSON_INTEGER ||
			!size->num.u_value || pos->num.u_value < end || pos->num.u_value > common ||
			size->num.u_value > length - pos->num.u_value) {
			return false;
		}
		bool tail = pos->num.u_value == common;
		const char *kind = tail ? (ls > rs ? "left_only" : "right_only") : "changed";
		if (!RZ_STR_EQ(json_string(row, "kind"), kind) ||
			(!tail && end && pos->num.u_value == end)) {
			return false;
		}
		if (tail) {
			if (start + visible != runs || row->next || size->num.u_value != length - common) {
				return false;
			}
			break;
		}
		if (!visible) {
			first = pos->num.u_value;
		}
		visible++;
		bytes += size->num.u_value;
		end = pos->num.u_value + size->num.u_value;
		if (end > common) {
			return false;
		}
	}
	if (!visible) {
		return true; // Empty page or just the tail; global bounds already checked.
	}
	if (start + visible > runs || bytes > changed) {
		return false;
	}
	// Each hidden run needs a byte and a separator from the next run towards this page.
	ut64 after = runs - start - visible;
	ut64 suffix = common - end;
	if (start > first / 2 || after > suffix / 2) {
		return false;
	}
	ut64 capacity = (start ? first - start : 0) + (after ? suffix - after : 0);
	return changed - bytes >= start + after && changed - bytes <= capacity;
}
