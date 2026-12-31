// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#include "rz-mcp.h"

#define SPAN_LIMIT       1048576
#define GAP_PAGE_DEFAULT 100

typedef struct {
	ut64 start;
	ut64 end;
} Span;

static int compare_span(const void *a, const void *b, void *user) {
	const Span *left = a, *right = b;
	return (left->start > right->start) - (left->start < right->start);
}

static bool add_span(RzVector *spans, ut64 start, ut64 size) {
	if (!size) {
		return true;
	}
	if (size > UT64_MAX - start || rz_vector_len(spans) >= SPAN_LIMIT) {
		return false;
	}
	Span span = { start, start + size };
	return rz_vector_push(spans, &span) != NULL;
}

/** Normalize in place. Shared blocks and overlapping maps count only once. */
static size_t merge_spans(RzVector *spans) {
	rz_vector_sort(spans, compare_span, false, NULL);
	size_t n = 0;
	Span *current, *last = NULL;
	rz_vector_foreach (spans, current) {
		if (last && current->start <= last->end) {
			last->end = RZ_MAX(last->end, current->end);
		} else {
			last = rz_vector_index_ptr(spans, n++);
			*last = *current;
		}
	}
	return n;
}

typedef struct {
	ut64 offset;
	size_t limit;
	size_t total;
	size_t emitted;
	ut64 before;
	ut64 after;
} GapPage;

static ut64 argument(const RzJson *args, const char *key, ut64 fallback) {
	const RzJson *v = json_get(args, key);
	return v ? v->num.u_value : fallback;
}

static void emit_gap(PJ *j, GapPage *page, ut64 start, ut64 end) {
	if (page->total++ < page->offset) {
		page->before += end - start;
		return;
	}
	if (page->emitted == page->limit) {
		page->after += end - start;
		return;
	}
	page->emitted++;
	pj_o(j);
	pj_kn(j, "start", start);
	pj_kn(j, "end", end);
	pj_kn(j, "size", end - start);
	pj_end(j);
}

/** A query continuation requires a live revision; evidence delivery remains independent. */
static void page_info(PJ *j, const GapPage *page, const RzJson *args) {
	pj_kn(j, "offset", page->offset);
	pj_kn(j, "limit", page->limit);
	pj_kn(j, "total", page->total);
	pj_kn(j, "uncovered_bytes_before", page->before);
	pj_kn(j, "uncovered_bytes_after", page->after);
	pj_kb(j, "has_more", page->after != 0);
	if (!page->after) {
		pj_knull(j, "next_offset");
		return;
	}
	ut64 next = page->offset + page->emitted;
	pj_kn(j, "next_offset", next);
	pj_ko(j, "next");
	pj_ks(j, "tool", "analysis_coverage");
	pj_ko(j, "arguments");
	pj_kn(j, "offset", next);
	pj_kn(j, "limit", page->limit);
	for (const RzJson *v = args->children.first; v; v = v->next) {
		if (strcmp(v->key, "offset") && strcmp(v->key, "limit")) {
			rz_json_to_pj(v, j, true);
		}
	}
	pj_end(j);
	pj_end(j);
}

/** Compute the complement of the block union within file-backed executable maps. */
RZ_IPI const char *rz_mcp_coverage(PJ *j, RzMcp *mcp, const RzJson *args) {
	GapPage page = { .offset = argument(args, "offset", 0), .limit = (size_t)argument(args, "limit", GAP_PAGE_DEFAULT) };
	RzVector maps, blocks;
	rz_vector_init(&maps, sizeof(Span), NULL, NULL);
	rz_vector_init(&blocks, sizeof(Span), NULL, NULL);
	RzBinObject *o = rz_bin_cur_object(mcp->core->bin);
	ut64 source_size = rz_io_fd_size(mcp->core->io, mcp->source_fd);
	const char *status = NULL;
	if (!o || (!o->maps && !mcp->entry_count) || source_size > MCP_TARGET_MAX) {
		goto cleanup;
	}
	if (mcp->entry_count && !add_span(&maps, o->opts.baseaddr, source_size)) {
		goto cleanup;
	}
	void **it;
	ut64 image = o->opts.baseaddr - o->baddr_shift;
	RzPVector empty = { 0 };
	RzPVector *loader_maps = mcp->entry_count ? &empty : o->maps;
	if (rz_pvector_len(loader_maps) > SPAN_LIMIT) {
		goto cleanup;
	}
	rz_pvector_foreach (loader_maps, it) {
		RzBinMap *map = *it;
		if (!(map->perm & RZ_PERM_X) || (map->vfile_name && strcmp(map->vfile_name, "patched"))) {
			continue;
		}
		ut64 length = RZ_MIN(map->psize, map->vsize);
		if (!length) {
			continue;
		}
		ut64 offset = rz_mcp_map_offset(o, map);
		if (offset > source_size || length > source_size - offset ||
			map->vaddr < image || map->vaddr - image > UT64_MAX - o->opts.baseaddr ||
			!add_span(&maps, o->opts.baseaddr + (map->vaddr - image), length)) {
			goto cleanup;
		}
	}
	RzAnalysisFunction *f;
	RzListIter *fi;
	size_t visited = 0;
	rz_list_foreach (rz_analysis_function_list(mcp->core->analysis), fi, f) {
		if (++visited > SPAN_LIMIT || !f->bbs || rz_pvector_len(f->bbs) > SPAN_LIMIT - visited) {
			goto cleanup;
		}
		visited += rz_pvector_len(f->bbs);
		rz_pvector_foreach (f->bbs, it) {
			RzAnalysisBlock *bb = *it;
			if (!add_span(&blocks, bb->addr, bb->size)) {
				goto cleanup;
			}
		}
	}
	size_t nmaps = merge_spans(&maps), nblocks = merge_spans(&blocks);
	ut64 total = 0, covered = 0;
	size_t k = 0;
	if (args) {
		pj_ka(j, "uncovered");
	}
	for (size_t i = 0; i < nmaps; i++) {
		const Span *m = rz_vector_index_ptr(&maps, i);
		total += m->end - m->start;
		ut64 pos = m->start;
		while (k < nblocks) {
			const Span *b = rz_vector_index_ptr(&blocks, k);
			if (b->start >= m->end) {
				break;
			}
			if (b->end > pos) {
				if (args && b->start > pos) {
					emit_gap(j, &page, pos, b->start);
				}
				covered += RZ_MIN(m->end, b->end) - RZ_MAX(pos, b->start);
				pos = RZ_MIN(m->end, b->end);
			}
			if (b->end > m->end) {
				break;
			}
			k++;
		}
		if (args && pos < m->end) {
			emit_gap(j, &page, pos, m->end);
		}
	}
	if (args) {
		pj_end(j);
	}
	pj_ks(j, "space", "analysis");
	pj_kn(j, "source_bytes", source_size);
	pj_kn(j, "executable_bytes", total);
	pj_kn(j, "covered_bytes", covered);
	pj_kn(j, "uncovered_bytes", total - covered);
	status = !total ? "unavailable" : !strcmp(mcp->profile, "none") ? "not_analyzed"
									: "ok";
	pj_ks(j, "coverage_status", status);
	if (args) {
		pj_kb(j, "partial", strcmp(status, "ok") != 0);
		page_info(j, &page, args);
	}
	if (!strcmp(status, "ok")) {
		pj_kd(j, "coverage", (double)covered / (double)total);
	} else {
		pj_knull(j, "coverage");
		pj_ks(j, "reason", total ? "analysis_required" : "no_file_backed_executable_maps");
	}
cleanup:
	rz_vector_fini(&maps);
	rz_vector_fini(&blocks);
	return status;
}

static bool equal(const RzJson *row, const char *key, const char *expected) {
	const char *value = json_string(row, key);
	return value && !strcmp(value, expected);
}

static bool natural(const RzJson *row, const char *key, ut64 *out) {
	const RzJson *v = json_get(row, key);
	if (!v || v->type != RZ_JSON_INTEGER || v->num.dbl_value < 0) {
		return false;
	}
	*out = v->num.u_value;
	return true;
}

static bool valid_next(const RzJson *payload, const RzJson *args, ut64 next, ut64 limit) {
	const RzJson *link = json_get(payload, "next"), *params = json_get(link, "arguments");
	ut64 value;
	if (!natural(payload, "next_offset", &value) || value != next ||
		!equal(link, "tool", "analysis_coverage") || link->children.count != 2 ||
		!natural(params, "offset", &value) || value != next || !natural(params, "limit", &value) || value != limit) {
		return false;
	}
	size_t count = 2;
	for (const RzJson *v = args->children.first; v; v = v->next) {
		if (!strcmp(v->key, "offset") || !strcmp(v->key, "limit")) {
			continue;
		}
		const RzJson *copy = json_get(params, v->key);
		if (!copy || copy->type != v->type || !rz_json_eq(copy, v)) {
			return false;
		}
		count++;
	}
	return params->children.count == count;
}

static bool valid_page(const RzJson *payload, const RzJson *args, ut64 base, ut64 missing) {
	const RzJson *rows = json_get(payload, "uncovered");
	ut64 offset, limit, total, before, after;
	if (!natural(payload, "offset", &offset) || offset != argument(args, "offset", 0) ||
		!natural(payload, "limit", &limit) || limit != argument(args, "limit", GAP_PAGE_DEFAULT) ||
		!natural(payload, "total", &total) || total > 2 * SPAN_LIMIT || total > missing ||
		!natural(payload, "uncovered_bytes_before", &before) || before > missing ||
		!natural(payload, "uncovered_bytes_after", &after) || after > missing - before) {
		return false;
	}
	ut64 first = RZ_MIN(offset, total), count = RZ_MIN(limit, total - first);
	ut64 remaining = total - first - count;
	if (rows->children.count != count || before < first || after < remaining ||
		!!before != !!first || !!after != !!remaining || json_get(payload, "has_more")->num.u_value != !!remaining) {
		return false;
	}
	ut64 bytes = missing - before - after, previous = base;
	for (const RzJson *row = rows->children.first; row; row = row->next) {
		ut64 start, end, size;
		if (!natural(row, "start", &start) || !natural(row, "end", &end) || !natural(row, "size", &size) ||
			row->children.count != 3 || start < previous || (row != rows->children.first && start == previous) ||
			end <= start || size != end - start || size > bytes) {
			return false;
		}
		if (row == rows->children.first && before && start - base <= before) {
			return false;
		}
		previous = end;
		bytes -= size;
	}
	if (bytes || (after && UT64_MAX - previous <= after)) {
		return false;
	}
	const RzJson *next = json_get(payload, "next_offset");
	return remaining ? valid_next(payload, args, first + count, limit)
			 : next && next->type == RZ_JSON_NULL && !json_get(payload, "next");
}

/** Validate the shared status/coverage measurement before it becomes evidence. */
RZ_IPI bool rz_mcp_valid_coverage(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, bool page) {
	const RzJson *ratio = json_get(payload, "coverage");
	if (!slot || !ratio || (!page && (!equal(payload, "analysis_profile", slot->committed_profile) || json_get(payload, "uncovered") || json_get(payload, "next")))) {
		return false;
	}
	if (!page && equal(payload, "reason", "coverage_unavailable")) {
		return equal(payload, "coverage_status", "unavailable") && ratio->type == RZ_JSON_NULL &&
			!json_get(payload, "executable_bytes") && !json_get(payload, "covered_bytes") &&
			!json_get(payload, "uncovered_bytes") && !json_get(payload, "source_bytes") && !json_get(payload, "space");
	}
	ut64 source, total, covered, missing;
	if (!equal(payload, "space", "analysis") || !natural(payload, "source_bytes", &source) || source != slot->target_size ||
		!natural(payload, "executable_bytes", &total) || total > UT64_MAX - slot->analysis_base ||
		!natural(payload, "covered_bytes", &covered) || covered > total ||
		!natural(payload, "uncovered_bytes", &missing) || total - covered != missing) {
		return false;
	}
	bool analyzed = strcmp(slot->committed_profile, "none") != 0;
	bool ready = total && analyzed;
	if (!equal(payload, "coverage_status", !total ? "unavailable" : analyzed ? "ok"
										 : "not_analyzed")) {
		return false;
	}
	if (ready) {
		if (ratio->type != RZ_JSON_DOUBLE || ratio->num.dbl_value != (double)covered / (double)total || json_get(payload, "reason")) {
			return false;
		}
	} else if (ratio->type != RZ_JSON_NULL || !equal(payload, "reason", total ? "analysis_required" : "no_file_backed_executable_maps")) {
		return false;
	}
	return !page || (json_get(payload, "partial")->num.u_value == !ready && valid_page(payload, args, slot->analysis_base, missing));
}
