// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_evidence.h"

#define MAX_ROWS 256

typedef struct {
	ut64 address;
	const RzJson *row;
	size_t index;
	bool right;
} DecodeRow;

static const RzJson *instructions(const Record *rec, const RzJson *payload) {
	const RzJson *items = json_get(payload, "result");
	if (!strcmp(rec->operation, "inspect_addresses")) {
		items = json_get(items, "items");
	} else if (strcmp(rec->operation, "inspect_address") && strcmp(rec->operation, "disassemble_range")) {
		return NULL;
	}
	return items && items->type == RZ_JSON_ARRAY && items->children.count <= MAX_ROWS ? items : NULL;
}

static size_t index_rows(DecodeRow *rows, const RzJson *items, bool right) {
	size_t used = 0, index = 0;
	for (const RzJson *row = items->children.first; row; row = row->next, index++) {
		ut64 addr;
		const char *location = json_string(row, "analysis_address");
		if (location && rz_mcp_parse_hex(location, &addr)) {
			rows[used++] = (DecodeRow){ addr, row, index, right };
		}
	}
	return used;
}

static int by_address(const void *a, const void *b) {
	const DecodeRow *x = a, *y = b;
	if (x->address != y->address) {
		return x->address < y->address ? -1 : 1;
	}
	return (int)x->right - (int)y->right;
}

static bool usable(const RzJson *row) {
	const char *provider = json_string(row, "decoder");
	const char *text = json_string(row, "opcode");
	const char *bytes = json_string(row, "bytes");
	const RzJson *size = json_get(row, "size");
	return !json_get(row, "error") && provider && (!strcmp(provider, "llvm") || !strcmp(provider, "rizin")) &&
		text && *text && strlen(text) <= 1024 && bytes && size && size->type == RZ_JSON_INTEGER &&
		size->num.u_value && size->num.u_value <= 256 && strlen(bytes) == 2 * size->num.u_value;
}

static void side(PJ *j, const Record *rec, const DecodeRow *item) {
	char path[64];
	snprintf(path, sizeof(path), ".result%s[%zu]", !strcmp(rec->operation, "inspect_addresses") ? ".items" : "", item->index);
	pj_ko(j, item->right ? "right" : "left");
	pj_ks(j, "evidence_id", rec->id);
	pj_ks(j, "path", path);
	pj_ks(j, "source", json_string(item->row, "decoder"));
	pj_ks(j, "opcode", json_string(item->row, "opcode"));
	pj_ks(j, "bytes", json_string(item->row, "bytes"));
	pj_kn(j, "size", json_get(item->row, "size")->num.u_value);
	pj_end(j);
}

/** Compare selected decodings, never shifting one stream to fit the other's widths. */
RZ_IPI void rz_mcp_compare_decoders(PJ *j, const Record *left, const Record *right, const RzJson *a, const RzJson *b) {
	if (!*left->analysis_id || strcmp(left->analysis_id, right->analysis_id) || strcmp(left->target, right->target)) {
		return;
	}
	const RzJson *x = instructions(left, a);
	const RzJson *y = instructions(right, b);
	if (!x || !y) {
		return;
	}
	DecodeRow rows[2 * MAX_ROWS];
	size_t count = index_rows(rows, x, false);
	count += index_rows(rows + count, y, true);
	qsort(rows, count, sizeof(*rows), by_address);
	size_t paired = 0, ambiguous = 0, conflicts = 0, differences = 0;
	pj_ko(j, "decoder_comparison");
	pj_ks(j, "scope", "unique_address_distinct_selected_decoders");
	pj_ka(j, "items");
	for (size_t i = 0, next; i < count; i = next) {
		next = i + 1;
		while (next < count && rows[next].address == rows[i].address) {
			next++;
		}
		if (next - i < 2 || rows[i].right || !rows[next - 1].right) {
			continue;
		}
		if (next - i > 2) {
			ambiguous++;
			continue;
		}
		const RzJson *one = rows[i].row, *two = rows[i + 1].row;
		if (!usable(one) || !usable(two) || !strcmp(json_string(one, "decoder"), json_string(two, "decoder"))) {
			continue;
		}
		const char *u = json_string(one, "bytes"), *v = json_string(two, "bytes");
		bool mismatch = strncasecmp(u, v, RZ_MIN(strlen(u), strlen(v))) != 0;
		bool conflict = mismatch || strlen(u) != strlen(v);
		bool different = !conflict && strcmp(json_string(one, "opcode"), json_string(two, "opcode"));
		conflicts += conflict;
		differences += different;
		paired++;
		pj_o(j);
		pj_ks(j, "analysis_address", json_string(one, "analysis_address"));
		pj_ks(j, "status", conflict ? "conflict" : different ? "different"
								     : "ok");
		pj_ks(j, "reason", mismatch ? "decoder_bytes_mismatch" : conflict ? "size_conflict"
				: different                                       ? "spelling_differs"
										  : "same_text");
		side(j, left, &rows[i]);
		side(j, right, &rows[i + 1]);
		pj_end(j);
	}
	pj_end(j);
	pj_kn(j, "paired", paired);
	pj_kn(j, "ambiguous_addresses", ambiguous);
	pj_kn(j, "left_unpaired", x->children.count - paired);
	pj_kn(j, "right_unpaired", y->children.count - paired);
	pj_kn(j, "conflicts", conflicts);
	pj_kn(j, "spelling_differences", differences);
	pj_ks(j, "status", !paired ? "no_match" : conflicts ? "conflict"
			: differences                       ? "different"
							    : "ok");
	pj_end(j);
}
