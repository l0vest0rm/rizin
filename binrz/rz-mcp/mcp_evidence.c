// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#include "mcp_evidence.h"

typedef struct {
	PJ *out;
	const char *pattern;
	size_t length;
	size_t offset;
	size_t limit;
	size_t hits;
	size_t remaining;
	size_t emitted;
	size_t unfinished;
	bool full;
	bool oom;
	size_t records;
	size_t indexed;
	size_t bytes;
	size_t unavailable;
	size_t failed;
	size_t skipped;
} Search;

static bool dossier(const Record *rec) {
	return !strcmp(rec->operation, "analyze_function") || !strcmp(rec->operation, "analyze_functions");
}

/** Emit the same immutable comparison origins on the record and its standalone claims. */
RZ_IPI void rz_mcp_evidence_sources(PJ *j, const RzMcpSource *sources, size_t count) {
	pj_ka(j, "sources");
	for (size_t i = 0; i < count; i++) {
		pj_o(j);
		pj_ks(j, "target_id", sources[i].target);
		if (*sources[i].analysis_id) {
			pj_ks(j, "analysis_id", sources[i].analysis_id);
		}
		pj_kb(j, "left", sources[i].left);
		pj_kb(j, "right", sources[i].right);
		pj_end(j);
	}
	pj_end(j);
}

static void link_source(PJ *j, const Record *rec, const char *path, const RzJson *function, size_t name_limit) {
	pj_ks(j, "evidence_id", rec->id);
	if (*rec->target) {
		pj_ks(j, "target_id", rec->target);
	}
	if (*rec->analysis_id) {
		pj_ks(j, "analysis_id", rec->analysis_id);
	}
	if (rec->source_count) {
		rz_mcp_evidence_sources(j, rec->sources, rec->source_count);
	}
	if (*rec->right_target) {
		pj_ks(j, "right_target_id", rec->right_target);
	}
	pj_ks(j, "path", path);
	const RzJson *address = json_get(function, "address");
	if (address && address->type == RZ_JSON_INTEGER) {
		pj_kn(j, "function_address", address->num.u_value);
	}
	const char *name = json_string(function, "name");
	if (name_limit && name && strlen(name) <= name_limit) {
		pj_ks(j, "function", name);
	}
}

/** Preserve the position even when escaping the optional context would fill an empty page. */
static void search_hit(PJ *row, const Search *s, const Record *rec, const RzJson *function, const char *path,
	size_t line, size_t column, size_t offset, size_t start, const char *snippet) {
	pj_o(row);
	link_source(row, rec, path, function, snippet ? 256 : 0);
	pj_ks(row, "basis", "inferred");
	pj_kn(row, "line", line);
	pj_kn(row, "column_bytes", column);
	pj_kn(row, "byte_offset", offset);
	pj_kn(row, "byte_length", s->length);
	if (snippet) {
		pj_kn(row, "snippet_offset", start);
		pj_ks(row, "snippet", snippet);
	} else {
		pj_ks(row, "reason", "item_exceeds_budget");
		pj_ka(row, "omitted");
		pj_s(row, "snippet");
		pj_s(row, "snippet_offset");
		if (json_string(function, "name")) {
			pj_s(row, "function");
		}
		pj_end(row);
		pj_ko(row, "delivery");
		pj_kb(row, "complete", false);
		pj_ko(row, "next");
		pj_ks(row, "tool", "inspect_analysis_view");
		pj_ko(row, "arguments");
		pj_ks(row, "view", "lines");
		pj_ks(row, "path", path);
		pj_ks(row, "evidence_id", rec->id);
		pj_kn(row, "token_budget", s->remaining + 2);
		pj_end(row);
		pj_end(row);
		pj_end(row);
	}
	pj_end(row);
}

/** Search the retained code string, not its JSON encoding, comments on the record or disassembly. */
static void search_function(Search *s, const Record *rec, const RzJson *function, const char *prefix) {
	const RzJson *facet = json_get(function, "pseudocode");
	const char *status = json_string(facet, "status");
	const char *code = json_string(json_get(facet, "value"), "code");
	if (!function) {
		s->failed++;
		return;
	}
	if (!facet) {
		s->skipped++;
		return;
	}
	if (status && !strcmp(status, "unavailable")) {
		s->unavailable++;
		return;
	}
	if (!status || strcmp(status, "ok") || !code || !*code) {
		s->failed++;
		return;
	}
	size_t size = strlen(code);
	s->indexed++;
	s->bytes += size;
	char path[96];
	snprintf(path, sizeof(path), "%s.pseudocode.value.code", prefix);
	size_t line = 1;
	const char *scan = code, *line_start = code;
	for (const char *match = strstr(code, s->pattern); match; match = strstr(match + s->length, s->pattern)) {
		if (s->hits++ < s->offset || s->full || s->emitted == s->limit) {
			continue;
		}
		while (scan < match) {
			if (*scan++ == '\n') {
				line++;
				line_start = scan;
			}
		}
		size_t offset = match - code;
		size_t start = offset > 48 ? offset - 48 : 0;
		size_t end = RZ_MIN(size, offset + s->length + 48);
		while (((ut8)code[start] & 0xc0) == 0x80) {
			start++;
		}
		while (((ut8)code[end] & 0xc0) == 0x80) {
			end--;
		}
		char snippet[225];
		memcpy(snippet, code + start, end - start);
		snippet[end - start] = 0;
		size_t separator = s->emitted != 0;
		if (s->remaining <= separator) {
			s->full = true;
			continue;
		}
		PJ *row = pj_new_limited(s->remaining - separator);
		if (!row) {
			s->oom = true;
			return;
		}
		search_hit(row, s, rec, function, path, line, match - line_start, offset, start, snippet);
		if (!s->emitted && pj_overflowed(row)) {
			pj_reset(row);
			search_hit(row, s, rec, function, path, line, match - line_start, offset, start, NULL);
		}
		if (pj_overflowed(row)) {
			s->full = true;
		} else if (!pj_string(row)) {
			s->oom = true;
			pj_free(row);
			return;
		} else {
			pj_j(s->out, pj_string(row));
			s->remaining -= rz_strbuf_length(&row->sb) + separator;
			s->emitted++;
		}
		pj_free(row);
	}
}

static bool selected(const Record *rec, const char *key, const char *target) {
	return dossier(rec) && (!key || !strcmp(key, rec->id)) && (!target || !strcmp(target, rec->target));
}

static void cursor_key(char *key, size_t size, const char *scope, size_t offset) {
	char binding[80];
	snprintf(binding, sizeof(binding), "%" PFMT64x ":%zu", rz_str_djb2_hash(scope), offset);
	snprintf(key, size, "%" PFMT64x ":%zu", rz_str_djb2_hash(binding), offset);
}

/** Scan bounded, immutable records in publication order; reject a changed index on continuation. */
RZ_IPI const char *rz_mcp_search_pseudocode(PJ *j, const Record *records, size_t count, const RzJson *args) {
	const char *key = json_string(args, "evidence_id");
	const char *target = json_string(args, "target_id");
	const char *cursor = json_string(args, "cursor");
	const RzJson *budget = json_get(args, "token_budget");
	const RzJson *limit = json_get(args, "limit");
	Search search = {
		.out = j,
		.pattern = json_string(args, "pattern"),
		.remaining = (budget ? budget->num.u_value : 32768) - 2,
		.limit = limit ? limit->num.u_value : 20
	};
	search.length = strlen(search.pattern);
	if (!search.length || search.length > 128) {
		return "invalid_pattern";
	}
	PJ *scope = pj_new();
	if (!scope) {
		return "resource_limit";
	}
	pj_a(scope);
	pj_s(scope, search.pattern);
	pj_n(scope, search.limit);
	pj_n(scope, search.remaining);
	pj_s(scope, key ? key : "");
	pj_s(scope, target ? target : "");
	for (size_t i = 0; i < count; i++) {
		if (selected(records + i, key, target)) {
			pj_s(scope, records[i].id);
		}
	}
	pj_end(scope);
	if (cursor) {
		char expected[80];
		const char *sep = strchr(cursor, ':');
		char *end = NULL;
		errno = 0;
		ut64 offset = sep ? strtoull(sep + 1, &end, 10) : 0;
		if (errno || !offset || *end || offset > 32 * 1024 * 1024) {
			pj_free(scope);
			return "invalid_cursor";
		}
		search.offset = offset;
		cursor_key(expected, sizeof(expected), pj_string(scope), search.offset);
		if (strcmp(cursor, expected)) {
			pj_free(scope);
			return "invalid_cursor";
		}
	}
	pj_o(j);
	pj_ka(j, "items");
	for (size_t i = 0; i < count; i++) {
		const Record *rec = records + i;
		if (!selected(rec, key, target)) {
			continue;
		}
		char *copy = rz_str_dup(rec->data);
		RzJson *result = copy ? rz_json_parse(copy) : NULL;
		if (!result) {
			free(copy);
			pj_free(scope);
			return "invalid_evidence";
		}
		search.records++;
		const RzJson *items = json_get(result, "items");
		if (items) {
			const RzJson *requested = json_get(result, "requested");
			if (requested && requested->num.u_value > items->children.count) {
				search.unfinished += requested->num.u_value - items->children.count;
			}
			size_t index = 0;
			for (const RzJson *v = items->children.first; v; v = v->next) {
				char prefix[64];
				snprintf(prefix, sizeof(prefix), ".items[%zu].result", index++);
				search_function(&search, rec, json_get(v, "result"), prefix);
			}
		} else {
			search_function(&search, rec, result, "");
		}
		rz_json_free(result);
		free(copy);
	}
	pj_end(j);
	if (search.oom || (search.full && !search.emitted)) {
		pj_free(scope);
		return search.oom ? "resource_limit" : "item_exceeds_budget";
	}
	if (cursor && search.offset >= search.hits) {
		pj_free(scope);
		return "invalid_cursor";
	}
	pj_ks(j, "status", !search.indexed ? "not_indexed" : search.hits ? "ok"
									 : "no_match");
	pj_kn(j, "offset", search.offset);
	pj_kn(j, "total", search.hits);
	pj_ko(j, "scope");
	pj_ks(j, "source", "retained_function_evidence");
	pj_kn(j, "records", search.records);
	pj_kn(j, "indexed", search.indexed);
	pj_kn(j, "code_bytes", search.bytes);
	pj_kn(j, "not_requested", search.skipped);
	pj_kn(j, "unavailable", search.unavailable);
	pj_kn(j, "failed", search.failed);
	pj_kn(j, "unfinished", search.unfinished);
	pj_ks(j, "limitations", "Retained successful code facets only; repeated analyses count separately");
	pj_end(j);
	size_t next = search.offset + search.emitted;
	pj_ko(j, "delivery");
	pj_kb(j, "complete", next >= search.hits);
	if (next < search.hits) {
		char token[80];
		cursor_key(token, sizeof(token), pj_string(scope), next);
		pj_ko(j, "next");
		pj_ks(j, "tool", "search_pseudocode");
		pj_ko(j, "arguments");
		pj_ks(j, "cursor", token);
		for (const RzJson *v = args->children.first; v; v = v->next) {
			if (strcmp(v->key, "cursor")) {
				rz_json_to_pj(v, j, true);
			}
		}
		pj_end(j);
		pj_end(j);
		pj_end(j);
	}
	pj_end(j);
	pj_end(j);
	pj_free(scope);
	return NULL;
}

/** Count every claim but never build an unbounded intermediate findings array. */
static PJ *start_finding(RzMcpFindings *page, const Record *rec, const char *path,
	const RzJson *function, const char *basis, const char *status, const char *reason) {
	if (page->total++ < page->start || page->full || page->failed || page->emitted >= page->limit) {
		return NULL;
	}
	PJ *j = pj_new_limited(MCP_BUNDLE_BLOCK - 2);
	if (!j) {
		page->failed = true;
		return NULL;
	}
	pj_o(j);
	link_source(j, rec, path, function, 48);
	pj_ks(j, "basis", basis);
	pj_ks(j, "status", status);
	if (reason && strlen(reason) <= 96 && strspn(reason, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789.-") == strlen(reason)) {
		pj_ks(j, "reason", reason);
	}
	return j;
}

static void finish_finding(RzMcpFindings *page, PJ *j) {
	if (!j) {
		return;
	}
	pj_end(j);
	if (!pj_string(j)) {
		page->failed = true;
		pj_free(j);
		return;
	}
	size_t bytes = rz_strbuf_length(&j->sb) + (page->emitted != 0);
	if (bytes > page->budget - page->used) {
		page->full = true;
		if (!page->emitted && page->overflow) {
			*page->overflow = j;
			return;
		}
	} else {
		pj_j(page->out, pj_string(j));
		page->used += bytes;
		page->emitted++;
	}
	pj_free(j);
}

static bool is(const char *s, const char *expected) {
	return s && !strcmp(s, expected);
}

/** A declaration is observed in metadata, not proof of a runtime value. */
static const char *row_basis(const Record *rec, const RzJson *row, const char *key, const char *fallback) {
	const char *confidence = json_string(row, "confidence");
	const char *basis = json_string(row, "basis");
	const char *kind = json_string(row, "classification");
	const char *status = json_string(row, "status");
	if (is(confidence, "unknown") || is(basis, "unknown") || json_get(row, "error") ||
		is(status, "failed") || is(status, "not_analyzed") || is(status, "unsupported") || is(status, "unavailable") || is(status, "unresolved")) {
		return "unknown";
	}
	if (is(kind, "candidate") || is(basis, "heuristic") || is(key, "capabilities")) {
		return "heuristic";
	}
	if (is(kind, "inferred_argument") || is(basis, "inferred") ||
		(is(key, "edges") && json_get(row, "variable"))) {
		return "inferred";
	}
	if (is(basis, "declared") || is(basis, "observed") ||
		(is(rec->operation, "query_document_layout") && is(json_string(row, "kind"), "wasm_type"))) {
		return "observed";
	}
	if (is(basis, "derived") || is(confidence, "derived")) {
		return "derived";
	}
	return fallback;
}

/** Preserve distinct source spaces; do not turn a document offset into an analysis address. */
static void locations(PJ *j, const RzJson *row) {
	const char *fields[] = { "site", "offset", "import_index", "record_offset", "die_offset", "call_site_die_offset", "type_index", "function_index",
		"module_stream", "symbol_offset", "scope_offset", "end_offset", "return_type_index", "ipi_index", "ipi_offset", "line_offset", "sample_index",
		"section_index", "section_offset", "original_rva", "slice_index", "body_offset",
		"source_index", "section_source_index", "generated_line", "generated_column", "original_line", "original_column" };
	for (size_t k = 0; k < RZ_ARRAY_SIZE(fields); k++) {
		const RzJson *value = json_get(row, fields[k]);
		if (value && value->type == RZ_JSON_INTEGER) {
			pj_kn(j, fields[k], value->num.u_value);
		}
	}
	const char *source = json_string(row, "source");
	if (is(source, "DWARF") || is(source, "PDB") || is(source, "analysis") || is(source, "binary_line_table")) {
		pj_ks(j, "source", source);
	}
	const char *address = json_string(row, "analysis_address");
	if (address && strlen(address) <= 32) {
		pj_ks(j, "address", address);
		pj_ks(j, "space", "analysis");
	}
}

/** Compare only complete, uniquely selected declarations, never a coincidental page position. */
static const RzJson *unique_declaration(const Record *rec, const RzJson *result) {
	if (!is(rec->operation, "query_debug_types") || rec->partial) {
		return NULL;
	}
	const RzJson *items = json_get(result, "declarations");
	const RzJson *count = json_get(result, "indexed");
	if (!items || items->type != RZ_JSON_ARRAY || items->children.count != 1 ||
		!count || count->type != RZ_JSON_INTEGER || count->num.u_value != 1) {
		return NULL;
	}
	return items->children.first;
}

/** Retain the selected values and their source coordinates even if a parent is evicted. */
static void declaration_side(PJ *j, const char *side, const Record *rec, const RzJson *result,
	const RzJson *row, const char *field) {
	pj_ko(j, side);
	pj_ks(j, "evidence_id", rec->id);
	pj_ks(j, "path", is(field, "return_type") ? ".declarations[0].return_type" : ".declarations[0].size_bits");
	locations(j, row);
	const char *sha = json_string(result, "pdb_sha256");
	if (sha) {
		pj_ks(j, "pdb_sha256", sha);
	}
	if (is(field, "return_type")) {
		pj_ks(j, field, json_string(row, field));
	} else {
		pj_kn(j, field, json_get(row, field)->num.u_value);
	}
	pj_end(j);
}

/** A shared entry PC anchors functions. An aggregate name alone can only suggest a match. */
RZ_IPI void rz_mcp_compare_declarations(PJ *j, const Record *left, const Record *right, const RzJson *a, const RzJson *b) {
	if (!*left->analysis_id || !is(left->analysis_id, right->analysis_id) || !is(left->target, right->target)) {
		return;
	}
	const RzJson *x = unique_declaration(left, a);
	const RzJson *y = unique_declaration(right, b);
	const char *xs = json_string(x, "source");
	const char *ys = json_string(y, "source");
	if (!((is(xs, "DWARF") && is(ys, "PDB")) || (is(xs, "PDB") && is(ys, "DWARF")))) {
		return;
	}
	const char *name = json_string(x, "name");
	const char *kind = json_string(x, "kind");
	if (!name || !*name || strlen(name) > 512 || !is(json_string(y, "name"), name) ||
		!kind || !is(json_string(y, "kind"), kind)) {
		return;
	}
	bool function = is(kind, "function");
	const char *field = function ? "return_type" : "size_bits";
	const RzJson *v = json_get(x, field);
	const RzJson *w = json_get(y, field);
	if (!v || !w) {
		return;
	}
	const RzJson *pc = json_get(x, "address");
	if (function) {
		const RzJson *other = json_get(y, "address");
		if (!pc || !other || pc->type != RZ_JSON_INTEGER || other->type != RZ_JSON_INTEGER ||
			pc->num.u_value != other->num.u_value || v->type != RZ_JSON_STRING || w->type != RZ_JSON_STRING ||
			!*v->str_value || !*w->str_value || strlen(v->str_value) > 4096 || strlen(w->str_value) > 4096 ||
			is(v->str_value, "unknown_t") || is(w->str_value, "unknown_t")) {
			return;
		}
	} else if ((!is(kind, "struct") && !is(kind, "union") && !is(kind, "class")) ||
		v->type != RZ_JSON_INTEGER || w->type != RZ_JSON_INTEGER) {
		return;
	}
	bool equal = rz_json_eq(v, w);
	pj_ko(j, "declaration_comparison");
	pj_ks(j, "name", name);
	pj_ks(j, "kind", kind);
	pj_ks(j, "match", function ? "name_and_entry" : "name_candidate");
	if (function) {
		pj_kn(j, "address", pc->num.u_value);
	}
	pj_ks(j, "field", field);
	pj_ks(j, "status", equal ? "ok" : function ? "conflict" : "different");
	if (!equal) {
		pj_ks(j, "reason", function ? "return_type_spelling_differs" : "candidate_size_differs");
	}
	declaration_side(j, "left", left, a, x, field);
	declaration_side(j, "right", right, b, y, field);
	pj_end(j);
}

/** Index the original alternatives, not just the preferred decoding used for range traversal. */
static void decoder_findings(RzMcpFindings *page, const Record *rec, const RzJson *row, const char *path) {
	const RzJson *decodings = json_get(row, "decodings");
	const char *names[] = { "rizin", "llvm" };
	char paths[2][288];
	for (size_t k = 0; k < RZ_ARRAY_SIZE(names); k++) {
		const RzJson *v = json_get(decodings, names[k]);
		const char *status = json_string(v, "status");
		if (!status) {
			return;
		}
		snprintf(paths[k], sizeof(paths[k]), "%s.decodings.%s", path, names[k]);
		PJ *j = start_finding(page, rec, paths[k], NULL, is(status, "ok") ? "derived" : "unknown",
			status, json_string(v, "reason"));
		if (j) {
			pj_ks(j, "source", names[k]);
			locations(j, row);
			finish_finding(page, j);
		}
	}
	const char *comparison = json_string(row, "comparison");
	if (is(comparison, "size_conflict") || is(comparison, "spelling_differs")) {
		char key[288];
		snprintf(key, sizeof(key), "%s.comparison", path);
		PJ *j = start_finding(page, rec, key, NULL, "derived", is(comparison, "size_conflict") ? "conflict" : "different", comparison);
		if (j) {
			pj_ks(j, "left_path", paths[0]);
			pj_ks(j, "right_path", paths[1]);
			pj_ks(j, "left_source", names[0]);
			pj_ks(j, "right_source", names[1]);
			locations(j, row);
			finish_finding(page, j);
		}
	}
}

/** Enumerate child declarations and grouped hits in a fixed order on every page. */
static void rows(RzMcpFindings *page, const Record *rec, const RzJson *items, const char *prefix,
	const char *basis, const RzJson *function, unsigned depth, const RzJson *declaration) {
	if (!items || items->type != RZ_JSON_ARRAY) {
		return;
	}
	size_t index = 0;
	for (const RzJson *row = items->children.first; row; row = row->next, index++) {
		const char *keys[] = { "items", "variables", "members", "fields", "methods", "scopes" };
		const RzJson *children[RZ_ARRAY_SIZE(keys)] = { 0 };
		bool has_children = false;
		if (depth <= 16 && row->type == RZ_JSON_OBJECT) {
			for (size_t k = 0; k < RZ_ARRAY_SIZE(keys); k++) {
				children[k] = json_get(row, keys[k]);
				has_children |= children[k] && children[k]->type == RZ_JSON_ARRAY;
			}
		}
		bool decoders = json_get(row, "decodings") != NULL;
		if (!decoders && !has_children && (page->total < page->start || page->full || page->emitted >= page->limit)) {
			page->total++;
			continue;
		}
		char path[512];
		snprintf(path, sizeof(path), "%s[%zu]", prefix, index);
		const char *reason = json_string(row, "mapping_reason");
		if (!reason) {
			reason = json_string(row, "reason");
		}
		if (!reason && (is(rec->operation, "resolve_jump_table") || is(rec->operation, "inspect_addresses"))) {
			reason = json_string(json_get(row, "error"), "code");
		}
		if (!reason && is(rec->operation, "query_debug_types")) {
			reason = json_string(json_get(row, "type_detail"), "reason");
		}
		const char *kind = row_basis(rec, row, items->key, basis);
		const char *status = json_string(row, "status");
		if (!status || strlen(status) > 32) {
			const RzJson *incomplete = json_get(row, "incomplete");
			if (json_get(row, "error")) {
				status = "failed";
			} else if (is(kind, "unknown")) {
				status = "unresolved";
			} else {
				const char *comparison = json_string(row, "comparison");
				bool partial = reason || is(comparison, "size_conflict") || is(comparison, "single_provider") ||
					(incomplete && incomplete->type == RZ_JSON_BOOLEAN && incomplete->num.u_value);
				status = partial ? "partial" : "ok";
			}
		}
		PJ *j = start_finding(page, rec, path, function, kind, status, reason);
		if (j) {
			const char *decoder = json_string(row, "decoder");
			if (is(decoder, "rizin") || is(decoder, "llvm")) {
				pj_ks(j, "source", decoder);
			}
			locations(j, row);
			if (is(rec->operation, "resolve_jump_table")) {
				pj_ks(j, "source", json_string(row, "source"));
				pj_ks(j, "entry_file_offset", json_string(row, "entry_file_offset"));
				pj_kn(j, "index", json_get(row, "index")->num.u_value);
			}
			if (is(rec->operation, "inspect_address") || is(rec->operation, "disassemble_range") ||
				is(rec->operation, "inspect_addresses") || is(rec->operation, "resolve_jump_table")) {
				const char *offset = json_string(row, "file_offset");
				const RzJson *size = json_get(row, "size");
				if (offset) {
					pj_ks(j, "file_offset", offset);
				}
				if (size && size->type == RZ_JSON_INTEGER) {
					pj_kn(j, "size", size->num.u_value);
				}
			}
			if (declaration) {
				const char *source = json_string(declaration, "source");
				if (!json_string(row, "source") && (is(source, "DWARF") || is(source, "PDB"))) {
					pj_ks(j, "source", source);
				}
				const RzJson *die = json_get(declaration, "die_offset");
				const RzJson *type = json_get(declaration, "type_index");
				if (die && die->type == RZ_JSON_INTEGER) {
					pj_kn(j, "declaration_die_offset", die->num.u_value);
				}
				if (type && type->type == RZ_JSON_INTEGER) {
					pj_kn(j, "declaration_type_index", type->num.u_value);
				}
			}
			finish_finding(page, j);
		}
		if (decoders) {
			decoder_findings(page, rec, row, path);
		}
		if (has_children) {
			for (size_t k = 0; k < RZ_ARRAY_SIZE(keys); k++) {
				const RzJson *array = children[k];
				if (array && array->type == RZ_JSON_ARRAY) {
					char child[544];
					snprintf(child, sizeof(child), "%s.%s", path, keys[k]);
					const RzJson *owner = is(items->key, "declarations") ? row : declaration;
					rows(page, rec, array, child, kind, function, is(keys[k], "scopes") ? depth + 1 : 17, owner);
				}
			}
		}
	}
}

/** Visit only arrays of provider records, not arbitrary objects embedded in their strings. */
static void arrays(RzMcpFindings *page, const Record *rec, const RzJson *value,
	const char *prefix, const char *basis, const RzJson *function) {
	if (!value) {
		return;
	}
	if (value->type == RZ_JSON_ARRAY) {
		rows(page, rec, value, prefix, basis, function, 0, NULL);
	} else if (value->type == RZ_JSON_OBJECT) {
		for (const RzJson *v = value->children.first; v; v = v->next) {
			if (v->type != RZ_JSON_ARRAY || is(v->key, "limitations") || is(v->key, "parent_ids") ||
				!*v->key || strpbrk(v->key, ".[]")) {
				continue;
			}
			char path[144];
			int n = snprintf(path, sizeof(path), "%s.%s", prefix, v->key);
			if (n > 0 && (size_t)n < sizeof(path)) {
				rows(page, rec, v, path, basis, function, 0, NULL);
			}
		}
	}
}

/** Differing spellings are a conflict of reported strings, not proof of incompatible types. */
static void return_findings(RzMcpFindings *page, const Record *rec, const RzJson *value,
	const RzJson *function, const char *prefix) {
	const char *source = json_string(value, "return_type_source");
	if (!source) {
		return;
	}
	char left[144], right[144];
	snprintf(left, sizeof(left), "%s.return_type", prefix);
	snprintf(right, sizeof(right), "%s.provider_return_type", prefix);
	bool known = json_string(value, "return_type") != NULL;
	PJ *j = start_finding(page, rec, left, function, known ? "inferred" : "unknown",
		known ? "ok" : "unresolved", NULL);
	if (j) {
		pj_ks(j, "source", source);
		finish_finding(page, j);
	}
	if (!json_string(value, "provider_return_type")) {
		return;
	}
	j = start_finding(page, rec, right, function, "inferred", "ok", NULL);
	if (j) {
		pj_ks(j, "source", "provider_annotation");
		finish_finding(page, j);
	}
	const RzJson *diff = json_get(value, "return_type_spelling_differs");
	if (diff && diff->type == RZ_JSON_BOOLEAN && diff->num.u_value) {
		char path[144];
		snprintf(path, sizeof(path), "%s.return_type_spelling_differs", prefix);
		j = start_finding(page, rec, path, function, "derived", "conflict", "return_type_spelling_differs");
		if (j) {
			pj_ks(j, "left_path", left);
			pj_ks(j, "right_path", right);
			pj_ks(j, "left_source", source);
			pj_ks(j, "right_source", "provider_annotation");
			finish_finding(page, j);
		}
	}
}

/** Preserve edge order and multiplicity. A successor need not be a block in this function. */
static void cfg_findings(RzMcpFindings *page, const Record *rec, const RzJson *function, const char *prefix, const RzJson *blocks) {
	size_t count = blocks->children.count;
	for (const RzJson *b = blocks->children.first; b; b = b->next) {
		count += json_get(b, "successors")->children.count;
	}
	if (page->total + count <= page->start || page->full || page->emitted >= page->limit) {
		page->total += count;
		return;
	}
	HtUU *starts = ht_uu_new();
	if (!starts) {
		page->failed = true;
		return;
	}
	size_t index = 0;
	for (const RzJson *b = blocks->children.first; b; b = b->next) {
		if (!ht_uu_insert(starts, json_get(b, "address")->num.u_value, index++)) {
			page->failed = true;
			ht_uu_free(starts);
			return;
		}
	}
	index = 0;
	for (const RzJson *b = blocks->children.first; b; b = b->next, index++) {
		const RzJson *edges = json_get(b, "successors");
		if (page->total + 1 + edges->children.count <= page->start || page->full || page->emitted >= page->limit) {
			page->total += 1 + edges->children.count;
			continue;
		}
		char path[160];
		snprintf(path, sizeof(path), "%s.value[%zu]", prefix, index);
		ut64 address = json_get(b, "address")->num.u_value;
		PJ *j = start_finding(page, rec, path, function, "derived", "ok", NULL);
		if (j) {
			pj_ks(j, "space", "analysis");
			pj_kn(j, "block_address", address);
			pj_kn(j, "size", json_get(b, "size")->num.u_value);
			pj_kn(j, "instruction_count", json_get(b, "instruction_count")->num.u_value);
			pj_kn(j, "successor_count", edges->children.count);
			finish_finding(page, j);
		}
		size_t ordinal = 0;
		for (const RzJson *edge = edges->children.first; edge; edge = edge->next, ordinal++) {
			if (page->full || page->emitted >= page->limit) {
				page->total += edges->children.count - ordinal;
				break;
			}
			if (page->total < page->start) {
				page->total++;
				continue;
			}
			char child[208];
			snprintf(child, sizeof(child), "%s.successors[%zu]", path, ordinal);
			bool found = false;
			ut64 target = ht_uu_find(starts, edge->num.u_value, &found);
			j = start_finding(page, rec, child, function, "derived", found ? "ok" : "partial", found ? NULL : "target_not_in_snapshot");
			if (j) {
				pj_ks(j, "space", "analysis");
				pj_kn(j, "block_address", address);
				pj_kn(j, "target_address", edge->num.u_value);
				if (found) {
					snprintf(child, sizeof(child), "%s.value[%" PFMT64u "]", prefix, target);
					pj_ks(j, "target_path", child);
				}
				finish_finding(page, j);
			}
		}
	}
	ht_uu_free(starts);
}

/** The index counts references to one exact address, not observed runtime calls. */
static void incoming_findings(RzMcpFindings *page, const Record *rec, const RzJson *function, const RzJson *value, const char *prefix) {
	char path[160];
	snprintf(path, sizeof(path), "%s.status", prefix);
	ut64 offset = json_get(value, "offset")->num.u_value;
	PJ *j = start_finding(page, rec, path, function, "derived", json_string(value, "status"), NULL);
	if (j) {
		pj_ks(j, "space", "analysis");
		pj_kn(j, "target", json_get(value, "address")->num.u_value);
		pj_kn(j, "total", json_get(value, "total")->num.u_value);
		pj_kn(j, "offset", offset);
		pj_kb(j, "has_more", !!json_get(value, "next"));
		finish_finding(page, j);
	}
	size_t index = 0;
	for (const RzJson *ref = json_get(value, "items")->children.first; ref; ref = ref->next, index++) {
		snprintf(path, sizeof(path), "%s.items[%zu]", prefix, index);
		j = start_finding(page, rec, path, function, "derived", "ok", NULL);
		if (j) {
			pj_ks(j, "space", "analysis");
			pj_ks(j, "source", "analysis");
			pj_kn(j, "reference_index", offset + index);
			pj_kn(j, "site", json_get(ref, "site")->num.u_value);
			pj_kn(j, "target", json_get(ref, "target")->num.u_value);
			pj_ks(j, "kind", json_string(ref, "kind"));
			finish_finding(page, j);
		}
	}
}

/** Link storage evidence to a type by index, never by a potentially shadowed name. */
static void variable_findings(RzMcpFindings *page, const Record *rec, const RzJson *function, const char *prefix, const RzJson *facet) {
	const char *groups[] = { "stack", "registers" };
	for (size_t group = 0; group < RZ_ARRAY_SIZE(groups); group++) {
		const RzJson *list = json_get(facet, groups[group]);
		size_t index = 0;
		for (const RzJson *v = list->children.first; v; v = v->next, index++) {
			char path[160];
			snprintf(path, sizeof(path), "%s.variables.%s[%zu]", prefix, groups[group], index);
			PJ *j = start_finding(page, rec, path, function, row_basis(rec, v, groups[group], "inferred"), "ok", NULL);
			if (!j) {
				continue;
			}
			const RzJson *storage = json_get(v, "storage");
			ut64 ordinal = json_get(v, "variable_index")->num.u_value;
			pj_kn(j, "variable_index", ordinal);
			locations(j, v);
			pj_kb(j, "parameter", json_get(v, "arg")->num.u_value);
			if (group) {
				pj_ks(j, "register", json_string(storage, "reg"));
			} else {
				pj_k(j, "stack_offset");
				rz_json_to_pj(json_get(storage, "stack"), j, false);
			}
			if (json_get(json_get(function, "types"), "variables")) {
				snprintf(path, sizeof(path), "%s.types.variables[%" PFMT64u "]", prefix, ordinal);
				pj_ks(j, "type_path", path);
			}
			finish_finding(page, j);
		}
	}
}

/** Only complete decodes have block ownership and source bytes; interrupted prefixes do not. */
static void instruction_findings(RzMcpFindings *page, const Record *rec, const RzJson *function, const char *prefix, const RzJson *value) {
	const RzJson *blocks = json_get(value, "blocks"), *ops = json_get(value, "ops");
	const RzJson *block = blocks ? blocks->children.first : NULL;
	bool cfg = json_get(json_get(function, "cfg"), "value") != NULL;
	size_t ordinal = 0, remaining = 0, index = 0;
	for (const RzJson *op = ops ? ops->children.first : NULL; op; op = op->next, index++) {
		if (block && !remaining) {
			remaining = json_get(block, "instruction_count")->num.u_value;
		}
		char path[160];
		snprintf(path, sizeof(path), "%s.instructions.value.ops[%zu]", prefix, index);
		PJ *j = start_finding(page, rec, path, function, "derived", "ok", NULL);
		if (j) {
			pj_kn(j, "offset", json_get(op, "offset")->num.u_value);
			pj_ks(j, "source", "rizin");
			pj_ks(j, "space", "analysis");
			pj_kn(j, "size", json_get(op, "size")->num.u_value);
			if (block) {
				snprintf(path, sizeof(path), "%s.instructions.value.ops[%zu].bytes", prefix, index);
				pj_ks(j, "bytes_path", path);
				snprintf(path, sizeof(path), "%s.instructions.value.blocks[%zu]", prefix, ordinal);
				pj_ks(j, "block_path", path);
				if (cfg) {
					snprintf(path, sizeof(path), "%s.cfg.value[%zu]", prefix, ordinal);
					pj_ks(j, "cfg_path", path);
				}
			}
			finish_finding(page, j);
		}
		if (block && !--remaining) {
			block = block->next;
			ordinal++;
		}
	}
}

/** Link each static projection to its source row, even when a page starts mid-stream. */
static void dossier_reference_findings(RzMcpFindings *page, const Record *rec, const RzJson *function, const char *prefix, const RzJson *facet) {
	const RzJson *list = json_get(facet, "value");
	bool imports = is(facet->key, "imports");
	const RzJson *graph = imports ? json_get(json_get(function, "calls"), "value") : NULL;
	RzMcpImportCursor cursors[2] = { 0 };
	if (graph) {
		cursors[0].next = json_get(graph, "callees")->children.first;
		cursors[1].next = json_get(graph, "jumps")->children.first;
	}
	size_t index = 0;
	for (const RzJson *item = list->children.first; item; item = item->next, index++) {
		char path[160];
		snprintf(path, sizeof(path), "%s.%s.value[%zu]", prefix, facet->key, index);
		bool jump = is(json_string(item, "kind"), "jump");
		RzMcpImportCursor *cursor = &cursors[jump];
		const RzJson *edge = graph ? rz_mcp_next_import(cursor) : NULL;
		PJ *j = start_finding(page, rec, path, function, "derived", "ok", NULL);
		if (!j) {
			continue;
		}
		locations(j, item);
		pj_ks(j, "space", "analysis");
		pj_ks(j, "source", imports ? "static_import" : "string_index");
		const RzJson *address = json_get(item, "address");
		if (address) {
			const char *field = !imports ? "target_address" : !edge  ? "import_address"
				: json_get(edge, "target")->type == RZ_JSON_NULL ? "slot"
										 : "target_address";
			pj_kn(j, field, address->num.u_value);
		}
		if (imports) {
			pj_ks(j, "kind", json_string(item, "kind"));
		}
		if (edge) {
			snprintf(path, sizeof(path), "%s.calls.value.%s[%zu]", prefix, jump ? "jumps" : "callees", cursor->index - 1);
			pj_ks(j, "edge_path", path);
		}
		finish_finding(page, j);
	}
}

/** Keep source observations, mapped addresses and owner assignments independently reviewable. */
static void line_findings(RzMcpFindings *page, const Record *rec, const RzJson *result) {
	const RzJson *lines = json_get(result, "lines");
	size_t i = 0;
	for (const RzJson *row = lines->children.first; row; row = row->next, i++) {
		const RzJson *owners = json_get(row, "functions");
		size_t claims = 3 + owners->children.count;
		if (page->total + claims <= page->start || page->full || page->emitted >= page->limit) {
			page->total += claims;
			continue;
		}
		char path[96], sample[48];
		snprintf(sample, sizeof(sample), ".lines[%zu]", i);
		ut64 index = json_get(row, "sample_index")->num.u_value;
		const char *reason = json_string(row, "reason");
		const RzJson *debug = json_get(row, "debug_address");
		PJ *j = start_finding(page, rec, sample, NULL, "observed", reason ? "partial" : "ok", reason);
		if (j) {
			locations(j, row);
			pj_kn(j, "line", json_get(row, "line")->num.u_value);
			pj_kn(j, "column", json_get(row, "column")->num.u_value);
			if (debug && debug->type == RZ_JSON_INTEGER) {
				pj_kn(j, "debug_address", debug->num.u_value);
			}
			if (json_string(row, "file")) {
				snprintf(path, sizeof(path), "%s.file", sample);
				pj_ks(j, "file_field_path", path);
			}
			finish_finding(page, j);
		}
		const RzJson *address = json_get(row, "address");
		bool mapped = address->type == RZ_JSON_INTEGER;
		snprintf(path, sizeof(path), "%s.address", sample);
		j = start_finding(page, rec, path, NULL, mapped ? "derived" : "unknown",
			mapped ? "ok" : "unavailable", json_string(row, "mapping_reason"));
		if (j) {
			pj_kn(j, "sample_index", index);
			pj_ks(j, "sample_path", sample);
			pj_ks(j, "space", "analysis");
			if (mapped) {
				pj_kn(j, "sample_address", address->num.u_value);
			}
			const char *omap = json_string(row, "omap_status");
			if (omap) {
				pj_ks(j, "omap_status", omap);
			}
			finish_finding(page, j);
		}
		const char *ownership = json_string(row, "function_status");
		bool indexed = is(ownership, "ok") || is(ownership, "no_match") || is(ownership, "partial");
		snprintf(path, sizeof(path), "%s.functions", sample);
		j = start_finding(page, rec, path, NULL, indexed ? "derived" : "unknown", ownership,
			is(ownership, "partial") ? "function_owner_budget" : NULL);
		if (j) {
			pj_ks(j, "source", "analysis");
			pj_kn(j, "sample_index", index);
			pj_kn(j, "owner_count", owners->children.count);
			finish_finding(page, j);
		}
		size_t k = 0;
		for (const RzJson *owner = owners->children.first; owner; owner = owner->next, k++) {
			snprintf(path, sizeof(path), "%s.functions[%zu]", sample, k);
			j = start_finding(page, rec, path, NULL, "derived", "ok", NULL);
			if (j) {
				pj_ks(j, "source", "analysis");
				pj_ks(j, "sample_path", sample);
				pj_kn(j, "sample_index", index);
				pj_kn(j, "sample_address", address->num.u_value);
				pj_kn(j, "function_address", owner->num.u_value);
				finish_finding(page, j);
			}
		}
	}
}

/** Retain the line sample and join DWARF variables only by an exact DIE offset. */
static void type_findings(RzMcpFindings *page, const Record *rec, const RzJson *function, const char *prefix, const RzJson *facet) {
	const RzJson *decl = json_get(facet, "declaration"), *line = json_get(facet, "source_location");
	const RzJson *vars = json_get(facet, "variables"), *declared = json_get(decl, "variables");
	HtUU *by_die = NULL;
	char path[192];
	if (decl) {
		snprintf(path, sizeof(path), "%s.declaration", prefix);
		PJ *j = start_finding(page, rec, path, function, "observed", "ok", NULL);
		if (j) {
			locations(j, decl);
			finish_finding(page, j);
		}
		snprintf(path, sizeof(path), "%s.declaration.variables", prefix);
		rows(page, rec, declared, path, "observed", function, 0, decl);
	}
	if (line) {
		snprintf(path, sizeof(path), "%s.source_location", prefix);
		PJ *j = start_finding(page, rec, path, function, "observed", "ok", NULL);
		if (j) {
			locations(j, line);
			pj_kn(j, "sample_address", json_get(line, "address")->num.u_value);
			pj_kn(j, "debug_address", json_get(line, "debug_address")->num.u_value);
			pj_kn(j, "line", json_get(line, "line")->num.u_value);
			pj_kn(j, "column", json_get(line, "column")->num.u_value);
			finish_finding(page, j);
		}
	}
	size_t index = 0;
	for (const RzJson *v = vars->children.first; v; v = v->next, index++) {
		snprintf(path, sizeof(path), "%s.variables[%zu]", prefix, index);
		PJ *j = start_finding(page, rec, path, function, row_basis(rec, v, "variables", "inferred"), "ok", NULL);
		if (!j) {
			continue;
		}
		locations(j, v);
		pj_kn(j, "variable_index", index);
		pj_kb(j, "parameter", json_get(v, "parameter")->num.u_value);
		const RzJson *die = json_get(v, "die_offset");
		if (die && declared) {
			if (!by_die) {
				by_die = rz_mcp_dwarf_variable_index(declared);
				if (!by_die) {
					page->failed = true;
					pj_free(j);
					return;
				}
			}
			bool found = false;
			ut64 ordinal = ht_uu_find(by_die, die->num.u_value, &found);
			if (found) {
				snprintf(path, sizeof(path), "%s.declaration.variables[%" PFMT64u "]", prefix, ordinal);
				pj_ks(j, "declaration_path", path);
			}
		}
		finish_finding(page, j);
	}
	ht_uu_free(by_die);
}

static void function_findings(RzMcpFindings *page, const Record *rec, const RzJson *function, const char *prefix) {
	for (const RzJson *v = function->children.first; v; v = v->next) {
		const char *status = json_string(v, "status");
		if (!status) {
			continue;
		}
		char path[96];
		snprintf(path, sizeof(path), "%s.%s", prefix, v->key);
		const char *basis = row_basis(rec, v, v->key, "derived");
		finish_finding(page, start_finding(page, rec, path, function, basis, status, json_string(v, "reason")));
		const RzJson *value = json_get(v, "value");
		if (dossier(rec) && (is(v->key, "imports") || is(v->key, "strings")) && value) {
			dossier_reference_findings(page, rec, function, prefix, v);
			continue;
		}
		if (is(v->key, "instructions") && value) {
			instruction_findings(page, rec, function, prefix, value);
			continue;
		}
		if (dossier(rec) && is(v->key, "variables") && is(status, "ok")) {
			variable_findings(page, rec, function, prefix, v);
			continue;
		}
		if (dossier(rec) && is(v->key, "xrefs") && value) {
			char child[112];
			snprintf(child, sizeof(child), "%s.value", path);
			incoming_findings(page, rec, function, value, child);
			continue;
		}
		if (dossier(rec) && is(v->key, "cfg") && is(status, "ok")) {
			cfg_findings(page, rec, function, path, value);
			continue;
		}
		if (dossier(rec) && is(v->key, "summary") && is(status, "ok")) {
			for (const RzJson *field = v->children.first; field; field = field->next) {
				if (is(field->key, "status")) {
					continue;
				}
				char child[144];
				snprintf(child, sizeof(child), "%s.%s", path, field->key);
				bool inferred = is(field->key, "signature") || is(field->key, "arguments") || is(field->key, "locals");
				finish_finding(page, start_finding(page, rec, child, function, inferred ? "inferred" : "derived", status, NULL));
			}
			continue;
		}
		if (!is(v->key, "pseudocode") && value && value->type == RZ_JSON_OBJECT) {
			char child[112];
			snprintf(child, sizeof(child), "%s.value", path);
			arrays(page, rec, value, child, basis, function);
		}
		if (is(v->key, "pseudocode")) {
			// Raw annotations may include rejected spans. Publish only the validated projections.
			const char *mapping = json_string(v, "mapping_status");
			if (mapping) {
				char child[128];
				snprintf(child, sizeof(child), "%s.mapping_status", path);
				const char *reason = is(mapping, "partial") ? "invalid_annotations" : is(mapping, "truncated") ? "mapping_budget_exceeded"
					: is(mapping, "unavailable")                                                           ? "no_address_links"
															       : NULL;
				finish_finding(page, start_finding(page, rec, child, function, reason ? "unknown" : "derived", mapping, reason));
			}
			return_findings(page, rec, v, function, path);
		} else if (is(v->key, "types") && is(status, "partial")) {
			type_findings(page, rec, function, path, v);
			continue;
		}
		arrays(page, rec, v, path, basis, function);
	}
}

/** Keep the active profile distinct from declarations and loader guesses. */
static void overview_findings(RzMcpFindings *page, const Record *rec, const RzJson *body) {
	const char *groups[] = { "core", "bin" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(groups); i++) {
		const RzJson *group = json_get(body, groups[i]);
		for (const RzJson *v = group ? group->children.first : NULL; v; v = v->next) {
			const char *basis = "derived";
			if (!i && is(v->key, "size")) {
				basis = "observed";
			} else if (i) {
				if (is(v->key, "lang") || is(v->key, "compiler") || is(v->key, "static") ||
					is(v->key, "havecode") || is(v->key, "canary") || is(v->key, "cc")) {
					basis = "heuristic";
				} else if (is(v->key, "intrp") || is(v->key, "claimed_checksum") || is(v->key, "guid") ||
					is(v->key, "dbg_file") || is(v->key, "rpath")) {
					basis = "observed";
				}
			}
			char path[96];
			snprintf(path, sizeof(path), ".result.%s.%s", groups[i], v->key);
			PJ *j = start_finding(page, rec, path, NULL, basis, "ok", NULL);
			if (j) {
				pj_ks(j, "source", i ? "loader_metadata" : "session");
				finish_finding(page, j);
			}
		}
	}
	const RzJson *omitted = json_get(body, "omitted");
	size_t index = 0;
	for (const RzJson *v = omitted ? omitted->children.first : NULL; v; v = v->next) {
		char path[64];
		snprintf(path, sizeof(path), ".result.omitted[%zu]", index++);
		const char *reason = is(v->str_value, "havecode") ? "section_budget" : "invalid_or_oversized_text";
		PJ *j = start_finding(page, rec, path, NULL, "unknown", "unavailable", reason);
		if (j) {
			pj_ks(j, "source", "loader_metadata");
			pj_ks(j, "field", v->str_value);
			finish_finding(page, j);
		}
	}
	const char *status = json_string(body, "status");
	finish_finding(page, start_finding(page, rec, ".result.status", NULL,
		is(status, "unsupported") ? "unknown" : "derived", status, json_string(body, "reason")));
}

/** Empty pages also need a source and a reason for incomplete indexing. */
static void symbol_coverage(RzMcpFindings *page, const Record *rec, const RzJson *body) {
	const char *status = json_string(body, "status");
	PJ *j = start_finding(page, rec, ".result", NULL, is(status, "unsupported") ? "unknown" : "derived",
		status, json_string(body, "reason"));
	if (j) {
		pj_ks(j, "source", json_string(body, "source"));
		const char *keys[] = { "offset", "total", "skipped", "unresolved", "indexed_classes", "incomplete_classes", "unmapped_on_page",
			"candidate_symbols", "index_steps", "scan_bytes", "pointer_bytes",
			"indexed_symbols", "scan_start", "scanned", "next_scan_start" };
		for (size_t i = 0; i < RZ_ARRAY_SIZE(keys); i++) {
			const RzJson *v = json_get(body, keys[i]);
			if (v && v->type == RZ_JSON_INTEGER) {
				pj_kn(j, keys[i], v->num.u_value);
			}
		}
		finish_finding(page, j);
	}
}

/** A slot has two locations: its metadata word and the optional mapped implementation. */
static void cpp_findings(RzMcpFindings *page, const Record *rec, const RzJson *result) {
	const RzJson *body = json_get(result, "result");
	const RzJson *items = json_get(body, "items");
	const char *fields[] = {
		"candidate_index", "ordinal", "record_va", "name_va", "type_info_va", "base_type_info_va",
		"index", "base_count", "table_index", "address_point_va", "slot_index", "target_va",
		"offset_to_top", "object_offset", "vbase_slot_offset", "virtual", "public", "layout"
	};
	size_t index = 0;
	for (const RzJson *row = items->children.first; row; row = row->next, index++) {
		char path[80];
		snprintf(path, sizeof(path), ".result.items[%zu]", index);
		const char *reason = json_string(row, "mapping_reason");
		if (!reason) {
			reason = json_string(row, "reason");
		}
		PJ *j = start_finding(page, rec, path, NULL, "heuristic", reason ? "partial" : "ok", reason);
		if (!j) {
			continue;
		}
		locations(j, row);
		pj_ks(j, "source", json_string(body, "source"));
		pj_ks(j, "kind", json_string(row, "kind"));
		pj_kn(j, "pointer_bytes", json_get(body, "pointer_bytes")->num.u_value);
		for (size_t i = 0; i < RZ_ARRAY_SIZE(fields); i++) {
			const RzJson *value = json_get(row, fields[i]);
			if (value) {
				rz_json_to_pj(value, j, true);
			}
		}
		finish_finding(page, j);
	}
	symbol_coverage(page, rec, body);
}

/** Keep the method-list position even when the implementation is not executable. */
static void method_findings(RzMcpFindings *page, const Record *rec, const RzJson *result) {
	const RzJson *body = json_get(result, "result");
	const RzJson *items = json_get(body, "items");
	size_t index = 0;
	for (const RzJson *row = items->children.first; row; row = row->next, index++) {
		char path[80];
		snprintf(path, sizeof(path), ".result.items[%zu]", index);
		const char *reason = json_string(row, "mapping_reason");
		PJ *j = start_finding(page, rec, path, NULL, "derived", reason ? "partial" : "ok", reason);
		if (j) {
			locations(j, row);
			pj_ks(j, "source", "mach_o_objc_method_lists");
			pj_kn(j, "class_index", json_get(row, "class_index")->num.u_value);
			pj_kn(j, "method_index", json_get(row, "method_index")->num.u_value);
			pj_kn(j, "imp_va", json_get(row, "imp_va")->num.u_value);
			pj_ks(j, "dispatch", json_string(row, "dispatch"));
			finish_finding(page, j);
		}
	}
	symbol_coverage(page, rec, body);
}

/** Distinguish loader spellings from decoded names and heuristic language roles. */
static void symbol_findings(RzMcpFindings *page, const Record *rec, const RzJson *result) {
	const RzJson *items = json_get(json_get(result, "result"), "items");
	if (!items || items->type != RZ_JSON_ARRAY) {
		return;
	}
	size_t index = 0;
	for (const RzJson *row = items->children.first; row; row = row->next, index++) {
		const char *keys[] = { "raw", "role", json_get(row, "display") ? "display" : "status" };
		const char *bases[] = { "observed", "heuristic", json_get(row, "display") ? "derived" : "unknown" };
		for (size_t k = 0; k < RZ_ARRAY_SIZE(keys); k++) {
			char path[80];
			snprintf(path, sizeof(path), ".result.items[%zu].%s", index, keys[k]);
			PJ *j = start_finding(page, rec, path, NULL, bases[k], is(bases[k], "unknown") ? "unresolved" : "ok", NULL);
			if (j) {
				pj_ks(j, "source", "loader_symbols");
				pj_kn(j, "symbol_index", json_get(row, "symbol_index")->num.u_value);
				pj_ks(j, "language", json_string(row, "language"));
				pj_ks(j, "encoding", json_string(row, "encoding"));
				locations(j, row);
				finish_finding(page, j);
			}
		}
	}
	symbol_coverage(page, rec, json_get(result, "result"));
}

/** Positions in a decoded manifest or a metadata table are not native addresses. */
static void layout_position(PJ *j, const RzJson *row) {
	const char *space = json_get(row, "offset") ? "document_offset"
		: json_get(row, "decoded_offset")   ? "decoded_offset"
						    : "manifest_index";
	pj_ks(j, "space", space);
	const char *keys[] = { "offset", "size", "slice_index", "slice_offset", "slice_size", "entry_index", "variant_index", "decoded_offset", "decoded_size",
		"function_index", "type_index", "type_offset", "instruction_offset", "body_offset", "body_size",
		"descriptor_offset", "reference_offset", "token", "declaring_token", "il_offset", "il_size" };
	for (size_t k = 0; k < RZ_ARRAY_SIZE(keys); k++) {
		const RzJson *v = json_get(row, keys[k]);
		if (v && v->type == RZ_JSON_INTEGER) {
			pj_kn(j, keys[k], v->num.u_value);
		}
	}
}

/** The presence of a dependency declaration is observed; a basename match is only a candidate. */
static void layout_findings(RzMcpFindings *page, const Record *rec, const RzJson *payload) {
	const RzJson *result = json_get(payload, "result");
	const RzJson *items = json_get(result, "items");
	const char *document = json_string(payload, "document_id");
	const char *status = json_string(result, "status");
	PJ *j = start_finding(page, rec, ".result", NULL, is(status, "unsupported") ? "unknown" : "derived",
		status, json_string(result, "reason"));
	if (j) {
		pj_ks(j, "document_id", document);
		pj_ks(j, "format", json_string(result, "format"));
		pj_kn(j, "layout_steps", json_get(result, "layout_steps")->num.u_value);
		pj_kn(j, "total", json_get(result, "total")->num.u_value);
		pj_kn(j, "returned", items->children.count);
		if (json_get(result, "page_reason")) {
			pj_ks(j, "page_reason", "page_byte_limit");
		}
		finish_finding(page, j);
	}
	size_t i = 0;
	for (const RzJson *row = items->children.first; row; row = row->next, i++) {
		const char *kind = json_string(row, "kind");
		bool js = is(kind, "js_module"), asset = is(kind, "flutter_asset"), dep = is(kind, "dependency");
		const char *basis = js || is(kind, "rust_source") ? "heuristic" : is(kind, "segment") ? "derived"
												      : "observed";
		char path[96];
		snprintf(path, sizeof(path), ".result.items[%zu]", i);
		j = start_finding(page, rec, path, NULL, basis, "ok", NULL);
		if (j) {
			pj_ks(j, "document_id", document);
			pj_ks(j, "kind", kind);
			pj_kn(j, "match_index", json_get(result, "offset")->num.u_value + i);
			if (dep) {
				pj_ks(j, "dependency_name", json_string(row, "name"));
				pj_ks(j, "declaration_kind", json_string(row, "source"));
			}
			layout_position(j, row);
			finish_finding(page, j);
		}
		if (is(kind, "dotnet_method") && is(json_string(row, "body"), "invalid")) {
			snprintf(path, sizeof(path), ".result.items[%zu].body", i);
			finish_finding(page, start_finding(page, rec, path, NULL, "unknown", "invalid", "invalid_clr_method_body"));
		}
		if (asset || dep) {
			const char *resolution = asset ? "link" : "status";
			const char *state = json_string(row, resolution);
			const char *target = json_string(row, "asset_document_id");
			const char *link_basis = asset ? target ? "derived" : "unknown" : is(state, "unresolved") ? "unknown"
														  : "heuristic";
			snprintf(path, sizeof(path), ".result.items[%zu].%s", i, resolution);
			j = start_finding(page, rec, path, NULL, link_basis, state, NULL);
			if (j) {
				pj_ks(j, "source_document_id", document);
				if (target) {
					pj_ks(j, "document_id", target);
				}
				if (dep) {
					pj_kn(j, "candidate_count", json_get(row, "candidate_count")->num.u_value);
					pj_kb(j, "truncated", json_get(row, "truncated")->num.u_value);
				}
				finish_finding(page, j);
			}
		}
		if (!js && !dep) {
			continue;
		}
		const char *field = js ? "references" : "candidates";
		size_t k = 0;
		for (const RzJson *link = json_get(row, field)->children.first; link; link = link->next, k++) {
			snprintf(path, sizeof(path), ".result.items[%zu].%s[%zu]", i, field, k);
			const char *reason = js ? json_string(link, "reason") : NULL;
			j = start_finding(page, rec, path, NULL, reason ? "unknown" : "heuristic", reason ? "ambiguous" : "candidate", reason);
			if (j) {
				pj_ks(j, "document_id", js ? document : link->str_value);
				if (js) {
					layout_position(j, link);
					if (!reason) {
						pj_kn(j, "target_offset", json_get(link, "target_offset")->num.u_value);
					}
				} else {
					pj_ks(j, "source_document_id", document);
				}
				finish_finding(page, j);
			}
		}
	}
}

/** Separate observations in the source DEX from resolution in another document. */
static void reference_findings(RzMcpFindings *page, const Record *rec, const RzJson *payload) {
	const RzJson *result = json_get(payload, "result");
	const RzJson *items = json_get(result, "items");
	const char *document = json_string(payload, "document_id");
	bool jni = json_get(result, "libraries_scanned") != NULL;
	const char *links = jni ? "candidates" : "matches";
	const char *site = jni ? "declaration_offset" : "site";
	PJ *j = start_finding(page, rec, ".result", NULL, "derived", json_string(result, "status"), json_string(result, "reason"));
	if (j) {
		pj_ks(j, "document_id", document);
		pj_kn(j, "returned", items->children.count);
		if (json_string(result, "scan_stop")) {
			pj_ks(j, "scan_stop", json_string(result, "scan_stop"));
		}
		const char *counts[] = { "total", "instruction_steps", "declarations_checked", "dex_scanned", "dex_omitted",
			"invalid", "unsupported", "libraries_scanned", "libraries_skipped" };
		for (size_t k = 0; k < RZ_ARRAY_SIZE(counts); k++) {
			const RzJson *v = json_get(result, counts[k]);
			if (v) {
				pj_kn(j, counts[k], v->num.u_value);
			}
		}
		finish_finding(page, j);
	}
	size_t i = 0;
	for (const RzJson *row = items->children.first; row; row = row->next, i++) {
		char path[96];
		snprintf(path, sizeof(path), ".result.items[%zu].%s", i, site);
		j = start_finding(page, rec, path, NULL, "observed", "ok", NULL);
		if (j) {
			pj_ks(j, "document_id", document);
			pj_ks(j, "space", "document_offset");
			pj_kn(j, "offset", json_get(row, site)->num.u_value);
			pj_kn(j, "method_index", json_get(row, "method_index")->num.u_value);
			if (!jni) {
				pj_kn(j, "pool_index", json_get(row, "pool_index")->num.u_value);
				pj_kn(j, "opcode_byte", json_get(row, "opcode_byte")->num.u_value);
			}
			finish_finding(page, j);
		}
		const char *status = json_string(row, "status");
		const char *basis = is(status, "unresolved") || is(status, "invalid_pool_entry") ? "unknown"
			: jni || is(status, "candidate") || is(status, "ambiguous")              ? "heuristic"
												 : "derived";
		snprintf(path, sizeof(path), ".result.items[%zu]", i);
		j = start_finding(page, rec, path, NULL, basis, status, json_string(row, "reason"));
		if (j) {
			pj_ks(j, "document_id", document);
			pj_kn(j, "match_index", json_get(result, "offset")->num.u_value + i);
			const char *count = jni ? "candidate_count" : "match_count";
			pj_kn(j, count, json_get(row, count)->num.u_value);
			if (json_get(row, "pool_offset")) {
				pj_ks(j, "space", "document_offset");
				pj_kn(j, "offset", json_get(row, "pool_offset")->num.u_value);
			}
			finish_finding(page, j);
		}
		size_t k = 0;
		for (const RzJson *v = json_get(row, links)->children.first; v; v = v->next, k++) {
			snprintf(path, sizeof(path), ".result.items[%zu].%s[%zu]", i, links, k);
			j = start_finding(page, rec, path, NULL, jni ? "heuristic" : "observed", jni ? "candidate" : "declared", NULL);
			if (j) {
				pj_ks(j, "document_id", json_string(v, "document_id"));
				pj_ks(j, "source_document_id", document);
				const RzJson *pos = json_get(v, jni ? "file_offset" : "declaration_offset");
				if (pos) {
					pj_ks(j, "space", "document_offset");
					pj_kn(j, "offset", pos->num.u_value);
				}
				if (jni) {
					pj_kn(j, "elf_address", json_get(v, "elf_address")->num.u_value);
					pj_ks(j, "rule", json_string(v, "basis"));
				} else {
					pj_kn(j, "index", json_get(v, "index")->num.u_value);
				}
				finish_finding(page, j);
			}
		}
	}
}

/** Keep map coordinates separate from byte offsets and never promote source labels to provider names. */
static void map_findings(RzMcpFindings *page, const Record *rec, const RzJson *payload) {
	const RzJson *result = json_get(payload, "result");
	const RzJson *items = json_get(result, "items");
	const RzJson *url = json_get(result, "url_offset");
	const char *document = json_string(payload, "document_id");
	const char *link = json_string(payload, "map_document_id");
	PJ *j = start_finding(page, rec, ".result", NULL, items ? "derived" : "unknown",
		json_string(result, "status"), json_string(result, "reason"));
	if (j) {
		pj_ks(j, "document_id", document);
		if (items) {
			pj_kn(j, "total", json_get(result, "total")->num.u_value);
			pj_kn(j, "returned", items->children.count);
			pj_kn(j, "mapping_steps", json_get(result, "mapping_steps")->num.u_value);
		}
	}
	finish_finding(page, j);
	if (url) {
		j = start_finding(page, rec, ".result.url_offset", NULL, "observed", "ok", NULL);
		if (j) {
			pj_ks(j, "document_id", document);
			pj_ks(j, "space", "document_offset");
			pj_kn(j, "offset", url->num.u_value);
		}
		finish_finding(page, j);
	}
	if (link) {
		j = start_finding(page, rec, ".map_document_id", NULL, "derived", "candidate", "unverified");
		if (j) {
			pj_ks(j, "document_id", link);
		}
		finish_finding(page, j);
	}
	if (!items) {
		return;
	}
	const char *fields[] = { "section_index", "section_line", "section_column", "section_source_index",
		"source_index", "generated_line", "generated_column", "original_line", "original_column",
		"segments", "first_generated_line", "first_generated_column", "last_generated_line", "last_generated_column" };
	size_t i = 0;
	for (const RzJson *row = items->children.first; row; row = row->next, i++) {
		char path[64];
		snprintf(path, sizeof(path), ".result.items[%zu]", i);
		const RzJson *mapped = json_get(row, "mapped");
		const RzJson *embedded = json_get(row, "embedded");
		j = start_finding(page, rec, path, NULL, "derived", mapped && !mapped->num.u_value ? "unmapped" : "ok", NULL);
		if (!j) {
			continue;
		}
		pj_ks(j, "document_id", document);
		pj_ks(j, "space", "source_map");
		pj_kn(j, "match_index", json_get(result, "offset")->num.u_value + i);
		if (mapped) {
			pj_kb(j, "mapped", mapped->num.u_value);
		}
		if (embedded) {
			pj_kb(j, "embedded", embedded->num.u_value);
		}
		for (size_t k = 0; k < RZ_ARRAY_SIZE(fields); k++) {
			const RzJson *value = json_get(row, fields[k]);
			if (value) {
				pj_kn(j, fields[k], value->num.u_value);
			}
		}
		finish_finding(page, j);
	}
}

/** Preserve duplicate query groups and distinguish member-relative byte hits from index matches. */
static void paged_findings(RzMcpFindings *page, const Record *rec, const RzJson *payload) {
	const RzJson *result = json_get(payload, "result");
	const RzJson *groups = json_get(result, "groups");
	const char *document = json_string(payload, "document_id");
	bool android = is(rec->operation, "inspect_android_app");
	bool directory = is(rec->operation, "list_documents") || android;
	const char *status = json_string(result, "status");
	if (android) {
		const RzJson *manifest = json_get(result, "manifest");
		const char *state = json_string(manifest, "status");
		const char *key = json_string(manifest, "document_id");
		const RzJson *offset = json_get(manifest, "attribute_offset");
		PJ *j = start_finding(page, rec, offset ? ".result.manifest.package" : ".result.manifest",
			NULL, offset ? "observed" : "unknown", state, json_string(manifest, "reason"));
		if (j && key) {
			pj_ks(j, "document_id", key);
			if (offset) {
				pj_ks(j, "space", "document_offset");
				pj_kn(j, "offset", offset->num.u_value);
			}
		}
		finish_finding(page, j);
	}
	if (groups) {
		finish_finding(page, start_finding(page, rec, ".result", NULL, "derived", status, NULL));
	}
	size_t group = 0;
	for (const RzJson *part = groups ? groups->children.first : result; part; part = groups ? part->next : NULL, group++) {
		char path[96] = ".result";
		if (groups) {
			snprintf(path, sizeof(path), ".result.groups[%zu]", group);
		}
		status = json_string(part, "status");
		const char *basis = is(status, "unsupported") ? "unknown" : "derived";
		PJ *j = start_finding(page, rec, path, NULL, basis, status, json_string(part, "reason"));
		const RzJson *items = json_get(part, "items");
		if (j && items) {
			pj_kn(j, "total", json_get(part, "total")->num.u_value);
			pj_kn(j, "returned", items->children.count);
			if (document) {
				pj_ks(j, "document_id", document);
			}
		}
		finish_finding(page, j);
		size_t index = 0;
		for (const RzJson *row = items ? items->children.first : NULL; row; row = row->next, index++) {
			char location[136];
			snprintf(location, sizeof(location), "%s.items[%zu]", path, index);
			j = start_finding(page, rec, location, NULL, document || directory ? "observed" : "derived", "ok", NULL);
			if (!j) {
				continue;
			}
			pj_kn(j, "match_index", json_get(part, "offset")->num.u_value + index);
			if (directory) {
				const char *key = json_string(row, "document_id");
				if (key) {
					pj_ks(j, "document_id", key);
				}
				const RzJson *start = json_get(row, "file_offset");
				if (start) {
					pj_ks(j, "space", "file_offset");
					pj_kn(j, "file_offset", start->num.u_value);
				}
			} else if (document) {
				pj_ks(j, "document_id", document);
				pj_ks(j, "space", "document_offset");
				const char *encoding = json_string(row, "encoding");
				if (encoding) {
					pj_ks(j, "encoding", encoding);
				}
			} else {
				const char *source = json_string(payload, "operation");
				if (is(source, "izj") || is(source, "izzj")) {
					const char *encoding = json_string(row, "encoding");
					if (encoding) {
						pj_ks(j, "encoding", encoding);
					}
				}
				if (source) {
					pj_ks(j, "source", source);
				}
				if (is(source, "aflj") && json_get(row, "offset")) {
					pj_ks(j, "space", "analysis");
				}
				const char *fields[] = { "paddr", "vaddr", "ordinal", "plt" };
				for (size_t k = 0; k < RZ_ARRAY_SIZE(fields); k++) {
					const RzJson *address = json_get(row, fields[k]);
					if (address && address->type == RZ_JSON_INTEGER && address->num.dbl_value >= 0 && address->num.u_value != UT64_MAX) {
						pj_kn(j, fields[k], address->num.u_value);
					}
				}
			}
			locations(j, row);
			finish_finding(page, j);
		}
	}
}

/** Keep the observed declaration separate from resolution of the requested path. */
static void asar_finding(RzMcpFindings *page, const Record *rec, const RzJson *row,
	const char *path, const char *basis) {
	const char *status = json_string(row, "status");
	const char *reason = json_string(row, "reason");
	const char *document = json_string(row, "document_id");
	const RzJson *position = json_get(row, "file_offset");
	if (reason || !document) {
		basis = "unknown";
	}
	PJ *j = start_finding(page, rec, path, NULL, basis, reason ? "unavailable" : status, reason);
	if (j && document) {
		pj_ks(j, "document_id", document);
		if (position) {
			pj_ks(j, "space", "file_offset");
			pj_kn(j, "file_offset", position->num.u_value);
			pj_kn(j, "size", json_get(row, "size")->num.u_value);
		}
	}
	finish_finding(page, j);
}

static void electron_findings(RzMcpFindings *page, const Record *rec, const RzJson *payload) {
	const RzJson *result = json_get(payload, "result");
	const RzJson *manifest = json_get(result, "manifest");
	const RzJson *entry = json_get(result, "entry");
	asar_finding(page, rec, manifest, ".result.manifest", "observed");
	if (entry) {
		asar_finding(page, rec, entry, ".result.entry", "derived");
	}
	for (size_t i = 0; i < 2; i++) {
		bool deps = i == 0;
		const char *key = deps ? "dependencies" : "native_modules";
		const RzJson *rows = json_get(result, key);
		if (!rows) {
			continue;
		}
		const RzJson *summary = deps ? json_get(result, "dependency_page") : result;
		const char *status = json_string(summary, deps ? "status" : "native_status");
		PJ *j = start_finding(page, rec, deps ? ".result.dependency_page" : ".result.native_status",
			NULL, "derived", status, json_string(summary, "reason"));
		if (j) {
			pj_kn(j, "total", json_get(summary, "total")->num.u_value);
			pj_kn(j, "returned", rows->children.count);
			pj_kn(j, "unavailable", json_get(summary, "unavailable")->num.u_value);
			finish_finding(page, j);
		}
		size_t ordinal = 0;
		for (const RzJson *row = rows->children.first; row; row = row->next, ordinal++) {
			char path[96];
			if (deps && json_string(row, "requested")) {
				snprintf(path, sizeof(path), ".result.dependencies[%zu].requested", ordinal);
				j = start_finding(page, rec, path, NULL, "observed", "ok", NULL);
				if (j) {
					pj_ks(j, "document_id", json_string(manifest, "document_id"));
					pj_kn(j, "match_index", json_get(summary, "offset")->num.u_value + ordinal);
					finish_finding(page, j);
				}
			}
			snprintf(path, sizeof(path), ".result.%s[%zu]", key, ordinal);
			asar_finding(page, rec, row, path, deps ? "derived" : "observed");
		}
	}
}

/** Preserve the graph-local SSA identity. Node IDs need not equal page offsets. */
static void flow_findings(RzMcpFindings *page, const Record *rec, const RzJson *result) {
	bool truncated = json_get(result, "truncated")->num.u_value;
	const char *reason = truncated ? "node_limit" : json_get(result, "unlifted")->num.u_value ? "unlifted_instructions"
		: json_get(result, "incomplete_effects")->num.u_value                             ? "incomplete_effects"
												  : NULL;
	PJ *j = start_finding(page, rec, ".status", NULL, "derived", json_string(result, "status"), reason);
	if (j) {
		pj_kn(j, "function_address", json_get(result, "entry")->num.u_value);
		const RzJson *site = json_get(result, "site");
		if (site) {
			pj_kn(j, "site", site->num.u_value);
			pj_kn(j, "root_id", json_get(result, "root_id")->num.u_value);
		}
		finish_finding(page, j);
	}
	const char *keys[] = { "nodes", "edges" };
	for (size_t k = 0; k < RZ_ARRAY_SIZE(keys); k++) {
		size_t i = 0;
		for (const RzJson *row = json_get(result, keys[k])->children.first; row; row = row->next, i++) {
			char path[64];
			snprintf(path, sizeof(path), ".%s[%zu]", keys[k], i);
			const RzJson *lifted = json_get(row, "lifted");
			bool barrier = json_get(row, "unknown_effects") != NULL;
			const char *gap = barrier ? "unknown_effects" : lifted && !lifted->num.u_value ? "unlifted_instruction"
												       : NULL;
			j = start_finding(page, rec, path, NULL, k || !lifted ? "inferred" : "derived", gap ? "partial" : "ok", gap);
			if (!j) {
				continue;
			}
			pj_kn(j, "function_address", json_get(result, "entry")->num.u_value);
			if (k) {
				pj_kn(j, "from", json_get(row, "from")->num.u_value);
				pj_kn(j, "to", json_get(row, "to")->num.u_value);
				pj_ks(j, "variable", json_string(row, "variable"));
				const RzJson *pred = json_get(row, "predecessor");
				if (pred) {
					pj_kn(j, "predecessor", pred->num.u_value);
				}
			} else {
				pj_kn(j, "node_id", json_get(row, "id")->num.u_value);
				pj_ks(j, "kind", json_string(row, "kind"));
				const RzJson *block = json_get(row, "block");
				if (block) {
					pj_kn(j, "block", block->num.u_value);
				}
				if (lifted) {
					pj_kn(j, "site", json_get(row, "address")->num.u_value);
					pj_kb(j, "lifted", lifted->num.u_value);
				}
			}
			finish_finding(page, j);
		}
	}
}

/** A slot location, compiler declaration and reaching value are different claims. */
static void argument_location(PJ *j, const RzJson *result, const RzJson *row) {
	pj_kn(j, "function_address", json_get(result, "entry")->num.u_value);
	pj_kn(j, "site", json_get(result, "site")->num.u_value);
	pj_kn(j, "return_pc", json_get(result, "return_pc")->num.u_value);
	const char *fields[] = { "index", "register_slot", "caller_rsp_offset", "callee_rsp_offset", "callee_read" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fields); i++) {
		const RzJson *v = json_get(row, fields[i]);
		if (v) {
			pj_kn(j, fields[i], v->num.u_value);
		}
	}
	const char *reg = json_string(row, "variable");
	if (reg && strlen(reg) <= 64) {
		pj_ks(j, "variable", reg);
	}
}

static void argument_sources(RzMcpFindings *page, const Record *rec, const RzJson *result, const char *key) {
	size_t i = 0;
	for (const RzJson *row = json_get(result, key)->children.first; row; row = row->next, i++) {
		char path[96];
		const RzJson *source = json_get(row, "source");
		const char *reason = json_string(row, "source_status");
		if (is(json_string(source, "kind"), "input")) {
			reason = "external_input";
		}
		if (source || reason) {
			snprintf(path, sizeof(path), ".%s[%zu].%s", key, i, source ? "source" : "source_status");
			PJ *j = start_finding(page, rec, path, NULL, reason ? "unknown" : "inferred", reason ? "unresolved" : "ok", reason);
			if (j) {
				argument_location(j, result, row);
				if (source) {
					pj_kn(j, "node_id", json_get(source, "id")->num.u_value);
					pj_ks(j, "kind", json_string(source, "kind"));
					const RzJson *address = json_get(source, "address");
					if (address) {
						pj_kn(j, "definition_site", address->num.u_value);
					}
				}
				finish_finding(page, j);
			}
		}
		if (json_get(row, "constant_bits")) {
			snprintf(path, sizeof(path), ".%s[%zu].constant_bits", key, i);
			PJ *j = start_finding(page, rec, path, NULL, "inferred", "ok", NULL);
			if (j) {
				argument_location(j, result, row);
				pj_kn(j, "node_id", json_get(source, "id")->num.u_value);
				finish_finding(page, j);
			}
		}
		const RzJson *address = json_get(row, "callback_address");
		reason = json_string(row, "callback_reason");
		if (address || reason) {
			snprintf(path, sizeof(path), ".%s[%zu].%s", key, i, address ? "callback_address" : "callback_reason");
			PJ *j = start_finding(page, rec, path, NULL, address ? "derived" : "unknown", address ? "ok" : "unresolved", reason);
			if (j) {
				argument_location(j, result, row);
				locations(j, row);
				if (address) {
					pj_kn(j, "target", address->num.u_value);
				}
				finish_finding(page, j);
			}
		}
		const RzJson *transfer = json_get(row, "contextual_transfer");
		if (transfer) {
			snprintf(path, sizeof(path), ".%s[%zu].contextual_transfer", key, i);
			PJ *j = start_finding(page, rec, path, NULL, "derived", "ok", NULL);
			if (j) {
				argument_location(j, result, row);
				pj_kn(j, "callee_site", json_get(transfer, "site")->num.u_value);
				pj_kn(j, "target", json_get(transfer, "target")->num.u_value);
				pj_ks(j, "kind", json_string(transfer, "kind"));
				finish_finding(page, j);
			}
		}
	}
}

/** Report unequal literal bits, not a contradiction in source types or a runtime value. */
static void argument_conflicts(RzMcpFindings *page, const Record *rec, const RzJson *result) {
	if (json_get(result, "argument_scan_truncated")->num.u_value) {
		return;
	}
	const RzJson *actual = json_get(result, "actual_arguments");
	const RzJson *regs = json_get(result, "candidates");
	size_t i = 0;
	for (const RzJson *row = actual->children.first; row; row = row->next, i++) {
		const RzJson *slot = json_get(row, "register_slot"), *literal = json_get(row, "constant_bits");
		if (!slot || !literal) {
			continue;
		}
		const RzJson *candidate = rz_json_item(regs, slot->num.u_value);
		const RzJson *inferred = json_get(candidate, "constant_bits");
		if (!inferred || json_get(candidate, "constant_space") || inferred->num.u_value == literal->num.u_value) {
			continue;
		}
		size_t matches = 0;
		for (const RzJson *other = actual->children.first; other; other = other->next) {
			const RzJson *index = json_get(other, "register_slot");
			matches += index && index->num.u_value == slot->num.u_value;
		}
		if (matches != 1) {
			continue;
		}
		char left[80], right[80];
		snprintf(left, sizeof(left), ".actual_arguments[%zu].constant_bits", i);
		snprintf(right, sizeof(right), ".candidates[%" PFMT64u "].constant_bits", slot->num.u_value);
		PJ *j = start_finding(page, rec, left, NULL, "derived", "conflict", "constant_bits_differ");
		if (j) {
			argument_location(j, result, row);
			locations(j, row);
			pj_ks(j, "left_path", left);
			pj_ks(j, "right_path", right);
			pj_ks(j, "left_source", "DWARF");
			pj_ks(j, "right_source", "SSA");
			finish_finding(page, j);
		}
	}
}

/** Keep call-site metadata separate from static slot inference and unknown runtime arity. */
static void argument_findings(RzMcpFindings *page, const Record *rec, const RzJson *result) {
	const RzJson *sig = json_get(result, "signature");
	if (sig) {
		const char *reason = json_string(sig, "reason");
		PJ *j = start_finding(page, rec, ".signature", NULL, "observed", reason ? "partial" : "ok", reason);
		if (j) {
			argument_location(j, result, NULL);
			locations(j, sig);
			finish_finding(page, j);
		}
	}
	const RzJson *target = json_get(result, "target");
	const char *source = json_string(result, "target_source");
	PJ *transfer = start_finding(page, rec, target ? ".target" : ".target_source", NULL,
		!target ? "unknown" : is(source, "ssa_constant") ? "inferred"
								 : "derived",
		target ? "ok" : "unresolved", target ? NULL : "target_unresolved");
	if (transfer) {
		argument_location(transfer, result, NULL);
		pj_ks(transfer, "source", source);
		if (target) {
			pj_kn(transfer, "target", target->num.u_value);
		}
		finish_finding(page, transfer);
	}
	const char *state = json_string(result, "argument_evidence");
	const char *reason = json_string(result, "call_site_reason");
	bool available = is(state, "call_site_parameters") || is(state, "partial");
	if (json_get(result, "argument_scan_truncated")->num.u_value) {
		reason = "argument_scan_limit";
	}
	PJ *j = start_finding(page, rec, ".argument_evidence", NULL, available ? "observed" : "unknown",
		available ? is(state, "partial") ? "partial" : "ok" : "unavailable", reason ? reason : !available ? state
														  : NULL);
	if (j) {
		argument_location(j, result, NULL);
		const RzJson *die = json_get(result, "call_site_die_offset");
		if (die) {
			pj_kn(j, "call_site_die_offset", die->num.u_value);
		}
		finish_finding(page, j);
	}
	finish_finding(page, start_finding(page, rec, ".runtime_argument_count", NULL, "unknown", "unresolved", "runtime_not_observed"));
	const char *groups[] = { "actual_arguments", "candidates", "stack_candidates" };
	for (size_t k = 0; k < RZ_ARRAY_SIZE(groups); k++) {
		size_t i = 0;
		for (const RzJson *row = json_get(result, groups[k])->children.first; row; row = row->next, i++) {
			char path[96];
			snprintf(path, sizeof(path), ".%s[%zu]", groups[k], i);
			const char *location_reason = json_string(row, "location_reason");
			const char *value_reason = json_string(row, "value_reason");
			reason = location_reason ? location_reason : value_reason;
			j = start_finding(page, rec, path, NULL, row_basis(rec, row, groups[k], "derived"), reason ? "partial" : "ok", reason);
			if (j) {
				argument_location(j, result, row);
				locations(j, row);
				if (location_reason && value_reason) {
					pj_ks(j, "value_reason", value_reason);
				}
				finish_finding(page, j);
			}
		}
	}
	argument_conflicts(page, rec, result);
	argument_sources(page, rec, result, "candidates");
	argument_sources(page, rec, result, "stack_candidates");
	const char *extra[] = { "clobbered_gprs", "definition_sites", "return_uses" };
	for (size_t k = 0; k < RZ_ARRAY_SIZE(extra); k++) {
		const RzJson *group = json_get(result, extra[k]);
		size_t i = 0;
		for (const RzJson *v = group ? group->children.first : NULL; v; v = v->next, i++) {
			char path[96];
			snprintf(path, sizeof(path), ".%s[%zu]", extra[k], i);
			j = start_finding(page, rec, path, NULL, k ? "inferred" : "derived", "ok", NULL);
			if (!j) {
				continue;
			}
			argument_location(j, result, NULL);
			if (!k) {
				pj_ks(j, "variable", v->str_value);
			} else if (k == 1) {
				pj_kn(j, "definition_site", v->num.u_value);
			} else {
				pj_kn(j, "node_id", json_get(v, "id")->num.u_value);
				pj_ks(j, "kind", json_string(v, "kind"));
				const RzJson *address = json_get(v, "address");
				if (address) {
					pj_kn(j, "use_site", address->num.u_value);
				}
			}
			finish_finding(page, j);
		}
	}
}

/** The loader's name, the substring span and the inferred behavior have distinct bases. */
static void capability_findings(RzMcpFindings *page, const Record *rec, const RzJson *result) {
	size_t i = 0;
	for (const RzJson *row = json_get(result, "capabilities")->children.first; row; row = row->next, i++) {
		char path[64], source[80];
		snprintf(path, sizeof(path), ".capabilities[%zu]", i);
		snprintf(source, sizeof(source), "%s.import_name", path);
		const char *name = json_string(row, "import_name");
		PJ *j = start_finding(page, rec, path, NULL, json_string(row, "basis"), json_string(row, "status"), json_string(row, "reason"));
		if (j) {
			if (name) {
				locations(j, row);
				pj_ks(j, "source_path", source);
			}
			finish_finding(page, j);
		}
		if (!name) {
			continue;
		}
		j = start_finding(page, rec, source, NULL, "observed", "ok", NULL);
		if (j) {
			locations(j, row);
			pj_ks(j, "source", "iij");
			finish_finding(page, j);
		}
		snprintf(path, sizeof(path), ".capabilities[%zu].matched_term", i);
		j = start_finding(page, rec, path, NULL, "derived", "ok", NULL);
		if (j) {
			const char *term = json_string(row, "matched_term");
			const char *match = rz_str_casestr(name, term);
			if (!match) {
				pj_free(j);
				page->failed = true;
				return;
			}
			locations(j, row);
			pj_ks(j, "source_path", source);
			pj_kn(j, "match_offset", match - name);
			pj_kn(j, "match_size", strlen(term));
			pj_ks(j, "match_scope", strlen(name) == strlen(term) ? "whole_name" : "substring");
			finish_finding(page, j);
		}
	}
}

/** Keep every hop tied to its immediate parent, even when the parent leaves the FIFO. */
static void trace_edge_finding(RzMcpFindings *page, const Record *rec, const RzJson *edge, const char *path) {
	PJ *j = start_finding(page, rec, path, NULL, "derived", "ok", NULL);
	if (!j) {
		return;
	}
	pj_ks(j, "source", json_string(edge, "source"));
	pj_ks(j, "space", "analysis");
	const char *keys[] = { "caller", "callee", "site", "target" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(keys); i++) {
		pj_kn(j, keys[i], json_get(edge, keys[i])->num.u_value);
	}
	const char *parent = json_string(edge, "evidence_id");
	if (parent) {
		pj_ks(j, "parent_evidence_id", parent);
		pj_ks(j, "parent_path", json_string(edge, "path"));
	}
	finish_finding(page, j);
}

static void trace_findings(RzMcpFindings *page, const Record *rec, const RzJson *result) {
	const RzJson *nodes = json_get(result, "nodes"), *edges = json_get(result, "edges");
	const RzJson *list = json_get(result, "paths"), *found = json_get(result, "found");
	const RzJson *missing = json_get(json_get(result, "scope"), "uncovered");
	bool partial = json_get(result, "partial")->num.u_value;
	bool exhausted = json_get(result, "index_exhausted")->num.u_value;
	bool truncated = json_get(result, "truncated")->num.u_value;
	ut64 unresolved = json_get(result, "unresolved_refs")->num.u_value;
	const char *reason = exhausted ? "index_step_limit" : truncated ? "traversal_limit"
		: unresolved ? "unresolved_refs" : partial ? "incomplete_evidence" : NULL;
	PJ *j = start_finding(page, rec, ".status", NULL, partial ? "unknown" : "derived", json_string(result, "status"), reason);
	if (j) {
		pj_kn(j, "root", json_get(result, "root")->num.u_value);
		pj_kn(j, "unresolved_refs", unresolved);
		pj_kn(j, "index_steps", json_get(result, "index_steps")->num.u_value);
		pj_kb(j, "truncated", truncated);
		if (found) {
			pj_kb(j, "found", found->num.u_value);
			pj_kn(j, "destination", json_get(result, "destination")->num.u_value);
		}
		finish_finding(page, j);
	}
	char path[96];
	size_t i = 0;
	for (const RzJson *node = nodes->children.first; node; node = node->next, i++) {
		snprintf(path, sizeof(path), ".nodes[%zu]", i);
		j = start_finding(page, rec, path, NULL, "derived", "ok", NULL);
		if (j) {
			pj_kn(j, "function_address", json_get(node, "address")->num.u_value);
			pj_kn(j, "depth", json_get(node, "depth")->num.u_value);
			finish_finding(page, j);
		}
	}
	i = 0;
	for (const RzJson *edge = edges->children.first; edge; edge = edge->next, i++) {
		snprintf(path, sizeof(path), ".edges[%zu]", i);
		trace_edge_finding(page, rec, edge, path);
	}
	i = 0;
	for (const RzJson *row = list ? list->children.first : NULL; row; row = row->next, i++) {
		snprintf(path, sizeof(path), ".paths[%zu]", i);
		j = start_finding(page, rec, path, NULL, "derived", "ok", NULL);
		if (j) {
			pj_kn(j, "hops", row->children.count);
			finish_finding(page, j);
		}
		size_t k = 0;
		for (const RzJson *edge = row->children.first; edge; edge = edge->next, k++) {
			snprintf(path, sizeof(path), ".paths[%zu][%zu]", i, k);
			trace_edge_finding(page, rec, edge, path);
		}
	}
	i = 0;
	for (const RzJson *v = missing ? missing->children.first : NULL; v; v = v->next, i++) {
		snprintf(path, sizeof(path), ".scope.uncovered[%zu]", i);
		j = start_finding(page, rec, path, NULL, "unknown", "unavailable", "outgoing_calls_not_covered");
		if (j) {
			pj_kn(j, "function_address", v->num.u_value);
			finish_finding(page, j);
		}
	}
}

static void record_findings(RzMcpFindings *page, const Record *rec, const RzJson *result, const RzJson *meta) {
	const char *basis = json_string(meta, "basis");
	PJ *j = start_finding(page, rec, "", dossier(rec) ? result : NULL, basis, json_string(meta, "status"), NULL);
	if (j) {
		pj_ks(j, "outcome", json_string(meta, "outcome"));
		const char *limitations = json_string(meta, "limitations_path");
		if (limitations) {
			pj_ks(j, "limitations_path", limitations);
		}
		const RzJson *params = json_get(meta, "parameters");
		const char *address = json_string(params, "address");
		if (address && strlen(address) <= 32) {
			pj_ks(j, "address", address);
			const char *space = json_string(params, "space");
			pj_ks(j, "space", space ? space : "analysis");
		}
		if (rec->parent_count) {
			pj_ka(j, "parent_ids");
			for (size_t i = 0; i < rec->parent_count; i++) {
				pj_s(j, rec->parents[i]);
			}
			pj_end(j);
		}
		finish_finding(page, j);
	}
	if (is(rec->operation, "trace_callers") || is(rec->operation, "trace_callees") || is(rec->operation, "find_call_paths")) {
		trace_findings(page, rec, result);
		return;
	}
	if (is(rec->operation, "procedure_references")) {
		incoming_findings(page, rec, NULL, result, "");
		return;
	}
	if (is(rec->operation, "detect_capabilities")) {
		capability_findings(page, rec, result);
		return;
	}
	if (is(rec->operation, "compare_targets")) {
		ut64 ordinal = json_get(result, "offset")->num.u_value;
		size_t index = 0;
		for (const RzJson *row = json_get(result, "ranges")->children.first; row; row = row->next, index++) {
			char path[48];
			snprintf(path, sizeof(path), ".ranges[%zu]", index);
			j = start_finding(page, rec, path, NULL, "derived", "ok", NULL);
			if (j) {
				const char *kind = json_string(row, "kind");
				pj_ks(j, "space", "file_offset");
				pj_ks(j, "kind", kind);
				pj_kn(j, "ordinal", ordinal + index);
				pj_kb(j, "left_present", !is(kind, "right_only"));
				pj_kb(j, "right_present", !is(kind, "left_only"));
				pj_kn(j, "offset", json_get(row, "offset")->num.u_value);
				pj_kn(j, "size", json_get(row, "size")->num.u_value);
				finish_finding(page, j);
			}
		}
		return;
	}
	if (rz_mcp_flow_tool(rec->operation)) {
		flow_findings(page, rec, result);
		return;
	}
	if (is(rec->operation, "query_debug_types") || is(rec->operation, "query_debug_lines") ||
		is(rec->operation, "inspect_native_data_type")) {
		const char *status = json_string(result, "status");
		const char *reason = json_string(result, "reason");
		const char *sha = json_string(result, "pdb_sha256");
		const char *kind = is(status, "ok") || is(status, "no_match") ? "derived" : "unknown";
		j = start_finding(page, rec, ".status", NULL, kind, status, reason);
		if (j && sha && strlen(sha) == 64) {
			pj_ks(j, "pdb_sha256", sha);
		}
		finish_finding(page, j);
		if (is(rec->operation, "query_debug_lines")) {
			line_findings(page, rec, result);
			return;
		}
		const RzJson *definition = json_get(result, "definition");
		if (definition) {
			finish_finding(page, start_finding(page, rec, ".definition", NULL, "derived", status, reason));
			arrays(page, rec, definition, ".definition", "derived", NULL);
		}
	}
	if (is(rec->operation, "analysis_status") || is(rec->operation, "analysis_coverage")) {
		const char *status = json_string(result, "coverage_status");
		const char *kind = is(status, "ok") ? "derived" : "unknown";
		const char *reason = json_string(result, "reason");
		finish_finding(page, start_finding(page, rec, ".coverage", NULL, kind, status, reason));
		if (is(rec->operation, "analysis_coverage")) {
			ut64 offset = json_get(result, "offset")->num.u_value;
			size_t i = 0;
			for (const RzJson *gap = json_get(result, "uncovered")->children.first; gap; gap = gap->next, i++) {
				char path[64];
				snprintf(path, sizeof(path), ".uncovered[%zu]", i);
				j = start_finding(page, rec, path, NULL, kind, status, reason);
				if (j) {
					pj_kn(j, "gap_index", offset + i);
					pj_ks(j, "space", "analysis");
					pj_kn(j, "start", json_get(gap, "start")->num.u_value);
					pj_kn(j, "end", json_get(gap, "end")->num.u_value);
					pj_kn(j, "size", json_get(gap, "size")->num.u_value);
					finish_finding(page, j);
				}
			}
			return;
		}
		size_t i = 0;
		for (const RzJson *row = json_get(result, "indexes")->children.first; row; row = row->next, i++) {
			char path[48];
			snprintf(path, sizeof(path), ".indexes[%zu]", i);
			j = start_finding(page, rec, path, NULL, json_string(row, "basis"), json_string(row, "status"), json_string(row, "reason"));
			if (j) {
				pj_ks(j, "kind", json_string(row, "kind"));
				pj_ks(j, "source", json_string(row, "source"));
				const RzJson *count = json_get(row, "count");
				if (count) {
					pj_kn(j, "count", count->num.u_value);
				}
				finish_finding(page, j);
			}
		}
		return;
	}
	if (is(rec->operation, "inspect_call_arguments")) {
		argument_findings(page, rec, result);
		return;
	}
	if (is(rec->operation, "read_bytes")) {
		// A contiguous read is one observation, not a million distinct byte claims.
		const RzJson *range = json_get(meta, "source_range");
		j = start_finding(page, rec, ".result", NULL, "observed", "ok", NULL);
		if (j) {
			locations(j, range);
			pj_ks(j, "file_offset", json_string(range, "file_offset"));
			pj_kn(j, "size", json_get(range, "size")->num.u_value);
			finish_finding(page, j);
		}
	} else if (is(rec->operation, "binary_overview")) {
		overview_findings(page, rec, json_get(result, "result"));
	} else if (is(rec->operation, "resolve_jump_table") || is(rec->operation, "inspect_address") ||
		is(rec->operation, "disassemble_range") || is(rec->operation, "inspect_addresses")) {
		bool batch = is(rec->operation, "inspect_addresses");
		const RzJson *body = json_get(result, "result");
		rows(page, rec, batch ? json_get(body, "items") : body, batch ? ".result.items" : ".result", basis, NULL, 17, NULL);
	} else if (is(rec->operation, "resolve_address")) {
		const RzJson *location = json_get(result, "result");
		const RzJson *nav = json_get(location, "navigation");
		const RzJson *value = json_get(nav, "value");
		const char *facets[] = { "symbol", "string", "import", "containing", "previous", "next_function", "incoming", "outgoing" };
		for (size_t i = 0; i < RZ_ARRAY_SIZE(facets); i++) {
			const RzJson *item = json_get(value, facets[i]);
			const char *status = json_string(item, "status");
			char path[96];
			snprintf(path, sizeof(path), ".result.navigation.value.%s", facets[i]);
			j = start_finding(page, rec, path, NULL, is(status, "unavailable") ? "unknown" : "derived",
				status, json_string(item, "reason"));
			if (j) {
				locations(j, location);
				pj_ks(j, "file_offset", json_string(location, "file_offset"));
				pj_ks(j, "source", "navigation");
				finish_finding(page, j);
			}
		}
	} else if (is(rec->operation, "query_inventory") || is(rec->operation, "search_binary") ||
		is(rec->operation, "list_documents") || is(rec->operation, "inspect_dex_class") ||
		is(rec->operation, "inspect_android_app")) {
		paged_findings(page, rec, result);
	} else if (is(rec->operation, "inspect_electron_app")) {
		electron_findings(page, rec, result);
	} else if (is(rec->operation, "query_source_map")) {
		map_findings(page, rec, result);
	} else if (is(rec->operation, "query_document_layout") ||
		(is(rec->operation, "query_cross_document_references") && json_get(json_get(result, "result"), "layout_steps"))) {
		layout_findings(page, rec, result);
	} else if (is(rec->operation, "query_cross_document_references") &&
		!is(json_string(json_get(meta, "parameters"), "reference_kind"), "dependency") &&
		(json_get(json_get(result, "result"), "dex_scanned") || json_get(json_get(result, "result"), "libraries_scanned"))) {
		reference_findings(page, rec, result);
	} else if (is(rec->operation, "query_language_symbols")) {
		symbol_findings(page, rec, result);
	} else if (is(rec->operation, "query_objc_methods")) {
		method_findings(page, rec, result);
	} else if (is(rec->operation, "query_cpp_classes")) {
		cpp_findings(page, rec, result);
	} else if (dossier(rec)) {
		const RzJson *items = json_get(result, "items");
		if (!items) {
			function_findings(page, rec, result, "");
		} else {
			size_t index = 0;
			for (const RzJson *v = items->children.first; v; v = v->next) {
				char prefix[64];
				const RzJson *function = json_get(v, "result");
				snprintf(prefix, sizeof(prefix), ".items[%zu]%s", index++, function ? ".result" : "");
				if (function) {
					function_findings(page, rec, function, prefix);
				} else {
					finish_finding(page, start_finding(page, rec, prefix, NULL, "unknown", "failed", json_string(json_get(v, "error"), "code")));
				}
			}
			const RzJson *interrupted = json_get(json_get(result, "interrupted_item"), "result");
			if (interrupted) {
				function_findings(page, rec, interrupted, ".interrupted_item.result");
			}
		}
	} else if (is(rec->operation, "compare_functions")) {
		const RzJson *pair = json_get(result, "comparison");
		const char *reason = json_string(pair, "reason");
		j = start_finding(page, rec, ".comparison", NULL, reason ? "unknown" : "derived", json_string(pair, "status"), reason);
		if (j) {
			pj_ks(j, "left_path", ".fingerprints.left");
			pj_ks(j, "right_path", ".fingerprints.right");
			finish_finding(page, j);
		}
		function_findings(page, rec, json_get(result, "left"), ".left");
		function_findings(page, rec, json_get(result, "right"), ".right");
	} else if (is(rec->operation, "compare_evidence")) {
		// Unequal values across distinct targets are not necessarily conflicting claims.
		j = start_finding(page, rec, ".equal", NULL, "derived", json_string(meta, "status"), NULL);
		if (j) {
			const char *path = json_string(json_get(meta, "parameters"), "path");
			if (path) {
				pj_ks(j, "comparison_path", path);
			}
			pj_kb(j, "equal", json_get(result, "equal")->num.u_value);
			pj_ks(j, "left_path", ".left");
			pj_ks(j, "right_path", ".right");
			pj_ks(j, "left_evidence_id", rec->parents[0]);
			pj_ks(j, "right_evidence_id", rec->parents[1]);
			finish_finding(page, j);
		}
		const RzJson *selected = json_get(result, "byte_selection");
		if (selected) {
			j = start_finding(page, rec, ".byte_selection", NULL, "derived",
				json_get(result, "equal")->num.u_value ? "equal" : "different", NULL);
			if (j) {
				pj_ks(j, "space", "file_offset");
				pj_ks(j, "left_evidence_id", rec->parents[0]);
				pj_ks(j, "right_evidence_id", rec->parents[1]);
				pj_kn(j, "index", json_get(selected, "index")->num.u_value);
				pj_kn(j, "left_file_offset", json_get(json_get(selected, "left"), "file_offset")->num.u_value);
				pj_kn(j, "right_file_offset", json_get(json_get(selected, "right"), "file_offset")->num.u_value);
				finish_finding(page, j);
			}
		}
		const RzJson *span = json_get(result, "byte_comparison");
		if (span) {
			const RzJson *index = json_get(span, "first_difference");
			j = start_finding(page, rec, ".byte_comparison", NULL, "derived", index ? "different" : "equal", NULL);
			if (j) {
				pj_ks(j, "space", "file_offset");
				pj_ks(j, "left_evidence_id", rec->parents[0]);
				pj_ks(j, "right_evidence_id", rec->parents[1]);
				pj_kn(j, "differing_bytes", json_get(span, "differing_bytes")->num.u_value);
				if (index) {
					pj_kn(j, "first_difference", index->num.u_value);
					const RzJson *left = json_get(span, "left");
					const RzJson *right = json_get(span, "right");
					if (left) {
						pj_kn(j, "left_file_offset", json_get(left, "file_offset")->num.u_value);
					}
					if (right) {
						pj_kn(j, "right_file_offset", json_get(right, "file_offset")->num.u_value);
					}
				}
				finish_finding(page, j);
			}
		}
		const RzJson *decoded = json_get(result, "decoder_comparison");
		if (decoded) {
			const RzJson *items = json_get(decoded, "items");
			size_t index = 0;
			for (const RzJson *row = items ? items->children.first : NULL; row; row = row->next) {
				char key[96];
				snprintf(key, sizeof(key), ".decoder_comparison.items[%zu]", index++);
				j = start_finding(page, rec, key, NULL, "derived", json_string(row, "status"), json_string(row, "reason"));
				if (j) {
					char path[112];
					snprintf(path, sizeof(path), "%s.left", key);
					pj_ks(j, "left_path", path);
					snprintf(path, sizeof(path), "%s.right", key);
					pj_ks(j, "right_path", path);
					pj_ks(j, "left_source", json_string(json_get(row, "left"), "source"));
					pj_ks(j, "right_source", json_string(json_get(row, "right"), "source"));
					locations(j, row);
					finish_finding(page, j);
				}
			}
		}
		const RzJson *pair = json_get(result, "declaration_comparison");
		if (pair) {
			j = start_finding(page, rec, ".declaration_comparison", NULL, "derived",
				json_string(pair, "status"), json_string(pair, "reason"));
			if (j) {
				pj_ks(j, "left_path", ".declaration_comparison.left");
				pj_ks(j, "right_path", ".declaration_comparison.right");
				pj_ks(j, "left_source", json_string(json_get(pair, "left"), "source"));
				pj_ks(j, "right_source", json_string(json_get(pair, "right"), "source"));
				finish_finding(page, j);
			}
		}
	} else {
		const RzJson *inner = json_get(result, "result");
		if (inner && inner->type == RZ_JSON_OBJECT) {
			arrays(page, rec, inner, ".result", basis, NULL);
			const char *status = json_string(inner, "status");
			if (status) {
				const char *kind = row_basis(rec, inner, "result", basis);
				finish_finding(page, start_finding(page, rec, ".result", NULL, kind, status, json_string(inner, "reason")));
			}
		}
		arrays(page, rec, result, "", basis, NULL);
	}
}

/** Point at the original immutable values instead of copying claims into an untraceable summary. */
RZ_IPI bool rz_mcp_findings(RzMcpFindings *page, const Record *rec) {
	char *copy = rz_str_dup(rec->metadata);
	bool span = is(rec->operation, "read_bytes");
	char *data = span ? NULL : rz_str_dup(rec->data);
	RzJson *meta = copy ? rz_json_parse(copy) : NULL;
	RzJson *result = data ? rz_json_parse(data) : NULL;
	bool ok = meta && (span ? json_get(json_get(meta, "source_range"), "size") : result);
	if (ok) {
		record_findings(page, rec, result, meta);
	}
	rz_json_free(result);
	rz_json_free(meta);
	free(copy);
	free(data);
	return ok && !page->failed;
}
