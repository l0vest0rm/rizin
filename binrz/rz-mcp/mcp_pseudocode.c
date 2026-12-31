// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"
#include <rz_type.h>

#define MAX_ANNOTATIONS 65536
#define MAX_LINES       65536
#define MAX_LINKS       16384

typedef struct {
	ut64 line;
	ut64 address;
} Link;

static int by_key(const void *left, const void *right, void *user) {
	const Link *a = left, *b = right;
	if (a->line != b->line) {
		return a->line < b->line ? -1 : 1;
	}
	return (a->address > b->address) - (a->address < b->address);
}

static void emit_links(PJ *j, RzVector *links, bool reverse) {
	Link *item;
	if (reverse) {
		rz_vector_foreach (links, item) {
			ut64 line = item->line;
			item->line = item->address;
			item->address = line;
		}
	}
	rz_vector_sort(links, by_key, false, NULL);
	pj_ka(j, reverse ? "address_to_lines" : "line_to_addresses");
	Link *prev = NULL;
	rz_vector_foreach (links, item) {
		if (!prev || prev->line != item->line) {
			if (prev) {
				pj_end(j);
				pj_end(j);
			}
			pj_o(j);
			pj_kn(j, reverse ? "address" : "line", item->line);
			pj_ka(j, reverse ? "lines" : "addresses");
		} else if (prev->address == item->address) {
			continue;
		}
		pj_n(j, item->address);
		prev = item;
	}
	if (prev) {
		pj_end(j);
		pj_end(j);
	}
	pj_end(j);
}

static size_t line_number(const RzVector *starts, size_t pos) {
	size_t lo = 0, hi = rz_vector_len(starts);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (*(size_t *)rz_vector_index_ptr(starts, mid) <= pos) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	return lo;
}

static ut64 number(const RzJson *annotation, const char *key) {
	const RzJson *v = json_get(annotation, key);
	return v && v->type == RZ_JSON_INTEGER && v->num.dbl_value >= 0 ? v->num.u_value : UT64_MAX;
}

// A datatype highlight immediately preceding a typed declaration is evidence;
// an arbitrary token in a comment, cast, call or unannotated line is not.
static bool declaration_type(const char *code, size_t start, size_t end, size_t name, char type[257]) {
	if (start >= end || end >= name || name - start > 256) {
		return false;
	}
	for (size_t i = end; i < name; i++) {
		if (code[i] != ' ' && code[i] != '\t' && code[i] != '*') {
			return false;
		}
	}
	while (name > end && IS_WHITESPACE(code[name - 1])) {
		name--;
	}
	memcpy(type, code + start, name - start);
	type[name - start] = 0;
	return true;
}

static void return_types(PJ *j, RzAnalysisFunction *f, const char *provider) {
	RzTypeDB *db = rz_analysis_get_type_db(f->analysis);
	const RzType *ret = f->ret_type ? f->ret_type : rz_type_func_ret(db, f->name);
	char *type = ret ? rz_type_as_string(db, ret) : NULL;
	// The type printer uses unknown_t when the identifier is absent from the DB.
	if (type && !strcmp(type, "unknown_t") && !rz_type_db_get_base_type(db, "unknown_t")) {
		RZ_FREE(type);
	}
	if (*provider) {
		pj_ks(j, "provider_return_type", provider);
	}
	if (type) {
		pj_ks(j, "return_type", type);
		pj_ks(j, "return_type_source", f->ret_type ? "analysis" : "type_db");
		if (*provider) {
			pj_kb(j, "return_type_spelling_differs", strcmp(type, provider) != 0);
		}
		free(type);
	} else if (*provider) {
		pj_ks(j, "return_type", provider);
		pj_ks(j, "return_type_source", "provider_annotation");
	} else {
		pj_knull(j, "return_type");
		pj_ks(j, "return_type_source", "unknown");
	}
}

/** Map half-open provider byte spans to one-based lines. Never manufacture instruction offsets. */
static bool map_code(PJ *j, ut64 entry, const RzJson *value, char provider_return[257]) {
	const char *code = json_string(value, "code");
	const RzJson *annotations = json_get(value, "annotations");
	const char *body = strchr(code, '{');
	size_t datatype_start = 0, datatype_end = 0;
	RzVector starts, links;
	rz_vector_init(&starts, sizeof(size_t), NULL, NULL);
	rz_vector_init(&links, sizeof(Link), NULL, NULL);
	size_t size = strlen(code), invalid = 0;
	bool truncated = false;
	for (size_t i = 0; i < size; i++) {
		if ((!i || code[i - 1] == '\n') &&
			(rz_vector_len(&starts) == MAX_LINES || !rz_vector_push(&starts, &i))) {
			truncated = true;
			break;
		}
	}
	pj_ka(j, "variables");
	size_t variables = 0, scanned = 0;
	if (annotations && annotations->type != RZ_JSON_ARRAY) {
		invalid++;
	}
	const RzJson *a = annotations && annotations->type == RZ_JSON_ARRAY ? annotations->children.first : NULL;
	for (; a && !truncated; a = a->next) {
		if (++scanned > MAX_ANNOTATIONS) {
			truncated = true;
			break;
		}
		const char *kind = json_string(a, "type");
		ut64 start = number(a, "start"), end = number(a, "end");
		if (!kind || !*kind || start >= end || end > size ||
			((ut8)code[start] & 0xc0) == 0x80 || ((ut8)code[end] & 0xc0) == 0x80) {
			invalid++;
			continue;
		}
		const char *highlight = json_string(a, "syntax_highlight");
		if (!strcmp(kind, "syntax_highlight") && highlight && !strcmp(highlight, "datatype")) {
			datatype_start = start;
			datatype_end = end;
		} else if (!strcmp(kind, "function_name") && !*provider_return && number(a, "offset") == entry) {
			const char *name = json_string(a, "name");
			if (name && strlen(name) == end - start && !memcmp(name, code + start, end - start) &&
				code[end] == '(' && body && code + end < body) {
				declaration_type(code, datatype_start, datatype_end, start, provider_return);
			}
		} else if (!strcmp(kind, "offset")) {
			ut64 address = number(a, "offset");
			if (address == UT64_MAX) {
				invalid++;
				continue;
			}
			size_t last = line_number(&starts, end - 1);
			for (size_t line = line_number(&starts, start); line <= last; line++) {
				Link link = { line, address };
				if (rz_vector_len(&links) == MAX_LINKS || !rz_vector_push(&links, &link)) {
					truncated = true;
					break;
				}
			}
		} else if (!strcmp(kind, "local_variable") || !strcmp(kind, "function_parameter")) {
			const char *name = json_string(a, "name");
			if (!name || !*name) {
				invalid++;
				continue;
			}
			if (++variables > 1024 || strlen(name) > 256) {
				truncated = true;
				break;
			}
			pj_o(j);
			pj_ks(j, "name", name);
			pj_ks(j, "kind", kind);
			char type[257];
			if (strlen(name) == end - start && !memcmp(name, code + start, end - start) &&
				declaration_type(code, datatype_start, datatype_end, start, type)) {
				pj_ks(j, "type", type);
				pj_ks(j, "type_source", "provider_annotation");
			}
			pj_kn(j, "line", line_number(&starts, start));
			pj_kn(j, "start", start);
			pj_kn(j, "end", end);
			pj_end(j);
		}
	}
	pj_end(j);
	emit_links(j, &links, false);
	emit_links(j, &links, true);
	pj_kn(j, "invalid_annotations", invalid);
	pj_ks(j, "mapping_status", truncated ? "truncated" : invalid ? "partial"
			: rz_vector_len(&links)                      ? "ok"
								     : "unavailable");
	bool complete = !truncated && !invalid && rz_vector_len(&links);
	rz_vector_fini(&links);
	rz_vector_fini(&starts);
	return complete;
}

/** Preserve usable code even when the annotation map is incomplete. */
RZ_IPI bool rz_mcp_pseudocode(PJ *j, RzAnalysisFunction *f, const RzJson *value) {
	char provider[257] = { 0 };
	bool complete = map_code(j, f->addr, value, provider);
	return_types(j, f, provider);
	return complete;
}

static bool valid_return(const RzJson *facet, const char *provider) {
	const char *source = json_string(facet, "return_type_source");
	const char *type = json_string(facet, "return_type");
	const char *reported = json_string(facet, "provider_return_type");
	const RzJson *diff = json_get(facet, "return_type_spelling_differs");
	if (!source || (*provider ? !reported || strcmp(reported, provider) : json_get(facet, "provider_return_type") != NULL)) {
		return false;
	}
	if (!strcmp(source, "unknown")) {
		const RzJson *ret = json_get(facet, "return_type");
		return !reported && !diff && ret && ret->type == RZ_JSON_NULL;
	}
	if (!type || !*type || !rz_str_is_utf8(type)) {
		return false;
	}
	if (!strcmp(source, "provider_annotation")) {
		return reported && !strcmp(type, reported) && !diff;
	}
	return (!strcmp(source, "analysis") || !strcmp(source, "type_db")) &&
		(!reported ? !diff : diff && diff->type == RZ_JSON_BOOLEAN && diff->num.u_value == (strcmp(type, reported) != 0));
}

/** Replay the bounded annotation transform in the supervisor, without a core or plugin. */
RZ_IPI bool rz_mcp_valid_pseudocode(const RzJson *facet, ut64 entry, bool *partial) {
	const RzJson *value = json_get(facet, "value");
	const char *code = json_string(value, "code");
	if (!code || !*code || !rz_str_is_utf8(code) ||
		facet->children.count != 10 + !!json_get(facet, "provider_return_type") + !!json_get(facet, "return_type_spelling_differs")) {
		return false;
	}
	PJ *expected = pj_new_limited(RESULT_MAX), *actual = pj_new_limited(RESULT_MAX);
	bool valid = false;
	if (expected && actual) {
		char provider[257] = { 0 };
		pj_o(expected);
		*partial |= !map_code(expected, entry, value, provider);
		pj_end(expected);
		pj_o(actual);
		const char *keys[] = { "variables", "line_to_addresses", "address_to_lines", "invalid_annotations", "mapping_status" };
		for (size_t i = 0; i < RZ_ARRAY_SIZE(keys); i++) {
			const RzJson *v = json_get(facet, keys[i]);
			if (v) {
				rz_json_to_pj(v, actual, true);
			}
		}
		pj_end(actual);
		valid = pj_string(expected) && pj_string(actual) &&
			!strcmp(pj_string(expected), pj_string(actual)) && valid_return(facet, provider);
	}
	pj_free(expected);
	pj_free(actual);
	return valid;
}
