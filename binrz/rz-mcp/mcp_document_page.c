// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_layout.h"

/** Parse only canonical IDs from the current analysis. ENTRY_MAX is never a valid index. */
RZ_IPI size_t rz_mcp_document_index(const char *key, const char *analysis_id) {
	size_t prefix = strlen(analysis_id);
	if (!key || strncmp(key, analysis_id, prefix) || strncmp(key + prefix, ":document:", 10)) {
		return ENTRY_MAX;
	}
	const char *digits = key + prefix + 10;
	size_t index = 0;
	if (!*digits || (*digits == '0' && digits[1])) {
		return ENTRY_MAX;
	}
	for (; *digits; digits++) {
		if (*digits < '0' || *digits > '9' || (index = index * 10 + *digits - '0') >= ENTRY_MAX) {
			return ENTRY_MAX;
		}
	}
	return index;
}

typedef struct {
	const char *analysis_id;
	const RzJson *fields;
	ut64 count, size;
	bool zip, asar;
} PageSource;

static ut64 number(const RzJson *obj, const char *key, ut64 fallback) {
	const RzJson *v = json_get(obj, key);
	return !v ? fallback : v->type == RZ_JSON_INTEGER ? v->num.u_value
							  : UT64_MAX;
}

static bool equal(const RzJson *obj, const char *key, const char *value) {
	const char *actual = json_string(obj, key);
	return actual && !strcmp(actual, value);
}

static bool selected(const PageSource *source, const char *key) {
	if (!source->fields) {
		return true;
	}
	for (const RzJson *field = source->fields->children.first; field; field = field->next) {
		if (!strcmp(field->str_value, key)) {
			return true;
		}
	}
	return false;
}

typedef struct {
	const char *key;
	RzJsonType type;
	bool optional;
} Column;

/** Check only the requested projection, but never allow a different record shape. */
static bool columns(const PageSource *source, const RzJson *row, const Column *schema) {
	if (!row || row->type != RZ_JSON_OBJECT) {
		return false;
	}
	size_t found = 0;
	for (const Column *col = schema; col->key; col++) {
		if (!selected(source, col->key)) {
			continue;
		}
		const RzJson *value = json_get(row, col->key);
		if (!value && col->optional) {
			continue;
		}
		if (!value || value->type != col->type || (col->type == RZ_JSON_STRING && (!*value->str_value || strlen(value->str_value) > LABEL_MAX))) {
			return false;
		}
		found++;
	}
	return found == row->children.count;
}

static bool directory_row(const PageSource *source, const RzJson *row, const char *filter, ut64 *minimum) {
	const Column schema[] = {
		{ "document_id", RZ_JSON_STRING, false },
		{ "document", RZ_JSON_STRING, false },
		{ "size", RZ_JSON_INTEGER, false },
		{ "kind", RZ_JSON_STRING, false },
		{ "parent_status", RZ_JSON_STRING, false },
		{ "parent_id", RZ_JSON_STRING, true },
		{ "parent_path", RZ_JSON_STRING, true },
		{ "file_offset", RZ_JSON_INTEGER, true },
		{ "encrypted", RZ_JSON_BOOLEAN, !source->zip },
		{ NULL }
	};
	if (!columns(source, row, schema)) {
		return false;
	}
	const char *key = json_string(row, "document_id");
	const char *name = json_string(row, "document");
	const char *parent = json_string(row, "parent_id");
	const char *path = json_string(row, "parent_path");
	const char *status = json_string(row, "parent_status");
	const char *kind = json_string(row, "kind");
	size_t index = rz_mcp_document_index(key, source->analysis_id);
	if (key) {
		if (index >= source->count || index < *minimum || (!filter && index != *minimum)) {
			return false;
		}
		*minimum = index + 1;
	}
	if ((name && filter && !strstr(name, filter)) ||
		(!source->zip && (path || json_get(row, "encrypted"))) ||
		(!source->asar && json_get(row, "file_offset"))) {
		return false;
	}
	if (kind && strcmp(kind, "file") && strcmp(kind, "directory") &&
		(!source->asar || (strcmp(kind, "link") && strcmp(kind, "unpacked")))) {
		return false;
	}
	if (status) {
		bool indexed = !strcmp(status, "indexed");
		bool root = !strcmp(status, "root");
		if ((!root && !indexed && (!source->zip || (strcmp(status, "implicit") && strcmp(status, "ambiguous")))) ||
			(selected(source, "parent_id") && indexed != (parent != NULL)) ||
			(source->zip && selected(source, "parent_path") && root == (path != NULL))) {
			return false;
		}
	}
	if (parent) {
		size_t owner = rz_mcp_document_index(parent, source->analysis_id);
		if (owner >= source->count || owner == index || (source->asar && owner > index)) {
			return false;
		}
	}
	if (source->zip && name) {
		size_t n = strlen(name);
		bool directory = name[n - 1] == '/';
		n -= directory;
		while (n && name[n - 1] != '/') {
			n--;
		}
		if ((kind && strcmp(kind, directory ? "directory" : "file")) ||
			(status && ((n == 0) != !strcmp(status, "root"))) ||
			(selected(source, "parent_path") && (n ? !path || strlen(path) != n || strncmp(name, path, n) : path != NULL))) {
			return false;
		}
	}
	return source->zip || source->asar || ((!kind || !strcmp(kind, "file")) && (!status || !strcmp(status, "root")));
}

static bool declaration_row(const PageSource *source, const RzJson *row, const RzJson *args, const char *query) {
	const char *method = json_string(args, "method");
	const char *field = json_string(args, "field");
	const char *prototype = json_string(args, "prototype");
	const Column member[] = {
		{ "class", RZ_JSON_STRING, false },
		{ "offset", RZ_JSON_INTEGER, false },
		{ "index", RZ_JSON_INTEGER, false },
		{ "access_flags", RZ_JSON_INTEGER, false },
		{ method ? "method" : "field", RZ_JSON_STRING, false },
		{ method ? "prototype" : "field_type", RZ_JSON_STRING, false },
		{ "code_offset", RZ_JSON_INTEGER, true },
		{ NULL }
	};
	static const Column klass[] = {
		{ "class", RZ_JSON_STRING, false },
		{ "offset", RZ_JSON_INTEGER, false },
		{ "methods", RZ_JSON_INTEGER, false },
		{ "fields", RZ_JSON_INTEGER, false },
		{ NULL }
	};
	if (!columns(source, row, method || field ? member : klass)) {
		return false;
	}
	const char *descriptor = json_string(row, "class");
	ut64 offset = number(row, "offset", MCP_DEX_HEADER_SIZE);
	ut64 width = method ? 3 : field ? 2
					: 32;
	if ((descriptor && strcmp(query, "*") && !strstr(descriptor, query)) ||
		(json_get(row, "offset") && (offset < MCP_DEX_HEADER_SIZE || offset > source->size - width)) ||
		(json_get(row, "code_offset") && (!method || number(row, "code_offset", 0) < MCP_DEX_HEADER_SIZE || number(row, "code_offset", 0) >= source->size))) {
		return false;
	}
	return (!method || !selected(source, "method") || equal(row, "method", method)) &&
		(!field || !selected(source, "field") || equal(row, "field", field)) &&
		(!prototype || !selected(source, "prototype") || equal(row, "prototype", prototype)) &&
		number(row, "access_flags", 0) <= UT32_MAX && number(row, "index", 0) < source->size / 8 &&
		number(row, "methods", 0) <= source->size / 3 && number(row, "fields", 0) <= source->size / 2;
}

/** A duplicate root is ambiguous even if one member happens to be on this page. */
static bool valid_manifest(const PageSource *source, const RzJson *manifest, ut64 count, bool partial) {
	if (!manifest || manifest->type != RZ_JSON_OBJECT || !count) {
		return false;
	}
	if (count > 1) {
		return partial && manifest->children.count == 2 && equal(manifest, "status", "ambiguous") &&
			equal(manifest, "reason", "duplicate_manifest");
	}
	const RzJson *encrypted = json_get(manifest, "encrypted");
	ut64 size = number(manifest, "size", UT64_MAX);
	if (rz_mcp_document_index(json_string(manifest, "document_id"), source->analysis_id) >= source->count ||
		size == UT64_MAX || !encrypted || encrypted->type != RZ_JSON_BOOLEAN) {
		return false;
	}
	if (!partial) {
		const char *package = json_string(manifest, "package");
		ut64 offset = number(manifest, "attribute_offset", UT64_MAX);
		return manifest->children.count == 6 && equal(manifest, "status", "ok") && !encrypted->num.u_value &&
			size >= 20 && size <= MCP_MANIFEST_BYTES && offset >= 44 && offset <= size - 20 &&
			package && *package && strlen(package) <= LABEL_MAX;
	}
	if (manifest->children.count != 5 || !equal(manifest, "status", "unavailable")) {
		return false;
	}
	if (encrypted->num.u_value) {
		return equal(manifest, "reason", "manifest_encrypted");
	}
	if (size > MCP_MANIFEST_BYTES) {
		return equal(manifest, "reason", "manifest_too_large");
	}
	return equal(manifest, "reason", "manifest_read_failed") ||
		equal(manifest, "reason", "binary_manifest_package_unavailable");
}

static bool android_page(const PageSource *source, const RzJson *page, const RzJson *items, bool partial) {
	const RzJson *manifest = json_get(page, "manifest");
	ut64 count = number(page, "manifest_count", UT64_MAX);
	ut64 total = number(page, "total", 0);
	ut64 minimum = number(page, "offset", 0);
	if (!source->zip || count > total || !json_string(page, "scope") ||
		!valid_manifest(source, manifest, count, partial)) {
		return false;
	}
	size_t seen = 0;
	const char *root = json_string(manifest, "document_id");
	for (const RzJson *row = items->children.first; row; row = row->next) {
		const char *key = json_string(row, "document_id");
		size_t index = rz_mcp_document_index(key, source->analysis_id);
		const char *name = json_string(row, "document");
		const char *role = rz_mcp_android_role(name);
		const RzJson *encrypted = json_get(row, "encrypted");
		ut64 size = number(row, "size", UT64_MAX);
		if (!role || !equal(row, "role", role) || strlen(name) > LABEL_MAX || index < minimum ||
			index >= source->count || size == UT64_MAX || !encrypted || encrypted->type != RZ_JSON_BOOLEAN) {
			return false;
		}
		minimum = index + 1;
		if (strcmp(role, "manifest")) {
			if (row->children.count != 5 || (root && !strcmp(key, root))) {
				return false;
			}
			continue;
		}
		seen++;
		const char *field = partial ? "reason" : "package";
		if (row->children.count != 6 || !equal(row, field, json_string(manifest, field)) ||
			(root && (strcmp(key, root) || size != number(manifest, "size", 0) || encrypted->num.u_value != json_get(manifest, "encrypted")->num.u_value))) {
			return false;
		}
	}
	return seen <= count && count - seen <= total - items->children.count;
}

/** Validate the member identity and the range actually backed by the archive. */
static bool asar_member(const PageSource *source, const RzJson *row, size_t extra) {
	const char *name = json_string(row, "document");
	const char *key = json_string(row, "document_id");
	if (equal(row, "status", "missing") || equal(row, "status", "ambiguous")) {
		return row->children.count == extra + 1;
	}
	ut64 size = number(row, "size", UT64_MAX);
	if (!name || !*name || strlen(name) > LABEL_MAX || size > ST64_MAX ||
		rz_mcp_document_index(key, source->analysis_id) >= source->count) {
		return false;
	}
	if (equal(row, "status", "embedded")) {
		ut64 start = number(row, "file_offset", UT64_MAX);
		return row->children.count == extra + 5 && start >= 16 && start <= source->size &&
			size <= source->size - start;
	}
	return row->children.count == extra + 4 && (equal(row, "status", "unpacked") || (!size && (equal(row, "status", "link") || equal(row, "status", "directory"))));
}

static bool dependency_row(const PageSource *source, const RzJson *row) {
	if (!equal(row, "group", "dependencies") && !equal(row, "group", "optionalDependencies")) {
		return false;
	}
	if (equal(row, "status", "invalid_declaration")) {
		return row->children.count == 2;
	}
	const char *name = json_string(row, "name");
	const char *requested = json_string(row, "requested");
	if (!name || !*name || strlen(name) > LABEL_MAX || !requested || strlen(requested) > LABEL_MAX ||
		!asar_member(source, row, 3)) {
		return false;
	}
	const char *document = json_string(row, "document");
	char path[LABEL_MAX + 32];
	snprintf(path, sizeof(path), "node_modules/%s/package.json", name);
	return !document || !strcmp(document, path);
}

/** The overall availability count includes declarations outside this page. */
static bool asar_rows(const PageSource *source, const RzJson *args, const RzJson *result,
	bool deps, size_t bytes, bool *incomplete) {
	const RzJson *page = deps ? json_get(result, "dependency_page") : result;
	const RzJson *rows = json_get(result, deps ? "dependencies" : "native_modules");
	const RzJson *next = json_get(page, "next_offset");
	ut64 offset = number(args, deps ? "dependency_offset" : "offset", 0);
	ut64 limit = number(args, deps ? "dependency_limit" : "limit", 20);
	ut64 total = number(page, "total", UT64_MAX);
	ut64 missing = number(page, "unavailable", UT64_MAX);
	ut64 invalid = deps ? number(page, "invalid_groups", UT64_MAX) : 0;
	if (!rows || rows->type != RZ_JSON_ARRAY || !next || invalid > 2 || missing > total ||
		total > (deps ? 262144 : source->count) || number(page, "offset", UT64_MAX) != offset ||
		number(page, "limit", UT64_MAX) != limit) {
		return false;
	}
	ut64 shown = rows->children.count;
	ut64 expected = offset < total ? RZ_MIN(limit, total - offset) : 0;
	bool short_page = shown < expected;
	if (shown > expected || (deps && page->children.count != (size_t)(7 + short_page)) ||
		(short_page && (!shown || bytes <= MCP_ASAR_PAGE_BYTES - MCP_DOCUMENT_RESERVE || !equal(page, "reason", "page_byte_limit"))) || (!short_page && json_get(page, "reason"))) {
		return false;
	}
	if (offset + shown < total ? next->type != RZ_JSON_INTEGER || next->num.u_value != offset + shown : next->type != RZ_JSON_NULL) {
		return false;
	}
	ut64 minimum = offset;
	size_t absent = 0;
	for (const RzJson *row = rows->children.first; row; row = row->next) {
		absent += !equal(row, "status", "embedded");
		if (deps) {
			if (!dependency_row(source, row)) {
				return false;
			}
		} else {
			size_t index = rz_mcp_document_index(json_string(row, "document_id"), source->analysis_id);
			const char *name = json_string(row, "document");
			if (!name || !rz_str_endswith_icase(name, ".node") || index < minimum ||
				equal(row, "status", "directory") || !asar_member(source, row, 0)) {
				return false;
			}
			minimum = index + 1;
		}
	}
	*incomplete = missing || invalid;
	return absent <= missing && missing - absent <= total - shown &&
		equal(page, deps ? "status" : "native_status", *incomplete ? "partial" : total ? "ok"
											       : "no_match");
}

static int compare_member_ids(const void *left, const void *right) {
	const RzJson *a = *(const RzJson *const *)left;
	const RzJson *b = *(const RzJson *const *)right;
	return strcmp(json_string(a, "document_id"), json_string(b, "document_id"));
}

/** A repeated handle (e.g. a native entry point) must identify the same backing bytes. */
static bool consistent_members(const RzJson *page) {
	const RzJson *refs[2 + 2 * MCP_DOCUMENT_PAGE];
	size_t count = 0;
	const char *keys[] = { "manifest", "entry", "dependencies", "native_modules" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(keys); i++) {
		const RzJson *value = json_get(page, keys[i]);
		if (!value) {
			continue;
		}
		bool list = i >= 2;
		for (const RzJson *row = list ? value->children.first : value; row; row = list ? row->next : NULL) {
			if (json_string(row, "document_id")) {
				if (count >= RZ_ARRAY_SIZE(refs)) {
					return false;
				}
				refs[count++] = row;
			}
		}
	}
	qsort(refs, count, sizeof(*refs), compare_member_ids);
	for (size_t i = 1; i < count; i++) {
		const RzJson *a = refs[i - 1], *b = refs[i];
		if (!compare_member_ids(refs + i - 1, refs + i) &&
			(!equal(a, "document", json_string(b, "document")) || !equal(a, "status", json_string(b, "status")) ||
				number(a, "size", 0) != number(b, "size", 0) ||
				number(a, "file_offset", 0) != number(b, "file_offset", 0))) {
			return false;
		}
	}
	return true;
}

static bool electron_page(const PageSource *source, const RzJson *args, const RzJson *page, bool partial, size_t bytes) {
	const RzJson *manifest = json_get(page, "manifest");
	const char *reason = json_string(manifest, "reason");
	bool native_partial = false;
	if (!json_string(page, "scope") || !equal(page, "status", partial ? "partial" : "ok") ||
		!asar_member(source, manifest, reason != NULL) ||
		(json_get(manifest, "document") && !equal(manifest, "document", "package.json")) ||
		!asar_rows(source, args, page, false, bytes, &native_partial)) {
		return false;
	}
	bool embedded = equal(manifest, "status", "embedded");
	if (embedded && number(manifest, "size", 0) > MCP_ASAR_MANIFEST) {
		if (!reason || strcmp(reason, "manifest_too_large")) {
			return false;
		}
	} else if (reason && (!embedded || (strcmp(reason, "invalid_manifest") && strcmp(reason, "manifest_read_failed") && strcmp(reason, "manifest_budget_exceeded") && strcmp(reason, "ambiguous_manifest")))) {
		return false;
	}
	bool parsed = embedded && !reason;
	if (page->children.count != (size_t)(10 + (parsed ? 4 : 0) + (json_get(page, "reason") != NULL))) {
		return false;
	}
	if (!parsed) {
		return partial && consistent_members(page);
	}
	const RzJson *entry = json_get(page, "entry");
	const RzJson *complete = json_get(page, "dependencies_complete");
	bool dep_partial = false;
	if (!complete || complete->type != RZ_JSON_BOOLEAN || !asar_rows(source, args, page, true, bytes, &dep_partial) ||
		!!complete->num.u_value == dep_partial) {
		return false;
	}
	if (equal(entry, "status", "invalid_main")) {
		return partial && entry->children.count == 2 && equal(entry, "source", "declared") && consistent_members(page);
	}
	const char *requested = json_string(entry, "requested");
	const char *name = json_string(entry, "document");
	bool origin = equal(entry, "source", "declared") ||
		(equal(entry, "source", "default") && equal(entry, "requested", "index.js"));
	return origin && requested && *requested && strlen(requested) <= LABEL_MAX && asar_member(source, entry, 2) &&
		(!name || rz_mcp_asar_entry_matches(requested, name)) &&
		partial == (native_partial || dep_partial || !equal(entry, "status", "embedded")) && consistent_members(page);
}

static bool bounded_label(const RzJson *row, const char *key) {
	const char *value = json_string(row, key);
	return value && strlen(value) <= LABEL_MAX;
}

/** External links and unsupported formats must not supply a fabricated empty table. */
static bool map_result(const PageSource *source, const RzJson *args, const RzJson *payload,
	const RzJson *page, bool partial, size_t *extra) {
	bool bundle = equal(args, "input_kind", "bundle");
	bool directive = bundle && !equal(page, "reason", "no_terminal_map_directive");
	ut64 offset = number(page, "url_offset", UT64_MAX);
	if (!equal(page, "input_kind", bundle ? "bundle" : "map") ||
		(!bundle && source->size > MCP_MAP_BYTES) ||
		(directive ? offset >= source->size : json_get(page, "url_offset") != NULL)) {
		return false;
	}
	*extra = 1 + directive;
	const char *metadata[] = { "file", "sourceRoot" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(metadata); i++) {
		if (json_get(page, metadata[i])) {
			if (!bounded_label(page, metadata[i])) {
				return false;
			}
			(*extra)++;
		}
	}
	if (partial && equal(page, "status", "external")) {
		const char *url = json_string(page, "map_url");
		if (!directive || !url || !*url || !strncmp(url, "data:", 5) || strlen(url) > LABEL_MAX ||
			strlen(url) > source->size - offset || !equal(page, "reason", "select_map_document") ||
			page->children.count != 5) {
			return false;
		}
		if (!json_get(payload, "map_document_id")) {
			return true;
		}
		char sibling[LABEL_MAX + 1];
		const char *link = json_string(payload, "map_document_id");
		return (source->zip || source->asar) && rz_mcp_document_index(link, source->analysis_id) < source->count &&
			!equal(payload, "document_id", link) &&
			rz_mcp_map_sibling_name(sibling, json_string(payload, "document"), url);
	}
	if (json_get(payload, "map_document_id")) {
		return false;
	}
	if (partial) {
		return page->children.count == *extra + 2 && equal(page, "status", "unsupported") &&
			((bundle && (equal(page, "reason", "no_terminal_map_directive") || equal(page, "reason", "inline_encoding"))) ||
				equal(page, "reason", "external_section") || equal(page, "reason", "map_version") ||
				equal(page, "reason", "indexed_map"));
	}
	bool summary = equal(args, "map_view", "sources");
	ut64 sections = number(page, "section_count", 0);
	ut64 sources = number(page, "source_count", UT64_MAX);
	ut64 steps = number(page, "mapping_steps", UT64_MAX);
	ut64 total = number(page, "total", UT64_MAX);
	*extra += 4 + (sections != 0);
	if (number(page, "version", 0) != 3 || !equal(page, "map_view", summary ? "sources" : "segments") ||
		sections >= MCP_MAP_COUNT || (!sections && json_get(page, "section_count")) ||
		sources > MCP_MAP_ENTRIES || steps > MCP_MAP_ENTRIES || total > (summary ? sources : steps)) {
		return false;
	}
	ut64 selected = json_get(args, "source_index") ? (number(args, "source_index", 0) < sources) : sources;
	if (summary && !json_get(args, "generated_line") && !json_get(args, "original_line")) {
		return total == selected;
	}
	return !total || selected || (!summary && !json_get(args, "source_index") && !json_get(args, "original_line"));
}

/** Keep line/column comparisons independent of word size and of document byte offsets. */
static bool map_position(const RzJson *row, const char *line, const char *column, ut64 *position) {
	ut64 l = number(row, line, UT64_MAX);
	ut64 c = number(row, column, UT64_MAX);
	if (l > UT32_MAX || c > UT32_MAX) {
		return false;
	}
	*position = (l << 32) | c;
	return true;
}

static bool map_filter(const RzJson *args, const char *line, const char *column, ut64 position) {
	return number(args, line, position >> 32) == position >> 32 &&
		number(args, column, (ut32)position) == (ut32)position;
}

static bool map_rows(const RzJson *args, const RzJson *page, const RzJson *items) {
	bool summary = equal(page, "map_view", "sources");
	ut64 sections = number(page, "section_count", 0);
	ut64 sources = number(page, "source_count", 0);
	ut64 remaining = number(page, "mapping_steps", 0);
	ut64 previous_section = 0, previous_start = 0, previous_source = 0;
	ut64 base = UT64_MAX, minimum_base = 0, ordinal = number(page, "offset", 0);
	for (const RzJson *row = items->children.first; row; row = row->next) {
		bool first = row == items->children.first;
		ut64 start = 0;
		size_t fields = 0;
		if (sections) {
			ut64 index = number(row, "section_index", UT64_MAX);
			if (index >= sections || !map_position(row, "section_line", "section_column", &start) ||
				(!first && (index < previous_section || (index == previous_section ? start != previous_start : start <= previous_start)))) {
				return false;
			}
			if (index != previous_section) {
				base = UT64_MAX;
			}
			previous_section = index;
			previous_start = start;
			fields += 3;
		}
		if (!summary) {
			ut64 generated;
			const RzJson *mapped = json_get(row, "mapped");
			if (!mapped || mapped->type != RZ_JSON_BOOLEAN ||
				!map_position(row, "generated_line", "generated_column", &generated) || generated < start ||
				!map_filter(args, "generated_line", "generated_column", generated)) {
				return false;
			}
			fields += 3;
			if (!mapped->num.u_value) {
				if (json_get(args, "source_index") || json_get(args, "original_line") || row->children.count != fields) {
					return false;
				}
				continue;
			}
			ut64 original;
			if (!map_position(row, "original_line", "original_column", &original) ||
				!map_filter(args, "original_line", "original_column", original) ||
				(json_get(row, "name") && !bounded_label(row, "name"))) {
				return false;
			}
			fields += 2 + (json_get(row, "name") != NULL);
		}
		ut64 index = number(row, "source_index", UT64_MAX);
		if (index >= sources || !bounded_label(row, "source") || index != number(args, "source_index", index)) {
			return false;
		}
		fields += 2;
		if (sections) {
			ut64 local = number(row, "section_source_index", UT64_MAX);
			if (local > index || (!previous_section && local != index) ||
				(base == UT64_MAX ? index - local < minimum_base : index - local != base) ||
				(json_get(row, "sourceRoot") && !bounded_label(row, "sourceRoot"))) {
				return false;
			}
			base = index - local;
			minimum_base = RZ_MAX(minimum_base, index + 1);
			fields += 1 + (json_get(row, "sourceRoot") != NULL);
		}
		if (summary) {
			const RzJson *embedded = json_get(row, "embedded");
			ut64 segments = number(row, "segments", UT64_MAX);
			bool filtered = json_get(args, "generated_line") || json_get(args, "original_line");
			if (!embedded || embedded->type != RZ_JSON_BOOLEAN || segments > remaining ||
				(!first && index <= previous_source) || (!segments && filtered) ||
				(!filtered && !json_get(args, "source_index") && index != ordinal)) {
				return false;
			}
			ordinal++;
			previous_source = index;
			remaining -= segments;
			fields += 2;
			if (segments) {
				ut64 low, high;
				if (!map_position(row, "first_generated_line", "first_generated_column", &low) ||
					!map_position(row, "last_generated_line", "last_generated_column", &high) ||
					low < start || high < low || (segments == 1 && low != high) ||
					!map_filter(args, "generated_line", "generated_column", low) ||
					!map_filter(args, "generated_line", "generated_column", high)) {
					return false;
				}
				fields += 4;
			}
		}
		if (row->children.count != fields) {
			return false;
		}
	}
	return true;
}

static bool flag_is(const RzJson *obj, const char *key, bool expected) {
	const RzJson *flag = json_get(obj, key);
	return flag && flag->type == RZ_JSON_BOOLEAN && !!flag->num.u_value == expected;
}

static bool matches_part(const RzJson *args, const char *key, const char *start, const char *end) {
	const char *value = json_string(args, key);
	return !value || (strlen(value) == (size_t)(end - start) && !strncmp(value, start, end - start));
}

/** Validate source coordinates, pool entry span and all displayed declaration handles. */
static bool pool_row(const PageSource *source, const RzJson *args, const RzJson *row, const char *id,
	ut64 definitions, bool incomplete, bool *partial) {
	const char *caller = json_string(row, "caller");
	const char *arrow = caller ? strstr(caller, "->") : NULL;
	const char *proto = arrow ? strchr(arrow + 2, '(') : NULL;
	const char *kind = json_string(args, "reference_kind");
	ut64 site = number(row, "site", UT64_MAX);
	if (!proto || strlen(caller) > LABEL_MAX || !matches_part(args, "class", caller, arrow) ||
		!matches_part(args, "method", arrow + 2, proto) || !matches_part(args, "prototype", proto, proto + strlen(proto)) ||
		(kind && !equal(row, "kind", kind)) || site < MCP_DEX_HEADER_SIZE || site >= source->size || (site & 1) ||
		!rz_mcp_valid_dex_opcode(row, source->size - site)) {
		return false;
	}
	bool valid = json_get(row, "symbol") != NULL;
	bool literal = equal(row, "kind", "string");
	ut64 width = literal || equal(row, "kind", "type") ? 4 : 8;
	ut64 pool = number(row, "pool_offset", UT64_MAX);
	const RzJson *matches = json_get(row, "matches");
	ut64 count = number(row, "match_count", UT64_MAX);
	if (row->children.count != 12 + 2 * valid ||
		(valid ? !bounded_label(row, "symbol") || pool > source->size - width || (pool & 3) ||
					pool < MCP_DEX_HEADER_SIZE + width * number(row, "pool_index", 0)
		       : json_get(row, "pool_offset") != NULL) ||
		count > definitions || ((!valid || literal) && count) ||
		!matches || matches->type != RZ_JSON_ARRAY || matches->children.count != RZ_MIN(count, MCP_DEX_MATCHES) ||
		!flag_is(row, "matches_truncated", count > MCP_DEX_MATCHES)) {
		return false;
	}
	for (const RzJson *decl = matches->children.first; decl; decl = decl->next) {
		const char *target = json_string(decl, "document_id");
		ut64 size = number(decl, "document_size", UT64_MAX);
		ut64 pos = number(decl, "declaration_offset", UT64_MAX);
		bool cross = target && strcmp(target, id);
		if (decl->children.count != 5 || rz_mcp_document_index(target, source->analysis_id) >= source->count ||
			!flag_is(decl, "cross_document", cross) || (cross ? !source->zip : size != source->size) ||
			size > MEMBER_MAX || pos < MCP_DEX_HEADER_SIZE || pos >= size || number(decl, "index", UT64_MAX) > UT32_MAX) {
			return false;
		}
	}
	const char *status = !valid ? "invalid_pool_entry" : literal ? "literal"
		: !count                                             ? "unresolved"
		: count > 1                                          ? "ambiguous"
		: incomplete                                         ? "candidate"
								     : "declared";
	*partial |= !valid || (!literal && count != 1);
	return equal(row, "status", status);
}

/** Match JNI exports by the reported spelling rule, not merely by the number of candidates. */
static bool jni_row(const PageSource *source, const RzJson *args, const RzJson *row, const char *id,
	ut64 scanned, bool *partial) {
	const char *labels[] = { "class", "method", "prototype" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(labels); i++) {
		const char *key = labels[i];
		if (!bounded_label(row, key) || (json_get(args, key) && !equal(args, key, json_string(row, key)))) {
			return false;
		}
	}
	const RzJson *overloaded = json_get(row, "overloaded");
	const RzJson *candidates = json_get(row, "candidates");
	ut64 count = number(row, "candidate_count", UT64_MAX);
	ut64 pos = number(row, "declaration_offset", UT64_MAX);
	if (pos < MCP_DEX_HEADER_SIZE || pos >= source->size || !overloaded || overloaded->type != RZ_JSON_BOOLEAN ||
		!candidates || candidates->type != RZ_JSON_ARRAY || count > MCP_JNI_EXPORTS || (count && !scanned) ||
		row->children.count != 11 + !count || (!count && !equal(row, "reason", "no_matching_defined_elf_function_in_scanned_libraries"))) {
		return false;
	}
	size_t shorts = 0, longs = 0;
	for (const RzJson *item = candidates->children.first; item; item = item->next) {
		const char *key = json_string(item, "document_id");
		const RzJson *address = json_get(item, "elf_address");
		ut64 size = number(item, "document_size", UT64_MAX);
		bool file = json_get(item, "file_offset") != NULL;
		if (item->children.count != 5 + file || rz_mcp_document_index(key, source->analysis_id) >= source->count ||
			!strcmp(key, id) || size < 52 || size > MEMBER_MAX || !address || address->type != RZ_JSON_INTEGER ||
			(file && number(item, "file_offset", UT64_MAX) >= size) || !rz_mcp_valid_jni_name(row, item)) {
			return false;
		}
		if (equal(item, "basis", "jni_short")) {
			if (longs || ++shorts > 8) {
				return false;
			}
		} else if (++longs > 8) {
			return false;
		}
	}
	bool truncated = count > shorts + longs;
	bool ambiguous = count > 1 || (shorts && overloaded->num.u_value);
	*partial |= ambiguous || !count;
	return count >= shorts + longs && (!truncated || shorts == 8 || longs == 8) &&
		flag_is(row, "candidates_truncated", truncated) &&
		equal(row, "status", ambiguous ? "ambiguous" : count ? "candidate"
								     : "unresolved");
}

/** A repeated member consumes the scan budget once, and must always report the same size. */
typedef struct {
	size_t index, size;
} ScannedMember;

static bool dex_references(const PageSource *source, const RzJson *args, const RzJson *page, const char *id, bool partial, bool jni) {
	ut64 scanned = number(page, jni ? "libraries_scanned" : "dex_scanned", UT64_MAX);
	ut64 skipped = number(page, jni ? "libraries_skipped" : "dex_omitted", UT64_MAX);
	const RzJson *limited = json_get(page, jni ? "symbol_limit" : "truncated");
	if (!equal(page, "scope", jni ? MCP_JNI_SCOPE : MCP_POOL_SCOPE) || !limited || limited->type != RZ_JSON_BOOLEAN ||
		scanned > (jni ? MCP_JNI_LIBS : MCP_DEX_FILES) || skipped > source->count ||
		scanned + skipped + jni > (source->zip ? source->count : 1)) {
		return false;
	}
	bool incomplete = skipped || limited->num.u_value;
	ut64 definitions = number(page, "declarations_checked", UT64_MAX);
	ut64 invalid = number(page, "invalid", UT64_MAX);
	ut64 unsupported = number(page, "unsupported", UT64_MAX);
	ut64 steps = number(page, "instruction_steps", UT64_MAX);
	if (invalid > MEMBER_MAX || (!jni && (!scanned || steps > MCP_DEX_STEPS || definitions > MCP_DEX_DEFINITIONS || unsupported > steps || number(page, "total", 0) > steps))) {
		return false;
	}
	if (jni || !limited->num.u_value) {
		if (json_get(page, "scan_stop")) {
			return false;
		}
	} else if (!(steps == MCP_DEX_STEPS && !definitions && equal(page, "scan_stop", "instruction_limit")) &&
		!(definitions == MCP_DEX_DEFINITIONS && equal(page, "scan_stop", "declaration_limit"))) {
		return false;
	}
	ScannedMember members[1 + RZ_MAX(MCP_DEX_FILES, MCP_JNI_LIBS)] = {
		{ rz_mcp_document_index(id, source->analysis_id), source->size }
	};
	size_t used = 1, bytes = source->size;
	incomplete |= invalid != 0;
	bool expected = incomplete || (!jni && unsupported);
	const RzJson *items = json_get(page, "items");
	for (const RzJson *row = items->children.first; row; row = row->next) {
		if (!equal(row, "document_id", id) || number(row, "method_index", UT64_MAX) > UT32_MAX ||
			(jni ? !jni_row(source, args, row, id, scanned, &expected)
			     : (!invalid && !json_get(row, "symbol")) || !pool_row(source, args, row, id, definitions, incomplete, &expected))) {
			return false;
		}
		const RzJson *targets = json_get(row, jni ? "candidates" : "matches");
		for (const RzJson *v = targets->children.first; v; v = v->next) {
			size_t index = rz_mcp_document_index(json_string(v, "document_id"), source->analysis_id);
			ut64 size = number(v, "document_size", UT64_MAX);
			size_t k = 0;
			while (k < used && members[k].index != index) {
				k++;
			}
			if (k == used) {
				if (used >= scanned + jni || size > MEMBER_MAX - bytes) {
					return false;
				}
				members[used++] = (ScannedMember){ index, size };
				bytes += size;
			} else if (members[k].size != size) {
				return false;
			}
		}
	}
	return partial == expected;
}

/** Validate document selection, matching ordinals and page continuity before recording evidence. */
RZ_IPI bool rz_mcp_valid_document_page(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, const char *name, size_t bytes) {
	bool cross = !strcmp(name, "query_cross_document_references");
	bool layout = !strcmp(name, "query_document_layout") || (cross && equal(args, "reference_kind", "dependency"));
	bool refs = cross && !layout;
	bool jni = refs && equal(args, "reference_kind", "jni");
	bool listing = !strcmp(name, "list_documents");
	bool map = !strcmp(name, "query_source_map");
	bool android = !strcmp(name, "inspect_android_app");
	bool electron = !strcmp(name, "inspect_electron_app");
	const RzJson *partial = json_get(payload, "partial");
	PageSource source = {
		.analysis_id = slot->analysis_id,
		.fields = json_get(args, "fields"),
		.count = number(payload, "document_count", UT64_MAX),
		.size = number(payload, "document_size", UT64_MAX),
		.zip = equal(payload, "container", "zip"),
		.asar = equal(payload, "container", "asar"),
	};
	const RzJson *modified = json_get(payload, "source_bytes_modified");
	if (!equal(payload, "provider", "rizin") || !equal(payload, "operation", name) ||
		!equal(payload, "target_sha256", slot->target_id) || !json_get(payload, "static_analysis")->num.u_value ||
		!modified || modified->type != RZ_JSON_BOOLEAN || modified->num.u_value ||
		((android || electron || map || cross || layout) ? !partial || partial->type != RZ_JSON_BOOLEAN : partial != NULL) ||
		source.count > ENTRY_MAX || (!source.zip && !source.asar && (!equal(payload, "container", "standalone") || source.count != 1))) {
		return false;
	}
	const char *filter = json_string(args, "document");
	const char *handle = json_string(args, "document_id");
	const char *key = json_string(payload, "document_id");
	char query[LABEL_MAX + 1] = { 0 };
	if (listing || android || electron) {
		if (key || json_get(payload, "document") || json_get(payload, "document_size")) {
			return false;
		}
	} else if (map || cross || layout) {
		const char *document = json_string(payload, "document");
		if ((refs && source.size < MCP_DEX_HEADER_SIZE) || (handle && filter) || (!handle && !filter && (cross || source.zip || source.asar)) ||
			!document || !*document || strlen(document) > LABEL_MAX || source.size > MEMBER_MAX ||
			rz_mcp_document_index(key, source.analysis_id) >= source.count ||
			(handle && strcmp(key, handle)) || (filter && strcmp(filter, document))) {
			return false;
		}
	} else {
		const char *klass = json_string(args, "class");
		const char *document = json_string(payload, "document");
		if ((handle && filter) || !klass || !*klass || strlen(klass) > LABEL_MAX || source.size < MCP_DEX_HEADER_SIZE || source.size > MEMBER_MAX ||
			rz_mcp_document_index(key, source.analysis_id) >= source.count || !document || !*document ||
			(handle && strcmp(key, handle)) || (filter && strcmp(filter, document)) ||
			(!handle && !filter && source.zip && strcmp(document, "classes.dex")) ||
			(json_get(args, "field") && json_get(args, "method")) || (json_get(args, "prototype") && !json_get(args, "method"))) {
			return false;
		}
		rz_str_ncpy(query, klass, sizeof(query));
		rz_str_replace_char(query, '.', '/');
	}
	const RzJson *page = json_get(payload, "result");
	if (electron) {
		source.size = number(payload, "container_size", UT64_MAX);
		return source.asar && source.size >= 16 && source.size <= ST64_MAX && bytes <= MCP_DOCUMENT_BYTES &&
			electron_page(&source, args, page, partial->num.u_value, bytes);
	}
	size_t extra = android ? 3 : jni ? 5
		: refs                   ? 8 + (json_get(page, "scan_stop") != NULL)
					 : 0;
	if (map) {
		if (bytes > MCP_DOCUMENT_BYTES || !map_result(&source, args, payload, page, partial->num.u_value, &extra)) {
			return false;
		}
		if (partial->num.u_value) {
			return true;
		}
	}
	const RzJson *items = json_get(page, "items");
	const RzJson *next = json_get(page, "next_offset");
	ut64 offset = number(args, "offset", 0);
	ut64 limit = number(args, "limit", 20);
	ut64 total = number(page, "total", UT64_MAX);
	const char *status = (android || refs) && partial->num.u_value ? "partial" : total ? "ok"
											   : "no_match";
	ut64 maximum = layout ? MCP_LAYOUT_STEPS : refs && !jni ? MCP_DEX_STEPS
		: map                                           ? MCP_MAP_ENTRIES
		: listing || android                            ? source.count
								: source.size / 2;
	const char *cutoff = layout ? "page_reason" : "reason";
	size_t reserve = layout ? MCP_LAYOUT_RESERVE : jni ? MCP_JNI_RESERVE
							   : MCP_DOCUMENT_RESERVE;
	if (layout) {
		extra = 4 + (json_get(page, "reason") != NULL) + (json_get(page, "decoded_bytes") != NULL);
		if (partial->num.u_value) {
			status = total || equal(page, "reason", "incomplete_swift_reflection") ? "partial" : "unsupported";
		}
	}
	if (!items || items->type != RZ_JSON_ARRAY || !next || total > maximum ||
		(listing && !filter && total != source.count) || !equal(page, "status", status) ||
		number(page, "offset", UT64_MAX) != offset || number(page, "limit", UT64_MAX) != limit) {
		return false;
	}
	ut64 count = items->children.count;
	ut64 expected = offset < total ? RZ_MIN(limit, total - offset) : 0;
	bool shortened = count < expected;
	if (bytes > MCP_DOCUMENT_BYTES || count > expected || page->children.count != 6 + shortened + extra ||
		(shortened && (!count || bytes <= MCP_DOCUMENT_BYTES - reserve || !equal(page, cutoff, "page_byte_limit"))) ||
		(!shortened && json_get(page, cutoff))) {
		return false;
	}
	if (offset + count < total ? next->type != RZ_JSON_INTEGER || next->num.u_value != offset + count : next->type != RZ_JSON_NULL) {
		return false;
	}
	if (layout) {
		return rz_mcp_valid_layout_rows(payload, args, source.analysis_id);
	}
	if (refs) {
		return dex_references(&source, args, page, key, partial->num.u_value, jni);
	}
	if (map) {
		return map_rows(args, page, items);
	}
	if (android) {
		return android_page(&source, page, items, partial->num.u_value);
	}
	ut64 minimum = offset;
	for (const RzJson *row = items->children.first; row; row = row->next) {
		if (listing ? !directory_row(&source, row, filter, &minimum) : !declaration_row(&source, row, args, query)) {
			return false;
		}
	}
	return true;
}
