// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_documents.h"

typedef struct {
	const char **values;
	size_t count;
} Labels;

typedef struct {
	ut32 line, column;
} Position;

typedef struct {
	Position first, last;
	size_t count;
} SourceStats;

typedef struct {
	const RzJson *map;
	Position start, end;
	bool bounded;
} MapPart;

typedef struct {
	PJ *j;
	RzVector parts;
	const char *unsupported;
	size_t maps, work, section, sources;
	bool indexed, summary;
	Labels files, names;
	const RzJson *generated, *generated_column, *source, *original, *original_column;
	ut64 offset;
	size_t limit, total, emitted;
	bool full;
} MapPage;

static bool labels(Labels *out, const RzJson *array) {
	if (!array || array->type != RZ_JSON_ARRAY || array->children.count > MCP_MAP_ENTRIES) {
		return false;
	}
	if (!array->children.count) {
		return true;
	}
	out->values = RZ_NEWS(const char *, array->children.count);
	if (!out->values) {
		return false;
	}
	for (const RzJson *it = array->children.first; it; it = it->next) {
		if (it->type != RZ_JSON_STRING || strlen(it->str_value) > LABEL_MAX || !rz_str_is_utf8(it->str_value)) {
			return false;
		}
		out->values[out->count++] = it->str_value;
	}
	return true;
}

static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Decode one signed base64 VLQ delta without overflowing a 32-bit position. */
static bool advance(const char **cursor, ut32 *position) {
	ut64 bits = 0;
	for (unsigned shift = 0; shift <= 30 && **cursor; shift += 5) {
		const char *digit = strchr(alphabet, **cursor);
		if (!digit) {
			return false;
		}
		(*cursor)++;
		unsigned value = digit - alphabet;
		bits |= (ut64)(value & 31) << shift;
		if (!(value & 32)) {
			if (bits > UT32_MAX) {
				return false;
			}
			st64 delta = bits >> 1;
			st64 next = (st64)*position + (bits == 1 ? (st64)ST32_MIN : bits & 1 ? -delta
											     : delta);
			if (next < 0 || next > UT32_MAX) {
				return false;
			}
			*position = next;
			return true;
		}
	}
	return false;
}

static bool matches(const RzJson *filter, ut32 n) {
	return !filter || filter->num.u_value == n;
}

/** Index offsets apply to the first line only, including inside nested maps. */
static bool absolute_position(Position base, ut32 line, ut32 column, Position *out) {
	ut32 left = line ? 0 : base.column;
	if (line > UT32_MAX - base.line || column > UT32_MAX - left) {
		return false;
	}
	*out = (Position){ base.line + line, left + column };
	return true;
}

static bool before(Position a, Position b) {
	return a.line < b.line || (a.line == b.line && a.column < b.column);
}

static bool object(const RzJson *map) {
	if (!map || map->type != RZ_JSON_OBJECT || map->children.count > 128) {
		return false;
	}
	for (const RzJson *it = map->children.first; it; it = it->next) {
		if (strlen(it->key) > LABEL_MAX || json_get(map, it->key) != it) {
			return false;
		}
	}
	return true;
}

static bool coordinate(const RzJson *n) {
	return n && n->type == RZ_JSON_INTEGER && n->num.u_value <= UT32_MAX;
}

static bool section_start(const RzJson *entry, Position base, Position *start) {
	if (!object(entry)) {
		return false;
	}
	const RzJson *offset = json_get(entry, "offset");
	if (!object(offset)) {
		return false;
	}
	const RzJson *line = json_get(offset, "line");
	const RzJson *column = json_get(offset, "column");
	return coordinate(line) && coordinate(column) &&
		absolute_position(base, line->num.u_value, column->num.u_value, start);
}

/** Preflight the whole index before opening the output array. Never resolve URL sections. */
static const char *collect(MapPage *page, const RzJson *map, Position start, const Position *end, unsigned depth) {
	if (depth > 12 || ++page->maps > MCP_MAP_COUNT) {
		return "source_map_budget_exceeded";
	}
	if (!object(map)) {
		return "invalid_source_map";
	}
	const RzJson *version = json_get(map, "version");
	if (!version || version->type != RZ_JSON_INTEGER) {
		return "invalid_source_map";
	}
	if (version->num.u_value != 3) {
		page->unsupported = "map_version";
		return NULL;
	}
	const char *metadata[] = { "file", "sourceRoot" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(metadata); i++) {
		const RzJson *value = json_get(map, metadata[i]);
		if (!value || value->type == RZ_JSON_NULL) {
			continue;
		}
		if (value->type != RZ_JSON_STRING || strlen(value->str_value) > LABEL_MAX || !rz_str_is_utf8(value->str_value)) {
			return "invalid_source_map";
		}
		if (!depth) {
			pj_ks(page->j, metadata[i], value->str_value);
		}
	}
	const RzJson *sections = json_get(map, "sections");
	if (!sections) {
		MapPart part = { .map = map, .start = start, .bounded = end != NULL };
		if (end) {
			part.end = *end;
		}
		return rz_vector_push(&page->parts, &part) ? NULL : "source_map_budget_exceeded";
	}
	if (sections->type != RZ_JSON_ARRAY || json_get(map, "mappings") || json_get(map, "sources")) {
		return "invalid_source_map";
	}
	page->indexed = true;
	if (!sections->children.count) {
		page->unsupported = "indexed_map";
		return NULL;
	}
	for (const RzJson *it = sections->children.first; it; it = it->next) {
		Position here, next;
		if (!section_start(it, start, &here) || (end && !before(here, *end)) ||
			(it->next && (!section_start(it->next, start, &next) || !before(here, next)))) {
			return "invalid_source_map";
		}
		const RzJson *child = json_get(it, "map");
		if (json_get(it, "url")) {
			if (child || !json_string(it, "url")) {
				return "invalid_source_map";
			}
			page->unsupported = "external_section";
			return NULL;
		}
		const char *error = collect(page, child, here, it->next ? &next : end, depth + 1);
		if (error || page->unsupported) {
			return error;
		}
	}
	return NULL;
}

static bool emit(MapPage *page) {
	if (page->total++ < page->offset || page->emitted >= page->limit) {
		return false;
	}
	// Reserve space for three fully escaped labels, coordinates and the envelope tail.
	if (page->full || rz_strbuf_length(&page->j->sb) > MCP_DOCUMENT_BYTES - MCP_DOCUMENT_RESERVE) {
		page->full = true;
		return false;
	}
	page->emitted++;
	return true;
}

static void origin(MapPage *page, const MapPart *part, ut32 index) {
	PJ *j = page->j;
	pj_kn(j, "source_index", page->sources + index);
	pj_ks(j, "source", page->files.values[index]);
	if (page->indexed) {
		pj_kn(j, "section_source_index", index);
		const char *root = json_string(part->map, "sourceRoot");
		if (root) {
			pj_ks(j, "sourceRoot", root);
		}
	}
}

static void section_fields(MapPage *page, const MapPart *part) {
	if (page->indexed) {
		pj_kn(page->j, "section_index", page->section);
		pj_kn(page->j, "section_line", part->start.line);
		pj_kn(page->j, "section_column", part->start.column);
	}
}

/** Each leaf has independent VLQ state, but all leaves consume a shared work budget. */
static const char *segments(MapPage *page, const MapPart *part, const char *p, SourceStats *stats) {
	ut32 line = 0, pos[5] = { 0 };
	PJ *j = page->j;
	while (*p) {
		if (++page->work > MCP_MAP_ENTRIES) {
			return "source_map_budget_exceeded";
		}
		if (*p == ';') {
			if (line == UT32_MAX - part->start.line) {
				return "invalid_source_map";
			}
			line++;
			pos[0] = 0;
			p++;
			continue;
		}
		size_t count = 0;
		while (*p && *p != ';' && *p != ',') {
			if (count == 5 || !advance(&p, &pos[count++])) {
				return "invalid_source_map";
			}
		}
		Position absolute;
		bool mapped = count != 1;
		if ((mapped && count != 4 && count != 5) || (mapped && pos[1] >= page->files.count) ||
			(count == 5 && pos[4] >= page->names.count) ||
			!absolute_position(part->start, line, pos[0], &absolute) ||
			(part->bounded && !before(absolute, part->end))) {
			return "invalid_source_map";
		}
		if (*p == ',') {
			p++;
			if (!*p || *p == ';') {
				return "invalid_source_map";
			}
		}
		if (!matches(page->generated, absolute.line) || !matches(page->generated_column, absolute.column) ||
			(!mapped && (page->source || page->original)) || !matches(page->source, page->sources + pos[1]) ||
			!matches(page->original, pos[2]) || !matches(page->original_column, pos[3])) {
			continue;
		}
		if (page->summary) {
			if (mapped) {
				SourceStats *s = &stats[pos[1]];
				if (!s->count || before(absolute, s->first)) {
					s->first = absolute;
				}
				if (!s->count || before(s->last, absolute)) {
					s->last = absolute;
				}
				s->count++;
			}
			continue;
		}
		if (!emit(page)) {
			continue;
		}
		pj_o(j);
		section_fields(page, part);
		pj_kn(j, "generated_line", absolute.line);
		pj_kn(j, "generated_column", absolute.column);
		pj_kb(j, "mapped", mapped);
		if (mapped) {
			origin(page, part, pos[1]);
			pj_kn(j, "original_line", pos[2]);
			pj_kn(j, "original_column", pos[3]);
			if (count == 5) {
				pj_ks(j, "name", page->names.values[pos[4]]);
			}
		}
		pj_end(j);
	}
	return NULL;
}

static const char *leaf(MapPage *page, const MapPart *part) {
	const RzJson *map = part->map;
	const char *data = json_string(map, "mappings");
	const RzJson *names = json_get(map, "names");
	const RzJson *content = json_get(map, "sourcesContent");
	if (!data || !labels(&page->files, json_get(map, "sources")) || (names && !labels(&page->names, names)) ||
		(content && content->type != RZ_JSON_ARRAY && content->type != RZ_JSON_NULL)) {
		return "invalid_source_map";
	}
	if (content && content->type == RZ_JSON_ARRAY) {
		if (content->children.count > page->files.count) {
			return "invalid_source_map";
		}
		for (const RzJson *v = content->children.first; v; v = v->next) {
			if (v->type != RZ_JSON_STRING && v->type != RZ_JSON_NULL) {
				return "invalid_source_map";
			}
		}
	}
	if (page->files.count > MCP_MAP_ENTRIES - page->sources) {
		return "source_map_budget_exceeded";
	}
	SourceStats *stats = NULL;
	if (page->summary && page->files.count) {
		stats = RZ_NEWS0(SourceStats, page->files.count);
		if (!stats) {
			return "source_map_budget_exceeded";
		}
	}
	const char *error = segments(page, part, data, stats);
	if (!error && stats) {
		const RzJson *text = content && content->type == RZ_JSON_ARRAY ? content->children.first : NULL;
		for (size_t i = 0; i < page->files.count; i++) {
			SourceStats *s = &stats[i];
			bool embedded = text && text->type == RZ_JSON_STRING;
			text = text ? text->next : NULL;
			if (!matches(page->source, page->sources + i) ||
				(!s->count && (page->generated || page->original)) || !emit(page)) {
				continue;
			}
			PJ *j = page->j;
			pj_o(j);
			section_fields(page, part);
			origin(page, part, i);
			pj_kb(j, "embedded", embedded);
			pj_kn(j, "segments", s->count);
			if (s->count) {
				pj_kn(j, "first_generated_line", s->first.line);
				pj_kn(j, "first_generated_column", s->first.column);
				pj_kn(j, "last_generated_line", s->last.line);
				pj_kn(j, "last_generated_column", s->last.column);
			}
			pj_end(j);
		}
	}
	free(stats);
	page->sources += page->files.count;
	return error;
}

static void unavailable(PJ *j, const char *status, const char *reason) {
	pj_ks(j, "status", status);
	pj_ks(j, "reason", reason);
	pj_end(j);
	pj_kb(j, "partial", true);
}

static const char *decode_map(MapPage *page, const RzJson *map) {
	PJ *j = page->j;
	const char *error = collect(page, map, (Position){ 0 }, NULL, 0);
	if (error) {
		return error;
	}
	if (page->unsupported) {
		unavailable(j, "unsupported", page->unsupported);
		return NULL;
	}
	pj_kn(j, "version", 3);
	pj_ks(j, "map_view", page->summary ? "sources" : "segments");
	if (page->indexed) {
		pj_kn(j, "section_count", rz_vector_len(&page->parts));
	}
	pj_ka(j, "items");
	MapPart *part;
	rz_vector_foreach (&page->parts, part) {
		error = leaf(page, part);
		free(page->files.values);
		free(page->names.values);
		page->files = (Labels){ 0 };
		page->names = (Labels){ 0 };
		if (error) {
			return error;
		}
		page->section++;
	}
	pj_end(j);
	pj_kn(j, "source_count", page->sources);
	pj_kn(j, "mapping_steps", page->work);
	if (page->full) {
		pj_ks(j, "reason", "page_byte_limit");
	}
	pj_ks(j, "status", page->total ? "ok" : "no_match");
	pj_kn(j, "total", page->total);
	pj_kn(j, "offset", page->offset);
	pj_kn(j, "limit", page->limit);
	if (page->offset + page->emitted < page->total) {
		pj_kn(j, "next_offset", page->offset + page->emitted);
	} else {
		pj_knull(j, "next_offset");
	}
	pj_end(j);
	pj_kb(j, "partial", false);
	return NULL;
}

/** Recognize a final line directive, not arbitrary matching strings inside the bundle. */
static char *directive(char *text, size_t size) {
	while (size && strchr(" \r\n\t", text[size - 1])) {
		text[--size] = 0;
	}
	while (size && text[size - 1] != '\n' && text[size - 1] != '\r') {
		size--;
	}
	char *p = text + size;
	p += strspn(p, " \t");
	if (strncmp(p, "//#", 3) && strncmp(p, "//@", 3)) {
		return NULL;
	}
	p += 3;
	p += strspn(p, " \t");
	const char prefix[] = "sourceMappingURL=";
	return strncmp(p, prefix, strlen(prefix)) ? NULL : p + strlen(prefix);
}

/** Query a flat or indexed v3 map or an inline bundle map. Never follow a URL or read source paths. */
RZ_IPI const char *rz_mcp_source_map(PJ *j, const RzJson *args, ut8 *bytes, size_t size,
	ut64 offset, size_t limit, RZ_OUT const char **external) {
	char *text = (char *)bytes;
	text[size] = 0;
	if (memchr(text, 0, size) || !rz_str_is_utf8(text)) {
		return "invalid_source_map";
	}
	pj_ko(j, "result");
	bool bundle = !strcmp(json_string(args, "input_kind"), "bundle");
	pj_ks(j, "input_kind", bundle ? "bundle" : "map");
	if (bundle) {
		char *url = directive(text, size);
		if (!url || !*url) {
			unavailable(j, "unsupported", "no_terminal_map_directive");
			return NULL;
		}
		pj_kn(j, "url_offset", url - text);
		if (strncmp(url, "data:", 5)) {
			if (strlen(url) > LABEL_MAX) {
				return "source_map_budget_exceeded";
			}
			*external = url;
			pj_ks(j, "map_url", url);
			unavailable(j, "external", "select_map_document");
			return NULL;
		}
		const char *prefixes[] = { "data:application/json;base64,", "data:application/json;charset=utf-8;base64," };
		const char *payload = NULL;
		for (size_t i = 0; i < RZ_ARRAY_SIZE(prefixes); i++) {
			if (!strncmp(url, prefixes[i], strlen(prefixes[i]))) {
				payload = url + strlen(prefixes[i]);
				break;
			}
		}
		if (!payload) {
			unavailable(j, "unsupported", "inline_encoding");
			return NULL;
		}
		size_t length = strlen(payload);
		if (length > (MCP_MAP_BYTES + 2) / 3 * 4) {
			return "source_map_budget_exceeded";
		}
		size_t body = strspn(payload, alphabet);
		if (length % 4 || length - body > 2 || strspn(payload + body, "=") != length - body) {
			return "invalid_source_map";
		}
		// Decoded bytes always trail the read cursor in the private member buffer.
		st64 decoded = rz_base64_decode(bytes, payload, length);
		if (decoded <= 0 || memchr(bytes, 0, decoded) || !rz_str_is_utf8(text)) {
			return "invalid_source_map";
		}
		size = decoded;
	}
	if (size > MCP_MAP_BYTES) {
		return "source_map_budget_exceeded";
	}
	const char *invalid = rz_mcp_document_json(text, "invalid_source_map", "source_map_budget_exceeded");
	if (invalid) {
		return invalid;
	}
	RzJson *map = rz_json_parse(text);
	MapPage page = {
		.j = j,
		.offset = offset,
		.limit = limit,
		.generated = json_get(args, "generated_line"),
		.generated_column = json_get(args, "generated_column"),
		.original_column = json_get(args, "original_column"),
		.source = json_get(args, "source_index"),
		.original = json_get(args, "original_line"),
	};
	const char *view = json_string(args, "map_view");
	page.summary = view && !strcmp(view, "sources");
	rz_vector_init(&page.parts, sizeof(MapPart), NULL, NULL);
	const char *error = decode_map(&page, map);
	rz_vector_fini(&page.parts);
	rz_json_free(map);
	return error;
}
