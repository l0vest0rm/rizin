// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_evidence.h"

typedef struct {
	// All records in request order, then their findings in the same order.
	size_t part;
	size_t row;
	size_t byte;
} Position;

typedef struct {
	const char *text;
	size_t size;
} Span;

static bool cursor_key(char key[96], const RzJson *ids, size_t budget, const Position *pos) {
	PJ *scope = pj_new();
	if (!scope) {
		return false;
	}
	pj_a(scope);
	pj_s(scope, "bundle");
	rz_json_to_pj(ids, scope, false);
	pj_n(scope, budget);
	pj_n(scope, pos->part);
	pj_n(scope, pos->row);
	pj_n(scope, pos->byte);
	pj_end(scope);
	ut64 hash = rz_str_djb2_hash(pj_string(scope));
	pj_free(scope);
	snprintf(key, 96, "%" PFMT64x ":%zu:%zu:%zu", hash, pos->part, pos->row, pos->byte);
	return true;
}

static bool read_position(const char *cursor, const RzJson *ids, size_t budget, Position *pos) {
	const char *p = strchr(cursor, ':');
	size_t *fields[] = { &pos->part, &pos->row, &pos->byte };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fields); i++) {
		if (!p || *p != ':' || p[1] < '0' || p[1] > '9') {
			return false;
		}
		char *end;
		errno = 0;
		ut64 value = strtoull(p + 1, &end, 10);
		if (errno || value > RESULT_MAX + REQUEST_MAX + 4096) {
			return false;
		}
		*fields[i] = value;
		p = end;
	}
	char check[96];
	return !*p && pos->part < 2 * ids->children.count && (pos->part >= ids->children.count || !pos->row) &&
		cursor_key(check, ids, budget, pos) && !strcmp(check, cursor);
}

/** Only copy the current window, even if the same large evidence ID occurs 16 times. */
static const char *emit_window(PJ *j, const Span *pieces, size_t count, size_t budget, Position *pos, size_t next_row) {
	size_t capacity = RZ_MIN(budget, MCP_BUNDLE_BLOCK);
	char *window = malloc(capacity + 1);
	if (!window) {
		return "resource_limit";
	}
	size_t used = 0, total = 0;
	for (size_t i = 0; i < count; i++) {
		const Span *s = pieces + i;
		size_t skip = pos->byte > total ? RZ_MIN(pos->byte - total, s->size) : 0;
		size_t n = RZ_MIN(s->size - skip, capacity + 1 - used);
		memcpy(window + used, s->text + skip, n);
		used += n;
		total += s->size;
	}
	if (!used || ((ut8)window[0] & 0xc0) == 0x80) {
		free(window);
		return "invalid_cursor";
	}
	if (used <= capacity) {
		window[used] = 0;
	}
	size_t length = rz_mcp_json_chunk(j, window, RZ_MIN(used, capacity), budget);
	free(window);
	if (!length) {
		return "resource_limit";
	}
	pos->byte += length;
	if (pos->byte == total) {
		pos->byte = 0;
		pos->row = next_row;
		pos->part += !next_row;
	}
	return NULL;
}

static const char *record_window(PJ *j, const Record *rec, size_t budget, Position *pos) {
	const char *prefix = pos->part ? "," : "{\"records\":[";
	const char middle[] = ",\"normalized_result\":";
	const char suffix[] = ",\"delivery\":{\"complete\":true}}";
	size_t size = strlen(rec->metadata);
	if (size < 2 || rec->metadata[size - 1] != '}') {
		return "invalid_evidence";
	}
	Span pieces[] = {
		{ prefix, strlen(prefix) },
		{ rec->metadata, size - 1 },
		{ middle, sizeof(middle) - 1 },
		{ rec->data, strlen(rec->data) },
		{ suffix, sizeof(suffix) - 1 }
	};
	return emit_window(j, pieces, RZ_ARRAY_SIZE(pieces), budget, pos, 0);
}

static const char *finding_window(PJ *j, const Record *rec, size_t count, size_t budget, Position *pos, RzMcpBundleCache *cache) {
	if (!cache->array || strcmp(cache->evidence_id, rec->id) || cache->start != pos->row) {
		PJ *block = pj_new();
		if (!block) {
			return "resource_limit";
		}
		pj_a(block);
		RzMcpFindings claims = { .out = block, .start = pos->row, .limit = SIZE_MAX, .budget = MCP_BUNDLE_BLOCK, .used = 2 };
		if (!rz_mcp_findings(&claims, rec) || !claims.emitted) {
			pj_free(block);
			return "invalid_evidence";
		}
		pj_end(block);
		free(cache->array);
		cache->array = pj_drain(block);
		if (!cache->array) {
			return "resource_limit";
		}
		memcpy(cache->evidence_id, rec->id, sizeof(cache->evidence_id));
		cache->start = pos->row;
		size_t end = pos->row + claims.emitted;
		cache->next = end < claims.total ? end : 0;
	}
	const char *prefix = pos->part == count && !pos->row ? "],\"findings\":[" : ",";
	const char *suffix = !cache->next && pos->part + 1 == 2 * count ? "]}" : "";
	const char *array = cache->array;
	Span pieces[] = {
		{ prefix, strlen(prefix) },
		{ array + 1, strlen(array) - 2 },
		{ suffix, strlen(suffix) }
	};
	return emit_window(j, pieces, RZ_ARRAY_SIZE(pieces), budget, pos, cache->next);
}

/** Reassemble json_chunk in order to obtain exactly the ordinary records + findings object. */
RZ_IPI const char *rz_mcp_bundle_page(PJ *j, const Record **records, const RzJson *args, RzMcpBundleCache *cache) {
	const RzJson *ids = json_get(args, "evidence_ids");
	const RzJson *limit = json_get(args, "token_budget");
	const char *cursor = json_string(args, "cursor");
	Position pos = { 0 };
	if (!limit || (cursor && !read_position(cursor, ids, limit->num.u_value, &pos))) {
		return "invalid_cursor";
	}
	size_t budget = limit->num.u_value;
	size_t count = ids->children.count;
	bool findings = pos.part >= count;
	const Record *rec = records[pos.part % count];
	pj_kn(j, "record_index", pos.part % count);
	pj_ks(j, "section", findings ? "findings" : "records");
	const char *err = findings ? finding_window(j, rec, count, budget, &pos, cache) : record_window(j, rec, budget, &pos);
	if (err) {
		return err;
	}
	pj_ko(j, "delivery");
	pj_kb(j, "complete", pos.part == 2 * count);
	if (pos.part != 2 * count) {
		char key[96];
		if (!cursor_key(key, ids, budget, &pos)) {
			return "resource_limit";
		}
		pj_ko(j, "next");
		pj_ks(j, "tool", "get_evidence_bundle");
		pj_ko(j, "arguments");
		rz_json_to_pj(ids, j, true);
		pj_kn(j, "token_budget", budget);
		pj_ks(j, "cursor", key);
		pj_end(j);
		pj_end(j);
	}
	pj_end(j);
	return NULL;
}
