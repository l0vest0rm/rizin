// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_documents.h"
#include <rz_util/rz_utf8.h>

#define SEARCH_BLOCK     65536
#define STRING_REFERENCE "After analysis, query procedure_references with the string analysis address"

typedef struct {
	ut16 next[256];
	ut16 fail;
	ut32 outputs;
	ut32 visits;
} State;

/** Each byte adds at most one node (32 keywords x 256 bytes, plus the root). */
static ut16 insert(State *states, size_t *used, const ut8 *needle, size_t width, size_t index, bool fold) {
	ut16 current = 0;
	for (size_t n = 0; n < width; n++) {
		ut8 b = fold ? tolower(needle[n]) : needle[n];
		ut16 *next = &states[current].next[b];
		if (!*next) {
			*next = (*used)++;
		}
		current = *next;
	}
	states[current].outputs |= (ut32)1 << index;
	return current;
}

/** Build a complete byte automaton. Failure links always precede children in BFS order. */
static void transitions(State *states, ut16 *order) {
	size_t tail = 1;
	order[0] = 0;
	for (size_t head = 0; head < tail; head++) {
		State *s = states + order[head];
		for (size_t b = 0; b < 256; b++) {
			ut16 child = s->next[b];
			ut16 fallback = head ? states[s->fail].next[b] : 0;
			if (child) {
				order[tail++] = child;
				states[child].fail = fallback;
				states[child].outputs |= states[fallback].outputs;
			} else {
				s->next[b] = fallback;
			}
		}
	}
}

/** Count suffix matches in bulk. Only visit individual matches for groups intersecting this page. */
static void collect(RzMcpLiteral *groups, size_t count, size_t offset, size_t limit, bool wide,
	State *states, const ut16 *order, size_t used, const ut32 *masks, size_t base, size_t length) {
	for (size_t i = used - 1; i > 0; i--) {
		State *s = states + order[i];
		states[s->fail].visits += s->visits;
	}
	ut32 wanted = 0;
	size_t skip[MCP_SEARCH_GROUPS] = { 0 };
	for (size_t i = 0; i < count; i++) {
		RzMcpLiteral *g = groups + i;
		size_t n = states[g->terminal].visits;
		if (n && g->emitted < limit && g->total + n > offset) {
			wanted |= (ut32)1 << i;
			skip[i] = offset > g->total ? offset - g->total : 0;
		}
		g->total += n;
	}
	for (size_t i = 0; i < used; i++) {
		states[i].visits = 0;
	}
	for (size_t i = 0; i < length && wanted; i++) {
		ut32 hits = wanted & masks[i];
		for (size_t k = 0; hits; k++, hits >>= 1) {
			if (!(hits & 1)) {
				continue;
			}
			if (skip[k]) {
				skip[k]--;
				continue;
			}
			RzMcpLiteral *g = groups + k;
			g->offsets[g->emitted++] = base + i + 1 - g->width[wide];
			if (g->emitted == limit) {
				wanted &= ~((ut32)1 << k);
			}
		}
	}
}

/** Scan exactly once per encoding, carrying automaton state across block boundaries. */
static bool scan(RzMcpLiteral *groups, size_t count, const ut8 *bytes, size_t size, size_t offset, size_t limit, bool wide) {
	size_t capacity = 1;
	for (size_t i = 0; i < count; i++) {
		capacity += groups[i].width[wide];
	}
	State *states = RZ_NEWS0(State, capacity);
	ut16 *order = RZ_NEWS(ut16, capacity);
	ut32 *masks = RZ_NEWS(ut32, SEARCH_BLOCK);
	bool ok = states && order && masks;
	if (!ok) {
		goto done;
	}
	size_t used = 1;
	for (size_t i = 0; i < count; i++) {
		RzMcpLiteral *g = groups + i;
		ut16 *utf16 = wide ? rz_str_utf8_to_utf16(g->pattern, false) : NULL;
		const ut8 *needle = wide ? (const ut8 *)utf16 : (const ut8 *)g->pattern;
		if (!needle) {
			ok = false;
			goto done;
		}
		g->terminal = insert(states, &used, needle, g->width[wide], i, false);
		free(utf16);
	}
	transitions(states, order);
	ut16 current = 0;
	for (size_t base = 0; base < size; base += SEARCH_BLOCK) {
		size_t length = RZ_MIN(SEARCH_BLOCK, size - base);
		for (size_t n = 0; n < length; n++) {
			current = states[current].next[bytes[base + n]];
			states[current].visits++;
			masks[n] = states[current].outputs;
		}
		collect(groups, count, offset, limit, wide, states, order, used, masks, base, length);
	}
done:
	free(masks);
	free(order);
	free(states);
	return ok;
}

/** Preserve overlaps, duplicate keywords, and the UTF-8 before UTF-16LE page order. */
RZ_IPI bool rz_mcp_document_search(RzMcpLiteral *groups, size_t count, const ut8 *bytes, size_t size, ut64 offset, size_t limit) {
	if (!count || count > MCP_SEARCH_GROUPS || !limit || limit > MCP_DOCUMENT_PAGE || size > MEMBER_MAX) {
		return false;
	}
	for (size_t i = 0; i < count; i++) {
		RzMcpLiteral *g = groups + i;
		size_t n = strlen(g->pattern);
		if (!n || n > 128) {
			return false;
		}
		g->width[0] = n;
		g->width[1] = rz_str_utf8_get_width_utf16(g->pattern) - sizeof(ut16);
		if (!g->width[1] || g->width[1] > 256) {
			return false;
		}
	}
	// Two encodings can contribute at most two matches per byte per group.
	size_t start = RZ_MIN(offset, 2 * size);
	if (!scan(groups, count, bytes, size, start, limit, false)) {
		return false;
	}
	for (size_t i = 0; i < count; i++) {
		groups[i].wide_begin = groups[i].emitted;
	}
	return scan(groups, count, bytes, size, start, limit, true);
}

typedef struct {
	const char *pattern;
	PJ *items;
	size_t total, emitted, bytes;
	bool full;
} InventoryGroup;

typedef struct {
	InventoryGroup groups[MCP_SEARCH_GROUPS];
	size_t count, limit, budget;
	ut64 offset;
	const RzJson *fields;
	State *matcher;
} Inventory;

/** Do not concatenate strings across JSON field boundaries or match object keys. */
static ut32 matches(const State *matcher, const RzJson *item) {
	ut32 hits = 0;
	if (item->type == RZ_JSON_STRING) {
		ut16 current = 0;
		for (const ut8 *p = (const ut8 *)item->str_value; *p; p++) {
			current = matcher[current].next[tolower(*p)];
			hits |= matcher[current].outputs;
		}
	} else if (item->type == RZ_JSON_ARRAY || item->type == RZ_JSON_OBJECT) {
		for (const RzJson *v = item->children.first; v; v = v->next) {
			// A navigation hint is not searchable binary metadata.
			if (!v->key || strcmp(v->key, "reference_context")) {
				hits |= matches(matcher, v);
			}
		}
	}
	return hits;
}

static bool projected(const RzJson *fields, const char *key) {
	if (!fields) {
		return true;
	}
	for (const RzJson *it = fields->children.first; it; it = it->next) {
		if (!strcmp(it->str_value, key)) {
			return true;
		}
	}
	return false;
}

static bool string_encoding(const char *name) {
	const char *names[] = { "ascii", "utf8", "mutf8", "utf16le", "utf16be", "utf32le", "utf32be",
		"ibm037", "ibm290", "ebcdices", "ebcdicuk", "ebcdicus", "unknown" };
	for (size_t i = 0; name && i < RZ_ARRAY_SIZE(names); i++) {
		if (!strcmp(name, names[i])) {
			return true;
		}
	}
	return false;
}

/** Check the direction-specific xref arrays before using their degree counters. */
static bool function_references(const RzJson *row, const RzJson *fields) {
	const char *keys[] = { "callrefs", "codexrefs", "datarefs", "dataxrefs" };
	ut64 degrees[2] = { 0 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(keys); i++) {
		const RzJson *refs = json_get(row, keys[i]);
		if (!refs) {
			continue;
		}
		if (refs->type != RZ_JSON_ARRAY) {
			return false;
		}
		for (const RzJson *ref = refs->children.first; ref; ref = ref->next) {
			const RzJson *from = json_get(ref, "from"), *to = json_get(ref, "to");
			const char *type = json_string(ref, "type");
			if (!from || from->type != RZ_JSON_INTEGER || from->num.dbl_value < 0 ||
				!to || to->type != RZ_JSON_INTEGER || to->num.dbl_value < 0 || !type || ref->children.count != 3) {
				return false;
			}
			if (i < 2) {
				bool call = !strcmp(type, "CALL");
				if (!call && strcmp(type, "CODE")) {
					return false;
				}
				degrees[i] += call || i == 1;
			} else if (strcmp(type, "DATA") && (i == 3 || strcmp(type, "STRING"))) {
				return false;
			}
		}
	}
	for (size_t i = 0; i < 2; i++) {
		const char *key = i ? "indegree" : "outdegree";
		const RzJson *degree = json_get(row, key);
		if (projected(fields, key) && (!degree || degree->type != RZ_JSON_INTEGER || degree->num.dbl_value < 0 || (projected(fields, keys[i]) && degree->num.u_value != degrees[i]))) {
			return false;
		}
	}
	return true;
}

static bool section_columns(const RzJson *row) {
	const char *perm = json_string(row, "perm");
	if (perm && (strlen(perm) != 4 || !strchr("-s", perm[0]) || !strchr("-r", perm[1]) || !strchr("-w", perm[2]) || !strchr("-x", perm[3]))) {
		return false;
	}
	const RzJson *flags = json_get(row, "flags");
	if (flags && flags->type != RZ_JSON_ARRAY) {
		return false;
	}
	for (const RzJson *flag = flags ? flags->children.first : NULL; flag; flag = flag->next) {
		if (flag->type != RZ_JSON_STRING) {
			return false;
		}
	}
	return true;
}

/** Required columns are checked before matching and again after optional projection. */
static bool inventory_row(const char *command, const RzJson *row, const RzJson *fields) {
	if (!row || row->type != RZ_JSON_OBJECT || row->children.count > 48 || !command) {
		return false;
	}
	bool functions = !strcmp(command, "aflj");
	bool imports = !strcmp(command, "iij");
	bool exports = !strcmp(command, "iEj");
	bool strings = !strcmp(command, "izj") || !strcmp(command, "izzj");
	bool sections = !strcmp(command, "iSj");
	if (!functions && !imports && !exports && !strings && !sections) {
		return false;
	}
	const struct {
		const char *key;
		RzJsonType type;
		bool required;
	} columns[] = {
		{ "name", RZ_JSON_STRING, imports || exports || sections },
		{ "ordinal", RZ_JSON_INTEGER, imports || exports },
		{ "offset", RZ_JSON_INTEGER, functions },
		{ "size", RZ_JSON_INTEGER, !imports },
		{ "paddr", RZ_JSON_INTEGER, sections || strings },
		{ "vaddr", RZ_JSON_INTEGER, sections || strings },
		{ "string", RZ_JSON_STRING, strings },
		{ "length", RZ_JSON_INTEGER, strings },
		{ "perm", RZ_JSON_STRING, sections },
		{ "vsize", RZ_JSON_INTEGER, sections },
		{ "align", RZ_JSON_INTEGER, false },
		{ "type", RZ_JSON_STRING, exports || functions },
		{ "libname", RZ_JSON_STRING, false },
		{ "dname", RZ_JSON_STRING, false },
		{ "classname", RZ_JSON_STRING, false },
		{ "descriptor", RZ_JSON_STRING, false },
		{ "plt", RZ_JSON_INTEGER, false },
		{ "bind", RZ_JSON_STRING, exports },
		{ "is_imported", RZ_JSON_BOOLEAN, exports },
		{ "realname", RZ_JSON_STRING, exports },
		{ "flagname", RZ_JSON_STRING, exports },
		{ "demname", RZ_JSON_STRING, false },
		{ "lib", RZ_JSON_STRING, exports },
		{ "is-pure", RZ_JSON_BOOLEAN, functions },
		{ "noreturn", RZ_JSON_BOOLEAN, functions },
		{ "nbbs", RZ_JSON_INTEGER, functions },
		{ "minbound", RZ_JSON_INTEGER, functions },
		{ "maxbound", RZ_JSON_INTEGER, functions },
		{ "realsz", RZ_JSON_INTEGER, functions },
		{ "signature", RZ_JSON_STRING, false },
		{ "stackvars", RZ_JSON_ARRAY, false },
		{ "regvars", RZ_JSON_ARRAY, false },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(columns); i++) {
		const RzJson *v = json_get(row, columns[i].key);
		if (v ? v->type != columns[i].type || (v->type == RZ_JSON_INTEGER && v->num.dbl_value < 0 && strcmp(columns[i].key, "ordinal"))
		      : columns[i].required && projected(fields, columns[i].key)) {
			return false;
		}
	}
	if ((functions && !function_references(row, fields)) || (sections && !section_columns(row)) ||
		(exports && ((json_get(row, "is_imported") && json_get(row, "is_imported")->num.u_value) || (json_get(row, "bind") && !RZ_STR_EQ(json_string(row, "bind"), RZ_BIN_BIND_GLOBAL_STR))))) {
		return false;
	}
	if (strings) {
		const RzJson *blocks = json_get(row, "blocks");
		const char *type = json_string(row, "type"), *encoding = json_string(row, "encoding");
		const char *keys[] = { "paddr", "vaddr", "length", "size", "section", "string", "type", "encoding", "blocks", "reference_context" };
		bool hint = !strcmp(command, "izj") && projected(fields, "reference_context");
		if ((hint ? !RZ_STR_EQ(json_string(row, "reference_context"), STRING_REFERENCE) : !!json_get(row, "reference_context")) ||
			(projected(fields, "section") && !json_string(row, "section")) ||
			(projected(fields, "type") && !string_encoding(type)) ||
			(projected(fields, "encoding") && !string_encoding(encoding)) ||
			(encoding && type && strcmp(type, encoding)) ||
			(blocks && blocks->type != RZ_JSON_ARRAY)) {
			return false;
		}
		for (const RzJson *field = row->children.first; field; field = field->next) {
			bool known = false;
			for (size_t k = 0; k < RZ_ARRAY_SIZE(keys); k++) {
				known |= !strcmp(field->key, keys[k]);
			}
			if (!known) {
				return false;
			}
		}
		for (const RzJson *b = blocks ? blocks->children.first : NULL; b; b = b->next) {
			if (b->type != RZ_JSON_STRING) {
				return false;
			}
		}
	}
	if (fields) {
		for (const RzJson *field = row->children.first; field; field = field->next) {
			if (!projected(fields, field->key)) {
				return false;
			}
		}
	}
	return true;
}

static PJ *projection(const Inventory *index, const RzJson *item) {
	PJ *row = pj_new_limited(RESULT_MAX / 4);
	if (!row) {
		return NULL;
	}
	pj_o(row);
	for (const RzJson *field = item->children.first; field; field = field->next) {
		if (projected(index->fields, field->key)) {
			rz_json_to_pj(field, row, true);
		}
	}
	pj_end(row);
	return row;
}

static const char *accept_row(void *user, const RzJson *item, size_t ordinal) {
	Inventory *index = user;
	ut32 hits = index->matcher ? matches(index->matcher, item) : 1;
	PJ *row = NULL;
	size_t size = 0;
	for (size_t i = 0; hits; i++, hits >>= 1) {
		if (!(hits & 1)) {
			continue;
		}
		InventoryGroup *g = index->groups + i;
		if (g->total++ < index->offset || g->emitted >= index->limit || g->full) {
			continue;
		}
		if (!row) {
			row = projection(index, item);
			if (!pj_string(row)) {
				const char *reason = row && pj_overflowed(row) ? "inventory_item_too_large" : "resource_limit";
				pj_free(row);
				return reason;
			}
			size = strlen(pj_string(row)) + 1;
		}
		if (size > index->budget - g->bytes) {
			if (!g->emitted) {
				pj_free(row);
				return "inventory_item_too_large";
			}
			// Never skip an oversized row and then resume at a smaller one.
			g->full = true;
			continue;
		}
		pj_j(g->items, pj_string(row));
		g->bytes += size;
		g->emitted++;
	}
	pj_free(row);
	return NULL;
}

typedef struct {
	const char *command;
	RzMcpInventoryVisitor visit;
	void *user;
	size_t rows;
	size_t remaining;
} InventoryScan;

static PJ *inventory_writer(const InventoryScan *scan) {
	size_t separator = scan->rows != 0;
	size_t remaining = scan->remaining > separator ? scan->remaining - separator : 0;
	return pj_new_limited(RZ_MIN(remaining, RESULT_MAX / 4));
}

/** Consume one native row. Charge even unmatched rows and validate the tail of a full page. */
static const char *consume_row(InventoryScan *scan, PJ *j) {
	size_t bytes = rz_strbuf_length(&j->sb);
	size_t separator = scan->rows != 0;
	if (pj_overflowed(j) || bytes + separator > scan->remaining) {
		pj_free(j);
		return "inventory_budget_exceeded";
	}
	scan->remaining -= bytes + separator;
	char *text = pj_drain(j);
	if (!text) {
		return "provider_failed";
	}
	const char *error = rz_mcp_document_json(text, "invalid_inventory", "inventory_budget_exceeded");
	if (!error) {
		RzJson *item = rz_json_parse(text);
		if (!inventory_row(scan->command, item, NULL)) {
			error = "invalid_inventory";
		} else if (scan->visit) {
			error = scan->visit(scan->user, item, scan->rows);
		}
		rz_json_free(item);
	}
	free(text);
	scan->rows++;
	return error;
}

/** Preserve the Unicode block metadata of izj/izzj without buffering a whole command response. */
static bool string_blocks(PJ *j, const RzBinString *str) {
	switch (str->type) {
	case RZ_STRING_ENC_UTF8:
	case RZ_STRING_ENC_MUTF8:
	case RZ_STRING_ENC_UTF16LE:
	case RZ_STRING_ENC_UTF32LE:
		break;
	default:
		return true;
	}
	int *blocks = rz_utf_block_list((const ut8 *)str->string, -1, NULL);
	if (!blocks) {
		return false;
	}
	if (blocks[0] != 0 || blocks[1] != -1) {
		pj_ka(j, "blocks");
		for (int *b = blocks; *b != -1; b++) {
			const char *name = rz_utf_block_name(*b);
			pj_s(j, name ? name : "");
		}
		pj_end(j);
	}
	free(blocks);
	return true;
}

/** Charge both the raw spelling and the escaped row before admitting it to the matcher. */
static const char *string_row(const RzBinString *str, ut64 address, const char *section,
	InventoryScan *scan) {
	if (strlen(str->string) > RESULT_MAX / 4 || strlen(section) > RESULT_MAX / 4) {
		return "inventory_budget_exceeded";
	}
	PJ *j = inventory_writer(scan);
	if (!j) {
		return "provider_failed";
	}
	pj_o(j);
	pj_kn(j, "vaddr", address);
	pj_kn(j, "paddr", str->paddr);
	pj_kn(j, "size", str->size);
	pj_kn(j, "length", str->length);
	pj_ks(j, "section", section);
	const char *encoding = rz_str_enc_as_string(str->type);
	if (!string_encoding(encoding)) {
		encoding = "unknown";
	}
	if (!strcmp(scan->command, "izj")) {
		pj_ks(j, "reference_context", STRING_REFERENCE);
	}
	pj_ks(j, "type", encoding);
	pj_ks(j, "encoding", encoding);
	pj_ks(j, "string", str->string);
	if (pj_string(j) && !string_blocks(j, str)) {
		pj_free(j);
		return "provider_failed";
	}
	pj_end(j);
	return consume_row(scan, j);
}

/** The loader owns indexed strings. Only the whole-file search vector belongs to this call. */
static const char *scan_strings(RzCore *core, InventoryScan *scan) {
	RzBinFile *bf = rz_bin_cur(core->bin);
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	bool whole = !strcmp(scan->command, "izzj");
	if (!whole && (!bf || !obj)) {
		return "provider_failed";
	}
	RzPVector *owned = whole ? rz_core_bin_whole_strings(core, bf) : NULL;
	const RzPVector *strings = whole ? owned : rz_bin_object_get_strings(obj);
	const RzPVector *sections = obj ? rz_bin_object_get_sections_all(obj) : NULL;
	size_t n = strings ? rz_pvector_len(strings) : 0;
	bool va = core->io->va || core->bin->is_debugger;
	const char *error = NULL;
	if (!strings) {
		error = "provider_failed";
	} else if (n > MCP_INVENTORY_ROWS || (n && sections && rz_pvector_len(sections) > (1ULL << 26) / n)) {
		// Section lookup is linear in the number of sections.
		error = "inventory_budget_exceeded";
	}
	for (size_t i = 0; !error && i < n; i++) {
		const RzBinString *str = rz_pvector_at(strings, i);
		if (!str || !str->string) {
			error = "invalid_inventory";
			break;
		}
		ut64 address = obj && va ? rz_bin_object_get_vaddr(obj, str->paddr, str->vaddr) : str->paddr;
		if (!rz_bin_string_filter(core->bin, str->string, address)) {
			continue;
		}
		const RzBinSection *section = obj ? rz_bin_get_section_at(obj, str->paddr, false) : NULL;
		error = string_row(str, address, section && section->name ? section->name : "", scan);
	}
	rz_pvector_free(owned);
	return error;
}

static int inventory_function_order(const void *a, const void *b) {
	const RzAnalysisFunction *left = *(RzAnalysisFunction *const *)a;
	const RzAnalysisFunction *right = *(RzAnalysisFunction *const *)b;
	return left->addr < right->addr ? -1 : left->addr > right->addr;
}

/** Preflight all blocks before the first cost analysis allocates a block-sized buffer. */
static const char *scan_functions(RzCore *core, InventoryScan *scan) {
	RzList *list = rz_analysis_function_list(core->analysis);
	if (!list) {
		return "provider_failed";
	}
	size_t n = rz_list_length(list);
	if (!n || n > MCP_INVENTORY_ROWS) {
		return n ? "inventory_budget_exceeded" : NULL;
	}
	RzAnalysisFunction **sorted = RZ_NEWS(RzAnalysisFunction *, n);
	if (!sorted) {
		return "provider_failed";
	}
	const char *error = NULL;
	size_t used = 0, work = 1 << 20;
	ut64 bytes = MEMBER_MAX;
	RzListIter *it;
	RzAnalysisFunction *f;
	rz_list_foreach (list, it, f) {
		if (!f || !f->bbs || used >= n) {
			error = "invalid_inventory";
			goto done;
		}
		size_t blocks = rz_pvector_len(f->bbs), vars = rz_pvector_len(&f->vars);
		if (blocks > work || vars > work - blocks || (f->name && strlen(f->name) > RESULT_MAX / 4)) {
			error = "inventory_budget_exceeded";
			goto done;
		}
		work -= blocks + vars;
		void **block;
		rz_pvector_foreach (f->bbs, block) {
			const RzAnalysisBlock *bb = *block;
			if (!bb || bb->addr > UT64_MAX - bb->size) {
				error = "invalid_inventory";
				goto done;
			}
			if (bb->size > RESULT_MAX / 4 || bb->size > bytes) {
				error = "inventory_budget_exceeded";
				goto done;
			}
			bytes -= bb->size;
		}
		sorted[used++] = f;
	}
	if (used != n) {
		error = "invalid_inventory";
		goto done;
	}
	qsort(sorted, n, sizeof(*sorted), inventory_function_order);
	for (size_t i = 0; !error && i < n; i++) {
		PJ *row = inventory_writer(scan);
		if (!row || !rz_core_analysis_function_json(core, sorted[i], row)) {
			pj_free(row);
			error = "provider_failed";
			break;
		}
		error = consume_row(scan, row);
	}
done:
	free(sorted);
	return error;
}

/** Use the loader order and the same single-row encoders as the corresponding CLI lists. */
static const char *scan_loader(RzCore *core, InventoryScan *scan) {
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	bool imports = !strcmp(scan->command, "iij"), exports = !strcmp(scan->command, "iEj");
	if (!obj || (!imports && !exports && strcmp(scan->command, "iSj"))) {
		return "provider_failed";
	}
	const RzPVector *sections = rz_bin_object_get_sections_all(obj);
	const RzPVector *items = imports ? rz_bin_object_get_imports(obj) : exports ? rz_bin_object_get_symbols(obj)
										    : sections;
	if (!items) {
		return "provider_failed";
	}
	size_t n = rz_pvector_len(items);
	if (n > MCP_INVENTORY_ROWS || (n && obj->info && obj->info->bits == 16 && sections && rz_pvector_len(sections) > (1ULL << 26) / n)) {
		return "inventory_budget_exceeded";
	}
	for (size_t i = 0; i < n; i++) {
		void *item = rz_pvector_at(items, i);
		if (!item) {
			return "invalid_inventory";
		}
		if ((exports && !rz_core_sym_is_export(item)) || (!imports && !exports && ((RzBinSection *)item)->is_segment)) {
			continue;
		}
		const char *name = imports ? ((RzBinImport *)item)->name : exports ? ((RzBinSymbol *)item)->name
										   : ((RzBinSection *)item)->name;
		if (!name) {
			return "invalid_inventory";
		}
		if (strlen(name) > RESULT_MAX / 4) {
			return "inventory_budget_exceeded";
		}
		PJ *row = inventory_writer(scan);
		if (!row) {
			return "provider_failed";
		}
		bool ok = imports ? rz_core_bin_import_json(core, obj, item, row)
			: exports ? rz_core_bin_symbol_json(core, obj, item, row)
				  : rz_core_bin_section_json(core, obj, item, row);
		if (!ok) {
			pj_free(row);
			return "provider_failed";
		}
		const char *error = consume_row(scan, row);
		if (error) {
			return error;
		}
	}
	return NULL;
}

/** Report a count only after every source row was checked, including unselected rows. */
RZ_IPI const char *rz_mcp_scan_inventory(RzCore *core, const char *command, RzMcpInventoryVisitor visit, void *user, size_t *count) {
	InventoryScan scan = { command, visit, user, 0, MEMBER_MAX - 2 };
	const char *error = !strcmp(command, "aflj")                    ? scan_functions(core, &scan)
		: (!strcmp(command, "izj") || !strcmp(command, "izzj")) ? scan_strings(core, &scan)
									: scan_loader(core, &scan);
	if (!error && count) {
		*count = scan.rows;
	}
	return error;
}

static const char *prepare_inventory(Inventory *index, const RzJson *patterns, const RzJson *args) {
	const RzJson *it = patterns ? patterns->children.first : json_get(args, "pattern");
	size_t capacity = 1;
	for (size_t i = 0; i < index->count; i++) {
		InventoryGroup *g = index->groups + i;
		g->items = pj_new_limited(index->budget + 2);
		if (!g->items) {
			return "resource_limit";
		}
		pj_a(g->items);
		if (it) {
			g->pattern = it->str_value;
			size_t length = strlen(g->pattern);
			if (!length || length > 128) {
				return "invalid_pattern";
			}
			capacity += length;
			it = it->next;
		}
	}
	if (capacity == 1) {
		return NULL;
	}
	index->matcher = RZ_NEWS0(State, capacity);
	ut16 *order = RZ_NEWS(ut16, capacity);
	if (!index->matcher || !order) {
		free(order);
		return "resource_limit";
	}
	size_t used = 1;
	for (size_t i = 0; i < index->count; i++) {
		const char *text = index->groups[i].pattern;
		insert(index->matcher, &used, (const ut8 *)text, strlen(text), i, true);
	}
	transitions(index->matcher, order);
	free(order);
	return NULL;
}

/** Each keyword owns a bounded page and independently advances by its actual row count. */
RZ_IPI const char *rz_mcp_inventory(PJ *j, RzCore *core, const char *command, const RzJson *args) {
	const RzJson *patterns = json_get(args, "patterns");
	const RzJson *offset = json_get(args, "offset");
	const RzJson *limit = json_get(args, "limit");
	Inventory index = {
		.count = patterns ? patterns->children.count : 1,
		.offset = offset ? offset->num.u_value : 0,
		.limit = limit ? limit->num.u_value : 20,
		.fields = json_get(args, "fields"),
	};
	if (!index.count || index.count > MCP_SEARCH_GROUPS) {
		return "invalid_pattern";
	}
	index.budget = (RESULT_MAX / 4 - 65536) / index.count;
	const char *error = prepare_inventory(&index, patterns, args);
	if (!error) {
		error = rz_mcp_scan_inventory(core, command, accept_row, &index, NULL);
	}
	if (!error) {
		bool matched = false;
		if (patterns) {
			pj_ka(j, "groups");
		}
		for (size_t i = 0; i < index.count; i++) {
			InventoryGroup *g = index.groups + i;
			matched |= g->total != 0;
			if (patterns) {
				pj_o(j);
				pj_ks(j, "pattern", g->pattern);
			}
			pj_end(g->items);
			if (!pj_string(g->items)) {
				error = "resource_limit";
				break;
			}
			pj_k(j, "items");
			pj_j(j, pj_string(g->items));
			pj_kn(j, "offset", index.offset);
			pj_kn(j, "limit", index.limit);
			pj_kn(j, "total", g->total);
			pj_ks(j, "status", g->total ? "ok" : "no_match");
			if (g->full) {
				pj_ks(j, "reason", "page_byte_limit");
			}
			if (index.offset + g->emitted < g->total) {
				pj_kn(j, "next_offset", index.offset + g->emitted);
			} else {
				pj_knull(j, "next_offset");
			}
			if (patterns) {
				pj_end(j);
			}
		}
		if (patterns) {
			pj_end(j);
			pj_ks(j, "status", matched ? "ok" : "no_match");
		}
	}
	for (size_t i = 0; i < index.count; i++) {
		pj_free(index.groups[i].items);
	}
	free(index.matcher);
	return error;
}

/** Reserve room for 256 bytes of UTF-16 and two 64-byte windows encoded as hex. */
RZ_IPI size_t rz_mcp_search_limit(size_t limit, size_t count, bool context) {
	size_t row_bytes = context ? 896 : 64;
	return count ? RZ_MIN(limit, (RESULT_MAX / 4 - 65536) / (count * row_bytes)) : 0;
}

typedef struct {
	const RzJson *fields;
	const char *command;
	ut64 offset, limit, size, context;
	bool document, show_offset, show_encoding;
} SearchRequest;

static bool equals(const RzJson *obj, const char *key, const char *expected) {
	const char *value = json_string(obj, key);
	return value && !strcmp(value, expected);
}

static ut64 integer(const RzJson *obj, const char *key, ut64 fallback) {
	const RzJson *value = json_get(obj, key);
	return !value ? fallback : value->type == RZ_JSON_INTEGER ? value->num.u_value
								  : UT64_MAX;
}

/** Validate projected hits without reopening a member or trusting a worker-supplied file path. */
static bool valid_hits(const SearchRequest *req, const RzJson *items, const char *pattern) {
	size_t widths[] = { strlen(pattern), rz_str_utf8_get_width_utf16(pattern) - sizeof(ut16) };
	char needles[2][513];
	if (!widths[0] || widths[0] > 128 || !widths[1] || widths[1] > 256) {
		return false;
	}
	if (req->context) {
		ut16 *utf16 = rz_str_utf8_to_utf16(pattern, false);
		if (!utf16) {
			return false;
		}
		rz_hex_bin2str((const ut8 *)pattern, widths[0], needles[0]);
		rz_hex_bin2str((const ut8 *)utf16, widths[1], needles[1]);
		free(utf16);
	}
	bool wide = false;
	ut64 previous = 0;
	for (const RzJson *row = items->children.first; row; row = row->next) {
		bool utf16 = equals(row, "encoding", "utf16le");
		if (row->type != RZ_JSON_OBJECT ||
			row->children.count != (size_t)(req->show_offset + req->show_encoding + (req->context ? 2 : 0)) ||
			(req->show_encoding && !utf16 && !equals(row, "encoding", "utf8")) || (wide && !utf16)) {
			return false;
		}
		ut64 offset = integer(row, "offset", UT64_MAX);
		size_t width = req->show_encoding ? widths[utf16] : RZ_MIN(widths[0], widths[1]);
		if (req->show_offset && (offset >= req->size || width > req->size - offset || (req->show_encoding && row != items->children.first && wide == utf16 && offset <= previous))) {
			return false;
		}
		wide = utf16;
		previous = offset;
		if (!req->context) {
			continue;
		}
		ut64 first = integer(row, "context_offset", UT64_MAX);
		const char *hex = json_string(row, "context_hex");
		if (!hex || first >= req->size || (req->show_offset && first != offset - RZ_MIN(offset, req->context))) {
			return false;
		}
		size_t n = strlen(hex);
		if (n % 2 || n / 2 < width || n / 2 > 256 + 2 * req->context || n / 2 > req->size - first ||
			strspn(hex, "0123456789abcdef") != n) {
			return false;
		}
		// Projection can hide either coordinate. At least one allowed location and encoding must fit.
		bool found = false;
		ut64 start = req->show_offset ? offset : first + (first ? req->context : 0);
		ut64 last = req->show_offset ? offset : first + req->context;
		for (ut64 pos = start; !found && pos <= last && pos < req->size; pos++) {
			for (size_t k = 0; k < 2; k++) {
				if ((req->show_encoding && k != utf16) || widths[k] > req->size - pos ||
					RZ_MIN(req->size, pos + widths[k] + req->context) - first != n / 2) {
					continue;
				}
				if (!memcmp(hex + 2 * (pos - first), needles[k], 2 * widths[k])) {
					found = true;
					break;
				}
			}
		}
		if (!found) {
			return false;
		}
	}
	return true;
}

/** Recheck unprojected matches using the same bounded automaton. */
static bool valid_index_items(const SearchRequest *req, const RzJson *items, const char *pattern) {
	State *matcher = NULL;
	if (pattern && !req->fields && items->children.first) {
		size_t length = strlen(pattern);
		if (!length || length > 128) {
			return false;
		}
		matcher = RZ_NEWS0(State, length + 1);
		if (!matcher) {
			return false;
		}
		ut16 order[129];
		size_t used = 1;
		insert(matcher, &used, (const ut8 *)pattern, length, 0, true);
		transitions(matcher, order);
	}
	bool valid = true;
	const RzJson *previous = NULL;
	for (const RzJson *row = items->children.first; valid && row; row = row->next) {
		valid = inventory_row(req->command, row, req->fields) && (!matcher || matches(matcher, row));
		if (valid && !strcmp(req->command, "aflj") && projected(req->fields, "offset")) {
			const RzJson *offset = json_get(row, "offset");
			valid = !previous || offset->num.u_value > previous->num.u_value;
			previous = offset;
		}
	}
	free(matcher);
	return valid;
}

/** Every nonterminal page must advance exactly by the number of delivered rows. */
static bool valid_search_page(const SearchRequest *req, const RzJson *page, const char *pattern, bool *matched) {
	const RzJson *items = json_get(page, "items");
	const RzJson *next = json_get(page, "next_offset");
	ut64 total = integer(page, "total", UT64_MAX);
	if (!items || items->type != RZ_JSON_ARRAY || !next ||
		total > (req->document ? 2 * req->size : MCP_INVENTORY_ROWS) ||
		integer(page, "offset", UT64_MAX) != req->offset || integer(page, "limit", UT64_MAX) != req->limit ||
		!equals(page, "status", total ? "ok" : "no_match")) {
		return false;
	}
	ut64 count = items->children.count;
	ut64 expected = req->offset < total ? RZ_MIN(total - req->offset, req->limit) : 0;
	bool shortened = count < expected;
	if (count > expected || (shortened && (!count || req->document || !equals(page, "reason", "page_byte_limit"))) ||
		(!shortened && json_get(page, "reason")) ||
		(req->offset + count < total ? next->type != RZ_JSON_INTEGER || next->num.u_value != req->offset + count : next->type != RZ_JSON_NULL)) {
		return false;
	}
	*matched |= total != 0;
	if (req->document) {
		return pattern && valid_hits(req, items, pattern);
	}
	return valid_index_items(req, items, pattern);
}

/** Bind document identity, group order, status and pagination to the original request before retention. */
RZ_IPI bool rz_mcp_valid_search(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, bool search) {
	const char *kind = json_string(args, "kind");
	const RzJson *result = json_get(payload, "result");
	const RzJson *patterns = json_get(args, "patterns");
	const RzJson *partial = json_get(payload, "partial");
	const RzJson *modified = json_get(payload, "source_bytes_modified");
	const RzJson *analysis = json_get(payload, "static_analysis");
	if (!kind || !equals(payload, "target_sha256", slot->target_id) || !equals(payload, "provider", "rizin") ||
		!analysis || analysis->type != RZ_JSON_BOOLEAN || !analysis->num.u_value ||
		!modified || modified->type != RZ_JSON_BOOLEAN || modified->num.u_value) {
		return false;
	}
	SearchRequest req = {
		.document = search && !strcmp(kind, "document"),
		.offset = integer(args, "offset", 0),
		.limit = integer(args, "limit", 20),
		.fields = json_get(args, "fields"),
	};
	if (req.document) {
		const char *key = json_string(payload, "document_id");
		const char *document = json_string(payload, "document");
		const char *requested = json_string(args, "document_id");
		const char *name = json_string(args, "document");
		req.size = integer(payload, "document_size", UT64_MAX);
		if (partial || !equals(payload, "operation", "search_binary") || req.size > MEMBER_MAX ||
			rz_mcp_document_index(key, slot->analysis_id) == ENTRY_MAX ||
			(requested && strcmp(key, requested)) || !document || (name && strcmp(name, document))) {
			return false;
		}
		req.show_offset = projected(req.fields, "offset");
		req.show_encoding = projected(req.fields, "encoding");
		req.context = projected(req.fields, "context_hex") ? integer(args, "context", 0) : 0;
		req.limit = rz_mcp_search_limit(req.limit, patterns ? patterns->children.count : 1, req.context != 0);
	} else {
		req.command = search && !strcmp(kind, "strings") ? "izzj" : rz_mcp_inventory_command(kind);
		if (!req.command || !equals(payload, "operation", req.command) || !partial || partial->type != RZ_JSON_BOOLEAN ||
			json_get(payload, "document_id") || json_get(payload, "document_size") ||
			(!strcmp(kind, "functions") && !strcmp(slot->committed_profile, "none"))) {
			return false;
		}
		if (partial->num.u_value) {
			return (!strcmp(kind, "imports") || !strcmp(kind, "exports") || !strcmp(kind, "sections")) &&
				result->children.count == 2 && equals(result, "status", "unsupported") && equals(result, "reason", "loader_callback_absent");
		}
	}
	bool matched = false;
	const RzJson *groups = json_get(result, "groups");
	if (!patterns) {
		return !groups && valid_search_page(&req, result, json_string(args, "pattern"), &matched);
	}
	if (!groups || groups->type != RZ_JSON_ARRAY || groups->children.count != patterns->children.count || result->children.count != 2) {
		return false;
	}
	const RzJson *pattern = patterns->children.first;
	for (const RzJson *page = groups->children.first; page; page = page->next, pattern = pattern->next) {
		if (!equals(page, "pattern", pattern->str_value) || !valid_search_page(&req, page, pattern->str_value, &matched)) {
			return false;
		}
	}
	return equals(result, "status", matched ? "ok" : "no_match");
}
