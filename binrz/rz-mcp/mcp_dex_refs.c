// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#include "mcp_documents.h"
#include "../../librz/arch/isa/dalvik/opcode.h"

typedef enum {
	NO_POOL,
	METHOD,
	FIELD,
	TYPE,
	STRING,
} Pool;

static const char *const names[] = { NULL, "method", "field", "type", "string" };

typedef struct {
	ut64 document, size;
	ut64 offset;
	ut32 index;
} Match;

typedef struct {
	char *caller;
	char *symbol;
	ut32 method;
	ut32 pool_index;
	ut64 site;
	ut64 pool_offset;
	ut8 opcode;
	Pool kind;
	Match matches[MCP_DEX_MATCHES];
	size_t count;
} Reference;

typedef struct {
	Reference refs[MCP_DOCUMENT_PAGE];
	Reference *sorted[MCP_DOCUMENT_PAGE];
	size_t count, indexed, total, limit;
	ut64 offset;
	size_t invalid, unsupported, steps, definitions, omitted, scanned, bytes, current_size;
	const char *filter;
	const char *limited;
} Scan;

static Pool pool_kind(ut8 op) {
	if ((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78) || op == 0xfa || op == 0xfb) {
		return METHOD;
	}
	if (op >= 0x52 && op <= 0x6d) {
		return FIELD;
	}
	if (op == 0x1c || op == 0x1f || op == 0x20 || (op >= 0x22 && op <= 0x25)) {
		return TYPE;
	}
	return op == 0x1a || op == 0x1b ? STRING : NO_POOL;
}

/** Recheck the decoded opcode family, instruction span and pool index width. */
RZ_IPI bool rz_mcp_valid_dex_opcode(const RzJson *row, ut64 available) {
	const RzJson *op = json_get(row, "opcode_byte"), *idx = json_get(row, "pool_index");
	const char *opcode = json_string(row, "opcode"), *kind = json_string(row, "kind");
	if (!op || op->type != RZ_JSON_INTEGER || op->num.u_value > UT8_MAX ||
		!idx || idx->type != RZ_JSON_INTEGER || !opcode || !kind) {
		return false;
	}
	ut8 byte = op->num.u_value;
	Pool pool = pool_kind(byte);
	return pool && !strcmp(kind, names[pool]) && !strcmp(opcode, dalvik_opcodes[byte].name) &&
		available >= dalvik_opcodes[byte].len && idx->num.u_value <= (byte == 0x1b ? UT32_MAX : UT16_MAX);
}

// Do not decode switch tables or array data as executable instructions.
static size_t width(const ut8 *p, size_t left) {
	if (left < 2) {
		return 0;
	}
	if (p[0] || !p[1]) {
		return p[0] == 0xff ? 4 : dalvik_opcodes[p[0]].len;
	}
	if (left < 4) {
		return 0;
	}
	ut64 size = rz_read_le16(p + 2);
	switch (p[1]) {
	case 1:
		return 8 + size * 4;
	case 2:
		return 4 + size * 8;
	case 3:
		if (left < 8 || !size) {
			return 0;
		}
		size *= rz_read_le32(p + 4);
		return size > left ? 0 : 8 + size + (size & 1);
	default:
		return 0;
	}
}

static bool valid_name(const char *s) {
	return s && strlen(s) <= LABEL_MAX && rz_str_is_utf8(s);
}

static char *resolve(RzBinDex *dex, Pool kind, ut32 index, ut64 *offset) {
	char *key = NULL;
	switch (kind) {
	case METHOD: {
		if (index >= rz_pvector_len(dex->method_ids)) {
			return NULL;
		}
		DexMethodId *method = rz_pvector_at(dex->method_ids, index);
		if (method->proto_idx >= rz_pvector_len(dex->proto_ids)) {
			return NULL;
		}
		DexProtoId *proto = rz_pvector_at(dex->proto_ids, method->proto_idx);
		if (proto->type_list_size > 255) {
			return NULL;
		}
		for (ut32 i = 0; i < proto->type_list_size; i++) {
			if (proto->type_list[i] >= dex->type_ids_size) {
				return NULL;
			}
		}
		*offset = dex->method_ids_offset + 8ULL * index;
		key = rz_bin_dex_resolve_method_by_idx(dex, index);
		break;
	}
	case FIELD:
		*offset = dex->field_ids_offset + 8ULL * index;
		key = rz_bin_dex_resolve_field_by_idx(dex, index);
		break;
	case TYPE:
		*offset = dex->type_ids_offset + 4ULL * index;
		key = rz_bin_dex_resolve_type_id_by_idx(dex, index);
		break;
	case STRING:
		*offset = dex->string_ids_offset + 4ULL * index;
		key = rz_bin_dex_resolve_string_by_idx(dex, index);
		break;
	default:
		break;
	}
	if (!valid_name(key)) {
		free(key);
		return NULL;
	}
	return key;
}

static void scan_code(Scan *s, RzBinDex *dex, DexEncodedMethod *m, const ut8 *bytes,
	size_t size, const char *caller) {
	ut64 site = m->code_offset;
	if (site < 16 || site > size || m->code_size > size - site ||
		2ULL * rz_read_le32(bytes + site - 4) != m->code_size) {
		s->invalid++;
		return;
	}
	for (size_t left = m->code_size; left;) {
		if (s->steps >= MCP_DEX_STEPS) {
			s->limited = "instruction_limit";
			return;
		}
		s->steps++;
		const ut8 *p = bytes + site;
		ut8 op = *p;
		Pool kind = pool_kind(op);
		size_t length = width(p, left);
		if (!length || length > left || (kind && length < 4)) {
			s->invalid++;
			return;
		}
		if (op >= 0xe3 && op <= 0xf9) {
			// Optimized bytecode has a different pool model; stop at the first unknown.
			s->unsupported++;
			return;
		}
		if (op >= 0xfa) {
			s->unsupported++; // additional proto, call-site and handle pools are not resolved
		}
		if (kind && (!s->filter || !strcmp(s->filter, names[kind])) &&
			s->total++ >= s->offset && s->count < s->limit) {
			Reference *ref = &s->refs[s->count++];
			ref->caller = rz_str_dup(caller);
			ref->method = m->method_idx;
			ref->site = site;
			ref->opcode = op;
			ref->kind = kind;
			ref->pool_index = op == 0x1b ? rz_read_le32(p + 2) : rz_read_le16(p + 2);
			ref->symbol = resolve(dex, kind, ref->pool_index, &ref->pool_offset);
			if (!ref->symbol || !ref->caller) {
				s->invalid++;
			} else if (kind != STRING) {
				s->sorted[s->indexed++] = ref;
			}
		}
		left -= length;
		site += length;
	}
}

static bool owned_by(RzBinDex *dex, Pool kind, ut64 idx, ut16 owner) {
	if (kind == METHOD && idx < rz_pvector_len(dex->method_ids)) {
		const DexMethodId *m = rz_pvector_at(dex->method_ids, idx);
		return m->class_idx == owner;
	}
	if (kind == FIELD && idx < rz_pvector_len(dex->field_ids)) {
		const DexFieldId *f = rz_pvector_at(dex->field_ids, idx);
		return f->class_idx == owner;
	}
	return false;
}

static void callers(Scan *s, RzBinDex *dex, const RzJson *args, const ut8 *bytes, size_t size) {
	const char *klass = json_string(args, "class");
	const char *method = json_string(args, "method");
	const char *proto = json_string(args, "prototype");
	void **it;
	rz_pvector_foreach (dex->class_defs, it) {
		DexClassDef *def = *it;
		char *name = rz_bin_dex_resolve_class_by_idx(dex, def->class_idx);
		bool match = valid_name(name);
		if (!match) {
			s->invalid++;
		}
		match = match && (!klass || !strcmp(klass, name));
		free(name);
		if (!match) {
			continue;
		}
		RzList *lists[] = { def->direct_methods, def->virtual_methods };
		for (size_t i = 0; i < RZ_ARRAY_SIZE(lists); i++) {
			RzListIter *iter;
			DexEncodedMethod *m;
			rz_list_foreach (lists[i], iter, m) {
				if (s->limited) {
					return;
				}
				if (!m->code_offset) {
					continue;
				}
				if (!owned_by(dex, METHOD, m->method_idx, def->class_idx)) {
					s->invalid++;
					continue;
				}
				ut64 pos;
				char *key = resolve(dex, METHOD, m->method_idx, &pos);
				DexMethodId *id = rz_pvector_at(dex->method_ids, m->method_idx);
				char *label = method ? rz_bin_dex_resolve_string_by_idx(dex, id->name_idx) : NULL;
				char *signature = proto && key ? rz_bin_dex_resolve_proto_by_idx(dex, id->proto_idx) : NULL;
				if (!key) {
					s->invalid++;
				} else if ((!method || (label && !strcmp(method, label))) &&
					(!proto || (signature && !strcmp(proto, signature)))) {
					scan_code(s, dex, m, bytes, size, key);
				}
				free(key);
				free(label);
				free(signature);
			}
		}
	}
}

static int compare_ref(const void *a, const void *b) {
	const Reference *x = *(Reference *const *)a, *y = *(Reference *const *)b;
	return x->kind == y->kind ? strcmp(x->symbol, y->symbol) : (int)x->kind - (int)y->kind;
}

// Look up declarations against just the requested page. Never retain a second DEX index.
static void candidate(Scan *s, RzBinDex *dex, Pool kind, ut32 idx, ut64 offset, ut64 doc) {
	if (s->definitions >= MCP_DEX_DEFINITIONS) {
		s->limited = "declaration_limit";
		return;
	}
	s->definitions++;
	ut64 pool_offset;
	char *key = resolve(dex, kind, idx, &pool_offset);
	if (!key) {
		s->invalid++;
		return;
	}
	Reference probe = { .kind = kind, .symbol = key };
	Reference *ptr = &probe;
	size_t lo = 0, hi = s->indexed;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (compare_ref(&s->sorted[mid], &ptr) < 0) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	// Only the first equal key owns the matches while scanning declarations.
	if (lo < s->indexed && !compare_ref(&s->sorted[lo], &ptr)) {
		Reference *ref = s->sorted[lo];
		if (ref->count < MCP_DEX_MATCHES) {
			ref->matches[ref->count] = (Match){ doc, s->current_size, offset, idx };
		}
		ref->count++;
	}
	free(key);
}

static void declarations(Scan *s, RzBinDex *dex, ut64 doc) {
	void **it;
	rz_pvector_foreach (dex->class_defs, it) {
		DexClassDef *def = *it;
		if (s->limited) {
			return;
		}
		candidate(s, dex, TYPE, def->class_idx, def->offset, doc);
		RzList *lists[] = { def->direct_methods, def->virtual_methods,
			def->static_fields, def->instance_fields };
		for (size_t i = 0; i < RZ_ARRAY_SIZE(lists); i++) {
			RzListIter *iter;
			void *item;
			rz_list_foreach (lists[i], iter, item) {
				if (s->limited) {
					return;
				}
				DexEncodedMethod *m = i < 2 ? item : NULL;
				DexEncodedField *f = i >= 2 ? item : NULL;
				ut64 idx = m ? m->method_idx : f->field_idx;
				Pool kind = m ? METHOD : FIELD;
				if (owned_by(dex, kind, idx, def->class_idx)) {
					candidate(s, dex, kind, idx, m ? m->offset : f->offset, doc);
				} else {
					s->invalid++;
				}
			}
		}
	}
}

static void siblings(Scan *s, RzMcp *mcp, zip_t *archive, zip_int64_t source) {
	zip_int64_t count = zip_get_num_entries(archive, 0);
	for (zip_int64_t i = 0; i < count; i++) {
		const char *name = zip_get_name(archive, i, 0);
		if (source == i || !name || !rz_str_endswith_icase(name, ".dex")) {
			continue;
		}
		zip_stat_t st;
		if (s->limited || s->scanned + s->omitted >= MCP_DEX_FILES ||
			zip_stat_index(archive, i, 0, &st) || st.size > MEMBER_MAX - s->bytes) {
			s->omitted++;
			continue;
		}
		size_t size = 0;
		ut8 *bytes = rz_mcp_read_member(archive, i, &size);
		s->bytes += st.size;
		RzBinDex *dex = bytes ? rz_mcp_parse_dex(mcp, bytes, size) : NULL;
		if (dex) {
			s->current_size = size;
			declarations(s, dex, i);
			s->scanned++;
			rz_bin_dex_free(dex);
		} else {
			s->omitted++;
		}
		free(bytes);
	}
}

static void emit(PJ *j, Scan *s, const RzMcp *mcp, ut64 source) {
	bool partial = s->invalid || s->limited || s->omitted || s->unsupported;
	pj_ko(j, "result");
	pj_ks(j, "scope", MCP_POOL_SCOPE);
	pj_kn(j, "instruction_steps", s->steps);
	pj_kn(j, "declarations_checked", s->definitions);
	pj_kn(j, "dex_scanned", s->scanned);
	pj_kn(j, "dex_omitted", s->omitted);
	pj_kn(j, "invalid", s->invalid);
	pj_kn(j, "unsupported", s->unsupported);
	pj_kb(j, "truncated", s->limited != NULL);
	if (s->limited) {
		pj_ks(j, "scan_stop", s->limited);
	}
	pj_ka(j, "items");
	char id[192];
	size_t shown = 0;
	for (; shown < s->count; shown++) {
		if (rz_strbuf_length(&j->sb) > MCP_DOCUMENT_BYTES - MCP_DOCUMENT_RESERVE) {
			break;
		}
		Reference *ref = &s->refs[shown];
		pj_o(j);
		rz_mcp_document_key(id, mcp, source);
		pj_ks(j, "document_id", id);
		pj_ks(j, "caller", ref->caller ? ref->caller : "");
		pj_kn(j, "method_index", ref->method);
		pj_kn(j, "site", ref->site);
		pj_kn(j, "opcode_byte", ref->opcode);
		pj_ks(j, "opcode", dalvik_opcodes[ref->opcode].name);
		pj_ks(j, "kind", names[ref->kind]);
		pj_kn(j, "pool_index", ref->pool_index);
		const char *state = "invalid_pool_entry";
		if (ref->symbol) {
			pj_kn(j, "pool_offset", ref->pool_offset);
			pj_ks(j, "symbol", ref->symbol);
			state = ref->kind == STRING ? "literal" : ref->count > 1 ? "ambiguous"
				: !ref->count                                    ? "unresolved"
				: (s->omitted || s->limited || s->invalid)       ? "candidate"
										 : "declared";
		}
		if (ref->kind != STRING && ref->count != 1) {
			partial = true;
		}
		pj_ks(j, "status", state);
		pj_kn(j, "match_count", ref->count);
		pj_ka(j, "matches");
		for (size_t k = 0; k < RZ_MIN(ref->count, MCP_DEX_MATCHES); k++) {
			const Match *match = ref->matches + k;
			pj_o(j);
			rz_mcp_document_key(id, mcp, match->document);
			pj_ks(j, "document_id", id);
			pj_kn(j, "document_size", match->size);
			pj_kn(j, "index", match->index);
			pj_kn(j, "declaration_offset", match->offset);
			pj_kb(j, "cross_document", match->document != source);
			pj_end(j);
		}
		pj_end(j);
		pj_kb(j, "matches_truncated", ref->count > MCP_DEX_MATCHES);
		pj_end(j);
	}
	pj_end(j);
	if (shown < s->count) {
		pj_ks(j, "reason", "page_byte_limit");
	}
	pj_ks(j, "status", partial ? "partial" : s->total ? "ok"
							  : "no_match");
	pj_kn(j, "total", s->total);
	pj_kn(j, "offset", s->offset);
	pj_kn(j, "limit", s->limit);
	if (s->offset + shown < s->total) {
		pj_kn(j, "next_offset", s->offset + shown);
	} else {
		pj_knull(j, "next_offset");
	}
	pj_end(j);
	pj_kb(j, "partial", partial);
}

RZ_IPI bool rz_mcp_dex_refs(PJ *j, RzMcp *mcp, const RzJson *args, zip_t *archive,
	zip_int64_t source, const ut8 *bytes, size_t size, const char **error) {
	Scan *s = RZ_NEW0(Scan);
	RzBinDex *dex = rz_mcp_parse_dex(mcp, bytes, size);
	if (!s || !dex) {
		free(s);
		rz_bin_dex_free(dex);
		*error = "Expected a standard DEX source document";
		return false;
	}
	const RzJson *offset = json_get(args, "offset"), *limit = json_get(args, "limit");
	s->offset = offset ? offset->num.u_value : 0;
	s->limit = limit ? limit->num.u_value : 20;
	s->filter = json_string(args, "reference_kind");
	if (s->filter && !strcmp(s->filter, "jni")) {
		bool ok = rz_mcp_jni(j, mcp, args, archive, source, dex, size);
		rz_bin_dex_free(dex);
		free(s);
		return ok;
	}
	s->scanned = 1;
	s->current_size = s->bytes = size;
	callers(s, dex, args, bytes, size);
	if (s->indexed) {
		qsort(s->sorted, s->indexed, sizeof(Reference *), compare_ref);
		declarations(s, dex, source);
	}
	rz_bin_dex_free(dex);
	if (archive && s->indexed) {
		siblings(s, mcp, archive, source);
	}
	// Fan out repeated pool entries once, not once per declaration.
	for (size_t i = 1; i < s->indexed; i++) {
		if (!compare_ref(&s->sorted[i - 1], &s->sorted[i])) {
			Reference *prev = s->sorted[i - 1], *ref = s->sorted[i];
			ref->count = prev->count;
			memcpy(ref->matches, prev->matches, sizeof(ref->matches));
		}
	}
	emit(j, s, mcp, source);
	for (size_t i = 0; i < s->count; i++) {
		free(s->refs[i].caller);
		free(s->refs[i].symbol);
	}
	free(s);
	return true;
}
