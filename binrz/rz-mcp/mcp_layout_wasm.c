// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#include "mcp_layout.h"
#include <rz_endian.h>
#include <rz_util/rz_buf.h>

/** Decode a bounded unsigned LEB32. WebAssembly permits non-minimal encodings. */
static bool wasm_uint(RzBuffer *buf, ut64 *pos, ut64 end, ut32 *value) {
	*value = 0;
	for (unsigned shift = 0; shift <= 28; shift += 7) {
		ut8 b;
		if (*pos >= end || !rz_buf_read8_at(buf, *pos, &b) || (shift == 28 && b > 15)) {
			return false;
		}
		(*pos)++;
		*value |= (ut32)(b & 127) << shift;
		if (!(b & 128)) {
			return true;
		}
	}
	return false;
}

typedef struct {
	ut64 pos, end;
} Span;

typedef struct {
	ut32 count;
	const ut8 *types;
} Values;

typedef struct {
	Values parameters, results;
	ut64 offset;
} Signature;

typedef struct {
	RzBuffer *buf;
	RzMcpLayout *layout;
	Span sections[14];
	RzVector signatures;
	ut32 functions, start;
	size_t budget;
} Module;

/** Check section and function-body framing, not the semantics of WebAssembly instructions. */
static const char *scan_sections(RzBuffer *buf, ut64 size, Module *module) {
	// Tag precedes global; DataCount precedes code. Custom sections may appear anywhere.
	static const ut8 order[] = { 0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13, 11, 6 };
	ut8 previous = 0;
	ut64 pos = 8;
	ut32 functions = 0, bodies = 0;
	for (size_t sections = 0; pos < size; sections++) {
		if (sections >= 65536) {
			return "layout_budget_exceeded";
		}
		ut64 off = pos;
		ut8 id;
		ut32 length;
		if (!rz_buf_read8_at(buf, pos++, &id) || !wasm_uint(buf, &pos, size, &length) ||
			length > size - pos) {
			return "invalid_wasm_section";
		}
		if (id > 13) {
			return "unsupported_wasm_section";
		}
		ut64 end = pos + length;
		if (id && (!length || order[id] <= previous)) {
			return "invalid_wasm_section";
		}
		if (id) {
			previous = order[id];
		}
		if (module) {
			module->sections[id] = (Span){ pos, end };
			RzMcpLayout *l = module->layout;
			if (rz_mcp_layout_row(l, "section", off, end - off)) {
				pj_kn(l->j, "section_id", id);
				pj_kn(l->j, "payload_offset", pos);
				pj_kn(l->j, "payload_size", length);
				pj_end(l->j);
			}
		}
		if (id == 0) {
			ut32 name;
			if (!wasm_uint(buf, &pos, end, &name) || name > end - pos) {
				return "invalid_wasm_section";
			}
		} else if (id == 3 || id == 10) {
			ut32 count;
			if (!wasm_uint(buf, &pos, end, &count) || count > end - pos) {
				return "invalid_wasm_section";
			}
			if (count > 262144) {
				return "layout_budget_exceeded";
			}
			if (id == 3) {
				functions = count;
			} else {
				bodies = count;
			}
			for (ut32 i = 0; i < count; i++) {
				ut32 value;
				if (!wasm_uint(buf, &pos, end, &value)) {
					return "invalid_wasm_section";
				}
				if (id == 10) {
					ut8 last;
					if (value < 2 || value > end - pos || !rz_buf_read8_at(buf, pos + value - 1, &last) || last != 0x0b) {
						return "invalid_wasm_body";
					}
					pos += value;
				}
			}
			if (pos != end) {
				return "invalid_wasm_section";
			}
		}
		pos = end;
	}
	return functions == bodies ? NULL : "invalid_wasm_function_count";
}

/** Preflight standalone targets before handing them to the loader. */
RZ_IPI const char *rz_mcp_wasm_layout(RzBuffer *buf, ut64 size) {
	return scan_sections(buf, size, NULL);
}

static bool number(Module *m, Span *s, ut32 *out) {
	return wasm_uint(m->buf, &s->pos, s->end, out);
}

/** Charge nested vectors before traversing them, including off-page rows. */
static bool count_items(Module *m, Span *s, ut32 *count) {
	if (!number(m, s, count) || *count > s->end - s->pos) {
		return false;
	}
	if (*count > m->budget) {
		m->layout->error = "layout_budget_exceeded";
		return false;
	}
	m->budget -= *count;
	return true;
}

static bool unsupported(Module *m, const char *reason) {
	m->layout->unsupported = reason;
	return false;
}

static const char *value_type(ut8 byte) {
	switch (byte) {
	case 0x7f: return "i32";
	case 0x7e: return "i64";
	case 0x7d: return "f32";
	case 0x7c: return "f64";
	case 0x7b: return "v128";
	case 0x70: return "funcref";
	case 0x6f: return "externref";
	default: return NULL;
	}
}

static bool read_values(Module *m, Span *s, Values *v) {
	if (!count_items(m, s, &v->count)) {
		return false;
	}
	if (v->count > 128) {
		m->layout->error = "layout_budget_exceeded";
		return false;
	}
	v->types = m->layout->bytes + s->pos;
	for (ut32 i = 0; i < v->count; i++) {
		if (!value_type(v->types[i])) {
			return unsupported(m, "unsupported_wasm_value_type");
		}
	}
	s->pos += v->count;
	return true;
}

static void emit_values(PJ *j, const char *name, const Values *v) {
	pj_ka(j, name);
	for (ut32 i = 0; i < v->count; i++) {
		pj_s(j, value_type(v->types[i]));
	}
	pj_end(j);
}

static void emit_signature(PJ *j, const Signature *sig, ut32 index) {
	pj_kn(j, "type_index", index);
	pj_kn(j, "type_offset", sig->offset);
	emit_values(j, "parameters", &sig->parameters);
	emit_values(j, "results", &sig->results);
}

static bool signatures(Module *m, Span s) {
	ut32 count;
	if (!count_items(m, &s, &count)) {
		return false;
	}
	RzMcpLayout *l = m->layout;
	for (ut32 i = 0; i < count; i++) {
		Signature sig = { .offset = s.pos };
		if (s.pos >= s.end) {
			return false;
		}
		if (l->bytes[s.pos++] != 0x60) {
			return unsupported(m, "unsupported_wasm_type_form");
		}
		if (!read_values(m, &s, &sig.parameters) || !read_values(m, &s, &sig.results) ||
			!rz_vector_push(&m->signatures, &sig)) {
			return false;
		}
		if (rz_mcp_layout_row(l, "wasm_type", sig.offset, s.pos - sig.offset)) {
			emit_signature(l->j, &sig, i);
			pj_end(l->j);
		}
	}
	return s.pos == s.end;
}

/** Names are length-prefixed UTF-8; never silently truncate at an embedded NUL. */
static bool read_name(Module *m, Span *s, char *name) {
	ut32 size;
	if (!number(m, s, &size) || size > s->end - s->pos) {
		return false;
	}
	if (size > LABEL_MAX) {
		m->layout->error = "layout_budget_exceeded";
		return false;
	}
	memcpy(name, m->layout->bytes + s->pos, size);
	name[size] = 0;
	s->pos += size;
	if (memchr(name, 0, size)) {
		return unsupported(m, "unsupported_wasm_embedded_nul");
	}
	return rz_str_is_utf8(name);
}

static bool function_row(Module *m, ut32 type, ut64 off, ut64 size, const char *module,
	const char *name, ut64 instructions, ut32 locals) {
	if (type >= rz_vector_len(&m->signatures)) {
		return false;
	}
	const Signature *sig = rz_vector_index_ptr(&m->signatures, type);
	bool start = m->functions == m->start;
	if ((start && (sig->parameters.count || sig->results.count)) ||
		locals > UT32_MAX - sig->parameters.count) {
		return false;
	}
	RzMcpLayout *l = m->layout;
	if (rz_mcp_layout_row(l, "wasm_function", off, size)) {
		PJ *j = l->j;
		pj_kn(j, "function_index", m->functions);
		pj_kb(j, "start", start);
		pj_kb(j, "imported", module != NULL);
		emit_signature(j, sig, type);
		if (module) {
			pj_ks(j, "module", module);
			pj_ks(j, "import", name);
		} else {
			pj_kn(j, "instruction_offset", instructions);
			pj_kn(j, "local_count", locals);
		}
		pj_end(j);
	}
	m->functions++;
	return !l->error;
}

/** Consume non-function imports without changing the module function index. */
static bool skip_import(Module *m, Span *s, ut8 kind) {
	ut32 flags, min, max;
	const ut8 *data = m->layout->bytes;
	switch (kind) {
	case 1:
		if (s->pos >= s->end || (data[s->pos] != 0x70 && data[s->pos] != 0x6f)) {
			return unsupported(m, "unsupported_wasm_table_type");
		}
		s->pos++;
		break;
	case 2:
		break;
	case 3:
		if (s->end - s->pos < 2 || !value_type(data[s->pos++]) || data[s->pos++] > 1) {
			return false;
		}
		return true;
	case 4:
		return number(m, s, &flags) && !flags && number(m, s, &min) && min < rz_vector_len(&m->signatures);
	default:
		return false;
	}
	if (!number(m, s, &flags)) {
		return false;
	}
	if (flags > 1 && !(kind == 2 && flags == 3)) {
		return unsupported(m, "unsupported_wasm_limits");
	}
	return number(m, s, &min) && (!flags || (number(m, s, &max) && max >= min));
}

static bool imports(Module *m, Span s) {
	ut32 count;
	if (!count_items(m, &s, &count)) {
		return false;
	}
	for (ut32 i = 0; i < count; i++) {
		char module[LABEL_MAX + 1], name[LABEL_MAX + 1];
		ut64 off = s.pos;
		if (!read_name(m, &s, module) || !read_name(m, &s, name) || s.pos >= s.end) {
			return false;
		}
		ut8 kind = m->layout->bytes[s.pos++];
		if (kind) {
			if (!skip_import(m, &s, kind)) {
				return false;
			}
		} else {
			ut32 type;
			if (!number(m, &s, &type) || !function_row(m, type, off, s.pos - off, module, name, 0, 0)) {
				return false;
			}
		}
	}
	return s.pos == s.end;
}

/** Walk declarations and code in lockstep. Local groups are never expanded. */
static bool definitions(Module *m, Span types, Span code) {
	ut32 count = 0, bodies = 0;
	if ((types.end && !count_items(m, &types, &count)) ||
		(code.end && !number(m, &code, &bodies)) || count != bodies) {
		return false;
	}
	for (ut32 i = 0; i < count; i++) {
		ut32 type, size, groups, locals = 0;
		if (!number(m, &types, &type) || !number(m, &code, &size) || size > code.end - code.pos) {
			return false;
		}
		Span body = { code.pos, code.pos + size };
		if (!count_items(m, &body, &groups)) {
			return false;
		}
		for (ut32 k = 0; k < groups; k++) {
			ut32 n;
			if (!number(m, &body, &n) || n > UT32_MAX - locals || body.pos >= body.end ||
				!value_type(m->layout->bytes[body.pos++])) {
				return false;
			}
			locals += n;
		}
		if (body.pos >= body.end || !function_row(m, type, code.pos, size, NULL, NULL, body.pos, locals)) {
			return false;
		}
		code.pos = body.end;
	}
	return types.pos == types.end && code.pos == code.end;
}

static bool exports(Module *m, Span s) {
	static const char *const kinds[] = { "function", "table", "memory", "global", "tag" };
	ut32 count;
	if (!count_items(m, &s, &count)) {
		return false;
	}
	RzMcpLayout *l = m->layout;
	for (ut32 i = 0; i < count; i++) {
		char name[LABEL_MAX + 1];
		ut64 off = s.pos;
		ut32 index;
		if (!read_name(m, &s, name) || s.pos >= s.end) {
			return false;
		}
		ut8 kind = l->bytes[s.pos++];
		if (kind >= RZ_ARRAY_SIZE(kinds) || !number(m, &s, &index) || (!kind && index >= m->functions)) {
			return false;
		}
		if (rz_mcp_layout_row(l, "wasm_export", off, s.pos - off)) {
			pj_ks(l->j, "name", name);
			pj_ks(l->j, "export_kind", kinds[kind]);
			pj_kn(l->j, "index", index);
			pj_end(l->j);
		}
	}
	return s.pos == s.end;
}

/** Decode i32.const as a 32-bit table offset, preserving signed LEB padding. */
static bool table_offset(Module *m, Span *s, ut32 *value) {
	const ut8 *data = m->layout->bytes;
	if (s->pos >= s->end) {
		return false;
	}
	if (data[s->pos++] != 0x41) {
		return unsupported(m, "unsupported_wasm_element_offset");
	}
	*value = 0;
	for (unsigned shift = 0; shift <= 28 && s->pos < s->end; shift += 7) {
		ut8 b = data[s->pos++];
		if (shift == 28 && b > 7 && (b < 0x78 || b > 0x7f)) {
			return false;
		}
		*value |= (ut32)(b & 127) << shift;
		if (!(b & 128)) {
			if ((b & 64) && shift < 28) {
				*value |= UT32_MAX << (shift + 7);
			}
			if (s->pos >= s->end) {
				return false;
			}
			return data[s->pos++] == 11 || unsupported(m, "unsupported_wasm_element_offset");
		}
	}
	return false;
}

/** Preserve overlapping initializers as separate declarations, never as resolved call edges. */
static bool elements(Module *m, Span s) {
	ut32 count;
	if (!count_items(m, &s, &count)) {
		return false;
	}
	RzMcpLayout *l = m->layout;
	for (ut32 i = 0; i < count; i++) {
		ut32 flags, table = 0, base = 0, length;
		if (!number(m, &s, &flags)) {
			return false;
		}
		if (flags > 3) {
			return unsupported(m, "unsupported_wasm_element_expression");
		}
		bool active = !(flags & 1);
		if ((flags == 2 && !number(m, &s, &table)) || (active && !table_offset(m, &s, &base)) ||
			(flags && (s.pos >= s.end || l->bytes[s.pos++])) || !count_items(m, &s, &length) ||
			(length && length - 1 > UT32_MAX - base)) {
			return false;
		}
		for (ut32 k = 0; k < length; k++) {
			ut32 index;
			ut64 off = s.pos;
			if (!number(m, &s, &index) || index >= m->functions) {
				return false;
			}
			if (rz_mcp_layout_row(l, "wasm_element", off, s.pos - off)) {
				pj_kn(l->j, "segment_index", i);
				pj_kn(l->j, "element_index", k);
				pj_kn(l->j, "function_index", index);
				pj_ks(l->j, "mode", active ? "active" : flags == 1 ? "passive"
										   : "declarative");
				if (active) {
					pj_kn(l->j, "table_index", table);
					pj_kn(l->j, "slot", base + k);
				}
				pj_end(l->j);
			}
		}
	}
	return s.pos == s.end;
}

/** Read module-local declarations directly from a document, including archive members. */
RZ_IPI bool rz_mcp_layout_wasm(RzMcpLayout *l) {
	if (l->size < 8) {
		l->error = "invalid_wasm_header";
		return false;
	}
	if (rz_read_le32(l->bytes + 4) != 1) {
		l->unsupported = "unsupported_wasm_version";
		return true;
	}
	Module m = { .layout = l, .start = UT32_MAX, .budget = 262144 };
	m.buf = rz_buf_new_with_pointers(l->bytes, l->size, false);
	if (!m.buf) {
		return false;
	}
	rz_vector_init(&m.signatures, sizeof(Signature), NULL, NULL);
	l->error = scan_sections(m.buf, l->size, &m);
	bool ok = !l->error;
	if (l->error && !strcmp(l->error, "unsupported_wasm_section")) {
		l->unsupported = l->error;
		l->error = NULL;
	}
	if (ok && l->category && !strncmp(l->category, "wasm_", 5)) {
		Span *s = m.sections;
		ok = (!s[8].end || (number(&m, &s[8], &m.start) && s[8].pos == s[8].end)) &&
			(!s[1].end || signatures(&m, s[1])) &&
			(!s[2].end || imports(&m, s[2])) &&
			definitions(&m, s[3], s[10]) &&
			(!s[8].end || m.start < m.functions) &&
			(!s[7].end || exports(&m, s[7])) &&
			(strcmp(l->category, "wasm_element") || !s[9].end || elements(&m, s[9]));
	}
	rz_vector_fini(&m.signatures);
	rz_buf_free(m.buf);
	return ok || l->unsupported;
}
