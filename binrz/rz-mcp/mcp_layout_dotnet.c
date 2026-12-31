// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_layout.h"

// ECMA-335 II.24. Only the prefix through MethodDef needs to be decoded.
enum {
	CLR_MODULE,
	CLR_TYPE_REF,
	CLR_TYPE_DEF,
	CLR_FIELD_PTR,
	CLR_FIELD,
	CLR_METHOD_PTR,
	CLR_METHOD_DEF,
	CLR_PARAM_PTR,
	CLR_PARAM,
	CLR_MODULE_REF = 26,
	CLR_TYPE_SPEC,
	CLR_ASSEMBLY_REF = 35,
};

typedef struct {
	ut64 off, size;
	const char *name;
} Stream;

typedef struct {
	RzMcpLayout *layout;
	const RzMcpPe *pe;
	Stream strings, tables, blobs;
	ut32 count[64];
	ut64 offset[7];
	size_t stride[7];
	size_t string, blob, field, method;
} Metadata;

static ut32 index_at(const ut8 *p, size_t width) {
	return width == 4 ? rz_read_le32(p) : rz_read_le16(p);
}

static const char *string_at(const Metadata *m, const ut8 *p) {
	ut32 index = index_at(p, m->string);
	return index < m->strings.size ? rz_mcp_layout_string(m->layout->bytes + m->strings.off + index, m->strings.size - index) : NULL;
}

static bool streams(Metadata *m, ut64 off, ut32 size) {
	RzMcpLayout *l = m->layout;
	const ut8 *root = l->bytes + off;
	if (size < 20 || memcmp(root, "BSJB", 4)) {
		return false;
	}
	ut64 version_size = rz_read_le32(root + 12);
	ut64 at = 16 + version_size;
	if (!version_size || version_size > LABEL_MAX || (at & 3) || !layout_range(size, at, 4)) {
		return false;
	}
	const char *version = rz_mcp_layout_string(root + 16, version_size);
	ut16 count = rz_read_le16(root + at + 2);
	at += 4;
	Stream entries[64];
	if (!version || !count || count > RZ_ARRAY_SIZE(entries)) {
		return false;
	}
	for (size_t i = 0; i < count; i++) {
		if (!layout_range(size, at, 12)) {
			return false;
		}
		const ut8 *header = root + at;
		ut32 offset = rz_read_le32(header);
		ut32 length = rz_read_le32(header + 4);
		const char *name = rz_mcp_layout_string(header + 8, RZ_MIN(32, size - at - 8));
		if (!name || !*name || (offset & 3) || !layout_range(size, offset, length)) {
			return false;
		}
		at += 8 + ((strlen(name) + 4) & ~(size_t)3);
		entries[i] = (Stream){ off + offset, length, name };
		for (size_t k = 0; k < i; k++) {
			const Stream *s = &entries[k];
			if (!strcmp(s->name, name) || (length && s->size && s->off < off + offset + length && off + offset < s->off + s->size)) {
				return false;
			}
		}
	}
	for (size_t i = 0; i < count; i++) {
		Stream s = entries[i];
		if (s.off < off + at) {
			return false;
		}
		if (!strcmp(s.name, "#~")) {
			m->tables = s;
		} else if (!strcmp(s.name, "#Strings")) {
			m->strings = s;
		} else if (!strcmp(s.name, "#Blob")) {
			m->blobs = s;
		}
		if (rz_mcp_layout_row(l, "dotnet_stream", s.off, s.size)) {
			pj_ks(l->j, "name", s.name);
			pj_ks(l->j, "runtime_version", version);
			pj_kn(l->j, "metadata_offset", off);
			pj_end(l->j);
		}
	}
	return !l->error;
}

static bool tables(Metadata *m) {
	const ut8 *p = m->layout->bytes + m->tables.off;
	if (m->tables.size < 24 || !m->strings.size || m->layout->bytes[m->strings.off]) {
		return false;
	}
	ut64 mask = rz_read_le64(p + 8);
	ut64 at = 24;
	for (size_t i = 0; i < 64; i++) {
		if (mask & ((ut64)1 << i)) {
			if (!layout_range(m->tables.size, at, 4)) {
				return false;
			}
			m->count[i] = rz_read_le32(p + at);
			if (m->count[i] > 0xffffff) {
				return false;
			}
			at += 4;
		}
	}
	if (p[6] & 0x40) {
		at += 4;
	}
	const ut32 *n = m->count;
	if (n[CLR_FIELD_PTR] || n[CLR_METHOD_PTR] || n[CLR_PARAM_PTR]) {
		m->layout->unsupported = "clr_pointer_tables_unsupported";
		return true;
	}
	size_t str = m->string = p[6] & 1 ? 4 : 2;
	size_t guid = p[6] & 2 ? 4 : 2;
	m->blob = p[6] & 4 ? 4 : 2;
	m->field = n[CLR_FIELD] >= 65536 ? 4 : 2;
	m->method = n[CLR_METHOD_DEF] >= 65536 ? 4 : 2;
	// ResolutionScope and TypeDefOrRef each reserve two low tag bits.
	size_t scope = (n[CLR_MODULE] | n[CLR_MODULE_REF] | n[CLR_ASSEMBLY_REF] | n[CLR_TYPE_REF]) >= 16384 ? 4 : 2;
	size_t base = (n[CLR_TYPE_DEF] | n[CLR_TYPE_REF] | n[CLR_TYPE_SPEC]) >= 16384 ? 4 : 2;
	m->stride[CLR_MODULE] = 2 + str + guid * 3;
	m->stride[CLR_TYPE_REF] = scope + 2 * str;
	m->stride[CLR_TYPE_DEF] = 4 + 2 * str + base + m->field + m->method;
	m->stride[CLR_FIELD] = 2 + str + m->blob;
	m->stride[CLR_METHOD_DEF] = 8 + str + m->blob + (n[CLR_PARAM] >= 65536 ? 4 : 2);
	for (size_t i = 0; i <= CLR_METHOD_DEF; i++) {
		m->offset[i] = m->tables.off + at;
		at += (ut64)m->stride[i] * n[i];
		if (at > m->tables.size) {
			return false;
		}
	}
	return n[CLR_TYPE_DEF] || (!n[CLR_FIELD] && !n[CLR_METHOD_DEF]);
}

static bool references(Metadata *m) {
	RzMcpLayout *l = m->layout;
	const unsigned scopes[] = { CLR_MODULE, CLR_MODULE_REF, CLR_ASSEMBLY_REF, CLR_TYPE_REF };
	size_t stride = m->stride[CLR_TYPE_REF];
	size_t width = stride - 2 * m->string;
	if (m->count[CLR_TYPE_REF] > 262144) {
		l->error = "layout_budget_exceeded";
		return false;
	}
	for (ut32 i = 0; i < m->count[CLR_TYPE_REF]; i++) {
		ut64 pos = m->offset[CLR_TYPE_REF] + i * stride;
		const ut8 *row = l->bytes + pos;
		ut32 scope = index_at(row, width);
		unsigned table = scopes[scope & 3];
		ut32 rid = scope >> 2;
		const char *name = string_at(m, row + width);
		const char *ns = string_at(m, row + width + m->string);
		if (!name || !*name || !ns || (scope && !rid) || rid > m->count[table]) {
			return false;
		}
		if (l->dotnet_name && strcmp(l->dotnet_name, name)) {
			continue;
		}
		if (rz_mcp_layout_row(l, "dotnet_reference", pos, stride)) {
			pj_kn(l->j, "token", 0x01000000 | (i + 1));
			pj_ks(l->j, "name", name);
			pj_ks(l->j, "namespace", ns);
			if (rid) {
				pj_kn(l->j, "scope_token", (table << 24) | rid);
			} else {
				pj_knull(l->j, "scope_token");
			}
			pj_end(l->j);
		}
	}
	return !l->error;
}

typedef struct {
	ut64 offset;
	ut32 length, generic, parameters;
	ut8 flags;
} Signature;

static bool compressed(const ut8 *b, ut64 end, ut64 *at, ut32 *value) {
	if (*at >= end || b[*at] >= 0xe0) {
		return false;
	}
	const ut8 *p = b + *at;
	size_t width = p[0] < 0x80 ? 1 : p[0] < 0xc0 ? 2
						     : 4;
	if (width > end - *at) {
		return false;
	}
	*value = width == 1 ? p[0] : width == 2 ? rz_read_be16(p) & 0x3fff
						: rz_read_be32(p) & 0x1fffffff;
	*at += width;
	return true;
}

// Read counts without interpreting element type bytes as resolved type names.
static bool signature(const Metadata *m, const ut8 *p, bool method, Signature *sig) {
	ut64 at = index_at(p, m->blob);
	const ut8 *b = m->layout->bytes + m->blobs.off;
	if (!at || !compressed(b, m->blobs.size, &at, &sig->length) ||
		sig->length < 2 || !layout_range(m->blobs.size, at, sig->length)) {
		return false;
	}
	sig->offset = m->blobs.off + at;
	ut64 end = at + sig->length;
	sig->flags = b[at++];
	if (!method) {
		return sig->flags == 6;
	}
	if ((sig->flags & 0x10) && !compressed(b, end, &at, &sig->generic)) {
		return false;
	}
	return compressed(b, end, &at, &sig->parameters) && sig->parameters < end - at;
}

static void method_body(Metadata *m, const ut8 *row) {
	RzMcpLayout *l = m->layout;
	ut32 rva = rz_read_le32(row);
	ut16 impl = rz_read_le16(row + 4);
	pj_kn(l->j, "rva", rva);
	pj_kn(l->j, "implementation_flags", impl);
	if (!rva || (impl & 7)) {
		pj_ks(l->j, "body", rva ? "non_il" : "absent");
		return;
	}
	ut64 off, available;
	if (rz_mcp_pe_locate(m->pe, rva, 1, &off, &available)) {
		const ut8 *p = l->bytes + off;
		ut32 header = 0, length = 0;
		if ((p[0] & 3) == 2) {
			header = 1;
			length = p[0] >> 2;
		} else if ((p[0] & 3) == 3 && available >= 12) {
			header = (rz_read_le16(p) >> 12) * 4;
			length = rz_read_le32(p + 4);
		}
		if ((header == 1 || header >= 12) && layout_range(available, header, length)) {
			pj_ks(l->j, "body", header == 1 ? "tiny_il" : "fat_il");
			pj_kn(l->j, "il_offset", l->base + off + header);
			pj_kn(l->j, "il_size", length);
			return;
		}
	}
	pj_ks(l->j, "body", "invalid");
	l->unsupported = "invalid_clr_method_body";
}

static bool definitions(Metadata *m) {
	RzMcpLayout *l = m->layout;
	bool methods = !strcmp(l->category, "dotnet_method");
	bool types = !strcmp(l->category, "dotnet_type");
	unsigned table = methods ? CLR_METHOD_DEF : CLR_FIELD;
	size_t stride = m->stride[CLR_TYPE_DEF];
	ut32 count = m->count[CLR_TYPE_DEF];
	if (count + (types ? 0 : m->count[table]) > 262144) {
		l->error = "layout_budget_exceeded";
		return false;
	}
	for (ut32 i = 0; i < count; i++) {
		ut64 off = m->offset[CLR_TYPE_DEF] + i * stride;
		const ut8 *row = l->bytes + off;
		const char *name = string_at(m, row + 4);
		const char *ns = string_at(m, row + 4 + m->string);
		const ut8 *lists = row + stride - m->field - m->method;
		ut32 field = index_at(lists, m->field);
		ut32 method = index_at(lists + m->field, m->method);
		ut32 next_field = i + 1 < count ? index_at(lists + stride, m->field) : m->count[CLR_FIELD] + 1;
		ut32 next_method = i + 1 < count ? index_at(lists + stride + m->field, m->method) : m->count[CLR_METHOD_DEF] + 1;
		if (!name || !*name || !ns || (!i && (field != 1 || method != 1)) ||
			!field || field > next_field || next_field > m->count[CLR_FIELD] + 1 ||
			!method || method > next_method || next_method > m->count[CLR_METHOD_DEF] + 1) {
			return false;
		}
		if (l->dotnet_name && strcmp(l->dotnet_name, name)) {
			continue;
		}
		ut32 token = 0x02000000 | (i + 1);
		if (types) {
			if (rz_mcp_layout_row(l, "dotnet_type", off, stride)) {
				pj_kn(l->j, "token", token);
				pj_ks(l->j, "name", name);
				pj_ks(l->j, "namespace", ns);
				pj_kn(l->j, "flags", rz_read_le32(row));
				pj_kn(l->j, "fields", next_field - field);
				pj_kn(l->j, "methods", next_method - method);
				pj_end(l->j);
			}
			continue;
		}
		ut32 end = methods ? next_method : next_field;
		for (ut32 rid = methods ? method : field; rid < end; rid++) {
			ut64 pos = m->offset[table] + (rid - 1) * m->stride[table];
			const ut8 *member = l->bytes + pos;
			const ut8 *label = member + (methods ? 8 : 2);
			const char *key = string_at(m, label);
			Signature sig = { 0 };
			if (!key || !*key || !signature(m, label + m->string, methods, &sig)) {
				return false;
			}
			if (rz_mcp_layout_row(l, l->category, pos, m->stride[table])) {
				pj_kn(l->j, "token", (table << 24) | rid);
				pj_ks(l->j, "name", key);
				pj_kn(l->j, "flags", rz_read_le16(label - 2));
				pj_kn(l->j, "declaring_token", token);
				pj_ks(l->j, "declaring_type", name);
				pj_ks(l->j, "namespace", ns);
				pj_kn(l->j, "signature_offset", l->base + sig.offset);
				pj_kn(l->j, "signature_size", sig.length);
				if (methods) {
					pj_kn(l->j, "parameters", sig.parameters);
					pj_kn(l->j, "generic_parameters", sig.generic);
					pj_kb(l->j, "has_this", sig.flags & 0x20);
					method_body(m, member);
				}
				pj_end(l->j);
			}
			if (l->error) {
				return false;
			}
		}
	}
	return !l->error;
}

/** Inspect CLR metadata only for explicit .NET layout requests, never load an assembly. */
RZ_IPI bool rz_mcp_layout_dotnet(RzMcpLayout *l, const RzMcpPe *pe, ut64 off, ut32 size) {
	if (size < 72) {
		return false;
	}
	const ut8 *header = l->bytes + off;
	ut32 length = rz_read_le32(header);
	ut32 rva = rz_read_le32(header + 8);
	ut32 bytes = rz_read_le32(header + 12);
	ut64 root;
	Metadata m = { .layout = l, .pe = pe };
	if (length < 72 || length > size || !rva || !rz_mcp_pe_locate(pe, rva, bytes, &root, NULL) || !streams(&m, root, bytes)) {
		return false;
	}
	if (!strcmp(l->category, "dotnet_stream")) {
		return true;
	}
	if (!m.tables.name) {
		l->unsupported = "clr_compressed_tables_absent";
		return true;
	}
	if (!tables(&m)) {
		return false;
	}
	return l->unsupported || (!strcmp(l->category, "dotnet_reference") ? references(&m) : definitions(&m));
}
