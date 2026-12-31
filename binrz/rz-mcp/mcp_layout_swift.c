// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_layout.h"

typedef struct {
	const ut8 *p;
	ut64 va, off, size;
} View;

typedef struct {
	RzMcpLayout *layout;
	bool be;
} Image;

/** Collect only file-backed ranges; relative references are evaluated after all sections are known. */
RZ_IPI bool rz_mcp_swift_section(RzMcpLayout *l, const char *name, ut64 va, ut64 off, ut64 size) {
	if (!l->swift || !size) {
		return true;
	}
	if (!layout_range(l->size, off, size) || size > UT64_MAX - va) {
		return false;
	}
	bool types = name && (!strcmp(name, "__swift5_types") || !strcmp(name, "swift5_type_metadata") || !strcmp(name, ".swift5_type_metadata"));
	RzMcpSwiftSection section = { va, off, size, types };
	if (rz_vector_len(&l->sections) >= 65536 || !rz_vector_push(&l->sections, &section)) {
		l->error = "layout_budget_exceeded";
		return false;
	}
	return true;
}

static int by_va(const void *a, const void *b, void *user) {
	const RzMcpSwiftSection *x = a, *y = b;
	return (x->va > y->va) - (x->va < y->va);
}

static View view(const Image *image, const RzMcpSwiftSection *section, ut64 delta) {
	const RzMcpLayout *l = image->layout;
	ut64 off = section->off + delta;
	return (View){ l->bytes + l->base + off, section->va + delta, off, section->size - delta };
}

/** Resolve a signed field-relative displacement in VA space, never across slice boundaries. */
static bool relative(const Image *image, View source, ut64 field, View *target) {
	if (!layout_range(source.size, field, 4)) {
		return false;
	}
	st64 distance = (st32)rz_read_ble32(source.p + field, image->be);
	ut64 va = source.va + field;
	if (!distance || (distance < 0 ? va < (ut64)-distance : va > UT64_MAX - (ut64)distance)) {
		return false;
	}
	va += distance;
	RzVector *sections = &image->layout->sections;
	size_t lo = 0, hi = rz_vector_len(sections);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		const RzMcpSwiftSection *s = rz_vector_index_ptr(sections, mid);
		if (va < s->va) {
			hi = mid;
		} else if (va - s->va >= s->size) {
			lo = mid + 1;
		} else {
			*target = view(image, s, va - s->va);
			return true;
		}
	}
	return false;
}

static const char *label(const Image *image, View source, ut64 field) {
	View text;
	if (!relative(image, source, field, &text) || !text.p[0]) {
		return NULL;
	}
	return rz_mcp_layout_string(text.p, text.size);
}

static const char *kind_name(unsigned kind) {
	switch (kind) {
	case 16: return "class";
	case 17: return "struct";
	case 18: return "enum";
	default: return NULL;
	}
}

/** Reflection strings can contain binary symbolic references, including embedded NUL bytes. */
static void type_reference(PJ *j, View ref, ut64 base) {
	pj_kn(j, "type_reference_offset", base + ref.off);
	for (size_t i = 0; i < RZ_MIN(ref.size, LABEL_MAX + 1); i++) {
		if (!ref.p[i]) {
			if (i && rz_str_is_utf8((const char *)ref.p)) {
				pj_ks(j, "type_mangling", (const char *)ref.p);
			}
			return;
		}
		if (ref.p[i] < 32) {
			pj_kb(j, "symbolic_reference", true);
			return;
		}
	}
}

static bool descriptor(const Image *image, View table, size_t index) {
	RzMcpLayout *l = image->layout;
	ut64 field = index * 4;
	ut32 link = rz_read_ble32(table.p + field, image->be);
	if (link & 3) {
		l->unsupported = "swift_indirect_type_reference";
		return true;
	}
	View type;
	if (!relative(image, table, field, &type) || type.size < 20) {
		return false;
	}
	ut32 flags = rz_read_ble32(type.p, image->be);
	unsigned kind = flags & 31;
	const char *role = kind_name(kind);
	if (!role) {
		l->unsupported = "swift_descriptor_kind";
		return true;
	}
	size_t header = kind == 16 ? 44 : 28;
	const char *name = label(image, type, 8);
	if (!name || type.size < header) {
		return false;
	}
	const char *module = NULL;
	View parent;
	ut32 context = rz_read_ble32(type.p + 4, image->be);
	if (context && !(context & 1) && relative(image, type, 4, &parent) && parent.size >= 12 &&
		!(rz_read_ble32(parent.p, image->be) & 31)) {
		module = label(image, parent, 8);
	}
	ut64 declared = rz_read_ble32(type.p + (kind == 16 ? 36 : 20), image->be);
	if (kind == 18) {
		declared = (declared & 0xffffff) + rz_read_ble32(type.p + 24, image->be);
	}
	View fields = { 0 };
	ut32 count = 0;
	ut16 stride = 0;
	if (rz_read_ble32(type.p + 16, image->be)) {
		if (!relative(image, type, 16, &fields) || fields.size < 16) {
			return false;
		}
		stride = rz_read_ble16(fields.p + 10, image->be);
		count = rz_read_ble32(fields.p + 12, image->be);
		if (stride < 12 || count > (fields.size - 16) / stride) {
			return false;
		}
	}
	if (declared != count) {
		l->swift_incomplete = true;
	}
	PJ *j = l->j;
	bool matches = !l->swift_name || !strcmp(name, l->swift_name);
	if (matches && rz_mcp_layout_row(l, "swift_type", type.off, header)) {
		pj_ks(j, "name", name);
		pj_ks(j, "type_kind", role);
		pj_kn(j, "va", type.va);
		pj_kn(j, "reference_offset", l->base + table.off + field);
		pj_kn(j, "flags", flags);
		pj_kb(j, "generic", flags & 0x80);
		pj_kn(j, "declared_fields", declared);
		pj_kn(j, "reflected_fields", count);
		if (fields.p) {
			pj_kn(j, "field_descriptor_offset", l->base + fields.off);
		}
		if (module) {
			pj_ks(j, "module", module);
		}
		pj_end(j);
	}
	if (!strcmp(l->category, "swift_type")) {
		return !l->error;
	}
	for (ut32 i = 0; i < count && !l->error; i++) {
		ut64 pos = 16 + (ut64)i * stride;
		ut32 attributes = rz_read_ble32(fields.p + pos, image->be);
		const char *member = label(image, fields, pos + 8);
		View ref = { 0 };
		if (rz_read_ble32(fields.p + pos + 4, image->be) && !relative(image, fields, pos + 4, &ref)) {
			return false;
		}
		if (!member) {
			l->swift_incomplete = true;
		}
		if (!matches) {
			if (++l->work > MCP_LAYOUT_STEPS) {
				l->error = "layout_budget_exceeded";
				return false;
			}
			continue;
		}
		if (rz_mcp_layout_row(l, "swift_field", fields.off + pos, stride)) {
			pj_ks(j, "owner", name);
			pj_ks(j, "type_kind", role);
			pj_kn(j, "descriptor_offset", l->base + type.off);
			pj_kn(j, "index", i);
			if (member) {
				pj_ks(j, "name", member);
			} else {
				pj_knull(j, "name");
			}
			if (module) {
				pj_ks(j, "module", module);
			}
			pj_kn(j, "flags", attributes);
			pj_kb(j, kind == 18 ? "indirect_case" : "mutable", attributes & (kind == 18 ? 1 : 2));
			if (ref.p) {
				type_reference(j, ref, l->base);
			}
			pj_end(j);
		}
	}
	return !l->error;
}

RZ_IPI bool rz_mcp_swift_finish(RzMcpLayout *l, bool be, bool relocatable) {
	if (!l->swift) {
		return true;
	}
	RzMcpSwiftSection *section;
	bool found = false;
	rz_vector_foreach (&l->sections, section) {
		found |= section->types;
	}
	if (!found || relocatable) {
		if (found) {
			l->unsupported = "swift_unapplied_relocations";
		}
		rz_vector_clear(&l->sections);
		return true;
	}
	rz_vector_sort(&l->sections, by_va, false, NULL);
	ut64 end = 0;
	rz_vector_foreach (&l->sections, section) {
		if (section->va < end) {
			return false;
		}
		end = section->va + section->size;
	}
	Image image = { l, be };
	rz_vector_foreach (&l->sections, section) {
		if (!section->types) {
			continue;
		}
		if (section->size % 4) {
			return false;
		}
		View table = view(&image, section, 0);
		for (size_t i = 0; i < table.size / 4; i++) {
			if (++l->work > MCP_LAYOUT_STEPS) {
				l->error = "layout_budget_exceeded";
				return false;
			}
			if (!descriptor(&image, table, i)) {
				return false;
			}
		}
	}
	rz_vector_clear(&l->sections);
	return true;
}
