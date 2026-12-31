// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_pdb.h"
#include "../../librz/bin/pdb/tpi.h"

typedef struct {
	PJ *j;
	RzPdbTpiStream *stream;
	RzStrBuf text;
	ut32 path[16];
	size_t remaining;
	const char *reason;
} TypeView;

static bool describe(TypeView *v, ut32 index, size_t depth, ut64 *size);

static bool incomplete(TypeView *v, const char *reason) {
	v->reason = reason;
	return false;
}

/** Qualifiers belong to the node they modify, not necessarily the pointee. */
static void qualifiers(TypeView *v, bool immutable, bool vol, bool unaligned, bool restricted) {
	const char *keys[] = { "const", "volatile", "unaligned", "restrict" };
	bool present[] = { immutable, vol, unaligned, restricted };
	pj_ka(v->j, "qualifiers");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(keys); i++) {
		if (present[i]) {
			pj_s(v->j, keys[i]);
			rz_strbuf_appendf(&v->text, "%s ", keys[i]);
		}
	}
	pj_end(v->j);
}

static bool child(TypeView *v, const char *key, ut32 index, size_t depth, ut64 *size) {
	pj_ko(v->j, key);
	bool ok = describe(v, index, depth + 1, size);
	pj_end(v->j);
	return ok;
}

/** Keep signature order even if no local symbol for an argument survives. */
static bool procedure(TypeView *v, const RzPdbTpiType *t, size_t depth) {
	PJ *j = v->j;
	ut32 list, ret, count;
	RzPdbTpiCallingConvention cc;
	if (t->kind == TpiKind_MFUNCTION) {
		const Tpi_LF_MFcuntion *m = t->data;
		pj_ks(j, "kind", "member_function");
		pj_kn(j, "class_type_index", m->class_type);
		pj_kn(j, "this_type_index", m->this_type);
		list = m->arglist;
		ret = m->return_type;
		count = m->parm_count;
		cc = m->func_attr.calling_convention;
	} else {
		const Tpi_LF_Procedure *p = t->data;
		pj_ks(j, "kind", "procedure");
		list = p->arg_list;
		ret = p->return_type;
		count = p->parm_count;
		cc = p->func_attr.calling_convention;
	}
	pj_kn(j, "argument_list_index", list);
	pj_kn(j, "parameter_count", count);
	pj_kn(j, "calling_convention_code", cc);
	const char *convention = rz_bin_pdb_calling_convention_as_string(cc);
	if (convention) {
		pj_ks(j, "calling_convention", convention);
	}
	RzPdbTpiType *args = rz_bin_pdb_get_type_by_index(v->stream, list);
	if (!args || args->kind != TpiKind_ARGLIST || !args->data) {
		return incomplete(v, "invalid_argument_list");
	}
	const Tpi_LF_Arglist *a = args->data;
	bool variadic = a->count && !a->arg_type[a->count - 1];
	if (count != a->count && !(variadic && count == a->count - 1)) {
		return incomplete(v, "parameter_count_mismatch");
	}
	pj_kb(j, "variadic", variadic);
	rz_strbuf_append(&v->text, "fn(");
	pj_ka(j, "parameters");
	ut64 ignored;
	for (ut32 i = 0; i < a->count; i++) {
		if (i) {
			rz_strbuf_append(&v->text, ", ");
		}
		if (variadic && i == a->count - 1) {
			rz_strbuf_append(&v->text, "...");
			break;
		}
		pj_o(j);
		bool ok = describe(v, a->arg_type[i], depth + 1, &ignored);
		pj_end(j);
		if (!ok) {
			pj_end(j);
			return false;
		}
	}
	pj_end(j);
	rz_strbuf_append(&v->text, ") -> ");
	return child(v, "returns", ret, depth, &ignored);
}

/** Walk only type references. Named records terminate at their index, including self-referential structs. */
static bool describe(TypeView *v, ut32 index, size_t depth, ut64 *size) {
	PJ *j = v->j;
	*size = 0;
	pj_kn(j, "type_index", index);
	if (depth >= RZ_ARRAY_SIZE(v->path) || !v->remaining ||
		rz_strbuf_length(&v->text) >= 4096 || !pj_string(j) || rz_strbuf_length(&j->sb) >= MCP_DEBUG_PAGE_BYTES) {
		return incomplete(v, "type_expansion_limit");
	}
	for (size_t i = 0; i < depth; i++) {
		if (v->path[i] == index) {
			return incomplete(v, "cyclic_type_reference");
		}
	}
	v->remaining--;
	v->path[depth] = index;
	RzPdbTpiType *t = rz_bin_pdb_get_type_by_index(v->stream, index);
	if (!t || !t->data) {
		return incomplete(v, "missing_type_reference");
	}
	pj_kn(j, "leaf", t->leaf);
	ut64 inner;
	switch (t->kind) {
	case TpiKind_SIMPLE_TYPE:
	case TpiKind_CLASS:
	case TpiKind_UNION:
	case TpiKind_ENUM: {
		const char *name = rz_bin_pdb_get_type_name(t);
		if (!name || !*name || strlen(name) > 1024 || !rz_str_is_utf8(name) ||
			(t->kind == TpiKind_SIMPLE_TYPE && (!strncmp(name, "unknown_t", 9) || index >= 0x800))) {
			return incomplete(v, "unavailable_type_name");
		}
		if (t->kind == TpiKind_SIMPLE_TYPE) {
			const Tpi_LF_SimpleType *st = t->data;
			*size = st->size;
			pj_ks(j, "kind", "primitive");
			if (index >> 8) {
				pj_kn(j, "pointer_mode", index >> 8);
			}
		} else {
			pj_ks(j, "kind", t->kind == TpiKind_ENUM ? "enum" : t->kind == TpiKind_UNION ? "union"
												     : "record");
			pj_kb(j, "forward", rz_bin_pdb_type_is_fwdref(t));
			if (t->kind != TpiKind_ENUM) {
				*size = rz_bin_pdb_get_type_val(t);
			}
		}
		pj_ks(j, "name", name);
		rz_strbuf_append(&v->text, name);
		break;
	}
	case TpiKind_POINTER: {
		const Tpi_LF_Pointer *p = t->data;
		const char *modes[] = { "pointer", "lvalue_reference", "member_pointer", "method_pointer", "rvalue_reference" };
		if (p->ptr_attr.ptrmode >= RZ_ARRAY_SIZE(modes)) {
			return incomplete(v, "unsupported_pointer_mode");
		}
		const char *mode = modes[p->ptr_attr.ptrmode];
		pj_ks(j, "kind", mode);
		if (p->containing_class) {
			pj_kn(j, "class_type_index", p->containing_class);
		}
		qualifiers(v, p->ptr_attr.const_, p->ptr_attr.volatile_, p->ptr_attr.unaligned, p->ptr_attr.restrict_);
		*size = p->ptr_attr.size;
		rz_strbuf_appendf(&v->text, "%s<", mode);
		if (!child(v, "pointee", p->utype, depth, &inner)) {
			return false;
		}
		rz_strbuf_append(&v->text, ">");
		break;
	}
	case TpiKind_MODIFIER: {
		const Tpi_LF_Modifier *m = t->data;
		pj_ks(j, "kind", "modifier");
		qualifiers(v, m->umodifier.const_, m->umodifier.volatile_, m->umodifier.unaligned, false);
		if (!child(v, "base", m->modified_type, depth, size)) {
			return false;
		}
		break;
	}
	case TpiKind_ARRAY: {
		Tpi_LF_Array *a = t->data;
		pj_ks(j, "kind", "array");
		pj_kn(j, "index_type", a->index_type);
		if (rz_vector_len(&a->dimensions) != 1) {
			return incomplete(v, "unsupported_array_dimensions");
		}
		*size = *(const ut32 *)rz_vector_index_ptr(&a->dimensions, 0);
		rz_strbuf_append(&v->text, "array<");
		if (!child(v, "element", a->element_type, depth, &inner)) {
			return false;
		}
		ut64 stride = a->stride ? a->stride : inner;
		if (stride) {
			pj_kn(j, "stride_bytes", stride);
			if (*size % stride) {
				return incomplete(v, "inconsistent_array_stride");
			}
			pj_kn(j, "element_count", *size / stride);
		}
		rz_strbuf_appendf(&v->text, ", %" PFMT64u " bytes>", *size);
		break;
	}
	case TpiKind_BITFIELD: {
		const Tpi_LF_Bitfield *b = t->data;
		pj_ks(j, "kind", "bitfield");
		pj_kn(j, "bit_offset", b->position);
		pj_kn(j, "bit_width", b->length);
		rz_strbuf_appendf(&v->text, "bits<%u:%u, ", b->position, b->length);
		if (!child(v, "base", b->base_type, depth, &inner)) {
			return false;
		}
		if (inner && inner <= UT64_MAX / 8 && b->position + b->length > inner * 8) {
			return incomplete(v, "invalid_bit_range");
		}
		rz_strbuf_append(&v->text, ">");
		break;
	}
	case TpiKind_PROCEDURE:
	case TpiKind_MFUNCTION:
		return procedure(v, t, depth);
	default:
		return incomplete(v, "unsupported_type_leaf");
	}
	if (*size) {
		pj_kn(j, "size_bytes", *size);
	}
	return true;
}

/** Emit a bounded structural description and a readable spelling, never a fabricated C declaration. */
RZ_IPI bool rz_mcp_pdb_reference(PJ *j, RzPdbTpiStream *stream, const char *key, ut32 index) {
	TypeView view = { .j = j, .stream = stream, .remaining = 128 };
	rz_strbuf_init(&view.text);
	char detail[48];
	rz_strf(detail, "%s_detail", key);
	pj_ko(j, detail);
	ut64 size;
	bool ok = describe(&view, index, 0, &size);
	if (!ok) {
		pj_ks(j, "reason", view.reason);
	}
	pj_end(j);
	if (ok) {
		pj_ks(j, key, rz_strbuf_get(&view.text));
	} else {
		pj_knull(j, key);
	}
	rz_strbuf_fini(&view.text);
	return ok;
}
