// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_abi.h"
#include <rz_type.h>

static const char *const dwarf_regs[] = {
	"rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp",
	"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
};

/** Shared register numbering for DWARF expressions and the supervisor. */
RZ_IPI int rz_mcp_dwarf_register(const char *name) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(dwarf_regs); i++) {
		if (name && !strcmp(name, dwarf_regs[i])) {
			return (int)i;
		}
	}
	return -1;
}

/** GPR slots only; vector arguments are not interleaved with this sequence. */
RZ_IPI const RzMcpGprAbi *rz_mcp_gpr_abi(const char *cc) {
	static const char *const ms_args[] = { "rcx", "rdx", "r8", "r9" };
	static const char *const sysv_args[] = { "rdi", "rsi", "rdx", "rcx", "r8", "r9" };
	static const char *const ms_clobbers[] = { "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", NULL };
	static const char *const sysv_clobbers[] = { "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", NULL };
	static const RzMcpGprAbi ms = { ms_args, ms_clobbers, RZ_ARRAY_SIZE(ms_args), 32 };
	static const RzMcpGprAbi sysv = { sysv_args, sysv_clobbers, RZ_ARRAY_SIZE(sysv_args), 0 };
	return RZ_STR_EQ(cc, "ms") ? &ms : RZ_STR_EQ(cc, "amd64") ? &sysv
								  : NULL;
}

/** Resolve only scalar integer and pointer classes; an unknown class shifts every following slot. */
static bool integer_class(const RzBinDwarfInfo *info, const RzBinDwarfDie *die, bool *callback) {
	for (int depth = 0; depth < 16; depth++) {
		const RzBinDwarfAttr *type = rz_bin_dwarf_die_get_attr(die, DW_AT_type);
		die = type ? ht_up_find(info->die_by_offset, rz_bin_dwarf_attr_udata(type), NULL) : NULL;
		if (!die) {
			return false;
		}
		const RzBinDwarfAttr *size = rz_bin_dwarf_die_get_attr(die, DW_AT_byte_size);
		switch (die->tag) {
		case DW_TAG_pointer_type:
			if (callback) {
				const RzBinDwarfAttr *ref = rz_bin_dwarf_die_get_attr(die, DW_AT_type);
				const RzBinDwarfDie *base = ref ? ht_up_find(info->die_by_offset, rz_bin_dwarf_attr_udata(ref), NULL) : NULL;
				*callback = base && base->tag == DW_TAG_subroutine_type;
			}
			return !size || rz_bin_dwarf_attr_udata(size) == 8;
		case DW_TAG_base_type: {
			const RzBinDwarfAttr *encoding = rz_bin_dwarf_die_get_attr(die, DW_AT_encoding);
			if (!encoding || !size || !rz_bin_dwarf_attr_udata(size) || rz_bin_dwarf_attr_udata(size) > 8) {
				return false;
			}
			ut64 enc = rz_bin_dwarf_attr_udata(encoding);
			return enc == DW_ATE_signed || enc == DW_ATE_unsigned || enc == DW_ATE_signed_char ||
				enc == DW_ATE_unsigned_char || enc == DW_ATE_boolean;
		}
		case DW_TAG_typedef:
		case DW_TAG_const_type:
		case DW_TAG_volatile_type:
		case DW_TAG_restrict_type:
			break;
		default:
			return false;
		}
	}
	return false;
}

/** Match the exact entry DIE and verify parameter order against the original child records. */
static const char *call_signature(const RzMcpCallSite *call, RzMcpSignature *sig) {
	RzAnalysisDebugInfo *debug = rz_analysis_get_debug_info(call->core->analysis);
	RzBinObject *obj = rz_bin_cur_object(call->core->bin);
	ut64 shift;
	bool relocated;
	if (!call->slots || call->target == UT64_MAX || !obj || !debug || !debug->dw ||
		!debug->dw->info || !debug->function_by_addr || !rz_bin_dwarf_address_shift(obj, &shift, &relocated)) {
		return NULL;
	}
	const RzAnalysisDwarfFunction *fn = ht_up_find(debug->function_by_addr, call->target - shift, NULL);
	if (!fn || fn->low_pc != call->target - shift) {
		return NULL;
	}
	sig->decl = fn;
	const RzBinDwarfInfo *info = debug->dw->info;
	const RzBinDwarfDie *die = ht_up_find(info->die_by_offset, fn->offset, NULL);
	const RzBinDwarfCompUnit *unit = die ? ht_up_find(info->unit_by_offset, die->unit_offset, NULL) : NULL;
	if (!unit || unit->hdr.encoding.address_size != 8 || fn->is_method || fn->is_virtual ||
		rz_bin_dwarf_die_get_attr(die, DW_AT_abstract_origin) ||
		rz_bin_dwarf_die_get_attr(die, DW_AT_specification)) {
		return "unsupported_declaration";
	}
	const RzBinDwarfAttr *cc = rz_bin_dwarf_die_get_attr(die, DW_AT_calling_convention);
	if (cc && rz_bin_dwarf_attr_udata(cc) != DW_CC_normal) {
		return "unsupported_calling_convention";
	}
	if (rz_bin_dwarf_die_get_attr(die, DW_AT_type) && !integer_class(info, die, NULL)) {
		return "unsupported_return_class";
	}
	if (rz_vector_len(&fn->variables) > 4096) {
		return "signature_budget";
	}
	const RzAnalysisDwarfVariable *v;
	rz_vector_foreach (&fn->variables, v) {
		if (v->kind == RZ_ANALYSIS_VAR_KIND_FORMAL_PARAMETER) {
			if (sig->count >= call->slots + MCP_STACK_SLOTS) {
				return "signature_budget";
			}
			sig->params[sig->count++] = v;
		}
	}
	int seen = 0;
	for (size_t i = die->index + 1; die->has_children && i < rz_vector_len(&unit->dies); i++) {
		if (i - die->index > 4096) {
			return "signature_budget";
		}
		const RzBinDwarfDie *child = rz_vector_index_ptr(&unit->dies, i);
		if (child->depth <= die->depth) {
			break;
		}
		if (child->depth != die->depth + 1 || child->tag != DW_TAG_formal_parameter) {
			continue;
		}
		if (seen >= sig->count || sig->params[seen++]->offset != child->offset) {
			return "incomplete_parameters";
		}
		if (rz_bin_dwarf_die_get_attr(child, DW_AT_artificial) || !integer_class(info, child, &sig->callback[seen - 1])) {
			return "unsupported_parameter_class";
		}
	}
	if (seen != sig->count) {
		return "incomplete_parameters";
	}
	sig->mapped = true;
	return NULL;
}

/** A formal parameter alone does not establish what an individual caller supplied. */
static const RzBinDwarfDie *call_site_die(const RzMcpCallSite *call, const RzMcpSignature *sig, const RzBinDwarfCompUnit **owner, const char **reason) {
	RzAnalysisDebugInfo *debug = rz_analysis_get_debug_info(call->core->analysis);
	ut64 shift;
	bool relocated;
	if (!sig->decl || !debug || !debug->dw || !debug->function_by_addr ||
		!rz_bin_dwarf_address_shift(rz_bin_cur_object(call->core->bin), &shift, &relocated)) {
		return NULL;
	}
	const RzBinDwarfInfo *info = debug->dw->info;
	const RzAnalysisDwarfFunction *caller = ht_up_find(debug->function_by_addr, call->entry - shift, NULL);
	const RzBinDwarfDie *die = caller ? ht_up_find(info->die_by_offset, caller->offset, NULL) : NULL;
	const RzBinDwarfCompUnit *unit = die ? ht_up_find(info->unit_by_offset, die->unit_offset, NULL) : NULL;
	if (!unit || unit->hdr.encoding.version != 5 || unit->hdr.encoding.address_size != 8 || !die->has_children) {
		return NULL;
	}
	const RzBinDwarfDie *found = NULL;
	for (size_t i = die->index + 1; i < rz_vector_len(&unit->dies); i++) {
		const RzBinDwarfDie *child = rz_vector_index_ptr(&unit->dies, i);
		if (child->depth <= die->depth) {
			break;
		}
		if (i - die->index > 4096) {
			*reason = "call_site_scan_limit";
			return NULL;
		}
		if (child->tag != DW_TAG_call_site || child->depth != die->depth + 1) {
			continue;
		}
		const RzBinDwarfAttr *pc = rz_bin_dwarf_die_get_attr(child, DW_AT_call_return_pc);
		const RzBinDwarfAttr *origin = rz_bin_dwarf_die_get_attr(child, DW_AT_call_origin);
		if (!pc || !origin || (origin->value.kind != RzBinDwarfAttr_UnitRef && origin->value.kind != RzBinDwarfAttr_Reference) ||
			rz_bin_dwarf_attr_udata(origin) != sig->decl->offset) {
			continue;
		}
		ut64 address;
		if (pc->value.kind == RzBinDwarfAttr_Addr) {
			address = pc->value.u64;
		} else if (pc->value.kind != RzBinDwarfAttr_AddrIndex || !rz_bin_dwarf_addr(debug->dw) ||
			!rz_bin_dwarf_addr_get(rz_bin_dwarf_addr(debug->dw), &address, 8, unit->addr_base, pc->value.u64)) {
			continue;
		}
		if (address == UT64_MAX || address + shift != call->return_pc) {
			continue;
		}
		if (found) {
			*reason = "ambiguous_call_site";
			return NULL;
		}
		found = child;
	}
	*owner = unit;
	return found;
}

/** Do not evaluate expressions from the target. Accept only a single unsigned literal. */
static bool call_literal(const RzBinDwarfAttr *attr, ut64 *value) {
	if (!attr || attr->value.kind != RzBinDwarfAttr_Block) {
		return false;
	}
	const RzBinDwarfBlock *block = &attr->value.block;
	const ut8 *p = rz_bin_dwarf_block_data(block);
	if (!p || !block->length || block->length > 11) {
		return false;
	}
	if (block->length == 1 && *p >= DW_OP_lit0 && *p <= DW_OP_lit31) {
		*value = *p - DW_OP_lit0;
		return true;
	}
	if (*p != DW_OP_constu || block->length < 2 || (p[block->length - 1] & 0x80) ||
		(block->length == 11 && p[10] > 1)) {
		return false;
	}
	return rz_uleb128(p + 1, block->length - 1, value, NULL) == p + block->length;
}

/** Report call-site arguments separately, including any described variadic register arguments. */
static void actual_arguments(PJ *j, const RzMcpCallSite *call, const RzMcpSignature *sig) {
	const RzBinDwarfCompUnit *unit = NULL;
	const char *reason = NULL;
	const RzBinDwarfDie *site = call_site_die(call, sig, &unit, &reason);
	if (site) {
		pj_kn(j, "call_site_die_offset", site->offset);
	} else if (reason) {
		pj_ks(j, "call_site_reason", reason);
	}
	bool truncated = false;
	pj_ka(j, "actual_arguments");
	size_t count = 0;
	bool incomplete = false;
	if (site && site->has_children) {
		for (size_t i = site->index + 1; i < rz_vector_len(&unit->dies); i++) {
			const RzBinDwarfDie *arg = rz_vector_index_ptr(&unit->dies, i);
			if (arg->depth <= site->depth) {
				break;
			}
			if (i - site->index > MCP_ABI_WINDOW) {
				truncated = incomplete = true;
				break;
			}
			if (arg->depth != site->depth + 1 || arg->tag != DW_TAG_call_site_parameter) {
				continue;
			}
			const RzBinDwarfAttr *loc = rz_bin_dwarf_die_get_attr(arg, DW_AT_location);
			const ut8 *p = loc && loc->value.kind == RzBinDwarfAttr_Block && loc->value.block.length == 1
				? rz_bin_dwarf_block_data(&loc->value.block)
				: NULL;
			pj_o(j);
			pj_ks(j, "basis", "declared");
			pj_ks(j, "source", "DWARF");
			pj_kn(j, "die_offset", arg->offset);
			pj_kn(j, "call_site_die_offset", site->offset);
			if (p && *p >= DW_OP_reg0 && *p <= DW_OP_reg15) {
				const char *reg = dwarf_regs[*p - DW_OP_reg0];
				pj_ks(j, "variable", reg);
				for (int k = 0; k < call->slots; k++) {
					if (!strcmp(reg, call->args[k])) {
						pj_kn(j, "register_slot", k);
					}
				}
			} else {
				pj_ks(j, "location_reason", "unsupported_location");
				incomplete = true;
			}
			ut64 value;
			if (call_literal(rz_bin_dwarf_die_get_attr(arg, DW_AT_call_value), &value)) {
				pj_kn(j, "constant_bits", value);
			} else {
				pj_ks(j, "value_reason", "nonliteral_or_unavailable");
				incomplete = true;
			}
			pj_end(j);
			count++;
		}
	}
	pj_end(j);
	pj_kb(j, "argument_scan_truncated", truncated);
	pj_ks(j, "argument_evidence", !site ? "call_site_unavailable" : incomplete ? "partial"
			: count                                                    ? "call_site_parameters"
										   : "not_described");
}

/** A formal parameter maps a type to a slot, not a runtime value. */
RZ_IPI void rz_mcp_classify_slot(PJ *j, RzAnalysis *analysis, const RzMcpSignature *sig, int index, bool read) {
	if (!sig->mapped || index >= sig->count) {
		pj_ks(j, "classification", read ? "inferred_argument" : "candidate");
		return;
	}
	const RzAnalysisDwarfVariable *v = sig->params[index];
	pj_ks(j, "classification", "declared_parameter");
	pj_ks(j, "parameter_source", "DWARF");
	if (sig->callback[index]) {
		pj_ks(j, "parameter_kind", "function_pointer");
	}
	pj_ks(j, "basis", "derived");
	pj_kn(j, "die_offset", v->offset);
	if (v->name && strlen(v->name) <= 256) {
		pj_ks(j, "parameter_name", v->name);
	}
	char *type = v->type ? rz_type_as_string(rz_analysis_get_type_db(analysis), v->type) : NULL;
	if (type && strlen(type) <= 512) {
		pj_ks(j, "parameter_type", type);
	}
	free(type);
}

/** Keep the compiler's call-site records independent of the ABI slot mapping. */
RZ_IPI void rz_mcp_call_signature(PJ *j, const RzMcpCallSite *call, RzMcpSignature *sig) {
	const char *reason = call_signature(call, sig);
	pj_knull(j, "runtime_argument_count");
	actual_arguments(j, call, sig);
	if (sig->decl) {
		pj_ko(j, "signature");
		pj_ks(j, "source", "DWARF");
		pj_kn(j, "die_offset", sig->decl->offset);
		pj_kb(j, "variadic", sig->decl->has_unspecified_parameters);
		pj_kb(j, "mapped", sig->mapped);
		if (reason) {
			pj_ks(j, "reason", reason);
		} else {
			pj_kn(j, "fixed_parameters", sig->count);
		}
		pj_end(j);
	}
}
