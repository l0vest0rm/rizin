// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_abi.h"
#include "mcp_flow.h"

typedef struct {
	const RzMcpGprAbi *abi;
	const RzMcpSlot *slot;
	const RzJson *target;
	ut64 site;
	size_t fixed;
	size_t declared;
} Call;

static bool equal(const RzJson *row, const char *key, const char *expected) {
	const char *v = json_string(row, key);
	return v && !strcmp(v, expected);
}

static bool natural(const RzJson *v) {
	return v && v->type == RZ_JSON_INTEGER && v->num.dbl_value >= 0;
}

static bool number(const RzJson *row, const char *key, ut64 value) {
	const RzJson *v = json_get(row, key);
	return natural(v) && v->num.u_value == value;
}

static bool optional_text(const RzJson *row, const char *key, size_t limit) {
	const RzJson *v = json_get(row, key);
	return !v || (v->type == RZ_JSON_STRING && strlen(v->str_value) <= limit && rz_str_is_utf8(v->str_value));
}

static bool location(const RzJson *row, bool input) {
	const RzJson *id = json_get(row, "id");
	if (!natural(id) || !id->num.u_value || id->num.u_value >= FLOW_NODES) {
		return false;
	}
	if (equal(row, "kind", "input")) {
		return input && row->children.count == 2;
	}
	if (!natural(json_get(row, "block"))) {
		return false;
	}
	return equal(row, "kind", "phi") ? row->children.count == 3 : equal(row, "kind", "instruction") && row->children.count == 4 && natural(json_get(row, "address"));
}

static bool maps_to(const RzMcpSlot *slot, const RzJson *value, const RzJson *target, bool analysis) {
	ut64 base = analysis ? slot->analysis_base : slot->image_base;
	return natural(value) && natural(target) && target->num.u_value != UT64_MAX &&
		value->num.u_value >= base && target->num.u_value >= slot->analysis_base &&
		value->num.u_value - base == target->num.u_value - slot->analysis_base;
}

static bool target_proof(const Call *call, const RzJson *payload) {
	const RzJson *sites = json_get(payload, "definition_sites"), *va = json_get(payload, "constant_va");
	if (!equal(payload, "target_source", "ssa_constant")) {
		return !sites && !va && (call->target ? equal(payload, "target_source", "decoded_operand") || equal(payload, "target_source", "indirect_static") : equal(payload, "target_source", "unresolved"));
	}
	if (!call->slot->x86_64 ||
		!maps_to(call->slot, va, call->target, false) || !sites || sites->type != RZ_JSON_ARRAY ||
		!sites->children.count || sites->children.count > RZ_ARRAY_SIZE(((RzMcpCallConstant *)0)->sites)) {
		return false;
	}
	for (const RzJson *v = sites->children.first; v; v = v->next) {
		if (!natural(v)) {
			return false;
		}
	}
	return true;
}

static bool signature(Call *call, const RzJson *sig) {
	if (!sig) {
		return true;
	}
	const RzJson *variadic = json_get(sig, "variadic"), *mapped = json_get(sig, "mapped");
	const RzJson *fixed = json_get(sig, "fixed_parameters");
	if (!call->abi || !call->target || !equal(sig, "source", "DWARF") || sig->children.count != 5 ||
		!natural(json_get(sig, "die_offset")) || !variadic || variadic->type != RZ_JSON_BOOLEAN ||
		!mapped || mapped->type != RZ_JSON_BOOLEAN) {
		return false;
	}
	if (mapped->num.u_value) {
		if (!natural(fixed) || fixed->num.u_value > call->abi->slots + MCP_STACK_SLOTS) {
			return false;
		}
		call->fixed = fixed->num.u_value;
		return true;
	}
	return equal(sig, "reason", "unsupported_declaration") || equal(sig, "reason", "unsupported_calling_convention") ||
		equal(sig, "reason", "unsupported_return_class") || equal(sig, "reason", "signature_budget") ||
		equal(sig, "reason", "incomplete_parameters") || equal(sig, "reason", "unsupported_parameter_class");
}

/** Validate the compiler's records independently of formal and inferred slot counts. */
static bool actual_arguments(const Call *call, const RzJson *payload) {
	const RzJson *site = json_get(payload, "call_site_die_offset");
	const RzJson *rows = json_get(payload, "actual_arguments");
	bool partial = json_get(payload, "argument_scan_truncated")->num.u_value;
	if (!site) {
		return !partial && !rows->children.count && equal(payload, "argument_evidence", "call_site_unavailable") &&
			(!json_get(payload, "call_site_reason") || (json_get(payload, "signature") && (equal(payload, "call_site_reason", "call_site_scan_limit") || equal(payload, "call_site_reason", "ambiguous_call_site"))));
	}
	if (!natural(site) || !call->abi || !json_get(payload, "signature") || json_get(payload, "call_site_reason") ||
		rows->children.count > MCP_ABI_WINDOW) {
		return false;
	}
	ut64 previous = site->num.u_value;
	for (const RzJson *v = rows->children.first; v; v = v->next) {
		const RzJson *die = json_get(v, "die_offset"), *bits = json_get(v, "constant_bits");
		const char *reg = json_string(v, "variable");
		if (!equal(v, "source", "DWARF") || !equal(v, "basis", "declared") ||
			!number(v, "call_site_die_offset", site->num.u_value) || !natural(die) || die->num.u_value <= previous ||
			(bits ? !natural(bits) || json_get(v, "value_reason") : !equal(v, "value_reason", "nonliteral_or_unavailable")) ||
			(reg ? rz_mcp_dwarf_register(reg) < 0 || json_get(v, "location_reason") : !equal(v, "location_reason", "unsupported_location"))) {
			return false;
		}
		previous = die->num.u_value;
		size_t i = 0;
		while (reg && i < call->abi->slots && strcmp(reg, call->abi->args[i])) {
			i++;
		}
		bool mapped = reg && i < call->abi->slots;
		if (v->children.count != 6u + mapped || (mapped && !number(v, "register_slot", i))) {
			return false;
		}
		partial |= !reg || !bits;
	}
	return equal(payload, "argument_evidence", partial ? "partial" : rows->children.count ? "call_site_parameters"
											      : "not_described");
}

static bool callback(const Call *call, const RzJson *row, bool stack) {
	const RzJson *bits = json_get(row, "constant_bits"), *address = json_get(row, "callback_address");
	const RzJson *transfer = json_get(row, "contextual_transfer"), *reason = json_get(row, "callback_reason");
	bool analysis = json_get(row, "constant_space") != NULL;
	if ((bits && (!natural(bits) || !call->slot->x86_64 || !json_get(row, "source") || equal(json_get(row, "source"), "kind", "input") || json_get(row, "source_status"))) ||
		(analysis && (!bits || !equal(row, "constant_space", "analysis")))) {
		return false;
	}
	if (!bits || !equal(row, "parameter_kind", "function_pointer")) {
		return !address && !transfer && !reason;
	}
	if (reason) {
		return !address && !transfer && (equal(row, "callback_reason", "unmapped_address") || equal(row, "callback_reason", "address_overflow") || equal(row, "callback_reason", "missing_maps") || equal(row, "callback_reason", "not_file_backed") || equal(row, "callback_reason", "ambiguous_mapping") || equal(row, "callback_reason", "non_executable_target"));
	}
	if (!maps_to(call->slot, bits, address, analysis)) {
		return false;
	}
	const RzJson *site = json_get(transfer, "site");
	return !transfer || (!stack && equal(transfer, "basis", "derived") && transfer->children.count == 4 && (equal(transfer, "kind", "jump") || equal(transfer, "kind", "call")) && natural(site) && site->num.u_value >= call->target->num.u_value && number(transfer, "target", address->num.u_value));
}

static bool classification(Call *call, const RzJson *v, size_t index) {
	const RzJson *read = json_get(v, "callee_read");
	if (read && (!call->abi || !call->target || !natural(read) || read->num.u_value < call->target->num.u_value)) {
		return false;
	}
	if (index < call->fixed) {
		call->declared++;
		return equal(v, "classification", "declared_parameter") && equal(v, "parameter_source", "DWARF") &&
			equal(v, "basis", "derived") && natural(json_get(v, "die_offset")) &&
			optional_text(v, "parameter_name", 256) && optional_text(v, "parameter_type", 512) &&
			(!json_get(v, "parameter_kind") || equal(v, "parameter_kind", "function_pointer"));
	}
	return equal(v, "classification", read ? "inferred_argument" : "candidate") &&
		!json_get(v, "parameter_source") && !json_get(v, "parameter_kind") && !json_get(v, "basis") &&
		!json_get(v, "parameter_name") && !json_get(v, "parameter_type") && !json_get(v, "die_offset");
}

static bool slot_fields(const RzJson *row) {
	const char *const keys[] = {
		"index", "variable", "caller_rsp_offset", "callee_rsp_offset", "source", "source_status",
		"constant_bits", "constant_space", "callback_address", "callback_reason", "contextual_transfer",
		"classification", "callee_read", "parameter_source", "parameter_kind", "parameter_name",
		"parameter_type", "die_offset", "basis"
	};
	if (!row || row->type != RZ_JSON_OBJECT || row->children.count > RZ_ARRAY_SIZE(keys)) {
		return false;
	}
	for (const RzJson *field = row->children.first; field; field = field->next) {
		size_t i = 0;
		while (i < RZ_ARRAY_SIZE(keys) && strcmp(field->key, keys[i])) {
			i++;
		}
		if (i == RZ_ARRAY_SIZE(keys)) {
			return false;
		}
	}
	return true;
}

static bool candidates(Call *call, const RzJson *rows, bool stack) {
	size_t first = stack && call->abi ? call->abi->slots : 0;
	size_t limit = stack ? MCP_STACK_SLOTS : RZ_ANALYSIS_CC_MAXARG;
	if (rows->children.count > limit || (stack && !call->abi && rows->children.count) ||
		(!stack && call->abi && rows->children.count != call->abi->slots)) {
		return false;
	}
	size_t next = first;
	for (const RzJson *v = rows->children.first; v; v = v->next) {
		const RzJson *index = json_get(v, "index"), *source = json_get(v, "source");
		if (!slot_fields(v) || !natural(index) || index->num.u_value < next || index->num.u_value >= first + limit ||
			(source && !location(source, true))) {
			return false;
		}
		size_t i = index->num.u_value;
		if (stack) {
			size_t offset = call->abi->shadow + 8 * (i - first);
			if (!number(v, "caller_rsp_offset", offset) || !number(v, "callee_rsp_offset", offset + 8) ||
				json_get(v, "variable") || (source ? !equal(source, "kind", "instruction") || json_get(source, "address")->num.u_value >= call->site || json_get(v, "source_status") : i >= call->fixed || !equal(v, "source_status", "unresolved"))) {
				return false;
			}
		} else {
			const char *reg = json_string(v, "variable");
			if (!reg || !*reg || strlen(reg) > 256 || json_get(v, "caller_rsp_offset") || json_get(v, "callee_rsp_offset") ||
				(call->abi && (i != next || strcmp(reg, call->abi->args[i]))) ||
				(json_get(v, "source_status") && (!equal(v, "source_status", "call_clobber") || !equal(source, "kind", "instruction")))) {
				return false;
			}
		}
		if (!classification(call, v, i) || !callback(call, v, stack)) {
			return false;
		}
		next = i + 1;
	}
	return true;
}

static bool return_uses(const RzJson *payload, const RzMcpGprAbi *abi) {
	const RzJson *uses = json_get(payload, "return_uses");
	if (!json_get(payload, "return_variable")) {
		return !abi && !uses;
	}
	const char *ret = json_string(payload, "return_variable");
	if (!ret || !*ret || (abi && strcmp(ret, "rax")) ||
		!uses || uses->type != RZ_JSON_ARRAY || uses->children.count >= FLOW_EDGES) {
		return false;
	}
	for (const RzJson *v = uses->children.first; v; v = v->next) {
		if (!location(v, false)) {
			return false;
		}
	}
	return true;
}

/** The registry checks required field types first. Never convert a slot count to runtime arity. */
RZ_IPI bool rz_mcp_valid_arguments(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot) {
	const char *address = json_string(args, "address");
	const char *cc = json_string(payload, "calling_convention");
	const RzJson *site = json_get(payload, "site"), *pc = json_get(payload, "return_pc");
	const RzJson *target = json_get(payload, "target"), *regs = json_get(payload, "candidates");
	const RzJson *clobbers = json_get(payload, "clobbered_gprs");
	ut64 requested;
	if (!slot || !equal(payload, "analysis_id", slot->analysis_id) || !natural(json_get(payload, "entry")) ||
		!natural(site) || !natural(pc) || pc->num.u_value <= site->num.u_value ||
		(slot->x86_64 && pc->num.u_value - site->num.u_value > 15) ||
		(rz_mcp_parse_hex(address, &requested) ? requested != site->num.u_value : !rz_mcp_valid_address_id(address, slot)) ||
		(target && (!natural(target) || target->num.u_value == UT64_MAX)) ||
		!json_get(payload, "partial")->num.u_value || !*json_string(payload, "limitations") ||
		(json_get(payload, "calling_convention") && (!cc || !*cc))) {
		return false;
	}
	Call call = { .abi = slot->x86_64 ? rz_mcp_gpr_abi(cc) : NULL, .slot = slot, .site = site->num.u_value, .target = target };
	bool unavailable = !regs->children.count && !json_get(payload, "return_variable");
	if (unavailable ? !equal(payload, "reason", "calling_convention_unavailable") : !cc || json_get(payload, "reason")) {
		return false;
	}
	size_t i = 0;
	for (const RzJson *v = clobbers->children.first; v; v = v->next, i++) {
		if (!call.abi || !call.abi->clobbers[i] || v->type != RZ_JSON_STRING || strcmp(v->str_value, call.abi->clobbers[i])) {
			return false;
		}
	}
	return (!call.abi || !call.abi->clobbers[i]) && target_proof(&call, payload) &&
		signature(&call, json_get(payload, "signature")) && actual_arguments(&call, payload) &&
		candidates(&call, regs, false) && candidates(&call, json_get(payload, "stack_candidates"), true) &&
		call.fixed == call.declared && return_uses(payload, call.abi);
}
