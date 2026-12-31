// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"

static bool equal(const RzJson *row, const char *key, const char *expected) {
	const char *v = json_string(row, key);
	return v && expected && !strcmp(v, expected);
}

static bool array(const RzJson *v) {
	return v && v->type == RZ_JSON_ARRAY;
}

static bool natural(const RzJson *v) {
	return v && v->type == RZ_JSON_INTEGER && v->num.dbl_value >= 0;
}

/** A provisional prefix and a completed dossier must use the same revision-local handle format. */
RZ_IPI bool rz_mcp_function_identity(const RzJson *row, const RzJson *args, const RzMcpSlot *slot) {
	if (!slot || !rz_mcp_valid_record("analyze_function", row) || !natural(json_get(row, "address")) || !*json_string(row, "name")) {
		return false;
	}
	const char *handle = json_string(row, "function_handle");
	const char *expected = json_string(args, "handle");
	char prefix[160];
	snprintf(prefix, sizeof(prefix), "%s:function:", slot->analysis_id);
	if (!rz_str_startswith(handle, prefix) || (expected && strcmp(expected, handle))) {
		return false;
	}
	const char *index = handle + strlen(prefix);
	return *index && (*index != '0' || !index[1]) && !index[strspn(index, "0123456789")] &&
		strtoul(index, NULL, 10) < RZ_ARRAY_SIZE(((RzMcp *)0)->functions);
}

/** Match afij's linear extent, not a sum: blocks may overlap or have gaps. */
static bool valid_cfg(const RzJson *blocks, const RzJson *summary) {
	if (!array(blocks) || !blocks->children.count || blocks->children.count > MCP_CFG_BLOCK_LIMIT) {
		return false;
	}
	bool valid = false;
	HtUU *starts = ht_uu_new();
	if (!starts) {
		return false;
	}
	size_t edges = 0;
	ut64 first = UT64_MAX, end = 0;
	for (const RzJson *b = blocks->children.first; b; b = b->next) {
		const RzJson *list = json_get(b, "successors");
		const RzJson *address = json_get(b, "address"), *size = json_get(b, "size");
		if (!natural(address) || !natural(size) || !size->num.u_value || size->num.u_value > UT64_MAX - address->num.u_value ||
			!natural(json_get(b, "instruction_count")) || b->children.count != 4 ||
			!array(list) || list->children.count > MCP_CFG_EDGE_LIMIT - edges ||
			!ht_uu_insert(starts, address->num.u_value, 1)) {
			goto done;
		}
		first = RZ_MIN(first, address->num.u_value);
		end = RZ_MAX(end, address->num.u_value + size->num.u_value);
		edges += list->children.count;
		for (const RzJson *v = list->children.first; v; v = v->next) {
			if (!natural(v)) {
				goto done;
			}
		}
	}
	const RzJson *count = json_get(summary, "basic_blocks"), *size = json_get(summary, "size");
	valid = equal(summary, "status", "unavailable") ||
		(natural(count) && count->num.u_value == blocks->children.count && natural(size) && size->num.u_value == end - first);
done:
	ht_uu_free(starts);
	return valid;
}

/** Decode coverage follows the provider's block order. Gaps and overlaps between blocks are legal. */
RZ_IPI bool rz_mcp_valid_instructions(const RzJson *value, ut64 address, const char *name, const RzJson *row) {
	const RzJson *ops = json_get(value, "ops"), *blocks = json_get(value, "blocks");
	const RzJson *cfg = json_get(json_get(row, "cfg"), "value"), *summary = json_get(row, "summary");
	if (!array(ops) || !ops->children.count || ops->children.count > MCP_FUNCTION_OP_LIMIT ||
		!array(blocks) || !blocks->children.count || blocks->children.count > MCP_CFG_BLOCK_LIMIT ||
		!natural(json_get(value, "addr")) || json_get(value, "addr")->num.u_value != address ||
		!equal(value, "name", name) || !natural(json_get(value, "size")) || value->children.count != 5 ||
		(cfg && (!array(cfg) || cfg->children.count != blocks->children.count))) {
		return false;
	}
	const RzJson *op = ops->children.first, *peer = cfg ? cfg->children.first : NULL;
	ut64 bytes = 0, low = UT64_MAX, high = 0;
	bool entry = false;
	HtUU *seen = ht_uu_new();
	if (!seen) {
		return false;
	}
	bool valid = false;
	for (const RzJson *block = blocks->children.first; block; block = block->next) {
		const RzJson *start = json_get(block, "address"), *size = json_get(block, "size"), *count = json_get(block, "instruction_count");
		if (!natural(start) || !natural(size) || !natural(count) || !count->num.u_value || block->children.count != 3 ||
			size->num.u_value > MCP_FUNCTION_BYTE_LIMIT - bytes || size->num.u_value > UT64_MAX - start->num.u_value ||
			!ht_uu_insert(seen, start->num.u_value, 1)) {
			goto done;
		}
		if (peer) {
			for (const RzJson *v = block->children.first; v; v = v->next) {
				const RzJson *other = json_get(peer, v->key);
				if (!natural(other) || other->num.u_value != v->num.u_value) {
					goto done;
				}
			}
			peer = peer->next;
		}
		ut64 pc = start->num.u_value, end = pc + size->num.u_value;
		bytes += size->num.u_value;
		low = RZ_MIN(low, pc);
		high = RZ_MAX(high, end);
		for (ut64 i = 0; i < count->num.u_value; i++) {
			const RzJson *offset = json_get(op, "offset"), *width = json_get(op, "size");
			const char *hex = json_string(op, "bytes"), *code = json_string(op, "opcode"), *type = json_string(op, "type");
			if (!natural(offset) || offset->num.u_value != pc || !natural(width) || !width->num.u_value || width->num.u_value > end - pc ||
				!code || !*code || !strcmp(code, "invalid") || !type || !*type || !hex ||
				strlen(hex) != width->num.u_value * 2 || hex[strspn(hex, "0123456789abcdefABCDEF")]) {
				goto done;
			}
			entry |= pc == address;
			pc += width->num.u_value;
			op = op->next;
		}
		if (pc != end) {
			goto done;
		}
	}
	valid = entry && !op && bytes == json_get(value, "size")->num.u_value;
	if (valid && equal(summary, "status", "ok")) {
		const RzJson *count = json_get(summary, "basic_blocks"), *span = json_get(summary, "size");
		valid = natural(count) && count->num.u_value == blocks->children.count &&
			natural(span) && span->num.u_value == high - low;
	}
done:
	ht_uu_free(seen);
	return valid;
}

static bool valid_failure(const RzJson *facet, bool decompile) {
	const RzJson *retry = json_get(facet, "retryable");
	if (!equal(facet, "basis", "unknown") || !retry || retry->type != RZ_JSON_BOOLEAN || retry->num.u_value ||
		json_get(facet, "value") || json_get(facet, "mapping_status") || json_get(facet, "variables")) {
		return false;
	}
	if (equal(facet, "status", "unavailable")) {
		return facet->children.count == 5 && decompile && equal(facet, "reason", "provider_missing") && equal(facet, "action", "check_decompiler_configuration");
	}
	const char *diagnostic = json_string(facet, "diagnostic");
	if (facet->children.count != 4 + !!diagnostic || (diagnostic && (!decompile || !*diagnostic || strlen(diagnostic) > 1024 || !rz_str_is_utf8(diagnostic)))) {
		return false;
	}
	return equal(facet, "status", "failed") && (equal(facet, "reason", "invalid_provider_result") || equal(facet, "reason", "facet_budget_exceeded") || (decompile && equal(facet, "reason", "decompiler_error")));
}

/** Share the same success and failure contract between dossiers and live comparisons. */
RZ_IPI bool rz_mcp_valid_instruction_facet(const RzJson *row) {
	const RzJson *facet = json_get(row, "instructions");
	if (!natural(json_get(row, "address"))) {
		return false;
	}
	if (!equal(facet, "status", "ok")) {
		return valid_failure(facet, false);
	}
	return equal(facet, "basis", "derived") && facet->children.count == 3 &&
		rz_mcp_valid_instructions(json_get(facet, "value"), json_get(row, "address")->num.u_value, json_string(row, "name"), row);
}

static bool type_text(const RzJson *type) {
	return type && (type->type == RZ_JSON_STRING || type->type == RZ_JSON_NULL);
}

static bool variable_origin(const RzJson *v) {
	const RzJson *die = json_get(v, "die_offset");
	return (equal(v, "source", "DWARF") && equal(v, "basis", "declared") && (!die || natural(die))) ||
		(!die && equal(v, "source", "analysis") && equal(v, "basis", "inferred"));
}

/** A source declaration is a separate list, never joined to recovered variables by name. */
static bool typed_variables(const RzJson *list, bool declared) {
	if (!array(list) || list->children.count > MCP_FUNCTION_VAR_LIMIT) {
		return false;
	}
	for (const RzJson *v = list->children.first; v; v = v->next) {
		const RzJson *param = json_get(v, "parameter"), *die = json_get(v, "die_offset");
		if (!json_string(v, "name") || !param || param->type != RZ_JSON_BOOLEAN || !type_text(json_get(v, "type"))) {
			return false;
		}
		if (declared ? !natural(die) || v->children.count != 4 : !variable_origin(v) || v->children.count != 5 + !!die) {
			return false;
		}
	}
	return true;
}

static bool valid_type_location(const RzJson *line, ut64 entry) {
	const RzJson *address = json_get(line, "address"), *offset = json_get(line, "section_offset");
	const char *section = json_string(line, "section"), *file = json_string(line, "file");
	return equal(line, "source", "binary_line_table") && natural(json_get(line, "sample_index")) &&
		natural(json_get(line, "debug_address")) && natural(json_get(line, "line")) && natural(json_get(line, "column")) &&
		natural(address) && address->num.u_value <= entry && (!section || offset) &&
		(!offset || (natural(offset) && address->num.u_value == entry)) && line->children.count == 6 + !!file + !!section + !!offset;
}

/** Index declaration rows by DIE, not by recovered variable order or spelling. */
RZ_IPI RZ_OWN HtUU *rz_mcp_dwarf_variable_index(const RzJson *variables) {
	HtUU *index = ht_uu_new();
	if (!index) {
		return NULL;
	}
	size_t n = 0;
	for (const RzJson *v = variables->children.first; v; v = v->next) {
		const RzJson *die = json_get(v, "die_offset");
		if (!natural(die) || !ht_uu_insert(index, die->num.u_value, n++)) {
			ht_uu_free(index);
			return NULL;
		}
	}
	return index;
}

static bool valid_types(const RzJson *facet, const char *signature, ut64 address) {
	const char *limits = json_string(facet, "limitations");
	const RzJson *decl = json_get(facet, "declaration"), *line = json_get(facet, "source_location");
	const char *kinds[] = { "fcn", "sym", "null", "loc", "imp", "int", "root", "unk" };
	bool known = false;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(kinds); i++) {
		known |= equal(facet, "function_kind", kinds[i]);
	}
	if (!known || !limits || !*limits || !equal(facet, "basis", "inferred") ||
		facet->children.count != 5 + !!signature + !!decl + !!line ||
		(signature && !equal(facet, "signature", signature)) || !typed_variables(json_get(facet, "variables"), false) ||
		(line && !valid_type_location(line, address))) {
		return false;
	}
	if (decl && (decl->children.count != 5 || !equal(decl, "basis", "declared") || !equal(decl, "source", "DWARF") || !natural(json_get(decl, "die_offset")) || !type_text(json_get(decl, "return_type")) || !typed_variables(json_get(decl, "variables"), true))) {
		return false;
	}
	if (decl) {
		HtUU *index = rz_mcp_dwarf_variable_index(json_get(decl, "variables"));
		if (!index) {
			return false;
		}
		ht_uu_free(index);
	}
	return rz_mcp_type_fits(facet, MCP_TYPE_FACET_BYTES);
}

/** Check storage and type views against a shared, strictly increasing variable ordinal. */
static bool variable_storage(const RzJson *group, const RzJson *typed, const char *kind, RzSetU *seen) {
	if (!array(group) || (typed && !array(typed))) {
		return false;
	}
	const RzJson *var = typed ? typed->children.first : NULL;
	size_t index = 0;
	ut64 previous = 0;
	for (const RzJson *v = group->children.first; v; v = v->next) {
		const RzJson *ordinal = json_get(v, "variable_index"), *arg = json_get(v, "arg");
		const RzJson *storage = json_get(v, "storage"), *loc = json_get(storage, kind), *type = json_get(v, "type");
		if (!natural(ordinal) || ordinal->num.u_value >= MCP_FUNCTION_VAR_LIMIT || (v != group->children.first && ordinal->num.u_value <= previous) ||
			!arg || arg->type != RZ_JSON_BOOLEAN || !json_string(v, "name") || v->children.count != 7 + !!json_get(v, "die_offset") ||
			!type_text(type) ||
			!equal(storage, "type", kind) || storage->children.count != 2 || !loc ||
			(!strcmp(kind, "stack") ? loc->type != RZ_JSON_INTEGER : loc->type != RZ_JSON_STRING || !*loc->str_value) ||
			!variable_origin(v)) {
			return false;
		}
		previous = ordinal->num.u_value;
		rz_set_u_add(seen, previous);
		if (!typed) {
			continue;
		}
		while (var && index < previous) {
			var = var->next;
			index++;
		}
		const RzJson *die = json_get(v, "die_offset");
		if (!var || (die ? !json_get(var, "die_offset") || !rz_json_eq(die, json_get(var, "die_offset")) : !!json_get(var, "die_offset")) ||
			!equal(var, "name", json_string(v, "name")) || !equal(var, "basis", json_string(v, "basis")) ||
			!equal(var, "source", json_string(v, "source")) || !json_get(var, "type") || !rz_json_eq(type, json_get(var, "type")) ||
			!json_get(var, "parameter") || !rz_json_eq(arg, json_get(var, "parameter"))) {
			return false;
		}
	}
	return true;
}

static bool valid_variables(const RzJson *facet, const RzJson *typed) {
	if (!equal(facet, "basis", "inferred")) {
		return false;
	}
	const RzJson *stack = json_get(facet, "stack"), *regs = json_get(facet, "registers");
	RzSetU *seen = rz_set_u_new();
	if (!seen) {
		return false;
	}
	bool valid = equal(facet, "status", "ok") && facet->children.count == 4 &&
		variable_storage(stack, typed, "stack", seen) && variable_storage(regs, typed, "reg", seen) &&
		rz_set_u_size(seen) == stack->children.count + regs->children.count && rz_mcp_type_fits(facet, MCP_TYPE_FACET_BYTES);
	rz_set_u_free(seen);
	return valid;
}

static bool at(const RzJson *row, const char *key, ut64 address) {
	const RzJson *v = json_get(row, key);
	return natural(v) && v->num.u_value == address;
}

/** Advance within one edge group; calls and jumps are interleaved in the import projection. */
RZ_IPI const RzJson *rz_mcp_next_import(RzMcpImportCursor *cursor) {
	while (cursor->next) {
		const RzJson *edge = cursor->next;
		cursor->next = edge->next;
		cursor->index++;
		if (json_get(edge, "import")) {
			return edge;
		}
	}
	return NULL;
}

static bool projected_import(const RzJson *item, const RzJson *edge) {
	const RzJson *index = json_get(item, "function_index");
	const char *module = json_string(item, "module");
	if (!at(edge, "site", json_get(item, "site")->num.u_value) || !equal(edge, "import", json_string(item, "name")) ||
		(module ? !equal(edge, "module", module) : !!json_get(edge, "module"))) {
		return false;
	}
	if (index) {
		return at(edge, "function_index", index->num.u_value);
	}
	const RzJson *target = json_get(edge, "target");
	return !json_get(edge, "function_index") && at(edge, natural(target) ? "target" : "slot", json_get(item, "address")->num.u_value);
}

/** Verify import provenance against both edge streams when calls were requested. */
static bool valid_imports(const RzJson *facet, const RzJson *calls) {
	const RzJson *list = json_get(facet, "value"), *graph = json_get(calls, "value");
	const char *limitations = json_string(facet, "limitations");
	bool incomplete = equal(facet, "scan_status", "partial");
	if (!array(list) || list->children.count > MCP_CALL_EDGE_LIMIT || !limitations || !*limitations || facet->children.count != 5 ||
		(!incomplete && !equal(facet, "scan_status", list->children.count ? "ok" : "no_match")) ||
		(calls && (!graph || incomplete != equal(calls, "status", "partial")))) {
		return false;
	}
	RzMcpImportCursor cursors[2] = { 0 };
	if (graph) {
		const RzJson *callees = json_get(graph, "callees"), *jumps = json_get(graph, "jumps");
		if (!array(callees) || !array(jumps)) {
			return false;
		}
		cursors[0].next = callees->children.first;
		cursors[1].next = jumps->children.first;
	}
	HtUU *seen = ht_uu_new();
	PJ *encoded = pj_new_limited(MCP_IMPORT_FACET_BYTES);
	bool valid = false;
	if (!seen || !encoded) {
		goto done;
	}
	pj_a(encoded);
	for (const RzJson *v = list->children.first; v; v = v->next) {
		const RzJson *site = json_get(v, "site"), *index = json_get(v, "function_index");
		const char *name = json_string(v, "name"), *module = json_string(v, "module");
		bool jump = equal(v, "kind", "jump");
		if (!natural(site) || !ht_uu_insert(seen, site->num.u_value, 1) || !name || !*name || strlen(name) > MCP_IMPORT_FACET_BYTES ||
			(!jump && !equal(v, "kind", "call")) || v->children.count != 4 + !!module ||
			(module && (!index || strlen(module) > MCP_IMPORT_FACET_BYTES)) ||
			(index ? jump || !natural(index) || index->num.u_value > UT32_MAX : !natural(json_get(v, "address"))) ||
			(graph && !projected_import(v, rz_mcp_next_import(&cursors[jump])))) {
			goto done;
		}
		rz_json_to_pj(v, encoded, false);
		if (!pj_string(encoded) || rz_strbuf_length(&encoded->sb) >= MCP_IMPORT_FACET_BYTES) {
			goto done;
		}
	}
	valid = !rz_mcp_next_import(&cursors[0]) && !rz_mcp_next_import(&cursors[1]);
done:
	pj_free(encoded);
	ht_uu_free(seen);
	return valid;
}

static bool string_references(const RzJson *list) {
	if (!array(list) || list->children.count > MCP_CALL_EDGE_LIMIT) {
		return false;
	}
	size_t remaining = MCP_STRING_FACET_BYTES;
	for (const RzJson *v = list->children.first; v; v = v->next) {
		const RzJson *site = json_get(v, "site");
		const char *text = json_string(v, "string");
		if (!natural(site) || v->children.count != 3 || !text || strlen(text) > remaining || !natural(json_get(v, "address"))) {
			return false;
		}
		PJ *row = pj_new_limited(remaining);
		if (!row) {
			return false;
		}
		rz_json_to_pj(v, row, false);
		size_t bytes = rz_strbuf_length(&row->sb) + (v != list->children.first);
		bool fits = pj_string(row) && bytes <= remaining;
		pj_free(row);
		if (!fits) {
			return false;
		}
		remaining -= bytes;
	}
	return true;
}

/** Validate one requested facet and accumulate incompleteness independently of the worker flag. */
RZ_IPI bool rz_mcp_valid_function_facet(const RzJson *row, const char *key, const RzMcpSlot *slot, const RzJson *args, bool *partial) {
	const RzJson *facet = json_get(row, key);
	const RzJson *value = json_get(facet, "value");
	bool ok = equal(facet, "status", "ok");
	bool absent = equal(facet, "status", "unavailable");
	bool limited = equal(facet, "status", "partial");
	ut64 address = json_get(row, "address")->num.u_value;
	*partial |= !ok;
	if ((ok && json_get(facet, "reason")) || (absent && (value || !json_string(facet, "reason")))) {
		return false;
	}
	if (!strcmp(key, "summary")) {
		if (!ok) {
			return absent && equal(facet, "reason", "function_info_unavailable") && facet->children.count == 2;
		}
		const RzJson *cc = json_get(facet, "cyclomatic_complexity");
		const RzJson *arguments = json_get(facet, "arguments"), *locals = json_get(facet, "locals");
		const RzJson *signature = json_get(facet, "signature");
		return natural(json_get(facet, "size")) && natural(json_get(facet, "basic_blocks")) &&
			cc && cc->type == RZ_JSON_INTEGER && (!arguments || natural(arguments)) && (!locals || natural(locals)) &&
			(!signature || signature->type == RZ_JSON_STRING) && facet->children.count == 4 + !!signature + !!arguments + !!locals;
	}
	if (!strcmp(key, "cfg")) {
		const RzJson *summary = json_get(row, "summary");
		const RzJson *count = json_get(summary, "basic_blocks");
		if (!facet || facet->children.count != 2) {
			return false;
		}
		if (ok) {
			return valid_cfg(value, summary);
		}
		return absent && ((equal(facet, "reason", "basic_blocks_unavailable") && (!count || !count->num.u_value)) ||
			(equal(facet, "reason", "facet_budget_exceeded") && (!count || count->num.u_value)));
	}
	if (!strcmp(key, "navigation")) {
		return absent ? equal(facet, "basis", "unknown") : rz_mcp_valid_navigation(facet, slot, address);
	}
	bool pseudo = !strcmp(key, "pseudocode");
	if (!strcmp(key, "xrefs")) {
		bool analyzed = strcmp(slot->committed_profile, "none") != 0;
		if (absent) {
			return facet->children.count == 3 && equal(facet, "basis", "unknown") &&
				equal(facet, "reason", analyzed ? "reference_index_unavailable" : "analysis_required");
		}
		if (!analyzed || !equal(facet, "basis", "derived") || !rz_mcp_valid_references(value, args, true) ||
			json_get(value, "address")->num.u_value != address) {
			return false;
		}
		return json_get(value, "next") ? limited && facet->children.count == 4 && equal(facet, "reason", "reference_limit")
					      : ok && facet->children.count == 3;
	}
	if (!strcmp(key, "instructions")) {
		return rz_mcp_valid_instruction_facet(row);
	}
	if (pseudo) {
		return ok ? equal(facet, "basis", "inferred") && rz_mcp_valid_pseudocode(facet, address, partial) : valid_failure(facet, true);
	}
	const char *signature = json_string(json_get(row, "summary"), "signature");
	if (!strcmp(key, "signature")) {
		return equal(facet, "basis", "inferred") && (signature && *signature ? ok && equal(facet, "value", signature) : absent && equal(facet, "reason", "signature_not_recovered"));
	}
	if (!strcmp(key, "types") || !strcmp(key, "variables")) {
		bool types = !strcmp(key, "types");
		if (absent) {
			return facet->children.count == 3 && equal(facet, "basis", "unknown") &&
				(equal(facet, "reason", "facet_budget_exceeded") || equal(facet, "reason", "resource_limit") ||
					(!types && equal(facet, "reason", "variable_index_incomplete")));
		}
		return types ? limited && valid_types(facet, signature, address)
			     : valid_variables(facet, json_get(json_get(row, "types"), "variables"));
	}
	if (!equal(facet, "basis", "derived")) {
		return false;
	}
	if (!strcmp(key, "strings")) {
		if (absent) {
			return facet->children.count == 3 && equal(facet, "reason", "reference_index_unavailable");
		}
		const RzJson *spent = json_get(facet, "index_steps"), *exhausted = json_get(facet, "index_exhausted");
		const RzJson *cut = json_get(facet, "truncated");
		if (!limited || !string_references(value) || !natural(spent) || spent->num.u_value < value->children.count ||
			!natural(json_get(facet, "max_index_steps")) || !exhausted || exhausted->type != RZ_JSON_BOOLEAN ||
			!cut || cut->type != RZ_JSON_BOOLEAN || !json_string(facet, "limitations") || !rz_mcp_valid_index_budget(facet, NULL)) {
			return false;
		}
		return cut->num.u_value
			? (exhausted->num.u_value && equal(facet, "reason", "index_step_limit")) ||
				equal(facet, "reason", "facet_budget_exceeded") || equal(facet, "reason", "resource_limit")
			: !json_get(facet, "reason");
	}
	if (absent) {
		return facet->children.count == 3 && (equal(facet, "reason", "resource_limit") || equal(facet, "reason", "basic_blocks_unavailable") || (!strcmp(key, "imports") && equal(facet, "reason", "facet_budget_exceeded")));
	}
	if (!strcmp(key, "imports")) {
		return limited && valid_imports(facet, json_get(row, "calls"));
	}
	return !strcmp(key, "calls") && facet->children.count == 3 && rz_mcp_valid_record("call_graph", value) &&
		equal(value, "name", json_string(row, "name")) && equal(value, "analysis_id", slot->analysis_id) &&
		natural(json_get(value, "function")) && json_get(value, "function")->num.u_value == address &&
		rz_mcp_valid_index_budget(value, NULL) && (json_get(value, "partial")->num.u_value ? limited : ok);
}

/** Check every forwarding hop, including the unresolved final operand and cycle stop. */
RZ_IPI bool rz_mcp_valid_forwarding(const RzJson *path, size_t limit) {
	const RzJson *steps = json_get(path, "path");
	const RzJson *entry = json_get(path, "entry");
	const RzJson *partial = json_get(path, "partial");
	const char *stop = json_string(path, "stop");
	bool imported = equal(path, "stop", "import");
	if (!natural(entry) || !array(steps) || steps->children.count > limit || limit > 32 ||
		!stop || !*stop || !partial || partial->type != RZ_JSON_BOOLEAN ||
		partial->num.u_value != (!imported && strcmp(stop, "not_forwarder")) ||
		(imported ? !json_string(path, "import") : json_get(path, "import") != NULL)) {
		return false;
	}
	ut64 current = entry->num.u_value;
	ut64 seen[32];
	size_t count = 0;
	bool unresolved = false;
	for (const RzJson *step = steps->children.first; step; step = step->next) {
		for (size_t i = 0; i < count; i++) {
			if (seen[i] == current) {
				return false;
			}
		}
		seen[count++] = current;
		const RzJson *target = json_get(step, "target"), *site = json_get(step, "site");
		if (!at(step, "entry", current) || !natural(site) || site->num.u_value < current || !target ||
			(!equal(step, "kind", "jump") && !equal(step, "kind", "call_return")) || !json_string(step, "source")) {
			return false;
		}
		if (target->type == RZ_JSON_NULL) {
			if (step->next || !equal(step, "reason", stop) || !equal(step, "confidence", imported ? "derived" : "unknown")) {
				return false;
			}
			unresolved = true;
		} else if (natural(target) && equal(step, "confidence", "derived")) {
			current = target->num.u_value;
		} else {
			return false;
		}
	}
	bool cycle = false;
	for (size_t i = 0; !unresolved && i < count; i++) {
		cycle |= seen[i] == current;
	}
	if (!unresolved && !imported && strcmp(stop, "cycle") && strcmp(stop, "not_forwarder") &&
		strcmp(stop, "depth_limit") && strcmp(stop, "instruction_limit") && strcmp(stop, "decode_failed")) {
		return false;
	}
	return at(path, "last_address", current) && cycle == equal(path, "stop", "cycle") &&
		(strcmp(stop, "depth_limit") || (!unresolved && count == limit));
}

static bool valid_edge(const RzJson *edge, bool instruction) {
	const RzJson *target = json_get(edge, "target"), *condition = json_get(edge, "conditional");
	const RzJson *index = json_get(edge, "function_index");
	const char *symbol = json_string(edge, "import");
	if (!target || !natural(json_get(edge, "site")) || !json_string(edge, "source") ||
		(index && (!instruction || !natural(index) || index->num.u_value > UT32_MAX)) ||
		(json_get(edge, "import") && (!instruction || !symbol || !*symbol)) ||
		(json_get(edge, "module") && (!index || !symbol || !json_string(edge, "module"))) ||
		(equal(edge, "reason", "external_function") != (symbol && index)) ||
		(symbol && !index && target->type == RZ_JSON_NULL && !natural(json_get(edge, "slot"))) ||
		(instruction && (!condition || condition->type != RZ_JSON_BOOLEAN))) {
		return false;
	}
	return target->type == RZ_JSON_NULL
		? equal(edge, "confidence", "unknown") && json_string(edge, "reason")
		: natural(target) && equal(edge, "confidence", "derived") && !json_get(edge, "reason");
}

/** Recount distinct static targets without trusting the worker's aggregate counters. */
RZ_IPI bool rz_mcp_valid_call_edges(const RzJson *payload, bool graph) {
	const RzJson *calls = json_get(payload, graph ? "callees" : "targets");
	size_t count = calls->children.count;
	size_t unresolved = 0, forwarded = 0;
	const char *limitations = json_string(payload, "limitations");
	if (!limitations || !*limitations || count > MCP_CALL_EDGE_LIMIT || !at(payload, "call_sites", count) || !natural(json_get(payload, "function")) ||
		!natural(json_get(payload, "decode_failures")) || !json_string(payload, "analysis_id") || !json_string(payload, "name")) {
		return false;
	}
	bool matched = count != 0, incomplete = json_get(payload, "decode_failures")->num.u_value != 0;
	bool truncated = json_get(payload, "truncated")->num.u_value;
	bool partial = json_get(payload, "partial")->num.u_value;
	if (graph) {
		const char *groups[] = { "jumps", "callers", "data_references" };
		for (size_t i = 0; i < RZ_ARRAY_SIZE(groups); i++) {
			const RzJson *group = json_get(payload, groups[i]);
			if (group->children.count > MCP_CALL_EDGE_LIMIT - (i ? 0 : count)) {
				return false;
			}
			matched |= group->children.count != 0;
			for (const RzJson *edge = group->children.first; edge; edge = edge->next) {
				if (!valid_edge(edge, !i) || json_get(edge, "function_index") || (i && !equal(edge, "source", i == 1 ? "call_xref" : "data_xref"))) {
					return false;
				}
				incomplete |= json_get(edge, "target")->type == RZ_JSON_NULL;
			}
		}
	}
	RzSetU *targets = rz_set_u_new(), *sites = rz_set_u_new();
	bool valid = false;
	if (!targets || !sites) {
		goto done;
	}
	for (const RzJson *row = calls->children.first; row; row = row->next) {
		if (!valid_edge(row, true)) {
			goto done;
		}
		rz_set_u_add(sites, json_get(row, "site")->num.u_value);
		const RzJson *target = json_get(row, "target");
		const RzJson *path = json_get(row, "forwarding");
		if (graph && natural(target) && (json_get(row, "import") || json_get(path, "import")) &&
			!equal(row, "import", json_string(path, "import"))) {
			goto done;
		}
		if (target->type == RZ_JSON_NULL) {
			unresolved++;
		} else {
			rz_set_u_add(targets, target->num.u_value);
		}
		if (!graph || target->type == RZ_JSON_NULL) {
			if (path || json_get(row, "forwarding_omitted")) {
				goto done;
			}
		} else if (++forwarded > MCP_FORWARD_PATH_LIMIT) {
			if (path || !truncated || !equal(row, "forwarding_omitted", "path_limit")) {
				goto done;
			}
		} else {
			if (!path || json_get(row, "forwarding_omitted") || (path->type != RZ_JSON_NULL && (!at(path, "entry", target->num.u_value) || !rz_mcp_valid_forwarding(path, 8)))) {
				goto done;
			}
			incomplete |= path->type == RZ_JSON_NULL || json_get(path, "partial")->num.u_value;
		}
	}
	valid = rz_set_u_size(sites) == count && at(payload, "unresolved", unresolved) &&
		at(payload, "unique_targets", rz_set_u_size(targets)) && partial == (incomplete || unresolved || truncated) &&
		equal(payload, "status", partial ? "partial" : matched ? "ok"
								       : "no_match");
done:
	rz_set_u_free(targets);
	rz_set_u_free(sites);
	return valid;
}
