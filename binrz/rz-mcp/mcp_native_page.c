// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"

static bool equal(const RzJson *obj, const char *key, const char *expected) {
	const char *value = json_string(obj, key);
	return value && !strcmp(value, expected);
}

static bool flag(const RzJson *obj, const char *key, bool expected) {
	const RzJson *v = json_get(obj, key);
	return v && v->type == RZ_JSON_BOOLEAN && v->num.u_value == expected;
}

static ut64 ordinal(const RzJson *obj, const char *key) {
	const RzJson *v = json_get(obj, key);
	return v && v->type == RZ_JSON_INTEGER && v->num.dbl_value >= 0 ? v->num.u_value : UT64_MAX;
}

static bool spelling(const char *value, size_t max) {
	return value && *value && strlen(value) <= max && rz_str_is_utf8(value);
}

/** Require canonical hex coordinates and revision-bound address handles. */
RZ_IPI bool rz_mcp_valid_location(const RzJson *row, const RzMcpSlot *slot, const char *target_key, size_t fields) {
	const char *coordinates[] = { "va", "rva", "analysis_address", "file_offset" };
	bool mapped = flag(row, "mapped", true);
	bool imported = !target_key && flag(row, "imported", true);
	const RzJson *id = json_get(row, "address_id");
	size_t coordinates_count = mapped ? 6 + !!json_get(row, "segment") + !!json_get(row, "section") + !!json_get(row, "address_id_reason") : 2;
	if (!row || row->type != RZ_JSON_OBJECT || (fields != SIZE_MAX && row->children.count != fields + coordinates_count)) {
		return false;
	}
	if (!mapped) {
		const char *reason = json_string(row, "mapping_reason");
		if (!flag(row, "mapped", false) || id || json_get(row, "address_id_reason") ||
			json_get(row, "segment") || json_get(row, "section") || !reason) {
			return false;
		}
		for (size_t i = 0; i < RZ_ARRAY_SIZE(coordinates); i++) {
			if (json_get(row, coordinates[i])) {
				return false;
			}
		}
		if (target_key && !strcmp(target_key, "target_va") && !ordinal(row, target_key)) {
			return !strcmp(reason, "null_entry");
		}
		if (imported) {
			return !strcmp(reason, "imported_symbol");
		}
		return !strcmp(reason, "unmapped_address") || !strcmp(reason, "address_overflow") ||
			!strcmp(reason, "missing_maps") || !strcmp(reason, "not_file_backed") || !strcmp(reason, "ambiguous_mapping") ||
			(target_key ? !strcmp(reason, "non_executable_target") : !strcmp(reason, "missing_va") || !strcmp(reason, "symbol_offset_mismatch"));
	}
	if (imported || !id || json_get(row, "mapping_reason") ||
		(json_get(row, "section") && !json_string(row, "section")) ||
		(json_get(row, "segment") && !json_string(row, "segment"))) {
		return false;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(coordinates); i++) {
		const char *v = json_string(row, coordinates[i]);
		if (!v || strncmp(v, "0x", 2) || !v[2] || (v[2] == '0' && v[3]) ||
			strlen(v) > 18 || v[2 + strspn(v + 2, "0123456789abcdef")]) {
			return false;
		}
	}
	ut64 va = strtoull(json_string(row, "va"), NULL, 16);
	ut64 rva = strtoull(json_string(row, "rva"), NULL, 16);
	ut64 address = strtoull(json_string(row, "analysis_address"), NULL, 16);
	if (rva > va || va - rva != slot->image_base || rva > address || address - rva != slot->analysis_base ||
		strtoull(json_string(row, "file_offset"), NULL, 16) >= slot->target_size ||
		(target_key && va != ordinal(row, target_key))) {
		return false;
	}
	if (id->type == RZ_JSON_NULL) {
		return equal(row, "address_id_reason", "address_capacity");
	}
	return !json_get(row, "address_id_reason") && id->type == RZ_JSON_STRING &&
		rz_mcp_valid_address_id(id->str_value, slot);
}

/** Validate handle syntax and revision. Only the worker knows which slots have been issued. */
RZ_IPI bool rz_mcp_valid_address_id(const char *id, const RzMcpSlot *slot) {
	char prefix[160];
	snprintf(prefix, sizeof(prefix), "%s:address:", slot->analysis_id);
	if (!id || !rz_str_startswith(id, prefix)) {
		return false;
	}
	const char *index = id + strlen(prefix);
	return *index && (index[0] != '0' || !index[1]) && strlen(index) <= 4 &&
		!index[strspn(index, "0123456789")] && strtoul(index, NULL, 10) < RZ_ARRAY_SIZE(((RzMcp *)0)->addresses);
}

static bool coordinate(const RzJson *row, const char *space, ut64 *address) {
	return rz_mcp_parse_hex(json_string(row, !strcmp(space, "analysis") ? "analysis_address" : space), address);
}

static bool matches_input(const RzJson *row, const char *space, const char *input) {
	ut64 value, actual;
	return rz_mcp_parse_hex(input, &value) ? coordinate(row, space, &actual) && actual == value
					       : input && !strcmp(space, "analysis") && equal(row, "address_id", input);
}

static bool mapped(const RzJson *row, const RzMcpSlot *slot, size_t fields, ut64 size) {
	ut64 offset;
	return flag(row, "mapped", true) && rz_mcp_valid_location(row, slot, NULL, fields) &&
		coordinate(row, "file_offset", &offset) && size <= slot->target_size - offset;
}

static bool valid_bytes(const RzJson *row, ut64 available) {
	const char *bytes = json_string(row, "bytes");
	ut64 size = ordinal(row, "size");
	return size && size <= 256 && size <= available && bytes && strlen(bytes) == 2 * size &&
		strspn(bytes, "0123456789abcdefABCDEF") == 2 * size && spelling(json_string(row, "opcode"), 65536);
}

static bool valid_decoding(const RzJson *decoding, ut64 available) {
	if (equal(decoding, "status", "ok")) {
		return decoding->children.count == 4 && valid_bytes(decoding, available);
	}
	const char *reason = json_string(decoding, "reason");
	return reason && spelling(reason, 128) && decoding->children.count == 2 &&
		equal(decoding, "status", !strcmp(reason, "decode_failed") ? "failed" : "unavailable");
}

/** Check both decoders against their common input and the chosen instruction. */
static bool valid_instruction(const RzJson *row, const RzMcpSlot *slot, const char *decoder, bool *partial) {
	ut64 address, offset;
	if (!mapped(row, slot, SIZE_MAX, ordinal(row, "size")) || !coordinate(row, "analysis", &address) ||
		!json_get(row, "addr") || ordinal(row, "addr") != address || !coordinate(row, "file_offset", &offset) ||
		!valid_bytes(row, slot->target_size - offset)) {
		return false;
	}
	const RzJson *pair = json_get(row, "decodings");
	if (!decoder || strcmp(decoder, "compare")) {
		return equal(row, "decoder", decoder ? decoder : "rizin") && !pair && !json_get(row, "comparison");
	}
	const RzJson *rz = json_get(pair, "rizin"), *llvm = json_get(pair, "llvm");
	if (!pair || pair->children.count != 2 || !valid_decoding(rz, slot->target_size - offset) ||
		!valid_decoding(llvm, slot->target_size - offset)) {
		return false;
	}
	bool first = equal(rz, "status", "ok"), second = equal(llvm, "status", "ok");
	const RzJson *chosen = first ? rz : llvm;
	if ((!first && !second) || !equal(row, "decoder", first ? "rizin" : "llvm") ||
		!equal(row, "opcode", json_string(chosen, "opcode")) || !equal(row, "bytes", json_string(chosen, "bytes"))) {
		return false;
	}
	if (!first || !second) {
		*partial = true;
		return equal(row, "comparison", "single_provider");
	}
	ut64 a = ordinal(rz, "size"), b = ordinal(llvm, "size");
	if (strncasecmp(json_string(rz, "bytes"), json_string(llvm, "bytes"), 2 * RZ_MIN(a, b))) {
		return false;
	}
	if (a != b) {
		*partial = true;
		return equal(row, "comparison", "size_conflict");
	}
	return equal(row, "comparison", equal(rz, "opcode", json_string(llvm, "opcode")) ? "same_text" : "spelling_differs");
}

static bool valid_error(const RzJson *row) {
	const RzJson *error = json_get(row, "error");
	return spelling(json_string(error, "code"), 128) && spelling(json_string(error, "message"), 512);
}

static bool valid_batch(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, const char *space) {
	const RzJson *body = json_get(payload, "result"), *items = json_get(body, "items");
	const RzJson *inputs = json_get(args, "addresses");
	if (!items || items->type != RZ_JSON_ARRAY || !inputs || inputs->children.count != items->children.count) {
		return false;
	}
	const RzJson *input = inputs->children.first;
	size_t errors = 0;
	bool partial = false;
	for (const RzJson *row = items->children.first; row; row = row->next, input = input->next) {
		if (!equal(row, "input", input->str_value)) {
			return false;
		}
		if (json_get(row, "error")) {
			if (!valid_error(row) || json_get(row, "bytes") || json_get(row, "size") || json_get(row, "opcode") ||
				(json_get(row, "mapped") ? !mapped(row, slot, SIZE_MAX, 1) || !matches_input(row, space, input->str_value)
							 : row->children.count != 2)) {
				return false;
			}
			const RzJson *pair = json_get(row, "decodings");
			if (pair) {
				const RzJson *rz = json_get(pair, "rizin"), *llvm = json_get(pair, "llvm");
				if (!equal(args, "decoder", "compare") || !equal(row, "comparison", "unavailable") ||
					pair->children.count != 2 || !valid_decoding(rz, 0) || !valid_decoding(llvm, 0)) {
					return false;
				}
			} else if (json_get(row, "comparison")) {
				return false;
			}
			errors++;
		} else if (!valid_instruction(row, slot, json_string(args, "decoder"), &partial) ||
			!matches_input(row, space, input->str_value)) {
			return false;
		}
	}
	return errors < items->children.count && errors == ordinal(body, "errors") && flag(payload, "partial", errors || partial);
}

static bool valid_range(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, const char *space) {
	const RzJson *items = json_get(payload, "result");
	const char *stop = json_string(args, "end");
	ut64 end, next = 0;
	bool partial = false;
	if (!items->children.count || items->children.count > 256 ||
		(stop ? !rz_mcp_parse_hex(stop, &end) : items->children.count != (json_get(args, "count") ? ordinal(args, "count") : 1))) {
		return false;
	}
	for (const RzJson *row = items->children.first; row; row = row->next) {
		ut64 addr;
		if (!valid_instruction(row, slot, json_string(args, "decoder"), &partial) || json_get(row, "error") ||
			!coordinate(row, space, &addr) || (row == items->children.first ? !matches_input(row, space, json_string(args, "address")) : addr != next) ||
			ordinal(row, "size") > UT64_MAX - addr) {
			return false;
		}
		next = addr + ordinal(row, "size");
	}
	return (!stop || next == end) && flag(payload, "partial", partial);
}

/** Recompute relative and absolute targets from their encoded entries, not from destination labels. */
static bool valid_table(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, const char *space) {
	const RzJson *items = json_get(payload, "result"), *location = json_get(payload, "location");
	ut64 width = ordinal(args, "width"), count = ordinal(args, "count"), base = 0, off;
	ut64 scale = json_get(args, "scale") ? ordinal(args, "scale") : 1;
	bool relative = json_get(args, "base") != NULL, sign = flag(args, "signed", true);
	if ((width != 1 && width != 2 && width != 4 && width != 8) || !scale || count != items->children.count ||
		!mapped(location, slot, 0, width * count) || !matches_input(location, space, json_string(args, "address")) ||
		!coordinate(location, "file_offset", &off) ||
		(relative ? !rz_mcp_parse_hex(json_string(args, "base"), &base) : sign || scale != 1)) {
		return false;
	}
	ut64 mask = UT64_MAX >> (64 - width * 8);
	size_t index = 0, errors = 0;
	for (const RzJson *row = items->children.first; row; row = row->next, index++) {
		ut64 word, entry, target;
		if (ordinal(row, "index") != index || !equal(row, "source", relative ? "relative_table" : "absolute_table") ||
			!coordinate(row, "entry_file_offset", &entry) || entry != off + index * width ||
			!coordinate(row, "entry", &word) || word > mask) {
			return false;
		}
		bool negative = sign && word > mask / 2;
		ut64 magnitude = negative ? mask - word + 1 : word;
		bool overflow = magnitude > (negative ? base : UT64_MAX - base) / scale;
		const RzJson *dest = json_get(row, "target");
		if (!dest || (overflow ? dest->type != RZ_JSON_NULL || !equal(json_get(row, "error"), "code", "address_overflow") : !coordinate(row, "target", &target) || target != (negative ? base - magnitude * scale : base + magnitude * scale))) {
			return false;
		}
		if (json_get(row, "error")) {
			if (row->children.count != 7 || !valid_error(row) || !equal(row, "confidence", "unknown")) {
				return false;
			}
			errors++;
		} else if (!equal(row, "confidence", "derived") || !mapped(row, slot, 6, 1) ||
			!matches_input(row, space, json_string(row, "target"))) {
			return false;
		}
	}
	return errors < count && ordinal(payload, "errors") == errors && flag(payload, "partial", errors != 0);
}

/** Follow-up actions must not switch revisions, selectors or tools. */
static bool valid_action(const RzJson *row, const RzMcpSlot *slot, const char *tool, const char *key, ut64 address) {
	const RzJson *action = json_get(row, "next"), *args = json_get(action, "arguments");
	bool more = !strcmp(tool, "procedure_references");
	ut64 v;
	return equal(action, "tool", tool) && action->children.count == 2 &&
		equal(args, "analysis_id", slot->analysis_id) && args->children.count == (more ? 3 : 2) &&
		coordinate(args, key, &v) && v == address && (!more || ordinal(args, "offset") == 16);
}

static bool valid_refs(const RzJson *refs, const RzMcpSlot *slot, bool incoming, ut64 address, bool *partial) {
	if (equal(refs, "status", "unavailable")) {
		*partial = true;
		return refs->children.count == 2 && equal(refs, "reason", !strcmp(slot->committed_profile, "none") ? "analysis_required" : "reference_index_unavailable");
	}
	ut64 total = ordinal(refs, "total");
	const RzJson *items = json_get(refs, "items");
	bool more = total > 16;
	if (!strcmp(slot->committed_profile, "none") || total == UT64_MAX || !items || items->type != RZ_JSON_ARRAY ||
		items->children.count != RZ_MIN(total, 16) ||
		!equal(refs, "status", more ? "partial" : total ? "ok"
								: "no_match") ||
		(more ? !equal(refs, "reason", "reference_limit") : !total ? !equal(refs, "reason", "no_indexed_reference")
									   : !!json_get(refs, "reason")) ||
		(more && incoming ? !valid_action(refs, slot, "procedure_references", "procedure", address) : !!json_get(refs, "next"))) {
		return false;
	}
	*partial |= more;
	for (const RzJson *row = items->children.first; row; row = row->next) {
		ut64 other = ordinal(row, "address");
		if (other == UT64_MAX || row->children.count != 3 || !spelling(json_string(row, "kind"), 128) ||
			(json_get(row, "reason") ? !spelling(json_string(row, "reason"), 128)
						 : !valid_action(row, slot, "resolve_address", "address", other))) {
			return false;
		}
	}
	return true;
}

static bool valid_navigation(const RzJson *payload, const RzMcpSlot *slot, const char *space, const char *input) {
	const RzJson *body = json_get(payload, "result"), *nav = json_get(body, "navigation");
	const RzJson *value = json_get(nav, "value"), *loc = json_get(value, "location");
	ut64 address;
	const RzJson *symbol = json_get(body, "symbol"), *function = json_get(body, "function");
	if (!symbol || (symbol->type != RZ_JSON_STRING && symbol->type != RZ_JSON_NULL) ||
		!function || (function->type == RZ_JSON_STRING ? !coordinate(body, "function_address", &address) : function->type != RZ_JSON_NULL || json_get(body, "function_address"))) {
		return false;
	}
	if (!mapped(body, slot, SIZE_MAX, 1) || !matches_input(body, space, input) || !coordinate(body, "analysis", &address) ||
		!mapped(loc, slot, 0, 1) || !equal(loc, "analysis_address", json_string(body, "analysis_address")) ||
		!equal(loc, "file_offset", json_string(body, "file_offset")) || !rz_json_eq(json_get(body, "address_id"), json_get(loc, "address_id")) ||
		!flag(payload, "partial", equal(nav, "status", "partial"))) {
		return false;
	}
	return rz_mcp_valid_navigation(nav, slot, address);
}

/** Check address-bound labels, references and navigation actions for both entry points. */
RZ_IPI bool rz_mcp_valid_navigation(const RzJson *nav, const RzMcpSlot *slot, ut64 address) {
	const RzJson *value = json_get(nav, "value"), *loc = json_get(value, "location");
	ut64 mapped_address;
	if (!mapped(loc, slot, 0, 1) || !coordinate(loc, "analysis", &mapped_address) || mapped_address != address ||
		!equal(nav, "basis", "derived") || !spelling(json_string(nav, "limitations"), 512) || value->children.count != 9) {
		return false;
	}
	bool partial = false;
	const char *labels[] = { "symbol", "string", "import" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(labels); i++) {
		const RzJson *item = json_get(value, labels[i]);
		if (equal(item, "status", "ok")) {
			if (item->children.count != 2 || !spelling(json_string(item, "value"), 1024)) {
				return false;
			}
		} else if (equal(item, "status", "no_match")) {
			if (item->children.count != 2 || !equal(item, "reason", "no_exact_entry")) {
				return false;
			}
		} else {
			partial = true;
			ut64 n = ordinal(item, "bytes");
			if (!(equal(item, "status", "unavailable") && item->children.count == 2 && equal(item, "reason", "index_unavailable")) &&
				!(equal(item, "status", "partial") && item->children.count == 3 && equal(item, "reason", "text_budget") && n > 1024 && n != UT64_MAX)) {
				return false;
			}
		}
	}
	const char *neighbors[] = { "containing", "previous", "next_function" };
	ut64 pivot = address;
	bool analyzed = strcmp(slot->committed_profile, "none") != 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(neighbors); i++) {
		const RzJson *item = json_get(value, neighbors[i]);
		if (analyzed && equal(item, "status", "ok")) {
			ut64 other = ordinal(item, "address");
			if (other == UT64_MAX || (i == 1 && other >= pivot) || (i == 2 && other <= pivot) ||
				!valid_action(item, slot, "analyze_function", "function", other)) {
				return false;
			}
			if (!i) {
				pivot = other;
			}
		} else if (!equal(item, "status", analyzed ? "no_match" : "unavailable") ||
			!equal(item, "reason", analyzed ? "no_indexed_function" : "analysis_required") || json_get(item, "next")) {
			return false;
		}
	}
	return valid_refs(json_get(value, "incoming"), slot, true, address, &partial) &&
		valid_refs(json_get(value, "outgoing"), slot, false, address, &partial) &&
		equal(nav, "status", partial ? "partial" : "ok");
}

/** Bind all native results to the selected worker, target and coordinate space. */
RZ_IPI bool rz_mcp_valid_native(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, const char *name) {
	const char *space = json_string(args, "space"), *decoder = rz_mcp_decoder_request(name, args);
	space = space ? space : "analysis";
	ut64 image, analysis;
	if (!equal(payload, "operation", name) || !equal(payload, "target_sha256", slot->target_id) ||
		!flag(payload, "static_analysis", true) || !flag(payload, "source_bytes_modified", false) ||
		!equal(payload, "space", space) || !equal(payload, "default_space", "analysis") ||
		ordinal(payload, "generation") != slot->generation || !coordinate(payload, "image_base", &image) ||
		!coordinate(payload, "analysis_base", &analysis) || image != slot->image_base || analysis != slot->analysis_base) {
		return false;
	}
	if (decoder ? !equal(payload, "decoder_request", decoder) || !equal(payload, "mapping_provider", "rizin")
		    : json_get(payload, "decoder_request") || json_get(payload, "mapping_provider")) {
		return false;
	}
	if (decoder && !strcmp(decoder, "compare")) {
		if (!equal(payload, "provider", "rizin+llvm") && !equal(payload, "provider", "rizin")) {
			return false;
		}
	} else if (!equal(payload, "provider", decoder ? decoder : "rizin")) {
		return false;
	}
	if (!strcmp(name, "read_bytes")) {
		const RzJson *location = json_get(payload, "location");
		size_t length = ordinal(args, "length");
		const char *hex = json_string(payload, "bytes_hex");
		return length && length <= 1048576 && hex && strlen(hex) == 2 * length &&
			strspn(hex, "0123456789abcdef") == 2 * length && flag(payload, "partial", false) &&
			mapped(location, slot, 0, length) && matches_input(location, space, json_string(args, "address"));
	}
	if (!strcmp(name, "resolve_address")) {
		return valid_navigation(payload, slot, space, json_string(args, "address"));
	}
	if (!strcmp(name, "inspect_addresses")) {
		return valid_batch(payload, args, slot, space);
	}
	if (!strcmp(name, "inspect_address") || !strcmp(name, "disassemble_range")) {
		return valid_range(payload, args, slot, space);
	}
	if (!strcmp(name, "resolve_jump_table")) {
		return valid_table(payload, args, slot, space);
	}
	return !strcmp(name, "query_cpp_classes");
}
