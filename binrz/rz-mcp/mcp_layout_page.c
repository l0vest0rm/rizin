// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcp_layout.h"

typedef struct {
	const char *analysis_id;
	const char *format;
	const char *space;
	const RzJson *args;
	ut64 size, source, count, decoded_bytes;
	bool container;
} LayoutPage;

static bool is(const char *value, const char *expected) {
	return value && !strcmp(value, expected);
}

static bool equal(const RzJson *row, const char *key, const char *value) {
	return is(json_string(row, key), value);
}

static bool typed(const RzJson *row, const char *key, RzJsonType type) {
	const RzJson *v = json_get(row, key);
	return v && v->type == type;
}

static bool flag(const RzJson *row, const char *key, bool value) {
	const RzJson *v = json_get(row, key);
	return v && v->type == RZ_JSON_BOOLEAN && !!v->num.u_value == value;
}

static ut64 num(const RzJson *row, const char *key) {
	const RzJson *v = json_get(row, key);
	return v && v->type == RZ_JSON_INTEGER ? v->num.u_value : UT64_MAX;
}

static bool label(const RzJson *row, const char *key) {
	const char *value = json_string(row, key);
	return value && strlen(value) <= LABEL_MAX;
}

static bool selected(const LayoutPage *p, const char *filter, const RzJson *row, const char *key) {
	const char *value = json_string(p->args, filter);
	return label(row, key) && (!value || equal(row, key, value));
}

/** IDs are current-analysis members, strictly ordered and never the source itself. */
static bool dependency(const LayoutPage *p, const RzJson *row, ut64 size) {
	const RzJson *items = json_get(row, "candidates");
	const char *name = json_string(row, "name");
	const char *source = json_string(row, "source");
	ut64 count = num(row, "candidate_count");
	bool mach = is(p->format, "mach-o");
	if (!name || !*name || strlen(name) > LABEL_MAX || !source || !items || items->type != RZ_JSON_ARRAY ||
		row->children.count != 9 + 3 * mach || count >= p->count || items->children.count != RZ_MIN(count, MCP_LAYOUT_LINKS) ||
		!flag(row, "truncated", count > MCP_LAYOUT_LINKS) ||
		!equal(row, "status", !count ? "unresolved" : count == 1 ? "candidate"
									 : "ambiguous")) {
		return false;
	}
	if (mach) {
		if (size < 24 || (!is(source, "LC_LOAD_DYLIB") && !is(source, "LC_LOAD_WEAK_DYLIB") && !is(source, "LC_REEXPORT_DYLIB") && !is(source, "LC_LAZY_LOAD_DYLIB") && !is(source, "LC_LOAD_UPWARD_DYLIB"))) {
			return false;
		}
	} else if (is(p->format, "pe") ? size != 20 || !is(source, "import_descriptor")
				       : (size != 8 && size != 16) || !is(source, "DT_NEEDED")) {
		return false;
	}
	size_t minimum = 0;
	for (const RzJson *v = items->children.first; v; v = v->next) {
		size_t index = rz_mcp_document_index(v->type == RZ_JSON_STRING ? v->str_value : NULL, p->analysis_id);
		if (index >= p->count || index == p->source || index < minimum) {
			return false;
		}
		minimum = index + 1;
	}
	return true;
}

static bool javascript(const LayoutPage *p, const RzJson *row, ut64 off, ut64 size, bool *clipped) {
	ut64 start = num(row, "body_offset"), length = num(row, "body_size");
	const RzJson *refs = json_get(row, "references");
	const RzJson *cut = json_get(row, "references_truncated");
	if (row->children.count != 11 || !label(row, "name") || !label(row, "binding") ||
		!equal(row, "basis", "heuristic") || (!equal(row, "wrapper", "esbuild_commonjs") && !equal(row, "wrapper", "esbuild_esm")) ||
		start <= off || !layout_range(off + size, start, length) || start + length >= off + size ||
		!refs || refs->type != RZ_JSON_ARRAY || refs->children.count > MCP_LAYOUT_JS_REFS ||
		!cut || cut->type != RZ_JSON_BOOLEAN || (cut->num.u_value && refs->children.count != MCP_LAYOUT_JS_REFS)) {
		return false;
	}
	*clipped |= cut->num.u_value != 0;
	ut64 next = start;
	for (const RzJson *ref = refs->children.first; ref; ref = ref->next) {
		const char *binding = json_string(ref, "binding");
		ut64 at = num(ref, "offset");
		if (ref->children.count != 3 || !binding || !*binding || strlen(binding) > 128 || at < next ||
			!layout_range(start + length, at, strlen(binding) + 2) ||
			(num(ref, "target_offset") >= p->size && !equal(ref, "reason", "ambiguous_binding"))) {
			return false;
		}
		next = at + strlen(binding) + 2;
	}
	return true;
}

/** Web offsets are in decoded bytes; JSON has ordinal coordinates only. */
static bool flutter(const LayoutPage *p, const RzJson *row, ut64 *previous, bool first) {
	ut64 entry = num(row, "entry_index"), variant = num(row, "variant_index");
	const char *asset = json_string(row, "asset");
	const char *link = json_string(row, "link");
	const RzJson *ratio = json_get(row, "dpr");
	bool indexed = is(link, "indexed");
	bool web = equal(row, "encoding", "json_base64_codec_le");
	bool binary = equal(row, "encoding", "standard_message_codec_le");
	if (entry > UT32_MAX || variant > UT32_MAX || !selected(p, "flutter_key", row, "key") ||
		!asset || !*asset || strlen(asset) > LABEL_MAX || !flag(row, "same_path", equal(row, "key", asset)) ||
		(!web && !binary && (!equal(row, "encoding", "json") || ratio)) ||
		!is(p->space, web ? "decoded_offset" : binary ? "document"
							      : "manifest_index") ||
		row->children.count != 8 + 2 * (web || binary) + indexed + (ratio != NULL) ||
		(ratio && !(ratio->type == RZ_JSON_INTEGER && ratio->num.s_value > 0) &&
			!(ratio->type == RZ_JSON_DOUBLE && ratio->num.dbl_value > 0))) {
		return false;
	}
	ut64 pos = (entry << 32) | variant;
	if ((!first && pos <= *previous) || (web && (!num(row, "decoded_size") || !layout_range(p->decoded_bytes, num(row, "decoded_offset"), num(row, "decoded_size")))) ||
		(binary && (!num(row, "size") || !layout_range(p->size, num(row, "offset"), num(row, "size"))))) {
		return false;
	}
	*previous = pos;
	if (indexed) {
		size_t index = rz_mcp_document_index(json_string(row, "asset_document_id"), p->analysis_id);
		return index < p->count && index != p->source;
	}
	return p->container ? is(link, "missing") || is(link, "ambiguous") || is(link, "not_resolved") : is(link, "standalone");
}

static bool wasm_values(const RzJson *values) {
	if (!values || values->type != RZ_JSON_ARRAY || values->children.count > 128) {
		return false;
	}
	for (const RzJson *v = values->children.first; v; v = v->next) {
		const char *name = v->type == RZ_JSON_STRING ? v->str_value : NULL;
		if (!is(name, "i32") && !is(name, "i64") && !is(name, "f32") && !is(name, "f64") &&
			!is(name, "v128") && !is(name, "funcref") && !is(name, "externref")) {
			return false;
		}
	}
	return true;
}

static bool wasm(const RzJson *row, const char *kind, ut64 off, ut64 size, ut64 ordinal) {
	if (off < 8 || !size) {
		return false;
	}
	if (is(kind, "section")) {
		ut64 start = num(row, "payload_offset");
		return row->children.count == 6 && num(row, "section_id") <= 13 && start >= off + 2 &&
			start <= off + size && num(row, "payload_size") == off + size - start;
	}
	if (is(kind, "wasm_export")) {
		const char *type = json_string(row, "export_kind");
		return row->children.count == 6 && label(row, "name") && num(row, "index") <= UT32_MAX &&
			(is(type, "function") || is(type, "table") || is(type, "memory") || is(type, "global") || is(type, "tag"));
	}
	if (is(kind, "wasm_element")) {
		bool active = equal(row, "mode", "active");
		return row->children.count == 7 + 2 * active && num(row, "segment_index") <= UT32_MAX &&
			num(row, "element_index") <= UT32_MAX && num(row, "function_index") <= UT32_MAX &&
			(active ? num(row, "table_index") <= UT32_MAX && num(row, "slot") <= UT32_MAX
				: equal(row, "mode", "passive") || equal(row, "mode", "declarative"));
	}
	const RzJson *params = json_get(row, "parameters"), *results = json_get(row, "results");
	if (!wasm_values(params) || !wasm_values(results)) {
		return false;
	}
	if (is(kind, "wasm_type")) {
		return row->children.count == 7 && num(row, "type_offset") == off && num(row, "type_index") == ordinal;
	}
	ut64 code = num(row, "instruction_offset");
	return row->children.count == 12 && num(row, "function_index") == ordinal &&
		num(row, "type_index") <= UT32_MAX && num(row, "type_offset") < off &&
		typed(row, "start", RZ_JSON_BOOLEAN) && (!flag(row, "start", true) || (!params->children.count && !results->children.count)) &&
		(flag(row, "imported", true) ? label(row, "module") && label(row, "import")
					     : flag(row, "imported", false) && code > off && code < off + size && num(row, "local_count") <= UT32_MAX);
}

static bool firmware(const RzJson *row, const char *kind, ut64 size, bool intel) {
	ut64 address = num(row, "address");
	if (is(kind, "segment")) {
		ut64 length = num(row, "memory_size");
		return row->children.count == 7 && size && length && length <= size / 2 &&
			layout_range(1ULL << 32, address, length) && num(row, "first_record") < MCP_LAYOUT_STEPS &&
			num(row, "record_count") > 0 && num(row, "record_count") <= MCP_LAYOUT_STEPS;
	}
	ut64 type = num(row, "type"), length = num(row, "payload_size");
	if (num(row, "index") >= MCP_LAYOUT_STEPS || length > 255 || size < length * 2) {
		return false;
	}
	if (intel) {
		if (type == 1) {
			return row->children.count == 7 && !length && equal(row, "role", "end");
		}
		if (type > 5 || address > UT32_MAX || row->children.count != 8) {
			return false;
		}
		return !type ? equal(row, "role", "data") : type & 1 ? length == 4 && equal(row, "role", "entry")
								     : length == 2 && equal(row, "role", "base");
	}
	if (!type) {
		return row->children.count == 7 && equal(row, "role", "header");
	}
	if (type == 5 || type == 6) {
		return row->children.count == 8 && equal(row, "role", "count") && num(row, "data_record_count") <= UT32_MAX;
	}
	return row->children.count == 8 && address <= UT32_MAX &&
		(type <= 3 ? equal(row, "role", "data") : type >= 7 && type <= 9 && equal(row, "role", "entry"));
}

static bool dotnet(const LayoutPage *p, const RzJson *row, const char *kind, ut64 off) {
	if (is(kind, "dotnet_stream")) {
		return label(row, "name") && label(row, "runtime_version") && num(row, "metadata_offset") <= off;
	}
	bool type = is(kind, "dotnet_type"), ref = is(kind, "dotnet_reference"), field = is(kind, "dotnet_field");
	ut64 token = num(row, "token");
	if (token >> 24 != (ref ? 1 : type         ? 2
					   : field ? 4
						   : 6) ||
		!(token & 0xffffff) || !label(row, "namespace") ||
		!selected(p, "dotnet_name", row, type || ref ? "name" : "declaring_type")) {
		return false;
	}
	if (ref) {
		return typed(row, "scope_token", RZ_JSON_NULL) || num(row, "scope_token") <= UT32_MAX;
	}
	if (type) {
		return num(row, "flags") <= UT32_MAX && num(row, "fields") <= UT32_MAX && num(row, "methods") <= UT32_MAX;
	}
	if (!label(row, "name") || num(row, "flags") > UT16_MAX || num(row, "declaring_token") >> 24 != 2 ||
		!layout_range(p->size, num(row, "signature_offset"), num(row, "signature_size"))) {
		return false;
	}
	if (field) {
		return true;
	}
	ut64 rva = num(row, "rva"), flags = num(row, "implementation_flags");
	if (rva > UT32_MAX || flags > UT16_MAX || !typed(row, "has_this", RZ_JSON_BOOLEAN) ||
		num(row, "parameters") > UT32_MAX || num(row, "generic_parameters") > UT32_MAX) {
		return false;
	}
	if (!rva || (flags & 7) || equal(row, "body", "invalid")) {
		return !json_get(row, "il_offset") && !json_get(row, "il_size") &&
			equal(row, "body", !rva ? "absent" : (flags & 7) ? "non_il"
									 : "invalid");
	}
	return (equal(row, "body", "tiny_il") || equal(row, "body", "fat_il")) &&
		layout_range(p->size, num(row, "il_offset"), num(row, "il_size"));
}

static bool language(const LayoutPage *p, const RzJson *row, const char *kind, ut64 off, ut64 size) {
	if (!strncmp(kind, "dotnet_", 7)) {
		return dotnet(p, row, kind, off);
	}
	if (is(kind, "rust_source")) {
		return equal(row, "basis", "heuristic") && label(row, "crate") && label(row, "source_path") &&
			(equal(row, "marker", "rustc") ? label(row, "compiler_commit") : equal(row, "marker", "registry") && label(row, "version"));
	}
	if (is(kind, "go_function")) {
		const char *filter = json_string(p->args, "go_name");
		return size == 8 && label(row, "name") && (!filter || strstr(json_string(row, "name"), filter)) &&
			num(row, "index") < MCP_LAYOUT_STEPS && num(row, "name_offset") < p->size &&
			num(row, "metadata_offset") < p->size && num(row, "pclntab_offset") < off &&
			num(row, "text_offset") <= num(row, "next_text_offset") && num(row, "next_text_offset") <= UT32_MAX;
	}
	if (is(kind, "go_build")) {
		const char *role = json_string(row, "role");
		if (is(role, "toolchain")) {
			return label(row, "version") && (num(row, "pointer_size") == 4 || num(row, "pointer_size") == 8) &&
				(equal(row, "endian", "little") || equal(row, "endian", "big"));
		}
		return label(row, "path") && (is(role, "package") || is(role, "main") || is(role, "dependency") || (is(role, "replacement") && num(row, "replaces_offset") < off));
	}
	bool type = is(kind, "swift_type");
	const char *role = json_string(row, "type_kind");
	ut64 flags = num(row, "flags");
	if ((!is(role, "class") && !is(role, "struct") && !is(role, "enum")) || flags > UT32_MAX ||
		!selected(p, "swift_name", row, type ? "name" : "owner")) {
		return false;
	}
	if (type) {
		return typed(row, "va", RZ_JSON_INTEGER) && flag(row, "generic", flags & 0x80) &&
			layout_range(p->size, num(row, "reference_offset"), 4) && typed(row, "declared_fields", RZ_JSON_INTEGER) &&
			num(row, "reflected_fields") <= UT32_MAX && (!json_get(row, "field_descriptor_offset") || layout_range(p->size, num(row, "field_descriptor_offset"), 16));
	}
	return is(kind, "swift_field") && num(row, "descriptor_offset") < p->size && num(row, "index") <= UT32_MAX &&
		(label(row, "name") || typed(row, "name", RZ_JSON_NULL)) &&
		(!json_get(row, "type_reference_offset") || num(row, "type_reference_offset") < p->size) &&
		(is(role, "enum") ? flag(row, "indirect_case", flags & 1) : flag(row, "mutable", flags & 2));
}

static bool native(const LayoutPage *p, const RzJson *row, const char *kind, ut64 off, ut64 size) {
	bool pe = is(p->format, "pe"), elf = is(p->format, "elf");
	if (is(kind, "slice")) {
		return (num(row, "bits") == 32 || num(row, "bits") == 64) && num(row, "cpu_type") <= UT32_MAX &&
			num(row, "cpu_subtype") <= UT32_MAX && num(row, "commands") <= size / 8 &&
			(equal(row, "endian", "little") || equal(row, "endian", "big"));
	}
	if (is(kind, "command")) {
		return size >= 8 && num(row, "index") <= UT32_MAX && num(row, "type") <= UT32_MAX &&
			(!json_get(row, "entry_offset") || num(row, "entry_offset") < num(row, "slice_size"));
	}
	if (is(kind, "segment") || is(kind, "section")) {
		if (!typed(row, "virtual_size", RZ_JSON_INTEGER)) {
			return false;
		}
		if (pe) {
			return num(row, "rva") <= UT32_MAX && num(row, "characteristics") <= UT32_MAX;
		}
		if (!typed(row, "va", RZ_JSON_INTEGER) || (elf && (num(row, "type") > UT32_MAX || num(row, "index") > UT32_MAX))) {
			return false;
		}
		if (is(kind, "section")) {
			return flag(row, "zero_fill", true) ? !size : flag(row, "zero_fill", false) && num(row, "virtual_size") == size;
		}
		return elf || num(row, "protection") <= UT32_MAX;
	}
	if (is(kind, "debug")) {
		return num(row, "rva") <= UT32_MAX && num(row, "type") <= UT32_MAX &&
			layout_range(p->size, num(row, "descriptor_offset"), 28) &&
			(!json_get(row, "signature") || (equal(row, "signature", "RSDS") && label(row, "guid_bytes") && strlen(json_string(row, "guid_bytes")) == 32 && num(row, "age") <= UT32_MAX && label(row, "pdb")));
	}
	if (is(kind, "resource")) {
		const RzJson *path = json_get(row, "path");
		if (!path || path->type != RZ_JSON_ARRAY || !path->children.count || path->children.count > 3 ||
			num(row, "rva") > UT32_MAX || num(row, "code_page") > UT32_MAX ||
			!layout_range(p->size, num(row, "descriptor_offset"), 16)) {
			return false;
		}
		for (const RzJson *v = path->children.first; v; v = v->next) {
			if (v->type == RZ_JSON_STRING ? strlen(v->str_value) > LABEL_MAX : v->type != RZ_JSON_INTEGER || v->num.u_value > ST32_MAX) {
				return false;
			}
		}
		return true;
	}
	if (is(kind, "note")) {
		ut64 start = num(row, "descriptor_offset"), len = num(row, "descriptor_size");
		const char *hex = json_string(row, "descriptor_hex");
		return num(row, "type") <= UT32_MAX && start >= off + 12 && layout_range(off + size, start, len) &&
			(len && len <= 64 ? hex && strlen(hex) == len * 2 && strspn(hex, "0123456789abcdef") == len * 2 : !hex);
	}
	if (is(kind, "relocation")) {
		return label(row, "symbol") && num(row, "symbol_index") <= UT32_MAX &&
			num(row, "type") <= UT32_MAX && typed(row, "relocation_offset", RZ_JSON_INTEGER);
	}
	if (is(kind, "version")) {
		const char *source = json_string(row, "source");
		return num(row, "version_index") < 32768 && (is(source, "versym") ? label(row, "symbol") && typed(row, "hidden", RZ_JSON_BOOLEAN) && num(row, "symbol_index") <= UT32_MAX : label(row, "name") && (is(source, "verdef") || is(source, "verdef_parent") || (is(source, "verneed") && label(row, "library"))));
	}
	return language(p, row, kind, off, size);
}

static bool limitation(const char *format, const char *category, const char *reason) {
	if (!reason) {
		return true;
	}
	if (is(format, "javascript")) {
		return is(reason, "no_named_js_factories") || is(reason, "non_utf8_js") || is(reason, "unsupported_js_factory") ||
			is(reason, "ambiguous_js_slash") || is(reason, "js_template_expression") || is(reason, "js_reference_limit");
	}
	if (is(format, "wasm")) {
		return is(reason, "unsupported_wasm_version") || is(reason, "unsupported_wasm_section") ||
			is(reason, "unsupported_wasm_value_type") || is(reason, "unsupported_wasm_type_form") ||
			is(reason, "unsupported_wasm_embedded_nul") || is(reason, "unsupported_wasm_table_type") ||
			is(reason, "unsupported_wasm_limits") || is(reason, "unsupported_wasm_element_offset") ||
			is(reason, "unsupported_wasm_element_expression");
	}
	if (is(category, "swift_type") || is(category, "swift_field")) {
		return is(reason, "incomplete_swift_reflection") || is(reason, "swift_indirect_type_reference") ||
			is(reason, "swift_descriptor_kind") || is(reason, "swift_unapplied_relocations");
	}
	if (category && !strncmp(category, "dotnet_", 7)) {
		return is(reason, "clr_directory_absent") || is(reason, "clr_compressed_tables_absent") ||
			(is(category, "dotnet_method") && is(reason, "invalid_clr_method_body"));
	}
	return (is(category, "go_build") && is(reason, "unsupported_go_build_encoding")) ||
		(is(category, "go_function") && is(reason, "unsupported_go_pclntab_version")) ||
		(is(category, "rust_source") && is(reason, "rust_literal_sections_absent")) ||
		(is(category, "flutter_asset") && is(reason, "unsupported_flutter_manifest"));
}

typedef struct {
	ut64 start, size;
} Slice;

/** Fat slice indices need not be ordered by physical position. */
static bool slice_range(Slice *slices, const RzJson *row, ut64 index, ut64 limit, ut64 off, ut64 size) {
	ut64 base = num(row, "slice_offset"), length = num(row, "slice_size");
	if (length < 28 || !layout_range(limit, base, length) || off < base || !layout_range(length, off - base, size) ||
		(equal(row, "kind", "slice") && (off != base || size != length))) {
		return false;
	}
	const char *positions[] = { "descriptor_offset", "reference_offset", "type_reference_offset", "field_descriptor_offset",
		"name_offset", "metadata_offset", "pclntab_offset", "replaces_offset" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(positions); i++) {
		if (json_get(row, positions[i])) {
			ut64 pos = num(row, positions[i]);
			if (pos < base || pos >= base + length) {
				return false;
			}
		}
	}
	if (slices[index].size) {
		return slices[index].start == base && slices[index].size == length;
	}
	for (size_t i = 0; i < index; i++) {
		if (slices[i].size && base < slices[i].start + slices[i].size && slices[i].start < base + length) {
			return false;
		}
	}
	slices[index] = (Slice){ base, length };
	return true;
}

/** Check the requested view and its coordinate system before publishing any evidence. */
RZ_IPI bool rz_mcp_valid_layout_rows(const RzJson *payload, const RzJson *args, const char *analysis_id) {
	const RzJson *page = json_get(payload, "result");
	const RzJson *items = json_get(page, "items");
	const char *format = json_string(page, "format");
	const char *reason = json_string(page, "reason");
	const char *category = json_get(args, "reference_kind") ? "dependency" : json_string(args, "category");
	if (json_get(args, "go_name")) {
		if (category && !is(category, "go_function")) {
			return false;
		}
		category = "go_function";
	}
	bool js = is(format, "javascript"), assets = is(format, "flutter_asset_manifest");
	bool mach = is(format, "mach-o"), module = is(format, "wasm");
	bool records = is(format, "ihex") || is(format, "srec");
	ut64 steps = num(page, "layout_steps");
	const char *space = json_string(page, "offset_space");
	ut64 decoded = num(page, "decoded_bytes");
	bool web = assets && is(space, "decoded_offset");
	if (web ? !decoded || decoded > num(payload, "document_size") * 3 / 4 : json_get(page, "decoded_bytes") != NULL) {
		return false;
	}
	if (assets && is(reason, "unsupported_flutter_manifest")) {
		if (!is(space, "unavailable") || steps) {
			return false;
		}
	} else if (!is(space, "document") && !web && !(assets && is(space, "manifest_index"))) {
		return false;
	}
	if ((!js && !assets && !mach && !records && !module && !is(format, "pe") && !is(format, "elf")) ||
		js != is(category, "js_module") || assets != is(category, "flutter_asset") ||
		!label(page, "limitations") || !*json_string(page, "limitations") ||
		steps > MCP_LAYOUT_STEPS || steps < num(page, "total") || !flag(payload, "partial", reason != NULL) ||
		(!reason && json_get(page, "reason"))) {
		return false;
	}
	bool supported = !category || rz_mcp_layout_supports(format, category);
	if (!supported) {
		return !num(page, "total") && (is(reason, "category_not_supported_for_format") || (module && limitation(format, category, reason)));
	}
	if (!limitation(format, category, reason)) {
		return false;
	}
	LayoutPage p = {
		.analysis_id = analysis_id,
		.format = format,
		.space = space,
		.decoded_bytes = decoded,
		.args = args,
		.size = num(payload, "document_size"),
		.source = rz_mcp_document_index(json_string(payload, "document_id"), analysis_id),
		.count = num(payload, "document_count"),
		.container = !equal(payload, "container", "standalone"),
	};
	ut64 ordinal = num(page, "offset"), previous = 0;
	Slice slices[128] = { 0 };
	bool clipped = false, invalid_body = false;
	for (const RzJson *row = items->children.first; row; row = row->next, ordinal++) {
		const char *kind = json_string(row, "kind");
		if (!kind || (category && !is(kind, category)) || !rz_mcp_layout_supports(format, kind) ||
			(!category && (strchr(kind, '_') || (module && !is(kind, "section"))))) {
			return false;
		}
		if (assets) {
			if (!flutter(&p, row, &previous, row == items->children.first)) {
				return false;
			}
			continue;
		}
		ut64 off = num(row, "offset"), size = num(row, "size");
		if (!layout_range(p.size, off, size)) {
			return false;
		}
		if (mach) {
			ut64 slice = num(row, "slice_index");
			if (slice >= RZ_ARRAY_SIZE(slices) || slice < previous || (is(category, "slice") && slice != ordinal) ||
				!slice_range(slices, row, slice, p.size, off, size)) {
				return false;
			}
			previous = slice;
		} else if (json_get(row, "slice_index") || json_get(row, "slice_offset") || json_get(row, "slice_size")) {
			return false;
		}
		bool valid;
		if (is(kind, "dependency")) {
			valid = dependency(&p, row, size);
		} else if (js) {
			valid = javascript(&p, row, off, size, &clipped);
		} else if (module) {
			valid = wasm(row, kind, off, size, ordinal);
		} else if (records) {
			valid = firmware(row, kind, size, is(format, "ihex"));
		} else {
			valid = native(&p, row, kind, off, size);
			invalid_body |= is(kind, "dotnet_method") && equal(row, "body", "invalid");
		}
		if (!valid) {
			return false;
		}
	}
	return clipped == is(reason, "js_reference_limit") && invalid_body == is(reason, "invalid_clr_method_body");
}
