// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"

// One contract for tools/list, strict argument validation and dispatch.
// A leading ! marks a required key. The two alternatives are exclusive.
typedef struct {
	const char *name;
	const char *description;
	RzMcpRoute route;
	const char *keys[12];
	const char *either[2];
} Tool;

#define SESSION   "!analysis_id"
#define PAGE      "offset", "limit", "fields"
#define FUNC      { SESSION, "function", "handle" }, { "function", "handle" }
#define PROC      { SESSION, "procedure", "handle" }, { "procedure", "handle" }
#define ADDRESS   SESSION, "!address", "space"
#define INVENTORY { SESSION, "!kind", "pattern", PAGE }
#define VIEW(key) { SESSION, key, "handle", "facet" }, { key, "handle" }

static const Tool tools[] = {
	{ "open_target", "Open one local file read-only. Returns session, SHA-256 and image/analysis bases.", MCP_SESSION, { "!path", "sha256", "analysis_profile", "raw" } },
	{ "close_target", "Release the current session.", MCP_SESSION, { NULL } },
	{ "target_session", "Get the active target identity and analysis_id.", MCP_SESSION, { NULL } },
	{ "target_summary", "File and binary metadata.", MCP_SESSION, { SESSION } },
	{ "binary_overview", "File and binary metadata.", MCP_SESSION, { SESSION } },
	{ "query_inventory", "Page functions, imports, exports, strings or sections.", MCP_SESSION, INVENTORY },
	{ "query_symbols", "Page functions, imports, exports, strings or sections.", MCP_SESSION, INVENTORY },
	{ "function_view", "Inspect summary, instructions, pseudocode, cfg or references.", MCP_SESSION, VIEW("procedure") },
	{ "inspect_function", "Inspect summary, instructions, pseudocode, cfg or xrefs.", MCP_SESSION, VIEW("function") },
	{ "explain_function", "Inspect a function by name, analysis address or handle.", MCP_SESSION, FUNC },
	{ "procedure_references", "References to a procedure.", MCP_SESSION, PROC },
	{ "function_summary", "Get a function summary and handle.", MCP_SESSION, FUNC },
	{ "call_graph", "Query the call graph for one function.", MCP_SESSION, FUNC },
	{ "resolve_call_targets", "Inspect call operands.", MCP_SESSION, FUNC },
	{ "dataflow", "Inspect function instructions and blocks.", MCP_SESSION, FUNC },
	{ "run_analysis", "Run fast, standard or deep analysis.", MCP_SESSION, { SESSION, "profile" } },
	{ "analysis_status", "Current analysis status.", MCP_SESSION, { SESSION } },
	{ "compare_targets", "Compare two targets.", MCP_SESSION, { SESSION, "!left", "!right" } },
	{ "compare_functions", "Compare two functions.", MCP_SESSION, { SESSION, "!left", "!right" } },
	{ "detect_capabilities", "Inspect imported capabilities.", MCP_SESSION, { SESSION } },
	{ "rename_symbol", "Rename a function in this session only.", MCP_SESSION, { SESSION, "function", "handle", "!name" }, { "function", "handle" } },
	{ "annotate_function", "Add a session-only function comment.", MCP_SESSION, { SESSION, "function", "handle", "!comment" }, { "function", "handle" } },
	{ "list_segments", "List sections with address and size information.", MCP_SESSION, { SESSION } },
	{ "inspect_native_data_type", "Inspect native types.", MCP_SESSION, { SESSION, "type" } },
	{ "query_debug_types", "Query debug type metadata.", MCP_SESSION, { SESSION } },
	{ "query_debug_lines", "Query debug line metadata.", MCP_SESSION, { SESSION } },
	{ "list_documents", "Page ZIP/APK members or the standalone file.", MCP_DOCUMENT, { SESSION, "document", PAGE } },
	{ "inspect_dex_class", "Match DEX class substring (* for all), optionally exact method or field.", MCP_DOCUMENT, { SESSION, "!class", "document", "method", "field", PAGE } },
	{ "search_binary", "One pattern or 1-32 patterns (1-128 bytes each), paged per keyword. For UTF-8/UTF-16LE use kind=document; name the ZIP member or omit document for a standalone file.", MCP_SESSION, { SESSION, "!kind", "pattern", "patterns", "document", "context", PAGE }, { "pattern", "patterns" } },
	{ "resolve_address", "Convert an address and find its map, section, exact symbol and containing function.", MCP_NATIVE, { ADDRESS } },
	{ "address_to_file_offset", "Resolve a mapped address to its file offset.", MCP_NATIVE, { ADDRESS } },
	{ "inspect_address", "Decode one file-backed instruction.", MCP_NATIVE, { ADDRESS } },
	{ "inspect_native_instruction", "Decode one file-backed instruction.", MCP_NATIVE, { ADDRESS } },
	{ "read_bytes", "Read exactly length bytes from a single file-backed map.", MCP_NATIVE, { ADDRESS, "!length" } },
	{ "inspect_addresses", "Decode up to 128 addresses in input order, preserving per-item errors.", MCP_NATIVE, { SESSION, "!addresses", "space" } },
	{ "disassemble_range", "Decode consecutive instructions by count or exclusive end address, at most 256.", MCP_NATIVE, { ADDRESS, "count", "end" }, { "count", "end" } },
	{ "resolve_jump_table", "Read fixed-width entries; absolute addresses in space, or base + entry * scale when base supplied. Never execute.", MCP_NATIVE, { ADDRESS, "!count", "!width", "base", "scale", "signed", "endian" } },
};

typedef struct {
	const char *key;
	RzJsonType type;
	ut64 min, max;
	const char *choices[7];
	const char *help;
} Field;

static const char *raw_keys[] = { "language", "endian", "base" };

static const Field fields[] = {
	{ "profile", RZ_JSON_STRING, 0, 0, { "fast", "standard", "deep" } },
	{ "base", RZ_JSON_STRING, 0, 0, { NULL }, "Relative target origin, in the specified space" },
	{ "analysis_id", RZ_JSON_STRING, 0, 0, { NULL }, "Session id from open_target or target_session" },
	{ "address", RZ_JSON_STRING, 0, 0, { NULL }, "Hexadecimal address, for example 0x401000" },
	{ "space", RZ_JSON_STRING, 0, 0, { "analysis", "va", "rva", "file_offset" }, "Default analysis (Rizin base); va uses the original image base" },
	{ "endian", RZ_JSON_STRING, 0, 0, { "little", "big" }, "Default target byte order" },
	{ "width", RZ_JSON_INTEGER, 1, 8, { NULL }, "Entry size in bytes: 1, 2, 4 or 8" },
	{ "length", RZ_JSON_INTEGER, 1, 1048576 },
	{ "offset", RZ_JSON_INTEGER, 0, ST64_MAX },
	{ "limit", RZ_JSON_INTEGER, 1, 500 },
	{ "count", RZ_JSON_INTEGER, 1, 256 },
	{ "scale", RZ_JSON_INTEGER, 1, 65536 },
	{ "context", RZ_JSON_INTEGER, 0, 64, { NULL }, "Bytes before and after each document hit, returned as hex" },
	{ "signed", RZ_JSON_BOOLEAN },
	{ "fields", RZ_JSON_ARRAY, 0, 64 },
	{ "addresses", RZ_JSON_ARRAY, 1, 128, { NULL }, "Hex strings in a single address space" },
	{ "patterns", RZ_JSON_ARRAY, 1, 32, { NULL }, "One group per keyword; limit and offset apply to each group" },
	{ "raw", RZ_JSON_OBJECT },
};

static const Field *field_for(const Tool *tool, const char *name) {
	static const Field inventory = { "kind", RZ_JSON_STRING, 0, 0,
		{ "functions", "imports", "exports", "strings", "sections" } };
	static const Field search = { "kind", RZ_JSON_STRING, 0, 0,
		{ "functions", "imports", "strings", "document" } };
	static const Field function = { "facet", RZ_JSON_STRING, 0, 0,
		{ "summary", "pseudocode", "instructions", "cfg", "xrefs" } };
	static const Field procedure = { "facet", RZ_JSON_STRING, 0, 0,
		{ "summary", "pseudocode", "instructions", "cfg", "references" } };
	if (!strcmp(name, "kind")) {
		return !strcmp(tool->name, "search_binary") ? &search : &inventory;
	}
	if (!strcmp(name, "facet")) {
		return !strcmp(tool->name, "function_view") ? &procedure : &function;
	}
	static const Field text = { NULL, RZ_JSON_STRING };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fields); i++) {
		if (!strcmp(name, fields[i].key)) {
			return &fields[i];
		}
	}
	return &text;
}

static void property(PJ *j, const Tool *tool, const char *key) {
	const Field *f = field_for(tool, key);
	pj_ko(j, key);
	if (f->type == RZ_JSON_INTEGER) {
		pj_ks(j, "type", "integer");
		pj_kn(j, "minimum", f->min);
		pj_kn(j, "maximum", f->max);
	} else if (f->type == RZ_JSON_ARRAY) {
		pj_ks(j, "type", "array");
		pj_kn(j, "minItems", f->min);
		pj_kn(j, "maxItems", f->max);
		pj_ko(j, "items");
		pj_ks(j, "type", "string");
		pj_end(j);
	} else {
		pj_ks(j, "type", f->type == RZ_JSON_OBJECT ? "object" : f->type == RZ_JSON_BOOLEAN ? "boolean"
												   : "string");
	}
	if (f->type == RZ_JSON_OBJECT) {
		pj_kb(j, "additionalProperties", false);
		pj_ko(j, "properties");
		for (size_t i = 0; i < RZ_ARRAY_SIZE(raw_keys); i++) {
			if (!strcmp(raw_keys[i], "base")) {
				pj_ko(j, "base");
				pj_ks(j, "type", "integer");
				pj_kn(j, "minimum", 0);
				pj_kn(j, "maximum", ST64_MAX);
				pj_end(j);
			} else {
				property(j, tool, raw_keys[i]);
			}
		}
		pj_end(j);
	}
	if (!strcmp(key, "width")) {
		pj_ka(j, "enum");
		for (int w = 1; w <= 8; w *= 2) {
			pj_n(j, w);
		}
		pj_end(j);
	}
	if (f->choices[0]) {
		pj_ka(j, "enum");
		for (size_t i = 0; f->choices[i]; i++) {
			pj_s(j, f->choices[i]);
		}
		pj_end(j);
	}
	if (f->help) {
		pj_ks(j, "description", f->help);
	}
	pj_end(j);
}

RZ_IPI char *rz_mcp_tools(void) {
	PJ *j = pj_new();
	if (!j) {
		return NULL;
	}
	pj_o(j);
	pj_ka(j, "tools");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tools); i++) {
		const Tool *t = &tools[i];
		pj_o(j);
		pj_ks(j, "name", t->name);
		pj_ks(j, "description", t->description);
		pj_ko(j, "inputSchema");
		pj_ks(j, "type", "object");
		pj_kb(j, "additionalProperties", false);
		pj_ko(j, "properties");
		for (size_t k = 0; t->keys[k]; k++) {
			const char *key = t->keys[k];
			property(j, t, key + (*key == '!'));
		}
		pj_end(j);
		if (t->keys[0]) {
			pj_ka(j, "required");
			for (size_t k = 0; t->keys[k]; k++) {
				if (*t->keys[k] == '!') {
					pj_s(j, t->keys[k] + 1);
				}
			}
			pj_end(j);
		}
		if (t->either[0]) {
			pj_ka(j, "oneOf");
			for (size_t k = 0; k < 2; k++) {
				pj_o(j);
				pj_ka(j, "required");
				pj_s(j, t->either[k]);
				pj_end(j);
				pj_end(j);
			}
			pj_end(j);
		}
		pj_end(j);
		pj_end(j);
	}
	pj_end(j);
	pj_end(j);
	return pj_drain(j);
}

static bool field_valid(const Tool *tool, const RzJson *arg) {
	const Field *f = field_for(tool, arg->key);
	if (arg->type != f->type) {
		return false;
	}
	if (f->type == RZ_JSON_OBJECT) {
		size_t count = 0;
		for (size_t i = 0; i < RZ_ARRAY_SIZE(raw_keys); i++) {
			const RzJson *child = json_get(arg, raw_keys[i]);
			if (!child) {
				continue;
			}
			count++;
			if (!strcmp(child->key, "base")) {
				if (child->type != RZ_JSON_INTEGER || child->num.u_value > ST64_MAX) {
					return false;
				}
			} else if (!field_valid(tool, child)) {
				return false;
			}
		}
		return count == arg->children.count;
	}
	if (!strcmp(arg->key, "width") && (arg->num.u_value & (arg->num.u_value - 1))) {
		return false;
	}
	if (f->type == RZ_JSON_INTEGER) {
		return arg->num.u_value >= f->min && arg->num.u_value <= f->max;
	}
	if (f->type == RZ_JSON_ARRAY) {
		if (arg->children.count < f->min || arg->children.count > f->max) {
			return false;
		}
		for (const RzJson *item = arg->children.first; item; item = item->next) {
			if (item->type != RZ_JSON_STRING) {
				return false;
			}
		}
	}
	if (f->choices[0]) {
		for (size_t i = 0; f->choices[i]; i++) {
			if (!strcmp(arg->str_value, f->choices[i])) {
				return true;
			}
		}
		return false;
	}
	return true;
}

RZ_IPI RzMcpRoute rz_mcp_route(const char *name, const RzJson *args) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tools); i++) {
		const Tool *t = &tools[i];
		if (strcmp(name, t->name)) {
			continue;
		}
		if (!args) {
			return t->keys[0] ? MCP_INVALID : t->route;
		}
		if (args->type != RZ_JSON_OBJECT) {
			return MCP_INVALID;
		}
		size_t found = 0;
		for (size_t k = 0; t->keys[k]; k++) {
			const char *key = t->keys[k];
			const RzJson *arg = json_get(args, key + (*key == '!'));
			if (!arg) {
				if (*key == '!') {
					return MCP_INVALID;
				}
				continue;
			}
			if (!field_valid(t, arg)) {
				return MCP_INVALID;
			}
			found++;
		}
		if (found != args->children.count) {
			return MCP_INVALID;
		}
		if (t->either[0] && !!json_get(args, t->either[0]) == !!json_get(args, t->either[1])) {
			return MCP_INVALID;
		}
		return t->route;
	}
	return MCP_INVALID;
}
