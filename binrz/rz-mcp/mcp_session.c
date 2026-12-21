#include "rz-mcp.h"

void cache_clear(RzMcp *mcp) {
	free(mcp->cache_command);
	free(mcp->cache_result);
	mcp->cache_command = NULL;
	mcp->cache_result = NULL;
}

static void result_text(const RzJson *id, const char *text, bool failed);

static char *core_cmd_silent(RzCore *core, const char *command) {
#ifndef _WIN32
	int saved = dup(STDOUT_FILENO);
	int saved_err = dup(STDERR_FILENO);
	int sink = open("/dev/null", O_WRONLY);
	if (sink >= 0) { dup2(sink, STDOUT_FILENO); dup2(sink, STDERR_FILENO); }
	if (sink >= 0) close(sink);
	char *result = rz_core_cmd_str(core, command);
	if (saved >= 0) { dup2(saved, STDOUT_FILENO); close(saved); }
	if (saved_err >= 0) { dup2(saved_err, STDERR_FILENO); close(saved_err); }
	return result;
#else
	return rz_core_cmd_str(core, command);
#endif
}

const RzJson *json_get(const RzJson *o, const char *key) {
	return o && o->type == RZ_JSON_OBJECT ? rz_json_get(o, key) : NULL;
}

const char *json_string(const RzJson *o, const char *key) {
	const RzJson *v = json_get(o, key);
	return v && v->type == RZ_JSON_STRING ? v->str_value : NULL;
}

static ut64 json_uint(const RzJson *o, const char *key, ut64 fallback) {
	const RzJson *v = json_get(o, key);
	return v && v->type == RZ_JSON_INTEGER ? v->num.u_value : fallback;
}

static bool has_only(const RzJson *args, const char *const *allowed, size_t count) {
	if (!args) return true;
	if (args->type != RZ_JSON_OBJECT) return false;
	for (const RzJson *child = args->children.first; child; child = child->next) {
		if (child->key && (!strcmp(child->key, "analysis_id") || !strcmp(child->key, "handle"))) continue;
		bool found = false;
		for (size_t i = 0; i < count; i++) {
			if (!strcmp(child->key ? child->key : "", allowed[i])) {
				found = true;
				break;
			}
		}
		if (!found) return false;
	}
	return true;
}

static bool valid_analysis_handle(const RzMcp *mcp, const RzJson *args) {
	const char *handle = json_string(args, "analysis_id");
	if (!handle) return true;
	if (!mcp || !mcp->core || !mcp->path) return false;
	char expected[128];
	snprintf(expected, sizeof(expected), "rizin:%lu:%.*s", mcp->generation, 16, mcp->sha256);
	return !strcmp(handle, expected);
}

static const char *function_selector(const RzJson *args, char *buffer, size_t buffer_size) {
	const char *function = json_string(args, "function");
	if (function) return function;
	const char *handle = json_string(args, "handle");
	const char *marker = handle ? strstr(handle, ":function:") : NULL;
	if (!marker || !marker[10] || !buffer_size) return NULL;
	snprintf(buffer, buffer_size, "%s", marker + 10);
	return buffer;
}

static const char *procedure_selector(const RzJson *args, char *buffer, size_t buffer_size) {
	const char *procedure = json_string(args, "procedure");
	if (procedure) return procedure;
	return function_selector(args, buffer, buffer_size);
}

static bool tool_requires_handle(const char *name) {
	return name && strcmp(name, "open_target") && strcmp(name, "close_target") && strcmp(name, "target_session");
}

static bool requested_field(const RzJson *args, const char *key) {
	const RzJson *fields = json_get(args, "fields");
	if (!fields || fields->type != RZ_JSON_ARRAY) return true;
	for (const RzJson *field = fields->children.first; field; field = field->next) {
		if (field->type == RZ_JSON_STRING && !strcmp(field->str_value, key)) return true;
	}
	return false;
}

static bool valid_tool_args(const char *name, const RzJson *args) {
	static const char *none[] = { 0 };
	static const char *path[] = { "path", "sha256", "analysis_profile", "architecture", "raw", "discover", "entries", "debug_path", "types_path" };
	static const char *kind[] = { "kind", "pattern", "mode", "offset", "limit", "fields" };
	static const char *function[] = { "function", "facet", "offset", "limit" };
	static const char *procedure[] = { "procedure", "facet", "offset", "limit" };
	static const char *address[] = { "address", "detail" };
	static const char *read[] = { "address", "length", "format" };
	static const char *profile[] = { "profile" };
	static const char *pair[] = { "left", "right" };
	static const char *rename[] = { "function", "name" };
	static const char *comment[] = { "function", "comment" };
	static const char *dex[] = { "document", "class", "method", "field", "offset", "limit", "fields" };
	static const char *dtype[] = { "type", "address", "function" };
	static const char *documents[] = { "document", "offset", "limit", "fields" };
	const char *const *allowed = none;
	size_t count = 0;
	if (!strcmp(name, "open_target")) { allowed = path; count = 9; }
	else if (!strcmp(name, "query_symbols") || !strcmp(name, "query_inventory") || !strcmp(name, "search_binary")) { allowed = kind; count = 6; }
	else if (!strcmp(name, "inspect_function") || !strcmp(name, "explain_function")) { allowed = function; count = 4; }
	else if (!strcmp(name, "function_view")) { allowed = procedure; count = 4; }
	else if (!strcmp(name, "procedure_references")) { allowed = procedure; count = 4; }
	else if (!strcmp(name, "inspect_address") || !strcmp(name, "address_to_file_offset") || !strcmp(name, "inspect_native_instruction")) { allowed = address; count = 2; }
	else if (!strcmp(name, "read_bytes")) { allowed = read; count = 3; }
	else if (!strcmp(name, "run_analysis")) { allowed = profile; count = 1; }
	else if (!strcmp(name, "compare_targets") || !strcmp(name, "compare_functions")) { allowed = pair; count = 2; }
	else if (!strcmp(name, "rename_symbol")) { allowed = rename; count = 2; }
	else if (!strcmp(name, "annotate_function")) { allowed = comment; count = 2; }
	else if (!strcmp(name, "inspect_dex_class")) { allowed = dex; count = 7; }
	else if (!strcmp(name, "inspect_native_data_type")) { allowed = dtype; count = 3; }
	else if (!strcmp(name, "query_debug_types") || !strcmp(name, "query_debug_lines")) { allowed = none; count = 0; }
	else if (!strcmp(name, "list_documents")) { allowed = documents; count = 4; }
	else if (!strcmp(name, "function_summary") || !strcmp(name, "call_graph") || !strcmp(name, "resolve_call_targets") || !strcmp(name, "dataflow")) { allowed = function; count = 4; }
	else if (!strcmp(name, "analysis_status")) { allowed = none; count = 0; }
	return has_only(args, allowed, count);
}

static bool required_tool_args(const char *name, const RzJson *args) {
	if (!args || args->type != RZ_JSON_OBJECT) {
		return !strcmp(name, "close_target") || !strcmp(name, "target_session") || !strcmp(name, "target_summary") || !strcmp(name, "binary_overview") || !strcmp(name, "list_segments") || !strcmp(name, "list_documents") || !strcmp(name, "detect_capabilities") || !strcmp(name, "inspect_native_data_type") || !strcmp(name, "query_debug_types") || !strcmp(name, "query_debug_lines") || !strcmp(name, "analysis_status");
	}
	const char *required = NULL;
	if (!strcmp(name, "open_target")) required = "path";
	else if (!strcmp(name, "query_symbols") || !strcmp(name, "search_binary")) required = "kind";
	else if (!strcmp(name, "inspect_function") || !strcmp(name, "explain_function")) required = "function";
	else if (!strcmp(name, "procedure_references")) required = "procedure";
	else if (!strcmp(name, "inspect_address") || !strcmp(name, "address_to_file_offset") || !strcmp(name, "inspect_native_instruction")) required = "address";
	else if (!strcmp(name, "function_view")) required = "procedure";
	else if (!strcmp(name, "read_bytes")) required = "address";
	else if (!strcmp(name, "compare_targets") || !strcmp(name, "compare_functions")) required = "left";
	bool handle_selector = json_get(args, "handle") &&
		(!strcmp(name, "inspect_function") || !strcmp(name, "explain_function") || !strcmp(name, "function_view") || !strcmp(name, "procedure_references") ||
		!strcmp(name, "function_summary") || !strcmp(name, "call_graph") || !strcmp(name, "resolve_call_targets") || !strcmp(name, "dataflow") ||
		!strcmp(name, "rename_symbol") || !strcmp(name, "annotate_function"));
	if (required && !json_get(args, required) && !handle_selector) return false;
	if ((!strcmp(name, "compare_targets") || !strcmp(name, "compare_functions")) && !json_get(args, "right")) return false;
	if (!strcmp(name, "rename_symbol") && !json_get(args, "name")) return false;
	if (!strcmp(name, "annotate_function") && !json_get(args, "comment")) return false;
	if (!strcmp(name, "inspect_dex_class") && !json_get(args, "class")) return false;
	if ((!strcmp(name, "function_summary") || !strcmp(name, "call_graph") || !strcmp(name, "resolve_call_targets") || !strcmp(name, "dataflow")) && !json_get(args, "function") && !json_get(args, "handle")) return false;
	return true;
}

static bool valid_tool_types(const char *name, const RzJson *args) {
	if (!args || args->type != RZ_JSON_OBJECT) return true;
	const RzJson *path = json_get(args, "path");
	const RzJson *kind = json_get(args, "kind");
	const RzJson *address = json_get(args, "address");
	const RzJson *length = json_get(args, "length");
	if (path && path->type != RZ_JSON_STRING) return false;
	if (json_get(args, "analysis_id") && json_get(args, "analysis_id")->type != RZ_JSON_STRING) return false;
	if (json_get(args, "handle") && json_get(args, "handle")->type != RZ_JSON_STRING) return false;
	if (kind && kind->type != RZ_JSON_STRING) return false;
	if (json_get(args, "pattern") && json_get(args, "pattern")->type != RZ_JSON_STRING) return false;
	if (json_get(args, "document") && json_get(args, "document")->type != RZ_JSON_STRING) return false;
	if (json_get(args, "class") && json_get(args, "class")->type != RZ_JSON_STRING) return false;
	if (json_get(args, "method") && json_get(args, "method")->type != RZ_JSON_STRING) return false;
	if (json_get(args, "field") && json_get(args, "field")->type != RZ_JSON_STRING) return false;
	if (json_get(args, "fields") && json_get(args, "fields")->type != RZ_JSON_ARRAY) return false;
	if (address && address->type != RZ_JSON_STRING) return false;
	if (length && length->type != RZ_JSON_INTEGER) return false;
	if (json_get(args, "limit") && json_get(args, "limit")->type != RZ_JSON_INTEGER) return false;
	if (json_get(args, "offset") && json_get(args, "offset")->type != RZ_JSON_INTEGER) return false;
	if (!strcmp(name, "read_bytes") && length && (!length->num.u_value || length->num.u_value > 1048576)) return false;
	return true;
}

static bool safe_token(const char *s) {
	if (!s || !*s || strlen(s) > 256) {
		return false;
	}
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		if (!(isalnum(*p) || strchr("_.$@?+-!:", *p))) {
			return false;
		}
	}
	return true;
}

static bool safe_dex_token(const char *s) {
	if (!s || !*s || strlen(s) > 512) return false;
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		if (!(isalnum(*p) || strchr("_.$/;<>[]()", *p))) return false;
	}
	return true;
}

static bool contains_ci(const char *haystack, const char *needle) {
	if (!haystack || !needle) return false;
	if (!*needle) return true;
	for (const char *h = haystack; *h; h++) {
		const char *a = h, *b = needle;
		while (*a && *b && tolower((unsigned char)*a) == tolower((unsigned char)*b)) { a++; b++; }
		if (!*b) return true;
	}
	return false;
}

static bool json_contains_text(const RzJson *value, const char *needle) {
	if (!value || !needle || !*needle) return true;
	if (value->type == RZ_JSON_STRING) return contains_ci(value->str_value ? value->str_value : "", needle);
	if (value->type == RZ_JSON_OBJECT) {
		for (const RzJson *c = value->children.first; c; c = c->next) {
			if (json_contains_text(c, needle)) return true;
		}
	} else if (value->type == RZ_JSON_ARRAY) {
		for (const RzJson *c = value->children.first; c; c = c->next) {
			if (json_contains_text(c, needle)) return true;
		}
	}
	return false;
}

static bool file_sha256(const char *path, char out[65]) {
	FILE *file = fopen(path, "rb");
	if (!file) return false;
	RzHash *hash = rz_hash_new();
	RzHashCfg *cfg = NULL;
	if (hash) cfg = rz_hash_cfg_new(hash);
	if (!cfg || !rz_hash_cfg_configure(cfg, "sha256") || !rz_hash_cfg_init(cfg)) {
		if (cfg) rz_hash_cfg_free(cfg);
		if (hash) rz_hash_free(hash);
		fclose(file);
		return false;
	}
	ut8 buffer[65536];
	size_t n;
	ut64 total = 0;
	bool ok = true;
	while ((n = fread(buffer, 1, sizeof(buffer), file)) != 0) {
		total += n;
		if (total > 512ULL * 1024ULL * 1024ULL) { ok = false; break; }
		if (!rz_hash_cfg_update(cfg, buffer, n)) { ok = false; break; }
	}
	if (ferror(file)) ok = false;
	ut8 digest[32];
	if (ok && !rz_hash_cfg_final(cfg)) ok = false;
	RzHashSize digest_size = 0;
	const ut8 *result = ok ? rz_hash_cfg_get_result(cfg, "sha256", &digest_size) : NULL;
	if (!result || digest_size != sizeof(digest)) ok = false;
	if (ok) {
		memcpy(digest, result, sizeof(digest));
		for (size_t i = 0; i < sizeof(digest); i++) snprintf(out + i * 2, 3, "%02x", digest[i]);
		out[64] = '\0';
	}
	rz_hash_cfg_free(cfg);
	rz_hash_free(hash);
	fclose(file);
	return ok;
}

static void command_result(RzMcp *mcp, const RzJson *id, const char *command) {
	if (!mcp->core) {
		result_text(id, "{\"error\":\"no active target; call open_target first\"}", true);
		return;
	}
	char *out = mcp->cache_command && !strcmp(mcp->cache_command, command) ? rz_str_dup(mcp->cache_result) : core_cmd_silent(mcp->core, command);
	if (!out) {
		result_text(id, "{\"error\":\"Rizin operation failed\"}", true);
		return;
	}
	if (!mcp->cache_command || strcmp(mcp->cache_command, command)) {
		cache_clear(mcp);
		mcp->cache_command = rz_str_dup(command);
		mcp->cache_result = rz_str_dup(out);
	}
	PJ *envelope = pj_new();
	pj_o(envelope);
	pj_ks(envelope, "provider", "rizin");
	pj_ks(envelope, "operation", command);
	pj_kn(envelope, "generation", mcp->generation);
	pj_ks(envelope, "target_sha256", mcp->sha256);
	pj_kb(envelope, "static_analysis", true);
	pj_kb(envelope, "source_bytes_modified", false);
	pj_ka(envelope, "limitations");
	pj_s(envelope, "Rizin command result is normalized only at the MCP boundary");
	pj_end(envelope);
	if (!strcmp(command, "idj")) {
		pj_ko(envelope, "type_provenance");
		pj_ks(envelope, "declared", "debug symbols when present");
		pj_ks(envelope, "inferred", "not synthesized by provider");
		pj_ks(envelope, "heuristic", "not synthesized by provider");
		pj_ks(envelope, "unavailable", "records without DWARF/PDB type information");
		pj_end(envelope);
	}
	pj_k(envelope, "result");
	if (rz_json_validate_stream(out)) pj_raw(envelope, out);
	else pj_s(envelope, out);
	pj_end(envelope);
	char *wrapped = pj_drain(envelope);
	result_text(id, wrapped ? wrapped : out, wrapped == NULL);
	free(wrapped);
	free(out);
}

static void pj_copy_key(PJ *j, const RzJson *object, const char *key, const char *output_key) {
	const RzJson *value = json_get(object, key);
	if (!value) return;
	pj_k(j, output_key ? output_key : key);
	rz_json_to_pj(value, j, false);
}

static void command_result_paged(RzMcp *mcp, const RzJson *id, const char *command, const RzJson *args) {
	if (!mcp->core) {
		result_text(id, "{\"error\":\"no active target; call open_target first\"}", true);
		return;
	}
	char *raw = mcp->cache_command && !strcmp(mcp->cache_command, command) ? rz_str_dup(mcp->cache_result) : core_cmd_silent(mcp->core, command);
	if (!raw) {
		result_text(id, "{\"error\":\"Rizin operation failed\"}", true);
		return;
	}
	if (!mcp->cache_command || strcmp(mcp->cache_command, command)) {
		cache_clear(mcp);
		mcp->cache_command = rz_str_dup(command);
		mcp->cache_result = rz_str_dup(raw);
	}
	RzJson *parsed = rz_json_parse(raw);
	ut64 offset = json_uint(args, "offset", 0);
	ut64 limit = json_uint(args, "limit", 20);
	if (!limit || limit > 500) limit = 20;
	PJ *j = pj_new();
	pj_o(j);
	const char *pattern = json_string(args, "pattern");
	if (!pattern && !strcmp(command, "iIj")) pattern = json_string(args, "document");
	if (!pattern && !strcmp(command, "icj")) {
		pattern = json_string(args, "class");
		if (!pattern) pattern = json_string(args, "method");
		if (!pattern) pattern = json_string(args, "field");
	}
	if (parsed && parsed->type == RZ_JSON_ARRAY) {
		ut64 total = 0;
		for (const RzJson *item = parsed->children.first; item; item = item->next) {
			if (!pattern || json_contains_text(item, pattern)) total++;
		}
		pj_kn(j, "total", total);
		pj_kn(j, "offset", offset);
		pj_kn(j, "limit", limit);
		pj_ka(j, "items");
		ut64 index = 0, emitted = 0;
		for (const RzJson *item = parsed->children.first; item; item = item->next) {
			if (pattern && !json_contains_text(item, pattern)) continue;
			if (index++ < offset || emitted >= limit) continue;
			if (item->type == RZ_JSON_OBJECT && json_get(args, "fields")) {
				pj_o(j);
				for (const RzJson *field = item->children.first; field; field = field->next) {
					if (field->key && requested_field(args, field->key)) {
						pj_k(j, field->key);
						rz_json_to_pj(field, j, false);
					}
				}
				pj_end(j);
			} else if (item->type == RZ_JSON_OBJECT && !strcmp(command, "izj")) {
				pj_o(j);
				for (const RzJson *field = item->children.first; field; field = field->next) {
					if (field->key) { pj_k(j, field->key); rz_json_to_pj(field, j, false); }
				}
				pj_ks(j, "encoding", "unknown");
				pj_ks(j, "reference_context", "query procedure_references with the string address");
				pj_end(j);
			} else if (item->type == RZ_JSON_OBJECT && !strcmp(command, "icj")) {
				pj_o(j);
				for (const RzJson *field = item->children.first; field; field = field->next) {
					if (field->key) { pj_k(j, field->key); rz_json_to_pj(field, j, false); }
				}
				const char *document = json_string(args, "document");
				if (document) pj_ks(j, "document_scope", document);
				pj_ks(j, "method_field_scope", "class query; method/field selectors are best-effort pattern filters");
				pj_end(j);
			} else {
				rz_json_to_pj(item, j, false);
			}
			emitted++;
		}
		pj_end(j);
		if (offset + emitted < total) {
			pj_kn(j, "next_offset", offset + emitted);
		} else {
			pj_knull(j, "next_offset");
		}
	} else {
		pj_ks(j, "error", "Rizin returned invalid JSON");
	}
	pj_end(j);
	char *out = pj_drain(j);
	PJ *envelope = pj_new();
	pj_o(envelope);
	pj_ks(envelope, "provider", "rizin");
	pj_ks(envelope, "operation", command);
	pj_kn(envelope, "generation", mcp->generation);
	pj_ks(envelope, "target_sha256", mcp->sha256);
	const char *provenance = !strcmp(command, "idj") || !strcmp(command, "iLj") ? "debug metadata (declared when available; inferred fields are not added)" :
		(!strcmp(command, "iIj") ? "Rizin container/document loader metadata" : "Rizin inventory metadata");
	pj_ks(envelope, "provenance", provenance);
	pj_k(envelope, "result");
	if (out) pj_raw(envelope, out); else pj_raw(envelope, "null");
	pj_end(envelope);
	char *wrapped = pj_drain(envelope);
	result_text(id, wrapped ? wrapped : (out ? out : "{\"error\":\"pagination failed\"}"), wrapped == NULL && out == NULL);
	free(wrapped);
	free(out);
	rz_json_free(parsed);
	free(raw);
}

static void write_json(const char *s) {
	fputs(s, stdout);
	fputc('\n', stdout);
	fflush(stdout);
}

void rpc_error(const RzJson *id, int code, const char *message) {
	PJ *j = pj_new();
	pj_o(j);
	pj_ks(j, "jsonrpc", "2.0");
	if (id && id->type == RZ_JSON_STRING) {
		pj_ks(j, "id", id->str_value);
	} else if (id && id->type == RZ_JSON_INTEGER) {
		pj_kn(j, "id", id->num.u_value);
	} else {
		pj_knull(j, "id");
	}
	pj_ko(j, "error");
	pj_ki(j, "code", code);
	pj_ks(j, "message", message);
	pj_end(j);
	pj_end(j);
	write_json(pj_string(j));
	pj_free(j);
}

static void result_text(const RzJson *id, const char *text, bool failed) {
	if (text && strlen(text) > RESULT_MAX) {
		text = "{\"error\":\"result exceeds 16 MiB budget\",\"truncated\":true}";
		failed = true;
	}
	PJ *j = pj_new();
	pj_o(j);
	pj_ks(j, "jsonrpc", "2.0");
	if (id && id->type == RZ_JSON_INTEGER) {
		pj_kn(j, "id", id->num.u_value);
	} else if (id && id->type == RZ_JSON_STRING) {
		pj_ks(j, "id", id->str_value);
	} else {
		pj_knull(j, "id");
	}
	pj_ko(j, "result");
	pj_ka(j, "content");
	pj_o(j);
	pj_ks(j, "type", "text");
	pj_ks(j, "text", text ? text : "{}");
	pj_end(j);
	pj_end(j);
	pj_kb(j, "isError", failed);
	pj_end(j);
	pj_end(j);
	write_json(pj_string(j));
	pj_free(j);
}

static void result_json(const RzJson *id, const char *json) {
	PJ *j = pj_new();
	pj_o(j);
	pj_ks(j, "jsonrpc", "2.0");
	if (id && id->type == RZ_JSON_INTEGER) {
		pj_kn(j, "id", id->num.u_value);
	} else if (id && id->type == RZ_JSON_STRING) {
		pj_ks(j, "id", id->str_value);
	} else {
		pj_knull(j, "id");
	}
	pj_k(j, "result");
	pj_raw(j, json ? json : "null");
	pj_end(j);
	write_json(pj_string(j));
	pj_free(j);
}

static void tools_list(const RzJson *id) {
	static const char *names[] = {
		"open_target", "close_target", "target_session", "target_summary",
		"binary_overview", "query_inventory", "function_view",
		"query_symbols", "inspect_function", "inspect_address", "search_binary",
		"read_bytes", "run_analysis", "compare_targets", "compare_functions",
		"explain_function", "detect_capabilities", "rename_symbol", "annotate_function",
		"address_to_file_offset", "list_segments", "inspect_native_instruction", "procedure_references",
		"list_documents", "inspect_dex_class", "inspect_native_data_type", "query_debug_types", "query_debug_lines",
		"function_summary", "call_graph", "resolve_call_targets", "dataflow", "analysis_status"
	};
	PJ *j = pj_new();
	pj_o(j);
	pj_ka(j, "tools");
	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		pj_o(j);
		pj_ks(j, "name", names[i]);
		const char *description = i == 0 ? "Open one local target read-only; never execute it." :
			(i == 4 ? "Query bounded functions, imports, exports, strings or sections." :
			(i == 5 ? "Inspect one function using a selected facet." : "Rizin static-analysis session operation."));
		pj_ks(j, "description", description);
		pj_ko(j, "inputSchema");
		pj_ks(j, "type", "object");
		pj_kb(j, "additionalProperties", false);
		if (strcmp(names[i], "close_target") && strcmp(names[i], "target_session")) {
			pj_ko(j, "properties");
			pj_ko(j, "analysis_id"); pj_ks(j, "type", "string"); pj_ks(j, "description", "Session handle returned by target_session"); pj_end(j);
			pj_ko(j, "handle"); pj_ks(j, "type", "string"); pj_ks(j, "description", "Stable function handle returned by function_summary"); pj_end(j);
			const char *keys = !strcmp(names[i], "open_target") ? "path" :
				(!strcmp(names[i], "query_symbols") || !strcmp(names[i], "search_binary") ? "kind,pattern" :
				(!strcmp(names[i], "inspect_function") || !strcmp(names[i], "function_summary") || !strcmp(names[i], "call_graph") || !strcmp(names[i], "resolve_call_targets") || !strcmp(names[i], "dataflow") ? "function" :
				(!strcmp(names[i], "inspect_address") || !strcmp(names[i], "read_bytes") ? "address" :
				(!strcmp(names[i], "compare_targets") || !strcmp(names[i], "compare_functions") ? "left,right" : ""))));
			char keybuf[128]; snprintf(keybuf, sizeof(keybuf), "%s", keys);
			char *state = NULL;
			for (char *key = strtok_r(keybuf, ",", &state); key; key = strtok_r(NULL, ",", &state)) {
				pj_ko(j, key); pj_ks(j, "type", "string"); pj_end(j);
			}
			pj_end(j);
			pj_ka(j, "required");
			if (!strcmp(names[i], "open_target")) pj_s(j, "path"); else pj_s(j, "analysis_id");
			pj_end(j);
		}
		pj_end(j);
		pj_end(j);
	}
	pj_end(j);
	pj_end(j);
	char *tools = pj_drain(j);
	result_json(id, tools);
	free(tools);
}

static char *session_json(const RzMcp *mcp) {
	PJ *j = pj_new();
	pj_o(j);
	pj_ks(j, "provider", "rizin");
	pj_kn(j, "generation", mcp->generation);
	pj_kb(j, "active", mcp->core != NULL);
	pj_kb(j, "source_bytes_modified", false);
	if (mcp->path) {
		pj_ks(j, "path", mcp->path);
		pj_ks(j, "sha256", mcp->sha256);
		pj_ks(j, "analysis_profile", mcp->profile[0] ? mcp->profile : "standard");
		ut64 profile_hash = 1469598103934665603ULL;
		for (const unsigned char *p = (const unsigned char *)(mcp->profile[0] ? mcp->profile : "standard"); *p; p++) profile_hash = (profile_hash ^ *p) * 1099511628211ULL;
		char profile_id[32]; snprintf(profile_id, sizeof(profile_id), "%016llx", (unsigned long long)profile_hash);
		pj_ks(j, "analysis_profile_hash", profile_id);
		char handle[128];
		snprintf(handle, sizeof(handle), "rizin:%lu:%.*s", mcp->generation, 16, mcp->sha256);
		pj_ks(j, "analysis_id", handle);
	}
	pj_end(j);
	char *out = pj_drain(j);
	return out;
}

static void call_tool(RzMcp *mcp, const RzJson *id, const char *name, const RzJson *args) {
	if (!strcmp(name, "target_session")) {
		char *s = session_json(mcp);
		result_text(id, s, false);
		free(s);
		return;
	}
	if (!strcmp(name, "close_target")) {
		if (mcp->core) {
			rz_core_free(mcp->core);
			mcp->core = NULL;
		}
		cache_clear(mcp);
		free(mcp->path);
		mcp->path = NULL;
		char *s = session_json(mcp);
		result_text(id, s, false);
		free(s);
		return;
	}
	if (!strcmp(name, "open_target")) {
		const char *path = json_string(args, "path");
		if (!path || path[0] != '/') {
			result_text(id, "{\"error\":\"path must be absolute\"}", true);
			return;
		}
		RzCore *core = rz_core_new();
		const RzJson *raw = json_get(args, "raw");
		if (core && raw && raw->type == RZ_JSON_OBJECT) {
			const char *language = json_string(raw, "language");
			const char *endian = json_string(raw, "endian");
			if (language) rz_config_set_string(rz_core_get_config(core), "asm.arch", language);
			if (endian) rz_config_set_bool(rz_core_get_config(core), "cfg.bigendian", !strcasecmp(endian, "big"));
			if (json_get(raw, "base")) rz_config_set_integer(rz_core_get_config(core), "bin.baddr", json_uint(raw, "base", 0));
			rz_config_set_bool(rz_core_get_config(core), "bin.raw", true);
		}
		if (!core || !rz_core_file_open(core, path, RZ_PERM_R, 0) || !rz_core_bin_load(core, NULL, raw && raw->type == RZ_JSON_OBJECT ? json_uint(raw, "base", 0) : 0)) {
			if (core) rz_core_free(core);
			result_text(id, "{\"error\":\"unable to open target read-only\"}", true);
			return;
		}
		if (mcp->core) rz_core_free(mcp->core);
		cache_clear(mcp);
		free(mcp->path);
		mcp->core = core;
		mcp->path = rz_str_dup(path);
		if (!file_sha256(path, mcp->sha256)) mcp->sha256[0] = '\0';
		const char *profile = json_string(args, "analysis_profile");
		strncpy(mcp->profile, profile ? profile : "standard", sizeof(mcp->profile) - 1);
		mcp->profile[sizeof(mcp->profile) - 1] = '\0';
		const char *expected = json_string(args, "sha256");
		if (expected && strcasecmp(expected, mcp->sha256)) {
			rz_core_free(mcp->core);
			mcp->core = NULL;
			free(mcp->path);
			mcp->path = NULL;
			result_text(id, "{\"error\":\"sha256 does not match target\"}", true);
			return;
		}
		mcp->generation++;
		char *s = session_json(mcp);
		result_text(id, s, false);
		free(s);
		return;
	}
	if (!strcmp(name, "target_summary") || !strcmp(name, "binary_overview")) {
		command_result(mcp, id, "ij");
		return;
	}
	if (!strcmp(name, "query_symbols") || !strcmp(name, "query_inventory")) {
		const char *kind = json_string(args, "kind");
		const char *command = !strcmp(kind ? kind : "", "functions") ? "aflj" :
			(!strcmp(kind ? kind : "", "imports") ? "iij" :
			(!strcmp(kind ? kind : "", "exports") ? "iEj" :
			(!strcmp(kind ? kind : "", "strings") ? "izj" :
			(!strcmp(kind ? kind : "", "sections") ? "iSj" : NULL))));
		if (!command) {
			result_text(id, "{\"error\":\"kind must be functions, imports, exports, strings or sections\"}", true);
			return;
		}
		command_result_paged(mcp, id, command, args);
		return;
	}
	if (!strcmp(name, "list_segments")) {
		command_result(mcp, id, "iSj");
		return;
	}
	if (!strcmp(name, "function_view")) {
		char procedure_handle[512]; const char *procedure = procedure_selector(args, procedure_handle, sizeof(procedure_handle));
		const char *facet = json_string(args, "facet");
		if (!safe_token(procedure)) {
			result_text(id, "{\"error\":\"procedure must be a safe name or address\"}", true);
			return;
		}
		const char *prefix = !strcmp(facet ? facet : "summary", "pseudocode") ? "pdcj" :
			(!strcmp(facet ? facet : "summary", "instructions") ? "pdfj" :
			(!strcmp(facet ? facet : "summary", "cfg") ? "agfj" :
			(!strcmp(facet ? facet : "summary", "references") ? "axtj" : "afij")));
		char command[512];
		snprintf(command, sizeof(command), "%s @ %s", prefix, procedure);
		command_result(mcp, id, command);
		return;
	}
	if (!strcmp(name, "address_to_file_offset")) {
		const char *address = json_string(args, "address");
		if (!safe_token(address)) {
			result_text(id, "{\"error\":\"address must be hexadecimal\"}", true);
			return;
		}
		char command[256];
		snprintf(command, sizeof(command), "?v %s", address);
		command_result(mcp, id, command);
		return;
	}
	if (!strcmp(name, "inspect_native_instruction")) {
		const char *address = json_string(args, "address");
		if (!safe_token(address)) {
			result_text(id, "{\"error\":\"address must be hexadecimal\"}", true);
			return;
		}
		char command[256];
		snprintf(command, sizeof(command), "aoj @ %s", address);
		command_result(mcp, id, command);
		return;
	}
	if (!strcmp(name, "procedure_references")) {
		char procedure_handle[512]; const char *procedure = procedure_selector(args, procedure_handle, sizeof(procedure_handle));
		if (!safe_token(procedure)) {
			result_text(id, "{\"error\":\"procedure must be a safe name or address\"}", true);
			return;
		}
		char command[512];
		snprintf(command, sizeof(command), "axtj @ %s", procedure);
		command_result(mcp, id, command);
		return;
	}
	if (!strcmp(name, "list_documents")) {
		if (!mcp->path) {
			result_text(id, "{\"error\":\"no active target\"}", true);
			return;
		}
		command_result_paged(mcp, id, "iIj", args);
		return;
	}
	if (!strcmp(name, "inspect_dex_class")) {
		const char *klass = json_string(args, "class");
		if (!safe_dex_token(klass)) {
			result_text(id, "{\"error\":\"class must be a safe DEX class identifier\"}", true);
			return;
		}
		command_result_paged(mcp, id, "icj", args);
		return;
	}
	if (!strcmp(name, "inspect_native_data_type")) {
		if (json_string(args, "type")) {
			command_result(mcp, id, "tdj");
		} else {
			command_result(mcp, id, "afij");
		}
		return;
	}
	if (!strcmp(name, "query_debug_types")) {
		command_result(mcp, id, "idj");
		return;
	}
	if (!strcmp(name, "query_debug_lines")) {
		command_result(mcp, id, "iLj");
		return;
	}
	if (!strcmp(name, "inspect_function")) {
		char function_handle[512]; const char *function = function_selector(args, function_handle, sizeof(function_handle));
		const char *facet = json_string(args, "facet");
		if (!safe_token(function)) {
			result_text(id, "{\"error\":\"function must be a safe name or address\"}", true);
			return;
		}
		const char *prefix = !strcmp(facet ? facet : "summary", "pseudocode") ? "pdcj" :
			(!strcmp(facet ? facet : "summary", "instructions") ? "pdfj" :
			(!strcmp(facet ? facet : "summary", "cfg") ? "agfj" :
			(!strcmp(facet ? facet : "summary", "xrefs") ? "axtj" : "afij")));
		char command[512];
		snprintf(command, sizeof(command), "%s @ %s", prefix, function);
		command_result(mcp, id, command);
		return;
	}
	if (!strcmp(name, "function_summary") || !strcmp(name, "call_graph") || !strcmp(name, "resolve_call_targets") || !strcmp(name, "dataflow")) {
		if (!mcp->core) {
			result_text(id, "{\"error\":\"no active target; call open_target first\"}", true);
			return;
		}
		char function_handle[512]; const char *function = function_selector(args, function_handle, sizeof(function_handle));
		if (!safe_token(function)) {
			result_text(id, "{\"error\":\"function must be a safe name or address\"}", true);
			return;
		}
		const char *command = !strcmp(name, "function_summary") ? "afij" :
			(!strcmp(name, "call_graph") ? "agcj" :
			(!strcmp(name, "resolve_call_targets") ? "pdfj" : "pdfj"));
		char request[512];
		snprintf(request, sizeof(request), "%s @ %s", command, function);
		if (!strcmp(name, "call_graph")) {
			char incoming[512], outgoing[512];
			snprintf(incoming, sizeof(incoming), "axtj @ %s", function);
			snprintf(outgoing, sizeof(outgoing), "axfj @ %s", function);
			char *in = core_cmd_silent(mcp->core, incoming);
			char *outgoing_raw = core_cmd_silent(mcp->core, outgoing);
			PJ *j = pj_new(); pj_o(j);
			pj_ks(j, "function", function);
			pj_ks(j, "analysis_source", "Rizin xref indexes");
			pj_k(j, "callers"); if (in && rz_json_validate_stream(in)) pj_raw(j, in); else pj_raw(j, "[]"); pj_end(j);
			pj_k(j, "callees"); if (outgoing_raw && rz_json_validate_stream(outgoing_raw)) pj_raw(j, outgoing_raw); else pj_raw(j, "[]"); pj_end(j);
			pj_ks(j, "confidence", "unknown");
			pj_kb(j, "partial", true);
			pj_ks(j, "limitations", "indirect calls and unresolved jump-table targets are not guaranteed");
			pj_end(j);
			char *normalized = pj_drain(j);
			result_text(id, normalized ? normalized : "{\"error\":\"call graph unavailable\"}", normalized == NULL);
			free(normalized); free(in); free(outgoing_raw);
			return;
		}
		if (!strcmp(name, "resolve_call_targets")) {
			char *raw = core_cmd_silent(mcp->core, request);
			PJ *j = pj_new(); pj_o(j);
			pj_ks(j, "function", function);
			pj_ks(j, "analysis_source", "Rizin disassembly call operands");
			pj_k(j, "instructions"); if (raw && rz_json_validate_stream(raw)) pj_raw(j, raw); else pj_raw(j, "[]"); pj_end(j);
			pj_k(j, "targets"); pj_raw(j, "[]"); pj_end(j);
			pj_kb(j, "partial", true);
			pj_ks(j, "limitations", "target extraction is conservative; indirect calls require additional type or value analysis");
			pj_end(j);
			char *normalized = pj_drain(j);
			result_text(id, normalized ? normalized : "{\"error\":\"call target resolution unavailable\"}", normalized == NULL);
			free(normalized); free(raw);
			return;
		}
		if (!strcmp(name, "dataflow")) {
			char *raw = core_cmd_silent(mcp->core, request);
			PJ *j = pj_new(); pj_o(j);
			pj_ks(j, "function", function);
			pj_ks(j, "analysis_source", "Rizin instruction/basic-block view");
			pj_k(j, "blocks"); if (raw && rz_json_validate_stream(raw)) pj_raw(j, raw); else pj_raw(j, "[]"); pj_end(j);
			pj_kb(j, "partial", true);
			pj_ks(j, "confidence", "structural");
			pj_ks(j, "limitations", "register and memory dependencies are not fully normalized");
			pj_end(j);
			char *normalized = pj_drain(j);
			result_text(id, normalized ? normalized : "{\"error\":\"dataflow unavailable\"}", normalized == NULL);
			free(normalized); free(raw);
			return;
		}
		if (!strcmp(name, "function_summary")) {
			char *raw = core_cmd_silent(mcp->core, request);
			RzJson *parsed = raw ? rz_json_parse(raw) : NULL;
			const RzJson *item = parsed && parsed->type == RZ_JSON_ARRAY ? parsed->children.first : NULL;
			PJ *j = pj_new();
			pj_o(j);
			pj_ks(j, "analysis_source", "Rizin function metadata");
			pj_copy_key(j, item, "name", NULL); pj_copy_key(j, item, "offset", "address");
			pj_copy_key(j, item, "size", NULL); pj_copy_key(j, item, "signature", NULL);
			pj_copy_key(j, item, "cc", NULL); pj_copy_key(j, item, "nargs", "arguments");
			pj_copy_key(j, item, "nlocals", "locals"); pj_copy_key(j, item, "nbbs", "basic_blocks");
			char function_handle[256];
			snprintf(function_handle, sizeof(function_handle), "rizin:%.*s:function:%s", 16, mcp->sha256, function);
			pj_ks(j, "function_handle", function_handle);
			pj_ks(j, "limitations", "types and call targets may be inferred or incomplete");
			pj_end(j);
			char *out = pj_drain(j);
			result_text(id, out ? out : "{\"error\":\"function summary unavailable\"}", out == NULL);
			free(out); rz_json_free(parsed); free(raw);
			return;
		}
		command_result(mcp, id, request);
		return;
	}
	if (!strcmp(name, "inspect_address")) {
		const char *address = json_string(args, "address");
		if (!safe_token(address)) {
			result_text(id, "{\"error\":\"address must be hexadecimal\"}", true);
			return;
		}
		char command[512];
		snprintf(command, sizeof(command), "aoj @ %s", address);
		command_result(mcp, id, command);
		return;
	}
	if (!strcmp(name, "search_binary")) {
		const char *kind = json_string(args, "kind");
		const char *pattern = json_string(args, "pattern");
		if (!pattern || strlen(pattern) > 128 || (kind && !strcmp(kind, "bytes") && !safe_token(pattern))) {
			result_text(id, "{\"error\":\"invalid search pattern\"}", true);
			return;
		}
		if (!strcmp(kind ? kind : "", "strings")) {
			/* `iz` only reports strings from the loader's data sections.  Mach-O
			 * Objective-C method names and some linker-owned constants live in
			 * otherwise-unmapped string sections; `izz` is the complete-binary
			 * inventory and is required for protocol-string discovery. */
			command_result_paged(mcp, id, "izzj", args);
		} else if (!strcmp(kind ? kind : "", "functions")) {
			command_result_paged(mcp, id, "aflj", args);
		} else if (!strcmp(kind ? kind : "", "imports")) {
			command_result_paged(mcp, id, "iij", args);
		} else {
			result_text(id, "{\"error\":\"search kind must be strings, functions or imports\"}", true);
		}
		return;
	}
	if (!strcmp(name, "read_bytes")) {
		const char *address = json_string(args, "address");
		ut64 length = json_uint(args, "length", 0);
		if (!safe_token(address) || !length || length > 1048576) {
			result_text(id, "{\"error\":\"address or length is invalid\"}", true);
			return;
		}
		char command[512];
		snprintf(command, sizeof(command), "pxj %llu @ %s", (unsigned long long)length, address);
		command_result(mcp, id, command);
		return;
	}
	if (!strcmp(name, "run_analysis")) {
		const char *profile = json_string(args, "profile");
		const char *command = !strcmp(profile ? profile : "standard", "fast") ? "aa" :
			(!strcmp(profile ? profile : "standard", "deep") ? "aaaa" : "aaa");
		cache_clear(mcp);
		command_result(mcp, id, command);
		return;
	}
	if (!strcmp(name, "compare_functions")) {
		const char *left = json_string(args, "left");
		const char *right = json_string(args, "right");
		if (!safe_token(left) || !safe_token(right) || !mcp->core) {
			result_text(id, "{\"error\":\"two safe function names and an active target are required\"}", true);
			return;
		}
		char command[512];
		snprintf(command, sizeof(command), "pdfj @ %s", left);
		char *l = core_cmd_silent(mcp->core, command);
		snprintf(command, sizeof(command), "pdfj @ %s", right);
		char *r = core_cmd_silent(mcp->core, command);
		PJ *j = pj_new();
		pj_o(j);
		pj_ks(j, "provider", "rizin"); pj_ks(j, "operation", "compare_functions");
		pj_kn(j, "generation", mcp->generation); pj_ks(j, "target_sha256", mcp->sha256);
		pj_ks(j, "provenance", "Rizin disassembly output");
		pj_k(j, "left"); if (l && rz_json_validate_stream(l)) pj_raw(j, l); else pj_raw(j, "null");
		pj_k(j, "right"); if (r && rz_json_validate_stream(r)) pj_raw(j, r); else pj_raw(j, "null");
		pj_ks(j, "comparison", "raw function views; semantic diff is not inferred");
		pj_ks(j, "limitations", "relocation and compiler normalization are not applied");
		pj_end(j);
		char *out = pj_drain(j);
		result_text(id, out, false);
		free(out);
		free(l);
		free(r);
		return;
	}
	if (!strcmp(name, "compare_targets")) {
		const char *left = json_string(args, "left");
		const char *right = json_string(args, "right");
		struct stat ls, rs;
		if (!left || !right || left[0] != '/' || right[0] != '/' || stat(left, &ls) || stat(right, &rs)) {
			result_text(id, "{\"error\":\"two existing absolute paths are required\"}", true);
			return;
		}
		char left_hash[65] = { 0 }, right_hash[65] = { 0 };
		if (!file_sha256(left, left_hash) || !file_sha256(right, right_hash)) {
			result_text(id, "{\"error\":\"unable to hash comparison targets\"}", true);
			return;
		}
		PJ *j = pj_new();
		pj_o(j);
		pj_ks(j, "provider", "rizin"); pj_ks(j, "operation", "compare_targets");
		pj_ks(j, "provenance", "direct file reads and SHA-256");
		pj_kn(j, "left_size", (ut64)ls.st_size);
		pj_kn(j, "right_size", (ut64)rs.st_size);
		pj_ks(j, "left_sha256", left_hash);
		pj_ks(j, "right_sha256", right_hash);
		pj_kb(j, "same_bytes", !strcmp(left_hash, right_hash));
		pj_kb(j, "same_size", ls.st_size == rs.st_size);
		ut64 differing = 0;
		FILE *lf = fopen(left, "rb"), *rf = fopen(right, "rb");
		ut8 lb[65536], rb[65536];
		if (lf && rf) {
			while (!feof(lf) || !feof(rf)) {
				size_t ln = fread(lb, 1, sizeof(lb), lf), rn = fread(rb, 1, sizeof(rb), rf);
				size_t n = ln > rn ? ln : rn;
				for (size_t k = 0; k < n; k++) if (k >= ln || k >= rn || lb[k] != rb[k]) differing++;
				if (!n) break;
			}
		}
		if (lf) fclose(lf); if (rf) fclose(rf);
		pj_kn(j, "differing_bytes", differing);
		pj_ks(j, "comparison", "bounded full byte comparison; semantic relocation-aware diff is not inferred");
		pj_end(j);
		char *out = pj_drain(j);
		result_text(id, out, false);
		free(out);
		return;
	}
	if (!strcmp(name, "detect_capabilities")) {
		if (!mcp->core) {
			result_text(id, "{\"error\":\"no active target\"}", true);
			return;
		}
		char *imports = core_cmd_silent(mcp->core, "iij");
		PJ *j = pj_new();
		pj_o(j);
		pj_ka(j, "capabilities");
		const char *names[] = { "network", "file_io", "process_creation", "crypto", "anti_debug", "persistence" };
		for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
			bool found = false;
			char evidence[160] = { 0 };
			if (imports) {
				const char *patterns[] = { "socket|connect|send|recv|http|dns", "open|read|write|fopen|unlink", "exec|spawn|fork|system|popen", "crypt|sha|aes|des|md5|rsa", "ptrace|sysctl|debug|isDebugger", "launch|service|registry|startup" };
				char *copy = rz_str_dup(imports);
				char *line_state = NULL;
				for (char *line = strtok_r(copy, "\n", &line_state); line; line = strtok_r(NULL, "\n", &line_state)) {
					char lower[512]; size_t n = strlen(line); if (n >= sizeof(lower)) n = sizeof(lower) - 1;
					for (size_t k = 0; k < n; k++) lower[k] = (char)tolower((unsigned char)line[k]); lower[n] = '\0';
					char *pattern = rz_str_dup(patterns[i]);
					char *part_state = NULL;
					for (char *part = strtok_r(pattern, "|", &part_state); part; part = strtok_r(NULL, "|", &part_state)) if (strstr(lower, part)) { found = true; snprintf(evidence, sizeof(evidence), "%s", line); break; }
					free(pattern); if (found) break;
				}
				free(copy);
			}
			pj_o(j); pj_ks(j, "name", names[i]); pj_kb(j, "observed", found); pj_ks(j, "source", "import-name heuristic"); if (found) pj_ks(j, "evidence", evidence); pj_end(j);
		}
		pj_end(j);
		pj_ks(j, "limitations", "heuristic import classification; not runtime behavior");
		pj_end(j);
		char *out = pj_drain(j);
		result_text(id, out, false); free(out); free(imports);
		return;
	}
	if (!strcmp(name, "analysis_status")) {
		if (!mcp->core) {
			result_text(id, "{\"error\":\"no active target\"}", true);
			return;
		}
		char *raw = core_cmd_silent(mcp->core, "aflj");
		char *imports_raw = core_cmd_silent(mcp->core, "iij");
		char *exports_raw = core_cmd_silent(mcp->core, "iEj");
		char *strings_raw = core_cmd_silent(mcp->core, "izj");
		char *segments_raw = core_cmd_silent(mcp->core, "iSj");
		RzJson *items = raw ? rz_json_parse(raw) : NULL;
		RzJson *imports = imports_raw ? rz_json_parse(imports_raw) : NULL;
		RzJson *exports = exports_raw ? rz_json_parse(exports_raw) : NULL;
		RzJson *strings = strings_raw ? rz_json_parse(strings_raw) : NULL;
		RzJson *segments = segments_raw ? rz_json_parse(segments_raw) : NULL;
		ut64 executable_bytes = 0;
		if (segments && segments->type == RZ_JSON_ARRAY) {
			for (const RzJson *seg = segments->children.first; seg; seg = seg->next) {
				const char *perm = json_string(seg, "perm");
				if (perm && strchr(perm, 'x')) executable_bytes += json_uint(seg, "size", 0);
			}
		}
		PJ *j = pj_new();
		pj_o(j);
		pj_ks(j, "analysis_source", "Rizin aflj metadata");
		pj_kb(j, "analysis_complete", items && items->type == RZ_JSON_ARRAY && items->children.count > 0);
		if (!raw) pj_ks(j, "failure_reason", "Rizin did not return function metadata");
		pj_kn(j, "functions_discovered", items && items->type == RZ_JSON_ARRAY ? items->children.count : 0);
		pj_kn(j, "imports_count", imports && imports->type == RZ_JSON_ARRAY ? imports->children.count : 0);
		pj_kn(j, "exports_count", exports && exports->type == RZ_JSON_ARRAY ? exports->children.count : 0);
		pj_kn(j, "strings_count", strings && strings->type == RZ_JSON_ARRAY ? strings->children.count : 0);
		pj_kn(j, "segments_count", segments && segments->type == RZ_JSON_ARRAY ? segments->children.count : 0);
		pj_kn(j, "executable_bytes", executable_bytes);
		pj_ks(j, "coverage", items && items->type == RZ_JSON_ARRAY ? "function discovery only" : "unavailable");
		pj_ka(j, "uncovered");
		pj_s(j, "executable byte coverage is not reported by this provider");
		pj_s(j, "undiscovered functions and indirect control flow remain unknown");
		pj_end(j);
		pj_ks(j, "limitations", "counts are static indexes; they do not prove execution, reachability, or complete analysis");
		pj_end(j);
		char *out = pj_drain(j);
		result_text(id, out, false);
		free(out); rz_json_free(items); rz_json_free(imports); rz_json_free(exports); rz_json_free(strings); rz_json_free(segments);
		free(raw); free(imports_raw); free(exports_raw); free(strings_raw); free(segments_raw);
		return;
	}
	if (!strcmp(name, "explain_function")) {
		if (!mcp->core) {
			result_text(id, "{\"error\":\"no active target; call open_target first\"}", true);
			return;
		}
		char function_handle[512]; const char *function = function_selector(args, function_handle, sizeof(function_handle));
		if (!safe_token(function)) {
			result_text(id, "{\"error\":\"function must be a safe name or address\"}", true);
			return;
		}
		char command[512];
		snprintf(command, sizeof(command), "pdfj @ %s", function);
		char *out = core_cmd_silent(mcp->core, command);
		PJ *j = pj_new();
		pj_o(j);
		pj_ks(j, "status", "inference requires model interpretation");
		pj_ks(j, "observation", out ? out : "null");
		pj_ks(j, "confidence", "unknown");
		pj_end(j);
		char *wrapped = pj_drain(j);
		result_text(id, wrapped, out == NULL);
		free(out);
		free(wrapped);
		return;
	}
	if (!strcmp(name, "rename_symbol") || !strcmp(name, "annotate_function")) {
		char function_handle[512]; const char *function = function_selector(args, function_handle, sizeof(function_handle));
		const char *value = json_string(args, !strcmp(name, "rename_symbol") ? "name" : "comment");
		if (!safe_token(function) || !value || strlen(value) > 1024 || strchr(value, '\n')) {
			result_text(id, "{\"error\":\"invalid session metadata\"}", true);
			return;
		}
		char command[1400];
		snprintf(command, sizeof(command), "%s %s @ %s", !strcmp(name, "rename_symbol") ? "afn" : "CC", value, function);
		command_result(mcp, id, command);
		return;
	}
	result_text(id, "{\"error\":\"unknown tool\"}", true);
}

void rz_mcp_handle(RzMcp *mcp, char *line) {
	RzJson *req = rz_json_parse(line);
	if (!req || req->type != RZ_JSON_OBJECT) {
		rpc_error(NULL, -32700, "Malformed JSON");
		rz_json_free(req);
		return;
	}
	const RzJson *id = json_get(req, "id");
	const char *method = json_string(req, "method");
	const RzJson *params = json_get(req, "params");
	if (!method) {
		rpc_error(id, -32600, "Invalid request");
	} else if (!strcmp(method, "initialize")) {
		result_json(id, "{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{\"tools\":{\"listChanged\":false}},\"serverInfo\":{\"name\":\"rz-mcp\",\"version\":\"0.1.0\"}}");
	} else if (!strcmp(method, "ping")) {
		result_json(id, "{}");
	} else if (!strcmp(method, "tools/list")) {
		tools_list(id);
	} else if (!strcmp(method, "tools/call")) {
		const char *name = json_string(params, "name");
		if (!name) {
			rpc_error(id, -32602, "tools/call requires a tool name");
		} else if (tool_requires_handle(name) && !json_string(json_get(params, "arguments"), "analysis_id")) {
			rpc_error(id, -32001, "analysis_id is required; call target_session first");
		} else if (!valid_analysis_handle(mcp, json_get(params, "arguments"))) {
			rpc_error(id, -32001, "analysis_id does not match the active target session");
		} else if (!valid_tool_args(name, json_get(params, "arguments")) || !required_tool_args(name, json_get(params, "arguments")) || !valid_tool_types(name, json_get(params, "arguments"))) {
			rpc_error(id, -32602, "tool arguments are invalid or contain unknown fields");
		} else {
			call_tool(mcp, id, name, json_get(params, "arguments"));
		}
	} else if (id) {
		rpc_error(id, -32601, "Method not found");
	}
	rz_json_free(req);
}

