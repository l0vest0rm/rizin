// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#include "rz-mcp.h"
#include <rz_build_version.h>
#include <rz_util/rz_time.h>
#include <rz_util/rz_sys.h>
#include <rz_util/rz_file.h>
#include <rz_cmd.h>

static void cache_clear(RzMcp *mcp) {
	free(mcp->cache_command);
	free(mcp->cache_result);
	mcp->cache_command = NULL;
	mcp->cache_result = NULL;
	mcp->cache_bytes = 0;
	mcp->cache_hits = 0;
}

/** Dispose an active or rejected candidate without recycling its session generation. */
RZ_IPI void rz_mcp_session_fini(RzMcp *mcp) {
	unsigned long generation = mcp->generation;
	if (mcp->core) {
		rz_core_free(mcp->core);
	}
	free(mcp->path);
	free(mcp->raw);
	rz_list_free(mcp->history);
	cache_clear(mcp);
	memset(mcp, 0, sizeof(*mcp));
	mcp->generation = generation;
}

static void provider_result(const RzJson *id, const char *text, bool failed, const RzMcp *cache);

static void result_text(const RzJson *id, const char *text, bool failed) {
	provider_result(id, text, failed, NULL);
}

RZ_IPI char *core_cmd_silent(RzCore *core, const char *command) {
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

static bool valid_analysis_handle(const RzMcp *mcp, const RzJson *args) {
	const char *handle = json_string(args, "analysis_id");
	if (!handle) return true;
	if (!mcp || !mcp->core || !mcp->path) return false;
	return !strcmp(handle, mcp->analysis_id);
}

/** A new snapshot invalidates every previously issued live reference. */
static void commit_revision(RzMcp *mcp) {
	cache_clear(mcp);
	mcp->function_count = 0;
	mcp->address_count = 0;
	snprintf(mcp->analysis_id, sizeof(mcp->analysis_id), "%s:%lu",
		mcp->session_id, ++mcp->revision);
}

static const char *function_selector(const RzMcp *mcp, const RzJson *args,
		char *buffer, size_t size) {
	const char *function = json_string(args, "function");
	if (function) {
		return function;
	}
	const char *handle = json_string(args, "handle");
	if (!handle) {
		return NULL;
	}
	for (size_t i = 0; i < mcp->function_count; i++) {
		char key[180];
		snprintf(key, sizeof(key), "%s:function:%zu", mcp->analysis_id, i);
		if (!strcmp(key, handle)) {
			snprintf(buffer, size, "0x%" PFMT64x, mcp->functions[i]);
			return buffer;
		}
	}
	return NULL;
}

static const char *procedure_selector(const RzMcp *mcp, const RzJson *args,
		char *buffer, size_t size) {
	const char *procedure = json_string(args, "procedure");
	return procedure ? procedure : function_selector(mcp, args, buffer, size);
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

/** Hash the same stream subsequently consumed by the document reader. */
static bool stream_sha256(FILE *file, char out[65], const RzMcp *target) {
	RzHash *hash = rz_hash_new();
	RzHashCfg *cfg = NULL;
	if (hash) cfg = rz_hash_cfg_new(hash);
	if (!cfg || !rz_hash_cfg_configure(cfg, "sha256") || !rz_hash_cfg_init(cfg)) {
		if (cfg) rz_hash_cfg_free(cfg);
		if (hash) rz_hash_free(hash);
		return false;
	}
	ut8 buffer[65536], loaded[65536];
	size_t n;
	ut64 total = 0;
	bool ok = true;
	while ((n = fread(buffer, 1, sizeof(buffer), file)) != 0) {
		if (target && (rz_io_fd_read_at(target->core->io, target->source_fd, total, loaded, n) != (int)n ||
			memcmp(buffer, loaded, n))) {
			ok = false;
			break;
		}
		total += n;
		if (total > MCP_TARGET_MAX) { ok = false; break; }
		if (!rz_hash_cfg_update(cfg, buffer, n)) { ok = false; break; }
	}
	if (ferror(file) || (target && rz_io_fd_size(target->core->io, target->source_fd) != total)) {
		ok = false;
	}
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
	return ok;
}

RZ_IPI bool rz_mcp_file_sha256(const char *path, char out[65]) {
	FILE *file = fopen(path, "rb");
	if (!file) {
		return false;
	}
	bool ok = stream_sha256(file, out, NULL);
	fclose(file);
	return ok;
}

/** Pin one source stream for an entire request, including all batch items. */
static FILE *verified_target(RzMcp *mcp) {
	char hash[65];
	struct stat st;
	if (stat(mcp->path, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 ||
		(ut64)st.st_size != rz_io_fd_size(mcp->core->io, mcp->source_fd)) {
		return NULL;
	}
	FILE *file = fopen(mcp->path, "rb");
	if (!file || !stream_sha256(file, hash, mcp) || strcmp(hash, mcp->sha256) ||
			fseek(file, 0, SEEK_SET)) {
		if (file) {
			fclose(file);
		}
		return NULL;
	}
	return file;
}

static void document_result(RzMcp *mcp, const RzJson *id, const char *name,
		const RzJson *args) {
	FILE *file = verified_target(mcp);
	if (!file) {
		result_text(id, "{\"error\":{\"code\":\"target_changed_or_unavailable\"}}", true);
		return;
	}
	const char *error = "Document analysis failed";
	char *out = rz_mcp_documents(mcp, name, args, file, &error);
	if (out) {
		result_text(id, out, false);
	} else {
		PJ *j = pj_new();
		pj_o(j);
		pj_ko(j, "error");
		bool layout = (!strcmp(name, "query_document_layout") || !strcmp(name, "query_cross_document_references")) &&
			(!strncmp(error, "invalid_wasm_", 13) || !strcmp(error, "invalid_document_layout") || !strcmp(error, "invalid_layout_range") ||
				!strcmp(error, "invalid_layout_selector") || !strcmp(error, "overlapping_firmware_segments") ||
				!strcmp(error, "unsupported_document_format") || !strcmp(error, "layout_budget_exceeded"));
		bool source_map = !strcmp(name, "query_source_map") &&
			(!strcmp(error, "invalid_source_map") || !strcmp(error, "source_map_budget_exceeded"));
		pj_ks(j, "code", layout || source_map || !strcmp(error, "resource_limit") ? error : "document_unavailable");
		pj_ks(j, "message", error);
		pj_end(j);
		pj_end(j);
		result_text(id, pj_string(j), true);
		pj_free(j);
	}
	free(out);
}

/** Only the overview is cached. Inventory pages are streamed from native objects. */
static char *cached_overview(RzMcp *mcp) {
	const char *command = "binary_overview";
	if (mcp->cache_command && !strcmp(mcp->cache_command, command)) {
		mcp->cache_hits++;
		return rz_str_dup(mcp->cache_result);
	}
	char *result = rz_mcp_overview(mcp);
	if (!result) {
		return NULL;
	}
	cache_clear(mcp);
	size_t bytes = strlen(result) + strlen(command) + 2;
	if (bytes <= MCP_CACHE_LIMIT) {
		mcp->cache_command = rz_str_dup(command);
		mcp->cache_result = rz_str_dup(result);
		if (!mcp->cache_command || !mcp->cache_result) {
			cache_clear(mcp);
		} else {
			mcp->cache_bytes = bytes;
		}
	}
	return result;
}

static void command_result_paged(RzMcp *mcp, const RzJson *id, const char *command, const RzJson *args) {
	if (!mcp->core) {
		result_text(id, "{\"error\":{\"code\":\"no_active_target\",\"message\":\"no active target; call open_target first\"}}", true);
		return;
	}
	if (!strcmp(command, "aflj") && !strcmp(mcp->profile, "none")) {
		result_text(id, "{\"error\":{\"code\":\"analysis_required\"}}", true);
		return;
	}
	const char *pattern = json_string(args, "pattern");
	if (pattern && (!*pattern || strlen(pattern) > 128 || !rz_str_is_utf8(pattern))) {
		result_text(id, "{\"error\":{\"code\":\"invalid_pattern\"}}", true);
		return;
	}
	bool unsupported = rz_mcp_inventory_unsupported(mcp->core, command);
	if (!unsupported) {
		cache_clear(mcp);
	}
	PJ *envelope = pj_new_limited(RESULT_MAX);
	if (!envelope) {
		result_text(id, "{\"error\":{\"code\":\"resource_limit\"}}", true);
		return;
	}
	pj_o(envelope);
	pj_ks(envelope, "provider", "rizin");
	pj_ks(envelope, "operation", command);
	pj_kn(envelope, "generation", mcp->generation);
	pj_ks(envelope, "target_sha256", mcp->sha256);
	pj_kb(envelope, "static_analysis", true);
	pj_kb(envelope, "source_bytes_modified", false);
	pj_ks(envelope, "provenance", "Rizin inventory metadata");
	pj_kb(envelope, "partial", unsupported);
	pj_ko(envelope, "result");
	const char *error = NULL;
	if (unsupported) {
		pj_ks(envelope, "status", "unsupported");
		pj_ks(envelope, "reason", "loader_callback_absent");
	} else {
		error = rz_mcp_inventory(envelope, mcp->core, command, args);
	}
	if (error) {
		char failure[128];
		snprintf(failure, sizeof(failure), "{\"error\":{\"code\":\"%s\"}}", error);
		provider_result(id, failure, true, mcp);
	} else {
		pj_end(envelope);
		pj_end(envelope);
		provider_result(id, pj_string(envelope), false, mcp);
	}
	pj_free(envelope);
}

static void write_json(const char *s) {
	fputs(s, stdout);
	fputc('\n', stdout);
	fflush(stdout);
}

static void worker_frame(char type, const char *text) {
	char header[MCP_HEADER_SIZE + 1];
	rz_mcp_header(header, type, rz_sys_getpid(), strlen(text));
	fputs(header, stdout);
	write_json(text);
}

/** Only report a milestone once its corresponding check has succeeded. */
static void worker_milestone(const RzJson *id, size_t step) {
	if (!id) {
		return;
	}
	PJ *j = pj_new();
	pj_o(j);
	pj_k(j, "id");
	rz_json_to_pj(id, j, false);
	pj_kn(j, "step", step);
	pj_end(j);
	worker_frame('P', pj_string(j));
	pj_free(j);
}

/** Protocol and scheduler errors never imply that a mutation should be replayed. */
RZ_IPI void rz_mcp_rpc_data(PJ *j, int code, bool discarded, const char *evidence) {
	pj_ko(j, "data");
	pj_ks(j, "session_state", discarded ? "discarded" : "unchanged");
	pj_kb(j, "retryable", code == -32002);
	const char *action = "correct_request";
	switch (code) {
	case -32001:
		action = discarded ? "reopen_target" : "refresh_analysis_id";
		break;
	case -32002:
		action = "wait_for_capacity";
		break;
	case -32003:
	case -32004:
		action = "reopen_target";
		break;
	case -32005:
		action = "narrow_query";
		break;
	case -32008:
		action = "restart_supervisor";
		break;
	case -32007:
		action = "reduce_worker_memory";
		break;
	case -32006:
		action = "review_queue_deadline";
		break;
	case -32800:
		action = discarded ? "reopen_target" : "cancelled";
		break;
	}
	pj_ks(j, "action", action);
	if (evidence) {
		pj_ks(j, "partial_evidence_id", evidence);
		pj_ko(j, "next");
		pj_ks(j, "tool", "inspect_analysis_view");
		pj_ko(j, "arguments");
		pj_ks(j, "evidence_id", evidence);
		pj_ks(j, "view", "complete");
		pj_end(j);
		pj_end(j);
	} else if (code == -32008 || code == -32007 || (code >= -32005 && code <= -32001)) {
		pj_ko(j, "next");
		pj_ks(j, "tool", "server_status");
		pj_ko(j, "arguments");
		pj_end(j);
		pj_end(j);
	}
	pj_end(j);
}

static void write_error(const RzJson *id, int code, const char *message, bool internal) {
	PJ *j = pj_new();
	pj_o(j);
	pj_ks(j, "jsonrpc", "2.0");
	if (id && id->type == RZ_JSON_STRING) {
		pj_ks(j, "id", id->str_value);
	} else if (id && id->type == RZ_JSON_INTEGER) {
		pj_k(j, "id");
		rz_json_to_pj(id, j, false);
	} else {
		pj_knull(j, "id");
	}
	pj_ko(j, "error");
	pj_ki(j, "code", code);
	pj_ks(j, "message", message);
	if (!internal) {
		rz_mcp_rpc_data(j, code, false, NULL);
	}
	pj_end(j);
	pj_end(j);
	if (internal) {
		worker_frame('R', pj_string(j));
	} else {
		write_json(pj_string(j));
	}
	pj_free(j);
}

void rpc_error(const RzJson *id, int code, const char *message) {
	write_error(id, code, message, false);
}

static void worker_error(const RzJson *id, int code, const char *message) {
	write_error(id, code, message, true);
}

/** Internal reply: a single typed result, not two copies of a public MCP response. */
static void provider_result(const RzJson *id, const char *text, bool failed, const RzMcp *cache) {
	if (!text || *text != '{' || !rz_json_validate_single(text)) {
		text = "{\"error\":{\"code\":\"invalid_provider_result\"}}";
		failed = true;
	}
	PJ *j = pj_new_limited(RESULT_MAX);
	if (!j) {
		worker_error(id, -32603, "Cannot allocate response");
		return;
	}
	pj_o(j);
	pj_k(j, "id");
	rz_json_to_pj(id, j, false);
	if (cache) {
		pj_kn(j, "cache_bytes", cache->cache_bytes);
		pj_kn(j, "cache_hits", cache->cache_hits);
	}
	pj_kb(j, "failed", failed);
	pj_ks(j, "payload", text);
	pj_end(j);
	if (pj_overflowed(j)) {
		worker_error(id, -32005, "Provider frame exceeds capacity");
	} else if (!pj_string(j)) {
		worker_error(id, -32603, "Cannot serialize response");
	} else {
		worker_frame('R', pj_string(j));
	}
	pj_free(j);
}

RZ_IPI void rz_mcp_deliver(const RzJson *id, const char *text, bool failed) {
	static const char too_large[] = "{\"error\":{\"code\":\"result_too_large\"}}";
	if (!text || *text != '{' || !rz_json_validate_single(text)) {
		text = "{\"error\":{\"code\":\"invalid_provider_result\"}}";
		failed = true;
	}
	if (strlen(text) > RESULT_MAX) {
		text = "{\"error\":{\"code\":\"result_too_large\",\"message\":\"result exceeds 16 MiB budget\"},\"truncated\":true}";
		failed = true;
	}
	PJ *j = pj_new_limited(RESULT_MAX);
	if (!j) {
		rpc_error(id, -32603, "Cannot allocate response");
		return;
	}
	pj_o(j);
	pj_ks(j, "jsonrpc", "2.0");
	if (id && id->type == RZ_JSON_INTEGER) {
		pj_k(j, "id");
		rz_json_to_pj(id, j, false);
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
	if (!failed && pj_string(j)) {
		pj_k(j, "structuredContent");
		bool multiline = strpbrk(text, "\r\n") != NULL;
		char *flat = multiline ? rz_str_dup(text) : NULL;
		if (multiline && !flat) {
			pj_free(j);
			rpc_error(id, -32603, "Cannot allocate response");
			return;
		}
		// Strict JSON permits literal line breaks only outside strings.
		for (char *c = flat; c && *c; c++) {
			if (*c == '\n' || *c == '\r') {
				*c = ' ';
			}
		}
		pj_j(j, flat ? flat : text);
		free(flat);
		pj_ko(j, "_meta");
		pj_ko(j, "provenance");
		pj_kb(j, "untrusted_content", true);
		pj_end(j);
		pj_end(j);
	}
	pj_end(j);
	pj_end(j);
	if (pj_overflowed(j) && text != too_large) {
		pj_free(j);
		rz_mcp_deliver(id, too_large, true);
		return;
	} else if (!pj_string(j)) {
		pj_free(j);
		rpc_error(id, -32603, "Cannot serialize response");
		return;
	}
	write_json(pj_string(j));
	pj_free(j);
}

RZ_IPI void rz_mcp_result(const RzJson *id, const char *json) {
	PJ *j = pj_new();
	pj_o(j);
	pj_ks(j, "jsonrpc", "2.0");
	if (id && id->type == RZ_JSON_INTEGER) {
		pj_k(j, "id");
		rz_json_to_pj(id, j, false);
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

static bool has_decompiler(RzCore *core);

static const RzCorePlugin *decompiler_plugin(RzCore *core) {
	const char *path = getenv("RZ_MCP_GHIDRA_PLUGIN");
	if (core && core->lib) {
		RzListIter *it;
		RzLibPlugin *plugin;
		rz_list_foreach (core->lib->plugins, it, plugin) {
			if (plugin->type == RZ_LIB_TYPE_CORE &&
				path && plugin->file && !strcmp(plugin->file, path)) {
				return plugin->data;
			}
		}
	}
	return NULL;
}

static char *analysis_config(const RzMcp *mcp) {
	RzConfig *cfg = rz_core_get_config(mcp->core);
	const char *arch = rz_config_get_string(cfg, "asm.arch");
	const RzCorePlugin *plugin = decompiler_plugin(mcp->core);
	PJ *j = pj_new();
	pj_o(j);
	pj_ks(j, "engine", RZ_VERSION);
	pj_ks(j, "profile", mcp->profile);
	if (mcp->focus_count) {
		pj_ka(j, "focus_entries");
		for (size_t i = 0; i < mcp->focus_count; i++) {
			pj_n(j, mcp->focus_entries[i]);
		}
		pj_end(j);
	}
	pj_ks(j, "architecture", arch ? arch : "unknown");
	pj_kn(j, "bits", rz_config_get_integer(cfg, "asm.bits"));
	RzBinObject *object = rz_bin_cur_object(mcp->core->bin);
	pj_kn(j, "base", object->opts.baseaddr);
	pj_ks(j, "loader", object->plugin->name);
	pj_kb(j, "big_endian", rz_config_get_bool(cfg, "cfg.bigendian"));
	pj_kb(j, "external_debug", rz_config_get_bool(cfg, "bin.dbginfo.external"));
	pj_kb(j, "decompiler_registered", has_decompiler(mcp->core));
	if (getenv("RZ_MCP_LLVM_LIBRARY")) {
		rz_mcp_llvm_status(j, mcp->core);
	}
	if (plugin && plugin->name) {
		pj_ks(j, "plugin_name", plugin->name);
		if (*mcp->plugin_sha256) {
			pj_ks(j, "plugin_file_sha256", mcp->plugin_sha256);
		}
		const char *home = getenv("SLEIGHHOME");
		if (home && *home && !strcmp(plugin->name, "ghidra")) {
			pj_ks(j, "configured_sleigh_home", home);
		}
	}
	if (plugin && plugin->version) {
		pj_ks(j, "plugin_version", plugin->version);
	}
	if (mcp->raw) {
		pj_k(j, "raw");
		pj_j(j, mcp->raw);
		pj_kb(j, "skip_leading_nops", rz_config_get_bool(cfg, "analysis.nopskip"));
		pj_ka(j, "entry_addresses");
		for (size_t i = 0; i < mcp->entry_count; i++) {
			pj_n(j, mcp->entries[i]);
		}
		pj_end(j);
		if (mcp->raw_abi) {
			pj_ks(j, "calling_convention", mcp->raw_abi->cc);
			pj_ks(j, "cpp_abi", mcp->raw_abi->cpp);
		}
	}
	pj_end(j);
	return pj_drain(j);
}

static char *session_json(const RzMcp *mcp) {
	PJ *j = pj_new();
	pj_o(j);
	pj_ks(j, "provider", "rizin");
	pj_kn(j, "generation", mcp->generation);
	pj_kb(j, "active", mcp->core != NULL);
	pj_kb(j, "source_bytes_modified", false);
	if (mcp->path) {
		rz_mcp_bases(j, mcp->core);
		pj_ks(j, "path", mcp->path);
		pj_ks(j, "sha256", mcp->sha256);
		pj_ks(j, "target_id", mcp->sha256);
		pj_kn(j, "target_size", rz_io_fd_size(mcp->core->io, mcp->source_fd));
		pj_ks(j, "session_id", mcp->session_id);
		pj_ks(j, "analysis_id", mcp->analysis_id);
		pj_kn(j, "revision", mcp->revision);
		pj_ks(j, "requested_profile", mcp->requested);
		pj_ks(j, "analysis_profile", mcp->profile);
		pj_ks(j, "engine_version", RZ_VERSION);
		char *config = analysis_config(mcp);
		if (!config) {
			pj_free(j);
			return NULL;
		}
		pj_k(j, "analysis_config");
		pj_j(j, config);
		ut64 hash = 14695981039346656037ULL;
		for (const unsigned char *p = (const unsigned char *)config; *p; p++) {
			hash = (hash ^ *p) * 1099511628211ULL;
		}
		free(config);
		char fingerprint[17];
		snprintf(fingerprint, sizeof(fingerprint), "%016" PFMT64x, hash);
		pj_ks(j, "analysis_profile_hash", fingerprint);
	}
	pj_end(j);
	char *out = pj_drain(j);
	return out;
}

/** Resolve names and addresses without interpreting them as command expressions. */
static RzAnalysisFunction *lookup_function(RzCore *core, const char *selector) {
	RzAnalysisFunction *f = rz_analysis_get_function_byname(core->analysis, selector);
	if (f) {
		return f;
	}
	RzFlagItem *flag = rz_flag_get(core->flags, selector);
	if (flag) {
		return rz_analysis_get_function_at(core->analysis, flag->offset);
	}
	char *end = NULL;
	errno = 0;
	ut64 address = strtoull(selector, &end, 0);
	if (errno || !isdigit((unsigned char)*selector) || *end) {
		return NULL;
	}
	return rz_analysis_get_function_at(core->analysis, address);
}

/** Accept only absolute paths local to the worker platform. */
RZ_IPI bool rz_mcp_absolute_path(const char *path) {
#ifdef _WIN32
	return path && isalpha((ut8)path[0]) && path[1] == ':' &&
		(path[2] == '/' || path[2] == '\\');
#else
	return path && path[0] == '/';
#endif
}

/** Never scan user plugin directories or load plugins named by target contents. */
static RzCore *provider_core(char *digest) {
	RzCore *core = rz_core_new();
	if (core) {
		rz_config_set_bool(rz_core_get_config(core), "bin.dbginfo.external", false);
	}
	const char *path = getenv("RZ_MCP_GHIDRA_PLUGIN");
	if (core && path && rz_mcp_absolute_path(path) && rz_file_is_regular(path)) {
		if (digest) {
			rz_mcp_file_sha256(path, digest);
		}
		rz_lib_open(core->lib, path);
	}
	return core;
}

static bool has_decompiler(RzCore *core) {
	return core && core->rcmd && rz_cmd_get_desc(core->rcmd, "pdgj");
}

// pdgs lists language IDs. pdgss appends the target's compiler ID, which is
// not part of the language ID. A match does not prove that the .sla loads.
static const char *sleigh_support(PJ *j, RzCore *core, bool active) {
	if (!rz_cmd_get_desc(core->rcmd, "pdgs") || !rz_cmd_get_desc(core->rcmd, "pdgss")) {
		return "unknown_until_decompile";
	}
	char *catalog = core_cmd_silent(core, "pdgs");
	char *target = active ? core_cmd_silent(core, "pdgss") : NULL;
	if (target) {
		rz_str_trim(target);
		if (strlen(target) > 256 || strpbrk(target, "\r\n") || !rz_str_is_utf8(target)) {
			RZ_FREE(target);
		}
	}
	if (target && *target) {
		pj_ks(j, "target_sleigh_id", target);
	}
	bool found = false;
	bool probe = catalog && *catalog;
	size_t count = 0;
	pj_ka(j, "sleigh_languages");
	for (char *p = catalog; p && *p;) {
		char *next = strchr(p, '\n');
		if (next) {
			*next++ = 0;
		}
		rz_str_trim(p);
		if (strlen(p) <= 256 && (strstr(p, ":LE:") || strstr(p, ":BE:")) && rz_str_is_utf8(p)) {
			size_t n = strlen(p);
			if (target && !strncmp(target, p, n) && (!target[n] || target[n] == ':')) {
				found = true;
			}
			if (count++ < 512) {
				pj_s(j, p);
			}
		}
		p = next;
	}
	pj_end(j);
	pj_kn(j, "sleigh_language_count", count);
	pj_kb(j, "sleigh_languages_truncated", count > 512);
	const char *status = !probe ? "language_probe_failed" : !count ? "no_sleigh_languages" :
		!active ? "unknown_until_decompile" : !target || !*target ? "no_target_mapping" :
		found ? "language_matched" : "language_not_listed";
	free(target);
	free(catalog);
	return status;
}

static char *capabilities(RzCore *core, const RzMcp *session) {
	bool active = session && session->core;
	PJ *j = pj_new();
	pj_o(j);
	pj_ks(j, "provider", "librz");
	pj_ks(j, "version", RZ_VERSION);
	pj_kb(j, "target_active", active);
	RzBinObject *obj = active ? rz_bin_cur_object(core->bin) : NULL;
	const RzBinPlugin *loader = obj ? obj->plugin : NULL;
	rz_mcp_llvm_status(j, active ? core : NULL);
	pj_ko(j, "loader_callbacks");
	if (loader) {
		pj_ks(j, "name", loader->name);
	}
	pj_ks(j, "sections", !loader ? "unknown" : loader->sections ? "registered" : "unsupported");
	pj_ks(j, "symbols", !loader ? "unknown" : loader->symbols ? "registered" : "unsupported");
	pj_ks(j, "imports", !loader ? "unknown" : loader->imports ? "registered" : "unsupported");
	pj_end(j);
	if (active) {
		RzConfig *cfg = rz_core_get_config(core);
		pj_ks(j, "architecture", rz_config_get_string(cfg, "asm.arch"));
		pj_kn(j, "bits", rz_config_get_integer(cfg, "asm.bits"));
	}
	const char *path = getenv("RZ_MCP_GHIDRA_PLUGIN");
	bool loaded = has_decompiler(core);
	pj_ko(j, "decompiler");
	const RzCorePlugin *plugin = decompiler_plugin(core);
	pj_ks(j, "name", plugin && plugin->name ? plugin->name : loaded ? "unknown" : "rz-ghidra");
	pj_kb(j, "loaded", loaded);
	pj_ks(j, "status", loaded ? "registered" : !path ? "not_configured" :
		!rz_mcp_absolute_path(path) ? "invalid_path" :
		!rz_file_is_regular(path) ? "missing_file" : "not_loaded");
	const char *support = loaded ? "unknown_until_decompile" : "unavailable";
	if (loaded && plugin && plugin->name && !strcmp(plugin->name, "ghidra")) {
		support = sleigh_support(j, core, active);
		pj_ks(j, "sleigh_status", support);
	}
	pj_ks(j, "target_support", active && session->decompiled ? "observed_success" :
		active && session->decompile_failed ? "observed_failure" : support);
	if (loaded && plugin) {
		char hash[65] = { 0 };
		if (!active && path) {
			rz_mcp_file_sha256(path, hash);
		}
		const char *digest = active ? session->plugin_sha256 : hash;
		if (*digest) {
			pj_ks(j, "plugin_file_sha256", digest);
		}
		pj_ks(j, "plugin_version_status", plugin->version && *plugin->version ? "reported" : "not_reported");
	}
	if (path) {
		pj_ks(j, "configured_path", path);
	}
	if (plugin && plugin->version) {
		pj_ks(j, "plugin_version", plugin->version);
	}
	pj_end(j);
	pj_end(j);
	return pj_drain(j);
}

/** Inspect only the documented direct launch entry. Never execute or import client settings. */
static const char *registration(const char *config, const char *self) {
	if (!config) {
		return "unknown";
	}
	if (!rz_mcp_absolute_path(config) || !rz_file_is_regular(config)) {
		return "invalid_config_path";
	}
	int size = 0;
	char *text = rz_file_slurp_range(config, 0, REQUEST_MAX + 1, &size);
	if (!text || size <= 0 || size > REQUEST_MAX || memchr(text, 0, size)) {
		free(text);
		return "invalid_config";
	}
	text[size] = 0;
	RzJson *root = rz_json_validate_single(text) ? rz_json_parse(text) : NULL;
	const RzJson *servers = json_get(root, "mcpServers");
	const RzJson *entry = json_get(servers, "rizin");
	const char *command = json_string(entry, "command");
	const RzJson *args = json_get(entry, "args");
	const char *status = "unknown";
	if (!root || root->type != RZ_JSON_OBJECT) {
		status = "invalid_config";
	} else if (servers && servers->type == RZ_JSON_OBJECT) {
		if (!entry) {
			status = "not_registered";
		} else if (!rz_mcp_absolute_path(command) || (args && (args->type != RZ_JSON_ARRAY || args->children.first))) {
			status = "unsupported_launch";
		} else if (!rz_file_is_regular(command)) {
			status = "missing_executable";
		} else {
			char *absolute = self ? rz_file_abspath(self) : NULL;
			if (absolute) {
				status = !strcmp(command, absolute) ? "path_match" : "path_mismatch";
			}
			free(absolute);
		}
	}
	rz_json_free(root);
	free(text);
	return status;
}

/** Report local configuration without changing the client or installing plugins. */
RZ_IPI int rz_mcp_doctor(const char *self, const char *config) {
	RzCore *core = provider_core(NULL);
	if (!core) {
		return 1;
	}
	char *path = rz_mcp_absolute_path(self) ? rz_str_dup(self) : rz_file_path(self);
	char *report = capabilities(core, NULL);
	PJ *j = pj_new();
	pj_o(j);
	pj_ks(j, "executable", path ? path : self);
	char hash[65];
	pj_ks(j, "build_id", path && rz_file_is_regular(path) && rz_mcp_file_sha256(path, hash) ? hash : "unavailable");
	pj_ks(j, "client_registration", registration(config, path));
	pj_k(j, "capabilities");
	pj_j(j, report);
	pj_end(j);
	puts(pj_string(j));
	pj_free(j);
	free(report);
	free(path);
	rz_core_free(core);
	return 0;
}

static bool wants(const RzJson *include, const char *key) {
	for (const RzJson *v = include ? include->children.first : NULL; v; v = v->next) {
		if (!strcmp(v->str_value, key)) {
			return true;
		}
	}
	return false;
}

/** Preflight the indexed work, then stop at instruction boundaries before decoding the next chunk. */
static char *instruction_json(RzCore *core, RzAnalysisFunction *f, bool *oversized) {
	if (!f->bbs || !rz_pvector_len(f->bbs)) {
		return NULL;
	}
	if (rz_pvector_len(f->bbs) > MCP_CFG_BLOCK_LIMIT) {
		*oversized = true;
		return NULL;
	}
	size_t bytes = 0, count = 0, capacity = 0;
	void **it;
	rz_pvector_foreach (f->bbs, it) {
		RzAnalysisBlock *bb = *it;
		if (!bb->size || bb->addr > UT64_MAX - bb->size || bb->ninstr <= 0) {
			return NULL;
		}
		if (bb->size > MCP_FUNCTION_BYTE_LIMIT - bytes || (size_t)bb->ninstr > MCP_FUNCTION_OP_LIMIT - count) {
			*oversized = true;
			return NULL;
		}
		capacity = RZ_MAX(capacity, bb->size);
		bytes += bb->size;
		count += bb->ninstr;
	}
	ut8 *buf = malloc(capacity);
	PJ *out = pj_new_limited(RESULT_MAX / 4);
	if (!buf || !out) {
		free(buf);
		pj_free(out);
		return NULL;
	}
	ut64 saved_pc = rz_asm_get_pc(core->rasm);
	bool middle = rz_config_get_bool(core->config, "asm.bb.middle");
	rz_config_set_bool(core->config, "asm.bb.middle", false);
	pj_o(out);
	pj_ks(out, "name", f->name);
	pj_kn(out, "addr", f->addr);
	pj_kn(out, "size", bytes);
	pj_ka(out, "blocks");
	rz_pvector_foreach (f->bbs, it) {
		RzAnalysisBlock *bb = *it;
		pj_o(out);
		pj_kn(out, "address", bb->addr);
		pj_kn(out, "size", bb->size);
		pj_kn(out, "instruction_count", bb->ninstr);
		pj_end(out);
	}
	pj_end(out);
	pj_ka(out, "ops");
	char *raw = NULL;
	rz_pvector_foreach (f->bbs, it) {
		RzAnalysisBlock *bb = *it;
		ut64 pc = bb->addr;
		for (int i = 0; i < bb->ninstr; i += 256) {
			int n = RZ_MIN(256, bb->ninstr - i);
			ut64 next = i + n == bb->ninstr ? bb->addr + bb->size : rz_analysis_block_get_op_addr(bb, i + n);
			if (next <= pc || next > bb->addr + bb->size) {
				goto done;
			}
			int length = (int)(next - pc);
			if (rz_io_nread_at(core->io, pc, buf, length) != length ||
				!rz_core_print_disasm_json(core, pc, buf, length, n, out)) {
				goto done;
			}
			if (pj_overflowed(out) || rz_strbuf_length(&out->sb) > RESULT_MAX / 4 - 2) {
				*oversized = true;
				goto done;
			}
			pc = next;
		}
	}
	pj_end(out);
	pj_end(out);
	raw = pj_drain(out);
	out = NULL;
done:
	rz_config_set_bool(core->config, "asm.bb.middle", middle);
	rz_asm_set_pc(core->rasm, saved_pc);
	free(buf);
	pj_free(out);
	return raw;
}

/** Resolve a selected facet only at a verified function address. */
static bool function_facet(PJ *j, RzCore *core, RzAnalysisFunction *f, bool decompile, bool *partial) {
	bool ready = !decompile || has_decompiler(core);
	bool oversized = false;
	char *raw = NULL;
	if (!decompile) {
		raw = instruction_json(core, f, &oversized);
	} else if (ready) {
		char command[96];
		snprintf(command, sizeof(command), "pdgj @ 0x%" PFMT64x, f->addr);
		raw = core_cmd_silent(core, command);
		oversized = raw && strlen(raw) > RESULT_MAX / 4;
	}
	const char *error = raw && !oversized && rz_str_is_utf8(raw)
		? rz_mcp_bounded_json(raw, MCP_REPLY_ENTRIES / 3, "invalid", "budget")
		: "invalid";
	oversized |= error && !strcmp(error, "budget");
	RzJson *value = !error ? rz_json_parse(raw) : NULL;
	const char *code = decompile ? json_string(value, "code") : NULL;
	bool valid = rz_mcp_unique_json(value) && (decompile ? code && *code : rz_mcp_valid_instructions(value, f->addr, f->name, NULL));
	pj_ko(j, decompile ? "pseudocode" : "instructions");
	pj_ks(j, "basis", !valid ? "unknown" : decompile ? "inferred"
							 : "derived");
	pj_ks(j, "status", valid ? "ok" : ready ? "failed"
						: "unavailable");
	if (valid) {
		pj_k(j, "value");
		rz_json_to_pj(value, j, false);
		if (decompile) {
			*partial |= !rz_mcp_pseudocode(j, f, value);
		}
	} else {
		const RzJson *errors = decompile ? json_get(value, "errors") : NULL;
		const RzJson *first = errors && errors->type == RZ_JSON_ARRAY ? errors->children.first : NULL;
		bool reported = first && first->type == RZ_JSON_STRING && *first->str_value;
		pj_ks(j, "reason", oversized ? "facet_budget_exceeded" : reported ? "decompiler_error"
				: ready                                           ? "invalid_provider_result"
										  : "provider_missing");
		if (reported && strlen(first->str_value) <= 1024 && rz_str_is_utf8(first->str_value)) {
			pj_ks(j, "diagnostic", first->str_value);
		}
		pj_kb(j, "retryable", false);
		if (!ready) {
			pj_ks(j, "action", "check_decompiler_configuration");
		}
	}
	pj_end(j);
	rz_json_free(value);
	free(raw);
	return valid;
}

/** Keep both sides bounded independently; one oversized view must not erase the other. */
static bool comparison_view(PJ *j, const char *key, RzCore *core, RzAnalysisFunction *f) {
	pj_ko(j, key);
	pj_kn(j, "address", f->addr);
	pj_ks(j, "name", f->name);
	bool ok = function_facet(j, core, f, false, NULL);
	pj_end(j);
	return ok;
}

/** Use the same ordinal as types.variables even when names are duplicated or shadowed. */
static bool variable_group(PJ *j, RzAnalysisFunction *f, const char *key, RzAnalysisVarStorageType kind) {
	RzTypeDB *db = rz_analysis_get_type_db(f->analysis);
	pj_ka(j, key);
	for (size_t index = 0; index < rz_pvector_len(&f->vars); index++) {
		RzAnalysisVar *var = rz_pvector_at(&f->vars, index);
		if (var->storage.type != kind) {
			continue;
		}
		char *type = var->type ? rz_type_as_string(db, var->type) : NULL;
		bool declared = var->origin.kind == RZ_ANALYSIS_VAR_ORIGIN_DWARF;
		pj_o(j);
		pj_ks(j, "name", var->name ? var->name : "");
		pj_kb(j, "arg", rz_analysis_var_is_arg(var));
		pj_kn(j, "variable_index", index);
		if (type) {
			pj_ks(j, "type", type);
		} else {
			pj_knull(j, "type");
		}
		pj_ks(j, "source", declared ? "DWARF" : "analysis");
		pj_ks(j, "basis", declared ? "declared" : "inferred");
		if (declared && var->origin.dw_var) {
			pj_kn(j, "die_offset", var->origin.dw_var->offset);
		}
		rz_analysis_var_storage_dump_pj(j, var, &var->storage);
		pj_end(j);
		free(type);
		if (!pj_string(j) || rz_strbuf_length(&j->sb) >= MCP_TYPE_FACET_BYTES) {
			return false;
		}
	}
	pj_end(j);
	return true;
}

/** Keep storage and type views atomic and independently budgeted, preserving the shared ordinal. */
static bool variable_facet(PJ *j, RzCore *core, RzAnalysisFunction *f, bool types, bool indexed, const char *signature) {
	const char *key = types ? "types" : "variables";
	PJ *out = pj_new_limited(MCP_TYPE_FACET_BYTES);
	const char *reason = !out ? "resource_limit" : !types && !indexed ? "variable_index_incomplete"
									  : NULL;
	if (!reason && rz_pvector_len(&f->vars) > MCP_FUNCTION_VAR_LIMIT) {
		reason = "facet_budget_exceeded";
	}
	if (!reason) {
		pj_o(out);
		pj_ks(out, "status", types ? "partial" : "ok");
		pj_ks(out, "basis", "inferred");
		bool complete;
		if (types) {
			if (signature) {
				pj_ks(out, "signature", signature);
			}
			pj_ks(out, "limitations", "Analysis types may be inferred; source declarations are reported separately");
			pj_ks(out, "function_kind", rz_analysis_fcntype_tostring(f->type));
			complete = rz_mcp_function_types(out, core, f);
		} else {
			complete = variable_group(out, f, "stack", RZ_ANALYSIS_VAR_STORAGE_STACK) &&
				variable_group(out, f, "registers", RZ_ANALYSIS_VAR_STORAGE_REG);
		}
		if (complete) {
			pj_end(out);
		}
		if (!complete || pj_overflowed(out)) {
			reason = "facet_budget_exceeded";
		} else if (!pj_string(out)) {
			reason = "resource_limit";
		}
	}
	if (reason) {
		pj_ko(j, key);
		pj_ks(j, "status", "unavailable");
		pj_ks(j, "basis", "unknown");
		pj_ks(j, "reason", reason);
		pj_end(j);
	} else {
		pj_k(j, key);
		pj_j(j, pj_string(out));
	}
	pj_free(out);
	return !reason;
}

/** Calls and imports share one indexed block walk, even when requested together. */
static bool function_references(PJ *j, RzMcp *mcp, RzAnalysisFunction *f, bool calls, bool imports) {
	PJ *symbols = imports ? pj_new_limited(MCP_IMPORT_FACET_BYTES) : NULL;
	if (symbols) {
		pj_a(symbols);
	}
	bool partial = false;
	bool indexed = f->bbs && rz_pvector_len(f->bbs);
	char *graph = indexed ? rz_mcp_call_edges(mcp, f, true, symbols, &partial) : NULL;
	if (symbols) {
		pj_end(symbols);
	}
	const char *reason = indexed ? "resource_limit" : "basic_blocks_unavailable";
	if (calls) {
		pj_ko(j, "calls");
		pj_ks(j, "basis", "derived");
		pj_ks(j, "status", !graph ? "unavailable" : partial ? "partial"
								    : "ok");
		if (graph) {
			pj_k(j, "value");
			pj_j(j, graph);
		} else {
			pj_ks(j, "reason", reason);
		}
		pj_end(j);
	}
	if (imports) {
		pj_ko(j, "imports");
		pj_ks(j, "basis", "derived");
		bool exceeded = symbols && graph && pj_overflowed(symbols);
		if (graph && pj_string(symbols)) {
			pj_ks(j, "status", "partial");
			pj_ks(j, "scan_status", partial ? "partial" : !strcmp(pj_string(symbols), "[]") ? "no_match"
													: "ok");
			pj_ks(j, "limitations", "Only static calls or jumps with indexed import flags or relocations");
			pj_k(j, "value");
			pj_j(j, pj_string(symbols));
		} else {
			pj_ks(j, "status", "unavailable");
			pj_ks(j, "reason", exceeded ? "facet_budget_exceeded" : reason);
		}
		pj_end(j);
	}
	bool incomplete = !graph || partial || imports;
	free(graph);
	pj_free(symbols);
	return incomplete;
}

static bool count_successor(ut64 address, void *user) {
	size_t *count = user;
	return ++(*count) <= MCP_CFG_EDGE_LIMIT;
}

static bool emit_successor(ut64 address, void *user) {
	pj_n(user, address);
	return true;
}

/** Follow the indexed basic blocks, including non-contiguous switch successors. */
static bool function_cfg(PJ *j, RzAnalysisFunction *f) {
	bool available = f->bbs && rz_pvector_len(f->bbs);
	bool exceeded = available && rz_pvector_len(f->bbs) > MCP_CFG_BLOCK_LIMIT;
	if (available && !exceeded) {
		size_t edges = 0;
		void **it;
		rz_pvector_foreach (f->bbs, it) {
			if (!rz_analysis_block_successor_addrs_foreach(*it, count_successor, &edges)) {
				exceeded = true;
				break;
			}
		}
	}
	available &= !exceeded;
	pj_ko(j, "cfg");
	pj_ks(j, "status", available ? "ok" : "unavailable");
	if (!available) {
		pj_ks(j, "reason", exceeded ? "facet_budget_exceeded" : "basic_blocks_unavailable");
	}
	if (available) {
		pj_ka(j, "value");
		void **it;
		rz_pvector_foreach (f->bbs, it) {
			RzAnalysisBlock *bb = *it;
			pj_o(j);
			pj_kn(j, "address", bb->addr);
			pj_kn(j, "size", bb->size);
			pj_kn(j, "instruction_count", bb->ninstr);
			pj_ka(j, "successors");
			rz_analysis_block_successor_addrs_foreach(bb, emit_successor, j);
			pj_end(j);
			pj_end(j);
		}
		pj_end(j);
	}
	pj_end(j);
	return available;
}

/** Stage a small entry-block snapshot before entering an uninterruptible plugin.
 * The supervisor may publish it only on deadline or RSS exhaustion, never as a completed item. */
static void stage_disassembly(RzMcp *mcp, RzAnalysisFunction *f, const char *handle,
		const char *selector, const RzJson *id, size_t index) {
	RzAnalysisBlock *entry = NULL;
	void **it;
	rz_pvector_foreach (f->bbs, it) {
		RzAnalysisBlock *bb = *it;
		if (bb->addr == f->addr) {
			entry = bb;
			break;
		}
	}
	if (!entry || !entry->ninstr || !entry->size) {
		return;
	}
	PJ *j = pj_new_limited(MCP_FALLBACK_BYTES);
	if (!j) {
		return;
	}
	pj_o(j);
	pj_k(j, "id");
	rz_json_to_pj(id, j, false);
	pj_kn(j, "index", index);
	pj_ks(j, "selector", selector);
	pj_ko(j, "fallback");
	pj_ks(j, "function_handle", handle);
	pj_kn(j, "address", f->addr);
	pj_ks(j, "name", f->name);
	pj_kb(j, "partial", true);
	pj_ko(j, "summary");
	pj_ks(j, "status", "partial");
	pj_kn(j, "entry_block_size", entry->size);
	pj_kn(j, "entry_block_instructions", entry->ninstr);
	pj_end(j);
	pj_ko(j, "pseudocode");
	pj_ks(j, "basis", "unknown");
	pj_ks(j, "status", "pending");
	pj_end(j);
	pj_ko(j, "instructions");
	pj_ks(j, "basis", "derived");
	pj_ks(j, "status", "partial");
	pj_ks(j, "scope", "entry_block_prefix");
	pj_ko(j, "value");
	pj_kn(j, "addr", f->addr);
	pj_ka(j, "ops");
	ut64 saved_pc = rz_asm_get_pc(mcp->core->rasm);
	ut64 expected = f->addr;
	size_t shown = 0;
	for (; shown < entry->ninstr && shown < MCP_FALLBACK_OPS; shown++) {
		ut64 pc = rz_analysis_block_get_op_addr(entry, shown);
		if (pc != expected || pc - f->addr >= entry->size) {
			break;
		}
		RzAnalysisOp *op = rz_core_analysis_op(mcp->core, pc, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_DISASM);
		if (!op || op->size <= 0 || (ut64)op->size > UT64_MAX - pc || (ut64)op->size > entry->size - (pc - f->addr) ||
			!op->mnemonic || !*op->mnemonic || strlen(op->mnemonic) > 256 || !rz_str_is_utf8(op->mnemonic)) {
			rz_analysis_op_free(op);
			break;
		}
		pj_o(j);
		pj_kn(j, "offset", pc);
		pj_kn(j, "size", op->size);
		expected = pc + op->size;
		pj_ks(j, "opcode", op->mnemonic);
		pj_end(j);
		rz_analysis_op_free(op);
	}
	rz_asm_set_pc(mcp->core->rasm, saved_pc);
	pj_end(j);
	pj_end(j);
	pj_kb(j, "block_truncated", shown < entry->ninstr);
	pj_end(j);
	pj_end(j);
	pj_end(j);
	if (shown && pj_string(j)) {
		worker_frame('P', pj_string(j));
	}
	pj_free(j);
}

/** The cached range can describe a debug declaration rather than the current CFG. */
static bool dossier_span(RzAnalysisFunction *f, ut64 *size) {
	ut64 first = UT64_MAX, end = 0;
	void **it;
	rz_pvector_foreach (f->bbs, it) {
		const RzAnalysisBlock *bb = *it;
		if (bb->size > UT64_MAX - bb->addr) {
			return false;
		}
		first = RZ_MIN(first, bb->addr);
		end = RZ_MAX(end, bb->addr + bb->size);
	}
	*size = first == UT64_MAX ? 0 : end - first;
	return true;
}

/** A missing optional backend must not erase successfully recovered facets. */
static const char *function_dossier(RzMcp *mcp, const char *selector,
		const RzJson *args, PJ *j, bool *incomplete, const RzJson *id, size_t ordinal) {
	RzAnalysisFunction *f = selector ? lookup_function(mcp->core, selector) : NULL;
	if (!f) {
		if (!selector) {
			return "stale_handle";
		}
		return !strcmp(mcp->profile, "none") ? "analysis_required" : "function_unavailable";
	}
	ut64 span;
	if (!dossier_span(f, &span)) {
		return "invalid_provider_result";
	}
	size_t index = 0;
	while (index < mcp->function_count && mcp->functions[index] != f->addr) {
		index++;
	}
	if (index == RZ_ARRAY_SIZE(mcp->functions)) {
		return "resource_limit";
	}
	if (index == mcp->function_count) {
		mcp->functions[mcp->function_count++] = f->addr;
	}
	char key[180];
	snprintf(key, sizeof(key), "%s:function:%zu", mcp->analysis_id, index);
	// afij also builds every inbound and outbound reference, even for summary-only requests.
	char *signature = rz_analysis_fcn_format_sig(f->analysis, f, f->name, NULL, NULL, NULL, NULL);
	if (signature) {
		rz_str_trim(signature);
	}
	bool variable_index = f->type == RZ_ANALYSIS_FCN_TYPE_FCN || f->type == RZ_ANALYSIS_FCN_TYPE_SYM;
	pj_o(j);
	pj_ks(j, "function_handle", key);
	pj_kn(j, "address", f->addr);
	pj_ks(j, "name", f->name);
	const char *comment = rz_meta_get_string(mcp->core->analysis, RZ_META_TYPE_COMMENT, f->addr);
	if (comment) {
		pj_ks(j, "comment", comment);
	}
	bool partial = false;
	pj_ko(j, "summary");
	pj_ks(j, "status", "ok");
	pj_kn(j, "size", span);
	if (signature) {
		pj_ks(j, "signature", signature);
	}
	pj_kn(j, "cyclomatic_complexity", rz_analysis_function_complexity(f));
	if (variable_index) {
		pj_kn(j, "arguments", rz_analysis_arg_count(f));
		pj_kn(j, "locals", rz_analysis_var_local_count(f));
	}
	pj_kn(j, "basic_blocks", rz_pvector_len(f->bbs));
	pj_end(j);
	const RzJson *include = json_get(args, "include");
	if (wants(include, "navigation")) {
		partial |= !rz_mcp_navigation(j, mcp, f->addr);
	}
	if (wants(include, "signature")) {
		pj_ko(j, "signature");
		pj_ks(j, "basis", "inferred");
		if (signature && *signature) {
			pj_ks(j, "status", "ok");
			pj_ks(j, "value", signature);
			if (f->cc) {
				pj_ks(j, "calling_convention", f->cc);
			}
		} else {
			pj_ks(j, "status", "unavailable");
			pj_ks(j, "reason", "signature_not_recovered");
			partial = true;
		}
		pj_end(j);
	}
	if (wants(include, "variables")) {
		partial |= !variable_facet(j, mcp->core, f, false, variable_index, signature);
	}
	if (wants(include, "types")) {
		variable_facet(j, mcp->core, f, true, variable_index, signature);
		partial = true;
	}
	bool calls = wants(include, "calls");
	bool imports = wants(include, "imports");
	if (calls || imports) {
		partial |= function_references(j, mcp, f, calls, imports);
	}
	if (wants(include, "strings")) {
		rz_mcp_function_strings(j, mcp->core, f);
		partial = true;
	}
	bool fallback = false;
	if (wants(include, "pseudocode")) {
		if (has_decompiler(mcp->core)) {
			stage_disassembly(mcp, f, key, json_get(args, "handle") ? key : selector, id, ordinal);
		}
		fallback = !function_facet(j, mcp->core, f, true, &partial);
		mcp->decompiled |= !fallback;
		const RzCorePlugin *plugin = fallback ? decompiler_plugin(mcp->core) : NULL;
		if (plugin && plugin->name && !strcmp(plugin->name, "ghidra") && has_decompiler(mcp->core)) {
			mcp->decompile_failed = true;
		}
		partial |= fallback;
	}
	if (wants(include, "instructions") || fallback) {
		partial |= !function_facet(j, mcp->core, f, false, NULL);
	}
	if (wants(include, "cfg") || fallback) {
		partial |= !function_cfg(j, f);
	}
	if (wants(include, "xrefs")) {
		pj_ko(j, "xrefs");
		if (!strcmp(mcp->profile, "none")) {
			pj_ks(j, "basis", "unknown");
			pj_ks(j, "status", "unavailable");
			pj_ks(j, "reason", "analysis_required");
			partial = true;
		} else {
			partial |= !rz_mcp_references(j, mcp->core->analysis, f->addr, args, true);
		}
		pj_end(j);
	}
	pj_kb(j, "partial", partial);
	pj_end(j);
	*incomplete |= partial;
	free(signature);
	return NULL;
}

static void item_error(PJ *j, const char *code) {
	pj_ko(j, "error");
	pj_ks(j, "code", code);
	pj_end(j);
}

/** Send each completed batch item once. Only the supervisor may commit the prefix. */
static void analyze_functions(RzMcp *mcp, const RzJson *id, const RzJson *args) {
	const RzJson *functions = json_get(args, "functions");
	bool partial = false;
	if (!functions) {
		PJ *j = pj_new_limited(RESULT_MAX);
		if (!j) {
			worker_error(id, -32603, "Cannot allocate response");
			return;
		}
		char buf[128];
		const char *selector = function_selector(mcp, args, buf, sizeof(buf));
		const char *error = function_dossier(mcp, selector, args, j, &partial, id, 0);
		if (error) {
			pj_o(j);
			item_error(j, error);
			pj_end(j);
		}
		if (pj_overflowed(j)) {
			worker_error(id, -32005, "Provider frame exceeds capacity");
		} else if (!pj_string(j)) {
			worker_error(id, -32603, "Cannot serialize response");
		} else {
			result_text(id, pj_string(j), !!error);
		}
		pj_free(j);
		return;
	}
	// A selector/result wrapper adds two markers, an error row three. Reserve both up front.
	size_t completed = 0, bytes = 0, entries = 3 * functions->children.count;
	for (const RzJson *v = functions->children.first; v; v = v->next) {
		PJ *item = pj_new_limited(bytes < RESULT_MAX / 3 ? RESULT_MAX / 3 - bytes : 0);
		PJ *row = pj_new();
		PJ *frame = pj_new();
		if (!item || !row || !frame) {
			pj_free(item);
			pj_free(row);
			pj_free(frame);
			worker_error(id, -32603, "Cannot allocate response");
			return;
		}
		const char *error = function_dossier(mcp, v->str_value, args, item, &partial, id, completed);
		pj_o(row);
		pj_ks(row, "selector", v->str_value);
		if (!error && (!pj_string(item) || bytes + rz_strbuf_length(&row->sb) + rz_strbuf_length(&item->sb) > RESULT_MAX / 3 ||
				!rz_mcp_batch_json(pj_string(item), &entries))) {
			error = "batch_result_limit";
		}
		if (error) {
			item_error(row, error);
		} else {
			pj_k(row, "result");
			pj_j(row, pj_string(item));
		}
		pj_end(row);
		bytes += strlen(pj_string(row));
		pj_o(frame);
		pj_k(frame, "id");
		rz_json_to_pj(id, frame, false);
		pj_kn(frame, "index", completed++);
		pj_ks(frame, "item", pj_string(row));
		pj_end(frame);
		worker_frame('P', pj_string(frame));
		pj_free(frame);
		pj_free(row);
		pj_free(item);
	}
	PJ *done = pj_new();
	pj_o(done);
	pj_k(done, "id");
	rz_json_to_pj(id, done, false);
	pj_kn(done, "completed", completed);
	pj_end(done);
	worker_frame('R', pj_string(done));
}

// Journal typed actions, never engine commands, pointers or client handles.
static bool log_action(RzMcp *mcp, PJ *j) {
	if (!rz_mcp_project_path()) {
		pj_free(j);
		return true;
	}
	pj_end(j);
	char *item = pj_drain(j);
	if (!item || strlen(item) + 1 > MCP_HISTORY_BYTES - mcp->history_bytes ||
		!rz_list_append(mcp->history, item)) {
		free(item);
		return false;
	}
	mcp->history_bytes += strlen(item) + 1;
	return true;
}

static void drop_action(RzMcp *mcp) {
	if (rz_list_empty(mcp->history)) {
		return;
	}
	char *item = rz_list_pop(mcp->history);
	mcp->history_bytes -= strlen(item) + 1;
	free(item);
}

/** Confirm the provider retained the requested defaults across analysis passes. */
static bool compiler_applied(const RzMcp *mcp) {
	if (!mcp->raw_abi) {
		return true;
	}
	RzAnalysis *analysis = mcp->core->analysis;
	const char *cc = rz_analysis_cc_default(analysis);
	RzAnalysisCPPABI abi = !strcmp(mcp->raw_abi->cpp, "msvc") ? RZ_ANALYSIS_CPP_ABI_MSVC : RZ_ANALYSIS_CPP_ABI_ITANIUM;
	return cc && !strcmp(cc, mcp->raw_abi->cc) && rz_analysis_cc_exist(analysis, cc) &&
		rz_analysis_get_cpp_abi(analysis) == abi;
}

/** Index a candidate entry without following calls or running whole-image passes. */
static const char *focus_function(RzMcp *mcp, const char *text) {
	ut64 address, entry;
	if (!rz_mcp_parse_hex(text, &address)) {
		return "invalid_focus_address";
	}
	const char *error = rz_mcp_code_address(mcp, address, false, &entry);
	if (error) {
		return error;
	}
	if (mcp->focus_count >= MCP_FOCUS_LIMIT) {
		return "focus_limit";
	}
	PJ *j = pj_new();
	if (!j) {
		return "resource_limit";
	}
	pj_o(j);
	pj_ks(j, "profile", "focused");
	pj_ks(j, "focus_address", text);
	if (!log_action(mcp, j)) {
		return "history_limit";
	}
	RzCore *core = mcp->core;
	if (!rz_analysis_get_function_at(core->analysis, entry)) {
		// The core consumes one depth level for the entry itself.
		rz_core_analysis_fcn(core, entry, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	}
	if (!rz_analysis_get_function_at(core->analysis, entry)) {
		drop_action(mcp);
		return "analysis_failed";
	}
	mcp->focus_entries[mcp->focus_count++] = entry;
	strcpy(mcp->profile, "focused");
	commit_revision(mcp);
	return NULL;
}

/** Use the same validated analysis operation for live sessions and checkpoint replay. */
static const char *analyze(RzMcp *mcp, const char *profile, const RzJson *args) {
	if (!strcmp(profile, "focused")) {
		return focus_function(mcp, json_string(args, "focus_address"));
	}
	if (json_get(args, "focus_address")) {
		return "invalid_profile";
	}
	const char *command = !strcmp(profile, "fast") ? "aa" :
		!strcmp(profile, "standard") ? "aaa" : !strcmp(profile, "deep") ? "aaaa" : NULL;
	if (!command) {
		return "invalid_profile";
	}
	PJ *j = pj_new();
	pj_o(j);
	pj_ks(j, "profile", profile);
	if (!log_action(mcp, j)) {
		return "history_limit";
	}
	for (size_t i = 0; i < mcp->entry_count; i++) {
		ut64 entry = mcp->entries[i];
		if (rz_analysis_get_function_at(mcp->core->analysis, entry)) {
			continue;
		}
		rz_core_analysis_function_add(mcp->core, NULL, entry, true);
		if (!rz_analysis_get_function_at(mcp->core->analysis, entry)) {
			drop_action(mcp);
			return "analysis_failed";
		}
	}
	char *output = core_cmd_silent(mcp->core, command);
	if (!output) {
		drop_action(mcp);
		return "analysis_failed";
	}
	free(output);
	if (!compiler_applied(mcp)) {
		drop_action(mcp);
		return "analysis_failed";
	}
	for (size_t i = 0; i < mcp->entry_count; i++) {
		if (!rz_analysis_get_function_at(mcp->core->analysis, mcp->entries[i])) {
			drop_action(mcp);
			return "analysis_failed";
		}
	}
	strcpy(mcp->profile, profile);
	commit_revision(mcp);
	return NULL;
}

static const char *edit_function(RzMcp *mcp, RzAnalysisFunction *f, bool rename,
	const char *value, const char *origin, const RzJson *replay) {
	if (!f || !value || strlen(value) > 1024 || strchr(value, '\n') ||
		(rename && !safe_token(value)) ||
		(origin && strcmp(origin, "human") && strcmp(origin, "ai"))) {
		return "invalid_metadata";
	}
	const char *before = rename ? f->name :
		rz_meta_get_string(mcp->core->analysis, RZ_META_TYPE_COMMENT, f->addr);
	if (replay) {
		const RzJson *expected = json_get(replay, "before");
		if (!expected || (before ? expected->type != RZ_JSON_STRING ||
			strcmp(expected->str_value, before) : expected->type != RZ_JSON_NULL)) {
			return "checkpoint_conflict";
		}
	}
	PJ *j = pj_new();
	pj_o(j);
	pj_kn(j, "address", f->addr);
	pj_ks(j, "field", rename ? "name" : "comment");
	pj_ks(j, "value", value);
	if (origin) {
		pj_ks(j, "origin", origin);
	}
	if (before) {
		pj_ks(j, "before", before);
	} else {
		pj_knull(j, "before");
	}
	if (!log_action(mcp, j)) {
		return "history_limit";
	}
	bool ok = rename ? rz_core_analysis_function_rename(mcp->core, f->addr, value) :
		rz_meta_set_string(mcp->core->analysis, RZ_META_TYPE_COMMENT, f->addr, value);
	if (!ok) {
		drop_action(mcp);
		return "metadata_update_failed";
	}
	commit_revision(mcp);
	return NULL;
}

static char *snapshot(RzMcp *mcp) {
	PJ *j = pj_new();
	pj_o(j);
	pj_ko(j, "open");
	pj_ks(j, "path", mcp->path);
	pj_ks(j, "analysis_profile", mcp->requested);
	if (mcp->raw) {
		pj_k(j, "raw");
		pj_j(j, mcp->raw);
	}
	pj_end(j);
	pj_kn(j, "function_count", rz_list_length(rz_analysis_function_list(mcp->core->analysis)));
	rz_mcp_snapshot_index(j, mcp->core);
	pj_ka(j, "actions");
	RzListIter *it;
	char *action;
	rz_list_foreach (mcp->history, it, action) {
		pj_j(j, action);
	}
	pj_end(j);
	pj_end(j);
	return pj_drain(j);
}

static const char *replay_actions(RzMcp *mcp, const RzJson *restore) {
	const RzJson *subject = json_get(restore, "subject");
	const RzJson *saved = json_get(restore, "snapshot");
	const RzJson *actions = json_get(saved, "actions");
	const char *hash = json_string(subject, "analysis_profile_hash");
	const char *version = json_string(subject, "engine_version");
	if (!version || strcmp(version, RZ_VERSION)) {
		return "checkpoint_version_mismatch";
	}
	if (!hash || !actions || actions->type != RZ_JSON_ARRAY ||
		actions->children.count + 1 != json_uint(subject, "revision", 0)) {
		return "invalid_checkpoint";
	}
	for (const RzJson *item = actions->children.first; item; item = item->next) {
		const char *profile = json_string(item, "profile");
		const char *field = json_string(item, "field");
		const char *error;
		if (profile) {
			error = analyze(mcp, profile, item);
		} else if (field && (!strcmp(field, "name") || !strcmp(field, "comment"))) {
			ut64 addr = json_uint(item, "address", UT64_MAX);
			RzAnalysisFunction *f = rz_analysis_get_function_at(mcp->core->analysis, addr);
			error = edit_function(mcp, f, !strcmp(field, "name"), json_string(item, "value"),
				json_string(item, "origin"), item);
		} else {
			return "invalid_checkpoint";
		}
		if (error) {
			return error;
		}
	}
	char *text = session_json(mcp);
	RzJson *current = text ? rz_json_parse(text) : NULL;
	const char *actual = json_string(current, "analysis_profile_hash");
	const RzJson *old_config = json_get(subject, "analysis_config");
	const RzJson *new_config = json_get(current, "analysis_config");
	const char *profile = json_string(subject, "analysis_profile");
	const char *requested = json_string(subject, "requested_profile");
	const char *digest = json_string(subject, "sha256");
	bool ok = actual && !strcmp(hash, actual) && old_config && new_config &&
		rz_json_eq(old_config, new_config) && profile && !strcmp(profile, mcp->profile) &&
		requested && !strcmp(requested, mcp->requested) && digest && !strcmp(digest, mcp->sha256) &&
		json_uint(saved, "function_count", UT64_MAX) ==
			rz_list_length(rz_analysis_function_list(mcp->core->analysis));
	rz_json_free(current);
	free(text);
	return ok ? NULL : "checkpoint_config_mismatch";
}

// Only called on a private, newly rebuilt candidate. Discard the entire candidate on failure.
static const char *apply_migration(RzMcp *mcp, const RzJson *migration) {
	const RzJson *changes = json_get(migration, "changes");
	const RzJson *expected = json_get(migration, "fingerprint");
	if (!changes || changes->type != RZ_JSON_ARRAY || !changes->children.count ||
		changes->children.count > 2 || !expected || json_uint(migration, "conflicts", 1)) {
		return "invalid_migration";
	}
	ut64 address = json_uint(changes->children.first, "address", UT64_MAX);
	RzAnalysisFunction *f = rz_analysis_get_function_at(mcp->core->analysis, address);
	if (!f) {
		return "checkpoint_conflict";
	}
	PJ *j = pj_new();
	pj_o(j);
	size_t budget = 256 * 1024;
	bool ok = rz_mcp_fingerprint(j, mcp->core, f, &budget);
	pj_end(j);
	char *text = pj_drain(j);
	RzJson *doc = text ? rz_json_parse(text) : NULL;
	const RzJson *actual = json_get(doc, "fingerprint");
	ok = ok && actual && rz_json_eq(actual, expected);
	rz_json_free(doc);
	free(text);
	if (!ok) {
		return "checkpoint_conflict";
	}
	for (const RzJson *change = changes->children.first; change; change = change->next) {
		const char *field = json_string(change, "field");
		const char *value = json_string(change, "value");
		if (!field || !value || json_uint(change, "address", UT64_MAX) != address ||
			(strcmp(field, "name") && strcmp(field, "comment"))) {
			return "invalid_migration";
		}
		bool rename = !strcmp(field, "name");
		if (rename && rz_analysis_get_function_byname(mcp->core->analysis, value)) {
			return "checkpoint_conflict";
		}
		const char *error = edit_function(mcp, f, rename, value, json_string(change, "origin"), change);
		if (error) {
			return error;
		}
	}
	return NULL;
}

static void mutation_error(const RzJson *id, const char *code, bool active) {
	PJ *j = pj_new();
	pj_o(j);
	pj_ko(j, "error");
	pj_ks(j, "code", code);
	pj_kb(j, "session_valid", active);
	pj_end(j);
	pj_end(j);
	result_text(id, pj_string(j), true);
	pj_free(j);
}

// Check every declared source span before installing a candidate. A loader can
// legitimately have no maps (e.g. a container), or separate virtual-only maps.
static bool valid_maps(RzBinObject *obj, ut64 size) {
	if (!obj || !obj->plugin || !obj->plugin->name || obj->opts.baseaddr == UT64_MAX) {
		return false;
	}
	if (!strcmp(obj->plugin->name, "any")) {
		return size <= UT64_MAX - obj->opts.baseaddr;
	}
	if (!obj->maps) {
		return true;
	}
	void **it;
	rz_pvector_foreach (obj->maps, it) {
		RzBinMap *map = *it;
		if (!map || (map->vsize && (map->vsize - 1 > UT64_MAX - map->vaddr ||
			map->vsize - 1 > UT64_MAX - rz_bin_object_addr_with_base(obj, map->vaddr)))) {
			return false;
		}
		if (map->vfile_name && strcmp(map->vfile_name, "patched")) {
			continue;
		}
		ut64 start = rz_mcp_map_offset(obj, map);
		if (map->psize && (start > size || map->psize > size - start)) {
			return false;
		}
	}
	return true;
}

static bool configure_raw(RzCore *core, const RzJson *raw) {
	RzConfig *cfg = rz_core_get_config(core);
	const char *arch = json_string(raw, "language");
	const char *endian = json_string(raw, "endian");
	if (arch && (!*arch || strlen(arch) > 64 || strspn(arch,
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != strlen(arch) ||
		!rz_config_set_string(cfg, "asm.arch", arch))) {
		return false;
	}
	if (json_get(raw, "bits") && !rz_config_set_integer(cfg, "asm.bits", json_uint(raw, "bits", 0))) {
		return false;
	}
	if (endian && !rz_config_set_bool(cfg, "cfg.bigendian", !strcmp(endian, "big"))) {
		return false;
	}
	return rz_config_set_integer(cfg, "bin.baddr", json_uint(raw, "base", 0)) &&
		rz_config_set_string(cfg, "bin.force", "any");
}

static bool raw_applied(RzCore *core, const RzJson *raw, RzBinObject *obj) {
	const char *arch = json_string(raw, "language");
	const char *endian = json_string(raw, "endian");
	RzConfig *cfg = rz_core_get_config(core);
	const char *actual = rz_config_get_string(cfg, "asm.arch");
	return !strcmp(obj->plugin->name, "any") && obj->opts.baseaddr == json_uint(raw, "base", 0) &&
		(!arch || (actual && !strcmp(arch, actual))) &&
		(!json_get(raw, "bits") || json_uint(raw, "bits", 0) == rz_config_get_integer(cfg, "asm.bits")) &&
		(!endian || rz_config_get_bool(cfg, "cfg.bigendian") == !strcmp(endian, "big"));
}

/** Use a named compiler profile, never a user-supplied calling-convention expression. */
static bool configure_compiler(RzMcp *mcp, const RzJson *raw) {
	const char *compiler = json_string(raw, "compiler");
	if (!compiler) {
		return true;
	}
	RzConfig *cfg = rz_core_get_config(mcp->core);
	RzAnalysis *analysis = mcp->core->analysis;
	const RzMcpRawAbi *abi = rz_mcp_raw_abi(raw);
	if (!abi || rz_config_get_bool(cfg, "cfg.bigendian")) {
		return false;
	}
	// Standalone builds can lack the architecture's calling convention database.
	if ((!rz_analysis_cc_exist(analysis, abi->cc) && !rz_analysis_cc_set(analysis, abi->definition)) ||
		!rz_config_set_string(cfg, "analysis.cc", abi->cc) ||
		!rz_config_set_string(cfg, "analysis.cpp.abi", abi->cpp)) {
		return false;
	}
	mcp->raw_abi = abi;
	return compiler_applied(mcp);
}

/** Stage all fallible loading, replay and identity work outside the live session. */
static const char *stage_target(RzMcp *next, const char *path, const char *expected,
	const RzJson *args, const RzJson *restore, bool migrate, char **reply, const RzJson *progress_id) {
	struct stat st;
	if (stat(path, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 ||
		(ut64)st.st_size > MCP_TARGET_MAX || !rz_mcp_file_sha256(path, next->sha256)) {
		return "target_unavailable";
	}
	if (expected && strcasecmp(expected, next->sha256)) {
		return "target_identity_mismatch";
	}
	worker_milestone(progress_id, 1);
	next->path = rz_str_dup(path);
	next->history = rz_list_newf(free);
	RzCore *core = next->core = provider_core(next->plugin_sha256);
	if (!core || !next->path || !next->history) {
		return "resource_limit";
	}
	const RzJson *raw = json_get(args, "raw");
	if (raw) {
		if (!configure_raw(core, raw)) {
			return "unsupported_raw_config";
		}
		next->raw = rz_mcp_raw_config(raw, next->entries);
		const RzJson *entries = json_get(raw, "entry_offsets");
		next->entry_count = entries ? entries->children.count : 0;
		if (!next->raw) {
			return "resource_limit";
		}
	}
	RzCoreFile *file = rz_core_file_open(core, path, RZ_PERM_R, 0);
	if (file && !raw) {
		RzBuffer *buf = rz_buf_new_with_io_fd(&core->bin->iob, file->fd);
		const char *error = rz_mcp_check_image(buf, st.st_size);
		rz_buf_free(buf);
		if (error) {
			return error;
		}
	}
	if (!file || !rz_core_bin_load(core, NULL, json_uint(raw, "base", 0))) {
		return "target_load_failed";
	}
	next->source_fd = file->fd;
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	if (!valid_maps(obj, st.st_size)) {
		return "invalid_target_mapping";
	}
	if (raw && !raw_applied(core, raw, obj)) {
		return "unsupported_raw_config";
	}
	if (raw && !configure_compiler(next, raw)) {
		return "unsupported_raw_config";
	}
	if (next->entry_count) {
		const char *arch = rz_config_get_string(core->config, "asm.arch");
		bool arm64 = arch && !strcmp(arch, "arm") && rz_config_get_integer(core->config, "asm.bits") == 64;
		for (size_t i = 0; i < next->entry_count; i++) {
			ut64 offset = next->entries[i];
			ut64 address = obj->opts.baseaddr + offset;
			if (offset >= (ut64)st.st_size || (arm64 && (address % 4 || (ut64)st.st_size - offset < 4))) {
				return "invalid_raw_entry";
			}
			next->entries[i] = address;
		}
		// Explicit entries name exact addresses, including compiler padding.
		if (!rz_config_set_bool(core->config, "analysis.nopskip", false)) {
			return "unsupported_raw_config";
		}
		// Every seed uses the same read-only file mapping, not one map per entry.
		if (!rz_io_map_add(core->io, file->fd, RZ_PERM_RX, 0, obj->opts.baseaddr, st.st_size)) {
			return "invalid_target_mapping";
		}
	}
	worker_milestone(progress_id, 2);
	const char *profile = json_string(args, "analysis_profile");
	strcpy(next->requested, profile ? profile : "standard");
	strcpy(next->profile, "none");
	snprintf(next->session_id, sizeof(next->session_id), "rz:%d:%" PFMT64u ":%lu",
		rz_sys_getpid(), rz_time_now(), next->generation);
	commit_revision(next);
	if (restore) {
		const char *error = replay_actions(next, restore);
		if (!error && migrate) {
			error = apply_migration(next, json_get(restore, "migration"));
		}
		if (error) {
			return error;
		}
	}
	FILE *checked = verified_target(next);
	if (!checked) {
		return "target_changed_or_unavailable";
	}
	fclose(checked);
	*reply = session_json(next);
	return *reply && rz_json_validate_single(*reply) ? NULL : "invalid_candidate_state";
}

static void call_tool(RzMcp *mcp, const RzJson *id, const char *name, const RzJson *args,
	const RzJson *restore, bool progress) {
	if (!strcmp(name, "capability_status")) {
		RzCore *core = mcp->core ? mcp->core : provider_core(NULL);
		char *report = capabilities(core, mcp);
		result_text(id, report, !core);
		free(report);
		if (!mcp->core && core) {
			rz_core_free(core);
		}
		return;
	}
	if (!strcmp(name, "target_session")) {
		char *s = session_json(mcp);
		result_text(id, s, false);
		free(s);
		return;
	}
	if (!strcmp(name, "close_target")) {
		rz_mcp_session_fini(mcp);
		char *s = session_json(mcp);
		result_text(id, s, false);
		free(s);
		return;
	}
	if (!strcmp(name, "save_checkpoint")) {
		FILE *file = verified_target(mcp);
		if (!file) {
			mutation_error(id, "target_changed_or_unavailable", true);
			return;
		}
		fclose(file);
		char *state = snapshot(mcp);
		result_text(id, state, !state);
		free(state);
		return;
	}
	bool migrate = !strcmp(name, "migrate_checkpoint_metadata");
	bool resume = migrate || !strcmp(name, "resume_analysis");
	if (resume || !strcmp(name, "open_target")) {
		const char *path = json_string(args, "path");
		const char *expected = json_string(args, "sha256");
		if (resume) {
			if (mcp->core) {
				mutation_error(id, "slot_occupied", true);
				return;
			}
			args = json_get(json_get(restore, "snapshot"), "open");
			expected = json_string(json_get(restore, "subject"), "target_id");
			if (!expected || strlen(expected) != 64 || rz_mcp_route("open_target", args) != MCP_SESSION) {
				mutation_error(id, "invalid_checkpoint", false);
				return;
			}
		}
		if (rz_mcp_project_reserved(path)) {
			mutation_error(id, "reserved_project_path", !!mcp->core);
			return;
		}
		if (!path || !rz_mcp_absolute_path(path)) {
			result_text(id, "{\"error\":{\"code\":\"absolute_path_required\",\"message\":\"path must be absolute\"}}", true);
			return;
		}
		RzMcp *next = RZ_NEW0(RzMcp);
		if (!next) {
			mutation_error(id, "resource_limit", !!mcp->core);
			return;
		}
		next->generation = mcp->generation + 1;
		char *reply = NULL;
		const char *error = stage_target(next, path, expected, args, resume ? restore : NULL, migrate, &reply, progress && !resume ? id : NULL);
		if (error) {
			rz_mcp_session_fini(next);
			mutation_error(id, error, !!mcp->core);
		} else {
			rz_mcp_session_fini(mcp);
			*mcp = *next;
			result_text(id, reply, false);
		}
		free(next);
		free(reply);
		return;
	}
	// Validate before using a cached command or mutating an analysis. Document
	// searches do their own check on the stream they consume.
	const char *search_kind = json_string(args, "kind");
	if (strcmp(name, "search_binary") || !search_kind || strcmp(search_kind, "document")) {
		FILE *checked = verified_target(mcp);
		if (!checked) {
			mutation_error(id, "target_changed_or_unavailable", true);
			return;
		}
		if (!strcmp(name, "compare_targets")) {
			PJ *j = pj_new();
			const char *error = j ? rz_mcp_compare_targets(j, mcp, checked, args) : "resource_limit";
			fclose(checked);
			if (error) {
				mutation_error(id, error, true);
			} else {
				result_text(id, pj_string(j), false);
			}
			pj_free(j);
			return;
		}
		fclose(checked);
	}
	if (!strcmp(name, "binary_overview")) {
		char *overview = cached_overview(mcp);
		if (overview) {
			provider_result(id, overview, false, mcp);
			free(overview);
		} else {
			result_text(id, "{\"error\":{\"code\":\"provider_failed\"}}", true);
		}
		return;
	}
	if (!strcmp(name, "query_language_symbols") || !strcmp(name, "query_objc_methods")) {
		const char *error = NULL;
		char *out = !strcmp(name, "query_objc_methods")
			? rz_mcp_objc_methods(mcp, args, &error)
			: rz_mcp_language_symbols(mcp, args, &error);
		if (!out) {
			mutation_error(id, error ? error : "resource_limit", true);
			return;
		}
		result_text(id, out, false);
		free(out);
		return;
	}
	if (!strcmp(name, "query_inventory")) {
		const char *kind = json_string(args, "kind");
		const char *command = rz_mcp_inventory_command(kind);
		if (!command) {
			result_text(id, "{\"error\":{\"code\":\"invalid_inventory_kind\",\"message\":\"kind must be functions, imports, exports, strings or sections\"}}", true);
			return;
		}
		command_result_paged(mcp, id, command, args);
		return;
	}
	if (!strcmp(mcp->profile, "none") && (!strcmp(name, "procedure_references") ||
		!strcmp(name, "trace_callers") || !strcmp(name, "trace_callees") || !strcmp(name, "find_call_paths"))) {
		result_text(id, "{\"error\":{\"code\":\"analysis_required\"}}", true);
		return;
	}
	if (!strcmp(name, "resolve_thunks") || !strcmp(name, "trace_callers") || !strcmp(name, "trace_callees") ||
		!strcmp(name, "find_call_paths")) {
		char buf[128];
		const char *selector = function_selector(mcp, args, buf, sizeof(buf));
		const char *destination = json_string(args, "destination");
		RzAnalysisFunction *root = selector ? lookup_function(mcp->core, selector) : NULL;
		RzAnalysisFunction *goal = destination ? lookup_function(mcp->core, destination) : NULL;
		if (!root || (destination && !goal)) {
			result_text(id, "{\"error\":{\"code\":\"function_unavailable\"}}", true);
			return;
		}
		char *out = !strcmp(name, "resolve_thunks")
			? rz_mcp_thunks(mcp, root->addr, args)
			: rz_mcp_trace(root, goal, !strcmp(name, "trace_callers"), args);
		result_text(id, out ? out : "{\"error\":{\"code\":\"provider_failed\"}}", !out);
		free(out);
		return;
	}
	if (!strcmp(name, "analysis_coverage")) {
		PJ *j = pj_new();
		pj_o(j);
		bool ok = rz_mcp_coverage(j, mcp, args);
		pj_end(j);
		result_text(id, ok ? pj_string(j) : "{\"error\":{\"code\":\"coverage_unavailable\"}}", !ok);
		pj_free(j);
		return;
	}
	if (!strcmp(name, "analyze_function") || !strcmp(name, "analyze_functions")) {
		analyze_functions(mcp, id, args);
		return;
	}
	if (!strcmp(name, "procedure_references")) {
		char selector[128];
		const char *procedure = procedure_selector(mcp, args, selector, sizeof(selector));
		RzAnalysisFunction *f = procedure ? rz_analysis_get_function_byname(mcp->core->analysis, procedure) : NULL;
		RzFlagItem *flag = procedure ? rz_flag_get(mcp->core->flags, procedure) : NULL;
		ut64 address;
		bool explicit_address = procedure && (!strncmp(procedure, "0x", 2) || !strncmp(procedure, "0X", 2));
		if (!explicit_address && (f || flag)) {
			address = f ? f->addr : flag->offset;
		} else if (!rz_mcp_parse_hex(procedure, &address)) {
			mutation_error(id, procedure ? "unknown_reference" : "stale_handle", true);
			return;
		}
		PJ *j = pj_new();
		bool ok = j && rz_mcp_references(j, mcp->core->analysis, address, args, false);
		result_text(id, ok ? pj_string(j) : "{\"error\":{\"code\":\"provider_failed\"}}", !ok);
		pj_free(j);
		return;
	}
	if (!strcmp(name, "inspect_native_data_type") || !strcmp(name, "query_debug_types") ||
		!strcmp(name, "query_debug_lines")) {
		char *out = rz_mcp_types(mcp, name, args);
		result_text(id, out, !out);
		free(out);
		return;
	}
	if (!strcmp(name, "call_graph") || !strcmp(name, "resolve_call_targets") ||
		rz_mcp_flow_tool(name) ||
		!strcmp(name, "inspect_call_arguments")) {
		char buf[512];
		const char *selector = function_selector(mcp, args, buf, sizeof(buf));
		if (!mcp->core || !safe_token(selector)) {
			result_text(id, "{\"error\":{\"code\":\"function_unavailable\",\"message\":\"active target and valid function required\"}}", true);
			return;
		}
		if (!strcmp(name, "call_graph") || !strcmp(name, "resolve_call_targets")) {
			RzAnalysisFunction *f = lookup_function(mcp->core, selector);
			if (!f || !f->bbs || !rz_pvector_len(f->bbs)) {
				result_text(id, !strcmp(mcp->profile, "none")
					? "{\"error\":{\"code\":\"analysis_required\"}}"
					: "{\"error\":{\"code\":\"function_unavailable\"}}", true);
				return;
			}
			bool partial = false;
			char *edges = rz_mcp_call_edges(mcp, f, !strcmp(name, "call_graph"), NULL, &partial);
			result_text(id, edges ? edges : "{\"error\":{\"code\":\"resource_limit\"}}", !edges);
			free(edges);
			return;
		}
		bool failed = false;
		RzAnalysisFunction *f = lookup_function(mcp->core, selector);
		char *out = rz_mcp_flow(mcp, f, name, args, &failed);
		result_text(id, out ? out : "{\"error\":{\"code\":\"flow_budget_exceeded\",\"message\":\"flow budget exceeded\"}}", failed || !out);
		free(out);
		return;
	}
	if (!strcmp(name, "search_binary")) {
		const char *kind = json_string(args, "kind");
		const RzJson *patterns = json_get(args, "patterns");
		const RzJson *item = patterns ? patterns->children.first : json_get(args, "pattern");
		for (; item; item = patterns ? item->next : NULL) {
			if (!*item->str_value || strlen(item->str_value) > 128 ||
				!rz_str_is_utf8(item->str_value)) {
				result_text(id, "{\"error\":{\"code\":\"invalid_pattern\",\"message\":\"Expected 1-128 UTF-8 bytes per pattern\"}}", true);
				return;
			}
		}
		if (!strcmp(kind, "document")) {
			document_result(mcp, id, name, args);
			return;
		}
		if (json_get(args, "document") || json_get(args, "document_id") || json_get(args, "context")) {
			result_text(id, "{\"error\":{\"code\":\"document_kind_required\"}}", true);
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
			result_text(id, "{\"error\":{\"code\":\"invalid_search_kind\",\"message\":\"search kind must be strings, functions, imports or document\"}}", true);
		}
		return;
	}
	if (!strcmp(name, "run_analysis")) {
		const char *profile = json_string(args, "profile");
		if (!profile) {
			profile = mcp->requested;
		}
		worker_milestone(progress ? id : NULL, 1);
		const char *error = analyze(mcp, profile, args);
		if (error) {
			if (!strcmp(error, "analysis_failed")) {
				rz_mcp_session_fini(mcp);
			}
			mutation_error(id, error, !!mcp->core);
			return;
		}
		char *session = session_json(mcp);
		result_text(id, session, !session);
		free(session);
		return;
	}
	if (!strcmp(name, "compare_functions")) {
		if (!strcmp(mcp->profile, "none")) {
			mutation_error(id, "analysis_required", true);
			return;
		}
		RzAnalysisFunction *a = lookup_function(mcp->core, json_string(args, "left"));
		RzAnalysisFunction *b = lookup_function(mcp->core, json_string(args, "right"));
		if (!a || !b) {
			mutation_error(id, "function_unavailable", true);
			return;
		}
		PJ *j = pj_new();
		if (!j) {
			mutation_error(id, "resource_limit", true);
			return;
		}
		pj_o(j);
		pj_ks(j, "provider", "rizin");
		pj_ks(j, "target_sha256", mcp->sha256);
		pj_ks(j, "provenance", "Rizin function blocks and disassembly at selected entries");
		bool paired = rz_mcp_live_pair(j, mcp->core, a, b);
		bool left = comparison_view(j, "left", mcp->core, a);
		bool right = comparison_view(j, "right", mcp->core, b);
		pj_kb(j, "partial", !paired || !left || !right);
		pj_ks(j, "limitations", "Structural comparison only; masked operands can hide changes. Neither a match nor a difference proves runtime semantics.");
		pj_end(j);
		if (!paired && !left && !right) {
			mutation_error(id, "disassembly_unavailable", true);
		} else {
			result_text(id, pj_string(j), false);
		}
		pj_free(j);
		return;
	}
	if (!strcmp(name, "detect_capabilities") || !strcmp(name, "analysis_status")) {
		if (!mcp->core) {
			result_text(id, "{\"error\":{\"code\":\"no_active_target\"}}", true);
			return;
		}
		PJ *j = pj_new();
		if (!j) {
			result_text(id, "{\"error\":{\"code\":\"resource_limit\"}}", true);
			return;
		}
		const char *error = rz_mcp_inventory_report(j, mcp, !strcmp(name, "detect_capabilities"));
		if (error) {
			mutation_error(id, error, true);
		} else {
			result_text(id, pj_string(j), false);
		}
		pj_free(j);
		return;
	}
	if (!strcmp(name, "rename_symbol") || !strcmp(name, "annotate_function")) {
		char function_handle[512]; const char *function = function_selector(mcp, args, function_handle, sizeof(function_handle));
		const char *value = json_string(args, !strcmp(name, "rename_symbol") ? "name" : "comment");
		if (!safe_token(function) || !value || strlen(value) > 1024 || strchr(value, '\n')) {
			result_text(id, "{\"error\":{\"code\":\"invalid_metadata\",\"message\":\"invalid session metadata\"}}", true);
			return;
		}
		RzAnalysisFunction *f = lookup_function(mcp->core, function);
		bool rename = !strcmp(name, "rename_symbol");
		const char *error = edit_function(mcp, f, rename, value, json_string(args, "origin"), NULL);
		if (error) {
			mutation_error(id, error, true);
			return;
		}
		char *session = session_json(mcp);
		result_text(id, session, !session);
		free(session);
		return;
	}
	result_text(id, "{\"error\":{\"code\":\"unknown_tool\",\"message\":\"unknown tool\"}}", true);
}

void rz_mcp_handle(RzMcp *mcp, char *line) {
	RzJson *req = rz_json_parse(line);
	if (!req || req->type != RZ_JSON_OBJECT) {
		worker_error(NULL, -32700, "Malformed JSON");
		rz_json_free(req);
		return;
	}
	const RzJson *id = json_get(req, "id");
	const char *method = json_string(req, "method");
	const RzJson *params = json_get(req, "params");
	if (!method || !RZ_STR_EQ(json_string(req, "jsonrpc"), "2.0") || !rz_mcp_unique_json(req)) {
		worker_error(NULL, -32600, "Invalid request");
	} else if (!strcmp(method, "tools/call")) {
		const char *name = json_string(params, "name");
		if (!name) {
			worker_error(id, -32602, "tools/call requires a tool name");
		} else if (rz_mcp_requires_analysis(name) && !json_string(json_get(params, "arguments"), "analysis_id")) {
			worker_error(id, -32001, "analysis_id is required; call target_session first");
		} else if (!valid_analysis_handle(mcp, json_get(params, "arguments"))) {
			worker_error(id, -32001, "analysis_id does not match the active target session");
		} else {
			const RzJson *args = json_get(params, "arguments");
			switch (rz_mcp_route(name, args)) {
			case MCP_SERVICE:
			case MCP_INVALID:
				worker_error(id, -32602, "Arguments do not match tools/list");
				break;
			case MCP_DOCUMENT:
				document_result(mcp, id, name, args);
				break;
			case MCP_NATIVE: {
				FILE *file = verified_target(mcp);
				if (!file) {
					result_text(id, "{\"error\":{\"code\":\"target_changed_or_unavailable\"}}", true);
					break;
				}
				bool failed = false;
				char *out = rz_mcp_native(mcp, name, args, file, &failed);
				fclose(file);
				result_text(id, out, failed || !out);
				free(out);
				break;
			}
			case MCP_SESSION:
				call_tool(mcp, id, name, args, json_get(req, "restore"),
					!!json_get(json_get(params, "_meta"), "progressToken"));
				break;
			}
		}
	} else if (id) {
		worker_error(id, -32601, "Method not found");
	}
	rz_json_free(req);
}

