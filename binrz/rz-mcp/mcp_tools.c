// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-mcp.h"
#include "mcp_flow.h"

// One contract for tools/list, strict argument validation and dispatch.
// A leading ! marks a required key. The two alternatives are exclusive.
typedef enum {
	OBSERVE, // read a service or session object
	RECORD, // publish immutable evidence
	UPDATE, // change a worker session
	EXTEND, // idempotently extend the visible catalog
	ARCHIVE // append to the project after confirmation
} Effect;

typedef struct {
	const char *key;
	RzJsonType type;
} OutputField;

typedef struct {
	const char *family;
	const char *name;
	const char *description;
	RzMcpRoute route;
	Effect effect;
	const OutputField *output;
	const char *keys[13];
	const char *either[2];
} Tool;

#define SESSION   "!analysis_id"
#define PAGE      "offset", "limit", "fields"
#define FUNC      { SESSION, "function", "handle" }, { "function", "handle" }
#define TRACE     SESSION, "function", "handle", "max_depth", "max_nodes", "max_edges", "max_index_steps"
#define PROC      { SESSION, "procedure", "handle", "offset", "limit" }, { "procedure", "handle" }
#define ADDRESS   SESSION, "!address", "space"
#define INVENTORY { SESSION, "!kind", "pattern", PAGE }

static const char *facets[] = {
	"summary", "signature", "pseudocode", "instructions", "cfg", "xrefs",
	"calls", "strings", "imports", "variables", "types", "navigation"
};

// Required success fields, under normalized_result for RECORD tools.
static const OutputField out_archive_reply[] = {
	{ "destination", RZ_JSON_STRING },
	{ "scope", RZ_JSON_OBJECT },
	{ "committed", RZ_JSON_BOOLEAN },
	{ "write_enabled", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_checkpoint_list[] = {
	{ "items", RZ_JSON_ARRAY },
	{ NULL }
};
static const OutputField out_checkpoint_diff[] = {
	{ "left", RZ_JSON_OBJECT },
	{ "right", RZ_JSON_OBJECT },
	{ "items", RZ_JSON_ARRAY },
	{ "total", RZ_JSON_INTEGER },
	{ "partial", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_checkpoint[] = {
	{ "kind", RZ_JSON_STRING },
	{ "evidence", RZ_JSON_ARRAY },
	{ NULL }
};
static const OutputField out_discovery[] = {
	{ "matches", RZ_JSON_ARRAY },
	{ "changed", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_capabilities[] = {
	{ "provider", RZ_JSON_STRING },
	{ "version", RZ_JSON_STRING },
	{ "target_active", RZ_JSON_BOOLEAN },
	{ "loader_callbacks", RZ_JSON_OBJECT },
	{ "decompiler", RZ_JSON_OBJECT },
	{ "llvm", RZ_JSON_OBJECT },
	{ NULL }
};
static const OutputField out_server[] = {
	{ "name", RZ_JSON_STRING },
	{ "version", RZ_JSON_STRING },
	{ "instance", RZ_JSON_STRING },
	{ "build_id", RZ_JSON_STRING },
	{ "protocolVersion", RZ_JSON_STRING },
	{ "catalog_fingerprint", RZ_JSON_STRING },
	{ "slots", RZ_JSON_ARRAY },
	{ "worker_memory", RZ_JSON_OBJECT },
	{ "records", RZ_JSON_INTEGER },
	{ "capacity", RZ_JSON_INTEGER },
	{ "bytes", RZ_JSON_INTEGER },
	{ "span_index_bytes", RZ_JSON_INTEGER },
	{ "source_index_bytes", RZ_JSON_INTEGER },
	{ "item_cache_limit", RZ_JSON_INTEGER },
	{ "item_cache_bytes", RZ_JSON_INTEGER },
	{ "evidence_ttl_seconds", RZ_JSON_INTEGER },
	{ "expired_records", RZ_JSON_INTEGER },
	{ "evicted_records", RZ_JSON_INTEGER },
	{ "rejected_records", RZ_JSON_INTEGER },
	{ NULL }
};
static const OutputField out_evidence_list[] = {
	{ "offset", RZ_JSON_INTEGER },
	{ "delivery", RZ_JSON_OBJECT },
	{ "total", RZ_JSON_INTEGER },
	{ NULL }
};
static const OutputField out_item_chunk[] = {
	{ "offset", RZ_JSON_INTEGER },
	{ "total", RZ_JSON_INTEGER },
	{ "reason", RZ_JSON_STRING },
	{ "item_offset", RZ_JSON_INTEGER },
	{ "item_bytes", RZ_JSON_INTEGER },
	{ "item_complete", RZ_JSON_BOOLEAN },
	{ "item_chunk", RZ_JSON_STRING },
	{ NULL }
};
static const OutputField out_view[] = {
	{ "evidence_id", RZ_JSON_STRING },
	{ "delivery", RZ_JSON_OBJECT },
	{ NULL }
};
static const OutputField out_code_search[] = {
	{ "scope", RZ_JSON_OBJECT },
	{ "status", RZ_JSON_STRING },
	{ "items", RZ_JSON_ARRAY },
	{ "total", RZ_JSON_INTEGER },
	{ "offset", RZ_JSON_INTEGER },
	{ "delivery", RZ_JSON_OBJECT },
	{ NULL }
};
static const OutputField out_bundle_page[] = {
	{ "json_chunk", RZ_JSON_STRING },
	{ "record_index", RZ_JSON_INTEGER },
	{ "section", RZ_JSON_STRING },
	{ "delivery", RZ_JSON_OBJECT },
	{ NULL }
};
static const OutputField out_bundle[] = {
	{ "records", RZ_JSON_ARRAY },
	{ "findings", RZ_JSON_ARRAY },
	{ NULL }
};
static const OutputField out_comparison[] = {
	{ "left", RZ_JSON_OBJECT },
	{ "right", RZ_JSON_OBJECT },
	{ "equal", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_state[] = {
	{ "provider", RZ_JSON_STRING },
	{ "active", RZ_JSON_BOOLEAN },
	{ "generation", RZ_JSON_INTEGER },
	{ "source_bytes_modified", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_active[] = {
	{ "target_size", RZ_JSON_INTEGER },
	{ "image_base", RZ_JSON_STRING },
	{ "analysis_base", RZ_JSON_STRING },
	{ "provider", RZ_JSON_STRING },
	{ "active", RZ_JSON_BOOLEAN },
	{ "generation", RZ_JSON_INTEGER },
	{ "analysis_id", RZ_JSON_STRING },
	{ "target_id", RZ_JSON_STRING },
	{ "session_id", RZ_JSON_STRING },
	{ "revision", RZ_JSON_INTEGER },
	{ "requested_profile", RZ_JSON_STRING },
	{ "analysis_profile", RZ_JSON_STRING },
	{ "analysis_config", RZ_JSON_OBJECT },
	{ "analysis_profile_hash", RZ_JSON_STRING },
	{ NULL }
};
static const OutputField out_migration[] = {
	{ "migration", RZ_JSON_OBJECT },
	{ NULL }
};
static const OutputField out_function[] = {
	{ "function_handle", RZ_JSON_STRING },
	{ "address", RZ_JSON_INTEGER },
	{ "name", RZ_JSON_STRING },
	{ "summary", RZ_JSON_OBJECT },
	{ "partial", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_batch[] = {
	{ "items", RZ_JSON_ARRAY },
	{ "completed", RZ_JSON_INTEGER },
	{ "requested", RZ_JSON_INTEGER },
	{ "errors", RZ_JSON_INTEGER },
	{ "partial", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_overview[] = {
	{ "provider", RZ_JSON_STRING },
	{ "operation", RZ_JSON_STRING },
	{ "generation", RZ_JSON_INTEGER },
	{ "target_sha256", RZ_JSON_STRING },
	{ "static_analysis", RZ_JSON_BOOLEAN },
	{ "source_bytes_modified", RZ_JSON_BOOLEAN },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "limitations", RZ_JSON_ARRAY },
	{ "result", RZ_JSON_OBJECT },
	{ NULL }
};
static const OutputField out_mapped[] = {
	{ "provider", RZ_JSON_STRING },
	{ "target_sha256", RZ_JSON_STRING },
	{ "static_analysis", RZ_JSON_BOOLEAN },
	{ "result", RZ_JSON_OBJECT },
	{ NULL }
};
static const OutputField out_static_page[] = {
	{ "provider", RZ_JSON_STRING },
	{ "target_sha256", RZ_JSON_STRING },
	{ "static_analysis", RZ_JSON_BOOLEAN },
	{ "source_bytes_modified", RZ_JSON_BOOLEAN },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "result", RZ_JSON_OBJECT },
	{ NULL }
};
static const OutputField out_documents[] = {
	{ "provider", RZ_JSON_STRING },
	{ "target_sha256", RZ_JSON_STRING },
	{ "static_analysis", RZ_JSON_BOOLEAN },
	{ "source_bytes_modified", RZ_JSON_BOOLEAN },
	{ "container", RZ_JSON_STRING },
	{ "document_count", RZ_JSON_INTEGER },
	{ "limitations", RZ_JSON_ARRAY },
	{ "result", RZ_JSON_OBJECT },
	{ NULL }
};
static const OutputField out_app[] = {
	{ "provider", RZ_JSON_STRING },
	{ "target_sha256", RZ_JSON_STRING },
	{ "static_analysis", RZ_JSON_BOOLEAN },
	{ "source_bytes_modified", RZ_JSON_BOOLEAN },
	{ "container", RZ_JSON_STRING },
	{ "document_count", RZ_JSON_INTEGER },
	{ "limitations", RZ_JSON_ARRAY },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "result", RZ_JSON_OBJECT },
	{ NULL }
};
static const OutputField out_electron[] = {
	{ "provider", RZ_JSON_STRING },
	{ "target_sha256", RZ_JSON_STRING },
	{ "static_analysis", RZ_JSON_BOOLEAN },
	{ "source_bytes_modified", RZ_JSON_BOOLEAN },
	{ "container", RZ_JSON_STRING },
	{ "container_size", RZ_JSON_INTEGER },
	{ "document_count", RZ_JSON_INTEGER },
	{ "limitations", RZ_JSON_ARRAY },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "result", RZ_JSON_OBJECT },
	{ NULL }
};
static const OutputField out_dex[] = {
	{ "provider", RZ_JSON_STRING },
	{ "target_sha256", RZ_JSON_STRING },
	{ "static_analysis", RZ_JSON_BOOLEAN },
	{ "source_bytes_modified", RZ_JSON_BOOLEAN },
	{ "container", RZ_JSON_STRING },
	{ "document_count", RZ_JSON_INTEGER },
	{ "document", RZ_JSON_STRING },
	{ "document_id", RZ_JSON_STRING },
	{ "document_size", RZ_JSON_INTEGER },
	{ "limitations", RZ_JSON_ARRAY },
	{ "result", RZ_JSON_OBJECT },
	{ NULL }
};
static const OutputField out_document_report[] = {
	{ "provider", RZ_JSON_STRING },
	{ "target_sha256", RZ_JSON_STRING },
	{ "static_analysis", RZ_JSON_BOOLEAN },
	{ "source_bytes_modified", RZ_JSON_BOOLEAN },
	{ "container", RZ_JSON_STRING },
	{ "document_count", RZ_JSON_INTEGER },
	{ "document", RZ_JSON_STRING },
	{ "document_id", RZ_JSON_STRING },
	{ "document_size", RZ_JSON_INTEGER },
	{ "limitations", RZ_JSON_ARRAY },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "result", RZ_JSON_OBJECT },
	{ NULL }
};
static const OutputField out_sequence[] = {
	{ "source_bytes_modified", RZ_JSON_BOOLEAN },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "provider", RZ_JSON_STRING },
	{ "target_sha256", RZ_JSON_STRING },
	{ "static_analysis", RZ_JSON_BOOLEAN },
	{ "result", RZ_JSON_ARRAY },
	{ NULL }
};
static const OutputField out_decoded[] = {
	{ "provider", RZ_JSON_STRING },
	{ "mapping_provider", RZ_JSON_STRING },
	{ "decoder_request", RZ_JSON_STRING },
	{ "target_sha256", RZ_JSON_STRING },
	{ "static_analysis", RZ_JSON_BOOLEAN },
	{ "source_bytes_modified", RZ_JSON_BOOLEAN },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "result", RZ_JSON_ARRAY },
	{ NULL }
};
static const OutputField out_decoded_batch[] = {
	{ "provider", RZ_JSON_STRING },
	{ "mapping_provider", RZ_JSON_STRING },
	{ "decoder_request", RZ_JSON_STRING },
	{ "target_sha256", RZ_JSON_STRING },
	{ "static_analysis", RZ_JSON_BOOLEAN },
	{ "source_bytes_modified", RZ_JSON_BOOLEAN },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "result", RZ_JSON_OBJECT },
	{ NULL }
};
// Private IPC only. The evidence store expands this to out_sequence for clients.
static const OutputField out_byte_frame[] = {
	{ "source_bytes_modified", RZ_JSON_BOOLEAN },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "provider", RZ_JSON_STRING },
	{ "target_sha256", RZ_JSON_STRING },
	{ "static_analysis", RZ_JSON_BOOLEAN },
	{ "location", RZ_JSON_OBJECT },
	{ "bytes_hex", RZ_JSON_STRING },
	{ NULL }
};
static const OutputField out_references[] = {
	{ "address", RZ_JSON_INTEGER },
	{ "status", RZ_JSON_STRING },
	{ "total", RZ_JSON_INTEGER },
	{ "offset", RZ_JSON_INTEGER },
	{ "limit", RZ_JSON_INTEGER },
	{ "items", RZ_JSON_ARRAY },
	{ "limitations", RZ_JSON_STRING },
	{ NULL }
};
static const OutputField out_thunk[] = {
	{ "entry", RZ_JSON_INTEGER },
	{ "path", RZ_JSON_ARRAY },
	{ "stop", RZ_JSON_STRING },
	{ "last_address", RZ_JSON_INTEGER },
	{ "partial", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_trace[] = {
	{ "status", RZ_JSON_STRING },
	{ "root", RZ_JSON_INTEGER },
	{ "nodes", RZ_JSON_ARRAY },
	{ "edges", RZ_JSON_ARRAY },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "truncated", RZ_JSON_BOOLEAN },
	{ "limitations", RZ_JSON_STRING },
	{ "unresolved_refs", RZ_JSON_INTEGER },
	{ "index_steps", RZ_JSON_INTEGER },
	{ "max_index_steps", RZ_JSON_INTEGER },
	{ "index_exhausted", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_paths[] = {
	{ "status", RZ_JSON_STRING },
	{ "root", RZ_JSON_INTEGER },
	{ "nodes", RZ_JSON_ARRAY },
	{ "edges", RZ_JSON_ARRAY },
	{ "paths", RZ_JSON_ARRAY },
	{ "found", RZ_JSON_BOOLEAN },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "truncated", RZ_JSON_BOOLEAN },
	{ "limitations", RZ_JSON_STRING },
	{ "unresolved_refs", RZ_JSON_INTEGER },
	{ "index_steps", RZ_JSON_INTEGER },
	{ "max_index_steps", RZ_JSON_INTEGER },
	{ "index_exhausted", RZ_JSON_BOOLEAN },
	{ "destination", RZ_JSON_INTEGER },
	{ NULL }
};
static const OutputField out_coverage[] = {
	{ "coverage_status", RZ_JSON_STRING },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "executable_bytes", RZ_JSON_INTEGER },
	{ "covered_bytes", RZ_JSON_INTEGER },
	{ "uncovered_bytes", RZ_JSON_INTEGER },
	{ "uncovered", RZ_JSON_ARRAY },
	{ "space", RZ_JSON_STRING },
	{ "source_bytes", RZ_JSON_INTEGER },
	{ "offset", RZ_JSON_INTEGER },
	{ "limit", RZ_JSON_INTEGER },
	{ "total", RZ_JSON_INTEGER },
	{ "uncovered_bytes_before", RZ_JSON_INTEGER },
	{ "uncovered_bytes_after", RZ_JSON_INTEGER },
	{ "has_more", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_graph[] = {
	{ "status", RZ_JSON_STRING },
	{ "function", RZ_JSON_INTEGER },
	{ "callees", RZ_JSON_ARRAY },
	{ "callers", RZ_JSON_ARRAY },
	{ "jumps", RZ_JSON_ARRAY },
	{ "data_references", RZ_JSON_ARRAY },
	{ "truncated", RZ_JSON_BOOLEAN },
	{ "call_sites", RZ_JSON_INTEGER },
	{ "unique_targets", RZ_JSON_INTEGER },
	{ "unresolved", RZ_JSON_INTEGER },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "limitations", RZ_JSON_STRING },
	{ "decode_failures", RZ_JSON_INTEGER },
	{ "index_steps", RZ_JSON_INTEGER },
	{ "max_index_steps", RZ_JSON_INTEGER },
	{ "index_exhausted", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_calls[] = {
	{ "status", RZ_JSON_STRING },
	{ "function", RZ_JSON_INTEGER },
	{ "targets", RZ_JSON_ARRAY },
	{ "call_sites", RZ_JSON_INTEGER },
	{ "unique_targets", RZ_JSON_INTEGER },
	{ "unresolved", RZ_JSON_INTEGER },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "limitations", RZ_JSON_STRING },
	{ "decode_failures", RZ_JSON_INTEGER },
	{ "truncated", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_flow[] = {
	{ "analysis_id", RZ_JSON_STRING },
	{ "status", RZ_JSON_STRING },
	{ "graph_nodes", RZ_JSON_INTEGER },
	{ "graph_edges", RZ_JSON_INTEGER },
	{ "incomplete_effects", RZ_JSON_BOOLEAN },
	{ "truncated", RZ_JSON_BOOLEAN },
	{ "limitations", RZ_JSON_STRING },
	{ "entry", RZ_JSON_INTEGER },
	{ "nodes", RZ_JSON_ARRAY },
	{ "edges", RZ_JSON_ARRAY },
	{ "lifted", RZ_JSON_INTEGER },
	{ "unlifted", RZ_JSON_INTEGER },
	{ "partial", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_arguments[] = {
	{ "analysis_id", RZ_JSON_STRING },
	{ "entry", RZ_JSON_INTEGER },
	{ "return_pc", RZ_JSON_INTEGER },
	{ "target_source", RZ_JSON_STRING },
	{ "runtime_argument_count", RZ_JSON_NULL },
	{ "argument_scan_truncated", RZ_JSON_BOOLEAN },
	{ "limitations", RZ_JSON_STRING },
	{ "actual_arguments", RZ_JSON_ARRAY },
	{ "argument_evidence", RZ_JSON_STRING },
	{ "site", RZ_JSON_INTEGER },
	{ "candidates", RZ_JSON_ARRAY },
	{ "stack_candidates", RZ_JSON_ARRAY },
	{ "clobbered_gprs", RZ_JSON_ARRAY },
	{ "partial", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_status[] = {
	{ "analysis_profile", RZ_JSON_STRING },
	{ "profile_completed", RZ_JSON_BOOLEAN },
	{ "indexes", RZ_JSON_ARRAY },
	{ "coverage_status", RZ_JSON_STRING },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "limitations", RZ_JSON_STRING },
	{ NULL }
};
static const OutputField out_target_diff[] = {
	{ "ranges", RZ_JSON_ARRAY },
	{ "total", RZ_JSON_INTEGER },
	{ "offset", RZ_JSON_INTEGER },
	{ "limit", RZ_JSON_INTEGER },
	{ "status", RZ_JSON_STRING },
	{ "limitations", RZ_JSON_STRING },
	{ "left_size", RZ_JSON_INTEGER },
	{ "right_size", RZ_JSON_INTEGER },
	{ "left_sha256", RZ_JSON_STRING },
	{ "right_sha256", RZ_JSON_STRING },
	{ "differing_bytes", RZ_JSON_INTEGER },
	{ "same_bytes", RZ_JSON_BOOLEAN },
	{ "same_size", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_function_diff[] = {
	{ "target_sha256", RZ_JSON_STRING },
	{ "provider", RZ_JSON_STRING },
	{ "left", RZ_JSON_OBJECT },
	{ "right", RZ_JSON_OBJECT },
	{ "comparison", RZ_JSON_OBJECT },
	{ "fingerprints", RZ_JSON_OBJECT },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "limitations", RZ_JSON_STRING },
	{ NULL }
};
static const OutputField out_heuristic[] = {
	{ "status", RZ_JSON_STRING },
	{ "partial", RZ_JSON_BOOLEAN },
	{ "capabilities", RZ_JSON_ARRAY },
	{ "limitations", RZ_JSON_STRING },
	{ NULL }
};
static const OutputField out_definition[] = {
	{ "indexed", RZ_JSON_INTEGER },
	{ "status", RZ_JSON_STRING },
	{ "limitations", RZ_JSON_STRING },
	{ "scope", RZ_JSON_STRING },
	{ "partial", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_declarations[] = {
	{ "status", RZ_JSON_STRING },
	{ "limitations", RZ_JSON_STRING },
	{ "offset", RZ_JSON_INTEGER },
	{ "limit", RZ_JSON_INTEGER },
	{ "has_more", RZ_JSON_BOOLEAN },
	{ "declarations", RZ_JSON_ARRAY },
	{ "indexed", RZ_JSON_INTEGER },
	{ "scope", RZ_JSON_STRING },
	{ "partial", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_lines[] = {
	{ "status", RZ_JSON_STRING },
	{ "limitations", RZ_JSON_STRING },
	{ "offset", RZ_JSON_INTEGER },
	{ "limit", RZ_JSON_INTEGER },
	{ "has_more", RZ_JSON_BOOLEAN },
	{ "source", RZ_JSON_STRING },
	{ "mapped", RZ_JSON_BOOLEAN },
	{ "lines", RZ_JSON_ARRAY },
	{ "partial", RZ_JSON_BOOLEAN },
	{ NULL }
};
static const OutputField out_record[] = {
	{ "evidence_id", RZ_JSON_STRING },
	{ "operation", RZ_JSON_STRING },
	{ "subject", RZ_JSON_OBJECT },
	{ "parent_ids", RZ_JSON_ARRAY },
	{ "status", RZ_JSON_STRING },
	{ "delivery", RZ_JSON_OBJECT },
	{ "basis", RZ_JSON_STRING },
	{ "parameters", RZ_JSON_OBJECT },
	{ "result_bytes", RZ_JSON_INTEGER },
	{ "outcome", RZ_JSON_STRING },
	{ "untrusted_content", RZ_JSON_BOOLEAN },
	{ NULL }
};

static const Tool tools[] = {
	{ "project", "save_checkpoint", "Preview or explicitly commit an analysis checkpoint to the host project.",
		MCP_SESSION, ARCHIVE, out_archive_reply, { SESSION, "questions", "evidence_ids", "preview_id" } },
	{ "project", "resume_analysis", "Rebuild a saved analysis into an empty slot after identity checks.",
		MCP_SESSION, UPDATE, out_active, { "!path", "!checkpoint_id", "slot" } },
	{ "project", "export_evidence", "Preview or explicitly archive selected evidence in the host project.",
		MCP_SERVICE, ARCHIVE, out_archive_reply, { "!evidence_ids", "preview_id" } },
	{ "project", "list_checkpoints", "List project checkpoint and export summaries, newest first.",
		MCP_SERVICE, OBSERVE, out_checkpoint_list, { "target_id", "engine_version", "analysis_profile_hash", "offset", "limit" } },
	{ "comparison", "migrate_checkpoint_metadata", "Preview a specific matched pair; confirm with preview_id to rebuild into an empty slot without writing files.",
		MCP_SESSION, UPDATE, out_migration, { "!left_checkpoint", "!right_checkpoint", "!left_address", "!right_address", "!path", "slot", "preview_id" } },
	{ "comparison", "compare_checkpoints", "Compare indexed functions by masked bodies, CFG and names; no active targets required.",
		MCP_SERVICE, OBSERVE, out_checkpoint_diff, { "!left_checkpoint", "!right_checkpoint", "offset", "limit" } },
	{ "project", "inspect_checkpoint", "Read an immutable archive, without activating its old handles.",
		MCP_SERVICE, OBSERVE, out_checkpoint, { "!checkpoint_id" } },
	{ "core", "discover_tools", "Search all tools; load=true adds matched schemas to this connection.",
		MCP_SERVICE, EXTEND, out_discovery, { "names", "families", "query", "load" } },
	{ "core", "capability_status", "Inspect backend registration, LLVM decoder capabilities, plugin identity, Sleigh language match and observed target support.",
		MCP_SESSION, OBSERVE, out_capabilities, { "slot" } },
	{ "functions", "analyze_functions", "Analyze 1-32 function names or addresses in order with per-item errors.",
		MCP_SESSION, RECORD, out_batch, { SESSION, "!functions", "include" } },
	{ "core", "analyze_function", "Get the function signature, handle and selected facets with independent status. xrefs.value contains up to 64 incoming references; follow its next action for more.",
		MCP_SESSION, RECORD, out_function, { SESSION, "function", "handle", "include" }, { "function", "handle" } },
	{ "core", "server_status", "Connection, provider dispatch, evidence capacity and sampled worker memory limits.", MCP_SERVICE, OBSERVE, out_server, { NULL } },
	{ "evidence", "query_evidence", "List records in publication order. target_id filters direct targets; source_target_id includes nested comparisons. Follow delivery.next; concatenate item_chunk until item_complete for oversized rows.",
		MCP_SERVICE, OBSERVE, out_evidence_list, { "operation", "target_id", "source_target_id", "evidence_id", "parent_id", "offset", "limit", "token_budget", "cursor" } },
	{ "core", "inspect_analysis_view", "Read retained evidence without reanalysis. Use findings for classified source paths, page for .instructions.value.ops or lines for .pseudocode.value.code. Join item_chunk at the same offset until item_complete before parsing that one row.",
		MCP_SERVICE, OBSERVE, out_view, { "!evidence_id", "view", "path", "fields", "limit", "cursor", "token_budget" } },
	{ "evidence", "search_pseudocode", "Search literal UTF-8 text (1-128 bytes) in retained decompilations only; never runs a provider.",
		MCP_SERVICE, OBSERVE, out_code_search, { "!pattern", "target_id", "evidence_id", "limit", "cursor", "token_budget" } },
	{ "evidence", "get_evidence_bundle", "Read records and findings in ID order. Set token_budget to stream the entire bundle: concatenate json_chunk until delivery.complete, then parse once.",
		MCP_SERVICE, OBSERVE, out_bundle, { "!evidence_ids", "token_budget", "cursor" } },
	{ "evidence", "compare_evidence", "Compare stored results or selected paths. subject.sources preserves up to 16 distinct target/revision pairs. Use path=.result for positional read_bytes differences or .result[N] for one byte with both file offsets. Whole records can also compare same-revision DWARF/PDB declarations or independent Rizin/LLVM decodings at unique shared addresses.",
		MCP_SERVICE, RECORD, out_comparison, { "!left", "!right", "path" } },
	{ "core", "open_target", "Open one local file read-only. Returns session, SHA-256 and image/analysis bases.", MCP_SESSION, UPDATE, out_active, { "!path", "sha256", "analysis_profile", "raw", "slot" } },
	{ "core", "close_target", "Release the current session.", MCP_SESSION, UPDATE, out_state, { "slot" } },
	{ "core", "target_session", "Get the active target identity and analysis_id.", MCP_SESSION, OBSERVE, out_state, { "slot" } },
	{ "core", "binary_overview", "Verified file size and active analysis settings, separate from loader metadata. Check result.status and omitted fields; raw targets have no binary header.", MCP_SESSION, RECORD, out_overview, { SESSION } },
	{ "core", "query_inventory", "Page functions, imports, exports, strings or sections. Follow next_offset even when fewer than limit rows fit.", MCP_SESSION, RECORD, out_mapped, INVENTORY },
	{ "functions", "procedure_references", "Page indexed incoming references to an exact procedure or analysis address after analysis. Follow normalized_result.next within this revision.", MCP_SESSION, RECORD, out_references, PROC },
	{ "graph", "resolve_thunks", "Follow direct jump and call-return forwarding chains to imports or functions.",
		MCP_SESSION, RECORD, out_thunk, { SESSION, "function", "handle", "max_depth" }, { "function", "handle" } },
	{ "graph", "trace_callers", "Traverse incoming indexed calls with bounded breadth-first search.",
		MCP_SESSION, RECORD, out_trace, { TRACE }, { "function", "handle" } },
	{ "graph", "trace_callees", "Traverse outgoing indexed calls with bounded breadth-first search.",
		MCP_SESSION, RECORD, out_trace, { TRACE }, { "function", "handle" } },
	{ "graph", "find_call_paths", "Shortest call paths from a live analysis or retained evidence_ids of one revision. Use hex addresses or retained names.",
		MCP_SESSION, RECORD, out_paths, { "analysis_id", "function", "handle", "max_depth", "max_nodes", "max_edges", "max_index_steps", "!destination", "max_paths", "evidence_ids" }, { "function", "handle" } },
	{ "inventory", "query_cpp_classes", "Inspect symbol-guided Itanium C++ RTTI, direct bases, vtable groups and slots in linked ELF or Mach-O. Optional exact demangled class name. Follow next_offset even on short pages.",
		MCP_NATIVE, RECORD, out_static_page, { SESSION, "class", "cpp_kind", "offset", "limit" } },
	{ "inventory", "query_objc_methods", "Page Objective-C method lists in the active Mach-O image by exact class, selector and dispatch. Optional pattern matches a case-insensitive literal substring of class or selector. Resolve static implementations without relying on symbols. Follow next_offset even on short pages.",
		MCP_SESSION, RECORD, out_static_page, { SESSION, "class", "selector", "dispatch", "pattern", "offset", "limit" } },
	{ "inventory", "query_language_symbols", "Inspect Rust, Swift, C++ and Objective-C symbol candidates in the active image. Match a case-sensitive substring of the loader or decoded spelling. For large images set scan_start=0 and follow next_scan_start after paging each window. Follow next_offset even on short pages.",
		MCP_SESSION, RECORD, out_static_page, { SESSION, "symbol_language", "pattern", "scan_start", "scan_count", "offset", "limit" } },
	{ "inventory", "analysis_coverage", "Measure file-backed executable coverage and page uncovered analysis ranges (default 100). Follow next on the same live revision.",
		MCP_SESSION, RECORD, out_coverage, { SESSION, "offset", "limit" } },
	{ "graph", "call_graph", "Separate indexed calls, jumps and data references; follow static forwarding paths without replacing operands.", MCP_SESSION, RECORD, out_graph, FUNC },
	{ "graph", "resolve_call_targets", "Inspect call operands.", MCP_SESSION, RECORD, out_calls, FUNC },
	{ "flow", "dataflow", "Register and may-alias memory dependencies.", MCP_SESSION, RECORD, out_flow, FUNC },
	{ "flow", "get_function_ir", "Instruction RzIL and block SSA.", MCP_SESSION, RECORD, out_flow, FUNC },
	{ "flow", "get_def_use", "Definition-use edges for a register or memory.", MCP_SESSION, RECORD, out_flow,
		{ SESSION, "function", "handle", "!variable" }, { "function", "handle" } },
	{ "flow", "trace_value", "Trace one input variable at an instruction to its sources.", MCP_SESSION, RECORD, out_flow,
		{ SESSION, "function", "handle", "!address", "!variable", "max_nodes" }, { "function", "handle" } },
	{ "flow", "backward_slice", "Transitive data inputs of an instruction.", MCP_SESSION, RECORD, out_flow,
		{ SESSION, "function", "handle", "!address", "max_nodes" }, { "function", "handle" } },
	{ "flow", "inspect_call_arguments", "DWARF call-site arguments, ABI slots, stack sources, callee reads and return uses.",
		MCP_SESSION, RECORD, out_arguments, { SESSION, "function", "handle", "!address" }, { "function", "handle" } },
	{ "flow", "forward_slice", "Transitive data consumers of an instruction.", MCP_SESSION, RECORD, out_flow,
		{ SESSION, "function", "handle", "!address", "max_nodes" }, { "function", "handle" } },
	{ "core", "run_analysis", "Run fast, standard or deep analysis, or focused with focus_address to index one mapped function without a global scan.", MCP_SESSION, UPDATE, out_active, { SESSION, "profile", "focus_address" } },
	{ "inventory", "analysis_status", "Inspect analysis profile, per-index availability and counts, and coverage status.", MCP_SESSION, RECORD, out_status, { SESSION } },
	{ "comparison", "compare_targets", "Compare active file bytes with an absolute right path. Page differing ranges by ordinal; pass right_sha256 as sha256 for subsequent pages.", MCP_SESSION, RECORD, out_target_diff, { SESSION, "!right", "sha256", "offset", "limit" } },
	{ "comparison", "compare_functions", "Compare two analyzed functions by bytes, masked operands, operation types and CFG, with independent disassembly views.", MCP_SESSION, RECORD, out_function_diff, { SESSION, "!left", "!right" } },
	{ "inventory", "detect_capabilities", "Classify import names heuristically. Matches are not proof of runtime behavior.", MCP_SESSION, RECORD, out_heuristic, { SESSION } },
	{ "functions", "rename_symbol", "Rename a function in this session only.", MCP_SESSION, UPDATE, out_active, { SESSION, "function", "handle", "!name", "origin" }, { "function", "handle" } },
	{ "functions", "annotate_function", "Add a session-only function comment.", MCP_SESSION, UPDATE, out_active, { SESSION, "function", "handle", "!comment", "origin" }, { "function", "handle" } },
	{ "types", "inspect_native_data_type", "Inspect an exact named type and field layout.", MCP_SESSION, RECORD, out_definition, { SESSION, "!type" } },
	{ "types", "query_debug_types", "Page DWARF or matching PE/PDB type or function declarations, optionally by exact name.", MCP_SESSION, RECORD, out_declarations, { SESSION, "pdb_path", "pdb_sha256", "declaration_kind", "type", "offset", "limit" } },
	{ "types", "query_debug_lines", "Page source locations and associated functions from the binary or a matching PE/PDB (absolute pdb_path).", MCP_SESSION, RECORD, out_lines, { SESSION, "pdb_path", "pdb_sha256", "offset", "limit" } },
	{ "documents", "inspect_android_app", "Inspect root manifest status on every page and page APK resources, assets, DEX and native members. Follow next_offset.",
		MCP_DOCUMENT, RECORD, out_app, { SESSION, "offset", "limit" } },
	{ "documents", "inspect_electron_app", "Read ASAR package entry without execution. Page native modules with next_offset and direct dependencies with dependency_page.next_offset.",
		MCP_DOCUMENT, RECORD, out_electron, { SESSION, "offset", "limit", "dependency_offset", "dependency_limit" } },
	{ "documents", "query_source_map", "Read flat or indexed Source Map v3 segments and source summaries or inspect a JavaScript bundle's final sourceMappingURL. Filter exact zero-based segment starts; each column requires its line. Follow next_offset. URLs are never fetched.",
		MCP_DOCUMENT, RECORD, out_document_report, { SESSION, "!input_kind", "map_view", "document", "document_id", "generated_line", "generated_column", "source_index", "original_line", "original_column", "offset", "limit" } },
	{ "documents", "query_document_layout", "Inspect native layout, dependencies, esbuild named factories (js_module), WebAssembly section/wasm_type/wasm_function/wasm_export/wasm_element or Intel HEX/S-record firmware. Select rust_source (embedded path hints), go_build/go_function, swift_type/swift_field or dotnet_stream, dotnet_type, dotnet_reference, dotnet_field, dotnet_method for language metadata, or flutter_asset for AssetManifest.json/.bin. Follow next_offset even on short pages.",
		MCP_DOCUMENT, RECORD, out_document_report, { SESSION, "document", "document_id", "category", "go_name", "swift_name", "dotnet_name", "flutter_key", "offset", "limit" } },
	{ "documents", "list_documents", "Page ZIP/APK/ASAR members or the standalone file. Follow next_offset even on short pages.", MCP_DOCUMENT, RECORD, out_documents, { SESSION, "document", PAGE } },
	{ "documents", "query_cross_document_references",
		"Trace DEX pool references, JNI declarations or native dependency candidates across documents. Follow next_offset even on short pages; partial results do not prove uniqueness.",
		MCP_DOCUMENT, RECORD, out_document_report, { SESSION, "document", "document_id", "class", "method", "prototype", "reference_kind", "offset", "limit" }, { "document", "document_id" } },
	{ "documents", "inspect_dex_class", "Match DEX class substring (* for all), optionally exact method and prototype, or field. Member rows include access_flags and prototype or field_type. Follow next_offset.", MCP_DOCUMENT, RECORD, out_dex, { SESSION, "!class", "document", "document_id", "method", "prototype", "field", PAGE } },
	{ "inventory", "search_binary", "One pattern or 1-32 patterns (1-128 bytes each), paged per keyword. Follow each group's next_offset; byte limits can shorten a page. For UTF-8/UTF-16LE use kind=document; select an archive member or omit document for a standalone file.", MCP_SESSION, RECORD, out_mapped, { SESSION, "!kind", "pattern", "patterns", "document", "document_id", "context", PAGE }, { "pattern", "patterns" } },
	{ "native", "resolve_address", "Resolve coordinates, exact symbol, string, import, functions, references and navigation actions.", MCP_NATIVE, RECORD, out_static_page, { ADDRESS } },
	{ "native", "inspect_address", "Decode one file-backed instruction, optionally with LLVM or both providers.", MCP_NATIVE, RECORD, out_decoded, { ADDRESS, "decoder" } },
	{ "native", "read_bytes", "Read exactly length bytes from a single file-backed map.", MCP_NATIVE, RECORD, out_sequence, { ADDRESS, "!length" } },
	{ "native", "inspect_addresses", "Decode up to 128 addresses in input order, preserving per-item errors.", MCP_NATIVE, RECORD, out_decoded_batch, { SESSION, "!addresses", "space", "decoder" } },
	{ "native", "disassemble_range", "Decode consecutive instructions by count or exclusive end address, at most 256.", MCP_NATIVE, RECORD, out_decoded, { ADDRESS, "count", "end", "decoder" }, { "count", "end" } },
	{ "native", "resolve_jump_table", "Read fixed-width entries; absolute addresses in space, or base + entry * scale when base supplied. Never execute.", MCP_NATIVE, RECORD, out_sequence, { ADDRESS, "!count", "!width", "base", "scale", "signed", "endian" } },
};

typedef struct {
	const char *key;
	RzJsonType type;
	ut64 min, max;
	const char *choices[32];
	const char *help;
} Field;

static const char *raw_keys[] = { "language", "bits", "endian", "base", "compiler", "entry_offsets" };

/** Explicit ABI presets mirror librz/arch/types/cc-{arm,x86}-64.sdb.txt. */
RZ_IPI const RzMcpRawAbi *rz_mcp_raw_abi(const RzJson *raw) {
	static const RzMcpRawAbi arm = { "arm64", "itanium", "x0 arm64(x0,x1,x2,x3,x4,x5,x6,x7,stack)" };
	static const RzMcpRawAbi ms = { "ms", "msvc", "rax ms(rcx,rdx,r8,r9,stack)" };
	static const RzMcpRawAbi sysv = { "amd64", "itanium", "rax amd64(rdi,rsi,rdx,rcx,r8,r9,xmm0,xmm1,xmm2,xmm3,xmm4)" };
	const char *arch = json_string(raw, "language");
	const char *compiler = json_string(raw, "compiler");
	const RzJson *bits = json_get(raw, "bits");
	if (!compiler || !arch || !bits || bits->num.u_value != 64) {
		return NULL;
	}
	if (!strcmp(compiler, "msvc")) {
		return !strcmp(arch, "x86") ? &ms : NULL;
	}
	return !strcmp(arch, "x86") ? &sysv : !strcmp(arch, "arm") ? &arm : NULL;
}

static int compare_entry(const void *a, const void *b) {
	ut64 left = *(const ut64 *)a, right = *(const ut64 *)b;
	return (left > right) - (left < right);
}

/** Normalize validated raw input once for worker setup, profile identity and replay. */
RZ_IPI char *rz_mcp_raw_config(const RzJson *raw, ut64 *offsets) {
	PJ *j = pj_new();
	if (!j) {
		return NULL;
	}
	pj_o(j);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(raw_keys); i++) {
		const RzJson *v = json_get(raw, raw_keys[i]);
		if (!v) {
			continue;
		}
		if (strcmp(raw_keys[i], "entry_offsets")) {
			rz_json_to_pj(v, j, true);
			continue;
		}
		size_t count = 0;
		for (const RzJson *item = v->children.first; item; item = item->next) {
			if (count == MCP_RAW_ENTRY_LIMIT) {
				pj_free(j);
				return NULL;
			}
			offsets[count++] = item->num.u_value;
		}
		qsort(offsets, count, sizeof(ut64), compare_entry);
		pj_ka(j, raw_keys[i]);
		for (size_t k = 0; k < count; k++) {
			pj_n(j, offsets[k]);
		}
		pj_end(j);
	}
	pj_end(j);
	return pj_drain(j);
}

static const Field fields[] = {
	{ "bits", RZ_JSON_INTEGER, 8, 64 },
	{ "cpp_kind", RZ_JSON_STRING, 0, 0, { "type_info", "base", "vtable", "slot" } },
	{ "decoder", RZ_JSON_STRING, 0, 0, { "rizin", "llvm", "compare" }, "Default rizin. llvm requires a configured library. compare preserves both results and follows Rizin boundaries when available." },
	{ "dispatch", RZ_JSON_STRING, 0, 0, { "instance", "class" } },
	{ "scan_start", RZ_JSON_INTEGER, 0, UT32_MAX, { NULL }, "First loader symbol index; enables windowed scanning" },
	{ "scan_count", RZ_JSON_INTEGER, 1, 32768, { NULL }, "Window size before filtering; exhaust next_offset before next_scan_start" },
	{ "symbol_language", RZ_JSON_STRING, 0, 0, { "rust", "swift", "cpp", "objc" } },
	{ "declaration_kind", RZ_JSON_STRING, 0, 0, { "type", "function" }, "Default type; function includes declared parameters and locals" },
	{ "pdb_sha256", RZ_JSON_STRING, 0, 0, { NULL }, "Lowercase digest from the same PDB. Required with pdb_path for nonzero offset." },
	{ "pdb_path", RZ_JSON_STRING, 0, 0, { NULL }, "Absolute local path to an MSF 7 PDB matching the PE GUID and age (max 32 MiB)" },
	{ "input_kind", RZ_JSON_STRING, 0, 0, { "bundle", "map" } },
	{ "map_view", RZ_JSON_STRING, 0, 0, { "segments", "sources" }, "Default segments. sources lists source identities and generated extents without source text." },
	{ "generated_line", RZ_JSON_INTEGER, 0, UT32_MAX },
	{ "generated_column", RZ_JSON_INTEGER, 0, UT32_MAX },
	{ "original_column", RZ_JSON_INTEGER, 0, UT32_MAX },
	{ "source_index", RZ_JSON_INTEGER, 0, UT32_MAX },
	{ "original_line", RZ_JSON_INTEGER, 0, UT32_MAX },
	{ "flutter_key", RZ_JSON_STRING, 0, 0, { NULL }, "Exact logical asset key, with category=flutter_asset" },
	{ "dotnet_name", RZ_JSON_STRING, 0, 0, { NULL }, "Exact TypeDef or TypeRef short name; for members match their declaring type" },
	{ "swift_name", RZ_JSON_STRING, 0, 0, { NULL }, "Exact Swift nominal type name (1-1024 bytes), with swift_type or swift_field" },
	{ "go_name", RZ_JSON_STRING, 0, 0, { NULL }, "Case-sensitive function name substring (1-128 bytes); implies category=go_function" },
	{ "category", RZ_JSON_STRING, 0, 0, { "slice", "command", "segment", "section", "dependency",
		"resource", "debug", "note", "relocation", "version", "record", "go_build", "go_function", "swift_type", "swift_field",
		"dotnet_stream", "dotnet_type", "dotnet_reference", "dotnet_field", "dotnet_method", "flutter_asset", "wasm_type", "wasm_function", "wasm_export", "wasm_element", "js_module", "rust_source" } },
	{ "reference_kind", RZ_JSON_STRING, 0, 0, { "method", "field", "type", "string", "jni", "dependency" } },
	{ "left_address", RZ_JSON_INTEGER, 0, ST64_MAX },
	{ "right_address", RZ_JSON_INTEGER, 0, ST64_MAX },
	{ "left_checkpoint", RZ_JSON_INTEGER, 1, ST64_MAX },
	{ "right_checkpoint", RZ_JSON_INTEGER, 1, ST64_MAX },
	{ "checkpoint_id", RZ_JSON_INTEGER, 1, ST64_MAX },
	{ "questions", RZ_JSON_ARRAY, 1, 64 },
	{ "origin", RZ_JSON_STRING, 0, 0, { "human", "ai" } },
	{ "names", RZ_JSON_ARRAY, 1, 128 },
	{ "families", RZ_JSON_ARRAY, 1, 32 },
	{ "load", RZ_JSON_BOOLEAN },
	{ "slot", RZ_JSON_INTEGER, 0, MCP_SLOT_COUNT - 1, { NULL }, "Isolated worker slot; default 0" },
	{ "max_depth", RZ_JSON_INTEGER, 1, 32 },
	{ "max_nodes", RZ_JSON_INTEGER, 1, 2048 },
	{ "max_edges", RZ_JSON_INTEGER, 1, 8192 },
	{ "max_paths", RZ_JSON_INTEGER, 1, 128 },
	{ "max_index_steps", RZ_JSON_INTEGER, 1, MCP_INDEX_STEP_LIMIT },
	{ "functions", RZ_JSON_ARRAY, 1, MCP_BATCH_LIMIT },
	{ "include", RZ_JSON_ARRAY, 1, RZ_ARRAY_SIZE(facets) },
	{ "view", RZ_JSON_STRING, 0, 0, { "summary", "complete", "page", "json", "lines", "findings" } },
	{ "source_target_id", RZ_JSON_STRING, 0, 0, { NULL }, "Target digest in a direct record or in any comparison input, including inherited sources" },
	{ "evidence_ids", RZ_JSON_ARRAY, 1, 16 },
	{ "detail", RZ_JSON_STRING, 0, 0, { "auto", "summary", "complete" } },
	{ "token_budget", RZ_JSON_INTEGER, 1024, 1048576 },
	{ "max_result_bytes", RZ_JSON_INTEGER, 1, MCP_EVIDENCE_MAX },
	{ "analysis_profile", RZ_JSON_STRING, 0, 0, { "fast", "standard", "deep" } },
	{ "profile", RZ_JSON_STRING, 0, 0, { "fast", "standard", "deep", "focused" } },
	{ "focus_address", RZ_JSON_STRING, 0, 0, { NULL }, "Hex analysis address, required only for focused analysis" },
	{ "base", RZ_JSON_STRING, 0, 0, { NULL }, "Relative target origin, in the specified space" },
	{ "analysis_id", RZ_JSON_STRING, 0, 0, { NULL }, "Session id from open_target or target_session" },
	{ "variable", RZ_JSON_STRING, 0, 0, { NULL }, "Register name or memory" },
	{ "address", RZ_JSON_STRING, 0, 0, { NULL }, "Hexadecimal address or an address_id issued for this analysis (analysis space only)" },
	{ "space", RZ_JSON_STRING, 0, 0, { "analysis", "va", "rva", "file_offset" }, "Default analysis (Rizin base); va uses the original image base" },
	{ "endian", RZ_JSON_STRING, 0, 0, { "little", "big" }, "Default target byte order" },
	{ "width", RZ_JSON_INTEGER, 1, 8, { NULL }, "Entry size in bytes: 1, 2, 4 or 8" },
	{ "length", RZ_JSON_INTEGER, 1, 1048576 },
	{ "dependency_offset", RZ_JSON_INTEGER, 0, ST64_MAX, { NULL }, "First direct dependency ordinal, independent of native modules" },
	{ "dependency_limit", RZ_JSON_INTEGER, 1, 500, { NULL }, "Maximum direct dependencies on this page (default 20)" },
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
	{ "entry_offsets", RZ_JSON_ARRAY, 1, MCP_RAW_ENTRY_LIMIT, { NULL }, "Distinct file offsets to index in ascending order during run_analysis" },
	{ "compiler", RZ_JSON_STRING, 0, 0, { "gcc", "clang", "msvc" }, "Explicit 64-bit little-endian ABI profile: gcc/clang for SysV x86 or AAPCS64 arm; msvc for Windows x86-64" },
};

static const Field *field_for(const Tool *tool, const char *name) {
	static const Field inventory = { "kind", RZ_JSON_STRING, 0, 0,
		{ "functions", "imports", "exports", "strings", "sections" } };
	static const Field search = { "kind", RZ_JSON_STRING, 0, 0,
		{ "functions", "imports", "strings", "document" } };
	if (!strcmp(name, "kind")) {
		return !strcmp(tool->name, "search_binary") ? &search : &inventory;
	}
	static const Field text = { NULL, RZ_JSON_STRING };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fields); i++) {
		if (!strcmp(name, fields[i].key)) {
			return &fields[i];
		}
	}
	return &text;
}

/** Native operations without a decoder must not acquire decoder provenance. */
RZ_IPI const char *rz_mcp_decoder_request(const char *name, const RzJson *args) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tools); i++) {
		const Tool *t = &tools[i];
		if ((t->output == out_decoded || t->output == out_decoded_batch) && !strcmp(t->name, name)) {
			const char *decoder = json_string(args, "decoder");
			return decoder ? decoder : "rizin";
		}
	}
	return NULL;
}

/** Fixed execution defaults shared by input schemas and retained parameter snapshots. */
static void record_default(PJ *j, const Tool *tool, const char *key, const char *dest) {
	if (!strcmp(key, "offset") || !strcmp(key, "dependency_offset")) {
		pj_kn(j, dest, 0);
	} else if (!strcmp(key, "limit") || !strcmp(key, "dependency_limit")) {
		bool large = tool->output == out_coverage || tool->output == out_references ||
			tool->output == out_declarations || tool->output == out_lines;
		pj_kn(j, dest, large ? 100 : 20);
	} else if (!strcmp(key, "max_depth")) {
		pj_kn(j, dest, tool->output == out_thunk ? 8 : 4);
	} else if (!strcmp(key, "max_nodes")) {
		pj_kn(j, dest, tool->output == out_flow ? FLOW_SLICE_DEFAULT : 128);
	} else if (!strcmp(key, "max_edges")) {
		pj_kn(j, dest, 1024);
	} else if (!strcmp(key, "max_index_steps")) {
		pj_kn(j, dest, MCP_INDEX_STEP_LIMIT);
	} else if (!strcmp(key, "max_paths")) {
		pj_kn(j, dest, 16);
	} else if (!strcmp(key, "space")) {
		pj_ks(j, dest, "analysis");
	} else if (!strcmp(key, "decoder")) {
		pj_ks(j, dest, rz_mcp_decoder_request(tool->name, NULL));
	} else if (!strcmp(key, "scale")) {
		pj_kn(j, dest, 1);
	} else if (!strcmp(key, "signed")) {
		pj_kb(j, dest, false);
	} else if (!strcmp(key, "map_view")) {
		pj_ks(j, dest, "segments");
	} else if (!strcmp(key, "declaration_kind")) {
		pj_ks(j, dest, "type");
	} else if (!strcmp(key, "include")) {
		pj_ka(j, dest);
		pj_s(j, "summary");
		pj_end(j);
	}
}

static void property(PJ *j, const Tool *tool, const char *key) {
	const Field *f = field_for(tool, key);
	pj_ko(j, key);
	if (tool->effect == RECORD) {
		record_default(j, tool, key, "default");
	}
	if (f->type == RZ_JSON_INTEGER) {
		pj_ks(j, "type", "integer");
		pj_kn(j, "minimum", f->min);
		pj_kn(j, "maximum", f->max);
	} else if (f->type == RZ_JSON_ARRAY) {
		pj_ks(j, "type", "array");
		pj_kn(j, "minItems", f->min);
		pj_kn(j, "maxItems", f->max);
		bool entries = !strcmp(key, "entry_offsets");
		if (entries) {
			pj_kb(j, "uniqueItems", true);
		}
		pj_ko(j, "items");
		pj_ks(j, "type", entries ? "integer" : "string");
		if (entries) {
			pj_kn(j, "minimum", 0);
			pj_kn(j, "maximum", ST64_MAX);
		}
		if (!strcmp(key, "include")) {
			pj_ka(j, "enum");
			for (size_t i = 0; i < RZ_ARRAY_SIZE(facets); i++) {
				pj_s(j, facets[i]);
			}
			pj_end(j);
		}
		pj_end(j);
	} else {
		pj_ks(j, "type", f->type == RZ_JSON_OBJECT ? "object" : f->type == RZ_JSON_BOOLEAN ? "boolean"
												   : "string");
	}
	if (f->type == RZ_JSON_OBJECT) {
		pj_kb(j, "additionalProperties", false);
		pj_ko(j, "dependentRequired");
		pj_ka(j, "compiler");
		pj_s(j, "language");
		pj_s(j, "bits");
		pj_end(j);
		pj_end(j);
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
	if (!strcmp(key, "pdb_sha256") || !strcmp(key, "source_target_id")) {
		pj_ks(j, "pattern", "^[0-9a-f]{64}$");
	}
	if (!strcmp(key, "width") || !strcmp(key, "bits")) {
		pj_ka(j, "enum");
		for (int w = 1; w <= 8; w *= 2) {
			pj_n(j, !strcmp(key, "bits") ? 8 * w : w);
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

/** The registry is the single source for both sides of the worker boundary. */
RZ_IPI bool rz_mcp_requires_analysis(const char *name) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tools); i++) {
		if (!strcmp(name, tools[i].name)) {
			return tools[i].keys[0] && !strcmp(tools[i].keys[0], SESSION);
		}
	}
	return false;
}

/** Only analysis operations produce immutable records. */
RZ_IPI bool rz_mcp_retained(const char *name) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tools); i++) {
		const Tool *t = &tools[i];
		if (!strcmp(t->name, name)) {
			return t->effect == RECORD;
		}
	}
	return false;
}

struct rz_mcp_catalog_t {
	bool visible[RZ_ARRAY_SIZE(tools)];
	bool full;
};

RZ_IPI RzMcpCatalog *rz_mcp_catalog_new(void) {
	RzMcpCatalog *catalog = RZ_NEW0(RzMcpCatalog);
	if (!catalog) {
		return NULL;
	}
	const char *profile = getenv("RZ_MCP_CATALOG");
	catalog->full = profile && !strcmp(profile, "full");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tools); i++) {
		catalog->visible[i] = catalog->full || !strcmp(tools[i].family, "core");
	}
	return catalog;
}

static bool in_array(const RzJson *values, const char *text) {
	for (const RzJson *v = values ? values->children.first : NULL; v; v = v->next) {
		if (!strcmp(v->str_value, text)) {
			return true;
		}
	}
	return false;
}

/** Use registry order, not caller order. Only facet selection is a set, never a batch. */
RZ_IPI bool rz_mcp_record_parameters(PJ *j, const char *name, const RzJson *args, const RzJson *subject) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tools); i++) {
		const Tool *t = &tools[i];
		if (t->effect != RECORD || strcmp(name, t->name)) {
			continue;
		}
		pj_ko(j, "parameters");
		for (size_t k = 0; t->keys[k]; k++) {
			const char *key = t->keys[k];
			key += *key == '!';
			const RzJson *arg = json_get(args, key);
			if (arg && !strcmp(key, "include")) {
				pj_ka(j, key);
				for (size_t n = 0; n < RZ_ARRAY_SIZE(facets); n++) {
					if (in_array(arg, facets[n])) {
						pj_s(j, facets[n]);
					}
				}
				pj_end(j);
			} else if (arg) {
				rz_json_to_pj(arg, j, true);
			} else if (!strcmp(key, "endian")) {
				const RzJson *big = json_get(json_get(subject, "analysis_config"), "big_endian");
				if (!big || big->type != RZ_JSON_BOOLEAN) {
					return false;
				}
				pj_ks(j, key, big->num.u_value ? "big" : "little");
			} else if (!strcmp(key, "context")) {
				const char *kind = json_string(args, "kind");
				if (kind && !strcmp(kind, "document")) {
					pj_kn(j, key, 0);
				}
			} else {
				record_default(j, t, key, key);
			}
		}
		pj_end(j);
		return pj_string(j) != NULL;
	}
	return false;
}

static bool known_selectors(const RzJson *values, bool family) {
	for (const RzJson *v = values ? values->children.first : NULL; v; v = v->next) {
		bool found = false;
		for (size_t i = 0; i < RZ_ARRAY_SIZE(tools); i++) {
			const char *value = family ? tools[i].family : tools[i].name;
			if (!strcmp(v->str_value, value)) {
				found = true;
				break;
			}
		}
		if (!found) {
			return false;
		}
	}
	return true;
}

/** Load a validated union of names and families, optionally restricted by a search. */
RZ_IPI bool rz_mcp_discover(RzMcpCatalog *catalog, PJ *j, const RzJson *args, bool *changed) {
	const RzJson *names = json_get(args, "names");
	const RzJson *families = json_get(args, "families");
	const char *query = json_string(args, "query");
	const RzJson *load = json_get(args, "load");
	*changed = false;
	if (!known_selectors(names, false) || !known_selectors(families, true)) {
		return false;
	}
	pj_o(j);
	pj_ka(j, "matches");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tools); i++) {
		const Tool *t = &tools[i];
		if ((names || families) && !in_array(names, t->name) && !in_array(families, t->family)) {
			continue;
		}
		if (query && *query && !rz_str_casestr(t->name, query) &&
			!rz_str_casestr(t->family, query) && !rz_str_casestr(t->description, query)) {
			continue;
		}
		if (load && load->num.u_value && !catalog->visible[i]) {
			catalog->visible[i] = true;
			*changed = true;
		}
		pj_o(j);
		pj_ks(j, "name", t->name);
		pj_ks(j, "family", t->family);
		pj_kb(j, "retained", t->effect == RECORD);
		pj_ks(j, "description", t->description);
		pj_kb(j, "loaded", catalog->visible[i]);
		pj_end(j);
	}
	pj_end(j);
	pj_kb(j, "changed", *changed);
	pj_end(j);
	return true;
}

static const char *schema_type(RzJsonType type) {
	switch (type) {
	case RZ_JSON_INTEGER: return "integer";
	case RZ_JSON_BOOLEAN: return "boolean";
	case RZ_JSON_ARRAY: return "array";
	case RZ_JSON_OBJECT: return "object";
	case RZ_JSON_STRING: return "string";
	default: return "null";
	}
}

static bool valid_fields(const OutputField *fields, const RzJson *payload) {
	for (const OutputField *f = fields; f->key; f++) {
		const RzJson *value = json_get(payload, f->key);
		if (!value || value->type != f->type) {
			return false;
		}
	}
	return true;
}

/** Check canonical offsets and their resolved addresses before committing a raw open. */
static bool valid_open_config(const RzJson *config, const RzJson *request) {
	const RzJson *raw = json_get(config, "raw");
	const RzJson *entries = json_get(config, "entry_addresses");
	if (!request) {
		return !raw && !entries;
	}
	static const OutputField fields[] = {
		{ "raw", RZ_JSON_OBJECT },
		{ "entry_addresses", RZ_JSON_ARRAY },
		{ "skip_leading_nops", RZ_JSON_BOOLEAN },
		{ "architecture", RZ_JSON_STRING },
		{ "bits", RZ_JSON_INTEGER },
		{ "big_endian", RZ_JSON_BOOLEAN },
		{ "base", RZ_JSON_INTEGER },
		{ "loader", RZ_JSON_STRING },
		{ NULL }
	};
	if (!valid_fields(fields, config) || strcmp(json_string(config, "loader"), "any")) {
		return false;
	}
	const RzJson *base = json_get(request, "base");
	const RzJson *bits = json_get(request, "bits");
	const char *arch = json_string(request, "language");
	const char *endian = json_string(request, "endian");
	bool big = json_get(config, "big_endian")->num.u_value;
	ut64 address = base ? base->num.u_value : 0;
	if (json_get(config, "base")->num.u_value != address ||
		(arch && strcmp(arch, json_string(config, "architecture"))) ||
		(bits && bits->num.u_value != json_get(config, "bits")->num.u_value) ||
		(endian && big != !strcmp(endian, "big"))) {
		return false;
	}
	if (json_get(request, "compiler")) {
		const RzMcpRawAbi *abi = rz_mcp_raw_abi(request);
		const char *cc = json_string(config, "calling_convention");
		const char *cpp = json_string(config, "cpp_abi");
		if (big || !abi || !cc || !cpp || strcmp(cc, abi->cc) || strcmp(cpp, abi->cpp)) {
			return false;
		}
	}
	const RzJson *list = json_get(request, "entry_offsets");
	if ((list && json_get(config, "skip_leading_nops")->num.u_value) ||
		entries->children.count != (list ? list->children.count : 0)) {
		return false;
	}
	ut64 offsets[MCP_RAW_ENTRY_LIMIT];
	char *text = rz_mcp_raw_config(request, offsets);
	RzJson *expected = text ? rz_json_parse(text) : NULL;
	bool valid = expected && rz_json_eq(expected, raw);
	rz_json_free(expected);
	free(text);
	size_t index = 0;
	for (const RzJson *item = entries->children.first; valid && item; item = item->next) {
		valid = item->type == RZ_JSON_INTEGER && item->num.u_value == address + offsets[index++];
	}
	return valid;
}

/** Bind a session update to the worker that supplied it, not just to a valid frame header. */
RZ_IPI bool rz_mcp_valid_state(const char *name, const RzJson *payload, const RzJson *args, unsigned worker_pid) {
	if (!strcmp(name, "capability_status")) {
		return valid_fields(out_capabilities, payload);
	}
	if (!valid_fields(out_state, payload) || strcmp(json_string(payload, "provider"), "rizin") ||
		json_get(payload, "source_bytes_modified")->num.u_value) {
		return false;
	}
	if (!json_get(payload, "active")->num.u_value) {
		return (!strcmp(name, "close_target") || !strcmp(name, "target_session")) &&
			!json_get(payload, "session_id") && !json_get(payload, "analysis_id");
	}
	if (!strcmp(name, "close_target") || !valid_fields(out_active, payload) || json_get(payload, "target_size")->num.u_value > MCP_TARGET_MAX) {
		return false;
	}
	if (!strcmp(name, "open_target") && !valid_open_config(json_get(payload, "analysis_config"), json_get(args, "raw"))) {
		return false;
	}
	const char *session = json_string(payload, "session_id");
	const char *digest = json_string(payload, "sha256");
	char prefix[32], expected[128];
	snprintf(prefix, sizeof(prefix), "rz:%u:", worker_pid);
	int length = snprintf(expected, sizeof(expected), "%s:%" PFMT64u, session, json_get(payload, "revision")->num.u_value);
	return length > 0 && (size_t)length < sizeof(expected) && !strncmp(session, prefix, strlen(prefix)) &&
		!strcmp(expected, json_string(payload, "analysis_id")) && digest && strlen(digest) == 64 &&
		strspn(digest, "0123456789abcdef") == 64 && !strcmp(digest, json_string(payload, "target_id"));
}

/** An empty page is not evidence that a truncated traversal found nothing. */
static bool valid_graph_status(const RzJson *payload, bool matched, bool incomplete) {
	bool partial = json_get(payload, "partial")->num.u_value;
	return !((incomplete || json_get(payload, "truncated")->num.u_value) && !partial) &&
		!strcmp(json_string(payload, "status"), partial ? "partial" : matched ? "ok"
										      : "no_match");
}

static bool valid_trace_edge(const RzJson *edge) {
	static const OutputField fields[] = {
		{ "caller", RZ_JSON_INTEGER },
		{ "callee", RZ_JSON_INTEGER },
		{ "site", RZ_JSON_INTEGER },
		{ "target", RZ_JSON_INTEGER },
		{ "source", RZ_JSON_STRING },
		{ "confidence", RZ_JSON_STRING },
		{ NULL }
	};
	return valid_fields(fields, edge) && !strcmp(json_string(edge, "confidence"), "derived") &&
		json_get(edge, "caller")->num.dbl_value >= 0 && json_get(edge, "callee")->num.dbl_value >= 0 &&
		json_get(edge, "site")->num.dbl_value >= 0 && json_get(edge, "target")->num.dbl_value >= 0;
}

static bool valid_trace(const RzJson *payload, bool paths) {
	const RzJson *nodes = json_get(payload, "nodes");
	const RzJson *edges = json_get(payload, "edges");
	const RzJson *first = json_get(nodes->children.first, "address");
	if (!first || first->type != RZ_JSON_INTEGER || first->num.u_value != json_get(payload, "root")->num.u_value ||
		nodes->children.count > 2048 || edges->children.count > 8192) {
		return false;
	}
	for (const RzJson *node = nodes->children.first; node; node = node->next) {
		const RzJson *address = json_get(node, "address");
		const RzJson *depth = json_get(node, "depth");
		if (!address || address->type != RZ_JSON_INTEGER || !depth || depth->type != RZ_JSON_INTEGER ||
			depth->num.u_value > 32 || (node == nodes->children.first) != (depth->num.u_value == 0)) {
			return false;
		}
	}
	for (const RzJson *edge = edges->children.first; edge; edge = edge->next) {
		if (!valid_trace_edge(edge)) {
			return false;
		}
	}
	bool matched = edges->children.count != 0;
	if (paths) {
		const RzJson *list = json_get(payload, "paths");
		matched = json_get(payload, "found")->num.u_value;
		if (matched != (list->children.count != 0) || list->children.count > 128) {
			return false;
		}
		for (const RzJson *path = list->children.first; path; path = path->next) {
			ut64 address = first->num.u_value;
			if (path->type != RZ_JSON_ARRAY || path->children.count > 32) {
				return false;
			}
			for (const RzJson *edge = path->children.first; edge; edge = edge->next) {
				const RzJson *caller = json_get(edge, "caller");
				const RzJson *callee = json_get(edge, "callee");
				if (!valid_trace_edge(edge) || caller->num.u_value != address) {
					return false;
				}
				address = callee->num.u_value;
			}
			if (address != json_get(payload, "destination")->num.u_value) {
				return false;
			}
		}
	}
	return valid_graph_status(payload, matched, json_get(payload, "unresolved_refs")->num.u_value != 0);
}

/** Require exactly the selected facets, plus summary and any automatic disassembly fallback. */
RZ_IPI bool rz_mcp_valid_function(const RzJson *row, const RzJson *args, const RzMcpSlot *slot) {
	if (!rz_mcp_function_identity(row, args, slot) || (json_get(row, "comment") && !json_string(row, "comment"))) {
		return false;
	}
	const RzJson *include = json_get(args, "include");
	const char *status = json_string(json_get(row, "pseudocode"), "status");
	bool fallback = status && strcmp(status, "ok");
	bool partial = false;
	size_t count = 4 + !!json_get(row, "comment");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(facets); i++) {
		const char *key = facets[i];
		if (!i || in_array(include, key) || (fallback && (!strcmp(key, "instructions") || !strcmp(key, "cfg")))) {
			if (!rz_mcp_valid_function_facet(row, key, slot, args, &partial)) {
				return false;
			}
			count++;
		} else if (json_get(row, key)) {
			return false;
		}
	}
	return count == row->children.count && json_get(row, "partial")->num.u_value == partial;
}

/** Check the provider payload before allocating an evidence ID or exposing a continuation. */
RZ_IPI bool rz_mcp_valid_record(const char *name, const RzJson *payload) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tools); i++) {
		const Tool *t = &tools[i];
		if (t->effect == RECORD && !strcmp(name, t->name)) {
			if (!valid_fields(!strcmp(name, "read_bytes") ? out_byte_frame : t->output, payload)) {
				return false;
			}
			if (t->output == out_trace || t->output == out_paths) {
				return valid_trace(payload, t->output == out_paths);
			}
			if (t->output == out_graph || t->output == out_calls) {
				return rz_mcp_valid_call_edges(payload, t->output == out_graph);
			}
			if (t->output == out_function_diff) {
				return rz_mcp_valid_live_pair(payload);
			}
			if (t->output == out_status || t->output == out_heuristic) {
				return rz_mcp_valid_inventory_report(payload, t->output == out_heuristic);
			}
			if (!strcmp(name, "read_bytes") && json_get(payload, "result")) {
				return false;
			}
			return true;
		}
	}
	return false;
}

static void shape(PJ *j, const OutputField *fields) {
	pj_ks(j, "type", "object");
	pj_ka(j, "required");
	for (const OutputField *f = fields; f->key; f++) {
		pj_s(j, f->key);
	}
	pj_end(j);
	pj_ko(j, "properties");
	for (const OutputField *f = fields; f->key; f++) {
		pj_ko(j, f->key);
		pj_ks(j, "type", schema_type(f->type));
		pj_end(j);
	}
	pj_end(j);
}

static void require_variant(PJ *j, const char *key, const char *type, const OutputField *fields) {
	pj_o(j);
	pj_ka(j, "required");
	pj_s(j, key);
	pj_end(j);
	pj_ko(j, "properties");
	pj_ko(j, key);
	if (fields) {
		shape(j, fields);
	} else {
		pj_ks(j, "type", type);
	}
	pj_end(j);
	pj_end(j);
	pj_end(j);
}

/** Keep summaries distinct from complete results and from evidence pages. */
static void output_schema(PJ *j, const Tool *t) {
	pj_ko(j, "outputSchema");
	if (t->effect == RECORD) {
		shape(j, out_record);
		pj_ka(j, "oneOf");
		require_variant(j, "normalized_result", NULL, t->output);
		require_variant(j, "omitted", "array", NULL);
		pj_end(j);
	} else if (t->output == out_migration || t->output == out_bundle) {
		pj_ks(j, "type", "object");
		pj_ka(j, "oneOf");
		pj_o(j);
		shape(j, t->output);
		pj_end(j);
		pj_o(j);
		shape(j, t->output == out_bundle ? out_bundle_page : out_active);
		pj_end(j);
		pj_end(j);
	} else {
		shape(j, t->output);
		if (t->output == out_view || t->output == out_evidence_list) {
			pj_ka(j, "oneOf");
			if (t->output == out_view) {
				require_variant(j, "normalized_result", "object", NULL);
				require_variant(j, "omitted", "array", NULL);
				require_variant(j, "json_chunk", "string", NULL);
			}
			require_variant(j, "items", "array", NULL);
			pj_o(j);
			shape(j, out_item_chunk);
			pj_end(j);
			pj_end(j);
		}
	}
	pj_end(j);
}

RZ_IPI char *rz_mcp_tools(const RzMcpCatalog *catalog) {
	PJ *j = pj_new();
	if (!j) {
		return NULL;
	}
	pj_o(j);
	pj_ka(j, "tools");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tools); i++) {
		const Tool *t = &tools[i];
		if (!catalog->visible[i]) {
			continue;
		}
		pj_o(j);
		pj_ks(j, "name", t->name);
		pj_ks(j, "description", t->description);
		bool changes = t->effect == UPDATE || t->effect == ARCHIVE;
		pj_ko(j, "annotations");
		pj_kb(j, "readOnlyHint", !changes && t->effect != EXTEND);
		pj_kb(j, "destructiveHint", t->effect == UPDATE);
		pj_kb(j, "idempotentHint", !changes);
		pj_kb(j, "openWorldHint", false);
		pj_end(j);
		output_schema(j, t);
		pj_ko(j, "inputSchema");
		pj_ks(j, "type", "object");
		pj_kb(j, "additionalProperties", false);
		pj_ko(j, "properties");
		if (t->effect == RECORD) {
			property(j, t, "detail");
			property(j, t, "token_budget");
			property(j, t, "max_result_bytes");
		}
		for (size_t k = 0; t->keys[k]; k++) {
			const char *key = t->keys[k];
			property(j, t, key + (*key == '!'));
		}
		pj_end(j);
		if (t->output == out_declarations || t->output == out_lines) {
			pj_ko(j, "dependentRequired");
			pj_ka(j, "pdb_sha256");
			pj_s(j, "pdb_path");
			pj_end(j);
			pj_end(j);
		}
		if (!strcmp(t->name, "query_source_map")) {
			pj_ko(j, "dependentRequired");
			pj_ka(j, "generated_column");
			pj_s(j, "generated_line");
			pj_end(j);
			pj_ka(j, "original_column");
			pj_s(j, "original_line");
			pj_end(j);
			pj_end(j);
		}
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
			bool paths = t->output == out_paths;
			for (size_t k = 0; k < (paths ? 3 : 2); k++) {
				pj_o(j);
				pj_ka(j, "required");
				pj_s(j, t->either[k == 2 ? 0 : k]);
				if (paths) {
					pj_s(j, k == 2 ? "evidence_ids" : "analysis_id");
				}
				pj_end(j);
				if (paths) {
					pj_ko(j, "properties");
					pj_kb(j, k == 2 ? "analysis_id" : "evidence_ids", false);
					pj_kb(j, t->either[k == 1 ? 0 : 1], false);
					pj_end(j);
				}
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
		return count == arg->children.count &&
			(!json_get(arg, "compiler") || (json_get(arg, "language") && json_get(arg, "bits")));
	}
	if ((!strcmp(arg->key, "width") || !strcmp(arg->key, "bits")) && (arg->num.u_value & (arg->num.u_value - 1))) {
		return false;
	}
	if (!strcmp(arg->key, "pdb_sha256") || !strcmp(arg->key, "source_target_id")) {
		return strlen(arg->str_value) == 64 && strspn(arg->str_value, "0123456789abcdef") == 64;
	}
	if (f->type == RZ_JSON_INTEGER) {
		return arg->num.u_value >= f->min && arg->num.u_value <= f->max;
	}
	if (f->type == RZ_JSON_ARRAY) {
		if (arg->children.count < f->min || arg->children.count > f->max) {
			return false;
		}
		for (const RzJson *item = arg->children.first; item; item = item->next) {
			if (!strcmp(arg->key, "entry_offsets")) {
				if (item->type != RZ_JSON_INTEGER || item->num.u_value > ST64_MAX) {
					return false;
				}
				for (const RzJson *prev = arg->children.first; prev != item; prev = prev->next) {
					if (prev->num.u_value == item->num.u_value) {
						return false;
					}
				}
				continue;
			}
			if (item->type != RZ_JSON_STRING) {
				return false;
			}
			if (!strcmp(arg->key, "include")) {
				bool known = false;
				for (size_t i = 0; i < RZ_ARRAY_SIZE(facets); i++) {
					known |= !strcmp(item->str_value, facets[i]);
				}
				if (!known) {
					return false;
				}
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
			for (size_t k = 0; t->keys[k]; k++) {
				if (t->keys[k][0] == '!') {
					return MCP_INVALID;
				}
			}
			return t->either[0] ? MCP_INVALID : t->route;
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
		if (t->effect == RECORD) {
			const char *options[] = { "detail", "token_budget", "max_result_bytes" };
			for (size_t k = 0; k < RZ_ARRAY_SIZE(options); k++) {
				const RzJson *arg = json_get(args, options[k]);
				if (arg && !field_valid(t, arg)) {
					return MCP_INVALID;
				}
				found += arg != NULL;
			}
		}
		if (!strcmp(t->name, "query_source_map") &&
			((json_get(args, "generated_column") && !json_get(args, "generated_line")) ||
				(json_get(args, "original_column") && !json_get(args, "original_line")))) {
			return MCP_INVALID;
		}
		if (found != args->children.count || (json_get(args, "pdb_sha256") && !json_get(args, "pdb_path"))) {
			return MCP_INVALID;
		}
		if (t->either[0] && !!json_get(args, t->either[0]) == !!json_get(args, t->either[1])) {
			return MCP_INVALID;
		}
		if (t->output == out_paths) {
			bool retained = json_get(args, "evidence_ids") != NULL;
			if (retained == !!json_get(args, "analysis_id") || (retained && json_get(args, "handle"))) {
				return MCP_INVALID;
			}
			if (retained) {
				return MCP_SERVICE;
			}
		}
		return t->route;
	}
	return MCP_INVALID;
}
