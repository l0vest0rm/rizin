/* SPDX-License-Identifier: LGPL-3.0-only */
#ifndef RZ_MCP_H
#define RZ_MCP_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#ifndef _WIN32
#include <fcntl.h>
#endif
#include <sys/stat.h>
#ifndef _WIN32
#include <strings.h>
#include <unistd.h>
#include <signal.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <time.h>
#endif
#ifdef _MSC_VER
#ifndef S_ISREG
#define S_ISREG(mode) (((mode) & _S_IFMT) == _S_IFREG)
#endif
#define strtok_r strtok_s
#endif
#include <rz_core.h>
#include <rz_hash.h>
#include <rz_util/rz_json.h>
#include <rz_util/rz_pj.h>
#include <rz_util/rz_str.h>
#define MCP_TARGET_MAX (512ULL * 1024 * 1024)
#define REQUEST_MAX (1024 * 1024)
#define MCP_EVIDENCE_MAX (32 * 1024 * 1024)
#define RESULT_MAX (16 * 1024 * 1024)
#define MCP_HEADER_SIZE 25
#define MCP_REQUEST_ENTRIES 32768
#define MCP_REPLY_ENTRIES 524288
#define MCP_RAW_ENTRY_LIMIT 32
#define MCP_FOCUS_LIMIT 32
#define MCP_CACHE_LIMIT (2 * 1024 * 1024)
RZ_IPI void rz_mcp_header(char *header, char type, unsigned pid, size_t bytes);
RZ_IPI size_t rz_mcp_frame_payload(const char *header, char type, unsigned pid);
RZ_IPI bool rz_mcp_check_frame(char *frame, size_t size, char type, unsigned pid);
typedef struct {
	const char *cc;
	const char *cpp;
	const char *definition;
} RzMcpRawAbi;
typedef struct {
	RzCore *core;
	int source_fd;
	char *path;
	char sha256[65];
	char profile[32];
	size_t focus_count;
	ut64 focus_entries[MCP_FOCUS_LIMIT];
	char *cache_command;
	char *cache_result;
	size_t cache_bytes;
	size_t cache_hits;
	char *raw;
	size_t entry_count;
	ut64 entries[MCP_RAW_ENTRY_LIMIT];
	const RzMcpRawAbi *raw_abi;
	bool decompiled;
	bool decompile_failed;
	char plugin_sha256[65];
	RzList *history;
	size_t history_bytes;
	unsigned long generation;
	unsigned long revision;
	char requested[32];
	char session_id[96];
	char analysis_id[128];
	ut64 functions[4096];
	size_t function_count;
	ut64 addresses[4096];
	size_t address_count;
} RzMcp;
const RzJson *json_get(const RzJson *o, const char *key);
const char *json_string(const RzJson *o, const char *key);
RZ_IPI bool rz_mcp_inventory_unsupported(RzCore *core, const char *command);
RZ_IPI const char *rz_mcp_inventory_command(const char *kind);
RZ_IPI bool rz_mcp_valid_inventory_report(const RzJson *report, bool classify);
RZ_IPI const char *rz_mcp_inventory_report(PJ *j, RzMcp *mcp, bool classify);
#define MCP_INVENTORY_ROWS 262144
typedef const char *(*RzMcpInventoryVisitor)(void *user, const RzJson *item, size_t index);
RZ_IPI const char *rz_mcp_scan_inventory(RzCore *core, const char *command, RzMcpInventoryVisitor visit, void *user, size_t *count);
RZ_IPI const char *rz_mcp_inventory(PJ *j, RzCore *core, const char *command, const RzJson *args);
RZ_IPI RZ_OWN char *rz_mcp_documents(RZ_NONNULL RZ_BORROW RzMcp *mcp,
	RZ_NONNULL const char *operation, RZ_NONNULL const RzJson *args, RZ_NONNULL RZ_OWN FILE *file,
	RZ_NONNULL RZ_OUT const char **error);
typedef enum {
	MCP_INVALID,
	MCP_SERVICE,
	MCP_SESSION,
	MCP_NATIVE,
	MCP_DOCUMENT
} RzMcpRoute;
#define MCP_SLOT_COUNT 4
#define MCP_WORKER_RSS_MAX (1024 * 1024 * 1024)
#define MCP_POOL_RSS_MAX (2U * MCP_WORKER_RSS_MAX)
#define MCP_RSS_SAMPLE_MS 25
#define MCP_RSS_IDLE_MS 250
#if defined(_WIN32) || defined(__linux__) || defined(__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__)
#define MCP_RSS_SUPPORTED 1
#else
#define MCP_RSS_SUPPORTED 0
#endif
#define MCP_QUEUE_LIMIT 32
#define MCP_BATCH_LIMIT 32
#define MCP_INDEX_STEP_LIMIT 131072
#define MCP_FUNCTION_VAR_LIMIT 4096
#define MCP_DEBUG_PAGE_BYTES (2 * 1024 * 1024)
#define MCP_TYPE_FACET_BYTES (1024 * 1024)
#define MCP_FUNCTION_OP_LIMIT 16384
#define MCP_FUNCTION_BYTE_LIMIT (256 * 1024)
#define MCP_CFG_BLOCK_LIMIT 8192
#define MCP_CFG_EDGE_LIMIT 65536
#define MCP_FORWARD_PATH_LIMIT 256
#define MCP_CALL_EDGE_LIMIT 4096
#define MCP_IMPORT_FACET_BYTES (1024 * 1024)
#define MCP_STRING_FACET_BYTES (1024 * 1024)
#define MCP_FALLBACK_BYTES (64 * 1024)
#define MCP_FALLBACK_OPS 64
#define MCP_PENDING_BYTES (4 * REQUEST_MAX)
typedef struct {
	char *session;
	char target_id[65];
	ut64 target_size, image_base, analysis_base, generation;
	bool mach_o, elf, x86_64;
	char analysis_id[128];
	char executing[64];
	char executing_profile[32];
	char requested_profile[32];
	char committed_profile[32];
	size_t cache_bytes;
	size_t cache_hits;
	size_t queued;
	size_t pending_bytes;
	size_t reply_buffer_bytes;
	size_t reply_buffer_peak_bytes;
	size_t starts;
	size_t failures;
	size_t cleanup_failures;
	size_t rss_limit;
	size_t rss_discards;
	size_t pool_discards;
	size_t rss_failures;
	ut64 rss_bytes;
	ut64 rss_peak;
	bool rss_checked;
	bool busy;
	bool running;
} RzMcpSlot;

#define MCP_PROJECT_BYTES (4 * 1024 * 1024)
#define MCP_HISTORY_BYTES (256 * 1024)

RZ_IPI const char *rz_mcp_project_path(void);
RZ_IPI bool rz_mcp_project_writable(void);
RZ_IPI bool rz_mcp_project_reserved(const char *path);
RZ_IPI const char *rz_mcp_project_store(const char *document, const char *summary, ut64 *key);
RZ_IPI const char *rz_mcp_project_read(ut64 key, char **document);
RZ_IPI const char *rz_mcp_project_list(PJ *j, const RzJson *args, size_t offset, size_t limit);
typedef struct rz_mcp_service_t RzMcpService;
RZ_IPI RzMcpService *rz_mcp_service_new(const char *self);
RZ_IPI void rz_mcp_service_free(RzMcpService *service);
RZ_IPI void rz_mcp_service_reset(RzMcpSlot *slot);
RZ_IPI size_t rz_mcp_service_rss_budget(RzMcpService *service, ut64 measured);
RZ_IPI RzMcpSlot *rz_mcp_service_slot(RzMcpService *service, size_t index);
RZ_IPI bool rz_mcp_service_local(RzMcpService *service, const RzJson *request, size_t *index, char **wire);
typedef struct {
	char *items[MCP_BATCH_LIMIT];
	PJ *fallback; // Open object; only the supervisor knows the interruption cause.
	size_t completed;
	size_t errors;
	size_t bytes;
	size_t entries;
	bool partial;
} RzMcpBatch;

RZ_IPI const char *rz_mcp_service_batch(RzMcpService *service, const RzMcpSlot *slot,
	const RzJson *request, const RzMcpBatch *batch, int interrupted);
RZ_IPI bool rz_mcp_service_accept(RzMcpService *service, RzMcpSlot *slot, const RzJson *request,
	const RzJson *response, unsigned worker_pid);
RZ_IPI bool rz_mcp_requires_analysis(const char *name);
RZ_IPI bool rz_mcp_valid_state(const char *name, const RzJson *payload, const RzJson *args, unsigned worker_pid);
RZ_IPI bool rz_mcp_batch_json(const char *text, size_t *used);
RZ_IPI bool rz_mcp_wire_json(const char *text, size_t limit);
RZ_IPI bool rz_mcp_unique_json(const RzJson *node);
RZ_IPI const char *rz_mcp_bounded_json(const char *text, size_t limit, const char *invalid, const char *budget);
RZ_IPI bool rz_mcp_valid_record(const char *name, const RzJson *payload);
RZ_IPI bool rz_mcp_record_parameters(PJ *j, const char *name, const RzJson *args, const RzJson *subject);
RZ_IPI bool rz_mcp_retained(const char *name);
RZ_IPI void rz_mcp_result(const RzJson *id, const char *json);
RZ_IPI void rz_mcp_deliver(const RzJson *id, const char *text, bool failed);
typedef struct rz_mcp_catalog_t RzMcpCatalog;
RZ_IPI RZ_OWN RzMcpCatalog *rz_mcp_catalog_new(void);
RZ_IPI bool rz_mcp_discover(RzMcpCatalog *catalog, PJ *j, const RzJson *args, bool *changed);
RZ_IPI RZ_OWN char *rz_mcp_tools(const RzMcpCatalog *catalog);
RZ_IPI const RzMcpRawAbi *rz_mcp_raw_abi(const RzJson *raw);
RZ_IPI RZ_OWN char *rz_mcp_raw_config(const RzJson *raw, ut64 *offsets);
RZ_IPI RzMcpRoute rz_mcp_route(const char *name, const RzJson *args);
RZ_IPI RZ_OWN char *rz_mcp_call_edges(RzMcp *mcp, RzAnalysisFunction *f, bool graph,
	RZ_NULLABLE PJ *imports, bool *partial);
typedef struct {
	ut64 slot;
	ut64 target;
	ut64 pointer;
	ut64 file_offset;
	unsigned width;
} RzMcpStaticPointer;

RZ_IPI void rz_mcp_symbol_location(PJ *j, RzMcp *mcp, const RzBinSymbol *symbol);
RZ_IPI bool rz_mcp_image_span(RzMcp *mcp, ut64 size, ut64 va, ut64 *off, ut64 *span);
RZ_IPI const char *rz_mcp_cpp(PJ *j, RzMcp *mcp, const RzJson *args, FILE *file, ut64 size);
RZ_IPI const char *rz_mcp_code_address(RzMcp *mcp, ut64 value, bool image_va, ut64 *target);
typedef struct {
	ut64 target, value, sites[16];
	size_t count;
} RzMcpCallConstant;

typedef struct rz_mcp_flow_t RzMcpFlow;
RZ_IPI RZ_OWN RzMcpFlow *rz_mcp_constant_flow(RzMcp *mcp, RzAnalysisFunction *f);
RZ_IPI void rz_mcp_flow_free(RzMcpFlow *g);
RZ_IPI bool rz_mcp_call_constant(RzMcpFlow *g, ut64 site, RzMcpCallConstant *result);
RZ_IPI void rz_mcp_constant_fields(PJ *j, const RzMcpCallConstant *result);
RZ_IPI ut64 rz_mcp_indirect_target(RzMcp *mcp, const RzAnalysisOp *op);
RZ_IPI const char *rz_mcp_static_pointer(RzMcp *mcp, const RzAnalysisOp *op, RzMcpStaticPointer *out);
RZ_IPI RZ_OWN char *rz_mcp_thunks(RzMcp *mcp, ut64 entry, const RzJson *args);
RZ_IPI const char *rz_mcp_coverage(PJ *j, RzMcp *mcp, const RzJson *args);
RZ_IPI bool rz_mcp_flow_tool(const char *name);
RZ_IPI bool rz_mcp_valid_arguments(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot);
RZ_IPI bool rz_mcp_valid_flow(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, const char *name);
RZ_IPI bool rz_mcp_valid_coverage(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, bool page);
RZ_IPI bool rz_mcp_reference_page(RzAnalysis *analysis, ut64 address, bool incoming,
	ut64 offset, size_t limit, const RzAnalysisXRef **rows, size_t *total);
RZ_IPI void rz_mcp_function_strings(PJ *j, RzCore *core, RzAnalysisFunction *f);
RZ_IPI bool rz_mcp_references(PJ *j, RzAnalysis *analysis, ut64 address, const RzJson *args, bool facet);
RZ_IPI bool rz_mcp_valid_document_page(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, const char *name, size_t bytes);
RZ_IPI bool rz_mcp_valid_symbol_page(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, const char *name, size_t bytes);
RZ_IPI RZ_OWN char *rz_mcp_overview(RzMcp *mcp);
RZ_IPI bool rz_mcp_valid_overview(const RzJson *payload, const RzMcpSlot *slot, size_t bytes);
RZ_IPI const char *rz_mcp_decoder_request(const char *name, const RzJson *args);
RZ_IPI bool rz_mcp_valid_native(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, const char *name);
RZ_IPI bool rz_mcp_valid_address_id(const char *id, const RzMcpSlot *slot);
RZ_IPI bool rz_mcp_valid_location(const RzJson *row, const RzMcpSlot *slot, const char *target_key, size_t fields);
RZ_IPI bool rz_mcp_valid_cpp(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot);
RZ_IPI bool rz_mcp_append_symbol(PJ *page, PJ *row, bool *full);
RZ_IPI bool rz_mcp_valid_search(const RzJson *payload, const RzJson *args, const RzMcpSlot *slot, bool search);
RZ_IPI bool rz_mcp_valid_references(const RzJson *result, const RzJson *args, bool facet);
RZ_IPI RZ_OWN char *rz_mcp_trace(RzAnalysisFunction *root, RZ_NULLABLE RzAnalysisFunction *goal,
	bool reverse, const RzJson *args);
RZ_IPI bool rz_mcp_valid_pseudocode(const RzJson *facet, ut64 entry, bool *partial);
RZ_IPI bool rz_mcp_valid_call_edges(const RzJson *payload, bool graph);
RZ_IPI bool rz_mcp_valid_forwarding(const RzJson *path, size_t limit);
RZ_IPI bool rz_mcp_valid_instructions(const RzJson *value, ut64 address, const char *name, const RzJson *row);
RZ_IPI bool rz_mcp_valid_instruction_facet(const RzJson *row);
typedef struct {
	const RzJson *next;
	size_t index;
} RzMcpImportCursor;
RZ_IPI const RzJson *rz_mcp_next_import(RzMcpImportCursor *cursor);
RZ_IPI bool rz_mcp_valid_function_facet(const RzJson *row, const char *key, const RzMcpSlot *slot, const RzJson *args, bool *partial);
RZ_IPI bool rz_mcp_valid_traversal(const RzJson *payload, const RzJson *args, const char *name);
RZ_IPI bool rz_mcp_valid_index_budget(const RzJson *payload, const RzJson *args);
RZ_IPI bool rz_mcp_valid_function(const RzJson *row, const RzJson *args, const RzMcpSlot *slot);
RZ_IPI bool rz_mcp_function_identity(const RzJson *row, const RzJson *args, const RzMcpSlot *slot);
RZ_IPI bool rz_mcp_valid_navigation(const RzJson *nav, const RzMcpSlot *slot, ut64 address);
RZ_IPI bool rz_mcp_pseudocode(PJ *j, RzAnalysisFunction *f, const RzJson *value);
RZ_IPI bool rz_mcp_type_fits(const RzJson *value, size_t limit);
RZ_IPI RZ_OWN HtUU *rz_mcp_dwarf_variable_index(const RzJson *variables);
RZ_IPI bool rz_mcp_function_types(PJ *j, RzCore *core, RzAnalysisFunction *f);
RZ_IPI bool rz_mcp_valid_live_pair(const RzJson *report);
RZ_IPI bool rz_mcp_live_pair(PJ *j, RzCore *core, RzAnalysisFunction *left, RzAnalysisFunction *right);
RZ_IPI bool rz_mcp_fingerprint(PJ *j, RzCore *core, RzAnalysisFunction *f, size_t *budget);
RZ_IPI bool rz_mcp_valid_target_diff(const RzJson *result, const RzJson *args, const char *target);
RZ_IPI const char *rz_mcp_compare_targets(PJ *j, RzMcp *mcp, FILE *left, const RzJson *args);
RZ_IPI const char *rz_mcp_compare_checkpoints(PJ *j, const RzJson *args);
RZ_IPI void rz_mcp_snapshot_index(PJ *j, RzCore *core);
RZ_IPI RZ_OWN char *rz_mcp_objc_methods(RzMcp *mcp, const RzJson *args, const char **error);
RZ_IPI RZ_OWN char *rz_mcp_language_symbols(RzMcp *mcp, const RzJson *args, const char **error);
RZ_IPI bool rz_mcp_absolute_path(const char *path);
typedef struct {
	const char *status;
	const char *reason;
	bool more;
} RzMcpDebugResult;

RZ_IPI RzMcpDebugResult rz_mcp_pdb_functions(PJ *j, RzMcp *mcp, const RzJson *args, const char *filter, size_t start, size_t limit);
RZ_IPI RzMcpDebugResult rz_mcp_pdb_lines(PJ *j, RzMcp *mcp, const RzJson *args, size_t start, size_t limit);
RZ_IPI RzMcpDebugResult rz_mcp_pdb_types(PJ *j, RzCore *core, const RzJson *args, const char *filter, size_t start, size_t limit);
RZ_IPI bool rz_mcp_debug_append(PJ *page, PJ *row, size_t shown);
RZ_IPI bool rz_mcp_line_owners(PJ *j, RzMcp *mcp, ut64 address, bool mapped);
RZ_IPI bool rz_mcp_valid_debug(const char *name, const RzJson *result, const RzJson *args, bool analyzed);
RZ_IPI RZ_OWN char *rz_mcp_types(RzMcp *mcp, const char *name, const RzJson *args);
RZ_IPI const char *rz_mcp_address(const RzMcp *mcp, const char *text, const char *space, ut64 *value);
RZ_IPI bool rz_mcp_parse_hex(const char *s, ut64 *n);
RZ_IPI RZ_OWN char *rz_mcp_flow(RzMcp *mcp, RzAnalysisFunction *f, const char *name,
	const RzJson *args, bool *failed);
RZ_IPI const char *rz_mcp_import_at(RzCore *core, ut64 addr);
RZ_IPI bool rz_mcp_navigation(PJ *j, RzMcp *mcp, ut64 addr);
RZ_IPI ut64 rz_mcp_map_offset(const RzBinObject *obj, const RzBinMap *map);
RZ_IPI void rz_mcp_bases(PJ *j, RzCore *core);
RZ_IPI const char *rz_mcp_llvm_open(RzCore *core, void **context);
RZ_IPI void rz_mcp_llvm_close(void *context);
RZ_IPI size_t rz_mcp_llvm_decode(void *context, ut8 *bytes, size_t len, ut64 pc, char *text, size_t capacity);
RZ_IPI void rz_mcp_llvm_status(PJ *j, RzCore *core);
RZ_IPI RZ_OWN char *rz_mcp_native(RzMcp *mcp, const char *name, const RzJson *args, FILE *file, bool *failed);
RZ_IPI RZ_OWN char *core_cmd_silent(RzCore *core, const char *command);
void rz_mcp_handle(RzMcp *mcp, char *line);
RZ_IPI const char *rz_mcp_wasm_layout(RzBuffer *buf, ut64 size);
RZ_IPI const char *rz_mcp_check_image(RzBuffer *buf, ut64 size);
RZ_IPI bool rz_mcp_file_sha256(const char *path, char out[65]);
RZ_IPI void rz_mcp_session_fini(RzMcp *mcp);
RZ_IPI void rz_mcp_rpc_data(PJ *j, int code, bool discarded, RZ_NULLABLE const char *evidence);
void rpc_error(const RzJson *id, int code, const char *message);
RZ_IPI int rz_mcp_doctor(const char *self, const char *config);
int rz_mcp_worker_main(void);
int rz_mcp_supervisor_main(const char *self);
#endif
