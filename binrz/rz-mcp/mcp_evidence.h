// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#ifndef RZ_MCP_EVIDENCE_H
#define RZ_MCP_EVIDENCE_H

#include "rz-mcp.h"

#define MCP_PARENT_LIMIT 16
#define MCP_SOURCE_LIMIT 16

typedef struct {
	char target[65];
	char analysis_id[128];
	bool left, right;
} RzMcpSource;

typedef struct {
	char id[96];
	char target[65];
	char right_target[65];
	char analysis_id[128];
	char operation[64];
	char parents[MCP_PARENT_LIMIT][96];
	size_t parent_count;
	RzMcpSource *sources;
	size_t source_count;
	ut8 *span;
	size_t span_size;
	size_t span_member; // Ordinal of the public result array.
	size_t span_prefix; // JSON object up to, but excluding, the final result member.
	ut64 span_offset;
	bool partial;
	ut64 published;
	char *metadata;
	size_t metadata_bytes;
	char *data;
	size_t bytes;
} Record;

#define MCP_BUNDLE_BLOCK (64 * 1024)

/** At most one serialized findings block, discarded with its source record. */
typedef struct {
	char evidence_id[96];
	char *array;
	size_t start, next;
} RzMcpBundleCache;

RZ_IPI size_t rz_mcp_json_chunk(PJ *j, const char *data, size_t length, size_t budget);
RZ_IPI const char *rz_mcp_bundle_page(PJ *j, const Record **records, const RzJson *args, RzMcpBundleCache *cache);
RZ_IPI const char *rz_mcp_search_pseudocode(PJ *j, const Record *records, size_t count, const RzJson *args);
RZ_IPI const char *rz_mcp_evidence_paths(PJ *j, const Record **records, size_t count, const RzJson *args);
/** One bounded pass over the claims in a record. Counts include off-page findings. */
typedef struct {
	PJ *out;
	PJ **overflow;
	size_t start, limit, budget;
	size_t total, emitted, used;
	bool full, failed;
} RzMcpFindings;

RZ_IPI void rz_mcp_compare_decoders(PJ *j, const Record *left, const Record *right, const RzJson *a, const RzJson *b);
RZ_IPI void rz_mcp_compare_declarations(PJ *j, const Record *left, const Record *right, const RzJson *a, const RzJson *b);
RZ_IPI void rz_mcp_evidence_sources(PJ *j, const RzMcpSource *sources, size_t count);
RZ_IPI bool rz_mcp_findings(RzMcpFindings *page, const Record *record);
#endif
