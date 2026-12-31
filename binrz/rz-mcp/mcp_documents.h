// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_MCP_DOCUMENTS_H
#define RZ_MCP_DOCUMENTS_H

#include "rz-mcp.h"
#include "../../librz/bin/format/dex/dex.h"
#include <zip.h>

#define MEMBER_MAX (64ULL * 1024 * 1024)
#define ENTRY_MAX  100000
#define LABEL_MAX  1024

#define MCP_DOCUMENT_PAGE 500
#define MCP_MAP_BYTES (8 * 1024 * 1024)
#define MCP_MAP_ENTRIES 262144
#define MCP_MAP_COUNT 4096
#define MCP_ASAR_MANIFEST (1024 * 1024)
#define MCP_ASAR_PAGE_BYTES (MCP_DOCUMENT_BYTES / 2)
#define MCP_MANIFEST_BYTES (2 * 1024 * 1024)
#define MCP_DEX_HEADER_SIZE 112
#define MCP_DEX_MATCHES 8
#define MCP_DEX_FILES 32
#define MCP_DEX_STEPS 2000000
#define MCP_DEX_DEFINITIONS 500000
#define MCP_JNI_EXPORTS 16384
#define MCP_JNI_LIBS 32
#define MCP_JNI_RESERVE (320 * 1024)
#define MCP_POOL_SCOPE "DEX pool references and exact declarations, not runtime dispatch"
#define MCP_JNI_SCOPE "JNI naming candidates only; no runtime loading or dynamic registration"
#define MCP_DOCUMENT_BYTES (512 * 1024)
#define MCP_DOCUMENT_RESERVE (24 * 1024)
#define MCP_SEARCH_GROUPS 32

typedef struct {
	const char *pattern;
	size_t width[2];
	size_t total, emitted, wide_begin;
	ut16 terminal;
	ut32 offsets[MCP_DOCUMENT_PAGE];
} RzMcpLiteral;

RZ_IPI size_t rz_mcp_search_limit(size_t limit, size_t count, bool context);
RZ_IPI bool rz_mcp_document_search(RzMcpLiteral *groups, size_t count, const ut8 *bytes, size_t size, ut64 offset, size_t limit);
RZ_IPI size_t rz_mcp_document_index(const char *key, const char *analysis_id);
RZ_IPI void rz_mcp_document_key(char key[192], const RzMcp *mcp, ut64 index);
RZ_IPI RZ_OWN ut8 *rz_mcp_read_member(zip_t *archive, zip_int64_t idx, size_t *size);
RZ_IPI RZ_OWN RzBinDex *rz_mcp_parse_dex(RzMcp *mcp, const ut8 *bytes, size_t size);
RZ_IPI bool rz_mcp_valid_dex_opcode(const RzJson *row, ut64 available);
RZ_IPI bool rz_mcp_valid_jni_name(const RzJson *row, const RzJson *candidate);
RZ_IPI bool rz_mcp_dex_refs(PJ *j, RzMcp *mcp, const RzJson *args, zip_t *archive,
	zip_int64_t source, const ut8 *bytes, size_t size, const char **error);

RZ_IPI const char *rz_mcp_android_role(const char *name);
RZ_IPI bool rz_mcp_android(PJ *j, RzMcp *mcp, zip_t *archive, ut64 offset, size_t limit);
RZ_IPI bool rz_mcp_jni(PJ *j, RzMcp *mcp, const RzJson *args, zip_t *archive,
	ut64 source, RzBinDex *dex, size_t size);
typedef struct {
	char *name;
	size_t index;
	size_t parent;
	ut64 offset;
	ut64 size;
	const char *kind;
} RzMcpAsarEntry;

typedef struct {
	RzVector entries;
	RzVector sorted;
	FILE *file;
	ut64 size;
	ut64 base;
	size_t path_bytes;
} RzMcpAsar;

RZ_IPI const char *rz_mcp_document_json(const char *text, const char *invalid, const char *budget);
RZ_IPI bool rz_mcp_map_sibling_name(char *sibling, const char *document, const char *url);
RZ_IPI const char *rz_mcp_source_map(PJ *j, const RzJson *args, ut8 *bytes, size_t size,
	ut64 offset, size_t limit, RZ_OUT const char **external);
RZ_IPI const char *rz_mcp_document_layout(PJ *j, RzMcp *mcp, const RzJson *args, zip_t *zip,
	RzMcpAsar *asar, size_t index, const char *document, ut8 *bytes, size_t size, ut64 offset, size_t limit);
RZ_IPI RZ_OWN RzMcpAsar *rz_mcp_asar_open(FILE *file, size_t size);
RZ_IPI void rz_mcp_asar_free(RzMcpAsar *asar);
RZ_IPI RZ_OWN ut8 *rz_mcp_asar_read(RzMcpAsar *asar, const RzMcpAsarEntry *entry, size_t *size);
RZ_IPI bool rz_mcp_asar_entry_matches(const char *main, const char *name);
RZ_IPI bool rz_mcp_electron(PJ *j, RzMcp *mcp, RzMcpAsar *asar, const RzJson *args);

#endif
