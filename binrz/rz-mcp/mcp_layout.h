// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#ifndef RZ_MCP_LAYOUT_H
#define RZ_MCP_LAYOUT_H

#include "mcp_documents.h"
#include <rz_endian.h>

#define MCP_LAYOUT_STEPS 262144
#define MCP_LAYOUT_RESERVE (32 * 1024)
#define MCP_LAYOUT_LINKS 8
#define MCP_LAYOUT_JS_REFS 64

typedef struct {
	PJ *j;
	const RzMcp *mcp;
	const char *category;
	const char *go_name;
	const char *swift_name;
	const char *dotnet_name;
	const char *flutter_key;
	const char *error;
	const char *unsupported;
	ut64 go_bytes, rust_bytes;
	ut64 decoded_bytes;
	const char *offset_space;
	const ut8 *bytes;
	ut64 size;
	ut64 base;
	ut64 start;
	size_t limit, total, emitted, work;
	bool full;
	size_t slice;
	RzVector members;
	RzVector sections;
	bool swift, swift_incomplete;
	bool pe;
} RzMcpLayout;

typedef struct {
	ut64 va, off, size;
	bool types;
} RzMcpSwiftSection;

RZ_IPI bool rz_mcp_swift_section(RzMcpLayout *l, const char *name, ut64 va, ut64 off, ut64 size);
RZ_IPI bool rz_mcp_swift_finish(RzMcpLayout *l, bool be, bool relocatable);

/** The whole document is bounded by MEMBER_MAX, including any nested slice. */
static inline bool layout_range(ut64 end, ut64 off, ut64 len) {
	return off <= end && len <= end - off;
}

RZ_IPI bool rz_mcp_valid_layout_rows(const RzJson *payload, const RzJson *args, const char *analysis_id);
RZ_IPI bool rz_mcp_layout_select(RzMcpLayout *l);
RZ_IPI bool rz_mcp_layout_supports(const char *format, const char *kind);
RZ_IPI bool rz_mcp_layout_row(RzMcpLayout *l, const char *kind, ut64 off, ut64 size);
RZ_IPI bool rz_mcp_layout_dependency(RzMcpLayout *l, ut64 off, ut64 size, const char *name, const char *source);
RZ_IPI const char *rz_mcp_layout_string(const ut8 *p, ut64 size);
RZ_IPI bool rz_mcp_layout_js(RzMcpLayout *l, ut8 *bytes);
RZ_IPI bool rz_mcp_layout_flutter(RzMcpLayout *l, const char *document, ut8 *bytes, bool container);
RZ_IPI void rz_mcp_layout_asset_link(RzMcpLayout *l, const char *name);
RZ_IPI bool rz_mcp_layout_firmware(RzMcpLayout *l, bool ihex);
RZ_IPI bool rz_mcp_layout_language_section(RzMcpLayout *l, const char *name, ut64 off, ut64 size);
RZ_IPI bool rz_mcp_layout_rust(RzMcpLayout *l, const char *name, ut64 off, ut64 size);
RZ_IPI bool rz_mcp_layout_go(RzMcpLayout *l, const char *name, ut64 off, ut64 size);
typedef struct rz_mcp_pe_t RzMcpPe;
RZ_IPI bool rz_mcp_pe_locate(const RzMcpPe *pe, ut32 rva, ut64 size, ut64 *off, ut64 *available);
RZ_IPI bool rz_mcp_layout_dotnet(RzMcpLayout *l, const RzMcpPe *pe, ut64 off, ut32 size);
RZ_IPI bool rz_mcp_layout_pe(RzMcpLayout *l);
RZ_IPI bool rz_mcp_layout_wasm(RzMcpLayout *l);
RZ_IPI bool rz_mcp_layout_elf(RzMcpLayout *l);
RZ_IPI bool rz_mcp_layout_mach(RzMcpLayout *l);
#endif
