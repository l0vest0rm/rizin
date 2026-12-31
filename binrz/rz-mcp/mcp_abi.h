// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_MCP_ABI_H
#define RZ_MCP_ABI_H

#include "rz-mcp.h"

#define MCP_STACK_SLOTS 16
#define MCP_ABI_WINDOW  64

typedef struct {
	const char *const *args;
	const char *const *clobbers;
	size_t slots;
	size_t shadow;
} RzMcpGprAbi;

RZ_IPI const RzMcpGprAbi *rz_mcp_gpr_abi(const char *cc);
RZ_IPI int rz_mcp_dwarf_register(const char *name);

typedef struct {
	RzCore *core;
	ut64 entry, target, return_pc;
	const char *const *args;
	int slots;
} RzMcpCallSite;

typedef struct {
	const RzAnalysisDwarfVariable *params[RZ_ANALYSIS_CC_MAXARG + MCP_STACK_SLOTS];
	const RzAnalysisDwarfFunction *decl;
	bool callback[RZ_ANALYSIS_CC_MAXARG + MCP_STACK_SLOTS];
	int count;
	bool mapped;
} RzMcpSignature;

RZ_IPI void rz_mcp_call_signature(PJ *j, const RzMcpCallSite *call, RzMcpSignature *sig);
RZ_IPI void rz_mcp_classify_slot(PJ *j, RzAnalysis *analysis, const RzMcpSignature *sig, int index, bool read);

#endif
