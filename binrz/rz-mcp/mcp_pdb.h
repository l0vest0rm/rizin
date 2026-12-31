// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#ifndef RZ_MCP_PDB_H
#define RZ_MCP_PDB_H

#include "rz-mcp.h"
#include <rz_pdb.h>

RZ_IPI bool rz_mcp_pdb_reference(PJ *j, RzPdbTpiStream *stream, const char *key, ut32 index);

#endif
