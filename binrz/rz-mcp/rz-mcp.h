/* SPDX-License-Identifier: LGPL-3.0-only */
#ifndef RZ_MCP_H
#define RZ_MCP_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <errno.h>
#ifndef _WIN32
#include <fcntl.h>
#endif
#include <sys/stat.h>
#ifndef _WIN32
#include <unistd.h>
#include <signal.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <time.h>
#endif
#include <rz_core.h>
#include <rz_hash.h>
#include <rz_util/rz_json.h>
#include <rz_util/rz_pj.h>
#include <rz_util/rz_str.h>
#define REQUEST_MAX (1024 * 1024)
#define RESULT_MAX (16 * 1024 * 1024)
typedef struct {
 RzCore *core; char *path; char sha256[65]; char profile[32];
 char *cache_command; char *cache_result; unsigned long generation;
} RzMcp;
const RzJson *json_get(const RzJson *o, const char *key);
const char *json_string(const RzJson *o, const char *key);
RZ_IPI RZ_OWN char *rz_mcp_documents(RZ_NONNULL RZ_BORROW RzMcp *mcp,
	RZ_NONNULL const char *operation, RZ_NONNULL const RzJson *args, RZ_NONNULL RZ_OWN FILE *file,
	RZ_NONNULL RZ_OUT const char **error);
typedef enum {
	MCP_INVALID,
	MCP_SESSION,
	MCP_NATIVE,
	MCP_DOCUMENT
} RzMcpRoute;
RZ_IPI RZ_OWN char *rz_mcp_tools(void);
RZ_IPI RzMcpRoute rz_mcp_route(const char *name, const RzJson *args);
RZ_IPI void rz_mcp_bases(PJ *j, RzCore *core);
RZ_IPI RZ_OWN char *rz_mcp_native(RzMcp *mcp, const char *name, const RzJson *args, FILE *file, bool *failed);
RZ_IPI RZ_OWN char *core_cmd_silent(RzCore *core, const char *command);
void rz_mcp_handle(RzMcp *mcp, char *line);
void cache_clear(RzMcp *mcp);
void rpc_error(const RzJson *id, int code, const char *message);
int rz_mcp_worker_main(void);
#ifndef _WIN32
int rz_mcp_supervisor_main(const char *self);
#endif
#endif
