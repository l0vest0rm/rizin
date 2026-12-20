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
void rz_mcp_handle(RzMcp *mcp, char *line);
void cache_clear(RzMcp *mcp);
void rpc_error(const RzJson *id, int code, const char *message);
int rz_mcp_worker_main(void);
#ifndef _WIN32
int rz_mcp_supervisor_main(const char *self);
#endif
#endif
