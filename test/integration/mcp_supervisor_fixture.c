// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#ifdef _WIN32
#include <rz_windows.h>
#include <fcntl.h>
#include <io.h>
#endif
#include "rz-mcp.h"
#include <rz_util/rz_sys.h>

/** The last two items exactly fill the remaining budget. Escaped punctuation costs nothing. */
static bool batch_boundary(void) {
	size_t limit = MCP_REPLY_ENTRIES - 1024;
	size_t used = limit - 5;
	return rz_mcp_batch_json("{\"x\":\"[,{}]\",\"y\":1}", &used) && used == limit - 3 &&
		!rz_mcp_batch_json("[1,2,3,4]", &used) && used == limit - 3 &&
		!rz_mcp_batch_json("[1,]", &used) && used == limit - 3 &&
		rz_mcp_batch_json("[1,2,3]", &used) && used == limit &&
		!rz_mcp_batch_json("{}", &used) && used == limit;
}

/** Only the test binary injects faults. Keep the real worker and identity for teardown tests. */
static int fixture_worker(void) {
	char *mode = rz_sys_getenv("RZ_MCP_FIXTURE_FAULT");
	if (!mode) {
		return 1;
	}
	bool hang = !strcmp(mode, "hang");
	bool fail = !strcmp(mode, "fail");
	bool truncate = !strcmp(mode, "truncate");
	bool stall = !strcmp(mode, "stall");
	free(mode);
	if (truncate || stall) {
		if (getchar() == EOF) {
			return 1;
		}
		char header[MCP_HEADER_SIZE + 1];
		rz_mcp_header(header, 'R', rz_sys_getpid(), 16);
		printf("%s{", header);
		fflush(stdout);
		if (stall) {
			rz_sys_sleep(5);
		}
		return 0;
	}
	int status = rz_mcp_worker_main();
	if (hang) {
		rz_sys_sleep(5);
	}
	return fail ? 9 : status;
}

/** Exercise the real supervisor against a scripted peer without a production override. */
int main(int argc, char **argv) {
#ifdef _WIN32
	_setmode(_fileno(stdin), _O_BINARY);
	_setmode(_fileno(stdout), _O_BINARY);
#endif
	if (argc == 2 && !strcmp(argv[1], "--worker")) {
		return fixture_worker();
	}
	if (!batch_boundary() || argc != 2 || !rz_mcp_absolute_path(argv[1])) {
		return 1;
	}
	return rz_mcp_supervisor_main(argv[1]);
}
