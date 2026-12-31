// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only
#ifdef _WIN32
#include <rz_windows.h>
#endif
#include "rz-mcp.h"
#include <rz_util/rz_sys.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <rz_util/rz_utf8.h>
#endif

#include <rz_util/rz_file.h>

/** A launcher may choose argv[0]. Use the running image for worker and build identity. */
static char *running_image(const char *arg0) {
#if defined(_WIN32)
	WCHAR path[32768];
	DWORD n = GetModuleFileNameW(NULL, path, RZ_ARRAY_SIZE(path));
	return n && n < RZ_ARRAY_SIZE(path) ? rz_utf16_to_utf8(path) : NULL;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__DragonFly__)
	return rz_sys_pid_to_path(rz_sys_getpid());
#elif defined(__linux__)
	// The kernel link still points at this executable after an on-disk upgrade.
	return rz_str_dup("/proc/self/exe");
#else
	return rz_mcp_absolute_path(arg0) ? rz_str_dup(arg0) : rz_file_path(arg0);
#endif
}

int main(int argc, char **argv) {
#ifdef _WIN32
	_setmode(_fileno(stdin), _O_BINARY);
	_setmode(_fileno(stdout), _O_BINARY);
#endif
	if (argc > 1 && !strcmp(argv[1], "--worker")) {
		return rz_mcp_worker_main();
	}
	char *self = running_image(argv[0]);
	if (!self) {
		fprintf(stderr, "rz-mcp: cannot identify running executable\n");
		return 1;
	}
	int status;
	if (argc >= 2 && !strcmp(argv[1], "--doctor")) {
#if defined(__linux__)
		char *resolved = rz_sys_pid_to_path(rz_sys_getpid());
		status = argc > 3 ? 1 : rz_mcp_doctor(resolved ? resolved : self, argv[2]);
		free(resolved);
#else
		status = argc > 3 ? 1 : rz_mcp_doctor(self, argv[2]);
#endif
	} else {
		status = rz_mcp_supervisor_main(self);
	}
	free(self);
	return status;
}
