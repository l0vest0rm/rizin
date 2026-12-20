#include "rz-mcp.h"

int rz_mcp_worker_main(void) {
 RzMcp mcp = { 0 };
 char line[REQUEST_MAX + 2];
 while (fgets(line, sizeof(line), stdin)) {
  size_t length = strlen(line);
  if (length == REQUEST_MAX + 1 && line[length - 1] != '\n') { rpc_error(NULL, -32600, "Request too large"); break; }
  rz_mcp_handle(&mcp, line);
 }
 if (mcp.core) rz_core_free(mcp.core);
 free(mcp.path);
 cache_clear(&mcp);
 return 0;
}

int main(int argc, char **argv) {
 if (argc > 1 && !strcmp(argv[1], "--worker")) return rz_mcp_worker_main();
#ifndef _WIN32
 return rz_mcp_supervisor_main(argv[0]);
#else
 return rz_mcp_worker_main();
#endif
}
