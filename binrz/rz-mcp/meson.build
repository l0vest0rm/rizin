executable('rz-mcp', ['mcp_main.c', 'mcp_session.c', 'mcp_supervisor.c'],
  include_directories: [platform_inc],
  dependencies: [
    rz_util_dep,
    rz_hash_dep,
    rz_config_dep,
    rz_core_dep,
  ],
  install: true,
  install_rpath: rpath_exe,
  implicit_include_directories: false,
)
