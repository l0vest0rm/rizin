mcp_sqlite = dependency('sqlite3', version: '>=3.31', required: false)
mcp_project_args = mcp_sqlite.found() ? ['-DRZ_MCP_SQLITE'] : []

mcp_deps = [
    mcp_sqlite,
    rz_util_dep,
    rz_hash_dep,
    rz_config_dep,
    rz_flag_dep,
    rz_core_dep,
    rz_io_dep,
    rz_bin_dep,
    rz_demangler_dep,
    rz_arch_dep,
    rz_il_dep,
    rz_reg_dep,
    rz_type_dep,
    libzip_dep,
] + platform_deps

if host_machine.system() != 'windows' and cc.has_function('posix_spawn_file_actions_addclosefrom_np',
    prefix: '#define _GNU_SOURCE\n#include <spawn.h>')
  mcp_project_args += ['-DRZ_MCP_SPAWN_CLOSEFROM']
endif

mcp_runtime = static_library('rz-mcp-runtime', [
    'mcp_main.c',
    'mcp_tools.c',
    'mcp_coverage.c',
    'mcp_graph.c',
    'mcp_formats.c',
    'mcp_flow.c',
    'mcp_flow_page.c',
    'mcp_abi.c',
    'mcp_abi_page.c',
    'mcp_service.c',
    'mcp_evidence.c',
    'mcp_bundle.c',
    'mcp_evidence_paths.c',
    'mcp_evidence_decoders.c',
    'mcp_function.c',
    'mcp_pseudocode.c',
    'mcp_project.c',
    'mcp_types.c',
    'mcp_pdb.c',
    'mcp_pdb_types.c',
    'mcp_language.c',
    'mcp_objc.c',
    'mcp_cpp.c',
    'mcp_diff.c',
    'mcp_compare.c',
    'mcp_native.c',
    'mcp_native_page.c',
    'mcp_llvm.c',
    'mcp_documents.c',
    'mcp_document_page.c',
    'mcp_search.c',
    'mcp_inventory.c',
    'mcp_overview.c',
    'mcp_sourcemap.c',
    'mcp_layout_js.c',
    'mcp_layout.c',
    'mcp_layout_page.c',
    'mcp_layout_wasm.c',
    'mcp_layout_go.c',
    'mcp_layout_rust.c',
    'mcp_layout_swift.c',
    'mcp_layout_firmware.c',
    'mcp_layout_mach.c',
    'mcp_layout_pe.c',
    'mcp_layout_dotnet.c',
    'mcp_layout_flutter.c',
    'mcp_layout_elf.c',
    'mcp_dex_refs.c',
    'mcp_asar.c',
    'mcp_android.c',
    'mcp_session.c',
    'mcp_supervisor.c',
  ],
  c_args: mcp_project_args,
  include_directories: [platform_inc],
  dependencies: mcp_deps,
  implicit_include_directories: false,
  install: false,
)

rz_mcp_exe = executable('rz-mcp', 'mcp_entry.c',
  include_directories: [platform_inc],
  dependencies: [rz_core_dep, rz_util_dep],
  link_with: mcp_runtime,
  install: true,
  install_rpath: rpath_exe,
  implicit_include_directories: false,
)

if get_option('enable_tests') and not meson.is_cross_build()
  mcp_peer_driver = executable('mcp-supervisor-fixture',
    '../../test/integration/mcp_supervisor_fixture.c',
    include_directories: [platform_inc, include_directories('.')],
    dependencies: [rz_core_dep, rz_util_dep],
    link_with: mcp_runtime,
    install: false,
  )
  test('mcp-pool', py3_exe,
    args: [meson.project_source_root() / 'scripts' / 'verify_mcp_pool.py', rz_mcp_exe, mcp_peer_driver],
    suite: 'mcp',
    timeout: 90,
  )
  if not is_static_libs_only
    mcp_provider_fixture = shared_library('mcp-provider-fixture',
      '../../test/integration/mcp_provider_fixture.c',
      include_directories: [platform_inc],
      dependencies: [rz_core_dep, rz_cons_dep, rz_util_dep, rz_bin_dep, rz_arch_dep, rz_il_dep, rz_type_dep],
      install: false,
    )
    test('mcp-pseudocode', py3_exe,
      args: [meson.project_source_root() / 'scripts' / 'verify_mcp_pseudocode.py', rz_mcp_exe, mcp_provider_fixture],
      suite: 'mcp',
      timeout: 90,
    )
  endif
  test('mcp-contract', py3_exe,
    args: [meson.project_source_root() / 'scripts' / 'verify_mcp_contract.py', rz_mcp_exe] +
      (mcp_sqlite.found() ? ['--sqlite'] : []),
    suite: 'mcp',
    timeout: 90,
  )
  mcp_checks = ['native', 'llvm', 'documents', 'asar', 'graph', 'flow', 'catalog', 'doctor', 'retention', 'delivery', 'progress', 'formats', 'layout', 'sourcemap', 'language']
  if host_machine.system() == 'darwin'
    # These checks also use the native entry point of the system /bin/ls.
    mcp_checks += ['protocol', 'lifecycle', 'evidence']
  endif
  if mcp_sqlite.found()
    mcp_checks += ['project']
  endif
  foreach check : mcp_checks
    suffix = check == 'protocol' ? '' : '_' + check
    test('mcp-' + check, py3_exe,
      args: [meson.project_source_root() / 'scripts' / ('verify_mcp' + suffix + '.py'), rz_mcp_exe] +
        (check == 'formats' ? [rizin_exe] : []),
      suite: 'mcp',
      timeout: 90,
    )
  endforeach
endif
