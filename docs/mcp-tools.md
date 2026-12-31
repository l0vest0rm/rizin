# rz-mcp 工具契约

由 `scripts/verify_mcp_contract.py <rz-mcp> --write` 从完整目录生成。请修改注册表后重新生成。

每行列出必填参数和可选参数；斜线分隔的参数必须且只能选择一个。等号后标注固定默认值。证据工具另接受 `detail`、`token_budget` 和 `max_result_bytes`。所有证据含查询结论 `outcome`。输出列列出成功时必需的字段；证据工具列出完整交付时 `normalized_result` 内的字段。详细类型和范围以 `tools/list` 为准。

所有工具均为封闭环境。标注依次为只读、破坏性、幂等（是或否）。样本内容不可信。见[会话和交付说明](mcp-rizin.md)。

## comparison

| 工具 | 必填 | 可选 | 成功输出 | 只读 / 破坏性 / 幂等 |
| --- | --- | --- | --- | --- |
| `compare_checkpoints` | `left_checkpoint`, `right_checkpoint` | `offset`, `limit` | `left`, `right`, `items`, `total`, `partial` | 是 / 否 / 是 |
| `compare_functions` | `analysis_id`, `left`, `right` | — | 证据：`target_sha256`, `provider`, `left`, `right`, `comparison`, `fingerprints`, `partial`, `limitations` | 是 / 否 / 是 |
| `compare_targets` | `analysis_id`, `right` | `sha256`, `offset=0`, `limit=20` | 证据：`ranges`, `total`, `offset`, `limit`, `status`, `limitations`, `left_size`, `right_size`, `left_sha256`, `right_sha256`, `differing_bytes`, `same_bytes`, `same_size` | 是 / 否 / 是 |
| `migrate_checkpoint_metadata` | `left_checkpoint`, `right_checkpoint`, `left_address`, `right_address`, `path` | `slot`, `preview_id` | (`migration` / `target_size`, `image_base`, `analysis_base`, `provider`, `active`, `generation`, `analysis_id`, `target_id`, `session_id`, `revision`, `requested_profile`, `analysis_profile`, `analysis_config`, `analysis_profile_hash`) | 否 / 是 / 否 |

## core

| 工具 | 必填 | 可选 | 成功输出 | 只读 / 破坏性 / 幂等 |
| --- | --- | --- | --- | --- |
| `analyze_function` | `analysis_id`, `function` / `handle` | `include=["summary"]` | 证据：`function_handle`, `address`, `name`, `summary`, `partial` | 是 / 否 / 是 |
| `binary_overview` | `analysis_id` | — | 证据：`provider`, `operation`, `generation`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `partial`, `limitations`, `result` | 是 / 否 / 是 |
| `capability_status` | — | `slot` | `provider`, `version`, `target_active`, `loader_callbacks`, `decompiler`, `llvm` | 是 / 否 / 是 |
| `close_target` | — | `slot` | `provider`, `active`, `generation`, `source_bytes_modified` | 否 / 是 / 否 |
| `discover_tools` | — | `names`, `families`, `query`, `load` | `matches`, `changed` | 否 / 否 / 是 |
| `inspect_analysis_view` | `evidence_id` | `view`, `path`, `fields`, `limit`, `cursor`, `token_budget` | `evidence_id`, `delivery` + (`normalized_result` / `omitted` / `json_chunk` / `items` / `offset`, `total`, `reason`, `item_offset`, `item_bytes`, `item_complete`, `item_chunk`) | 是 / 否 / 是 |
| `open_target` | `path` | `sha256`, `analysis_profile`, `raw`, `slot` | `target_size`, `image_base`, `analysis_base`, `provider`, `active`, `generation`, `analysis_id`, `target_id`, `session_id`, `revision`, `requested_profile`, `analysis_profile`, `analysis_config`, `analysis_profile_hash` | 否 / 是 / 否 |
| `query_inventory` | `analysis_id`, `kind` | `pattern`, `offset=0`, `limit=20`, `fields` | 证据：`provider`, `target_sha256`, `static_analysis`, `result` | 是 / 否 / 是 |
| `run_analysis` | `analysis_id` | `profile`, `focus_address` | `target_size`, `image_base`, `analysis_base`, `provider`, `active`, `generation`, `analysis_id`, `target_id`, `session_id`, `revision`, `requested_profile`, `analysis_profile`, `analysis_config`, `analysis_profile_hash` | 否 / 是 / 否 |
| `server_status` | — | — | `name`, `version`, `instance`, `build_id`, `protocolVersion`, `catalog_fingerprint`, `slots`, `worker_memory`, `records`, `capacity`, `bytes`, `span_index_bytes`, `source_index_bytes`, `item_cache_limit`, `item_cache_bytes`, `evidence_ttl_seconds`, `expired_records`, `evicted_records`, `rejected_records` | 是 / 否 / 是 |
| `target_session` | — | `slot` | `provider`, `active`, `generation`, `source_bytes_modified` | 是 / 否 / 是 |

## documents

| 工具 | 必填 | 可选 | 成功输出 | 只读 / 破坏性 / 幂等 |
| --- | --- | --- | --- | --- |
| `inspect_android_app` | `analysis_id` | `offset=0`, `limit=20` | 证据：`provider`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `container`, `document_count`, `limitations`, `partial`, `result` | 是 / 否 / 是 |
| `inspect_dex_class` | `analysis_id`, `class` | `document`, `document_id`, `method`, `prototype`, `field`, `offset=0`, `limit=20`, `fields` | 证据：`provider`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `container`, `document_count`, `document`, `document_id`, `document_size`, `limitations`, `result` | 是 / 否 / 是 |
| `inspect_electron_app` | `analysis_id` | `offset=0`, `limit=20`, `dependency_offset=0`, `dependency_limit=20` | 证据：`provider`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `container`, `container_size`, `document_count`, `limitations`, `partial`, `result` | 是 / 否 / 是 |
| `list_documents` | `analysis_id` | `document`, `offset=0`, `limit=20`, `fields` | 证据：`provider`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `container`, `document_count`, `limitations`, `result` | 是 / 否 / 是 |
| `query_cross_document_references` | `analysis_id`, `document` / `document_id` | `class`, `method`, `prototype`, `reference_kind`, `offset=0`, `limit=20` | 证据：`provider`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `container`, `document_count`, `document`, `document_id`, `document_size`, `limitations`, `partial`, `result` | 是 / 否 / 是 |
| `query_document_layout` | `analysis_id` | `document`, `document_id`, `category`, `go_name`, `swift_name`, `dotnet_name`, `flutter_key`, `offset=0`, `limit=20` | 证据：`provider`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `container`, `document_count`, `document`, `document_id`, `document_size`, `limitations`, `partial`, `result` | 是 / 否 / 是 |
| `query_source_map` | `analysis_id`, `input_kind` | `map_view="segments"`, `document`, `document_id`, `generated_line`, `generated_column`, `source_index`, `original_line`, `original_column`, `offset=0`, `limit=20` | 证据：`provider`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `container`, `document_count`, `document`, `document_id`, `document_size`, `limitations`, `partial`, `result` | 是 / 否 / 是 |

## evidence

| 工具 | 必填 | 可选 | 成功输出 | 只读 / 破坏性 / 幂等 |
| --- | --- | --- | --- | --- |
| `compare_evidence` | `left`, `right` | `path` | 证据：`left`, `right`, `equal` | 是 / 否 / 是 |
| `get_evidence_bundle` | `evidence_ids` | `token_budget`, `cursor` | (`records`, `findings` / `json_chunk`, `record_index`, `section`, `delivery`) | 是 / 否 / 是 |
| `query_evidence` | — | `operation`, `target_id`, `source_target_id`, `evidence_id`, `parent_id`, `offset`, `limit`, `token_budget`, `cursor` | `offset`, `delivery`, `total` + (`items` / `offset`, `total`, `reason`, `item_offset`, `item_bytes`, `item_complete`, `item_chunk`) | 是 / 否 / 是 |
| `search_pseudocode` | `pattern` | `target_id`, `evidence_id`, `limit`, `cursor`, `token_budget` | `scope`, `status`, `items`, `total`, `offset`, `delivery` | 是 / 否 / 是 |

## flow

| 工具 | 必填 | 可选 | 成功输出 | 只读 / 破坏性 / 幂等 |
| --- | --- | --- | --- | --- |
| `backward_slice` | `analysis_id`, `address`, `function` / `handle` | `max_nodes=256` | 证据：`analysis_id`, `status`, `graph_nodes`, `graph_edges`, `incomplete_effects`, `truncated`, `limitations`, `entry`, `nodes`, `edges`, `lifted`, `unlifted`, `partial` | 是 / 否 / 是 |
| `dataflow` | `analysis_id`, `function` / `handle` | — | 证据：`analysis_id`, `status`, `graph_nodes`, `graph_edges`, `incomplete_effects`, `truncated`, `limitations`, `entry`, `nodes`, `edges`, `lifted`, `unlifted`, `partial` | 是 / 否 / 是 |
| `forward_slice` | `analysis_id`, `address`, `function` / `handle` | `max_nodes=256` | 证据：`analysis_id`, `status`, `graph_nodes`, `graph_edges`, `incomplete_effects`, `truncated`, `limitations`, `entry`, `nodes`, `edges`, `lifted`, `unlifted`, `partial` | 是 / 否 / 是 |
| `get_def_use` | `analysis_id`, `variable`, `function` / `handle` | — | 证据：`analysis_id`, `status`, `graph_nodes`, `graph_edges`, `incomplete_effects`, `truncated`, `limitations`, `entry`, `nodes`, `edges`, `lifted`, `unlifted`, `partial` | 是 / 否 / 是 |
| `get_function_ir` | `analysis_id`, `function` / `handle` | — | 证据：`analysis_id`, `status`, `graph_nodes`, `graph_edges`, `incomplete_effects`, `truncated`, `limitations`, `entry`, `nodes`, `edges`, `lifted`, `unlifted`, `partial` | 是 / 否 / 是 |
| `inspect_call_arguments` | `analysis_id`, `address`, `function` / `handle` | — | 证据：`analysis_id`, `entry`, `return_pc`, `target_source`, `runtime_argument_count`, `argument_scan_truncated`, `limitations`, `actual_arguments`, `argument_evidence`, `site`, `candidates`, `stack_candidates`, `clobbered_gprs`, `partial` | 是 / 否 / 是 |
| `trace_value` | `analysis_id`, `address`, `variable`, `function` / `handle` | `max_nodes=256` | 证据：`analysis_id`, `status`, `graph_nodes`, `graph_edges`, `incomplete_effects`, `truncated`, `limitations`, `entry`, `nodes`, `edges`, `lifted`, `unlifted`, `partial` | 是 / 否 / 是 |

## functions

| 工具 | 必填 | 可选 | 成功输出 | 只读 / 破坏性 / 幂等 |
| --- | --- | --- | --- | --- |
| `analyze_functions` | `analysis_id`, `functions` | `include=["summary"]` | 证据：`items`, `completed`, `requested`, `errors`, `partial` | 是 / 否 / 是 |
| `annotate_function` | `analysis_id`, `comment`, `function` / `handle` | `origin` | `target_size`, `image_base`, `analysis_base`, `provider`, `active`, `generation`, `analysis_id`, `target_id`, `session_id`, `revision`, `requested_profile`, `analysis_profile`, `analysis_config`, `analysis_profile_hash` | 否 / 是 / 否 |
| `procedure_references` | `analysis_id`, `procedure` / `handle` | `offset=0`, `limit=100` | 证据：`address`, `status`, `total`, `offset`, `limit`, `items`, `limitations` | 是 / 否 / 是 |
| `rename_symbol` | `analysis_id`, `name`, `function` / `handle` | `origin` | `target_size`, `image_base`, `analysis_base`, `provider`, `active`, `generation`, `analysis_id`, `target_id`, `session_id`, `revision`, `requested_profile`, `analysis_profile`, `analysis_config`, `analysis_profile_hash` | 否 / 是 / 否 |

## graph

| 工具 | 必填 | 可选 | 成功输出 | 只读 / 破坏性 / 幂等 |
| --- | --- | --- | --- | --- |
| `call_graph` | `analysis_id`, `function` / `handle` | — | 证据：`status`, `function`, `callees`, `callers`, `jumps`, `data_references`, `truncated`, `call_sites`, `unique_targets`, `unresolved`, `partial`, `limitations`, `decode_failures`, `index_steps`, `max_index_steps`, `index_exhausted` | 是 / 否 / 是 |
| `find_call_paths` | `destination`, `function`, `analysis_id` / `handle`, `analysis_id` / `function`, `evidence_ids` | `max_depth=4`, `max_nodes=128`, `max_edges=1024`, `max_index_steps=131072`, `max_paths=16` | 证据：`status`, `root`, `nodes`, `edges`, `paths`, `found`, `partial`, `truncated`, `limitations`, `unresolved_refs`, `index_steps`, `max_index_steps`, `index_exhausted`, `destination` | 是 / 否 / 是 |
| `resolve_call_targets` | `analysis_id`, `function` / `handle` | — | 证据：`status`, `function`, `targets`, `call_sites`, `unique_targets`, `unresolved`, `partial`, `limitations`, `decode_failures`, `truncated` | 是 / 否 / 是 |
| `resolve_thunks` | `analysis_id`, `function` / `handle` | `max_depth=8` | 证据：`entry`, `path`, `stop`, `last_address`, `partial` | 是 / 否 / 是 |
| `trace_callees` | `analysis_id`, `function` / `handle` | `max_depth=4`, `max_nodes=128`, `max_edges=1024`, `max_index_steps=131072` | 证据：`status`, `root`, `nodes`, `edges`, `partial`, `truncated`, `limitations`, `unresolved_refs`, `index_steps`, `max_index_steps`, `index_exhausted` | 是 / 否 / 是 |
| `trace_callers` | `analysis_id`, `function` / `handle` | `max_depth=4`, `max_nodes=128`, `max_edges=1024`, `max_index_steps=131072` | 证据：`status`, `root`, `nodes`, `edges`, `partial`, `truncated`, `limitations`, `unresolved_refs`, `index_steps`, `max_index_steps`, `index_exhausted` | 是 / 否 / 是 |

## inventory

| 工具 | 必填 | 可选 | 成功输出 | 只读 / 破坏性 / 幂等 |
| --- | --- | --- | --- | --- |
| `analysis_coverage` | `analysis_id` | `offset=0`, `limit=100` | 证据：`coverage_status`, `partial`, `executable_bytes`, `covered_bytes`, `uncovered_bytes`, `uncovered`, `space`, `source_bytes`, `offset`, `limit`, `total`, `uncovered_bytes_before`, `uncovered_bytes_after`, `has_more` | 是 / 否 / 是 |
| `analysis_status` | `analysis_id` | — | 证据：`analysis_profile`, `profile_completed`, `indexes`, `coverage_status`, `partial`, `limitations` | 是 / 否 / 是 |
| `detect_capabilities` | `analysis_id` | — | 证据：`status`, `partial`, `capabilities`, `limitations` | 是 / 否 / 是 |
| `query_cpp_classes` | `analysis_id` | `class`, `cpp_kind`, `offset=0`, `limit=20` | 证据：`provider`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `partial`, `result` | 是 / 否 / 是 |
| `query_language_symbols` | `analysis_id` | `symbol_language`, `pattern`, `scan_start`, `scan_count`, `offset=0`, `limit=20` | 证据：`provider`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `partial`, `result` | 是 / 否 / 是 |
| `query_objc_methods` | `analysis_id` | `class`, `selector`, `dispatch`, `pattern`, `offset=0`, `limit=20` | 证据：`provider`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `partial`, `result` | 是 / 否 / 是 |
| `search_binary` | `analysis_id`, `kind`, `pattern` / `patterns` | `document`, `document_id`, `context`, `offset=0`, `limit=20`, `fields` | 证据：`provider`, `target_sha256`, `static_analysis`, `result` | 是 / 否 / 是 |

## native

| 工具 | 必填 | 可选 | 成功输出 | 只读 / 破坏性 / 幂等 |
| --- | --- | --- | --- | --- |
| `disassemble_range` | `analysis_id`, `address`, `count` / `end` | `space="analysis"`, `decoder="rizin"` | 证据：`provider`, `mapping_provider`, `decoder_request`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `partial`, `result` | 是 / 否 / 是 |
| `inspect_address` | `analysis_id`, `address` | `space="analysis"`, `decoder="rizin"` | 证据：`provider`, `mapping_provider`, `decoder_request`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `partial`, `result` | 是 / 否 / 是 |
| `inspect_addresses` | `analysis_id`, `addresses` | `space="analysis"`, `decoder="rizin"` | 证据：`provider`, `mapping_provider`, `decoder_request`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `partial`, `result` | 是 / 否 / 是 |
| `read_bytes` | `analysis_id`, `address`, `length` | `space="analysis"` | 证据：`source_bytes_modified`, `partial`, `provider`, `target_sha256`, `static_analysis`, `result` | 是 / 否 / 是 |
| `resolve_address` | `analysis_id`, `address` | `space="analysis"` | 证据：`provider`, `target_sha256`, `static_analysis`, `source_bytes_modified`, `partial`, `result` | 是 / 否 / 是 |
| `resolve_jump_table` | `analysis_id`, `address`, `count`, `width` | `space="analysis"`, `base`, `scale=1`, `signed=false`, `endian` | 证据：`source_bytes_modified`, `partial`, `provider`, `target_sha256`, `static_analysis`, `result` | 是 / 否 / 是 |

## project

| 工具 | 必填 | 可选 | 成功输出 | 只读 / 破坏性 / 幂等 |
| --- | --- | --- | --- | --- |
| `export_evidence` | `evidence_ids` | `preview_id` | `destination`, `scope`, `committed`, `write_enabled` | 否 / 否 / 否 |
| `inspect_checkpoint` | `checkpoint_id` | — | `kind`, `evidence` | 是 / 否 / 是 |
| `list_checkpoints` | — | `target_id`, `engine_version`, `analysis_profile_hash`, `offset`, `limit` | `items` | 是 / 否 / 是 |
| `resume_analysis` | `path`, `checkpoint_id` | `slot` | `target_size`, `image_base`, `analysis_base`, `provider`, `active`, `generation`, `analysis_id`, `target_id`, `session_id`, `revision`, `requested_profile`, `analysis_profile`, `analysis_config`, `analysis_profile_hash` | 否 / 是 / 否 |
| `save_checkpoint` | `analysis_id` | `questions`, `evidence_ids`, `preview_id` | `destination`, `scope`, `committed`, `write_enabled` | 否 / 否 / 否 |

## types

| 工具 | 必填 | 可选 | 成功输出 | 只读 / 破坏性 / 幂等 |
| --- | --- | --- | --- | --- |
| `inspect_native_data_type` | `analysis_id`, `type` | — | 证据：`indexed`, `status`, `limitations`, `scope`, `partial` | 是 / 否 / 是 |
| `query_debug_lines` | `analysis_id` | `pdb_path`, `pdb_sha256`, `offset=0`, `limit=100` | 证据：`status`, `limitations`, `offset`, `limit`, `has_more`, `source`, `mapped`, `lines`, `partial` | 是 / 否 / 是 |
| `query_debug_types` | `analysis_id` | `pdb_path`, `pdb_sha256`, `declaration_kind="type"`, `type`, `offset=0`, `limit=100` | 证据：`status`, `limitations`, `offset`, `limit`, `has_more`, `declarations`, `indexed`, `scope`, `partial` | 是 / 否 / 是 |
