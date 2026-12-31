# rz-mcp 客户端配置

本文只支持 macOS 上的 `rz-mcp`。可在 macOS 上分析 Mach-O、PE 和 ELF 等文件。

## 手动配置

使用编译后的绝对路径，避免客户端继承开发目录变化：

```json
{
  "mcpServers": {
    "rizin": {
      "command": "/Users/terry/.local/bin/rz-mcp",
      "args": []
    }
  }
}
```

`rz-mcp` 默认启动 supervisor；不要把 `--worker` 注册给客户端。supervisor 会为每个连接创建自己的 Rizin worker。

## 验证

```sh
ninja -C build-mcp binrz/rz-mcp/rz-mcp
meson test -C build-mcp --suite mcp --print-errorlogs
build-mcp/binrz/rz-mcp/rz-mcp --doctor
build-mcp/binrz/rz-mcp/rz-mcp --doctor /absolute/path/to/client.json
```

第二种诊断只读取显式指定的普通 JSON 文件（最多 1 MiB），检查上面的 `mcpServers.rizin.command`，不执行命令、不采用或输出配置中的环境变量。`path_match` 仅表示路径与本地程序绝对路径一致；不同路径（包括别名）可能返回 `path_mismatch`，不表示构建一定不同。未传配置时为 `unknown`，缺少 rizin 条目为 `not_registered`，相对命令或非空参数为 `unsupported_launch`。实际连接请对照在线 `server_status.build_id`。

默认只公布核心工具。调用 `discover_tools` 可检索所有工具；`load: true` 将匹配的声明加入本连接。仅在目录改变后发送一次 `notifications/tools/list_changed`，收到通知后重新读取 `tools/list`。不支持动态刷新的客户端可在启动时设置环境变量 `RZ_MCP_CATALOG=full`。目录只影响声明，不改变调用权限。

```json
{"name":"discover_tools","arguments":{"families":["graph","documents"],"names":["analyze_functions"],"load":true}}
```

省略过滤项时匹配所有工具；`query` 对工具名、描述和工具族做子串搜索。未知工具名或族会拒绝整次加载。

## 会话句柄

调用 `open_target` 取得初始 `analysis_id`。运行 `run_analysis`、改名或注释后切换到响应中的新 ID；不能解析 ID 格式或沿用旧函数、地址和文档句柄。`target_session` 可核对当前状态。诊断与历史证据查询不需要活动目标。

定位后可复用 `resolve_address` 的 `normalized_result.result.address_id`，不必手工换算基址。示例为同一修订的两次 tools/call 参数：

```jsonl
{"name":"resolve_address","arguments":{"analysis_id":"A","space":"file_offset","address":"0x200"}}
{"name":"read_bytes","arguments":{"analysis_id":"A","address":"<address_id>","length":4}}
```

`server_status.slots` 区分 requested_profile、executing_profile 和 committed_profile。打开失败时检查 `recovery.session_valid`；为 true 时可用 target_session 取得未被替换的会话，不要把失败的请求参数当作新目标。

`analyze_function` 的 `normalized_result.function_handle` 可作为函数工具的 `handle`，不能替代 `analysis_id`。以下示例为 `tools/call` 的 params，实际 ID 取上一步的返回值：

```json
{"name":"analyze_function","arguments":{"analysis_id":"<analysis_id>","function":"entry0","include":["navigation","signature","cfg","calls","imports","pseudocode","variables"],"token_budget":4096}}
```

`calls.value.callees` 中的 `site` 是调用点，`target` 是原指令的目标。查看 `forwarding.path` 可区分跳板和调用后立即返回的包装函数；终点若为导入，查看 `forwarding.import`。间接目标为 null 时检查 `reason`，不要把导入槽位当作目标地址。

先检查 `isError`。成功后从 `structuredContent` 读取分析结果；若 `delivery.complete=false`，直接按 `delivery.next.tool` 和 `delivery.next.arguments` 继续，或对 `evidence_id` 请求数组投影：

```json
{"name":"inspect_analysis_view","arguments":{"evidence_id":"<evidence_id>","view":"page","path":".cfg.value","fields":["address","successors"],"limit":20}}
```

查看每一项的来源和判断依据时，直接按证据 ID 分页，不传路径或字段。返回的 `path` 相对于原始 `normalized_result`。遇到 `status=conflict` 时并列核对左右来源，不用一侧覆盖另一侧。关闭目标后仍可在原连接的证据保留期内读取。

```json
{"name":"inspect_analysis_view","arguments":{"evidence_id":"<evidence_id>","view":"findings","limit":20,"token_budget":4096}}
```

活动会话中，按 `navigation.value.next_function.next` 等返回的工具名和参数继续导航。若已经收集多条带 `calls` 的函数证据，可在同一连接中直接查路径，即使目标已经关闭。此时不传 `analysis_id` 或 `handle`。检查 `scope.uncovered` 后再判断是否需要补采。

```json
{"name":"find_call_paths","arguments":{"evidence_ids":["<first_id>","<batch_id>"],"function":"entry0","destination":"0x1060","max_depth":4,"token_budget":4096}}
```

先用 `analyze_function` 或 `analyze_functions` 请求 `include:["pseudocode"]`，再检索已保留的代码。下面两次调用可在同一连接关闭目标后执行；第二次使用命中项的证据 ID。`not_indexed` 表示当前范围没有可检索代码，不是样本没有该文本。

```json
{"name":"search_pseudocode","arguments":{"pattern":"return","target_id":"<target_id>","limit":10,"token_budget":4096}}
```

```json
{"name":"get_evidence_bundle","arguments":{"evidence_ids":["<evidence_id>"]}}
```

若包太大或需要控制每页用量，直接使用分片模式：

```json
{"name":"get_evidence_bundle","arguments":{"evidence_ids":["<first_id>","<second_id>"],"token_budget":4096}}
```

从第一页开始收集 `json_chunk` 字符串；每次原样调用 `delivery.next`，直到 `delivery.complete=true`。连接所有字符串后解析一次 JSON，得到完整 `records` 与 `findings`。详见[预算与证据包分片](mcp-rizin.md#预算与证据包分片)。

比较两条证据时，读取 `normalized_result.equal`，并保留新返回的 `evidence_id`。可用任一父 ID 反查直接派生的比较记录，无需活动会话：

```jsonl
{"name":"compare_evidence","arguments":{"left":"<first_id>","right":"<second_id>","path":".summary","token_budget":4096}}
{"name":"query_evidence","arguments":{"parent_id":"<first_id>","token_budget":4096}}
```

若两条证据均来自 `read_bytes`，把示例的 `path` 改为 `.result` 可比较字节内容。读取 `normalized_result.byte_comparison.differing_bytes` 看差异总数，使用 `left.file_offset` 和 `right.file_offset` 定位首个差异。若一侧提前结束，只有另一侧有对应字节。

若只得到摘要，沿 `delivery.next` 读取完整结果。预算随续读传递，不要改动游标或分页参数。`query_evidence`、数组投影和 `findings` 的整行页直接追加 `items`。遇到 `item_chunk`，在同一行号 `offset` 下拼接，直到 `item_complete=true` 后解析并追加一行，再继续读取后续行。证据列表分片中 `next_offset=null` 不代表结束，以 `delivery.complete` 为准。只有未投影的数组首行超限且返回 `omitted=["items"]` 时，才从头拼接整个结果的 `json_chunk`。参见[分片规则](mcp-rizin.md#预算与证据包分片)。

`server_status` 返回本连接的目录指纹、证据占用及 provider 请求计数。`capability_status` 检查 worker 实际注册的后端。`loader_callbacks` 中 `unsupported` 表示当前加载器没有该回调，未打开目标时为 `unknown`。插件未配置、路径无效、文件不存在、存在但未加载分别为 `not_configured`、`invalid_path`、`missing_file`、`not_loaded`。可选环境变量 `RZ_MCP_GHIDRA_PLUGIN` 仅设置为已审查的本机原生插件绝对路径；不能从分析目标获取此路径。`--doctor` 检查可执行文件及插件，不安装依赖、不写客户端配置，也不证明客户端已注册。

### 可选 LLVM 解码对照

默认只用 Rizin。需要对照时，在启动服务的环境中指定可信的 LLVM 动态库绝对路径，不能通过工具参数传库路径。以下命令只对当前进程生效；实际使用时需在客户端的服务器环境中设置同一变量并重启该连接。

```sh
RZ_MCP_LLVM_LIBRARY=/opt/homebrew/opt/llvm@21/lib/libLLVM.dylib build-mcp/binrz/rz-mcp/rz-mcp --doctor
```

打开目标后确认 `capability_status.llvm.status` 为 `ready`。将示例地址改为目标中已映射的指令地址：

```json
{"name":"inspect_address","arguments":{"analysis_id":"A","address":"0x1000","decoder":"llvm"}}
{"name":"disassemble_range","arguments":{"analysis_id":"A","address":"0x1000","count":8,"decoder":"compare","token_budget":4096}}
```

`compare` 允许单方失败，查看每行 `decodings` 和 `comparison`。长度冲突时优先按 Rizin 的边界前进，不能将两侧结果合并成一条指令。严格指定 `llvm` 时若报 `decoder_unavailable`，查看 `decoder_reason`，可显式改用 `rizin`。本地验收：`python3 scripts/verify_mcp_llvm.py build-mcp/binrz/rz-mcp/rz-mcp --library /opt/homebrew/opt/llvm@21/lib/libLLVM.dylib`。

### 可选的原生 rz-ghidra

使用与当前 librz 兼容的[原生插件及编译好的 Sleigh 规格](https://github.com/rizinorg/rz-ghidra#building)。在启动 MCP 的环境中设置路径，不在工具参数中传插件。以下仅作本地验证，不注册客户端：

```sh
export RZ_MCP_GHIDRA_PLUGIN=/absolute/path/to/core_ghidra.dylib
export SLEIGHHOME=/absolute/path/to/rz_ghidra_sleigh
build-mcp/binrz/rz-mcp/rz-mcp --doctor
python3 scripts/verify_mcp_ghidra.py build-mcp/binrz/rz-mcp/rz-mcp "$RZ_MCP_GHIDRA_PLUGIN" "$SLEIGHHOME"
```

集成检查需要 Clang、x86-64 与 AArch64 规格，生成但不执行 ELF 对象。可追加 `--deadline-ms 30` 验证实际超时；该阈值取决于本机速度，需覆盖“入口块已暂存、反编译尚未结束”的时间窗口。常规 MCP 测试另用受控延迟验证超时，不依赖机器速度。

打开目标并运行分析后，先核对 `sleigh_status`，再看请求后的 `target_support`。按返回的 `delivery.next` 翻页：

```jsonl
{"name":"capability_status","arguments":{}}
{"name":"analyze_function","arguments":{"analysis_id":"A","function":"entry0","include":["pseudocode"],"token_budget":4096}}
{"name":"inspect_analysis_view","arguments":{"evidence_id":"E","view":"lines","path":".pseudocode.value.code","limit":30,"token_budget":4096}}
```

超时后若有 `error.data.next`，按其参数读取历史证据。单函数查看 `instructions`，批量查看 `interrupted_item.result.instructions`。它们只覆盖入口块前缀，不是伪代码；继续分析前须重新打开目标。

### 显式指定 raw 入口

裸文件没有可信的入口元数据时，给出已知架构、位数、基址和入口文件偏移。例中两个入口的分析地址分别为 `0x1008` 和 `0x1048`。只有已知 ABI 时才指定 `compiler`，这里假设 AArch64 的 Clang 预设。运行分析后换用新返回的 ID：

```jsonl
{"name":"open_target","arguments":{"path":"/absolute/path/to/sample.bin","raw":{"language":"arm","bits":64,"base":4096,"entry_offsets":[8,72],"compiler":"clang","endian":"little"}}}
{"name":"run_analysis","arguments":{"analysis_id":"<opened_id>","profile":"standard"}}
{"name":"call_graph","arguments":{"analysis_id":"<analyzed_id>","function":"0x1008"}}
```

打开后核对 `analysis_config.entry_addresses` 和 `calling_convention`。遇到 `invalid_raw_entry` 时检查文件范围与地址对齐；遇到 `unsupported_raw_config` 时核对[预设支持范围](mcp-rizin.md#映像边界与跨架构验证)，不要改用猜测的架构。

### 引用分页与调用图预算

先用 `run_analysis` 返回的新 ID。下例中的地址为分析地址，不是文件偏移：

```jsonl
{"name":"procedure_references","arguments":{"analysis_id":"<analyzed_id>","procedure":"0x1060","limit":50,"token_budget":2048}}
{"name":"trace_callers","arguments":{"analysis_id":"<analyzed_id>","function":"0x1060","max_index_steps":4096,"max_edges":128}}
```

- `delivery.complete=false` 时先按 `delivery.next` 读完当前证据。引用页中 `next_offset` 非 null 时再执行 `normalized_result.next` 指定的工具和参数。前者读取已保存结果，后者查询下一页索引，要求同一分析 ID 仍有效。
- `analyze_function` 或 `analyze_functions` 传 `include=["xrefs"]` 时，从函数的 `xrefs.value.items` 读取最多 64 条入引用。后续执行 `xrefs.value.next`，与地址导航的 `incoming.next` 一样转到 `procedure_references`；不要向后者传函数分项的 `include` 参数。
- 图结果 `index_exhausted=true` 表示扫描未完成。增大 `max_index_steps` 或缩小查询范围后重新分析该图；仅增加 `token_budget` 不会补齐未扫描的边。

### 批量进度与中断恢复

把 `_meta` 放在 `params` 下，与 `arguments` 同级。以下批次最多排队 2 秒，开始执行后另计 30 秒：

```json
{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"analyze_functions","arguments":{"analysis_id":"<analysis_id>","functions":["entry0","main"],"include":["cfg","instructions"]},"_meta":{"progressToken":"batch-23","queue_timeout_ms":2000,"timeout_ms":30000}}}
```

收到 `-32007` 时，主进程已因 worker 常驻内存超限丢弃会话。先按 `error.data.next` 查看保留的部分证据或 `server_status`；检查 `worker_memory.limit_bytes`、对应槽的 `rss_peak_bytes` 和 `rss_discards`。若该槽 `pool_discards` 增加，即使单槽未超限，也应对照 `worker_memory.pool_peak_bytes` 和 `pool_limit_bytes`，减少同时驻留的目标和并发任务。若槽位已隔离，按下方 `-32008` 处理；否则重新打开目标，缩小分析范围或减少一次请求的函数和视图。仅调低交付用的 `token_budget` 不能限制分析过程的内存。主机配置与采样限制见[多目标调度](mcp-rizin.md#多目标调度与内部协议)。

收到 `-32008` 时不要重试该槽。通过 `server_status` 查看 `slots[].quarantined` 和 `cleanup_failures`。其他槽及保留期内的证据仍可使用；先导出所需证据，核查旧进程状态，再按 `restart_supervisor` 重启服务并重新打开目标。`close_target` 成功仅确认会话已关闭，不保证进程已退出。

按 token 关联进度，按请求 ID 关联终态。等待超时（`-32006`）不影响原会话。若在途请求中断且 `error.data.partial_evidence_id` 存在，调用 `error.data.next` 指定的工具和参数复查记录；这个 ID 不能用来恢复旧会话。重新打开并分析同一目标后，按 `completed` 跳过已确认的前缀，单独核对其中的分项错误。

### 多目标

需要同时分析两个文件时，分别用默认槽位和 `slot: 1` 打开。后续分析只传对应的 `analysis_id`，不带 `slot`。跨槽响应可能乱序。以下为第二个目标的独立调用示例：

```json
{"name":"open_target","arguments":{"path":"/absolute/path/to/second-file","slot":1}}
```

用 `target_session` 核对第二个槽位，分析完成后以相同参数调用 `close_target`：

```json
{"name":"target_session","arguments":{"slot":1}}
```

用 `discover_tools` 加载 `flow` 族。以下以合成 PE 样本为例；先在 `dataflow` 返回图中确认指令地址和输入变量，再追踪该变量：

```json
{"name":"trace_value","arguments":{"analysis_id":"<analysis_id>","function":"entry0","address":"0x1010","variable":"eax","max_nodes":64}}
```

## 可选项目库

在宿主管理的私有目录中选择一个新的绝对路径，如 `RZ_MCP_PROJECT=/absolute/private/work.rzmcp`。不配置时不持久化。只读访问无需额外开关；允许追加检查点和导出证据时才设置 `RZ_MCP_PROJECT_WRITE=1`。用 `server_status` 核对 `project_enabled`、`project_writable`。项目库以明文保存；不要将不可信样本或已有通用数据库指定为项目库。

通过 `discover_tools` 加载 `project` 族。以下为独立的 `tools/call` 参数。第一步仅预览，不创建项目文件：

```json
{"name":"save_checkpoint","arguments":{"analysis_id":"<analysis_id>","questions":["核对返回类型"],"evidence_ids":["<evidence_id>"]}}
```

核对 `destination`、`scope` 和证据列表，经用户批准后才提交：

```json
{"name":"save_checkpoint","arguments":{"analysis_id":"<analysis_id>","questions":["核对返回类型"],"evidence_ids":["<evidence_id>"],"preview_id":"<preview_id>"}}
```

`export_evidence` 只需 `evidence_ids`，同样先预览再确认，目的地固定为该库。命名和注释可传 `origin: "human"` 或 `"ai"` 记录来源。用 `list_checkpoints` 查 ID，`inspect_checkpoint` 查看历史记录。恢复时明确提供文件路径和空闲槽位，以下假设检查点编号为 1：

```json
{"name":"resume_analysis","arguments":{"checkpoint_id":1,"path":"/absolute/path/to/sample","slot":1}}
```

恢复会重新分析，使用新响应中的 `analysis_id` 重新获取函数句柄。恢复失败时不要覆盖原槽位，检查源文件摘要、版本、配置或注释冲突。

## 安全边界

- 目标以只读方式打开。
- 不提供 shell、任意 Rizin command、目标执行或写 bytes。
- worker 超时、在途取消或崩溃后活动会话失效，排队取消不影响活动会话；已提交证据在连接内保留至淘汰。
- 注册前应备份客户端配置；本项目不自动修改客户端配置文件。

## 核对调用点参数

先运行 `run_analysis`，从 `call_graph.callees` 选择调用点。把下面的函数和指令地址替换成当前目标的分析地址：

```jsonl
{"name":"discover_tools","arguments":{"families":["flow"],"load":true}}
{"name":"inspect_call_arguments","arguments":{"analysis_id":"A","function":"0x1000","address":"0x1012","detail":"complete"}}
```

先查 `argument_evidence`、`actual_arguments`，再对照 `signature`、`candidates` 与 `stack_candidates`。例如变参函数有两个固定形参，编译器可能另记录第三个实参；不能把全部寄存器槽都当作实参。函数指针的 `contextual_transfer` 只对这个调用点成立。见[数据流与推断边界](mcp-rizin.md#函数内数据流)。

## 查调试声明与源码行

打开 PE 后先运行 `run_analysis`，将 A 换为返回的最新分析 ID。用自己指定的本地文件查询[匹配的 PDB](mcp-rizin.md#pe-与-pdb-的只读关联)。查嵌入式 DWARF 时省略 `pdb_path`。

```jsonl
{"name":"discover_tools","arguments":{"families":["types"],"load":true}}
{"name":"query_debug_types","arguments":{"analysis_id":"A","pdb_path":"/samples/demo.pdb","type":"Pair"}}
{"name":"query_debug_types","arguments":{"analysis_id":"A","pdb_path":"/samples/demo.pdb","declaration_kind":"function","type":"pick"}}
{"name":"query_debug_lines","arguments":{"analysis_id":"A","pdb_path":"/samples/demo.pdb","limit":50}}
```

读取函数时，先查 `signature_detail`，再按 `scopes[].variables` 查看词法块和内联变量，不要把 `parameter=null` 当作局部变量的证明。用 `inspect_analysis_view` 的 `view=findings` 可按路径查模块流、符号和 IPI 偏移。若 `address=null`，检查节号、节内偏移和可选的 `omap_status`，不要把 `original_rva` 直接加到映像基址。

先按 `delivery.next` 读完当前证据。若 `normalized_result.has_more=true`，保持查询条件不变，把 `next_offset` 作为下一次查询的 `offset`，同时传入首页的 `pdb_sha256`。例如首页给出的下一偏移为 50 时：

```json
{"name":"query_debug_lines","arguments":{"analysis_id":"A","pdb_path":"/samples/demo.pdb","pdb_sha256":"<首页的64位小写摘要>","offset":50,"limit":50}}
```

遇到 `pdb_digest_mismatch` 时停止合并，恢复原文件或从第一页重新读取。若 `reason=pdb_identity_mismatch`，则需要匹配 PE 构建的 PDB。只在查询 `status=no_match` 时把空声明列表解读为没有命中。行表中的空 `functions` 要结合 `function_status` 解读；`not_analyzed` 表示尚未分析，`unavailable` 表示地址不可映射。

若同一 PE 还嵌有 DWARF，用相同 `analysis_id` 和函数名再查一次，省略 `pdb_path`。将两次返回的证据 ID 代入下例，再用比较结果的 ID 查看[字段差异与两侧来源](mcp-rizin.md#同一映像的跨格式声明对照)：

```jsonl
{"name":"compare_evidence","arguments":{"left":"DWARF证据ID","right":"PDB证据ID"}}
{"name":"inspect_analysis_view","arguments":{"evidence_id":"比较证据ID","view":"findings"}}
```

## 按语言查符号

打开目标后加载 inventory 工具族。把 A 替换为当前分析 ID；仅在 `mapped=true` 且存在 `address_id` 时用返回的句柄替换 L。参见[识别范围与证据](mcp-rizin.md#语言符号与地址关联)。

```jsonl
{"name":"discover_tools","arguments":{"families":["inventory","native"],"load":true}}
{"name":"query_language_symbols","arguments":{"analysis_id":"A","symbol_language":"rust","pattern":"demo::"}}
{"name":"query_language_symbols","arguments":{"analysis_id":"A","symbol_language":"objc","pattern":"sample:"}}
{"name":"resolve_address","arguments":{"analysis_id":"A","address":"L"}}
```

对使用 Itanium ABI 的已链接 ELF 或 Mach-O，可查[直接基类与虚表槽](mcp-rizin.md#c-类型信息与虚表)。多个表的槽索引分别从零开始，用 `address_point_va` 区分主表和次表。只有已映射目标才有可供 `resolve_address` 使用的句柄。

```jsonl
{"name":"query_cpp_classes","arguments":{"analysis_id":"A","class":"Both","cpp_kind":"base"}}
{"name":"query_cpp_classes","arguments":{"analysis_id":"A","class":"Both","cpp_kind":"slot"}}
```

若 Mach-O 已剥离方法符号，可直接查[Objective-C 方法表](mcp-rizin.md#objective-c-方法表)。同一 Selector 可能有多个实现；用 `dispatch` 区分类方法和实例方法，逐项检查 `mapped`。

```jsonl
{"name":"query_objc_methods","arguments":{"analysis_id":"A","class":"Example","selector":"read:","dispatch":"instance"}}
```

## 应用包只读查询

加载 documents 工具族，打开 APK 后，将示例中的 A 替换为返回的 analysis_id，D 替换为清单中目标 DEX 的 document_id。每行是一次 tools/call 的 params。

```jsonl
{"name":"discover_tools","arguments":{"families":["documents"],"load":true}}
{"name":"open_target","arguments":{"path":"/tmp/demo.apk"}}
{"name":"list_documents","arguments":{"analysis_id":"A"}}
{"name":"inspect_android_app","arguments":{"analysis_id":"A"}}
{"name":"inspect_dex_class","arguments":{"analysis_id":"A","document_id":"D","class":"demo.Two","field":"value","fields":["class","field","field_type","access_flags","offset"]}}
{"name":"query_cross_document_references","arguments":{"analysis_id":"A","document_id":"D","reference_kind":"method"}}
{"name":"query_cross_document_references","arguments":{"analysis_id":"A","document_id":"D","reference_kind":"jni"}}
```

先检查 `inspect_android_app` 的 `normalized_result.result.manifest.status`；只有 `ok` 时才引用包名。清单不在当前页时也能看到该状态。字段示例中的类名和字段名须按样本替换。目录、声明或跨文档引用页即使不足请求的行数，也要检查 `result.next_offset`。它指向下一批匹配项；`delivery.next` 只补齐当前页的证据。

DEX 和 JNI 引用查询中，`status=partial` 的空页不等于没有引用。检查 `scan_stop`、`invalid` 和跳过的成员数，并按[跨文档引用](mcp-rizin.md#跨文档引用)区分字节分页、扫描中断和候选歧义。关闭目标后可使用原请求返回的证据 ID（下例 E）复核来源和目标：

```jsonl
{"name":"inspect_analysis_view","arguments":{"view":"findings","evidence_id":"E","token_budget":1024}}
```

要查看包内原生模块，将 N 替换为该模块的文档 ID。先取节布局，再查同包依赖候选；候选不代表实际加载。独立文件查询布局时可省略 `document_id`。布局页按 `next_offset` 续查，即使 `page_reason=page_byte_limit` 也不要跳过剩余行。单条依赖的 `candidate_count` 包括超过 8 项显示上限的候选，不等于总行数。参见[格式和偏移说明](mcp-rizin.md#原生文档布局与依赖)。

```jsonl
{"name":"query_document_layout","arguments":{"analysis_id":"A","document_id":"N","category":"section","limit":10}}
{"name":"query_cross_document_references","arguments":{"analysis_id":"A","document_id":"N","reference_kind":"dependency"}}
```

打开 .asar 后，用新 analysis_id 查询[Electron 静态清单](mcp-rizin.md#electron-静态清单)。不复用先前目标的成员 ID。

```jsonl
{"name":"inspect_electron_app","arguments":{"analysis_id":"A","offset":0,"limit":10,"dependency_offset":0,"dependency_limit":20}}
```

从 `normalized_result.result` 读取两套续页：把 `next_offset` 传给 `offset`，把 `dependency_page.next_offset` 传给 `dependency_offset`。某一表已读完时，将该表偏移设为它的 `total`，避免重复取第一页。根清单不可用时没有依赖表，不代表应用没有依赖。

### 查看 Swift 反射信息

打开已链接的 Mach-O 或 ELF 后，查询[Swift 类型与字段描述符](mcp-rizin.md#swift-类型与字段描述符)。类型短名可能重复，按字段的 `descriptor_offset` 和类型的 `offset` 关联，不要把记录位置当成实例偏移。

```jsonl
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"swift_type","swift_name":"Point"}}
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"swift_field","swift_name":"Point"}}
```

### 查看 WASM 签名与表声明

独立模块直接传分析 ID；ZIP 或 ASAR 中的模块另传 `document` 或 `document_id`。按导出名找到 `export_kind=function` 的 `index`，再匹配 `wasm_function` 和 `wasm_element` 的 `function_index`。表槽只是初始化声明，不能当成已解析的间接调用目标。

```json
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"wasm_export"}}
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"wasm_function","limit":20}}
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"wasm_element"}}
```

### 查看 Flutter 资产

在容器中先用 `list_documents` 选中实际清单。下例按逻辑键查询[资产变体](mcp-rizin.md#flutter-资产清单)，独立清单可省略 `document`。只有 `link=indexed` 时才可把 `asset_document_id` 用作同一分析版本下的文档句柄。

```jsonl
{"name":"query_document_layout","arguments":{"analysis_id":"A","document":"assets/flutter_assets/AssetManifest.bin","category":"flutter_asset","flutter_key":"images/logo.png"}}
```

### 查看 .NET 程序集

加载 documents 工具族后，使用独立 PE 的分析 ID；容器中的 DLL 另传 `document_id`。按短名筛选时用命名空间和 `declaring_token` 核对归属。[元数据行和 IL 范围](mcp-rizin.md#clr-元数据与方法体)是两种不同的文档位置。

```jsonl
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"dotnet_stream"}}
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"dotnet_type","dotnet_name":"Point"}}
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"dotnet_reference"}}
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"dotnet_field","dotnet_name":"Point"}}
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"dotnet_method","dotnet_name":"Point"}}
```

### 查看 Go 模块和函数

打开独立目标后查询构建信息和函数索引；包内成员另传 `document_id`。函数表里的 `text_offset` 不是文件偏移，参见[Go 构建信息与函数索引](mcp-rizin.md#go-构建信息与函数索引)。

```jsonl
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"go_build"}}
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"go_function","go_name":"main.main","limit":10}}
```

### 查看固件分段

打开 Intel HEX 或 Motorola S-record 文件后，先取声明的内存段，再把某段的 `first_record` 作为第二次请求的 `offset`（示例为 4），用 `record_count` 决定读取条数，单页不超过 500。不要用内存地址作为文件偏移。参见[固件记录与稀疏分段](mcp-rizin.md#固件记录与稀疏分段)。

```jsonl
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"segment"}}
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"record","offset":4,"limit":2}}
```

### 检查剥离符号后的 Rust 路径线索

打开独立 ELF、Mach-O 或 PE 后可直接查询。结果是[路径候选](mcp-rizin.md#rust-源路径线索)，不是已验证的依赖清单。

```jsonl
{"name":"query_document_layout","arguments":{"analysis_id":"A","category":"rust_source","limit":10}}
```

### 从 JavaScript 定位原始源码行

在 documents 工具族中，用 J 代表包内 JavaScript 的文档 ID。内联映射直接返回映射段；若为同目录外部映射，用第一次响应的 `normalized_result.map_document_id` 替换 M。若无该字段，不自动访问 URL。可以先检查具名 esbuild 模块，再按源文件索引反查第 13 行（示例取索引 0），参见[映射范围](mcp-rizin.md#javascript-与-source-map)。

```jsonl
{"name":"query_document_layout","arguments":{"analysis_id":"A","document_id":"J","category":"js_module"}}
{"name":"query_source_map","arguments":{"analysis_id":"A","input_kind":"bundle","document_id":"J","generated_line":0}}
{"name":"query_source_map","arguments":{"analysis_id":"A","input_kind":"map","document_id":"M","map_view":"sources"}}
{"name":"query_source_map","arguments":{"analysis_id":"A","input_kind":"map","document_id":"M","source_index":0,"original_line":12,"original_column":4}}
```

## 比较当前文件与函数

`compare_targets` 的左侧固定为当前分析，不传 `left`。以下示例中的 A、路径和摘要均需替换。先按 `delivery.next` 取完本页证据；如果 `normalized_result.next_offset` 非空，再用它替换示例中的 20，并把 `right_sha256` 填入 `sha256`。摘要变化后不能拼接两版结果。

```jsonl
{"name":"discover_tools","arguments":{"families":["comparison"],"load":true}}
{"name":"compare_targets","arguments":{"analysis_id":"A","right":"/tmp/new.exe","limit":20}}
{"name":"compare_targets","arguments":{"analysis_id":"A","right":"/tmp/new.exe","offset":20,"limit":20,"sha256":"RIGHT_SHA256"}}
{"name":"compare_functions","arguments":{"analysis_id":"A","left":"entry0","right":"0x1020","token_budget":1024}}
```

函数比较要求已分析，同一文件中按名称或地址选两侧。查看 `comparison.status` 及每侧 `instructions.status`；`normalized_match` 不代表调用目标相同。参见[当前目标的文件与函数比较](mcp-rizin.md#当前目标的文件与函数比较)。

## 比较两个已保存的分析版本

启用项目库后加载 comparison 和 project 工具族。先用 list_checkpoints 找到两个已分析的检查点。以下 ID、地址、路径和空槽号都需替换为实际值；地址为比较结果中对应侧的十进制分析地址。

```jsonl
{"name":"discover_tools","arguments":{"families":["comparison","project"],"load":true}}
{"name":"compare_checkpoints","arguments":{"left_checkpoint":1,"right_checkpoint":2,"limit":20}}
{"name":"migrate_checkpoint_metadata","arguments":{"left_checkpoint":1,"right_checkpoint":2,"left_address":4128,"right_address":4160,"path":"/tmp/new.exe","slot":1}}
```

第三行仅预览。检查 match、changes 和 conflicts；有冲突时不会发放 preview_id。确认匹配及变更后，原样重发第三行并在 arguments 中添加返回的 preview_id。成功返回新 analysis_id，变更仅在新会话生效。不要把 normalized_match 当作功能等价证明。
