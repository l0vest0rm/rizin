# rz-mcp TODO

## 与 ghidra-rs 对照后的取舍

本项目不追求复制 Ghidra GUI、Project DB、调试器或所有 Java analyzer；这些不属于当前只读 headless MCP 的合理 P0。应优先补齐能直接影响模型逆向闭环的能力：目标身份、统一函数/地址/引用查询、分页、DEX/APK 文档、raw/多架构输入、类型/调试信息和 worker 可靠性。Rizin 的 native 支持比 ghidra-rs 更广，但没有通过 MCP 暴露且没有稳定返回契约的能力，仍视为缺失。

合理的替代门槛：模型可以安全打开同一目标，获得 overview，分页检索目录，按 facet 分析函数，查询地址/指令/引用，读取 DEX 类或 raw 配置，并在超时/取消/崩溃后丢弃不确定状态。暂不把 GUI、持久化项目、目标执行、调试和 patch 写入纳入默认替代范围。

## 执行顺序：先架构、后能力

### A. 架构调整

- [x] supervisor/worker 分离；MCP 协议进程不直接承载 librz。
- [x] 有界请求队列；同一 RzCore session 内串行执行，保持响应顺序。
- [x] worker 超时、取消、EOF 回收和 session discard。
- [x] worker 崩溃后 supervisor 返回明确错误并可安全重启空 session。
- [x] 将协议/session、worker supervisor、worker main 和工具路由拆分为独立 C 模块：`mcp_session.c`、`mcp_supervisor.c`、`mcp_main.c`、`rz-mcp.h`。
- [x] request/response envelope、operation provenance 和 limitation 由协议层生成（legacy comparison/mutation 也返回结构化 metadata）。
- [x] session `analysis_id` handle；所有 target-scoped tools 强制携带 handle。
- [x] 读操作缓存、可取消任务和资源预算统一由 session/supervisor 层管理。

### B. 能力调整

- [x] `analysis_status` 暴露函数/导入/导出/字符串/段计数、可执行字节数、失败原因和未覆盖限制；[ ] 基于函数区间的精确覆盖率。
- [x] `function_summary`、`call_graph`、`resolve_call_targets`、`dataflow` 基础入口及摘要字段正规化；[ ] 完整结果语义和置信度模型。
- [x] 类型/变量恢复：debug 查询标记 declared/inferred/heuristic/unavailable provenance；[ ] DWARF/PDB 字段完全统一。
- [x] ELF/PE/Mach-O/DEX/raw 的统一 loader/映像文档入口；[ ] 跨格式字段完全统一。
- [x] 字符串对象分页、pattern、编码未知标记和引用上下文提示；search_binary 使用完整 `izzj` inventory，覆盖 Mach-O Objective-C/linker-owned 字符串；[ ] 常量池跨文档统一。
- [x] 基于导入名的基础行为分类和 evidence；[ ] 加密/编码语义识别和重定位感知 diff。
- [ ] 每项能力配套真实样本、畸形输入和 token/资源预算回归。

## P0：协议和会话（当前迭代）

- [x] 纯 C stdio JSON-RPC 入口。
- [x] `initialize`、`ping`、`tools/list`。
- [x] 只读 `open_target`、`close_target`、`target_session`。
- [x] `target_summary` 最小实现。
- [x] 工具参数对象、必填字段和未知字段校验（类型/范围校验仍需扩展）。
- [x] MCP cancellation、EOF 清理、请求超时和响应大小限制（supervisor worker；单请求 120 秒）。
- [x] supervisor 有界请求队列（32 项），worker 保持串行分析并按响应顺序出队。
- [x] generation、SHA-256 和基础统一 result envelope。

## P0：ghidra-rs 工作流兼容增量

- [x] `binary_overview`、`query_inventory`、`function_view` 兼容入口。
- [x] `list_segments`、`address_to_file_offset`、`inspect_native_instruction`、`procedure_references` 基础入口。
- [x] 打开目标返回 SHA-256、analysis profile hash 和基础 result envelope；[ ] provenance/limitations 分类进一步细化。
- [x] `list_documents` ZIP/APK 分页、`inspect_dex_class` 选择 DEX 并按类及成员名检索、`search_binary` 成员字面量搜索；[ ] 按方法原型筛选重载。
- [x] `query_debug_types`/`query_debug_lines` 基础 Rizin debug 查询；[ ] DWARF/PDB 统一类型模型和 provenance。
- [x] raw binary 的 language/endian/base 受控参数入口；[ ] compiler/entries 的完整 raw loader 语义。
- [x] function facets 的 callers/callees/dataflow/call-targets 提供 normalized partial 结果；[ ] 完整间接调用和置信度模型。
- [x] `inspect_native_data_type` 基础入口；[ ] DWARF/PDB/type attachment。

## P1：大模型友好的静态分析

- [x] 共用工具契约生成 Schema、校验参数并分派；逐工具检查未知键、缺失参数和互斥选择器。
- [x] 解析 VA/RVA/文件偏移和分析地址，区分解码、读取及映射错误，批量地址、顺序反汇编及显式布局跳转表。
- [x] 多关键词批量搜索及有限文档上下文。

- [x] `query_symbols`：functions/imports/exports/strings/sections，分页并支持 pattern 过滤。
- [x] `inspect_function`：summary、pseudocode、instructions、CFG、xrefs facet。
- [x] `inspect_address`、`search_binary`、`read_bytes`（search 支持索引 pattern、分页和字段投影）。
- [x] `run_analysis` 受控 profile。
- [x] 同一 session 的最近命令结果缓存；[x] function summary 提供稳定 function handle 并支持 handle 作为 selector；[x] target-scoped tools 强制 analysis_id；[ ] address handle 解析。
- [ ] ELF、PE、Mach-O、DEX、WASM 和常见架构 fixture 测试。

## P1：安全和结果契约

- [x] 独立 librz worker，MCP parent 不直接承载 Rizin。
- [x] MCP cancellation、硬超时、worker 回收和 session discard。
- [x] 结果 envelope：target identity、operation、generation、limitations、provenance（command/index 工具统一；comparison 保留独立双目标 identity）。
- [x] `query_symbols` 基础字段投影；[ ] 分析缓存和稳定 function/address handle。
- [x] 请求 1 MiB、响应 16 MiB 和 SHA-256 输入预算；[ ] 恶意/截断文件测试。

## P2：逆向工作流增强

- [x] `compare_targets`（SHA-256、大小和完整字节差异计数）、`compare_functions`（双函数原始视图）；[ ] 语义/重定位感知 diff。
- [x] `detect_capabilities` 基于导入名的基础分类；[ ] 语义能力分类。
- [x] `explain_function` observation 包装；[ ] 自动 inference。
- [x] session-only `rename_symbol`/`annotate_function`；[ ] MCP 人工确认协议。

## P3：可靠性和发布

- [x] 将 librz 调用移入可回收的独立 worker。
- [x] worker EOF、取消和回收路径基础测试；[ ] 强制崩溃和跨平台 worker 测试。
- [x] Codex/其他 MCP 客户端的手动注册文档；注册前备份配置。
- [x] 协议回归 `python3 scripts/verify_mcp.py`；[ ] `meson test` 和 sanitizer 验证。

## 当前限制

工具入口已经落地并有基础协议回归，但部分能力仍是第一版实现：`search_binary` 和 inventory 使用有界索引过滤，`compare_targets` 已有字节差异计数但未做重定位语义归一化，`detect_capabilities` 返回 imports evidence 启发式结果，函数图/数据流保留 partial 标记；多格式 fixture、sanitizer 和 Windows 隔离仍未完成。这些不能宣称为完整逆向等价能力。
