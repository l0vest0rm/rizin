# Rizin 面向大模型的逆向工程 MCP

## 目标

`rz-mcp` 使用 Rizin/librz 作为逆向分析内核，通过 MCP stdio 为大模型提供低 token、可渐进展开的静态逆向接口。它不是 Rizin 命令行的透传层，也不执行被分析文件。

目标能力：识别目标、建立分析索引、查找函数和字符串、按 facet 检查函数、追踪引用和调用关系、读取少量字节，以及比较两个分析目标。

## 设计约束

- 纯 C 实现，直接链接 `librz`；必要时再增加独立 worker 进程隔离崩溃。
- MCP stdio JSON-RPC；请求和响应都是一行 JSON。
- 面向任务而不是面向 Rizin 命令。禁止暴露任意 `rz_core_cmd_str`、shell 或目标执行接口。
- 工具结果默认是 `summary`，支持 `detail`、字段投影和分页，避免把完整 CFG、指令和字符串一次放进上下文。
- 每个打开的目标拥有 `analysis_id`、generation 和 SHA-256 身份；返回值包含 `limitations` 与 `static_analysis: true`。
- 目标以只读方式打开；元数据修改、调试、模拟和写文件不属于第一阶段。

## 面向模型的工具

第一阶段工具：

1. `open_target`：打开目标并返回格式、架构、入口、规模和分析能力。
2. `close_target`：释放当前分析会话。
3. `target_session`：查询当前目标身份和忙闲状态。
4. `target_summary`：返回紧凑的全局概览，是打开目标后的首选调用。
5. `query_symbols`：分页查询 functions/imports/exports/strings/sections 等对象。
6. `inspect_function`：按 `summary/pseudocode/instructions/cfg/callers/callees/xrefs` facet 展开。
7. `inspect_address`：将地址解析为函数、basic block、指令、section 和引用。
8. `search_binary`：搜索字符串、字节、函数和导入。
9. `read_bytes`：读取受长度限制的局部字节。
10. `run_analysis`：使用 `fast/standard/deep` 等受控 profile，不接受任意配置脚本。

已增加与 ghidra-rs 工作流兼容但不复制其内部实现的入口：`binary_overview`、`query_inventory`、`function_view`、`list_segments`、`address_to_file_offset`、`inspect_native_instruction`、`procedure_references`。这些入口当前复用 Rizin 的原生结果，后续会逐步正规化 facet 和 limitations。

第二阶段：`compare_targets`、`compare_functions`、`explain_function`、`detect_capabilities`、受人工确认保护的 `rename_symbol` 和 `annotate_function`。

## 低 token 接口规则

- 默认字段只包含名称、地址、大小、类型和少量关系。
- 列表使用 `limit` 与 `next_cursor`，最大页大小由服务端限制。
- 详情使用 `facet`，禁止默认返回完整反编译、CFG、P-code 或原始 bytes。
- 对同一 `analysis_id` 缓存索引和函数摘要，重复查询不重新分析。
- 返回 envelope：`provider`、`operation`、`generation`、`target`、`result`、`limitations`、`static_analysis`。

## 安全和生命周期

- 只接受绝对路径，可选 SHA-256 校验；不跟随不受信任的外部分析路径。
- 单请求超时、请求/响应大小上限、同一 session 串行执行。
- 取消、EOF、Rizin 崩溃或超时后丢弃不确定 session。
- 不提供 `raw_rizin_command`、shell、`execute_target`、debug continue、write bytes。

`rz-mcp` 当前由 supervisor 进程启动 `--worker` 子进程承载 librz。supervisor 转发 stdio，120 秒无响应会强制回收 worker，`notifications/cancelled` 会丢弃当前 worker 并返回取消错误；worker EOF 后不会复用其 session。Windows 当前退回同进程模式，跨平台隔离仍需单独验证。

请求队列位于 supervisor，不位于 RzCore：最多保留 32 个请求；当前 worker 忙时新请求排队，worker 完成后按 FIFO 发送。一个 session 内不并行访问 RzCore，避免 seek、analysis cache 和临时 metadata 的数据竞争。worker 异常退出时 active/queued 请求都会收到明确错误，队列丢弃，supervisor 仅在 stdin 仍开放时启动干净 worker。

源码分层：`rz-mcp.h` 定义公共 session 契约，`mcp_session.c` 负责 Rizin session、工具路由和 JSON envelope，`mcp_supervisor.c` 负责子进程/队列/超时/取消，`mcp_main.c` 负责 worker 入口和平台选择。后续能力只应通过 session/tool 层增加，不再把协议、队列和 librz 调用混在同一文件。

## 当前实现状态

当前仓库已加入纯 C `rz-mcp` 协议层和第一批逆向工具：支持目标会话、分页符号查询、函数 facet、地址/字节检查、受控分析、比较、能力导入查询、SHA-256 身份、worker 隔离和 session-only 元数据。协议回归脚本会实际调用全部工具入口。多格式 fixture、DEX 多文档和语义能力分类仍按 TODO 继续完善。
