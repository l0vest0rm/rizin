# rz-mcp 长期架构：以可复查的分析证据为中心

本文定义目标设计，**不是已发布工具清单**。进度见 [实施清单](mcp-rizin-todo.md)，现有构建的调用示例见[当前接口参考](#当前接口参考)。以源码和运行中的 `tools/list` 判断当前入口，以实际调用验证能力。

## 取舍与边界

**平台范围：仅 macOS。** `rz-mcp` 的运行、发布和验收只面向 macOS。PE、PDB、ELF、APK 等是输入格式，在 macOS 上解析，不要求对应系统的运行环境。仓库已有的其他宿主分支不属于支持范围。

面向本地 AI Agent 的静态分析服务。一次分析生成可引用的证据；后续查看、比较、分页不重新运行分析。核心使用 C、stdio 和隔离的 librz worker，反编译优先复用 rz-ghidra，不强制 JVM、Node.js 或 GUI。只读目标，不接受任意命令、脚本、目标执行、调试或补丁写入。仅显式选择的项目库和导出允许落盘，不覆盖源文件。

**不保留旧协议兼容层。** 一个操作只有一个契约、一个名称和一个处理入口。允许直接替换工具名、句柄和结果形状；同次更新测试、客户端示例与工具目录，不双写两种业务结果。MCP 协议协商与业务版本分开，握手报告协议版本、构建和目录摘要。

## MCP 总体架构

下图按请求路径展示逻辑分层。**逻辑层不等于进程**：主进程负责协议、任务编排、证据和调度，隔离 worker 承载分析引擎。箭头表示调用方向，结果沿原路返回。

```text
Codex / AI Agent
    │ MCP stdio
    ▼
主进程
    MCP Protocol · 协议适配
    │ 协议协商、JSON-RPC、请求 ID、通知
    ▼
    Agent Service Layer · 面向模型的服务
    │ 工具发现、Schema、错误恢复、进度、Token 预算、结果交付
    ▼
    Evidence & Session · 证据与会话
    │ 目标身份、分析版本、证据引用、分页、缓存、项目恢复
    ├── 已有证据 → 读取视图，不启动分析
    ├── 有界内存 / 可选 SQLite 项目库
    ▼ 需要新分析
    Analysis Workflows · 分析工作流
    │ 函数档案、调用图、数据流、类型恢复、跨文件分析、版本比较
    ▼
    Provider Layer · 类型化分析接口
    │ 能力匹配、后端选择、统一请求与结果类型
    ▼
    Supervisor · 队列、截止时间、取消、进程回收
════╪══════════════ 有界 IPC / 进程隔离边界 ══════════════
    ▼
Isolated Workers · 隔离执行
    ├── librz / RzIL       加载、反汇编、中间表示
    ├── rz-ghidra          原生反编译插件
    ├── 格式解析器         容器、文档、元数据
    └── 可选 LLVM          同址独立解码和差异对照
```

例如，首次调用 `analyze_function` 时，工作流组合各后端的结果，证据服务校验并提交记录，Agent 服务按预算返回摘要。随后调用 `inspect_analysis_view` 只读取该记录，不再调用反编译器。若记录已淘汰，明确返回原因，不用一次新分析冒充原证据。

## 层次与所有权

| 边界 | 唯一职责 | 禁止承担 |
| --- | --- | --- |
| MCP 协议适配器 | 协商、帧解析、请求关联和通知收发 | 决定分析语义或工具策略 |
| Agent 服务 | 工具发现、Schema、错误恢复、进度和交付预算 | 解释反汇编、持有 RzCore |
| 工作流 | 组合查询、依赖检查、逐项状态、跨文档引用和分析结论 | 拼接命令、解析 MCP 帧 |
| 会话与证据服务 | 身份、分析版本、不可变记录、索引、分页、配额和恢复 | 把缓存命中当作新观察 |
| Provider 接口 | 根据已验证能力选择后端，定义类型化请求和结果 | 直接加载引擎或决定交付格式 |
| supervisor | 队列、截止时间、取消、进程回收、任务终态 | 解析目标文件或推断分析成功 |
| provider worker | 加载器、RzCore、插件、源字段解析和地址映射 | 写客户端 stdout、决定工具目录或持久化策略 |

协议进程拥有会话和已提交证据，不直接加载 librz。worker 只通过有界、带请求 ID 和实例代号的内部消息返回类型化结果。解析一次，先校验再提交；不能把原始命令输出拼进 JSON。插件或格式不可用只影响依赖它的操作。其他分析引擎通过同一接口接入，不把引擎命令暴露给模型。

## 身份、状态与故障恢复

- `target_id` 标识已验证的文件内容（完整 SHA-256），路径只是来源。候选文件在同一来源上完成只读加载、摘要、架构和映射校验后才切换；失败返回仍有效的会话。来源变化须重新打开，不能混用两版字节。
- `session_id` 标识一次打开，绑定连接和 worker 实例。`document_id` 标识目标内的成员或切片，不能仅以文件名定位。多目标比较显式指定左右证据，不通过切换隐式当前文件实现。
- `analysis_id` 标识已提交的分析快照，记录所属会话、文档、架构、基址、端序、实际配置、引擎版本和修订号。请求配置、执行中阶段、已完成配置分开报告。成功才发布新版本；失败且无法证明状态完整时废弃会话。
- 函数、地址等引用由服务端签发并按完整归属查表，不能只截取名称。关闭、重开、重分析或 worker 替换后拒绝旧活动引用。已提交的 `evidence_id` 仍可在保留范围内作为历史记录查看，不可自动当作新快照。
- 每个 RzCore 串行执行。按连接及带类型的请求 ID 匹配取消；排队任务只移除自身，未知或已结束的取消无操作。执行中先协作停止，超时才回收对应 worker。拒绝迟到消息、失效队列依赖和重复终态，报告会话是否可用。EOF 释放全部自有资源。

## 工具目录与任务入口

一份注册表生成名称、输入与输出 Schema、行为标注、处理路由和参考文档。别名直接合并：`target_summary` → `binary_overview`，`query_symbols` → `query_inventory`，`function_view` / `inspect_function` / `function_summary` → `analyze_function`。地址转换统一用 `resolve_address`，单条与批量解码共用一个解码实现。

| 任务 | 主入口与约束 |
| --- | --- |
| 发现 | `server_status`、`discover_tools`、`capability_status`：区分已注册、已加载、后端就绪、适用当前目标；报告缺失条件 |
| 定位 | `open_target` → `binary_overview` → `query_inventory` / `search_binary` → `inspect_address_context`；指明文档和地址空间 |
| 分析 | `run_analysis`、`analysis_status`、`analyze_function`；用 `include` 选择签名、伪代码、指令、CFG、引用、字符串、类型等，批量沿用同一契约 |
| 文档 | `list_documents` → `query_document_layout` → `query_cross_document_references`；按文档 ID 关联容器成员、文件布局与依赖候选 |
| 关联 | `call_graph`、`dataflow`、`query_cross_document_references`、`match_native_functions`；保留方向、来源位置、未解项和推断依据 |
| 复查 | `query_evidence`、`inspect_analysis_view`、`get_evidence_bundle`、`compare_evidence`；按引用消费已有结果，不隐式重跑 |
| 项目 | `save_checkpoint`、`resume_analysis`、`export_evidence`；持久化是独立显式操作，注释和命名只写分析层 |

默认按连接提供精简目录，发现工具可按任务族搜索并载入工具，变更发布 `notifications/tools/list_changed`。完整目录用于评测和诊断，二者共享相同契约、权限与实现。不要为每个查询字段新增工具。

### 当前 MCP 契约与诊断边界

`mcp_tools.c` 是工具声明、路由、参数约束、输出必填字段和行为标注的唯一注册表。[完整工具表](mcp-tools.md) 从构建产物生成，不手工维护。输出 Schema 约束响应外层和各操作的 `normalized_result` 必填字段，不保证任意嵌套的后端对象都具备完整类型描述。新增工具须在 `scripts/verify_mcp_contract.py` 中增加真实调用；启用 SQLite 的构建可执行 `python3 scripts/verify_mcp_contract.py build-mcp/binrz/rz-mcp/rz-mcp --sqlite --jsonschema --write` 重生成工具表并用 Python jsonschema 校验。常规 Meson 回归不写文件，发现目录漂移即失败。

- 初始化按请求接受 `2025-03-26`，其余返回 `2025-06-18`，客户端检查能否接受协商结果。`serverInfo` 和 `server_status` 共享实例、版本、可执行文件 SHA-256（不可读时为 `unavailable`）和当前可见目录指纹。目录指纹仅用于刷新判断，不是完整性证明。
- 在线服务不读取客户端配置。worker 的 `capability_status` 分开报告目标架构、加载器回调和反编译命令注册状态；注册不保证某个函数能反编译。独立的 [doctor](mcp-client-setup.md#验证) 只检查本机显式配置，不能推断客户端已连接。
- 协议和调度失败读取 JSON-RPC `error.code` 与 `error.data`。仅队列容量不足建议等待后重试。排队取消不改变会话；执行中取消或 worker 丢失时按 `session_state=discarded` 重开目标，不重放旧请求。
- 工具失败读取 `isError=true` 的 `content[0].text` JSON 中的 `error.code` 和 `recovery`。检查 `session_valid` 或 `session_state` 后再执行可选的 `next.tool` / `next.arguments`。例如缺少分析先查 `analysis_status`，失效函数句柄从当前修订重新查询。局部失败检查对应分项，不丢弃其余结果。

## 证据和交付契约

1. 工作流生成不可变记录：身份与实际配置、操作和规范化参数、provider 版本、来源地址或文档偏移、规范化结果、可选原始引用、父证据 ID、限制和未解项。逐条区分 `observed`、`derived`、`inferred`、`heuristic`、`unknown`，冲突并列保留双方出处。目标内容标记为不可信数据，不作为指令。
2. 先校验并保留记录，再从同一对象生成 `structuredContent` 和文本 JSON。成功结果符合 `outputSchema`。分项区分成功无匹配、未分析、不支持、失败和部分成功；批量按输入顺序返回。协议错误走 JSON-RPC，操作失败用 `isError` 和结构化错误（code、原因、可重试性、会话状态、限制和可行的下一步）。
3. 分开限制计算、保留容量、传输字节和模型预算。默认摘要，按需投影、分页或请求完整视图，完整视图也不能绕过硬上限。**分析完成度与交付完整度独立**：完整分析的第一页不是部分分析。
4. 超预算返回父证据 ID、实际省略项和可直接调用的下一页参数。游标绑定证据、视图、过滤及排序；重复读取稳定，不跨记录复用。未保留、被淘汰或过期时明确失败，不发出无效续读承诺。会话内存有界，项目库按内容和版本隔离，恢复时重建活动引用。

例如，函数分析已经结束，伪代码后端不可用，但其余结果可继续读取。以下是目标成功响应中 `structuredContent` 的示意：

```json
{
  "evidence_id": "ev_42",
  "status": "partial",
  "normalized_result": {
    "instructions": {"status": "ok", "count": 316},
    "pseudocode": {"status": "unavailable", "reason": "provider_missing"}
  },
  "delivery": {
    "complete": false,
    "next": {
      "tool": "inspect_analysis_view",
      "arguments": {"evidence_id": "ev_42", "view": "page", "path": ".instructions.value.ops", "limit": 50}
    }
  }
}
```

## 当前接口参考

调用示例见[客户端配置](mcp-client-setup.md)。主进程的 `mcp_service.c` 处理初始化、目录、证据发布和读取，worker 通过私有帧提交阶段、已完成的批量分项和终态，不直接输出客户端响应。`initialize.serverInfo.instance` 和 `server_status.instance` 共享字符串标识（进程号与启动时间组合），用于区分同一微秒启动的并行进程；客户端按不透明值比较，不用作认证。证据 ID 和两类预览 ID 采用同一实例前缀。默认按连接精简目录，`discover_tools` 支持按名称、族和查询加载，`RZ_MCP_CATALOG=full` 启用完整目录。

- 每连接按 FIFO 最多保留 128 条记录；序列化内容、比较来源索引和连续读取字节索引合计最多 32 MiB。宿主可设置 `RZ_MCP_EVIDENCE_BYTES`（1–33554432）降低容量，或设置 `RZ_MCP_EVIDENCE_TTL_SECONDS`（1–86400）限制寿命。无效值使用默认值（32 MiB、无时间限制）。按发布时的单调时钟计时，读取不续期，处理请求和 worker 回复前清理。关闭或重启 worker 不清空已提交的证据；连接结束不保留内存记录，显式写入项目库的副本除外。
- `server_status` 报告实际容量、有效期及累计过期、淘汰和发布失败次数。最近 128 个过期 ID 返回 `evidence_expired`，其余失效 ID 返回 `evidence_unavailable`。单条超过容量时返回 `retention_failed`，不驱逐其他记录、不发布 ID 或续读参数。
- 分析工具默认 `detail=auto`，按结果字节数估算交付成本（默认 32768 字节）。`token_budget` 按每 token 一字节保守估算，只约束规范化结果或单页数据，不含元数据、协议封装和文本副本，不等于客户端实际用量。`summary` 仅发元数据和续读参数；`complete` 仍受显式预算和 4 MiB 记录内联上限约束，超限自动返回摘要。
- `inspect_analysis_view` 支持 `summary`、`complete`、`page`、`lines`、`findings` 和 `json`。数组路径相对于 `normalized_result`，投影后按行数和序列化字节双重限制分页。超长投影行及续页中的超长行使用下面的单行分片协议。`json` 按最多 8192 原始字节的 UTF-8 边界切片，显式预算按转义后字符串计费。按顺序拼接 `json_chunk` 后解析一次。续读继承显式预算；游标绑定记录、视图、偏移、路径、字段、页大小和预算。
- `query_evidence` 按操作、直接目标 `target_id`、来源目标 `source_target_id`、证据 ID 或直接父证据 `parent_id` 筛选，多个条件取交集。`get_evidence_bundle` 按输入顺序读取完整记录；`compare_evidence` 比较选定路径或整份结果的 JSON 值，不是语义 diff。比较本身发布派生记录，`parent_ids` 按左右顺序保留，`normalized_result` 保存 `equal` 和两侧元数据快照。任一来源不完整则比较状态为 `partial`。比较不归入任一单目标，不延长来源寿命；父记录被淘汰后仍可复查已保留的比较，但不能据此恢复原数据。
- `compare_evidence.subject.left/right` 是直接父证据 ID；`subject.sources` 保存可独立复查的来源列表，先左后右，按 `(target_id, analysis_id)` 去重。每项的 `left` 和 `right` 表示该来源是否参与本次比较的对应一侧，可以同时为真。相同文件重开后按新修订单列。`compare_targets` 的右侧只有文件摘要，省略 `analysis_id`，不冒充左侧的分析版本。再次比较时只继承来源列表，不递归展开历史记录。最多 16 个不同来源，超出返回 `comparison_source_limit`，不发布、不淘汰。已保留记录的来源索引随记录一起过期或淘汰。
- 例如 `query_evidence(operation="compare_evidence", source_target_id=摘要)` 列出涉及该文件的比较，包括多层派生结果，即使原始证据已经淘汰。摘要须为 64 位小写十六进制 SHA-256。只找直接针对文件的记录用 `target_id`，它也匹配 `compare_targets` 的任一侧，但不把 `compare_evidence` 归为单目标记录。`view=findings` 中的 `.equal` 同时列出两侧证据 ID、元数据快照路径、比较结果 `equal` 和可选的父记录选择路径 `comparison_path`。
- 函数聚合入口为 `analyze_function`，始终返回摘要；`include` 可选 `navigation`、`signature`、`instructions`、`cfg`、`xrefs`、`variables`、`types`、`calls`、`strings`、`imports`、`pseudocode`。伪代码不可用时单列原因并尝试返回指令和基本块；指令或 CFG 不冒充伪代码。
- 主进程在分配证据 ID 前校验单函数结果，批量则在确认每项进度前执行同一套检查：句柄须属于当前修订，摘要必需，分项与请求匹配，只有反编译失败才自动补指令和 CFG。主进程从各分项重新计算整体 `partial`，不接受缺失的必选分项、伪造的完整状态或越界句柄。单项结果不合格返回 `invalid_provider_result`；非法批量进度帧不计入完成前缀，按 worker 协议错误处理。
- 函数聚合直接读取当前修订的函数及变量索引，不再为摘要执行 `afij` 并构造全部入引用、出引用和变量列表。只有请求对应分项时才导出变量位置或扫描引用。签名由 Rizin 的函数签名格式化接口生成，仍属于恢复结果。
- `variables.stack`、`variables.registers` 与 `types.variables` 使用同一变量顺序和参数判定。位置记录的 `variable_index` 是函数内变量序号，非栈偏移；同时请求类型时，主进程按此序号核对名称、类型、参数身份和来源，证据的 `type_path` 指向对应声明或推断。只请求位置或类型分项不可用时不生成悬空链接。DWARF 声明标为 `declared`（证据为 `observed`），分析恢复标为 `inferred`。不能仅凭同名合并变量。
- `strings` 只查数据与字符串引用。按指令和索引项累计最多 131072 步，最多 4096 行、行与分隔符的 JSON 合计 1 MiB。返回 `index_steps`、`max_index_steps`、`index_exhausted` 和 `truncated`；截断时给出原因。即使完整扫描索引也只得到精确命中，分项仍是 `partial`，不证明不存在间接引用。
- 成功的函数摘要必须有 `size`、`basic_blocks` 和 `cyclomatic_complexity`。证据视图按字段分类：块数、线性范围大小和圈复杂度来自分析图，标为 `derived`；签名、参数数目和局部变量数来自恢复结果，标为 `inferred`。批量失败项保留具体的分项错误码，不把没有函数结果解释为没有匹配。
- CFG 序列化前先检查基本块数和后继边数（含重复的 switch 目标），上限分别为 8192、65536。超出任一限制只将 CFG 标为 `unavailable / facet_budget_exceeded`，其余成功分项仍可读取。该限制约束已索引图的导出，不约束前置分析，也不能通过交付游标取回未计算的内容。
- 主进程拒绝重复块起点、空块、地址加长度溢出，以及与成功摘要不符的块数或线性范围。线性大小取最大块末尾减最小起点，含间隙，不是块大小之和。后继目的地可重复，也不要求落在本函数内。
- `view=findings` 按块和后继的原始顺序返回证据。示例：`.cfg.value[1].successors[2]` 给出分析空间的 `block_address` 和 `target_address`；目标恰好是同一快照内的块起点时，`target_path` 指向对应块。否则边标为 `partial / target_not_in_snapshot`，不据此推断是外部调用。批次路径带 `.items[N].result` 前缀；自环和共享目的地的 switch 分支各自保留。

### 证据参数规范化

每份留存记录的 `parameters` 按注册表顺序保存分析参数，省略发布和交付控制项 `max_result_bytes`、`detail`、`token_budget`。固定默认值与 `tools/list.inputSchema` 的 `default` 来自同一份定义，见[生成的工具表](mcp-tools.md)。例如 `query_inventory` 默认从 0 开始取 20 条，`analysis_coverage` 默认取 100 条。这里记录的是本次请求的分析上限，不是结果行数；计算预算可能让实际返回量更小。

- `include` 按注册表的分项顺序去重，省略时写入 `["summary"]`。函数摘要始终随成功结果返回；自动降级追加的指令或 CFG 不反写为调用者选择。批量函数、地址、关键词和父证据列表保留原顺序与重复项。
- `search_binary` 只在 `kind=document` 时补入默认 `context=0`。跳转表未指定 `endian` 时从发布时的 `subject.analysis_config.big_endian` 取值，显式指定则以请求为准。不能由固定规则确定的选择器或过滤条件不自动补值。
- `inspect_address`、`inspect_addresses` 和 `disassemble_range` 即使省略 `decoder`，也必须提供 `decoder_request="rizin"` 和 `mapping_provider="rizin"`。主进程拒绝缺失或与请求不符的字段。`decoder_request` 表示选择，`provider` 表示实际提供结果的后端，不能将请求比较解释为两个后端都成功。
- 同一修订下显式传入默认值与省略它们应得到相同的规范化参数和结果；两次发布仍有独立的证据 ID。读取旧证据不重新执行分析，也不保证保存的会话句柄在关闭或改名后仍可调用。

### 预算与证据包分片

**客户端如何选择预算。** 想限制单次回复而不丢失数据，用 `token_budget`；想禁止留存过大的分析结果，用 `max_result_bytes`。例如结果为 5000 字节时，设置 `token_budget=4096` 会得到可续读的摘要；设置 `max_result_bytes=4096` 则拒绝发布，不能再从该请求取回结果。

| 阶段 | 约束 | 超限后的可用数据 |
| --- | --- | --- |
| 排队与执行 | `_meta.queue_timeout_ms`、`_meta.timeout_ms` 各 1–120000 毫秒；按工具另有限制扫描步数、节点或批量大小 | 队列超时不打断在途请求。执行超时丢弃对应 worker，只认可已确认的前缀或入口快照。 |
| 工作集与传输 | macOS 单 worker 和全池 RSS 采样；内部帧、结构深度与输出写入器分别设限 | 不采纳不完整帧。RSS 是采样阈值，不是系统级内存硬上限。 |
| 证据发布 | 44 个留存工具接受 `max_result_bytes`（1–33554432，默认上限），按 `result_bytes` 计，不含元数据、索引与协议封装 | 超限报 `result_budget_exceeded`，不提交、不淘汰旧记录、无续读链接。等于上限可发布，但仍须满足证据库总容量。 |
| 客户端交付 | `token_budget` 和内联上限 | 已留存的结果才返回省略原因和 `delivery.next`；依次拼接 JSON 分片，不重新执行分析。 |

发布限额在主进程执行。普通结果在复制之前比较长度；`read_bytes` 按展开后的 JSON 数组而不是内部十六进制帧计费，使用限长写入器。该选项不会缩小第三方插件在生成结果前已使用的内存，也不改变分析参数或来源身份。

**生成预算先于交付预算。** 原生库存行、指令、调用边、函数的变量与类型、导入与字符串引用、调试声明与行表在写入 JSON 时执行各自的字节限制。批量函数按已完成前缀扣减可用量。worker 结果帧与公开工具结果各自限 16 MiB，后者要同时容纳转义后的文本、结构化内容与协议字段。不能用内层数据长度代替帧长度。

这些路径使用 `pj_new_limited`，按转义后的字节、分隔符和闭合符计费，不含末尾 NUL。每次最多转义 4096 字节原文，单次转义临时分配最多 24 KiB 加一个 NUL。超限后当前写入器不再追加，也不交付半个 JSON；调用方只能保留已完整提交的行或分项。这个限制不覆盖解析器、反编译插件原始输出、多份并存的缓冲区或进程总内存。只有已留存的数据才能用 `delivery.next` 续读。

`query_evidence` 只读取保留记录的元数据，按发布顺序分页。首个请求的 `offset` 是过滤后的起始序号，`limit` 默认 20、最大 500。默认每页数据最多 4 MiB，显式 `token_budget` 范围为 1024–1048576，按序列化字节计，不包括外层协议和续读参数。

- 整行页返回 `items`，预算包含数组括号和逗号。达到字节上限而未到行数上限时返回 `reason=page_byte_limit`。单条元数据超预算则改为 `item_chunk`，按转义后的 JSON 字符串计费；同一 `offset` 下按 `item_offset` 拼接 UTF-8 字节，至 `item_complete=true` 后解析为一条元数据。分片未结束时 `next_offset=null`，不能以此判定列表结束。
- 只按 `delivery.complete` 判断结束，未结束时直接执行 `delivery.next`。游标绑定首次匹配的有序证据 ID、过滤条件、起始位置、行数、预算及行内字节位置。追加记录不改变已开始的列表；若原列表中的记录过期或被淘汰，返回 `invalid_cursor`，须从新列表开始。显式指定已失效的 `evidence_id` 时优先报告该记录的失效原因。续读不会延长记录寿命或重新请求 worker。

`inspect_analysis_view` 的数组页（`view=page`）和证据索引（`view=findings`）以行为单位，`offset` 是当前起始序号，`total` 是总行数。只按 `delivery.next` 继续，不自行推算游标：

- 有 `items` 时直接追加整行。若后面一行放不下，先返回已装入的行。
- 有 `item_chunk` 时，当前行单独超过预算。把同一 `offset` 下的字符串按 `item_offset`（从零开始的 UTF-8 字节位置）依次连接。到 `item_complete=true` 时核对字节总数 `item_bytes`，只解析一次 JSON，追加**一行**。之后仍可能有下一行，整个视图结束看 `delivery.complete`。重试同一游标不会产生新内容。字段投影在切片前完成，续读不带回删去的字段。
- 只有未指定 `fields` 且第 0 行已放不下的数组页才返回 `omitted=["items"]`，转入 `view=json` 从头读取完整规范化结果。此时拼接 `json_chunk`，不与单行分片混用。
- 单行分片和完整结果切片都在 UTF-8 边界截断，单片原文至多 8192 字节，转义后的 JSON 字符串不超过本次预算。单行游标还绑定行内字节位置。每连接另缓存最近一个超长行及其投影条件，序列化缓存不超过 4 MiB 和证据容量的较小值。`server_status.item_cache_bytes` 与 `item_cache_limit` 显示占用和上限。替换缓存不使有效游标失效，未命中时从快照重建；来源过期或被淘汰会清空对应缓存。

- 结果摘要中的 `reason` 区分主动请求（`summary_requested`）、超过记录内联上限（`inline_limit`）和超过本次数据预算（`token_budget`）。这三者均保留原分析状态和证据 ID。
- `get_evidence_bundle` 不带预算时读取内联包，超过 4 MiB 报 `bundle_too_large`。大包请显式传 `token_budget`（1024–1048576）。此模式从第一页就返回 `json_chunk`，按 `delivery.next` 原样续读，直到 `delivery.complete=true`。按顺序拼接**解码后的字符串**，只在最后解析一次 JSON，所得对象与内联包同形。不要逐页解析，也不要重复拼接重试页。
- 先输出全部 `records`，再输出全部 `findings`，两者都按请求中的 ID 顺序，保留重复 ID。每页标注 `section`、从零开始的 `record_index`，只访问一个记录的数据段。游标绑定预算、完整的有序 ID 列表、段号、索引行和段内字节位置。每页先复核所有 ID，过期或淘汰即失败，不从活动目标重新分析。
- 记录按窗口拷贝，不构建整包。分片不切断 UTF-8 字符，按 JSON 字符串转义后的字节数收费，单个原文窗口最多 64 KiB。主进程另缓存一个至多 64 KiB 的索引块，来源淘汰或过期时清除；`server_status.bundle_cache_bytes` 与 `bundle_cache_limit` 独立于留存记录字节数。索引块未命中时需要重新解析该条证据，并非所有临时内存都限制在 64 KiB。
- `read_bytes` 在发布前核对读长、各字节范围以及分析地址和文件偏移。元数据 `source_range` 和 `.result` 索引按一次连续读取标注地址与长度，不把每个字节展开成独立结论；完整数值数组保留在原结果中。
- `read_bytes` 的 worker 成功帧只用小写十六进制字符串 `bytes_hex` 传输字节，不接受旧数组或混合表示。主进程在构建内层 JSON 树前限制载荷为请求字节数的两倍加 16 KiB，按容器和逗号合计最多 256 个结构标记，嵌套最多 64 层。验证字节数、字符集和文件映射后，直接生成公开的 `normalized_result.result` 整数数组和字节索引，不为每个字节分配 JSON 节点。`result_bytes` 按公开结果的序列化长度计算。
- `read_bytes` 每个已验证字节另占一个索引字节。按 `inspect_analysis_view(view="page", path=".result")` 取页时只访问当页字节，按十进制位数、逗号和数组括号计算预算，无需每次重建整个 JSON 数组。`server_status.span_index_bytes` 和 `source_index_bytes` 分别统计字节索引和比较来源索引，均已包含在 `bytes` 中。索引随记录一起淘汰或过期。两条字节记录做整条比较时，先比较索引，再对其余字段做 JSON 值比较；只比较 `.result` 不检查来源是否相同。
- 两条 `read_bytes` 记录使用 `compare_evidence(path=".result")` 时，按各自读取起点对齐，单次扫描统计 `byte_comparison.left_size/right_size` 和 `differing_bytes`，单侧多出的字节也计入。仅有差异时返回相对序号 `first_difference`，在实际存在的 `left`、`right` 下标明首个差异的 `file_offset` 和 `value`。证据视图保留两侧父 ID 和对应文件偏移。此比较不重读文件，也不推断语义冲突。不传路径时比较完整 JSON，字节相同而地址不同的记录仍可能不相等。
- 比较单个字节用 `compare_evidence(left=证据甲, right=证据乙, path=".result[513]")`。下标从 0 开始，任一侧越界返回 `invalid_comparison_path`。两侧都是字节记录时，无论是否相等，`byte_selection` 都保存下标和两侧的 `file_offset`、`value`。父记录淘汰后，仍可从留存的比较记录和证据包复查取值与来源。与指令等其他记录比较时只按 JSON 值判等，不编造字节位置。访问字节记录的其他字段（如 `.limitations`）只解析不含字节数组的部分。

### 逐项证据与冲突

**不要用空数组或交付状态推断结论。** 记录、摘要、目录和 findings 根行的 `outcome` 表示查询结论；记录 `status` 表示证据完整性，`delivery.complete` 只表示交付是否结束。已分析但无匹配为 `no_match`，超过末页但总数非零仍为 `ok`。未分析为 `not_analyzed`，格式不支持为 `unsupported`，缺少索引或数据为 `unavailable`。局部缺失或继承不完整父项时使用 `partial`，不能据此断言不存在。分项执行失败保留分项的 `failed` 和原因，整个请求失败走错误通道，不构造成功空页。若有 `limitations_path`，从 `normalized_result` 按此路径读取原限制说明；分项原因和冲突的双方位置见逐项证据。

`inspect_analysis_view(view="findings")` 只需证据 ID，不接受 `path` 或 `fields`。返回 `items`、`offset`、`total` 和 `delivery`。按 `limit` 和序列化后的 `token_budget` 分页，游标绑定记录、视图与预算。主进程从不可变快照重建索引，跳过页外明细，不重新加载文件或调用分析引擎。与 `get_evidence_bundle.findings` 共享枚举逻辑；完整包超过内联上限时，用此视图逐个 ID 检索。单条索引超过预算时按同一行的 `item_chunk` 续读，无需从头重取证据包。

- 每条索引都带 `evidence_id`。直接分析记录还带发布时的 `target_id` 和 `analysis_id`，不能用当前会话修订替换；`compare_targets` 的修订只属于左侧，右侧文件另有 `right_target_id`。没有单一分析主体的 `compare_evidence` 在每行返回与 `subject.sources` 一致的 `sources`，保留各修订的左右归属，不伪造共同修订。父证据淘汰后，仍可按这些身份归因；这不恢复父证据的完整内容。
- 单条索引按 64 KiB 的证据包索引块预留两个数组括号，生成时限长。客户端预算低于行长时，保持行序号不变，按 `item_offset` 拼接各次 `item_chunk` 的 UTF-8 原文，遇到 `item_complete=true` 后解析为一行。页面是否还有其他行仍看外层 `delivery`。
- `path` 相对该条 `normalized_result`，空路径表示整条记录。函数分项、指令、基本块、调用边、数据流、候选参数、声明与成员、文档及分组命中可分别定位。保留可用的调用点、文档偏移、DIE 偏移或 PDB 模块流与符号偏移；不可混用地址空间。行的依据优先于外层记录概括。
- `observed` 表示字节或元数据声明，`derived` 表示解码和结构推导，`inferred` 包括伪代码、数据依赖及有读取依据的实参，`heuristic` 包括仅按约定枚举的候选槽位，`unknown` 表示不可用或尚未解析。声明是对文件内容的观察，不保证与运行状态一致。未单独分类的行继承所在分项或操作的依据。
- `status=conflict` 与 `basis` 正交。分析或类型库与反编译器的返回类型拼写不同，索引指向 `return_type_spelling_differs`，并用 `left_path/right_path` 和 `left_source/right_source` 并列保留两条说法。拼写不同不证明类型不兼容。缺少类型定义时打印器生成的占位符 `unknown_t` 不作为独立证据。跨目标比较的 `equal=false` 是差异而非冲突，左右路径分别指向比较快照。

### 伪代码与证据检索

worker 只对已解析的函数地址调用 `pdgj`。插件注册不代表支持当前样本。`capability_status.decompiler` 分开报告：

- `loaded/status`：是否实际注册了命令。仅在插件自己提供版本时设置 `plugin_version`，否则为 `plugin_version_status=not_reported`，不能用 librz 版本代替。可读取时保留插件文件 SHA-256；会话配置记录加载前文件摘要及显式指定的 SLEIGHHOME，不代表对插件或整个规格目录做了签名验证。
- `sleigh_languages`：对已加载的 ghidra 后端查询 `pdgs`，最多显示 512 个语言 ID，另有总数和截断标记。打开目标后对照 `pdgss` 给出的 `target_sleigh_id`，区分无规格、无目标映射、目录无此语言、`language_matched` 及探测失败。目录匹配并不证明规格可执行。
- `target_support`：实际反编译优先于目录推断。`observed_success` 表示当前目标至少一次返回代码；只有失败记录时为 `observed_failure`。没有探测能力时保留 `unknown_until_decompile`。缺插件、后端返回错误数组和畸形响应分别标记 `provider_missing`、`decompiler_error`、`invalid_provider_result`，返回可用的指令和 CFG。诊断首条最多 1024 字节，作为不可信数据处理。

**超时和内存超限恢复**：worker 进入已注册的反编译器前，先将入口基本块内最多 64 条连续指令作为临时帧发送给主进程（上限 64 KiB）。主进程校验请求、分析句柄、选择器、顺序及指令范围，不计为完成，也不提前发布。收到正式分项后丢弃对应临时结果。由主进程判定中断原因：执行超时为 `-32003`（`deadline_exceeded`），常驻内存超限为 `-32007`（`worker_memory_exceeded`）。两者都只返回一个错误并回收 worker；有已校验快照及证据容量时，沿 `error.data.next` 读取 `instructions.scope=entry_block_prefix`。批量请求将未完成项放在 `interrupted_item.result`，不改变 `completed`。取消、崩溃、尚未生成快照、没有可解码入口块时不承诺返回该快照。历史句柄不能恢复已经失效的会话。

- `pseudocode.value` 保留原始结构化结果。对 `annotations` 中的 offset 区间按 UTF-8 字节解释，左闭右开；`line_to_addresses` 和 `address_to_lines` 按键排序、去重，行号从 1 开始。地址来自插件，不表示已独立验证指令边界。参数和局部变量按出现位置保留在 `variables`，不能按同名直接合并。只在相邻的 datatype 与变量标注匹配时附加类型。函数名标注还须与当前入口地址及声明位置匹配，才记录 `provider_return_type`。分析或类型库的返回类型优先；缺失时可使用 `return_type_source=provider_annotation`。两者拼写不同时保留两份，不据此断言语义冲突。
- `inspect_analysis_view(view="lines")` 直接分页读取已保留的字符串，例如 `.pseudocode.value.code` 或 `.items[0].result.pseudocode.value.code`。不重跑插件，不支持字段投影。保留换行，超预算长行按 UTF-8 字符边界分段，行号仍从 1 开始，`column_bytes`、`offset` 和 `total` 用字节计。按顺序拼接 `items[].text` 即可恢复原字符串；投递预算不解除 worker 帧与证据总容量约束。
- 映射最多处理 65536 行、65536 条标注、16384 个去重前的行地址对、1024 个变量位置，变量名最多 256 字节。超限为 `truncated`，非法区间跳过并计入 `invalid_annotations`，无映射为 `unavailable`。映射状态与代码是否可读分开报告。
- 主进程只用代码和原始标注重建映射，不加载反编译器。发布前比对两个方向、变量、无效标注计数、声明返回类型及类型拼写冲突标记。映射为 `partial`、`truncated` 或 `unavailable` 时，函数整体为部分结果，代码仍可检索，`pseudocode.status=ok`，不自动追加反汇编。证据索引在 `.pseudocode.mapping_status` 单列缺口；原始标注留在 `value`，不逐条当作已验证的发现。
- 主进程的 `search_pseudocode` 只扫描当前连接仍保留的单函数和批量证据，不调用 worker。按发布和批内次序区分大小写、非重叠匹配 1–128 字节的文字；重复分析分别计数。可按 `target_id` 和 `evidence_id` 限定。没有可检索代码为 `not_indexed`，已有代码但没命中为 `no_match`。`scope` 分列已索引、未请求、后端不可用、失败和中断未完成数。
- 每次命中保留 `evidence_id`、`target_id`、`analysis_id` 和原文路径。若转义后的命中片段连空页都放不下，返回位置与 `reason=item_exceeds_budget`，用 `omitted` 标明省略的片段、片段起点及可选函数名。**命中项内**的 `delivery.next` 从该证据的伪代码开头按行续读，用 `byte_offset` 与 `byte_length` 定位原文；**页面外层**的 `delivery.next` 继续查找后续命中。两者均沿用请求预算。
- 命中行号从 1 开始，列与偏移从 0 开始，长度按 UTF-8 字节计。每页默认 20 条，`token_budget` 限制序列化命中数组字节数，默认 32768。按 `delivery.next` 续读，选中记录集合、查询或预算变化时旧游标失效。
- `get_evidence_bundle` 同时返回 `records` 与 `findings`。按 `evidence_id` 找原记录，`path` 相对于 `normalized_result`，空路径指向整个结果。原始字节为观察，反编译为推断，失败项依据未知；比较记录保留父 ID。证据过期后不能靠命中片段恢复原始记录。

## 可选 LLVM 反汇编后端

`inspect_address`、`inspect_addresses` 和 `disassemble_range` 共用 `decoder` 选择器。地址转换、来源文件核验、证据、分页和取消仍走原有契约。LLVM 只接收已验证映射中的有限字节、分析地址及固定的目标配置，不接收路径、命令或符号回调。它不承担加载、函数发现、CFG 或反编译。

- 默认 `rizin`。指定 `llvm` 时只用 LLVM 解码；不可用返回 `decoder_unavailable`、`decoder_reason`，不暗中换成 Rizin。
- `compare` 在同一分析地址独立解码，不按另一侧的长度裁剪输入。每行保留 `decodings.rizin` 和 `decodings.llvm` 的状态及原始字节、长度、指令文本或失败原因。`decoder` 标识实际选用的一侧，主行的 `addr/bytes/size/opcode` 与其一致。优先按 Rizin 边界前进；仅一方成功时使用该方并标 `single_provider` 和部分结果。两侧均失败时单条和连续范围报错，地址批次保留分项错误。
- `same_text`、`spelling_differs` 只比较指令文本，不作语义判定。`size_conflict` 表示指令边界不同，标部分结果；`view=findings` 中的冲突或文本差异指向两条原始解码，包含地址和来源。两方指令共有的字节不一致时拒绝比较。不同边界可能来自前缀单独打印，并不证明某一侧错误。
- 仅从宿主 `RZ_MCP_LLVM_LIBRARY` 指定的可信绝对路径动态加载，服务进程不加载。每个 worker 固定一次加载结果；每次查询创建独立上下文。独立运行 `--doctor` 也会探测配置的库。`capability_status.llvm` 区分未配置、路径无效、加载失败、缺失 API、目标不支持与上下文就绪。配置后 `analysis_config.llvm` 保留库摘要、版本、目标和特性。`ready` 不代表每条指令都能解码。
- 仅支持小端 x86-32/64 和 AArch64；x86 窗口最多 15 字节，AArch64 要求四字节对齐且完整。Mach-O 的 arm64e 与 arm64e.x1 通过 CPU 子类型选择扩展打印特性，LLVM 21 及以后启用 `+pauth,+pauth-lr`。这是静态解码配置，不判断宿主 CPU 支持。库与 librz 共用隔离 worker；库加载失败可以独立降级，若本机库崩溃仍会丢失该 worker 的活动会话，不会自动重试。

### 比较独立解码证据

对同一目标、同一 `analysis_id` 下的两条 `inspect_address`、`inspect_addresses` 或 `disassemble_range` 证据执行 `compare_evidence`，不传 `path`。整份 JSON 的 `equal` 不变，另给出 `decoder_comparison`。关闭目标后仍可比较，不重新请求 worker。

- 按数值分析地址排序，只在双方该地址各出现一次，且实际选用不同解码器时配对。不同起点、重复地址、失败行和相同后端不作冲突推断。每侧最多索引 256 行，`left_unpaired/right_unpaired` 给出未成对行数，`ambiguous_addresses` 统计重复导致的歧义。无可配对行返回 `no_match`。
- 每对保留左右来源、父证据 ID、原始行路径、字节、宽度和文本。公共字节不符或宽度不同为 `conflict`，只差文本为 `different`，不据此判定语义或选择胜者。`inspect_analysis_view(view=findings)` 可按路径复查每对依据。跨版本、跨目标或指定 JSON 路径时不生成此比较。

## 映像边界与跨架构验证

### 文件概览与加载器声明

`binary_overview` 从当前对象和已提交的分析配置生成快照，不再执行 `ij` 或透传命令输出。客户端分别读取 `normalized_result.result` 下的两组字段：

- `core` 是当前会话：原文件字节数 `size`、加载器 `format`、只读状态、分析架构、位宽、端序和两种基址。主进程与打开或切换修订时保存的会话逐项比对。路径见 `subject.path`；不返回 worker 的文件描述符。
- `bin` 是加载器报告的映像信息。架构、CPU 子型、解释器、编译器、调试标记等仅在有信息时返回。`binsz` 是加载器报告值，不替代文件边界 `core.size`。语言、编译器、默认调用约定等按启发式记录；缺少某个可选标记不代表已证实该特性不存在。
- `status=unsupported` 时仅保留会话信息。raw 的原因为 `raw_without_header`，其他无元数据的加载器为 `loader_metadata_unavailable`。不能把调用者指定的 raw 架构当作从文件识别的架构。
- 文本单字段最多 1024 字节；超长或非 UTF-8 的字段不会截断为有效声明。没有架构和入口提示时，最多检查 65536 个节来判断 `havecode`。有缺口时返回 `status=partial` 和 `omitted` 字段名，证据沿 `.result.omitted[i]` 标明原因。完整 worker 快照上限 160 KiB；按修订缓存一份概览，开始读取支持的库存时释放该缓存。`delivery.next` 续读的是已留存快照，不会重新查询文件。

### 主进程如何复核原生结果

活动会话公开 `target_size`（原始文件字节数，含容器）、`image_base` 与 `analysis_base`。主进程按槽保存它们及当前加载器、代次和目标摘要，关闭或丢弃 worker 时一并清空。主进程不重新打开文件，也不运行反汇编器：它验证以下约束，违反时返回 `invalid_provider_result`，不分配证据 ID。

- **地址与读长**：`va − image_base = analysis_address − analysis_base = rva`；文件偏移和连续读取不得越过目标末尾。数值输入按指定地址空间匹配，句柄按原修订和返回的 ID 匹配。`compare_targets` 左侧大小也必须与当前会话一致。
- **指令与批次**：检查十六进制字节数与指令宽度、选中的解码器、输入顺序、连续范围终点、逐项失败数和部分结果标记。双解码时核对公共字节、宽度、文本比较及所选结果；两种解码的依据仍分别保留。
- **跳转表**：`location` 定位表首。依据宽度、原始表项、符号位、基址和缩放重算目标，区分溢出、无法映射和有效项。证据中的 `entry_file_offset` 属于表项，`file_offset` 属于已映射的目标，两者不能互换。
- **地址导航**：复核查找状态、前后函数相对于当前函数入口的顺序、引用计数和下一步工具的修订及参数。每个分项单独记录来源位置、状态与原因，关闭目标后可继续查阅原始证据，但不能再调用旧句柄。

### 映像解析和样本

非 raw 打开时，worker 在调用加载器之前通过同一只读文件描述符检查可识别的映像边界。`mcp_formats.c` 检查 ELF 头和程序、节表范围，薄 Mach-O 的加载命令跨度，DEX 文件头声明范围，并复用 `mcp_layout_wasm.c` 检查 WASM v1 的节长度、节顺序、重复节、函数与代码数量、函数体大小和结束字节。WASM 最多检查 65536 节、262144 个本地函数。未知版本或节类型单独报告不支持；这些检查不等同于完整的格式或指令语义验证。加载后再校验文件映射，候选失败不覆盖旧会话。

- **WASM**：直接调用按模块函数索引解析，不依赖符号打印顺序。函数导入排在本地函数之前，内存、表和全局变量导入不占函数索引。起始函数使用同一编号规则。`call_graph` 的直接调用边保留 `function_index`；导入边可提供 `module` 和 `import`，目标为 null，原因是 `external_function`。`call_indirect` 的操作数是类型索引，不作为函数地址；运行时表未解析时报告 `indirect_operand`。当前不从寄存器配置推断 WASM 参数。
- **raw 入口**：可选的 `raw.entry_offsets` 接受 1–32 个互异的非负整数文件偏移，按升序规范化。每项必须落在文件内；AArch64 的 `base + offset` 须按 4 字节对齐且至少剩余 4 字节。省略时不猜测入口。多个入口共享一份只读映射，覆盖率分母只计一次文件长度，不代表整份文件都是代码。
- **raw 编译器预设**：`raw.compiler` 是调用方指定的 ABI 假设，不是检测结论。必须同时提供 `language` 和 `bits`。仅支持小端 64 位：`gcc` / `clang` 在 x86 上选择 SysV（`amd64`），在 arm 上选择 AAPCS64（`arm64`），C++ ABI 均为 `itanium`；`msvc` 仅支持 x86，使用 Windows x64（`ms`）和 `msvc` C++ ABI。其他组合返回 `unsupported_raw_config`。不启动编译器，不执行样本。

主进程在提交打开结果前核对规范化参数、入口地址及指定的 ABI。worker 在 `run_analysis` 时保留入口处的 NOP，检查每个地址都建立了函数索引；失败不提交部分分析。证据和检查点沿用相同的配置身份：只改变入口顺序不改变摘要，改变编译器预设则会改变摘要。
- **回归**：`scripts/verify_mcp_formats.py` 生成 x86-64 PE、ARM64 Mach-O、x86-64/ARM64 ELF 和 raw、Dalvik DEX、WASM 共八组样本。核对已知入口、指令、CFG 和调用边，按 1024 字节预算重组结果，并在 POSIX 上逐组暂停 worker 验证超时后历史记录可读。坏头、截断映像及越界入口另验原会话不变。

## 函数、调用路径与覆盖率

### 大型映像的定点分析

`run_analysis(profile="focused", focus_address="0x…")` 只从一个候选函数入口建立索引，不执行全映像分析或递归追踪被调用函数。地址取自 `analysis_address`，不是原始 VA、文件偏移或地址句柄。只接受有文件支持且无歧义的可执行映射；raw 目标请继续用 `entry_offsets`。映射检查不证明地址是函数边界。若分析已开始但无法建立入口，返回 `analysis_failed` 并丢弃会话。

每次成功后用新的 `analysis_id`；此前建立的索引仍在，但调用者和引用不保证齐全。每个会话最多成功执行 32 次定点分析，按顺序记录到 `analysis_config.focus_entries`，参与配置摘要和检查点回放。详见 [WeType 语音输入静态验收](mcp-wetype.md)。

### 地址与函数导航

`resolve_address` 的 `result.navigation` 和单个或批量函数请求的 `include:["navigation"]` 使用同一分项结构。后者以函数入口为查询点。`navigation.value` 包含四种坐标及地址 ID、精确匹配的符号、字符串和导入、包含函数、按入口地址相邻的前后函数，以及入站和出站引用。地址相邻不代表存在调用关系。字符串和符号按镜像 VA 查询，函数与引用使用分析地址。

- 每项独立报告状态。未分析时函数与引用为 `unavailable/analysis_required`，缺少索引为 `unavailable/index_unavailable`；已索引但无精确条目为 `no_match`。单段文本超过 1024 字节时报告长度及 `text_budget`，每个方向最多 16 个引用，超出时报告总数和 `reference_limit`。
- 函数和可映射的引用附带 `next.tool` 和 `next.arguments`，仅对原活动修订有效。历史证据仍可读取，但活动导航不自动迁移到新会话。

### 调用路径的两种数据源

`find_call_paths` 使用 `analysis_id` 在线查询，或以 `evidence_ids` 指定 1–16 条同目标、同分析修订的保留记录。两者互斥；历史模式用 `function` 与 `destination` 指定已保留的名称或十六进制地址，不接受活动句柄。主进程不打开文件、不重新分析，目标关闭后仍可用。输入支持 `call_graph`、`resolve_call_targets`、包含 calls 的单个或批量函数分析，以及已发布的调用追踪和路径结果。

- 仅合并调用边，不把普通跳转、数据引用或跳板终点当作调用。相同调用者、调用点、目标和被调函数的边只计一次，保留首个来源的 `evidence_id` 与相对 `normalized_result` 的 `path`。派生证据的 `subject` 为原修订快照，`parent_ids` 按输入顺序保留全部父 ID，支持逐个反查。父记录过期后，保留的子记录仍可独立读取，但不能据此还原父记录全文。
- `scope.uncovered` 列出已到达但缺少完整出边记录的函数，`missing_facets` 统计缺失的调用分项，`unfinished` 统计被中断批次未完成项。它们与映像字节覆盖率不同。没有任何调用分项时返回 `call_evidence_unavailable`，跨修订为 `incompatible_evidence`，重复父 ID 为 `duplicate_evidence`。没有命中路径只表示所选记录内未找到。
- 输入最多 32768 个节点标签、65536 个已解析调用边，超出则拒绝构图。输出与在线模式共用最短路径枚举、图规模限制和证据分页。

### 函数聚合与在线图遍历

**单地址引用。** `procedure_references` 在分析后按过程名、活动函数句柄或十六进制分析地址查找精确入引用。显式 `0x` 地址优先，不把最大地址解释为查询全部引用。worker 直接读取索引，不再生成整份 `axtj` 文本。每页 `limit` 默认 100、最多 500；按同一修订的索引顺序跳过 `offset` 行后读取，不保证跨版本顺序，也不是常数时间随机访问。每行以 `site`、`target`、`kind` 标记位置与类型，`source=analysis`、`basis=derived`，不是运行时观察。地址导航仅取前 16 条；入引用更多时，`incoming.next` 从第 17 条继续。分页字段见[客户端示例](mcp-client-setup.md#引用分页与调用图预算)。

**函数入引用。** 单函数和批量的 `xrefs.value` 与 `procedure_references` 共用同一个页结构、索引读取和校验逻辑，不再执行 `axtj`。分项只取函数入口的前 64 条入引用；超限时 `xrefs.status=partial`、`reason=reference_limit`，由 `xrefs.value.next` 继续。完整查询且没有命中时，分项为 `ok`，页的 `status=no_match`。未分析或索引不可用时分项为 `unavailable`，没有伪造的空页。独立查询与分项的 `next` 都锁定该修订、目标分析地址、下一行和页大小，并保留显式的交付参数。证据记录页的命中状态、目标和总数，每行保留全局序号 `reference_index`、`site`、`target` 与 `kind`。关闭目标后可复查已取页，但不能继续查询已经失效的索引。

**命中与完整性。** `normalized_result.status` 与外层证据状态分开。没有索引时在线追踪和入引用查询报 `analysis_required`。分析完成后，精确引用总数为零、追踪无边、路径查询未找到路径、调用目标为空分别返回 `no_match`；翻过末页但总数非零仍是 `ok`。`call_graph` 还计算入边、跳转和数据引用，不能仅看调用点数量。起终点相同的零边路径算命中。截断、未解析引用、解码失败或历史记录覆盖不足优先标记 `partial`，不能据此判断不存在。主进程在发布前检查分页数量与续页位置、引用目标、扫描预算、路径端点、调用点和未解析数量等约束。

**调用图验收。** 主进程按请求检查根节点、方向、广度优先顺序、深度、来源和预算，按前驱索引重建最短路径前缀，逐跳核对 worker 返回的边。留存调用点派生的路径标明父证据及位置。索引只覆盖已返回的边；校验通过不代表所有调用均已发现，部分结果中的未命中不能证明路径不存在。

**扫描预算。** `trace_callers`、`trace_callees` 与两种 `find_call_paths` 接受 `max_index_steps`（1–131072，默认上限）。在线模式在全部节点间共享计数，逐个指令位置和所查索引项计费，包括被过滤的引用；只借用匹配项排序，不复制完整函数引用列表。历史模式在展开时逐个候选链接计费，包括重复项，读取父记录、建索引与排序另受输入上限约束。`call_graph` 的入引用与数据引用共用固定 131072 步。仅当还有未扫描项才置 `index_exhausted=true` 和 `truncated=true`；`index_steps` 是实际用量。这不是总 CPU 或内存硬限制。

- `analyze_functions` 接收 `functions`（1–32 个名称或地址）和与单函数相同的 `include`；返回按原顺序排列的 `items`，逐项含 `result` 或 `error`。整批证据可用 `view=page`、`path=.items` 翻页。
- `instructions.value.blocks` 按分析索引顺序列出块地址、大小和指令数，与同次请求的 `cfg.value` 一一对应。`ops` 按块依次展开，不保证全局地址递增。块间允许间隙或重叠，`value.size` 是各块字节数之和，`summary.size` 是最低地址到最高块末尾的跨度。主进程核对函数身份、入口、每块指令数、连续偏移、十六进制字节宽度与覆盖范围；不把无效解码当成成功。
- **指令预算**：单函数、批量每项和在线比较每侧先检查 8192 块、合计 256 KiB、16384 条索引指令的上限。每次最多解码 256 条，按块内指令边界读取，短读拒绝发布该分项。写入时执行 4 MiB 输出上限，每批之后检查剩余闭合空间；指令和伪代码在解析前各限 4 MiB、174762 个结构标记和 64 层嵌套。超限分项返回 `failed/facet_budget_exceeded`，不提供截断的 `value`。这些限制不等于单次原生解码或插件内部的峰值内存上限。
- 已保留的指令可用 `inspect_analysis_view(view="page", path=".instructions.value.ops")` 续读。`view=findings` 在每条指令上标出 Rizin 来源、分析地址和大小；完整解码附 `bytes_path`、`block_path`，有对应 CFG 时附 `cfg_path`。反编译中断前暂存的入口前缀没有完整块表和字节，不生成这些路径。
- `signature.value` 是分析器恢复的签名，不等同于调试声明。`strings.value` 按分析地址换算原始镜像地址后精确匹配字符串索引；`imports.value` 仅列静态调用或跳转可关联的导入。两项均说明局限，不能由空列表推断函数没有动态依赖。
- `imports.status=partial` 表示静态结果无法覆盖运行时行为。另看 `scan_status`：扫描完整且有关联为 `ok`，完整但无关联为 `no_match`，调用图存在未知目标、解码失败或截断等缺口时为 `partial`（此时空列表也不算无匹配）。每个站点最多出现一次。合取 `calls` 时，主进程分别按调用和跳转的顺序校验站点、名称、目标或槽位、WASM 函数索引及模块，拒绝多报、漏报和转发路径名称不一致的结果。
- `view=findings` 中导入记录的 `edge_path` 指向同一份证据里的 `callees` 或 `jumps` 行。已确认的静态目标用 `target_address`，仅定位到槽位时用 `slot`，WASM 外部函数保留 `function_index`。若未请求调用图，原生导入只给 `import_address`，不猜测是目标还是槽。字符串记录标明 `source=string_index`、引用位置 `site` 和目标分析地址 `target_address`。
- **调用图和导入预算**：调用图及独立调用目标查询在扫描新指令前检查输出量，给收尾预留 64 KiB；接近 4 MiB 时标记 `truncated`，最终超过 4 MiB 或 174762 个结构标记则不交付该图。导入投影按转义后的 JSON 数组单独限制为 1 MiB，超出时 `imports.status=unavailable`、`reason=facet_budget_exceeded`，不把前缀发布为完整列表，其他可用分项仍可读取。单条边及其名称的临时分配不受该交付上限保证。
- `calls.value` 与 `call_graph` 共用实现。对每个已索引基本块按指令地址去重，区分 `callers`（已索引调用者）、`callees`（解码调用）、`jumps`（含条件跳转和已索引的 switch 各 case）及 `data_references`（数据或字符串引用）。跳转不计入调用点；多个 case 可指向相同地址。只知道导入槽位时，保留 `slot` 和已识别的 `import`，不把槽位当作运行时函数地址。
- `resolve_call_targets`、`call_graph` 与 `inspect_call_arguments` 共享间接目标解析。x86 绝对槽和 x86-64 RIP 相对槽仅接受无前缀的固定地址近调用或跳转；要求文件与映射字节一致、槽只读且无重定位、目标为有文件支持的可执行映射。`static_pointer` 同时返回槽分析地址、文件偏移、宽度和原始指针 VA；不把 VA 当成重定位后的分析地址。`resolve_thunks` 也遵守这些约束。寄存器基址加位移不等于绝对槽。
- `rzil_constant` 仅用于同一基本块内紧邻转移的完整寄存器常量赋值。支持 x86 的立即数 MOV（按镜像 VA 换算）、ARM64 的 ADR/ADRP（按分析地址校验且须对齐），同时返回 `definition_site` 和 `register`。不同寄存器、局部改写、跨块合流不由该规则推断。解析结果不回写引擎的调用引用索引。
- `ssa_constant` 用于 x86-64 寄存器间接转移。每次调用图查询按需建立一次函数内 SSA，沿整寄存器复制、立即数 MOV、经解码位移核对的 RIP 相对 LEA 和 phi 追踪。所有到达定义必须有相同数值和地址空间，且目标映射可执行。每个目标最多访问 64 个节点、记录 16 个常量定义位置。返回 `definition_sites` 和镜像地址 `constant_va`；路径冲突、部分写、易失寄存器被调用破坏、提升缺口、超限或映射失败时不生成推测边。
- 直接调用保留原始 `target`，另附与 `resolve_thunks` 共用的 `forwarding` 路径。每次最多检查 65536 个指令位置，调用与跳转合计最多 4096 条，入边和数据引用各最多 4096 条。前 256 个有目标的调用点各追踪最多 8 层，超出路径数量上限的边标记 `forwarding_omitted`。达到数量上限而存在未扫描项时报告 `truncated`；解码失败或间接目标未知时报告 `partial`。这些是静态结果，不代表调用实际发生。
- 主进程检查调用点是否重复，从非空目标重算去重数，核对未解析数及整体状态。独立查询和函数内嵌调用图都必须匹配活动修订，内嵌图还需匹配函数名和入口。转发路径按每跳目标衔接下一入口，校验末地址、深度、环和未解析末跳。这些检查证明结果内部一致，不等于独立确认静态目标在运行时一定被调用。
- `trace_callers` 和 `trace_callees` 从 `function` 或 `handle` 出发，仅遍历已索引的调用引用。每个函数只展开一次，保留不同调用点及回边。在线 `find_call_paths` 另需 `destination`，列举按调用次数计算的最短路径，起终点相同返回一条零边路径。未找到路径不代表不可达。
- 深度、节点、边和路径分别用 `max_depth`、`max_nodes`、`max_edges`、`max_paths` 限制，默认 4、128、1024、16，上限 32、2048、8192、128。超限标注 `truncated`。`resolve_thunks` 单独跟踪直接或固定槽跳转及 call-return 模式，遇导入、环路、深度上限或未知操作数返回停止原因，不证明语义等价。
- `analysis_coverage` 使用文件支持的可执行映射并集作为分母，函数基本块并集与之相交为分子；不计虚拟补零、共享块重复部分或不连续函数间隙。`uncovered` 使用分析空间半开区间。`coverage_status=ok` 才有有效比例。尚未分析（`not_analyzed`）或没有文件支持的可执行映射（`unavailable`）时，保留字节统计，比例为 null，证据标为部分；映射无效时报告工具错误。`analysis_status` 复用同一算法，在覆盖率计算失败时仍保留其余索引状态。
- 覆盖率读取已打开的源描述符大小，不根据同名路径重新取值。加载器映射最多检查 1048576 条，函数与块合计最多检查 1048576 项；超限不发布伪造的零覆盖率。主进程检查源大小、活动分析状态、字节守恒和比例。未分析的区间证据标为 `unknown / not_analyzed`，不代表已确认的未覆盖区域。
- `analysis_coverage(offset, limit)` 按区间序号分页，默认 100 条，最多 500 条。`total` 是区间总数，`uncovered_bytes_before`、本页各段长度之和与 `uncovered_bytes_after` 相加应等于 `uncovered_bytes`。主进程校验页内区间严格递增且不相接，以及下一页参数。证据路径使用页内下标，`gap_index` 为全局序号。
- 查询页和交付分片独立：先沿 `delivery.next` 拼回已留存的单页（不重跑分析），再按该页 `normalized_result.next` 读取下批区间。后者重新扫描当前索引，绑定原 `analysis_id`、页大小及交付选项；关闭目标或切换修订后，只能读取已保存的页。还有下一页不代表分析不完整。

## 项目库、检查点和证据导出

项目功能可选。Meson 找到 SQLite ≥ 3.31 时启用存储后端。主进程的 `mcp_project.c` 只访问宿主指定的专用 `.rzmcp` 数据库，worker 不解析数据库或执行其中的命令。默认不配置库，配置后默认只读。客户端不能通过工具参数开启写权限或指定导出路径。项目包含明文样本路径、符号、注释和选中的分析结果，目录须由宿主管理和保护。

- `save_checkpoint` 取当前分析快照，`export_evidence` 单独归档选定证据。两者第一次调用都只返回预览：目的地、范围、字节数、权限和 `preview_id`。每连接只保留最新预览。获准后携相同参数和预览 ID 再调；主进程逐字节比对内容，确认后消费预览，SQLite 事务追加新记录，绝不覆盖旧记录。提交失败不返回 ID。响应丢失先查库再决定是否重试。
- `list_checkpoints` 按 ID 倒序分页，支持 `target_id`、`engine_version` 和 `analysis_profile_hash` 组合过滤。`inspect_checkpoint` 读取历史快照和证据，不注册旧引用。单记录上限 4 MiB，显式选择最多 16 条证据、64 个待解决问题。索引约 2 MiB，省略时报告 `index_truncated`；已执行分析和元数据动作日志上限 256 KiB，超限拒绝新修改，不静默漏记。
- `resume_analysis` 只进入空闲、未打开目标的槽位。必须由调用者重新提供源文件绝对路径；数据库的历史路径只作来源记录。先验证 SHA-256，再重建原始加载参数，按顺序重跑受支持的分析配置和地址级改名/注释，逐项核对修改前的值。复核引擎版本、完整配置、修订数量、函数数和文件摘要后签发新会话和分析 ID。恢复不是内存快照反序列化，旧句柄不能复用。单纯的证据导出不能恢复为活动目标。
- 配置记录实际分析阶段、架构、位数、端序、基址、raw 参数、外部调试信息策略和反编译器注册状态及可用版本。配置摘要用于索引，不代替原始字段核对。版本、配置和修改前值冲突分别报告 `checkpoint_version_mismatch`、`checkpoint_config_mismatch`、`checkpoint_conflict`。
- 回归 `scripts/verify_mcp_project.py` 覆盖只读和预览、提交回滚、中断写入、跨连接及 worker 重启恢复、冲突、原文件不变、历史证据与新句柄隔离。

## 当前目标的文件与函数比较

`compare_targets` 以 `analysis_id` 对应的活动文件为左侧，只传右侧绝对路径 `right`。不再接受单独的 `left` 路径，避免把无关的文件比较归到当前会话。每个文件最多 512 MiB。worker 按 64 KiB 分块比较，摘要覆盖参与比较的实际字节，并复核路径内容。主进程核验左侧会话摘要、右侧预期摘要、页范围、计数及顺序。即使只取摘要，`comparison_targets.left/right` 仍保留两侧 SHA-256；`query_evidence(target_id=…)` 可按任一侧检索这类记录。

- 按相同文件偏移比较，不做插入对齐、重定位或语义推断。`differing_bytes` 含单侧尾部。`ranges` 中每项为半开区间 `[offset, offset + size)`，分为连续不同的 `changed` 和单侧尾部 `left_only`、`right_only`。相同文件返回 `same_bytes=true`、`status=no_match`；非空差异列表翻过末页仍为 `ok`。
- `total` 为差异区间总数；请求的 `offset` 是区间序号而非文件偏移，`limit` 默认 20、最大 500。请求下一页时使用 `next_offset`，同时把 `right_sha256` 原样传给 `sha256`。缺失或不符分别返回 `comparison_digest_required`、`comparison_digest_mismatch`。翻区间页会重读文件；`delivery.next` 只续读当前证据，不访问文件。关闭会话后可按 `view=findings` 复查区间、来源空间和两侧目标 ID。每条区间证据的 `ordinal` 是从 0 开始的全局区间序号，`path` 则指向本页的数组元素。`left_present`、`right_present` 表示该区间在哪一侧实际存在。
- 主进程按两侧长度扣除单侧尾部，并确认尾部只能占最后一个序号。两个 `changed` 区间之间至少有一个相等字节。即使只收到中间一页，也按页首和页尾两侧的空间检查未返回区间能否容纳声明的差异字节数。此检查排除不可能的分页结果，不代表主进程重读了两份文件或验证了未返回区间的逐字节内容。

`compare_functions` 要求已完成分析，以 `left`、`right` 显式选择同一修订中的两个函数名或地址。使用下述检查点指纹规则，返回 `fingerprints.left/right` 和 `comparison`。主进程据指纹复算结论。`different_entries` 仅表示入口地址不同，不表示函数曾移动。缺指纹时为 `uncertain`，不得推断相同或不同。掩码后的结构一致不能证明语义相同。

每侧 `left/right.instructions` 单独报告状态，完整视图位于 `value.ops`。两侧独立执行[函数指令预算和块校验](#函数聚合与在线图遍历)，只对实际块计费，不计块间空隙。一侧视图失败仍保留有效指纹和另一侧，证据为 `partial`；没有成对指纹且两个视图均不可用时才返回 `disassembly_unavailable`。逐条指令可经 `view=findings` 追溯到对应函数和指令偏移。

## 跨版本函数比较与元数据迁移

跨版本工作改用 `comparison` 工具族的 `compare_checkpoints`。它只读两个项目检查点，不打开历史路径，也不要求目标仍在线。两个检查点都必须在执行分析后保存，有非空函数索引及同版本指纹，引擎、架构、位数和端序必须一致。返回两侧的检查点、目标、分析身份和分页结果。

- **生成**：worker 按地址排列实际基本块，不把块间填充当作代码。分别记录读取字节、归一化字节、逐块操作类型和 CFG 的 SHA-256。CFG 使用块序号、入口标记和 jump/fail 后继，区分出函数和无边。对直接控制流或已映射指针使用架构掩码，按原始 VA 查找加载器重定位并遮蔽对应字段；未映射的普通常数保留。每函数最多 4096 块、256 KiB，每次快照最多读 8 MiB 函数体。跳转表、重叠块、无法完整读取或解码时报告 fingerprint_unavailable。
- **匹配**：主进程依次按「归一化字节 + 操作类型 + CFG」、非地址生成的名称、操作类型与 CFG 配对。每轮只接收两侧各唯一的项，不按地址就近猜测。保留 `basis`、是否移动、字节一致性、CFG 一致性和块/边计数相似度（两侧共同块数与边数之和的两倍除以双方总数）。计数相同不代表拓扑相同。
- **解读**：`unchanged` 表示索引字节与结构一致；`normalized_match` 表示原字节不同但掩码后结构一致，可能包括调用目标改变，不证明语义相同。`modified` 是启发式配对；`added`、`removed` 仅相对于分析索引。多解或无指纹标 `uncertain`；索引缺失函数或指纹时 `partial=true`，不把单侧无匹配误报为增删。
- **迁移**：`migrate_checkpoint_metadata` 只接受完整索引中实际配对的两个地址。仅迁移源动作日志中明确编辑过的名称、注释和 origin。预览逐项展示 before/value，存在目标编辑、既有符号或注释冲突、名称占用时整对拒绝，不发确认 ID。复核匹配依据并获得确认后，用相同参数和一次性 preview_id 重调。主进程复算方案，并比对目标恢复记录、路径、槽位和变更；worker 在空槽重建目标分析，复核文件摘要、目标函数指纹及旧值，全部成功才发布新会话。失败丢弃整个候选。操作不改二进制或项目库；持久化须另行预览并确认 `save_checkpoint`。

## 调试信息与类型

`query_debug_types` 直接枚举 DWARF 声明，按 DIE 偏移排序，保留同名声明和结构体/联合体成员字节偏移。`type` 可精确筛选。`inspect_native_data_type` 在当前类型库按名称查找，来源是类型库而非已证实的调试声明。`analyze_function(include=["types"])` 将调试声明、源码位置和分析器变量分开，保留各自来源。检查点保存同样的类型信息和已索引调用关系。

**函数内的证据关联。** 位置与恢复类型按 `variable_index` 对齐；若有 DWARF 变量标识，两边的 `die_offset` 必须一致。恢复顺序与调试声明顺序可能不同，只有 DIE 精确匹配时，类型证据才用 `declaration_path` 指向 `.types.declaration.variables[i]`。该行保留自身 DIE 和所属函数的 `declaration_die_offset`。行表证据保留 `sample_index`、原始 `debug_address`、映射后的 `sample_address`、行和列，可与同一修订的 `query_debug_lines` 对照。行表区间起点不一定是函数入口。

**函数分项预算。** 每函数最多导出 4096 个分析变量、4096 个声明变量。`types` 和 `variables` 两个分项各限 1 MiB（含 JSON 转义）；超限的分项返回 `unavailable/facet_budget_exceeded`，不发布半张表，其他分项独立保留。需要单独查看较大的 DWARF 声明时可用 `query_debug_types(declaration_kind="function", type=名称)`，核对入口和 DIE，不依赖同名匹配。检查点按完整函数行收录，任一行超出预算时停止并标记 `index_truncated`。

`query_debug_lines` 遍历二进制行表，不打开源码路径，返回原始调试地址、映射地址及所属函数。分页应使用返回的 `next_offset`，不把行序列结束标记当作源码行。MCP worker 关闭 `bin.dbginfo.external`，不自动寻找 DWARF 伴随文件或访问符号服务器。行表仅能证明二进制位置映射时使用 `source=binary_line_table`，不单凭文件格式推断为 DWARF。

**查询状态与分页。** 三个类型工具的 `normalized_result.status` 描述实际查询：`ok`、`no_match`（有索引但无匹配）、`unavailable`（来源不可用）、`partial`（解码或映射不完整）和 `failed`（如 PDB 校验失败）。后三种保留原因并将证据标为部分；成功保存诊断不等于调试信息查询成功。类型库在延迟加载后仍无条目时，`inspect_native_data_type` 返回 `indexed=0`、`type_database_unavailable`，不宣称某个类型不存在。DWARF 最多收集 65536 个声明，未完整收集时 `indexed` 仅为已检查范围内的匹配数。

两个调试查询默认每页 100 条、最多 500 条。worker 先单独生成一行，计算 JSON 转义、分隔符和数组结束符的空间，再整行加入页面。主进程复核数组不超过 2 MiB。下一条放不下时，按 `next_offset` 从该条开始；被延后的行不会改变本页的映射和归属状态。`has_more` 仅表示还有索引页，不等于分析不完整。`delivery.next` 只续读已经保存的同一份证据。

- DWARF 类型页合计最多 16384 个成员、枚举项或声明变量；`inspect_native_data_type` 对单个定义应用相同数量和字节上限。
- 单条在空页也放不下时，状态为 `partial`，不跳过该条、不返回重复游标。DWARF 声明、二进制行表、PDB 声明或行表、原生类型定义分别返回 `dwarf_page_budget`、`line_page_budget`、`pdb_page_budget`、`type_budget_exceeded`。单行 JSON 写入器最多使用 2 MiB 内容空间，不限制解析器和类型名称等中间对象的峰值。
- 主进程校验 PDB 摘要、TPI 定义顺序、成员索引和类型详情的一致性，并核对行记录的来源、映射状态、同页地址平移量及函数归属。索引页之间仍须按下文传递同一 `pdb_sha256`。
- PDB 过程、词法块和内联点用同一 `module_stream` 内的 `symbol_offset` 与 `end_offset` 标识起始和终止符记录，不是指令范围。子项的 `scope_offset` 指向直接父项。主进程按符号偏移合并校验 `variables` 和 `scopes`，拒绝越界、重叠、跨流或错误归属；深度达到 16 时只接受明确标为不完整的截断节点。
- 过程签名核对 TPI 索引、参数数量和返回类型；IPI 解析失败不能用同号 TPI 代替。仅 `local` 的 `parameter` 为布尔值，旧式寄存器或相对位置记录为 `null`。证据保留作用域终止偏移和过程返回类型索引。这里检查回包内部一致性，不在主进程重新解析 PDB。

**行位置与函数归属。** 行表的 `sample_index` 是来源中的序号；二进制行表可跳过序列结束标记。PDB 的序号按有效 C13 样本计，`module_stream` 和 `line_offset` 指向模块流中的行记录。`function_status` 单独区分未分析、地址不可映射、无归属、成功和预算截断。每个样本最多检查 1024 个基本块及所属函数项，最多保留 64 个不同入口。

`view=findings` 中，`.lines[i]` 保留观察到的行、列和可用的调试地址，文件名只通过 `file_field_path` 指向源字段。`.lines[i].address` 单独注明分析地址的映射结果或失败原因；映射失败不抹掉行记录。`.lines[i].functions` 给出归属状态和数量，`.lines[i].functions[k]` 逐个记录推导出的入口，并用 `sample_path` 回指原样本。声明成员可回溯所属声明的 `declaration_die_offset` 或 `declaration_type_index`，不与成员自身的类型索引混用。

### ELF 可重定位对象的多代码节

单一可执行 `.text` 仍以节内偏移查表。多个代码节或独立命名代码节可能都有偏移 0，不能统一加上一个节基址。DWARF 读取器按节内操作数位置查重定位，包括行程序子流的起始偏移；为 `DW_LNE_set_address`、直接地址和 DWARF 5 地址表解析绝对符号地址与加数，调试节之间的引用仍为偏移。先以对象 VA 建立函数及行表索引，再应用一次分析基址偏移。

`query_debug_lines` 的 `debug_address_space=object_va` 表示 `debug_address` 是重定位后的对象 VA。用 `section`、`section_offset` 和 `address` 对照函数声明与 `analyze_function` 的源码位置。仅接受已识别的绝对重定位；缺失、重复、跨越定义节、未定义符号、相对重定位或映射有歧义时，不用相邻函数猜地址。未解析的行保留行号并标记 `mapping_reason=dwarf_pc_unresolved`，不关联函数。已验证 x86 ELF32/64 和 AArch64 ELF64 的 Clang 对象，不代表所有架构或范围列表均已覆盖。

### PE 与 PDB 的只读关联

两个查询均可传绝对路径 `pdb_path`，只读取本地普通文件（MSF 7，最多 32 MiB）。每次查询在 worker 内对同一份字节计算 `pdb_sha256` 并解析，校验 PE CodeView 的 GUID 和 age；不跟随 PE 内嵌路径，不下载符号，不读取源码，也不将声明写入会话类型库。缺少 CodeView、文件损坏或身份不符时返回 `partial=true` 和具体 `reason`，不回退到其他来源。GUID 和 age 用于匹配构建，不是可信签名。使用外部 PDB 且 `offset>0` 时必须回传首份结果的 `pdb_sha256`（64 位小写十六进制）；首次查询也可指定期望摘要。缺失为 `pdb_digest_required`，不一致为 `pdb_digest_mismatch`，不发布新文件中的行或声明。按证据的 `delivery.next` 取分片不会重读文件。

- `query_debug_types` 默认查询类型；PDB 只列 TPI 中非前向声明的结构体、类和联合体。用 `size_bits`、`members[].offset_bytes` 与 DWARF 对照；保留类型索引，无法解析字段类型时不猜测。名称不能唯一标识声明。
- `declaration_kind=function` 按 DWARF DIE 或 PDB 模块顺序列出函数，`type` 精确筛选函数名。统一返回 `name`、`address`、`return_type`、`variables[].parameter`、`basis=declared` 和来源。PDB 保留模块流号、记录偏移和类型索引，不把公开标签当成函数声明。分析推断变量仍从 `analyze_function` 获取，外部 PDB 不自动进入检查点。
- 字段和变量的 `type_detail` 描述指针、引用、限定符、数组、位域及函数类型；`signature_detail` 给出参数与返回类型。拼写用于展示，不是可直接导入的 C 声明。遇到具名记录保留引用；循环、索引无效或超过展开预算（深度 16、每个引用 128 个节点）标记不完整，不补造类型。
- S_GPROC32、S_LPROC32 的 ID 变体和内联点先按 `ipi_index` 查 IPI 的 LF_FUNC_ID / LF_MFUNC_ID，再按 `type_index` 查 TPI 签名。二者索引空间独立。每层 `variables` 只列本层变量，`scopes` 递归列词法块及内联点，校验父记录和结束记录，最多 16 层。内联注解只报告字节数，不推断指令范围。S_LOCAL 提供形参标志；S_REGISTER、S_BPREL32、S_REGREL32 保留寄存器编号或位移，`parameter=null`。证据路径可定位嵌套变量及其所属记录。
- `query_debug_lines` 解析 C13 行列、文件校验记录和 /names 字符串表。源码行、函数与词法块共用地址转换：`debug_address` 为映像 RVA，`address` 是经可执行映射验证的分析地址。先执行 `run_analysis` 才能用 `functions` 关联已分析函数。
- 有 OMAP 时使用原始节表计算 `original_rva`，只按 [OMAP_FROM_SRC 方向](https://docs.rs/pdb/latest/src/pdb/pdb.rs.html) 查找覆盖该点的区间。目标为零、越界、缺原始节或缺正向表时保留节号和偏移，地址为空；`omap_status` 区分映射结果与后续可执行性验证。逆向表不代替正向表，乱序和重复键拒绝解析。

### 同一映像的跨格式声明对照

对同一分析版本的两条完整 `query_debug_types` 记录调用 `compare_evidence`，不传 `path`。两边各自唯一命中同名、同种类的 DWARF 和 PDB 声明时，除整份结果的 `equal` 外，还可返回 `declaration_comparison`：

- 函数须有相同的非空入口地址。返回类型拼写不同时，`view=findings` 标为 `conflict`，只表示两个声明给出的字符串不同，如 `unsigned int` 与 `uint32_t`，并非 ABI 不兼容。
- 同名结构体、类或联合体仅作 `name_candidate`，按 `size_bits` 比较，差异标为 `different`，不能据此确认类型身份或字段相同。
- 对照记录保留两侧字段值、证据 ID、原始路径、DIE 偏移或 PDB 摘要和类型索引，函数另保留模块流和符号偏移。缺少充分来源标识时不生成冲突；无此对照不表示相等。

## 函数内数据流

`flow` 工具族使用当前 `analysis_id` 和 `function` 或 `handle`。worker 的 `mcp_flow.c` 只读取已分析基本块，按 RzIL 的寄存器和内存操作建立指令级 SSA；缺少提升时回退到解码器的访问记录并计入 `unlifted`。不执行 IL 或目标程序。

- `dataflow` 返回依赖图；`get_function_ir` 另附逐指令 `rzil`。`get_def_use` 用 `variable` 筛选寄存器或 `memory`。版本由变量名和定义节点 ID 共同标识，ID 仅在当前图内有效。`input` 表示外部输入，`phi` 合并前驱版本，入边标明前驱块地址。允许非最小合流。
- `backward_slice`、`forward_slice` 从十六进制分析地址 `address` 遍历数据边；`trace_value` 只沿指定输入变量开始回溯。按节点去重，`max_nodes` 默认 256、最多 2048，截断同时标记 `truncated` 和 `partial`。不包含控制依赖。
- 六个图查询均返回 `analysis_id`、`graph_nodes`、`graph_edges`、`lifted` 和 `unlifted`，表示当前修订的全函数统计，并非视图行数。指令节点另带布尔 `lifted`。切片保留 `root_id` 和分析地址 `site`，变量投影返回归并后的 `variable`。空投影为 `no_match`；构图时有未建模依赖或未知副作用（`incomplete_effects`）、缺少提升或切片截断，优先报告 `partial`。没有指令的函数不能返回成功空图。
- 主进程发布前校验节点 ID、定义变量、边端点、指令提升统计和 IR 是否与查询匹配，并沿所请求的方向从切片根检查连通性。检查不执行 IL，也不证实运行时路径。证据中 `.nodes[i]` 附带原始 `node_id`，指令标出 `site` 和提升状态；`.edges[i]` 用 `from`、`to`、`variable`、可选 `predecessor` 标识推断关系。不能把投影后的数组下标当成节点 ID。
- 所有存储均读取旧内存状态并定义新版本；不同地址也可能别名。调用及无法解析的副作用标记为 `unknown_effects`。x86 子寄存器按寄存器配置归并至完整通用寄存器，8/16 位写保留旧值依赖，查询可使用别名。Microsoft x64 和 AMD64 System V 调用对易失通用寄存器建立新定义；不覆盖向量、标志或所有架构的调用破坏集，不能把图上的路径解释成确定的运行时值。
- `inspect_call_arguments` 把编译器记录的调用点实参、按声明映射的形参和静态候选分开。未执行目标，`runtime_argument_count=null`，不能用任何数组长度推算运行时参数总数。
- 主进程在保存证据前校验分析版本、调用者入口、调用点、寄存器槽、栈偏移、DIE 归属和返回值使用位置。`return_pc` 是按指令长度计算的下一地址，不是运行时观测。`target_source` 区分解码操作数、静态间接解析、SSA 常量和未解析；未解析时省略 `target`。
- `actual_arguments` 只收录 DWARF 5 中同时匹配调用者、返回 PC 和被调函数 DIE 的唯一调用点的直接参数记录，包含调用点和参数 DIE 偏移，可包含可变参数。保留记录顺序；`register_slot` 是通用寄存器槽序号，不是参数序号。仅解码单个寄存器位置和无符号字面量，不执行调试表达式。`argument_evidence` 区分有记录、无匹配调用点、无参数描述和部分可解码。缺少描述不表示无实参。
- 在调用者内最多扫描 4096 个后代 DIE；超限或多处匹配分别报告 `call_site_reason=call_site_scan_limit` 或 `ambiguous_call_site`。调用点内最多扫描 64 个后代 DIE，超限标记 `argument_scan_truncated=true`。
- 证据视图保留调用者、定义和使用位置。仅当实参扫描未截断、同一寄存器槽只有一条 DWARF 记录，且该记录和 SSA 都给出可比较的字面量时，才比较位值。位值不同则返回 `status=conflict`、`reason=constant_bits_differ` 及双方字段路径；不比较经过地址转换的常量，也不据此断定源码语义或运行时值冲突。
- `signature` 按被调函数入口匹配 DWARF 声明。对 x86-64 的整数和指针签名核对原始形参顺序，支持 typedef 和限定符，最多展开 16 层。固定参数槽标为 `declared_parameter`，附名称、类型和 DIE 偏移。非默认约定、浮点、聚合、隐藏形参或不完整类型不按整数序列强行映射，保留原因。变参只映射固定前缀。声明本身是元数据观察，声明到槽位的映射属于推导。
- `candidates` 列出通用寄存器槽及其到达定义，`clobbered_gprs` 列出易失寄存器，上一次调用破坏来源时标为 `source_status=call_clobber`。没有已知约定时报告原因，缺少约定库的 x86-64 PE 和 ELF 分别使用 `ms`、`amd64`。检查被调函数入口块前 64 条指令（RzIL 最多 256 KiB），遇到未提升指令或其他调用停止。没有可映射声明时，写入前发现独立读取的槽标为 `inferred_argument` 并附 `callee_read`，其余为 `candidate`。
- `stack_candidates` 回看同一块最多 64 条指令，追踪 16 个 8 字节对齐的整宽栈槽的最近写入。Microsoft x64 的调用前/入口偏移从 RSP+32/+40 起，System V 从 RSP/+8 起。遇栈调整、未知存储或调用停止。已知形参没有可证实的写入时标为 `source_status=unresolved`。
- 只有到达定义一致时才提供 `constant_bits`。如果声明证明参数是函数指针、常量指向可执行映射，返回 `callback_address`；若被调函数在改写对应寄存器前直接经它调用或跳转，另给出 `contextual_transfer`。该目标只适用于本次调用上下文，不写入被调函数的全局调用图。
- 单函数最多 1024 个块、8192 条指令、128 个变量（含内存）、16383 个节点、65535 条数据边，另限制 65535 次 CFG 后继访问（含函数外目标）。RzIL 序列化累计上限为 16 MiB，含原始 IR 的视图为 2 MiB。超出构图上限返回工具错误，不发布残缺图；交付分页另计。

## 地址与批量反汇编

`open_target`、`target_session` 返回原始镜像基址 `image_base`、当前分析基址 `analysis_base` 和默认空间 `default_space`。下表均省略必需的 `analysis_id`。地址用十六进制字符串，空间由调用方明确指定，不试探其它空间。旧调用默认 `analysis`。

- `va` 是文件声明的静态虚拟地址（不含运行时 ASLR），`rva = va - image_base`，`analysis = analysis_base + rva`。
- `file_offset` 是原文件字节偏移，依加载器映射转换，**不是** RVA。例：某 PE 的镜像基址为 0x400000，代码节 RVA 为 0x1000、文件偏移为 0x200，则 VA 0x401000 对应文件偏移 0x200。
- `resolve_address` 返回以上四种地址、所属映射、可用的节名、精确符号和已分析的包含函数。无符号或未建函数索引时相应字段为 null。原始文件可显式用 `raw: {"language":"x86","bits":32,"base":4096,"endian":"little"}` 打开，使用线性文件映射。bits 可选 8、16、32 或 64；实际架构、位数、端序或基址不满足请求时拒绝打开。Mach-O 以段的文件长度界定可读字节，不把虚拟零填充当作文件内容；补丁映射的偏移还原到所在容器。
- 已映射位置携带 `address_id`，同一分析内不同地址空间定位到同一分析地址时共用 ID。原生工具的 address、批量 addresses 和数据流查询的 address 接受此 ID，使用 analysis 空间；end、base 仍用数值坐标。每个修订最多签发 4096 个不同地址 ID，满后新位置保留数值并标记 address_capacity，不复用旧项。失效或非地址引用报 stale_address_id，冲突空间报 address_space_conflict。
- 单次读取限一个映射、最多 1 MiB；虚拟补零、冲突映射、截断和未映射地址不是文件证据。解码结果与源字节不一致时也拒绝返回指令。返回的反汇编操作数及 jump/fail 地址仍在分析空间。

| 工具 | 参数示例 | 语义 |
| --- | --- | --- |
| `resolve_address` | `{"space":"va","address":"0x401000"}` | 先核对映射再读数据 |
| `read_bytes` | `{"space":"file_offset","address":"0x200","length":5}` | result 保持字节数组，外层 location 给出映射 |
| `inspect_address` | `{"space":"rva","address":"0x1000"}` | 单条指令及来源 |
| `inspect_addresses` | `{"space":"rva","addresses":["0x1000","0x1005"]}` | 1–128 个地址，按输入顺序返回 items 和 errors 计数 |
| `disassemble_range` | `{"space":"va","address":"0x401000","count":3}` | count 或不包含的 end 二选一；最多 256 条，不能截断指令 |
| `resolve_jump_table` | `{"space":"rva","address":"0x1010","width":2,"count":3,"base":"0x1004","scale":2,"signed":true,"endian":"little"}` | 1–256 项；width 取 1/2/4/8 字节；默认目标端序。无 base 则按同一地址空间内的绝对值解释；有 base 则按 base + entry × scale，默认无符号、倍率 1。须先从分派代码确定布局，不自动推断或执行分支 |

参数不符合 `tools/list` 时返回 JSON-RPC 参数错误。单项失败返回 `isError=true` 与 `error.code`，例如 `unmapped_address`、`not_file_backed`、`read_failed`、`decode_failed`、`decoder_bytes_mismatch`。地址批次或跳转表部分失败时保留逐项 error，并标记证据为 partial，全部失败时另置 isError。显式跳转表保留每个表项的文件偏移、绝对或相对计算依据及置信度，单项溢出不丢弃同批有效结果。表项不是已验证的分派指令，只有从基本块恢复的 switch 边才报告分派地址；连续反汇编失败则不交付中途结果。会话所指源文件变化后须重新打开。

## JavaScript 与 Source Map

`query_source_map` 使用 documents 工具族的文档选择、版本和证据交付规则。独立目标可省略选择器；ZIP/APK/ASAR 必须选中一个成员。只解析静态声明，不执行脚本，不依据映射读取宿主文件、源代码或网络资源。

- `input_kind=bundle` 检查 UTF-8 文件末尾独占一行的 `//# sourceMappingURL=` 或 `//@ sourceMappingURL=`。这是文本线索，不是 JavaScript 语法分析。内联 `data:application/json;base64,`（可含 `charset=utf-8`）直接解码。外部引用返回 `result.status=external`、`map_url` 和 URL 在文档内的字节位置 `url_offset`。仅当同一容器内有唯一同目录成员匹配字面文件名（可带 `./`）时附加 `normalized_result.map_document_id`。这不是对内容或归属的验证，需显式查询该文档。
- `input_kind=map` 解析平面或分区 v3 JSON 映射，默认 `map_view=segments`。每行记录一个映射段起点，行列和文件索引均从 0 开始，列不是文件字节偏移。用 `generated_line` 按生成行查源位置，或用 `source_index`、`original_line` 反查生成位置；组合条件取交集。指定对应行后可追加 `generated_column` 或 `original_column` 精确匹配段起点，两个视图均适用。没有原始位置的段标为 `mapped=false`，不沿用前一个映射。保留原始 `sourceRoot`、文件名和可选符号名，不回传 `sourcesContent`。分页 `offset` 按过滤后的记录计数，不做最近列插值。
- `map_view=sources` 按源文件索引返回 `embedded`（是否含内嵌源码）、筛选后命中的 `segments` 及首末生成位置。两端是段起点，不表示中间连续覆盖。未按行筛选时保留零命中源。
- [分区映射](https://tc39.es/ecma426/)只展开 `sections[].map`。每个叶映射独立解码，列偏移只加到首行。按叶顺序编号 `section_index`，记录生成起点 `section_line/section_column`，并保留局部 `section_source_index`；过滤用的 `source_index` 按各叶 sources 数组串接，不按文件名去重。拒绝乱序、重叠和溢出；最多嵌套 12 层、含根共 4096 个映射，所有叶共享计数预算。
- 无末行指令、不支持的内联编码、非 v3 和外部 URL 分区（`external_section`）返回 `unsupported` 和具体原因，不等同于筛选无匹配。JSON 上限 8 MiB、嵌套最多 64 层，结构计数（对象、数组和逗号）与映射计数（段和分号）分别最多 262144。超限报 `source_map_budget_exceeded`，损坏 JSON、VLQ 或越界索引报 `invalid_source_map`，即使错误位于所请求页之后也不交付错误结果。
- `mapping_steps` 统计整张映射的段和分号，包括未命中和当前页以外的部分。单页结果上限 512 KiB，长标签导致提前分页时返回 `reason=page_byte_limit`；按 `next_offset` 继续查询，不要直接加 `limit`。这与单页传输分块的 `delivery.next` 不同。
- 关闭目标后仍可按保留的 `evidence_id` 读取 `findings`。指令位置属于文档字节偏移，邻接文件仅是未验证候选；映射行使用 `space=source_map`，保留文档身份、过滤后序号、分区与坐标，不把未映射段当成源位置。

对独立或包内 JS 可另查 `query_document_layout(category=js_module)`。仅识别 esbuild 具名 `__commonJS` / `__esm` 工厂，按文档字节返回声明范围和不含花括号的 `body_offset/body_size`。这与映射的行列坐标不同。`references` 只记录词法匹配的直接调用候选，重名标为 `ambiguous_binding`，不做作用域解析或执行推断。每模块最多 64 条引用，截断标为部分结果。非 UTF-8、无法区分的斜杠、模板插值及未识别工厂均说明原因，不承诺恢复压缩后改名的工厂。输入上限 8 MiB、262144 个词法单元、括号深度 256。

## 原生文档布局与依赖

先用 `list_documents` 取当前版本的文档树。根节点标为 `parent_status=root`；ZIP/APK 中只有显式且唯一的父目录才返回 `parent_id`，缺少目录项或重名分别标为 `implicit`、`ambiguous`，不合成可打开的 ID。用 `query_document_layout` 读取单个文件。独立目标默认选择自身；ZIP、APK、ASAR 成员须传 `document_id` 或唯一的完整 `document` 名。查询不切换分析目标或活动切片。

| 格式 | 可选 category（均支持 section、dependency） | 解析范围 |
| --- | --- | --- |
| Mach-O | slice、command、segment | 薄文件与 FAT32/64，最多 128 个切片。按 `slice_index` 关联加载命令、段、节与 dylib 声明；每行附 `slice_offset` 和 `slice_size`。LC_MAIN 的 `entry_offset` 保留切片内原值，需加 `slice_offset` 才是文档内位置。 |
| PE32 / PE32+ | resource、debug、[dotnet 系列](#clr-元数据与方法体) | 导入描述符、三级资源路径（数字或 UTF-16 名称）、调试目录及 RSDS 的 GUID 原始字节、age、PDB 名称。不读取外部 PDB。 |
| ELF32 / ELF64 | segment、note、version、relocation | 大小端、DT_NEEDED、GNU 版本索引/定义/需求、REL/RELA 与 Notes。无节表时从程序头读取动态依赖和 Notes，不据此恢复版本和重定位；不支持扩展节编号或压缩重定位。 |

不指定类别或语言筛选条件时返回基础布局，不自动运行语言专用查询。请求的 `offset` 是过滤后的行号，`limit` 默认 20、最大 500，续页使用 `next_offset`；行内 `offset` 是相对文档起点的字节位置，不是虚拟地址或容器偏移。格式不支持某类别时返回 `status=unsupported` 和 `partial=true`，`no_match` 仅表示解析范围内无匹配。文档上限 64 MiB，候选路径索引总计最多 8 MiB，扫描预算 262144 个工作单元，PE 资源条目最多访问 65536 次。超限或结构损坏不返回已扫描的半页作为完整结果。

所有布局视图（含语言元数据、JS 工厂和 Flutter 资产）按 512 KiB 限制单页。长名称、引用数组等可能使行数少于请求值；`page_reason=page_byte_limit` 时按 `next_offset` 续查。它与解析不完整的 `reason` 可以同时出现；`delivery.next` 只补齐当前页传输。达到页限后仍计数并检查后续结构。`layout_steps` 是布局遍历的工作计数，包含未选中的布局行和部分表扫描，不等于匹配数或所有解析器的 CPU 耗时。

主进程在保留证据前核对文档身份、筛选条件、格式与类别、行范围及分页。关闭目标后仍可在证据保留期内按 `evidence_id` 查看 `findings`：依赖声明和目标候选分开记录，JS 词法引用只作为启发式线索。Flutter 的 JSON 序号、Web 解码后偏移和二进制文档偏移分别标为 `manifest_index`、`decoded_offset` 和 `document_offset`，不能互换。

`query_cross_document_references` 指定源文档与 `reference_kind=dependency` 等价于查该文档的 `category=dependency`，不能混用 DEX 筛选条件。仅按同一容器内其他文件的末级名称匹配（PE 忽略大小写），返回 `unresolved`、`candidate` 或 `ambiguous`，`candidate_count` 为匹配成员总数，按目录索引最多列出 8 个候选文档 ID，更多时标记 `truncated`。不搜索宿主机路径，唯一候选也不证明实际加载或符号绑定。

## 语言符号与地址关联

`query_language_symbols` 从当前映像的加载器符号表读取候选，不要求先运行函数分析。用 `symbol_language` 限定语言，`pattern` 对原始名或解码名做区分大小写的子串匹配（1–128 字节）。按加载器顺序过滤后分页，默认 20，最大 500。此入口不遍历包内文件或未选中的切片。

本工具、`query_objc_methods` 和 `query_cpp_classes` 共用 512 KiB 的 worker 结果页上限，按 JSON 转义后的整行计费（单行最多 80 KiB，预留 1 KiB 收尾）。放不下下一行时，继续统计匹配总数，返回 `page_reason=byte_budget` 和首条未发记录的 `next_offset`，不为该行保留地址句柄。短页不代表索引不完整；`partial` 单独反映分析缺口。先用 `delivery.next` 读完已保存的页，再以相同筛选参数和 `offset=next_offset` 获取下一页，直到偏移为 null。

主进程校验目标、筛选、索引顺序、地址格式与句柄所属修订、分页和覆盖计数。它仅按原始拼写复核语言与角色，不调用解码器，也不重新加载目标。每页的 `.result` 证据记录来源、偏移、总数和覆盖缺口；即使没有返回行，也可在关闭目标后区分不支持和无匹配。

| symbol_language | 支持的符号线索 | 不能据此确认 |
| --- | --- | --- |
| rust | v0 及带末尾十六进制哈希分量的 legacy 名称；保留编码和完整解码名 | 无修饰导出、剥离符号后的 crate 或类型布局 |
| swift | Swift 名称、名义类型与协议描述符、类型元数据及访问器的名称后缀 | 描述符内容、字段布局或运行时实例 |
| cpp | Itanium 和 MSVC 名称，区分虚表、类型信息等候选 | 虚表槽位、基类关系或动态派发目标 |
| objc | 类、元类及 `+[Class selector:]`、`-[Class selector:]`，给出类名和 Selector | 无符号方法列表或运行时替换后的实现 |

每项保留 `symbol_index`、`raw`、`role`、`imported`。导入符号及不可映射位置只返回未映射原因；可映射定义复用 `resolve_address` 的地址转换与版本句柄。Mach-O 可重定位对象中地址零也可对应有效定义。整体语言归属为启发式，`get_evidence_bundle` 将加载器名称、角色、解码结果或未解状态分别标记为 observed、heuristic、derived 或 unknown。

显式传入 `scan_start` 或 `scan_count` 可在解码前按加载器索引分窗。起点默认 0，窗口默认 16384，范围 1–32768。`indexed_symbols` 是整个索引长度；`scanned`、`total`、`skipped`、`unresolved` 和匹配状态只描述本窗。先在当前窗跟完 `next_offset`，再把 `offset` 归零，用 `next_scan_start` 进入下一窗，直到它为 null。没有命中也要检查下一窗。窗口内仍超预算时减小 `scan_count`，从同一起点重试。

未分窗时最多检查 262144 个符号。每次最多解码 32768 个候选，原始名与解码名累计预算 8 MiB。超限报 `symbol_budget_exceeded`。无符号接口或符号表不可用返回 `unsupported`；跳过过长或非法编码的原始名、候选无法解码时返回 `partial`。计数 `skipped`、`unresolved` 反映筛选前的覆盖缺口，`no_match` 不证明不存在对应语言的代码。

### C++ 类型信息与虚表

`query_cpp_classes` 从活动 ELF 或 Mach-O 映像的 Itanium ABI 符号、加载器映射和已验证文件字节中恢复静态候选，不修改分析类库。用 `class` 精确匹配解码后的类名，`cpp_kind` 选择下表行类型；省略时按符号地址顺序混合分页。每项的 `record_va` 和 `record_offset` 指向元数据记录，不是代码地址。

每行的 `candidate_index` 标识按地址和名称排序、去重后的候选符号，`ordinal` 是筛选后的行号。`pointer_bytes` 给出指针宽度，`scan_bytes` 统计符号名和文件读取量，`index_steps` 统计候选、查找和行检查（最多 262144 步）。分页不改变扫描范围；即使提前达到页字节预算，也继续统计总量。主进程检查同一候选的记录顺序、文件与映像地址增量、继承布局、指针宽度、表地址点与槽索引。证据分别保留元数据记录位置、基类或虚表关系及可映射的代码地址。

| cpp_kind | 关联与边界 |
| --- | --- |
| type_info | 交叉核对 `_ZTI` 名称编码与类型名指针。按符号跨度和记录结构区分普通、单继承及多继承布局。 |
| base | 直接基类、公开与虚继承标志。非虚基类用 `object_offset`；虚基类的 `vbase_slot_offset` 是查找偏移的槽位置，不是对象内固定偏移。 |
| vtable | 用匹配的类型信息指针识别 `_ZTV` 表组的主表和次表，返回 `table_index`、`address_point_va`、`offset_to_top`。 |
| slot | 按表内零基索引关联槽和目标。仅对可唯一映射到文件内可执行区域的目标签发 `address_id`；`file_offset` 指向目标代码。槽可以指向调整 this 的跳板，不等于最终覆盖方法。 |

符号无长度时取下一不同地址符号和节边界中较近者。单个候选跨度最多 64 KiB，符号名与读取字节累计最多 8 MiB，最多检查 262144 个符号、16384 个类型或表候选。超限报 `cpp_budget_exceeded`。无法验证的记录或槽报告 `partial` 和 `unresolved`，不是可信的空列表。当前要求已链接、保留对应符号且文件中已有绝对指针；不应用动态重定位，不推断无符号表、相对虚表、MSVC RTTI 或运行时分派。类型及表项的解释标为 heuristic；覆盖统计为 derived，不支持时为 unknown。

### Objective-C 方法表

`query_objc_methods` 读取当前 Mach-O 加载器已经索引的类和方法表，不依赖方法符号。用 `class`、`selector`（含所有冒号）和 `dispatch=class|instance` 精确筛选，可加 `pattern` 在类名或选择子中做不区分大小写的字面子串匹配（非正则，最多 1024 字节），多个条件取交集。按加载器的类和方法顺序分页，保留同名和重复实现。`class_index` 和 `method_index` 是本次索引中的位置，不是文件偏移。

每项关联类名、可用的父类名、Selector、方法种类和静态实现地址 `imp_va`。证据保留类和方法索引、`dispatch`、原始 IMP 及映射失败原因。只有能唯一映射到文件内可执行区域的实现才提供分析地址和可复用的 `address_id`。不能映射时保留声明和 `mapping_reason`；当前页未映射数见 `unmapped_on_page`。即使地址有效，也不能据此推断某次消息发送一定调用此实现。

支持普通指针表、相对方法表、直接或间接的相对 Selector 及带填充的记录。加载器记录已发现的损坏方法表；即使其他表可用，也会返回 `partial`、`incomplete_classes` 和剩余声明。存在元数据但没有可索引方法时保守报告不完整；非 Mach-O 返回 `unsupported`。最多检查 65536 个类、262144 个方法，超限报 `method_budget_exceeded`。未覆盖的元数据、运行时注册、方法替换和继承查找不在结果范围内。

### Swift 类型与字段描述符

`query_document_layout` 可直接读取已链接 Mach-O 的 `__swift5_types` 和 ELF 的 `swift5_type_metadata`（允许前导点），无需符号表。按切片收集文件支持的节，在虚拟地址空间解析有符号相对指针，再转换为文档字节偏移。不会把虚拟地址差当成文件偏移差。两个查询都可传 `swift_name` 精确匹配类型短名，同名项按描述符偏移区分。

- `category=swift_type`：返回类、结构体和枚举的名称、种类、泛型标志、直接父上下文为模块时的模块名、声明与反射字段数、类型引用和字段描述符位置。行的 `offset` 指向类型描述符，`size` 只含固定头。
- `category=swift_field`：按所属类型返回字段或枚举用例。用 `descriptor_offset` 关联类型行的 `offset`。返回记录索引、名称、可变或间接用例标记，以及可用的类型引用位置。纯文本类型编码保留为 `type_mangling`，含二进制符号引用时标为 `symbolic_reference`，不将内嵌零字节误作字符串终点。
- 记录位置不是运行时实例布局或字段内存偏移。遇到未应用重定位的对象、间接类型引用或未支持的描述符种类时说明原因；反射字段数量不全或字段名称缺失时标记 `partial`。不展开符号引用、实例化泛型或推测已剥离的类型。重叠虚拟范围、越界指针或损坏记录表不能以完整结果交付。

## WASM 模块声明

`query_document_layout` 可读取独立模块或容器成员。省略类别时只列节。所有偏移均基于文档首字节，不是运行时地址。先按 `wasm_export` 找名称，再用函数索引关联声明、表元素和同一模块的调用边。

| category | 定位与含义 |
| --- | --- |
| `section` | `section_id` 与包含节头的范围；`payload_offset`、`payload_size` 不含节头。 |
| `wasm_type` | 函数类型的 `type_index`、`type_offset`、有序 `parameters` 和 `results`，支持多返回值。 |
| `wasm_function` | `function_index`、签名及是否为起始函数。导入行定位导入记录并给出模块和导入名；本地行定位函数体（不含长度前缀），`instruction_offset` 跳过局部声明，`local_count` 不含参数。 |
| `wasm_export` | 导出名、`export_kind` 及该种类内的 `index`。只有 function 可直接关联函数编号；保留多个别名。 |
| `wasm_element` | 按声明顺序保留函数索引向量，包括被动、声明式和主动段。仅常量偏移的主动段给出 `table_index` 和 `slot`；同槽重复声明不合并。 |

表项只表示初始声明，不证明实例化成功或运行时调用目标。未验证指令语义、非函数导出索引和表容量，不恢复操作数栈上的实参。函数类型支持数值、v128、funcref 和 externref；遇到不支持的类型形式、元素表达式或动态偏移时返回 `unsupported` 或含前缀的 `partial` 和原因。名称最长 1024 字节，单个参数或返回向量最多 128 项，嵌套向量累计最多 262144 项；超限报 `layout_budget_exceeded`，不展开局部变量组。所有页都检查所选类别的完整声明范围。

## Flutter 资产清单

`query_document_layout(category="flutter_asset")` 只解析选中的清单，不运行 Dart 或加载资源。支持旧版 `AssetManifest.json` 字符串列表、小端 `AssetManifest.bin` 及 Web 的 `AssetManifest.bin.json`。二进制读取范围参考 Flutter 的 [AssetManifest](https://github.com/flutter/flutter/blob/master/packages/flutter/lib/src/services/asset_manifest.dart) 和 [StandardMessageCodec](https://github.com/flutter/flutter/blob/master/packages/flutter/lib/src/services/message_codecs.dart)：仅处理清单所需的映射、列表、字符串及可选双精度 `dpr`，不作为通用消息解码器。

- 每行是一条资源变体声明，`key` 为逻辑键，`asset` 为清单路径。按 `flutter_key` 精确筛选，保留原始顺序和从零开始的 `entry_index`、`variant_index`。`same_path` 仅比较路径文本，不推断运行时选择。二进制的 `offset/size` 指向变体记录；Web 版 `decoded_offset/decoded_size` 只对解码后的负载有效，`decoded_bytes` 给出负载总长度。即使当前页没有变体，`offset_space` 也区分二进制文档（`document`）、Web 负载（`decoded_offset`）和旧 JSON 序号（`manifest_index`）。旧 JSON 不伪造字节位置。
- 仅在同一容器的清单目录下按原样匹配相对路径。`link=indexed` 时才返回 `asset_document_id`。重名为 `ambiguous`，缺失为 `missing`，绝对路径、上级目录等为 `not_resolved`，独立清单为 `standalone`。不提取文件、不访问宿主路径、不解码 URL。
- 输入上限 8 MiB、最多 262144 条变体，键及路径最多 1024 字节；完整验证后才返回分页结果。未识别格式标 `unsupported`，结构损坏、非法长度及超限分别按布局错误或预算错误处理。不覆盖 Dart AOT 快照、混淆还原或运行时资源加载。

## CLR 元数据与方法体

`query_document_layout` 仅在显式指定以下类别时读取 PE 的 CLR 目录和 BSJB 元数据。可以查询独立目标或容器成员，不加载程序集、不读取宿主机依赖。所有偏移均相对所选文档，元数据 token 只在同一模块内有效。

- `dotnet_stream`：列出流名称、偏移、大小和元数据中的版本字符串；版本声明不等于运行时版本。最多 64 个流，不接受重复名称、越界或重叠区间。
- `dotnet_type` 和 `dotnet_reference`：分别列出 TypeDef（标志、字段及方法数量）与 TypeRef（ResolutionScope 的 `scope_token`）。引用不是已解析的定义。
- `dotnet_field` 和 `dotnet_method`：按列表边界关联 `declaring_token`。记录本身的 `offset` 指向元数据行；`signature_offset` 和 `signature_size` 指向 #Blob 内的签名负载。方法还返回显式参数数目、泛型参数数目、`has_this`、实现标志和 RVA。`tiny_il`、`fat_il` 的 `il_offset` 和 `il_size` 仅覆盖指令字节，不含头和异常处理区。`absent`、`non_il`、`invalid` 不提供 IL 范围。
- 除流查询外可传 `dotnet_name` 精确筛选类型短名，成员按声明类型筛选；同名项不合并。仅解析 #~ 的上述表，支持 2/4 字节索引。缺少 CLR 目录、没有 #~ 或出现不支持的指针表返回 `unsupported`，无匹配返回 `no_match`。结构损坏拒绝查询；当前页中无法映射的 IL 保留声明并标 `partial`。不推断对象布局，不展开完整签名或还原托管调用图。

## Rust 源路径线索

`query_document_layout(category=rust_source)` 不依赖符号表，仅扫描文件内的 ELF `.rodata` / `.rodata.*`、PE `.rdata`、Mach-O `__const` / `__cstring`。识别以下两类 ASCII 路径片段，兼容反斜杠：

- `/rustc/<40 位小写十六进制>/library/<crate>/src/…rs`：返回 `compiler_commit`。
- `/.cargo/registry/src/<registry>/<crate>-<主.次.补丁>/src/…rs`：返回 `version`，不猜测预发布版本。

`offset/size` 从标记首个分隔符到首个 `.rs` 末尾；`source_path` 仅保留从 `src/` 开始的后缀，不打开路径。单条最多 1024 字节，累计扫描最多 64 MiB，候选与布局行共用工作量上限。没有可读候选节时为 `unsupported/rust_literal_sections_absent`，有节但没有匹配为 `no_match`。这些字符串可能来自其他数据，始终标为 `heuristic`，不据此确定依赖、编译器版本或类型布局。

## Go 构建信息与函数索引

`query_document_layout` 按需解析 ELF 的 `.go.buildinfo`、`.gopclntab` 和 Mach-O 的 `__go_buildinfo`、`__gopclntab`。PE 只在 `.data` 与 `.rdata` 中分别查找首个对齐的签名候选。支持独立文档和包内成员，不要求执行文件或加载调试符号。

- `category=go_build`：读取 Go 1.18 起的内联构建信息，区分工具链、包、主模块、依赖和替换声明。`replaces_offset` 指向前一条被替换的模块声明，即使两条记录不在同页也可关联。模块文本上限 4 MiB，不回传构建选项、链接参数或校验和。依赖是模块声明，不证明运行时调用。
- `category=go_function`：解析 1.18 和 1.20 两种 pclntab 表布局，保留函数名、表索引、元数据和名称在文档内的字节位置。行的 `offset` 指向表项而非代码。`text_offset` 和 `next_text_offset` 相对 runtime.text，不能当作文件偏移、已重定位地址或精确函数长度。可用 `go_name` 做区分大小写的子串匹配（1–128 字节），先过滤再分页；未传类别时该参数隐含 go_function。
- 表范围、条目、名称和计数在分页前校验。旧式指针构建信息或已识别节中的未知表版本标为 `unsupported`；多切片同时存在有效结果时为 `partial`。`no_match` 仅表示在上述范围内未找到匹配，不能排除其他格式、剥离节表或更早版本的 Go 代码。未恢复行号、内联调用和多代码段重定位。

## 固件记录与稀疏分段

`query_document_layout` 也接受以冒号开头的 Intel HEX（`format=ihex`）和以 S 加数字开头的 Motorola S-record（`format=srec`）。可查询独立文件或包内单个文档，分页和工作量上限同原生布局。仅支持以下两类行；不推测 CPU、运行时地址空间或未编码区域的内容。

- `category=record`：按文本顺序输出从零开始的记录索引、记录类型、角色和载荷长度。数据记录给出有效地址，扩展基址和入口记录给出换算后的地址；S5/S6 的计数字段是 `data_record_count`，不是地址。
- `category=segment`：只合并文件中连续且内存地址相接的数据记录，按起始地址升序输出。用 `first_record`、`record_count` 回查原记录。`address`、`memory_size` 是声明的内存范围，`offset`、`size` 是原文档的编码字节范围（含内部换行，不含末行换行）。不填充空洞，不把声明地址当作当前分析地址 ID。省略类别时先返回记录，再返回段。

支持 Intel 00–05，以及 S0、单一宽度的 S1/S2/S3、可选 S5/S6 和对应的 S9/S8/S7。校验每条记录的长度、校验和、计数及终止条件；拒绝空数据记录、地址回绕、缺少终止记录和尾随记录。即使只查第一页也检查全文件，地址区间重叠报 `overlapping_firmware_segments`，不按写入顺序覆盖。无地址元数据的裸固件不自动分段。

## APK、ZIP、DEX 与 Electron ASAR 只读分析

`open_target` 后使用同一 `analysis_id`。每次文档请求在同一文件流上重新校验目标 SHA-256；路径内容变化需要重新打开。成员只从内存读取，不写入文件系统。

| 工具 | 除 analysis_id 外的参数示例 | 返回范围 |
| --- | --- | --- |
| `list_documents` | `{"document":".dex","limit":10}` | 按成员名区分大小写的子串分页，包含解压尺寸和加密标记。普通文件只有自身。 |
| `inspect_android_app` | `{"limit":20}` | 按文档 ID 列出 APK 清单、资源表、资源、assets、DEX 和 SO。每页独立报告根清单状态；不解析资源 ID。 |
| `query_cross_document_references` | `{"document":"classes.dex","class":"Ldemo/Over;","method":"lookup","prototype":"(I)V","reference_kind":"jni"}` | 从指定 DEX 查询常量池引用或 JNI 候选。筛选使用完整类描述符、方法名和原型的精确匹配。 |
| `inspect_electron_app` | `{"limit":20}` | 检查根 package.json 和入口，独立分页直接依赖与 .node 模块。 |
| `inspect_dex_class` | `{"document":"classes2.dex","class":"demo.Two","method":"lookup"}` | 可用 `prototype`（如 `(I)V`）精确筛选同名方法。只检索选定 DEX 内声明的类。class 是类描述符子串，点号按斜线处理，星号列全部。method、field 互斥，按名称精确匹配，重载逐条列出。 |
| `search_binary` | `{"kind":"document","document":"resources.arsc","pattern":"委托"}` | 按 UTF-8、UTF-16LE 顺序返回区分大小写的字面量命中及编码。偏移相对于解压后的成员，不是 APK 文件偏移或虚拟地址。 |

`inspect_android_app` 的 `result.manifest` 不随分页位置改变。仅有一个根 `AndroidManifest.xml` 且能读取二进制 XML 根属性时才返回 `package`；`attribute_offset` 是解压后清单内的属性记录位置，不是 ZIP 偏移。仅校验相关字符串、属性边界与元素配对，不做完整 Android 格式验证。读取上限 2 MiB，元素深度与根属性数各限 256。

- 根清单缺失时返回工具错误。多个同名根清单返回 `ambiguous`，不选其中一个；加密、超限、读取或解析失败返回 `unavailable` 和原因。两种情况的整体结果均为 `partial`，仍可查看其他成员。
- `document_count` 计全部 ZIP 条目，`result.total` 仅计识别的非目录成员。`assets/` 下的文件按 `asset` 列出，即便扩展名为 .dex 或 .so，也不能据此认定它们会被加载。使用返回的 `document_id` 阅读对应成员。规范化结果每页最多 512 KiB；超限时按 `next_offset` 续查。
- 在 `view=findings` 中，包名观察附清单 ID 与成员内偏移；无法确认的包名标记为未知，不影响目录条目本身的观察。主进程在入库前检查角色、文档身份、包名与清单摘要的一致性，不重新执行 XML 解析。

`inspect_dex_class` 默认选择 `classes.dex`，独立 DEX 默认选择自身。只解析标准 112 字节头的 DEX；成员检索须指定完整名称或由 `list_documents` 返回的 `document_id`，二者互斥，不自动递归。ID 绑定当前分析版本和目录索引，同名条目须按 ID 读取。类和成员的 offset 指向声明；方法存在文件内代码时另给 code_offset。只覆盖静态可读内容，资源、清单和字符串不能证明方法存在、运行时行为或接口可用性。

`list_documents` 和 `inspect_dex_class` 在 `normalized_result` 中给出 `container`（zip、asar 或 standalone）和过滤前的 `document_count`。DEX 另给成员解压后字节数 `document_size`，成员行保留原始 `access_flags`，方法行给出 `prototype`，字段行给出声明类型描述符 `field_type`。主进程核对目录索引与父级关系、成员归属、筛选条件、投影列类型、偏移范围及续页位置。字段或方法的所有者与类定义不符时，worker 拒绝该查询，不按空结果处理。

这两个工具每页规范化结果最多 512 KiB，预留 24 KiB 容纳最后一行和结尾。遇到 `reason=page_byte_limit` 时计数仍覆盖全部匹配项，须按 `next_offset` 续查。该限制不限制容器或 DEX 解析器的内部内存。关闭目标后，用 `inspect_analysis_view(view=findings)` 复查本页：总数是推导结果，目录和声明是静态观察。`match_index` 是筛选后的序号，不能当作目录索引。DEX 的 `document_offset` 相对于成员，ASAR 的 `file_offset` 相对于容器；字段未投影时不补猜位置。

文档工具支持 offset、limit（默认 20，最多 500）、fields 投影和 next_offset。目录上限 100000 项，单成员解压读取上限 64 MiB，字面量上限 128 字节。目录可读不等于成员内容有效。读取 ZIP 成员时单独检查 EOF，使 libzip 延后报告的 CRC 错误不会被当成零命中。成员缺失、同名歧义、加密或读取失败返回工具错误。

可选 Android SDK 回归使用 JDK 11+ 的 `javac`、AAPT2 和 D8 在临时目录构建未签名双 DEX APK，验证包名、资产命中、声明类型、重载及跨 DEX 引用；不签名、安装或运行样本。下例路径按本机 SDK 版本替换：

```sh
python3 scripts/verify_mcp_documents.py build-mcp/binrz/rz-mcp/rz-mcp \
  --android-build-tools "$ANDROID_HOME/build-tools/36.0.0" \
  --android-jar "$ANDROID_HOME/platforms/android-36/android.jar"
```

### 跨文档引用

`query_cross_document_references` 必须指定源 `document` 或 `document_id`。原生依赖查询见[原生文档布局与依赖](#原生文档布局与依赖)。默认扫描普通 Dalvik 方法、字段、类型和字符串引用，可按 `reference_kind` 选择 method、field、type 或 string。每条记录包含源方法、指令偏移、池索引、符号和匹配声明位置；`declared` 不代表运行时分派。每次最多 32 个 DEX、合计 64 MiB、200 万步和 50 万个声明，每条展示最多 8 个匹配。检查 invalid、unsupported、dex_omitted、truncated 和 matches_truncated，不能把不完整结果当作唯一解。

`reference_kind=jni` 改为枚举 native 声明，依据 [JNI 名称解析规范](https://docs.oracle.com/en/java/javase/25/docs/specs/jni/design.html#resolving-native-method-names) 比对同包 ELF 中已定义的全局或弱函数符号。候选保留 SO 文档 ID、符号、地址和匹配依据。重载短名或多解标为 ambiguous；无匹配为 unresolved。最多检查 32 个 SO，与源 DEX 共用 64 MiB；检查 libraries_skipped 和 symbol_limit。不会加载库、推断动态注册或确认绑定。

DEX 池引用和 JNI 页都返回 `status`、`total`、`offset`、`limit`、`next_offset`。按以下顺序判断结果：

1. 先检查 `status`。`no_match` 表示在支持的范围内未找到匹配；`partial` 可能来自损坏输入、扫描缺口、歧义或当前页存在未解项，即便列表为空也不能据此排除引用。一次只解析选定文档，兄弟 DEX 和 SO 只在 ZIP/APK 中查找。
2. 对池引用核对 `instruction_steps` 和 `declarations_checked`。`scan_stop=instruction_limit` 时 `total` 只计已扫描前缀；`declaration_limit` 表示声明匹配未完成。重复引用共享一次声明查找，但保留每个调用位置。JNI 的 `invalid` 计入无法解析或归属错误的声明；短名、长名各显示至多 8 项。
3. 按 `next_offset` 续查；单页 512 KiB，`reason=page_byte_limit` 表示本页因字节预算提前结束，不是扫描中断。不同页可能匹配不同的声明，需逐页检查 `partial`。用 `delivery.next` 补齐当前页的传输分块。
4. 主进程校验源文档、选择条件、指令类型与跨度、声明或导出位置、成员大小与扫描计数，以及候选名称和歧义状态。保留期内，`findings` 按路径区分源指令或 native 声明、解析结果和每个目标。目标的 `document_id` 与 `source_document_id` 分列；`space=document_offset` 只表示成员内字节偏移，`elf_address` 不是文件偏移。JNI 候选始终是启发式线索。

### Electron 静态清单

对 .asar 按 [Electron ASAR 读取实现](https://raw.githubusercontent.com/electron/asar/main/src/disk.ts) 解析内嵌目录和数据偏移。目录头最多 8 MiB，根 package.json 最多 1 MiB。`list_documents` 提供父子 ID；`search_binary` 只读内嵌文件，不跟随链接或访问外置文件。`inspect_electron_app` 在包内查找 main（缺省 index.js）和根 node_modules 下的直接依赖，版本要求不代表已安装版本。不执行 JS，不模拟完整 Node 模块解析。

两张表分别使用以下参数和续页字段。行号从 0 开始，默认各 20 项，最多各 500 项。规范化结果合计不超过 512 KiB；任一表因字节预算提前结束时，其分页信息中会有 `reason=page_byte_limit`。使用返回的下一行号，不按请求行数累加。

| 内容 | 输入 | 行数组 | 分页与状态（相对 `normalized_result.result`） |
| --- | --- | --- | --- |
| 包含的 .node 模块 | `offset`、`limit` | `native_modules` | `total`、`next_offset`、`native_status`、`unavailable` |
| 直接依赖声明 | `dependency_offset`、`dependency_limit` | `dependencies` | `dependency_page` 内的 `total`、`next_offset`、`status`、`unavailable`、`invalid_groups` |

- 两表分别统计全表的不可用行数。无行且无异常为 `no_match`；缺失、歧义、链接、外置或无效声明会使相应表为 `partial`，不随当前页是否包含该行而改变。普通翻页不表示分析不完整。依赖先列 dependencies 再列 optionalDependencies，保留重名声明。非对象的依赖组计入 `invalid_groups`。
- 缺失、无法解析或存在重名根清单时，不返回入口与依赖表，仍列出原生模块。重复的 main、dependencies 或 optionalDependencies 根键标为 `ambiguous_manifest`，不默认选第一项。入口来源 `entry.source` 区分显式声明和默认入口。路径以斜线结尾时只查目录下的 index 文件。
- 主进程检查成员 ID、路径、范围、同 ID 多处引用的一致性及两套分页。内嵌项的 `file_offset` 相对 ASAR 文件，外置项不提供偏移。`view=findings` 分开标记版本要求（清单观察）、内嵌路径匹配（推导）与未解析关系（未知）；不将文件存在当作版本匹配或模块已加载。

用本机已有的打包器运行可选回归：`python3 scripts/verify_mcp_asar.py build-mcp/binrz/rz-mcp/rz-mcp --asar /absolute/path/to/asar`。脚本仅打包临时生成的静态文件，按偏移核对内容，不加载模块。


### 索引与导入名证据

`analysis_status.indexes` 逐项给出与 `query_inventory` 一致的 functions、imports、exports、strings、sections 来源。只在完整扫描后报告 `count`：正数为 `ok`，零为 `no_match`。未分析函数、缺少加载器回调或读取失败时分别标记 `not_analyzed`、`unsupported`、`failed`，附原因，不返回虚构的零值。各表依次读取，复用逐行解析预算。在 `inspect_analysis_view(view=findings)` 中，每条索引证据带有 `kind` 和 `source`，成功时保留 `count`，其余情况保留 `reason`。主进程按索引种类校验状态和原因：只有导入、导出和节表可以报告缺少回调；读取失败、格式错误或扫描超限都属于 `failed`。

`detect_capabilities` 只对导入项的 `name` 做不区分大小写的子串匹配，不扫描模块名、字段名或序列化 JSON。每类保留首个命中的 `import_name`、`matched_term` 和从零开始的 `import_index`；同一分析版本下可用无过滤的 `query_inventory(kind=imports, offset=import_index, limit=1)` 核对。命中只是启发式线索；`no_match` 不排除运行时存在该行为。没有导入回调时返回部分证据和 `unsupported`，不报告扫描总数。缺失或为空的名称、超过 4096 字节的名称分别返回工具错误 `missing_import_name`、`import_name_too_large`，不发布扫描中途的匹配。

每个命中在 `findings` 中分成三条证据。例如 `.capabilities[1]` 是启发式分类，`.capabilities[1].import_name` 是导入表中的名称观察，`.capabilities[1].matched_term` 是推导出的匹配位置。后者用 `source_path` 指向名称，`match_offset` 从名称开头按 UTF-8 字节计数，`match_size` 是字节长度，`match_scope` 区分整名（`whole_name`）与子串（`substring`）。证据不重复存放长名称。

一个名称可以命中多类。同一类按导入顺序取首个名称，再按规则表顺序取首个匹配词，不按词在名称中出现的先后排序。主进程用回包中所有命中名称交叉核对序号、首个匹配词及其他类别的否定结果；未返回的名称无法据此复核。即使整名命中，也不是调用或执行证据。

### 批量关键词

`query_inventory` 和 `search_binary` 的函数查询必须先分析，未分析返回 `analysis_required` 和恢复参数。加载器缺少所需的 imports、symbols（导出）或 sections 回调时，证据标为 `partial`，内层 `result.status=unsupported`、`reason=loader_callback_absent`，不伪造空表。支持的查询按全部匹配数区分 `ok` 和 `no_match`，越过末页不改变匹配状态。多词搜索同时报告每组状态；全部零命中时整体为 `no_match`。

`search_binary` 的 `pattern` 和 `patterns` 二选一。后者接受 1–32 个词，支持 strings、imports、functions 和 document，按原顺序返回 `result.groups`，每组含 pattern、total、items、next_offset，分页参数逐组生效。零命中是正常结果。文档模式单次校验 SHA-256、读取一个成员，对同一缓冲区按编码各扫描一次；非压缩独立文件可省略 document。可用 `context` 指定命中两侧各 0–64 字节，返回 context_offset 和 context_hex，不将任意二进制误当成文本。

主进程在保存证据前核对目标摘要、操作、投影字段、分组顺序、匹配状态和分页推进量。库存行在过滤前及投影后分别检查各自的必要列与类型。未指定 `fields` 时，主进程还逐行复核关键词是否命中返回值，排除 `reference_context` 提示；投影可能隐藏匹配列，不对已省略的值作此断言。文档模式还核对分析版本下的 `document_id`、解压后字节数 `document_size`、偏移范围和编码顺序。若返回了 `context_hex`，还要验证窗口边界及其中的匹配字节。校验失败返回 `invalid_provider_result`，不分配证据 ID。这是回包一致性检查，不是独立重扫文件来证明没有漏报。

用 `inspect_analysis_view(view=findings)` 可在关闭目标后复查搜索页。每组的 `total` 和 `returned` 分别为匹配总数和本页行数；重复关键词按组下标区分。命中项的 `match_index` 从该组首个匹配起按零计数。文档字节命中标为 `observed`，位置使用 `document_offset`，不当作虚拟地址；库存匹配及计数标为 `derived`，不支持的索引标为 `unknown`。投影省略的偏移或编码不会补猜。

- 文档模式将最多 32 个词编入同一字节匹配器。先 UTF-8、后 UTF-16LE，按 64 KiB 分块计数，保留跨块、重叠及重复匹配。只保存请求页内的偏移；组合上下文的最坏输出过大时，会统一降低各组的实际 `limit`。
- 元数据模式逐行校验和解析原生库存，最多 64 MiB 库存 JSON、262144 行、每行 4 MiB。按字符串值匹配，不把字段名当作样本内容，匹配后再投影。每页总行数据按 4 MiB 减 64 KiB 预留空间分配给各词。字节配额先耗尽时返回 `reason=page_byte_limit`；若一行也放不下则报 `inventory_item_too_large`，可减少关键词或用 `fields` 投影。匹配页已满也要检查后续行；尾部出错时不发布早先的命中或计数。
- 函数、导入、导出、节由 worker 直接遍历原生对象，复用 CLI 的单行 JSON 编码器。来源标识 `aflj`、`iij`、`iEj`、`iSj` 不表示先执行命令并收集整张表。`query_inventory`、元数据搜索、`analysis_status` 与 `detect_capabilities` 共用逐行预算和校验；分类器仅复制各规则首次命中的导入名。导出从完整符号表筛选，节从节和段的合表筛选，262144 上限作用于筛选前的候选数。
- 函数按入口地址排序，不修改分析引擎的列表。生成前检查基本块与变量合计最多 1048576 项，单块最多 4 MiB，各函数基本块累计最多 64 MiB（共享块按所属函数分别计费）。主进程按投影复核页内地址顺序、引用类型与入度和出度。行写入上限取 4 MiB 和库存剩余额度扣除分隔符后的较小值。引用收集和加载器对象另占内存。
- 库存命中的证据保留来源标识；函数 `offset` 标明分析地址空间，导入保留 `ordinal` 及可用的 `plt`，导出和节保留文件偏移与映射地址。导入序号不等同于按过滤结果计数的 `match_index`。
- 字符串不再生成或缓存完整命令 JSON。`query_inventory` 和 `analysis_status` 共用加载器的字符串表（来源 `izj`）；`search_binary` 重新扫描整个文件（`izzj`），范围与表内计数可能不同。两者均逐行序列化、计费和匹配；底层字符串向量仍需驻留，行预算不是向量或临时缓冲区的峰值上限。
- 为限制按地址查节的线性扫描，字符串候选数最多 262144，候选数乘以节和段的总数最多 2²⁶。即使只请求一个命中，也要对完整来源计费。超限返回 `inventory_budget_exceeded`，不发布不完整的搜索页；`recovery.next` 可检查当前索引状态，不能靠缩小 `limit` 解决来源超限。索引计数失败时不填零。
- 字符串的 `type` 和 `encoding` 使用同一检测结果，无法确定时为 `unknown`。`size` 是来源字节数，可含终止符；`length` 是字符数。证据按实际保留的列记录 `paddr`（文件偏移）、`vaddr`（加载器映射地址）和编码，不用一侧地址推算另一侧，也不把无效地址哨兵作为位置。
- 搜索页的 `next_offset` 与记录的 `delivery.next` 是两层分页：后者只补齐本页证据。读取下一批命中时使用每组实际返回的 `next_offset`，不要按请求的 `limit` 自行累加；续页位置不同的组分开查询。


```json
{"kind":"document","document":"resources.arsc","patterns":["history","委托"],"context":8,"limit":5}
```

## 现有进程与源码

- 只接受绝对路径，可选 SHA-256 校验；不跟随不受信任的外部分析路径。
- 单请求超时、请求/响应大小上限、同一 session 串行执行。
- POSIX supervisor 按请求 ID 的类型和值取消；排队取消不丢弃会话。
- 不提供 `raw_rizin_command`、shell、`execute_target`、debug continue、write bytes。

`rz-mcp` 当前由 supervisor 进程启动 `--worker` 子进程承载 librz。supervisor 转发 stdio，120 秒执行期限到达或取消在途请求会强制回收 worker，旧队列请求返回会话失效错误；worker EOF 后不会复用其 session。主进程在提交状态前校验响应类型、会话 ID 的 worker PID 前缀、分析 ID 与修订号、目标摘要及配置一致性。非法帧丢弃该槽，不将错误状态发布为可用会话。正常 EOF 要求空闲 worker 退出码为 0；清理无法确认会记录 `cleanup_failures`，supervisor 最终非零退出。

macOS 从当前进程取得可执行映像路径，不依赖 `argv[0]`。通过 `POSIX_SPAWN_CLOEXEC_DEFAULT` 只向 worker 传递请求与响应管道及标准错误（缺失时指向 `/dev/null`）。该措施不隔离环境变量和文件系统权限。

**构建树故障验收**。运行 `meson test -C build-mcp mcp-pool --print-errorlogs`。Meson 传入不安装的 `mcp-supervisor-fixture`，由同一测试映像启动子进程，避免依赖 POSIX 脚本启动方式。测试区分以下四种结果：

| 测试 worker 行为 | 主进程必须满足的约束 |
|---|---|
| 只写部分响应就退出 | 丢弃未完成的帧，返回 `-32004`；再次请求启动新进程 |
| 部分响应后停止写入 | 执行超时返回 `-32003`，队列返回 `-32001`，不保留未结字节 |
| 真实 worker 完成清理后延迟退出 | 超过 250 ms 强制回收，确认旧进程退出后才允许同槽重开；连接 EOF 再次回收 |
| 真实 worker 清理后非零退出 | 已提交的关闭响应只发送一次；排队及重试均返回 `-32008`，槽位隔离，主进程非零退出 |

故障开关只存在于测试映像，不属于服务器配置。非零退出与操作系统拒绝终止是不同故障，前者不能证明后者已覆盖。

执行期限与排队期限独立：

- `params._meta.timeout_ms` 从调度开始计时，默认 120000 毫秒；可选 `queue_timeout_ms` 从入队计时，默认不设等待期限。两者均为 1–120000 的整数毫秒。等待超时仅释放该请求的配额并返回 `-32006`，不会回收正在执行其他请求的 worker。
- 仅传入字符串或整数 `params._meta.progressToken` 的 worker 请求产生 `notifications/progress`。调度、首个已确认阶段或分项、收到终态分别通知；其余观察至少间隔 500 ms。`progress` 为递增通知序号，不报告百分比或虚构总量。`message` 标明耗时和已验证阶段，例如文件摘要校验、加载映射、分析前源文件复核，批量任务另报已完成数与错误数。终态后不再通知。
- `analyze_functions` 逐条提交已完成分项。主进程核对请求 ID、索引、选择器、结果类型或错误码，只接受有序前缀。正常结束须完成全部请求项；中途超时、常驻内存超限、取消或崩溃时，在清空会话前尝试将已确认的前缀发布为一条 `partial` 证据。唯一终态仍为原 JSON-RPC 错误；成功保留时 `error.data.partial_evidence_id` 和 `next` 指向历史记录。`normalized_result` 的 `requested`、`completed`、`errors` 和 `interrupted` 分别表示请求数、已完成数、分项错误数及中断码。未完成项不充作失败项或空结果。既无已确认分项也无可用入口块快照，或保留容量不足时不签发证据 ID。

### 多目标调度与内部协议

每个连接有 4 个独立槽位，按需启动独占 worker。`open_target`、`target_session`、`close_target`、`capability_status`、`resume_analysis` 和 `migrate_checkpoint_metadata` 接受整数 `slot`（0–3，默认 0）。重新打开只替换指定槽位；没有自动淘汰其他活动目标的策略。关闭后回收子进程。历史证据按连接统一保留，不依赖原槽位存活。

分析请求只传 `analysis_id`，由主进程精确匹配已提交的快照。每槽串行 FIFO，worker 执行前再次检查版本，拒绝排队期间失效的 ID。跨槽请求可以乱序完成，客户端按 JSON-RPC ID 关联响应。目录、状态和证据查询由主进程直接处理，无需排在分析任务后面。

| 资源 | 每槽限制和回收 |
| --- | --- |
| 请求 | 1 个执行中、最多 32 个等待；在途和等待请求原始帧合计不超过 4 MiB。超限返回 `-32002`，不回收正在运行的任务 |
| 命令缓存 | 概览命令和结果合计最多 2 MiB；超限跳过缓存，版本变化或开始扫描支持的库存时清空 |
| 常驻内存 | 每个 worker 默认 1 GiB，同一连接的 worker 池合计默认 2 GiB。主进程采样超限后回收选中的槽，在途请求返回 `-32007`；空闲回收不发送额外响应 |
| 故障 | 超时 `-32003`、worker 异常 `-32004`、取消 `-32800`。该槽等待任务在正常回收后返回 `-32001`，不向新进程重放 |
| 清理失败 | `-32008`：本连接不再使用该槽；该槽排队和后续路由到该槽的 worker 请求失败，其他槽仍可用 |

**常驻内存采样**。启动服务前可设置 `RZ_MCP_WORKER_RSS_BYTES` 降低每槽阈值（1–1073741824 字节），设置 `RZ_MCP_POOL_RSS_BYTES` 降低全池阈值（1–2147483648 字节）。仅接受十进制正整数，非法值分别回退到默认值。查看 `server_status.worker_memory` 的 `mode`、`limit_bytes`、`pool_limit_bytes` 和采样间隔。macOS 读取进程任务信息。

`sampled_rss` 模式下，主进程按在途 25 ms、空闲 250 ms 的目标间隔检查，也在读取 worker 回复前检查。任一槽到期或有回复时，同一轮重新采样全部运行中的 worker，不累加各槽历史峰值。槽位的 `rss_bytes` 是最近成功采样值；最新一次采样失败时省略该值，标记 `rss_status=unavailable`，累计 `rss_failures`，本次不据此回收。`rss_peak_bytes` 是该槽跨重启的最大已观测值，`rss_discards` 是超限回收次数。

先回收单槽超限的 worker，再检查剩余总量。若空闲槽本身已超过全池阈值，先回收最大的空闲槽；否则优先回收最大的在途槽，避免新请求增长时误淘汰较大的空闲会话。相同大小按槽号从小到大选择，直到已测总量不再超限。每次回收沿用单槽的队列、部分证据与重启规则。

`pool_sample_complete=true` 时，`pool_bytes` 为仍在运行的 worker 最近一轮 RSS 之和；有未采样或采样失败的运行槽时省略总量，仍可依据已知部分超限回收。`pool_peak_bytes` 记录回收前同轮已测总量的历史最大值，`pool_discards` 在池和槽两级统计因总量超限回收的次数，也是槽级 `rss_discards` 的子集。共享页可能重复计数。此限制不包含主进程或其他连接，也不是操作系统硬限制：主进程阻塞、采样失败或采样间的短时峰值都可能漏检。

`server_status.slots` 按槽位显示活动分析 ID、进程和任务状态、队列长度、请求字节数、缓存字节和当前缓存项命中数、启动和异常回收次数。缓存配额不是进程 RSS 限额。requested_profile 是打开时的默认请求，executing 和 executing_profile 是当前调度的操作及分析配置（排队请求不改变它们），committed_profile 是最近一次成功提交的分析配置。打开后先为 none；版本提交后清空命令缓存和活动句柄。

当响应提交后没有活动会话（如 `close_target`），或连接 EOF 时空闲进程需要退出，主进程先给 worker 250 毫秒自行退出。超时后强制终止；强制终止后最多再等待 1000 毫秒。正常退出路径返回非零、关闭管道失败或无法确认终止时，累计 `cleanup_failures`，设置 `server_status.slots[].quarantined=true`，主进程最终非零退出。已发送的关闭结果只确认会话关闭，不重复发送错误；在途异常保留原错误。丢弃会话不代表操作系统已终止旧进程。

私有管道在单行 JSON 前写入定长 `RZM1` 帧头，包含类型（请求 Q、阶段或分项 P、终态 R）、子进程 PID 和消息字节数；独立管道生命周期区分 PID 复用。双向检查长度、方向、实例及单一 JSON 值，主进程还核对带类型的请求 ID 和响应字段。外部 MCP stdio 不带该帧头。POSIX 回归 `scripts/verify_mcp_pool.py` 用暂停和强制退出自有 worker 验证并行、超时、取消、崩溃、重启、配额及历史证据。

主进程收到完整的 25 字节帧头即可核对类型、PID 和长度。请求载荷最多 1 MiB，回复载荷最多 16 MiB。长度为零、超过上限、非法十六进制、错误方向或 PID、内嵌 NUL、超过声明长度仍无换行时，主进程按非法回复处理（`-32004`），无需等到超时。合法的短片段仍可等待后续字节。批量进度与损坏的后续帧在同一次读取中到达时，先核验并保留已完成前缀，再处理错误。

外部请求必须声明 `jsonrpc: "2.0"`。请求、私有帧、分项及终态载荷均使用严格 UTF-8 JSON，拒绝解码后含 NUL 的字符串及任意层级的重复对象键（包括转义后同名的键）。不改变数组中的重复值，也不影响 ASAR 等输入文档按序号保留同名成员。外部请求版本或键冲突返回 `-32600`，不采用含歧义的 ID；格式或结构预算不合格返回 `-32700`，均不派发。worker 会话状态或批量分项存在冲突键时，丢弃该槽，不发布有歧义的内容。

构造 JSON 树前另按左括号 `[`、`{` 和逗号计数，忽略字符串内的标点。最多嵌套 64 层。请求最多 32,768 个结构标记，终态外层 256 个，进度外层 512 个（含最多 64 条入口块指令），普通结果内层 524,288 个；字节读取使用更低的单独上限。函数批次双方独立累计分项用量，预留 1,024 个标记给包裹字段和中断恢复。worker 对超预算项返回 `batch_result_limit`，后续较小项仍可处理；主进程拒绝越限分项，只保留已校验前缀。该限额约束解析开销，不等于进程内存硬上限。

每槽首次读取回复时分配 4 KiB 缓冲区。只有实际填满才扩容，最多为 16 MiB 加帧头和换行共 26 字节；分片查找换行只扫描新到的字节。收到终态或回收 worker 后释放缓冲区。`server_status.slots[]` 中 `reply_buffer_bytes` 和 `reply_buffer_peak_bytes` 表示当前及跨重启最大分配容量，不含 JSON 解析、证据留存和其他主进程开销。

单独运行 POSIX 进程池测试前，先执行 `ninja -C build-mcp binrz/rz-mcp/rz-mcp binrz/rz-mcp/mcp-supervisor-fixture`。测试程序与正式入口链接同一个 runtime，仅测试程序接受指定的模拟 worker，不随产品安装。

当前实现按执行位置分工：

| 位置 | 责任与代码 |
| --- | --- |
| 入口和协议 | `mcp_entry.c` 识别映像并分派进程，`rz-mcp.h` 定义会话契约。`mcp_tools.c` 从注册表生成声明、校验参数并路由。 |
| 主进程调度 | `mcp_supervisor.c` 管理子进程、队列、超时和取消。每个槽独立持有会话版本及资源状态。 |
| 主进程结果接收 | `mcp_service.c` 先校验再保留。`mcp_overview.c` 检查概览字段类型、缺失项和会话配置；`mcp_native_page.c` 核对会话坐标、原生指令、表项与导航动作；`mcp_language.c` 和 `mcp_cpp.c` 复核符号页及相应声明。`mcp_document_page.c` 验证文档归属、目录、DEX、JNI、应用清单、Source Map 与分页；`mcp_layout_page.c` 按格式和类别复核布局行、切片及依赖候选。`mcp_evidence.c` 从已保留的结果生成可回读的来源与推断。 |
| worker | `mcp_main.c` 处理内部帧，`mcp_session.c` 管理 Rizin 会话和结果封装，`mcp_overview.c` 读取有界的加载器字段，`mcp_native.c` 提供地址映射、反汇编和跳转表。`mcp_documents.c` 打开经核对的目标流、选择文档并分派给格式解析器。`mcp_layout.c` 为布局解析器统一计数、分页和匹配成员。 |

主进程的复核只检查请求和结果之间可验证的约束，不重开目标、加载插件或重复执行分析。比如它能拒绝过期文档 ID 或跨切片的偏移，但不能由一个名称候选证明库已加载。

### MCP 回归与 sanitizer

常规构建运行 `meson test -C build-mcp --suite mcp -j 2 --print-errorlogs`。下列 macOS 命令在独立构建目录编译同一份源码，不替换现有客户端使用的二进制。需要先备齐本地子项目；`--wrap-mode=nodownload` 禁止配置时自动下载。

```sh
meson setup build-mcp-sanitize -Dcli=enabled -Dbuildtype=debug \
  -Db_sanitize=address,undefined -Db_lundef=false --wrap-mode=nodownload
ninja -C build-mcp-sanitize -j 6 binrz/rz-mcp/rz-mcp \
  binrz/rz-mcp/mcp-supervisor-fixture binrz/rz-mcp/libmcp-provider-fixture.dylib
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 \
  meson test -C build-mcp-sanitize --suite mcp --no-rebuild -j 2 --print-errorlogs
```

先从 `compile_commands.json` 核对 MCP 编译单元使用 `-fsanitize=address,undefined`，再检查 `meson-logs/testlog.json` 的测试结果和诊断。进程池测试会主动终止自有测试进程，不能只看进程是否存活。该命令只覆盖 MCP 套件，不验证泄漏、其他操作系统或仓库的其他套件。

## 当前实现状态

`open_target` 返回会话和初始快照（`analysis_profile: "none"`）。调用 `run_analysis`、`rename_symbol` 或 `annotate_function` 成功后，使用响应中的新 `analysis_id` 并重新获取函数句柄。打开时在独立候选对象中校验文件、映射、配置、可选恢复日志和会话 JSON，全部成功后才替换活动状态。摘要不匹配、文件映射越界或 raw 配置不可用不消耗活动版本，错误的 session_valid 表明原会话是否保留。目标查询在命中命令缓存前也校验路径内容的 SHA-256，逐块比对加载器持有的源描述符；不一致时返回 target_changed_or_unavailable。此校验不锁定外部写入者。直接调用点来自函数基本块的指令解码，目标数按地址去重，未解间接调用单列；这不代表完整间接调用图。运行 `python3 scripts/verify_mcp_lifecycle.py` 检查上述行为和 POSIX 取消路径。

当前仓库已加入纯 C `rz-mcp` 协议层和第一批逆向工具：支持目标会话、分页符号查询、函数 facet、地址/字节检查、受控分析、比较、能力导入查询、SHA-256 身份、worker 隔离和 session-only 元数据。运行 `python3 scripts/verify_mcp.py` 检查会话协议，`python3 scripts/verify_mcp_native.py` 检查全工具参数契约及合成 PE、raw 地址与批量操作。APK 多 DEX、独立 DEX 与成员搜索由 `python3 scripts/verify_mcp_documents.py` 验证；其他格式 fixture 和语义分类见 TODO。合成 PE 的调用路径与覆盖率由 `scripts/verify_mcp_graph.py` 验证，动态目录由 `scripts/verify_mcp_catalog.py` 验证。运行 `python3 scripts/benchmark_mcp.py build-mcp/binrz/rz-mcp/rz-mcp` 比较本地完整/精简目录和单项/批量四组任务。RSS 是独立试验的子进程峰值，不是进程树同时占用；未使用模型，客户端和估算 token 均标为 null。
