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
8. `search_binary`：检索字符串、函数、导入或文档字面量。
9. `read_bytes`：读取受长度限制的局部字节。
10. `run_analysis`：使用 `fast/standard/deep` 等受控 profile，不接受任意配置脚本。

已增加与 ghidra-rs 工作流兼容但不复制其内部实现的入口：`binary_overview`、`query_inventory`、`function_view`、`list_segments`、`address_to_file_offset`、`inspect_native_instruction`、`procedure_references`。这些入口当前复用 Rizin 的原生结果，后续会逐步正规化 facet 和 limitations。

第二阶段：`compare_targets`、`compare_functions`、`explain_function`、`detect_capabilities`、受人工确认保护的 `rename_symbol` 和 `annotate_function`。

## 地址与批量反汇编

`open_target`、`target_session` 返回原始镜像基址 `image_base`、当前分析基址 `analysis_base` 和默认空间 `default_space`。下表均省略必需的 `analysis_id`。地址用十六进制字符串，空间由调用方明确指定，不试探其它空间。旧调用默认 `analysis`。

- `va` 是文件声明的静态虚拟地址（不含运行时 ASLR），`rva = va - image_base`，`analysis = analysis_base + rva`。
- `file_offset` 是原文件字节偏移，依加载器映射转换，**不是** RVA。例：某 PE 的镜像基址为 0x400000，代码节 RVA 为 0x1000、文件偏移为 0x200，则 VA 0x401000 对应文件偏移 0x200。
- `resolve_address` 和 `address_to_file_offset` 返回以上四种地址、所属映射、可用的节名、精确符号和已分析的包含函数。无符号或未建函数索引时相应字段为 null。原始文件可显式用 `raw: {"language":"x86","base":4096}` 打开，使用线性文件映射。
- 单次读取限一个映射、最多 1 MiB；虚拟补零、冲突映射、截断和未映射地址不是文件证据。解码结果与源字节不一致时也拒绝返回指令。返回的反汇编操作数及 jump/fail 地址仍在分析空间。

| 工具 | 参数示例 | 语义 |
| --- | --- | --- |
| `resolve_address` | `{"space":"va","address":"0x401000"}` | 先核对映射再读数据 |
| `read_bytes` | `{"space":"file_offset","address":"0x200","length":5}` | result 保持字节数组，外层 location 给出映射 |
| `inspect_address` / `inspect_native_instruction` | `{"space":"rva","address":"0x1000"}` | 单条指令及来源 |
| `inspect_addresses` | `{"space":"rva","addresses":["0x1000","0x1005"]}` | 1–128 个地址，按输入顺序返回 items 和 errors 计数 |
| `disassemble_range` | `{"space":"va","address":"0x401000","count":3}` | count 或不包含的 end 二选一；最多 256 条，不能截断指令 |
| `resolve_jump_table` | `{"space":"rva","address":"0x1010","width":2,"count":3,"base":"0x1004","scale":2,"signed":true,"endian":"little"}` | 1–256 项；width 取 1/2/4/8 字节；默认目标端序。无 base 则按同一地址空间内的绝对值解释；有 base 则按 base + entry × scale，默认无符号、倍率 1。须先从分派代码确定布局，不自动推断或执行分支 |

参数不符合 `tools/list` 时返回 JSON-RPC 参数错误。单项失败返回 `isError=true` 与 `error.code`，例如 `unmapped_address`、`not_file_backed`、`read_failed`、`decode_failed`、`decoder_bytes_mismatch`。地址批次或跳转表部分失败时保留逐项 error，全部失败时另置 isError；连续反汇编失败则不交付中途结果。会话所指源文件变化后须重新打开。

## APK、ZIP 和 DEX 只读分析

`open_target` 后使用同一 `analysis_id`。每次文档请求在同一文件流上重新校验目标 SHA-256；路径内容变化需要重新打开。成员只从内存读取，不写入文件系统。

| 工具 | 除 analysis_id 外的参数示例 | 返回范围 |
| --- | --- | --- |
| `list_documents` | `{"document":".dex","limit":10}` | 按成员名区分大小写的子串分页，包含解压尺寸和加密标记。普通文件只有自身。 |
| `inspect_dex_class` | `{"document":"classes2.dex","class":"demo.Two","method":"lookup"}` | 只检索选定 DEX 内声明的类。class 是类描述符子串，点号按斜线处理，星号列全部。method、field 互斥，按名称精确匹配，重载逐条列出。 |
| `search_binary` | `{"kind":"document","document":"resources.arsc","pattern":"委托"}` | 按 UTF-8、UTF-16LE 顺序返回区分大小写的字面量命中及编码。偏移相对于解压后的成员，不是 APK 文件偏移或虚拟地址。 |

DEX 查询默认选择 `classes.dex`，独立 DEX 默认选择自身。只解析标准 112 字节头的 DEX；成员检索须指定完整名称，不自动递归。类和成员的 offset 指向声明；方法存在文件内代码时另给 code_offset。只覆盖静态可读内容，资源、清单和字符串不能证明方法存在、运行时行为或接口可用性。

文档工具支持 offset、limit（默认 20，最多 500）、fields 投影和 next_offset。目录上限 100000 项，单成员解压读取上限 64 MiB，字面量上限 128 字节。成员缺失、同名歧义、加密或读取失败返回工具错误，不作为零命中处理。

### 批量关键词

`search_binary` 的 `pattern` 和 `patterns` 二选一。后者接受 1–32 个词，支持 strings、imports、functions 和 document，按原顺序返回 `result.groups`，每组含 pattern、total、items、next_offset，分页参数逐组生效。零命中是正常结果。文档模式单次校验 SHA-256、读取一个成员，对同一缓冲区逐词搜索；非压缩独立文件可省略 document。可用 `context` 指定命中两侧各 0–64 字节，返回 context_offset 和 context_hex，不将任意二进制误当成文本。

```json
{"kind":"document","document":"resources.arsc","patterns":["history","委托"],"context":8,"limit":5}
```

## 低 token 接口规则

- 默认字段只包含名称、地址、大小、类型和少量关系。
- 列表使用 `limit` 与 `next_offset`，最大页大小由服务端限制。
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

源码分层：`rz-mcp.h` 定义公共 session 契约，`mcp_tools.c` 统一生成工具声明、参数检查与路由，`mcp_session.c` 负责 Rizin session 和 JSON envelope，`mcp_native.c` 负责地址映射、反汇编和跳转表，`mcp_documents.c` 负责文档枚举、成员检索与 DEX 声明查询，`mcp_supervisor.c` 负责子进程/队列/超时/取消，`mcp_main.c` 负责 worker 入口和平台选择。后续能力只应通过 session/tool 层增加，不再把协议、队列和 librz 调用混在同一文件。

## 当前实现状态

当前仓库已加入纯 C `rz-mcp` 协议层和第一批逆向工具：支持目标会话、分页符号查询、函数 facet、地址/字节检查、受控分析、比较、能力导入查询、SHA-256 身份、worker 隔离和 session-only 元数据。运行 `python3 scripts/verify_mcp.py` 检查会话协议，`python3 scripts/verify_mcp_native.py` 检查全工具参数契约及合成 PE、raw 地址与批量操作。APK 多 DEX、独立 DEX 与成员搜索由 `python3 scripts/verify_mcp_documents.py` 验证；其他格式 fixture 和语义分类见 TODO。
