# rz-mcp TODO

## 实施顺序与验收

**平台范围：仅 macOS。** `rz-mcp` 的运行、发布和验收只面向 macOS。PE、PDB、ELF、APK 等是输入格式，在 macOS 上解析，不要求对应系统的运行环境。仓库已有的其他宿主分支不属于支持范围。

以 [MCP 总体架构](mcp-rizin.md#mcp-总体架构) 和[层次与所有权](mcp-rizin.md#层次与所有权)为准，不维护旧工具名、旧结果格式、旧句柄或 ghidra-rs 兼容层。先完成会话与工具契约，再接证据交付，随后扩展分析工作流。每个阶段同步更新注册表、文档、调用示例和回归用例。下方历史勾选只表示曾有基础实现，不等于通过新契约验收。

### macOS 综合验收

- **输入与输出**：`verify_mcp_contract.py --sqlite --jsonschema` 通过 stdio 调用全部 64 个工具；从真实回复生成的 2126 个缺字段或错类型变体被输出 schema 拒绝。另验证 384 个非法执行或排队期限在派发前被拒绝。畸形 worker 回包由 `verify_mcp_pool.py` 独立覆盖。
- **有界发布**：44 个留存工具分别以真实结果大小减一和恰好相等的 `max_result_bytes` 重跑，验证拒绝时不驱逐、不增加占用，原记录可复查；恰好相等时结果、参数、来源及父引用一致。时间与 RSS 实际超限由池测试和插件测试覆盖，不以参数校验代替。
- **证据与结论**：逐份核对完整记录、摘要、证据包、分片及 findings。实测覆盖 `ok`、`no_match`、`not_analyzed`、`unsupported`、`unavailable`、`partial` 和独立的执行失败通道。真实 Mach-O 按文件偏移独立比对入口字节，关闭后再次读取同份证据。

### P0.1：会话、队列与身份

当前回归：`scripts/verify_mcp_lifecycle.py` 覆盖摘要不匹配保留会话、配置提交、旧句柄拒绝、直接调用点、按类型取消和队列失效。`scripts/verify_mcp_pool.py` 覆盖 4 个槽位、缓存失效、双重队列配额、错误内部帧和过期引用；在 POSIX 上另验证受控超时、强制崩溃、重启和其他槽位可用性。另验证 EOF 时暂停空闲 worker 触发清理超时、强制回收且无残留进程。POSIX 测试还通过独立测试端点验证错误请求 ID、混合帧、错误字段类型、错配的会话 PID/修订号/目标摘要和正常 EOF 后非零退出；空闲 worker 崩溃不产生额外响应，重开拒绝旧引用。操作系统拒绝终止进程的情况尚未模拟。`verify_mcp_native.py` 覆盖截断 PE 拒绝、原会话及引用保留、同名路径与已打开描述符内容分离、raw 参数规范化、ARM64 Mach-O 虚拟填充不可读。四槽回归检查执行中与提交后的配置、改名/注释后的缓存、跨目标、跨修订及重启后地址 ID 拒绝。以下复合任务仅在所有分项通过时勾选。

- [x] 分离正式启动入口和测试端点。macOS 进程池回归验证伪造 `argv[0]` 不改变构建摘要和 worker、缺少标准错误仍能应答、高位文件描述符不透传。异常退出后验证槽位隔离、排队及后续请求返回 `-32008`、其他槽可用和 EOF 非零退出。
- [x] 主进程按需分配回复缓冲，及早拒绝错误帧头。macOS 进程池回归覆盖七种无换行的非法片段、16 MiB 合法分片、进度和终态跨缓冲边界、损坏尾帧保留已验证前缀、空闲时释放回复缓冲。此项不代表主进程已有限制全部堆内存的硬上限。
- [x] [协议歧义与解析预算](mcp-rizin.md#多目标调度与内部协议)：复现并修复重复方法名按首项派发、ID 被转义 NUL 截断、缺版本仍接受。进程池回归覆盖转义同名键、深层对象、宽对象、错误版本、超限结构、会话和批量回包冲突；批次累计计数验证恰好填满及拒绝后不扣额。保留 64 条指令的中断恢复回归。
- [x] [macOS 进程池故障测试入口](mcp-rizin.md#多目标调度与内部协议)：构建树通过非安装测试映像覆盖截断帧、半帧停顿与队列失效、关闭及 EOF 时强制回收、非零退出后的槽位隔离。
- [x] 协议、队列、会话和证据归主进程；RzCore 和插件只在隔离 worker 中加载。内部消息校验请求 ID、实例、长度及类型。验证崩溃、EOF、清理失败和重启，覆盖 macOS 槽位隔离。CI 在 macOS 构建树运行 MCP 套件；安装包任务另对 `/usr/local/bin/rz-mcp` 运行原生协议检查。
- [x] 事务式打开目标：校验完整摘要、映射与候选状态后切换。复现已有活动目标时新 SHA-256 不匹配导致原会话丢失；验收失败后原会话仍可查询，新会话不能泄漏。
- [x] 分离 target/session/document/analysis 与函数、地址、证据 ID。拒绝错误前缀、跨文件、跨文档、同文件重开、worker 重启和旧分析版本的活动引用；覆盖 `different:function:entry0` 曾被接受的回归。
- [x] 分离请求配置、执行阶段、已提交配置和修订号。验证默认打开后执行 fast 不再报告实际配置为 standard；配置摘要纳入架构、端序、基址和后端版本。重分析、改名、注释后按依赖失效缓存。
- [x] 取消按 `requestId` 精确匹配，区分数字和字符串；测试取消排队项、在途项、过期 ID 和完成竞态。队列满、超时、取消、崩溃分别报告；每个请求至多一个终态，不向新 worker 重放旧会话任务。

### P0.2：MCP 契约与诊断

[契约与诊断边界](mcp-rizin.md#当前-mcp-契约与诊断边界)及[生成的工具表](mcp-tools.md)。SQLite 构建下 `verify_mcp_contract.py --sqlite --jsonschema` 已用 3690 个请求覆盖 64 个工具，检查真实成功响应、错误恢复参数和目录一致性；`verify_mcp_catalog.py`、`verify_mcp_pool.py`、`verify_mcp_doctor.py` 分别覆盖目录协商、调度故障和本地配置诊断。真实反编译器的架构支持见 P0.4。

- [x] 建立单一类型化注册表，生成输入/输出 Schema、路由、目录摘要、文档及 readOnly / destructive / idempotent / openWorld 标注。合并重复入口，删除别名和旧解析分支；验证目录与实际行为一致。
- [x] 实现初始化协商、构建和目录身份；成功响应使用 `structuredContent`，文本从同一对象生成。逐工具验证真实返回与 `outputSchema`、文本解析结果一致；标记来自样本的不可信内容。
- [x] 区分协议错误与工具错误。验证无效参数、过期引用、目标变化、缺少分析、后端不可用、资源不足、超时和崩溃的错误码、重试条件、会话状态与恢复参数；不得建议重复必然失败的调用。
- [x] `server_status`、`capability_status` 和本地 `doctor` 分别报告在线实例、目标适用性、注册路径与插件依赖；区分未安装、未加载、不支持、未知。诊断不自动安装或改配置。

### P0.3：证据与受限交付

`meson test -C build-mcp --suite mcp --print-errorlogs` 使用当前构建产物。`verify_mcp_evidence.py` 验证分页重组、数组投影、游标篡改、跨目标比较、父记录淘汰后读取子记录及 provider 调用计数。`verify_mcp_retention.py` 验证发布失败不驱逐旧记录、容量淘汰、过期续读失败及会话保留；`verify_mcp_pool.py` 验证 worker 崩溃后读取证据。比较已支持不可变父引用，显式交付预算已贯穿完整结果、投影和 JSON 续读；冲突保留各方来源而非自动裁决。计算期限、工作集采样、证据发布和交付预算分别验收。真实 rz-ghidra 验收见 P0.4。

[预算与证据包分片](mcp-rizin.md#预算与证据包分片)：`verify_mcp_delivery.py` 本机 808 个请求覆盖函数、调用边、类型、搜索和比较的摘要续读，跨 64 KiB 的索引、1 MiB 连续读取、超 4 MiB 的单条结果和重复记录包、转义与 UTF-8 边界、32 词重叠搜索、分组字节限额与投影。另由 `verify_mcp_evidence.py`、`verify_mcp_retention.py` 覆盖跨目标重组、游标篡改、缓存过期和淘汰。五类库存已逐行生成并解析，加载器和第三方插件的瞬时分配不属于 RSS 采样能够证明的硬上限。

[逐项证据与冲突](mcp-rizin.md#逐项证据与冲突)：`view=findings` 与完整证据包共用枚举器。已验证切换目标后按 1024 字节重组指令依据、游标约束、CFG、未解析调用、候选槽位与推断实参、PDB 类型成员和模块符号位置、WASM 不支持状态、返回类型拼写冲突的两侧来源和跨目标差异不误判为冲突。真实语言编译回归（含 PE/PDB）通过 610 个请求，含嵌套内联变量的来源定位。[独立解码比较](mcp-rizin.md#比较独立解码证据)已验证关闭后跨记录按地址配对、顺序颠倒、宽度冲突与文本差异、重复地址和跨重开排除，以及 1024 预算重组。逐记录核对来源身份、限制路径、父引用及预算，不将行级默认依据视为每个字段已有独立证明。

[当前目标的文件与函数比较](mcp-rizin.md#当前目标的文件与函数比较)：`verify_mcp_delivery.py` 按独立预期重组跨块、尾部和 603 个差异区间，验证换源后拒绝续页、关闭后双侧检索及 1024 预算续读；长函数单侧反汇编超限仍保留指纹。图回归区分原字节相同、掩码后匹配和结构变化；Clang ELF 重定位对象的实时指纹与检查点一致，文件差异按原始字节核对。结构匹配不代替语义等价证明。

- [x] [文件差异区间](mcp-rizin.md#当前目标的文件与函数比较)：主进程拒绝区间前后空间不足、总差异字节与区间数不相容、单侧尾部提前或遗漏的分页结果。交付回归穷举五字节的 32 种差异分布及三种尾部情况；关闭会话、更换右侧文件后仍能按原始目标 ID、全局序号、页内路径和双侧存在标志复查。
- [x] 多层比较的来源索引：`compare_evidence` 保存来源目标、分析修订及左右归属；`query_evidence(source_target_id=…)` 透过派生记录查找来源，不改变直接目标过滤语义。`verify_mcp_evidence.py` 验证重复父项、相同摘要不同版本、纯文件来源、父项淘汰后继续比较、16 个来源及超限不驱逐，`verify_mcp_retention.py` 验证索引随记录释放。
- [x] [逐条来源身份](mcp-rizin.md#逐项证据与冲突)：直接证据行和伪代码命中保留目标与分析修订；比较行保留双方来源。验证同文件改名、注释前后字节相同但修订不同，及 16 项来源在父记录淘汰后按 1024 预算重组，与完整包逐行一致。
- [x] [证据参数规范化](mcp-rizin.md#证据参数规范化)：注册表同时生成固定默认值和留存参数，条件默认值按目标端序或搜索模式补齐。32 个声明固定默认值的留存工具逐个用逆序显式参数重发，核对相同修订、参数、结果和不同证据 ID。原生回归验证大端目标默认值、小端覆盖及换目标后复查。
- [x] 调用图证据：主进程按请求重放遍历，核对边和最短路径；逐跳记录来源及父证据位置。覆盖伪造响应拒绝、菱形路径、分页重组和预算截断。
- [x] 实现有界证据库和不可变父子引用。保存实际配置、规范化参数、结果、可选原始引用、来源位置、限制和未知项；逐条区分观察、推导、推断、启发式及冲突。跨目标比较保留双方身份。
- [x] `query_evidence` 支持列表、筛选及状态；`inspect_analysis_view` 支持单条、摘要、投影、完整视图及分页；`get_evidence_bundle` 和 `compare_evidence` 直接消费已有证据。验证重复查看不再调用 provider。
- [x] 主进程按槽采样 worker 常驻内存，公开阈值、最近值、采样峰值、失败及回收次数。macOS 本机 `verify_mcp_pool.py` 覆盖运行中和空闲超限、队列清理与重启；`verify_mcp_pseudocode.py` 覆盖无响应插件超限、单项与批量入口块恢复、已完成前缀及相邻槽隔离。
- [x] [worker 池合计 RSS 预算](mcp-rizin.md#多目标调度与内部协议)：同轮采样、单槽优先扣除、按在途和空闲用量选槽，公开合计峰值与回收计数。macOS 池测试覆盖各槽均未单独超限但合计超限、保护较大空闲邻居、丢弃排队任务、重启、空闲超限和双阈值同时触发。
- [x] [超长单行续读](mcp-rizin.md#预算与证据包分片)：投影、已开始的数组分页和 findings 可在行内断点续读。契约与交付回归覆盖超长首行、短行与长行交错、UTF-8 转义、游标篡改、缓存替换后重放和不重复调用 provider；布局回归逐行比对依赖来源与完整证据包，留存回归验证超时及 FIFO 淘汰清除单行缓存。
- [x] 证据目录按行数、字节和 token 预算分页：`query_evidence` 固定首次匹配的记录顺序，支持元数据行内续读。验证超 16 MiB 的目录按 4 MiB 上限重组、差一个字节的页边界、追加期间重放、过滤与预算变化、过期和淘汰后拒绝旧游标，不重复调度 worker。
- [x] 连续读取索引：`read_bytes` 已留存的 `.result` 数组支持按页直接读取和按相对序号比较，差异附两侧来源和首个不同字节。交付回归覆盖相同内容不同偏移、跨文件、单侧尾部、关会话后复查及 1 MiB 上限；留存回归覆盖索引计费、拒绝超限不驱逐、FIFO 和过期清理。本机另将 1 MiB 循环字节序列在 1024 预算下分 3663 页重组，逐字节一致且未派发 worker。
- [x] 单字节比较与来源：`compare_evidence(path=".result[N]")` 直接访问索引并保留两侧偏移和值；`.equal` 标明选择路径和判等结果。交付回归覆盖 1 MiB 末字节、越界、混合类型、元数据及按序号取页；留存回归验证两个父记录均被淘汰后仍能从比较证据包复查取值与偏移。
- [x] 字节读取的接收预算：私有帧改用定长十六进制，主进程限制元数据与 JSON 结构，首次留存、两条字节记录整条比较均免建逐字节节点。伪 worker 回归拒绝旧数组、混合表示、错误长度、非法字符及结构超限；1 MiB 全 `0xff` 样本验证接收缓冲峰值不超过 4 MiB，公开结果超过 4 MiB 仍能无损重组。
- [x] [JSON 写入预算](mcp-rizin.md#预算与证据包分片)：库存、调试行、函数分项、批量单项和工具结果帧在写入时限长，主进程复核导入、字符串引用、类型和伪代码映射时也限制重编码。PJ 单测逐字节检查从零到恰好装满、闭合符超限、重置、跨块 UTF-8 和畸形续字节。原生库存与调试回归覆盖转义膨胀和超长名称。未覆盖插件、解析器和多缓冲区总峰值。
- [x] [伪代码检索的超长命中](mcp-rizin.md#伪代码与证据检索)：原文片段转义后超出空页时保留位置与独立续读参数。测试插件生成 384 个控制字节，关闭会话后按 1024 预算找回三个不重叠命中，每项均可按行复查完整原文，无新增 worker 调用。
- [x] 对伪代码、指令、CFG、调用边、类型、搜索和比较结果统一执行计算、内存、传输及 token 预算。交付超限返回省略说明和可执行的 `delivery.next`；分页拼回原结果，无重复或遗漏。发布超限时不创建记录。
- [x] 覆盖完整分析但部分交付、部分分析但完整交付、错误游标、过期、淘汰、容量不足及 worker 丢失。已发布记录可在保留期内复查；无可读记录时不得给出续读链接。
- [x] 端到端验收：打开 → 分析 → 取得函数摘要 → 按证据翻页 → 引用证据比较 → 切换目标。验证无需重复分析、旧活动引用失效、历史证据仍标明原始目标。

### P0.4：结果语义、反编译和调用链

[索引与导入名证据](mcp-rizin.md#索引与导入名证据)：`analysis_status` 的五项计数与独立库存查询交叉验证；未分析不再报告 0% 覆盖率。导入名分类已验证 WASM 模块名干扰、长列表末尾命中、空名称、超长名称、raw 不支持和 PE 空表，主进程拒绝空索引与越界导入证据。本机只读检查 Mach-O `/bin/ls` 时，90 条导入中第 35 项（从零计）为 `fts_open`；该位置仅用于本机复现，不作跨版本断言。

库存与搜索回归：`verify_mcp_contract.py` 区分未分析、零命中和越过末页；`verify_mcp_native.py` 校验 raw 加载器无导入回调时保留不支持原因及部分证据，`verify_mcp_documents.py` 校验多关键词逐组状态。尚不能据此认定所有工具分支的结果语义已验证。

本机 `rz-mcp` 对 `/bin/ls` 执行 fast 分析后，在 `entry0` 观察到以下问题。样本相关数字用于复现，不作为跨平台固定断言。

- [x] 修复 `run_analysis` 空输出造成的缺值，以及 `call_graph`、`resolve_call_targets`、`dataflow` 的 JSON 拼接错误。回归逐层解析 JSON-RPC 和结构化 `content[].text`，不能只检查响应 ID 或 `isError`。
- [x] 单项与批量函数摘要取消全量 `afij`；`xrefs` 和独立引用页统一索引与续查契约。80 个入引用验证地址导航、函数前 64 条与独立页次序一致、关闭后证据复查不派发 worker。受控回包覆盖 34 组无效位置、类型、重复项、修订和续查参数。
- [x] 函数变量位置与类型按序号关联，修复栈参数在位置视图为参数而在类型视图为局部变量；保留声明和推断来源。字符串引用按扫描步数、条数及序列化字节限额导出。PE32 回归验证栈参数与局部变量、仅请求位置时无类型链接；受控 worker 覆盖同名异源变量、跨视图冲突和字符串超限等 13 组拒绝用例。
- [x] [函数引用与调用图](mcp-rizin.md#函数聚合与在线图遍历)：精确引用直接分页，地址导航衔接下一页；在线和历史遍历均限制索引扫描量，区分无匹配、未分析、预算耗尽与未知目标。macOS 下 `verify_mcp_graph.py` 239 个请求覆盖 Clang ELF 双调用点、PE 菱形与环、80 个入引用从第 17 条续读和关闭后 1024 预算重组、零边路径、恰好用完与超出扫描预算。进程池模拟错配目标、调用数、预算和路径，确认拒绝发布证据。该项不代表所有 provider 的计算与内存预算已统一。
- [x] 覆盖率与索引状态复用同一字节统计和主进程校验。Clang 生成的 ELF 对象有 519 个单字节函数及等量间隙；[图回归](../scripts/verify_mcp_graph.py) 核对首批 500 条的证据分片、后续 19 条、完整区间重组、关闭后读取及未分析状态。[进程池回归](../scripts/verify_mcp_pool.py) 拒绝 18 组覆盖率、状态和续读参数不一致的回复。
- [x] [函数类型与声明预算](mcp-rizin.md#调试信息与类型)：按 DIE 关联声明、按样本索引核对行表，缺失类型不生成位置到类型的悬空引用。Clang ELF/Mach-O 验证来源；生成 ELF 验证 4096 个声明变量关闭后重组、4097 个变量与长名称超限、检查点不存半行；8192 + 8193 个成员按声明换页，单条 16385 成员在 DWARF 和原生类型库均报告超限。模拟 worker 新增 21 组拒绝用例，覆盖错误来源、类型、DIE、位置、转义字节和顺序。此项不代表 PDB 和行表的单行生成峰值已受限。
- [x] [调试页整行预算和行证据](mcp-rizin.md#调试信息与类型)：PDB 聚合、过程、C13 与嵌入式行表逐行核算 2 MiB 页面上限；单条超限不返回原位游标。Clang ELF 覆盖长文件名、单行超限；PDB 样本覆盖 500 行转义路径、跨页 OMAP 缺口、280 个聚合分页及单个大过程超限。用 1024 字节分页核对行记录、地址映射与证据包；另验同一行多个所属函数。受控 worker 新增 26 组行表与 TPI 异常回包，均不入库。单行构造和底层解析峰值仍单独验收。
- [x] [调试声明、行表与类型库](mcp-rizin.md#调试信息与类型)：普通分页与不完整解码分离；PDB 续页绑定文件摘要，成员保留声明位置，行表观察与函数归属分开。回归覆盖同路径、同 GUID/age 换源，空库与未命中，错误及缺失摘要，损坏 C13、未映射行、未分析与已分析归属、超末页及 1024 预算续读。进程池模拟伪造声明数、类型定义、函数归属和摘要，验证不发布错误证据。
- [x] [原生库存逐行生成](mcp-rizin.md#索引与导入名证据)：函数、导入、导出和节不再构造完整命令 JSON，计数、搜索与分类共用预算。函数生成前按块、变量及字节计费。`verify_mcp_formats.py` 的 294 次调用包含 PE 单行分页重组与同构建 CLI 的四种清单逐字段对照、关闭后复查来源，以及 WASM 导入尾行转义后接近和超过 4 MiB 时的计数、投影与早期命中处理。`verify_mcp_pool.py` 注入 10 组函数引用、顺序、导入、导出和节字段错误，均不发布证据。
- [x] 字符串库存与搜索不再拼接完整命令输出，加载器索引与全文件向量分别逐行处理。主进程复核未投影的元数据关键词匹配，证据保留实际投影中的文件偏移、映射地址和编码。交付回归覆盖 UTF-16LE PE、32 词分页、提示文本不参与匹配、关闭后复查及 27 万条候选超限不入库。进程池回归新增 6 组不匹配、负偏移、块名、节名、编码冲突与额外列异常。底层字符串向量峰值另验。
- [x] `query_inventory` 和 `search_binary` 在证据提交前核对库存行类型、分组、投影、分页与文档命中上下文。`verify_mcp_pool.py` 注入错误的目标、列类型、分组、续页、文档 ID、偏移和命中字节，确认错误回包不入库。`verify_mcp_delivery.py` 验证跨块 UTF-8/UTF-16LE、仅投影上下文、重复关键词、无匹配及关闭后 1024 预算逐项复查。
- [x] [目录与 DEX 声明](mcp-rizin.md#apkzipdex-与-electron-asar-只读分析)分开验证匹配总数、文档身份、父子关系、投影、声明类型与偏移。`verify_mcp_documents.py` 覆盖错误类归属、越界类型、抽象与有代码的方法、500 个长路径条目的 512 KiB 分页重组、关闭后 1024 预算续读及逐项证据；`verify_mcp_pool.py` 验证 12 类不一致回包不会入库。另验证 ZIP 成员 CRC 错误不返回空命中，其他成员仍可读。本机用 JDK 21 和 Android SDK 36 的 AAPT2、D8 构建未签名双 DEX APK，验证清单包名、资产内容、整型与数组字段、方法重载及跨 DEX 方法和字段引用。未验证第三方应用或设备运行。
- [x] `inspect_android_app` 每页核对同一根清单，区分缺失、歧义、读取失败和有效包名；包名证据绑定清单 ID 与属性偏移。回归覆盖 UTF-8/UTF-16、错配闭合、长度错误、重复属性、重复清单、CRC、2 MiB 限额、超 32 位分页、500 个长路径资产的 512 KiB 续页、关闭后 1024 预算重组、7 类错误 worker 回包和 SDK 36 编译样本。
- [x] [Electron 清单](mcp-rizin.md#electron-静态清单)：直接依赖和原生模块独立分页并按全表统计可用性，分开记录声明和静态路径匹配。验证 650 个依赖与 520 个模块在 512 KiB 内逐页重组、关闭后 1024 预算续读、重复根键、缺失与外置成员、错误输入及 12 类错配回包。用已安装的 @electron/asar 4.2.0 打包自建静态样本，核对入口、清单、依赖与原生模块的实际字节；未运行 Electron。
- [x] [Source Map 查询与证据](mcp-rizin.md#javascript-与-source-map)：生成和原始坐标按段起点精确过滤，分区共享扫描预算，512 KiB 分页可续查。主进程校验文档身份、坐标、统计和续页；关闭目标后仍可区分指令位置、候选链接和未映射段。`verify_mcp_sourcemap.py` 覆盖 TypeScript、esbuild、畸形分区、长标签及小预算证据回读，`verify_mcp_pool.py` 覆盖伪造结果。
- [x] [DEX 池与 JNI 跨文档引用](mcp-rizin.md#跨文档引用)：主进程校验指令、声明、候选和扫描预算；按 512 KiB 分页，关闭目标后按来源与目标分别回读证据。`verify_mcp_documents.py` 覆盖 200 万步耗尽、畸形声明、500 个重复调用点、每条 9 个匹配及 Android SDK 36 编译的双 DEX 与 500 条长名 native 声明；`verify_mcp_pool.py` 拒绝伪造坐标、过期身份及错误候选。原生依赖查询仍由布局解析器处理。
- [x] [文档布局与原生依赖](mcp-rizin.md#原生文档布局与依赖)：所有布局视图共享 512 KiB 分页及 64 位起始序号，校验格式、成员、切片和行范围，分开记录依赖声明、名称候选和 JS 词法引用。`verify_mcp_layout.py`、`verify_mcp_sourcemap.py` 覆盖长标签、500 行续查、候选截断、末行损坏和证据回读；`verify_mcp_pool.py` 覆盖伪造布局及跨文档候选。
- [x] [文件概览与加载器声明](mcp-rizin.md#文件概览与加载器声明)：`binary_overview` 直接生成有界快照，区分实际分析设置、文件声明和启发式信息。回归覆盖 PE、Mach-O、ELF、raw、超长与非法 UTF-8 解释器、1024 字节续读、关闭后的逐字段证据及缓存失效。`verify_mcp_pool.py` 用 19 个异常回复和完整、部分两个有效对照验证主进程拒绝错误记录。
- [x] [原生结果复核](mcp-rizin.md#主进程如何复核原生结果)：主进程核对目标大小、地址空间、读长、解码选择与比较、批次及范围、跳转表和导航。回归由 `verify_mcp_pool.py` 覆盖错误目标大小、不一致的原生回复及对应有效对照（含默认解码来源缺失、错误后端和错误映射提供者）；`verify_mcp_native.py` 在修改文件并关闭目标后复查导航、表项和指令证据。
- [x] 契约矩阵：64 个工具均用成功参数追加未知字段、逐字段传入 null 并逐项省略必填参数；支持 `token_budget` 的工具另测上下界外及错误类型，要求在派发前拒绝。对契约用例中每份完整留存响应，检查完整响应的预算边界，再以 1024 预算分别重组 JSON、证据包和逐项索引，核对来源、状态、依据和结果路径，检查读取不新增记录或派发。macOS SQLite + JSON Schema 实测 44 个留存工具、129 份记录、715 条索引、430 个 null 字段、43 组精确交付边界、3690 次请求。此项不覆盖每个分析器的计算和内存峰值。
- [x] [索引与导入名证据](mcp-rizin.md#索引与导入名证据)：主进程校验索引失败原因及同一导入名跨类别命中的一致性。池回归覆盖 13 个新增矛盾回包和 6 个有效对照；WASM 样本验证 UTF-8 匹配位置、整名与子串、4096 字节边界、1024 预算续读和关闭后逐项证据与证据包一致。行为分类仍是启发式，不等于语义识别。
- [x] 区分无匹配、未分析、不支持、部分结果和执行失败；未实现或失败不能伪装成成功的空列表。为各工具验证字段类型、结果语义、证据及限制。
- [x] 建立可重复的 ELF、PE、Mach-O、DEX、WASM 和 raw 样本矩阵，覆盖 ARM64、x86-64、畸形及截断输入、超时和输出预算。使用已知函数、调用点和预期结果验收。
- [x] 通过 `capability_status` 报告实际加载的后端、版本、架构支持和不可用原因；区分工具已注册与后端可用。
- [x] 修复 `pseudocode` 实测失败：接入 [rz-ghidra](https://github.com/rizinorg/rz-ghidra) 原生插件的 `pdgj`，返回结构化伪代码、参数、局部变量、返回类型及代码行与指令地址的双向映射。
- [x] 大函数分段返回；插件缺失、反编译失败或超时时明确标注原因，安全降级到基本块反汇编，不把汇编标成伪代码。worker 被回收后不得沿用失效会话。
- [x] 修复 `resolve_call_targets` 固定返回空数组的问题。样本有 39 条带目标的直接调用；按调用点核对直接目标，区分调用点数与去重后的目标数。
- [x] `call_graph` 遍历函数全部基本块，区分调用、跳转和数据引用；用 `resolve_thunks` 追踪跳板、导入表和包装函数，保留原始路径。
- [x] 解析可确定的间接目标和跳转表，未解项保留原因；每条边返回调用点、目标、依据及置信度。依赖类型或值传播的候选在 P1 继续完善。
- [x] 提供 `trace_callers`、`trace_callees` 和 `find_call_paths`，支持多层追踪、环路去重、深度及节点上限和截断提示。
- [x] `analyze_function` 用 `include` 聚合签名、指令、伪代码、CFG、调用关系、字符串、导入、变量和类型。按项保留成功结果及失败原因，后端缺失不丢失其他证据；批量复用单函数契约。
- [x] [函数导入与字符串证据](mcp-rizin.md#函数聚合与在线图遍历)：区分静态导入扫描完整、无匹配与不完整；与调用图对照导入、槽位和转发路径。PE 批量记录关闭后按 1024 字节分页复核边和字符串位置；WASM 覆盖模块、函数索引及 2200 个重复长名称调用点，验证导入超限不丢 CFG、图截断不伪装完整。进程池拒绝 15 组矛盾或超限结果。
- [x] [函数指令](mcp-rizin.md#函数聚合与在线图遍历)：单项、批量和在线比较共用分块解码、预算及覆盖校验。验证 513 条变长指令跨两处分块、按 173 条分页重组，2 万条指令超限时保留 CFG、批内其他函数和比较另一侧。关闭目标后按 1024 字节预算复查非连续块的指令、字节及 CFG 路径。模拟 worker 的 12 组单函数矛盾和 2 组比较异常均不生成证据。
- [x] 函数摘要逐字段分类，CFG 校验块唯一性、地址区间、块数与摘要线性大小，逐条保留后继位置、目标块路径和缺口原因。进程池回归拒绝 12 组新增矛盾结果，覆盖自环、快照外目的地，并在 8192 块及 65536 边双上限逐页核对全部路径。合成 PE switch 在关闭后用 1024 预算复查单项与批量记录，验证共享目的地的不同边不合并、分页与证据包一致。
- [x] 主进程统一校验单函数与批量进度项的修订句柄、分项集合、降级和部分状态，校验临时入口块的地址、指令数和截断标记。[受控 worker 回归](../scripts/verify_mcp_pool.py) 覆盖非法批量项、伪造映射、CFG 块和边超限、调用点重复、目标去重计数及断裂的转发路径，并用合法结果对照检查是否入库。
- [x] [伪代码映射](mcp-rizin.md#伪代码与证据检索)在发布前重算，不把原始非法标注列为推断证据。[插件回归](../scripts/verify_mcp_pseudocode.py) 覆盖无映射、非法 UTF-8 区间、返回类型拼写冲突和 65538 行超限；代码可读与映射完整性分开验收。

[伪代码与证据检索](mcp-rizin.md#伪代码与证据检索)：本机将 [rz-ghidra 2f54271](https://github.com/rizinorg/rz-ghidra/tree/2f54271fac069f8e98624021145b22234f973a89) 与当前构建的 librz 连接，在构建目录生成 x86、AArch64 的 Sleigh 规格，未安装。用 [真实插件验收脚本](../scripts/verify_mcp_ghidra.py) 及 `--deadline-ms 30` 本轮完成 118 个请求（含分页），覆盖 Clang ELF 双架构、macOS `/bin/ls` fast 分析的 `entry0`、参数及局部变量、返回类型、双向映射、长函数跨页重组、批量、空规格目录降级及真实超时后读取入口反汇编。空规格降级曾因缓存范围与实际基本块跨度不一致而丢失整个结果；现按当前块计算摘要，回归核对 CFG 与摘要一致。此版插件未声明自身版本，报告文件摘要而非推测版本。仅声明已验证的架构，未修改已安装服务。

`verify_mcp_pseudocode.py` 另以测试插件覆盖缺失、畸形注解、UTF-8 超长单行分页、可控延迟、单函数与批量首项/中途超时、未完成项不计入前缀、旧分析 ID 拒绝及关闭后的检索。临时帧只保护已进入插件前完成的入口块快照；完整结果超过帧与证据硬上限时不得提供虚假续读。

[跨架构回归](mcp-rizin.md#映像边界与跨架构验证)使用八组合成样本。WASM 已覆盖带非函数导入的起始函数、直接调用、外部函数索引和间接调用，raw 已覆盖非零基址、32 个独立入口、前导 NOP、偏移规范化、ABI 参数寄存器和覆盖率去重。`verify_mcp_pool.py` 拒绝入口或 ABI 错配的 worker 回包，`verify_mcp_project.py` 验证跨进程恢复。`verify_mcp_abi.py` 在启用 `--rust-lld` 的编译器回归中，验证 Clang 生成的无容器 x86-64 文件中两个入口均调用同一函数。WASM 已验证声明签名和初始表元素，尚未解析运行时表变化、栈实参或验证大型真实样本库。

合成 PE 回归 `verify_mcp_graph.py` 覆盖菱形调用图、回边、多个最短路径、深度/节点/边/路径/索引五类预算、跳板环路和非连续基本块覆盖率；另用含真实导入目录的合成 PE32 验证分支两侧调用点、IAT 跳板和 call-return 包装、重定位后的字符串引用、完整分项的单批一致性与缺插件降级。跳转表用三个 case 共享两个目的地址验收，并验证未知寄存器调用不伪造目标。`verify_mcp_formats.py` 增加 PE32/PE64 固定槽和立即数寄存器调用、ARM64 ELF/Mach-O 地址常量转移，覆盖可写槽、补零、截断、非执行目标、寄存器不匹配、未对齐及部分覆盖。显式表项溢出、混合失败与证据状态由 `verify_mcp_native.py` 验收。跨块常量见 P1.2，真实 rz-ghidra 见 P0.4，动态表仍不作运行时解析。DEX 重载、同名 ZIP 成员、旧文档 ID 已有 `verify_mcp_documents.py` 回归，跨 DEX 引用见 P2。

### P1.1：Agent 工作流与资源管理

`scripts/verify_mcp_progress.py` 覆盖真实打开与分析阶段、静默和带 token 批次、多帧分项、错误及终态。POSIX 上暂停独立 worker 验证排队超时不影响执行中请求，另验证取消、执行超时、崩溃后的已确认前缀与跨重开读取。

- [x] `discover_tools` 按连接和工具族搜索、批量加载，发布 `notifications/tools/list_changed`；验证重复加载幂等、连接隔离、完整与精简目录契约一致。
- [x] `progressToken` 驱动限频进度通知，报告真实阶段、耗时和已完成工作，不虚构百分比。验证无 token 不通知，取消或结束后停止通知；支持独立截止时间和已确认分项保留。
- [x] 支持有界多目标会话，按会话串行、跨目标隔离；提供队列、缓存、资源配额、淘汰和回收状态。测试一个目标超时不破坏另一个目标。
- [x] 聚合导航、地址、符号、字符串、导入和函数邻域上下文，逐项标明不可用原因；支持批量反编译、从已有证据构建调用路径和未覆盖项查询，不为每种投影新增别名。
- [x] 同一组本地任务对比完整与精简目录、逐项与聚合调用：记录请求次数、传输字节、延迟、峰值内存、复用率和任务正确率。客户端实际 token 与估算分列，不能以目录大小推断成本。

[导航与历史调用路径](mcp-rizin.md#地址与函数导航)由 `verify_mcp_graph.py` 验证：从入口导航到字符串和邻接函数，精确匹配导入及引用；关闭目标后合并同修订的调用图、函数批次和追踪证据，检查缺口、边来源、任意父 ID 反查、跨修订拒绝、图限制和预算续读，不增加 provider 请求。批量伪代码用 `verify_mcp_pseudocode.py` 测试插件验收；真实插件验收见 P0.4。

### P1.2：程序语义、研究进度与 AI 查询

- [x] 评估复用 RzIL 构建 SSA，提供 `get_function_ir`、`get_def_use`；明确基本块、变量版本、合流点及原始指令映射。
- [x] 用真实的寄存器和内存依赖替代 `dataflow` 当前的反汇编包装；实现 `trace_value`、`backward_slice`、`forward_slice`，用分支合流和未知内存写入样本验证追踪边界。
- [x] `inspect_call_arguments` 返回 ABI 寄存器候选、到达定义及返回寄存器直接消费者。合成 PE32/PE64 回归 `scripts/verify_mcp_flow.py` 覆盖分支合流、循环、未知地址存储、截断和 Microsoft x64 参数来源。
- [x] 调用实参证据校验：`mcp_abi_page.c` 在主进程按共享 ABI 表复核寄存器、栈槽、调用点和返回值使用；池测试拒绝伪造响应。编译样本回归区分 DWARF 表达式无法解码和字面量与 SSA 位值冲突，核对冲突双方路径、回调地址和分页证据。静态结果不报告运行时参数数量。
- [x] [函数内数据流](mcp-rizin.md#函数内数据流)的六个图查询共用发布校验，检查全图计数、节点定义、边端点、IR、切片方向和预算。[数据流回归](../scripts/verify_mcp_flow.py) 验证未分析与函数不存在的区别、节点截断、SSA 证据按 1024 预算续读。受控 worker 覆盖 20 组无效图及三组合法对照；这不等于已验证所有 ABI 实参声明。
- [x] [区分调用点实参、声明形参与候选槽位](mcp-rizin.md#函数内数据流)，恢复栈参数、寄存器别名和调用破坏集；结合函数签名、类型传播和常量传播完善间接调用解析。静态范围为 Microsoft x64 与 System V AMD64 通用寄存器、整宽栈槽及可验证的 DWARF 声明，不声称观测运行时参数。
- [x] 统一 DWARF/PDB 类型、源码行及来源标记，关联函数、变量、C/C++ 结构体与字段偏移；区分声明类型与推断类型。[支持范围](mcp-rizin.md#pe-与-pdb-的只读关联)：嵌入式 DWARF 与显式匹配的 MSF 7 PDB，限已解析的声明和静态地址。
- [x] [PDB 复合类型、IPI、内联和旧式变量作用域、OMAP](mcp-rizin.md#pe-与-pdb-的只读关联)：解析签名、分层变量和原始节到映像的点地址映射。内联注解不展开指令范围。
- [x] [PDB 过程回包与作用域证据](mcp-rizin.md#调试信息与类型)：主进程核对签名、返回类型、变量存储、流和父子边界。受控 worker 的 12 组错误回包均不入库；嵌套块及内联样本核对证据中的终止偏移与返回类型索引。保留解析不完整的显式原因。
- [x] [DWARF 多代码节重定位](mcp-rizin.md#elf-可重定位对象的多代码节)：ELF REL/RELA，直接和索引地址、源码行及函数声明；不支持或损坏的地址不做函数关联。
- [x] 验证[跨格式声明冲突和来源关联](mcp-rizin.md#同一映像的跨格式声明对照)：同一 PE 同时生成 DWARF 与 CodeView/PDB，核对同入口返回类型拼写、两侧偏移和摘要、同名类型大小候选及不同函数不误报。
- [x] 恢复 C++ RTTI、继承及虚表，关联 Objective-C 类、Selector 与方法实现，解析 Swift 类型元数据及符号。
- [x] 可选独立 SQLite 项目库：按样本 SHA-256、分析器版本与配置隔离，保存函数状态、人工及 AI 命名、类型、结构体、注释、调用关系、证据和待解决问题，不修改原文件。
- [x] `save_checkpoint` / `resume_analysis` 支持跨会话及 worker 重启恢复；校验身份、重建会话句柄，版本或配置不匹配时明确标记失效结果。
- [x] 批量查询和 `analyze_function` 聚合伪代码、调用关系、字符串与类型；支持字段选择、逐项错误、分页及 `token_budget`，明确返回截断位置。
- [x] `search_pseudocode` 检索已反编译内容并标明索引范围；`get_evidence_bundle` 将结论关联至样本、函数、地址与原始证据，区分观察与推断。
- [x] `analysis_coverage` 以函数基本块并集与文件支持的可执行区间并集相交计算覆盖率，未覆盖区域按区间分页，避免重叠函数重复计数。
- [x] 明确项目写入与证据导出权限，预览范围与目的地；验证项目恢复、版本不匹配、写入中断、注释冲突和原始文件不变。

- [x] 语言符号与 Objective-C 方法表共用[整行分页与证据校验](mcp-rizin.md#语言符号与地址关联)。`verify_mcp_language.py` 和 `verify_mcp_objc.py` 验证 240 个长符号、500 个带转义字符的方法按 `next_offset` 无遗漏拼回、关闭后仍能追溯不可映射声明及不支持原因；`verify_mcp_pool.py` 拒绝 18 组错误目标、筛选、索引、地址、计数及分页结果。

[语言符号进度](mcp-rizin.md#语言符号与地址关联)：`verify_mcp_language.py` 验证 Rust v0/legacy 与 C++ 名称区分、Swift 描述符候选、Objective-C 类和方法、Mach-O 零地址定义、未解项、证据路径、分页和分片。追加 `--compilers` 已使用 rustc、clang++、swiftc、clang 生成的四类对象验证。符号名仅为线索，Rust 剥离后恢复仍待补齐。

- [x] [C++ 类型与虚表分页](mcp-rizin.md#c-类型信息与虚表)：`verify_mcp_cpp.py` 验证 491 个槽的长符号短页、完整拼接、统一扫描计数、关闭后证据及有符号偏移；`verify_mcp_pool.py` 拒绝 22 组无效回复并接收四种行的有效对照。

[C++ 类型信息与虚表](mcp-rizin.md#c-类型信息与虚表)：`verify_mcp_language.py` 调用 `verify_mcp_cpp.py` 验证 Itanium 单继承、多继承、虚基类偏移语义、主次表与槽目标、损坏指针、非执行区域、证据路径及分页重组。追加 `--compilers --rust-lld <rust-lld 路径>` 已核对 Clang++ 链接的 Mach-O 和 i386/x86-64 ELF 共享库。仅覆盖保留符号且绝对指针已落盘的样本；MSVC RTTI、无符号和运行时重定位恢复仍待扩展。

[Objective-C 方法表](mcp-rizin.md#objective-c-方法表)：`query_objc_methods` 可从当前 Mach-O 元数据关联类、Selector 与静态 IMP。通过 `verify_mcp_language.py` 调用 `verify_mcp_objc.py` 验证无符号表、相对与绝对指针、直接与间接 Selector、带填充记录、重复声明、损坏表保留其他实现、不可执行地址、分页及 token 重组。追加 `--compilers` 已验证 Clang 编译且 strip 去除方法符号的动态库，不加载目标。未验证共享缓存、运行时替换或继承派发。

[Swift 元数据进度](mcp-rizin.md#swift-类型与字段描述符)：`verify_mcp_language.py` 调用 `verify_mcp_swift.py` 验证无符号 ELF、双切片 Mach-O、跨节正负位移、带填充字段记录、符号引用、畸形表、缺失反射信息、分页及 token 重组。追加 `--compilers` 已用 swiftc 编译动态库核对结构体、类、枚举、字段及关联值。仅解析静态描述符，间接引用和运行时布局不在范围内。

参数恢复验收：`verify_mcp_flow.py` 覆盖 x86 别名、入口先读/先写、调用破坏、栈调整和未知存储、常量复制与跨块合流；不同值、部分覆盖、缺失定义和无效映射不生成确定目标。`verify_mcp_language.py --rust-lld <路径>` 调用 `verify_mcp_abi.py`，通过 Clang/LLD 生成不执行的 ELF64 与 PE32+，验证八参数函数、变参调用点的三条实参记录、损坏字面量、混合浮点类型拒绝、函数指针的调用上下文、证据来源及 1024 预算重组。未覆盖向量槽、复杂栈帧、其他 ABI 或通用跨函数值传播。

项目验收：`scripts/verify_mcp_project.py` 覆盖独立 SQLite 库、写权限及确认、精确过滤、事务提交失败与中断、跨连接恢复、worker 强制退出后恢复、摘要/版本/配置/注释冲突和源文件不变。在 macOS 上用 Clang 生成不执行的 ELF、Mach-O 对象，验证 DWARF 成员偏移、函数与行表、声明和推断分离、调用关系存档。多代码节测试覆盖 i386、x86-64、AArch64，DWARF 4/5、同节非零加数、不同节零偏移、缺失/错误/跨节重定位、翻页及 1024 预算续读。原生 DWARF 集成测试所需的 `test/bins` 未提供。

本轮 macOS 执行 `verify_mcp_language.py <rz-mcp> --compilers --rust-lld <rust-lld>` 通过（594 个请求，含真实编译的 PE/PDB；三组解释器边界样本未放置 PT_DYNAMIC，另有两条未识别入口的诊断，不作为入口正确性验证）。`verify_mcp_project.py` 检查 Clang ELF、Mach-O 的 DWARF 成员、行号与归属证据。未覆盖任意大小单条声明的内存硬限制。

PDB 验收：`verify_mcp_language.py` 调用 `verify_mcp_pdb.py`，覆盖错误路径、损坏输入、age 不符、C13 列号、分片期间替换文件后仍可读取原证据。追加 `--rust-lld <路径>` 用 Clang 与 LLD 生成不执行的 x86-64 PE/PDB，验证 SHA-256、结构体与联合体、函数返回类型、形参与局部变量、源码行与分析地址、分页和会话类型库隔离。另用嵌套指针、数组、位域、回调和优化内联样本验证签名与作用域。合成样本覆盖 IPI/TPI 同号、错误父记录、旧式变量、OMAP 区间内部、丢弃区间、缺表、溢出、乱序和重复键。尚未用 MSVC 生成的样本验证；原生 PDB 集成测试依赖本地缺少的 `test/bins`。

### P1.3：文件与应用层关联

- [x] 统一文档树、布局、依赖及跨文档引用查询。覆盖 Mach-O 多切片与加载命令、PE 资源与调试目录、ELF 动态依赖、符号版本、重定位及 Notes。
- [x] APK Manifest、资源、DEX 和 SO 通过文档 ID 关联；JNI 声明与实现保留定位依据、歧义和未解析项，不以同名直接判定绑定。
- [x] Electron 支持 ASAR、入口和原生模块清单；仅解析静态内容。测试重复成员、缺失依赖、截断文件与解压预算。

[原生布局验收](mcp-rizin.md#原生文档布局与依赖)：`verify_mcp_layout.py` 覆盖 FAT32/64 双切片、PE32/PE32+、大小端 ELF、无节表依赖、重复目录与依赖歧义、ASAR、越界和循环、扫描预算、分页及 token 分片重组。仅验证静态声明；无节表版本与重定位、扩展编号、压缩重定位和运行时绑定不在覆盖范围内。

验收范围：`verify_mcp_documents.py` 用合成 APK 验证两种字符串池编码、资源归属、重载 JNI 长名候选、短名歧义、损坏 SO、跨 DEX 方法与字段、类型和字符串池、重复声明与无匹配。`verify_mcp_asar.py` 验证静态入口、依赖缺失、重复路径、链接、外置模块和边界。仅确认容器归属与静态声明，不解码资源表内容，不确认动态注册或模块加载。

### P2：跨版本与托管代码

- [x] 在字节比较之外，归一化地址和重定位，结合函数指纹与 CFG 相似度匹配跨版本函数；报告新增、删除、修改、未确定匹配及依据。
- [x] 对已确认的匹配预览并迁移命名和注释，提示冲突、不自动覆盖；用仅重定位和实际逻辑变更两类样本验收。
- [x] 扩展 APK/DEX：按完整方法原型区分重载，解析跨 DEX 引用与常量池关联，保留文档、类、方法和调用点身份。
- [x] 扩展 JavaScript Bundle / Source Map、.NET、Go、Rust、Flutter、WASM 和固件分段；按样本需求逐项启用，明确解析范围和不支持原因。
- [x] 可选外部 provider 复用同一契约；用相同样本验证结果来源、能力差异、冲突保留和后端缺失时的独立降级。

[可选 LLVM 反汇编后端](mcp-rizin.md#可选-llvm-反汇编后端)：`verify_mcp_llvm.py` 默认覆盖未配置、相对路径、文件缺失和无效库；追加 `--library <LLVM 21 动态库绝对路径>` 在本机通过 5 种配置、142 个请求。真实 LLVM 21.1.8 与 librz 对照 x86 原始字节、PE、AArch64 Mach-O 和系统 `/bin/ls` 入口。核对同址分歧、单侧失败、范围边界、分页、关闭后回查和不重复派发。x86 的 lock 前缀实测分别消费 1 和 3 字节，保留两个结果；返回值仅格式不同时不报长度冲突。修正 Mach-O 子类型掩码及 arm64e.x1 识别，`bin_mach0` 与原生回归通过。LLVM 和 rz-ghidra 同时配置时也已通过 64 工具契约校验。未安装或修改客户端配置。

[JavaScript 与 Source Map](mcp-rizin.md#javascript-与-source-map)：`verify_mcp_sourcemap.py` 验证 ZIP 同目录引用、ASAR 内联映射、平面与嵌套分区 v3、正反向筛选、源文件汇总、非法分区与 VLQ、分页和分片重组。用 tsc 核对实际映射；追加 `--esbuild <路径>` 核对具名工厂范围及引用候选，不覆盖任意打包器或执行语义。

[Rust 源路径线索](mcp-rizin.md#rust-源路径线索)：`verify_mcp_layout.py` 调用 `verify_mcp_rust.py` 验证标准库与 Cargo 路径、Windows 分隔符、缺节、坏路径、前缀省略、分页、扫描和 token 预算。追加 `--rustc` 在本机通过 257 个布局请求（含其他格式），用剥离符号的 Mach-O 核对工具链提交号和原始字节范围。未从字符串推断依赖归属。

[WASM 模块声明](mcp-rizin.md#wasm-模块声明) 进度：`verify_mcp_layout.py` 调用 `verify_mcp_wasm.py` 验证导入编号、起始函数、局部组、多返回值、表元素模式、非法索引、坏节顺序、截断、分页和预算。追加 `--wasm-tools <clang> <rust-lld>` 在本机通过 252 个布局请求（含其他格式）；使用 Clang 21 和 LLD 链接 wasm32 样本，直接核对导入、导出、签名、指令起点及函数指针初始槽位，不执行模块。当前 librz 仍提示缺少 WASM 寄存器调用约定；声明来自模块，不依赖该推断。

[Flutter 资产清单](mcp-rizin.md#flutter-资产清单) 进度：`verify_mcp_layout.py` 调用 `verify_mcp_flutter.py` 覆盖旧 JSON、小端二进制、Web Base64 包装、DPR、精确筛选、ZIP/ASAR 路径与歧义、截断及超限、分页和证据分片。追加 `--flutter-json <AssetManifest.json 路径>` 已逐条核对本机真实清单的 123 个变体；二进制与 Web 包装仅验证合成样本，未覆盖 Dart AOT。

[.NET 静态元数据](mcp-rizin.md#clr-元数据与方法体) 进度：`verify_mcp_layout.py` 调用 `verify_mcp_dotnet.py` 覆盖 PE32/PE32+、宽窄堆索引、类型与引用、成员归属、泛型签名头、两种 IL 头、损坏流、非法索引、分页和 token 分片重组。追加 `--dotnet <System.Collections.dll 路径>` 已用本机框架程序集验证 SortedSet 的方法、参数与字段，不执行目标。未覆盖完整签名展开、托管调用图或 #- 指针表。

[Go 元数据](mcp-rizin.md#go-构建信息与函数索引) 进度：`verify_mcp_layout.py` 调用 `verify_mcp_go.py` 验证大端 32 位样本、模块替换、函数过滤、分页、旧版不支持、越界及预算。追加 `--cross-go` 已用本机 Go 离线编译并剥离符号的 Darwin arm64、Linux amd64、Windows amd64 样本核对包、依赖、替换及主函数和库函数；不执行样本。暂不解析早期指针式构建信息、行号和内联调用。

[固件分段](mcp-rizin.md#固件记录与稀疏分段) 进度：`verify_mcp_layout.py` 覆盖 Intel HEX 基址和入口、Motorola S1/S2/S3 地址宽度、稀疏和乱序段、物理记录回查、重叠/回绕/截断/校验错误，以及分页、扫描和 token 预算。本机另用 LLVM objcopy 生成 Intel HEX 验证 256 字节连续段。仅处理带显式地址的两种文本格式，不自动划分裸镜像。

跨版本验收：`verify_mcp_project.py` 用合成 PE 覆盖调用位移变化、函数移动、常量/逻辑变化、CFG 变化、增删、重复函数歧义、缺失指纹和分页；用 Clang 生成的 ELF 对象核对实际重定位记录。迁移覆盖逐对预览、目标编辑冲突、路径和槽位错配、一次性确认、目标摘要或指纹不符时不发布、保存后恢复及源文件不变。范围和限制见[跨版本函数比较与元数据迁移](mcp-rizin.md#跨版本函数比较与元数据迁移)。

## 既有架构与能力清单（历史基线，不是新架构验收结果）

### A. 架构调整

- [x] supervisor/worker 分离；MCP 协议进程不直接承载 librz。
- [x] 有界请求队列；同一 RzCore session 内串行执行，保持响应顺序。
- [x] worker 超时、取消、EOF 回收和 session discard。
- [x] worker 崩溃后 supervisor 返回明确错误并可安全重启空 session。
- [x] 将协议/session、worker supervisor、worker main 和工具路由拆分为独立 C 模块：`mcp_session.c`、`mcp_supervisor.c`、`mcp_entry.c`、`mcp_main.c`、`rz-mcp.h`。
- [x] request/response envelope、operation provenance 和 limitation 由协议层生成（legacy comparison/mutation 也返回结构化 metadata）。
- [x] session `analysis_id` handle；所有 target-scoped tools 强制携带 handle。
- [x] 读操作缓存、可取消任务和资源预算统一由 session/supervisor 层管理。

### B. 能力调整

- [x] `analysis_status` 暴露函数/导入/导出/字符串/段计数、可执行字节数、失败原因和未覆盖限制；`analysis_coverage` 按函数基本块区间并集与文件支持的可执行区间相交计算覆盖率（`verify_mcp_graph.py`、`verify_mcp_formats.py`）。
- [x] `function_summary`、`call_graph`、`resolve_call_targets`、`dataflow` 基础入口及摘要字段正规化；[ ] 完整结果语义和置信度模型。
- [x] 类型/变量恢复：debug 查询标记 declared/inferred/heuristic/unavailable provenance；[ ] DWARF/PDB 字段完全统一。
- [x] ELF/PE/Mach-O/DEX/raw 的统一 loader/映像文档入口；[ ] 跨格式字段完全统一。
- [x] 字符串对象分页、pattern、编码和未知标记、引用上下文提示；search_binary 遍历 `izzj` 全文件字符串向量，覆盖 Mach-O Objective-C/linker-owned 字符串；[ ] 常量池跨文档统一。
- [x] 基于导入名的基础行为分类和 evidence；[ ] 加密/编码语义识别和重定位感知 diff。
- [x] 每项能力配套真实样本、畸形输入和 token/资源预算回归。按工具目录动态检查，不以固定工具数代替覆盖率。样本包含本机 Clang 编译的 Mach-O 和按格式构造的可解析文件；并非每个格式都取自生产应用。

## P0：协议和会话（历史）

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
- [x] `list_documents` ZIP/APK 分页、`inspect_dex_class` 选择 DEX 并按类及成员名检索、`search_binary` 成员字面量搜索；`prototype` 精确筛选重载，含无匹配回归（`verify_mcp_documents.py`）。
- [x] `query_debug_types`/`query_debug_lines` 基础 Rizin debug 查询；[x] DWARF/PDB 基础声明、源码行及 provenance；扩展范围见 P1.2。
- [x] raw binary 的 language/endian/base、显式编译器 ABI 预设和多入口加载。范围见[映像边界与跨架构验证](mcp-rizin.md#映像边界与跨架构验证)，不自动推断编译器或操作系统。
- [x] function facets 的 callers/callees/dataflow/call-targets 已注册基础入口；[ ] 完整间接调用和置信度模型。
- [x] `inspect_native_data_type` 基础入口；[ ] DWARF/PDB/type attachment。

## P1：大模型友好的静态分析

- [x] 共用工具契约生成 Schema、校验参数并分派；逐工具检查未知键、缺失参数和互斥选择器。
- [x] 解析 VA/RVA/文件偏移和分析地址，区分解码、读取及映射错误，批量地址、顺序反汇编及显式布局跳转表。
- [x] 多关键词批量搜索及有限文档上下文。

- [x] `query_symbols`：functions/imports/exports/strings/sections，分页并支持 pattern 过滤。
- [x] `inspect_function`：summary、pseudocode、instructions、CFG、xrefs facet 路由（伪代码失败见 P0）。
- [x] `inspect_address`、`search_binary`、`read_bytes`（search 支持索引 pattern、分页和字段投影）。
- [x] `run_analysis` 受控 profile。
- [x] 同一 session 的最近命令结果缓存；[x] function summary 提供稳定 function handle 并支持 handle 作为 selector；[x] target-scoped tools 强制 analysis_id；`address_id` 支持解析、批量使用及过期拒绝（`verify_mcp_native.py`、`verify_mcp_pool.py`）。
- [x] ELF、PE、Mach-O、DEX、WASM 和常见架构 fixture 测试（`scripts/verify_mcp_formats.py`）。

## P1：安全和结果契约

- [x] 独立 librz worker，MCP parent 不直接承载 Rizin。
- [x] MCP cancellation、硬超时、worker 回收和 session discard。
- [x] 结果 envelope：target identity、operation、generation、limitations、provenance（command/index 工具统一；comparison 保留独立双目标 identity）。
- [x] `query_symbols` 基础字段投影；[ ] 分析缓存和稳定 function/address handle。
- [x] 请求 1 MiB、响应 16 MiB 和 SHA-256 输入预算；[ ] 恶意/截断文件测试。

## P2：逆向工作流增强

- [x] `compare_targets`（双侧身份、完整字节计数和差异区间分页）、`compare_functions`（双侧指令视图和重定位感知的结构比较）；[ ] 函数语义差异。
- [x] `detect_capabilities` 基于导入名的基础分类；[ ] 语义能力分类。
- [x] `explain_function` observation 包装；[ ] 自动 inference。
- [x] session-only `rename_symbol`/`annotate_function`；[ ] MCP 人工确认协议。

## P3：可靠性和发布

- [x] 将 librz 调用移入可回收的独立 worker。
- [x] macOS worker 的 EOF、取消、强制崩溃、隔离、回收和重启。
- [x] Codex/其他 MCP 客户端的手动注册文档；注册前备份配置。
- [x] 协议回归 `python3 scripts/verify_mcp.py` 和 [MCP Meson / sanitizer 验证](mcp-rizin.md#mcp-回归与-sanitizer)。macOS arm64 常规及 ASan + UBSan 构建各通过 22/22；核对 53 个 MCP 编译单元的插桩参数和测试日志。未启用泄漏检测，不代表其他平台或全仓测试结果。

## 当前限制

工具入口已经落地并有基础协议回归，但部分能力仍是第一版实现：`search_binary` 和 inventory 使用有界索引过滤，`compare_targets` 已有字节差异计数但未做重定位语义归一化，`detect_capabilities` 返回 imports evidence 启发式结果，直接调用已按基本块解码，间接目标尚未完整恢复，数据流已有函数内 SSA，但寄存器别名和调用破坏集仍不完整；多格式样本与 macOS 的 MCP sanitizer 套件已通过。协议矩阵验证的是工具契约，不能替代每个分析器对任意输入的正确性证明。这些不能宣称为完整逆向等价能力。
