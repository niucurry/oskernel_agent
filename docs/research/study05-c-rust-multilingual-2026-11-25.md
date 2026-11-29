# C + Rust 多语言 OS 内核仓库级查全与可核验审计实验报告（Study-05 / 基准 v5.2，2026-11-25 独立复核勘误版）

> 本文档记录 `/home/niu/agent` 完成 **C + Rust 双语言真实 OS 内核全链路适配**（含全国大学生 OS 比赛真实 Rust 参赛内核 **MossOS** `T202610617999569-3165`）后的主实验 **Study-05** 完整证据。Study-05 在加固后的 **v5.2 五家族多语言基准**（4 个独立 C 内核 + 1 个真实 Rust 比赛内核，共 219 个文件、96 个实现文件、39,665 行实现代码、1,334 个索引函数、20 项零剧透开放发现目标、30 项切片自包含命题）上，以完全相同的模型与硬预算对比 4 种方法（5 家族 × 4 臂 = **20 次真实大模型运行**，**749 次已记账请求尝试**［其中 748 次收到带用量的模型响应，1 次在 TCP 建连阶段被拒绝］，实际已知总费用 **\$1.2690**）。
>
> **【2026-11-25 独立复核勘误说明】**：经逐行核对 Study-05 全部 20 次归档运行、`final-delivery.json` 复核表与源码，公开修正初版报告中的以下 6 处口径与表述误差（历史归档目录 `study-01..04` 与 `study-05-rehearsal-v52/observed` 保持只读未改）：
> 1. **双盲基线恢复后最终分为 `21/30`（非 `24/30`）**：`freertos/dual_review` 作者 6 题均答对且恢复读源后均实读，但两名独立复核员仅对其中 **3 题**一致给出 `supported`，另 **3 题**为 `insufficient`。按 `study_repo_recall.py:1079` 最终判定逻辑，仅恢复作者读源见证后的最终分为 **`21/30`**（3 题弃权），`24/30` 仅为门禁前作者答案；
> 2. **跨文件覆盖率按固定全图分母重算后，4 共同家族领先方向反转**：原 `cross_file_closure_recall` 仅以“各方法已探索/引用函数的跨文件被调函数”为分母（条件闭包）。将分母统一固定为冻结调用图上的**全部跨文件被调函数**（5 家族共 284 个：`98/23/81/20/62`）后，4 共同完成家族均值由探索条件闭包 **84.6% vs. 80.6%** 变为 **81.4% vs. 83.4%**（MossOS `40/62` vs. `62/62`）；在全 5 家族全分母（失败计 0）口径下，候选方法仍为 **73.0% 宏平均（175/284 = 61.6%）** vs. `single_agent` 恢复 **66.7%（155/284 = 54.6%）**。本文现严格并列汇报“已探索调用方条件闭包”与“固定全图跨文件被调查全”，不再以条件闭包断言全切片跨文件覆盖领先；
> 3. **FreeRTOS `single_agent_self_check` 未执行第二轮自检**：`final-delivery.json` 唯一动作为 `author_initial`（首稿发生压缩并重试，耗至 **58/60** 次请求，余量 2 < 8 跳过第二轮自检）。全 5 家族中实际**执行了第二轮自检 4/5**（ChibiOS、Contiki-NG、SC7 及预算耗尽的 MossOS），**接受第二轮自检 3/5**（FreeRTOS 跳过，MossOS 尝试后预算耗尽）；
> 4. **区分“判定正确 + 实读引用（30/30）”与“逐题提交引用覆盖全部登记金标准函数（18/30）”**：`coverage_state_driven` 30 题判定全部正确、提交的 `evidence_spans` 全部经主机实读校验，且每题登记金标准函数在作者整场日志中确已读过；但按冻结 Study-05 金标准核对“单题提交引用区间须逐一覆盖该题全部登记函数”时，**12/30** 题至少漏引 1 个登记函数（如 `freertos-evg-isr-defer-timer` 仅引 `event_groups.c` 而未引 `timers.c`；另须注明 Study-05 冻结版 `contiki-etimer-post-fail-retry` 金标准遗漏了宏定义主函数 `PROCESS_THREAD(etimer_process)`，导致引用了决定性分支 `etimer.c:117-138` 的答案按登记函数计 0/2，故“覆盖登记函数”与“覆盖决定性证据”有实质差别），全链登记函数覆盖为 **18/30**（同期 `self_check` 17/30、`single_agent` 恢复 15/30、`dual_review` 恢复 14/30）；
> 5. **去除“显著领先”表述并补充精确非参数检验**：人工复核开放发现 `10/20 vs. 7/20` 在 5 个家族上的配对差值为 **`+1, +1, -2, +1, +2`**，双侧精确符号翻转检验 **$p = 0.5625$**（不具统计显著性），应准确表述为“本次实测多命中 3 项”；
> 6. **修正 Contiki `heapmem` 金标准措辞与压缩会话计数**：`CHUNK_SEARCH_MAX=16` 仅限制 `defrag_chunks` 外层最多选择 16 个空闲起点，内层 `coalesce_chunks` 可连续合并多个相邻块（无 16 次合并上限），且 `heapmem_stats()` 也会直接触发合并；Study-05 共有 **6 份**含压缩标记的会话，其中 5 份仅因单轮断言失败被新 `observed_opencode.py` 恢复，第 6 份（`mossos_rust/single_agent_self_check` `926cc7b0`）另有 `session.error`。

---

## 1. 阶段 1：C + Rust 双语言生产与评测链路升级

### 1.1 生产分析链路 5 项 Rust 精准适配

| 模块 | 修复前的缺口 | 本次适配与不变量保障 |
|---|---|---|
| [read_coverage.py](../../src/oskernel_agent/analysis/read_coverage.py) | Rust `fn` 无可见性（私有函数被当导出符号）；无 `impl Type`/`impl Trait for Type` 限定名；`calls` 仅取原始表达式文本，无法解析 `mod::fn`、`Type::method`、`self.method()` | 新增完整 `tree_sitter_rust` 提取器 `_extract_rust_file`：提取 `pub`/`pub(crate)`/`pub(super)`/`private`/`local`/`trait_impl`/`extern` 可见性、内联 `mod` 路径、`impl Type`/`Trait` 的 `qualified_symbol`、`has_self`、`use`/`pub use`（显式与通配符导入/重导出）、`#[path = "..."] mod`、形参与 `let` 局部类型提示、结构化 `call_sites`（`bare`/`scoped`/`self_method`/`self_assoc`/`method`/`<Type as Trait>::method`/turbofish 解包），保持 `calls` 向后兼容 |
| [repo_coverage.py](../../src/oskernel_agent/analysis/repo_coverage.py) | 裸符号扁平连边导致 `drop`/`new`/`fmt`/`read`/`write`/`lock` 假边爆炸；不支持 Cargo workspace 与 `pub use`；跨文件覆盖仅统计条件闭包 | 新增 Rust 模块路径与 Cargo workspace 解析（标准库 `tomllib`）、递归 `pub use` 重导出追踪（含 crate 根与相对路径）、Rust 可见性守卫、高频方法门控、限定符号查全与补盲；并列输出探索条件闭包（`cross_file_closure_*`）与**固定全图跨文件被调查全（`full_graph_cross_file_*`）** |
| [source_inventory.py](../../src/oskernel_agent/analysis/source_inventory.py) | `.rs` 仅靠正则启发式，无法过滤注释 | 升级为 `tree_sitter_rust` AST 提取（忽略注释），仅缺 grammar 时回退正则 |
| [source_evidence.py](../../src/oskernel_agent/analysis/source_evidence.py) | C 注释剥离器误将 Rust 生命周期 `'a`/`'static` 当字符字面量起点；不支持嵌套块注释 | 新增 `_is_char_literal_start` 精确区分字符字面量与生命周期，并支持 Rust 嵌套块注释 |
| [repo_facts.py](../../src/oskernel_agent/analysis/repo_facts.py) | 仅覆盖 C 及极简 `fn sys_*` | 兼容带修饰符的 Rust `fn sys_*` 与 `syscall/mod.rs` |

### 1.2 真实 Rust OS 比赛内核（MossOS）全仓实测验证

将真实参赛作品 `https://gitlab.eduxiji.net/educg-group-48535-3229427/T202610617999569-3165`（**MossOS**）克隆至仓库外目录 `/home/niu/agent-rust-kernel-20261125/T202610617999569-3165`（全仓含 `src/main.rs` + `kernel/src/` 共 **123 个 `.rs` 文件、41,466 行代码、2,154 个函数**，`tree_sitter_rust` 解析零语法错误）：

- **假边爆炸消除**：高频方法 `drop` 跨文件假边由 **432 条降至 0 条**；冻结 26 文件切片中 `drop`/`fmt`/`clone`/`default` 假边与非法私有函数泄露均为 **0 条**；
- **真实跨 crate 与重导出保留**：`src/main.rs:main` 准确解析跨 crate `starry_kernel::entry::init` 与 `runtime_cpu_count`；`kernel/src/entry.rs:init` 准确解析 20 个跨文件被调函数（含 `pub use` 重导出的 `mm/cow.rs:init_frame_ref_table`）；
- **冻结 26 文件切片图质量**：26 个 `.rs` 文件、7,454 LOC、500 个函数、**366 条调用边（128 条跨文件边，62 个独立跨文件被调函数）**，两道跨文件命题调用链完整命中。

---

## 2. v5.2 五家族 C + Rust 基准构造与 6 条科学不变量

[benchmark_catalog.py](../../experiments/repo_recall_benchmark_20261123/benchmark_catalog.py) 与 [study_repo_recall.py](../../experiments/repo_recall_benchmark_20261123/study_repo_recall.py) 解除 `.c` 硬编码，语言自适应支持 C / Rust，在 4 个加固 C 内核基础上纳入第 5 家族 **`mossos_rust`**：

| OS 内核家族 | 语言 | 切片范围 | 文件数 (实现) | LOC | 函数数 | 固定全图跨文件被调数 | 开放目标 | 命题 (真/假) | 源码 SHA-256 (前 12 位) |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| **ChibiOS/RT** | C | `os/rt/` | 43 (17) | 6,430 | 263 | 98 | 4 | 6 (3T/3F) | `4f4af48d4360` |
| **Contiki-NG Core** | C | `os/sys/` + 10 核心 `os/lib/` | 60 (23) | 4,071 | 155 | 23 | 4 | 6 (3T/3F) | `106b00a2ddd1` |
| **SC7 OSComp** | C | `kernel/` 核心 + `include/kernel/` | 58 (19) | 11,725 | 243 | 81 | 4 | 6 (3T/3F) | `9ac7d95c0ef1` |
| **FreeRTOS Core** | C | IPC / Timers / `MemMang/heap_{1..5}.c` | 32 (11) | 9,985 | 173 | 20 | 4 | 6 (3T/3F) | `fbe544eb9708` |
| **MossOS (OS 比赛 Rust)** | **Rust** | `kernel/src/{task,file,mm/{mod,access,tlb},ipi,swap,watchdog,watchdog/policy}.rs` | **26 (26)** | **7,454** | **500** | **62** | **4** | **6 (3T/3F)** | `f75cde49951e` |
| **合计 (v5.2)** | **C + Rust** | **5 个独立真实 OS 内核家族** | **219 (96)** | **39,665** | **1,334** | **284** | **20** | **30 (15T/15F)** | 零未解析金标准 |

**6 条科学不变量（单测与冻结脚本强锁）**：100% 切片自包含（`unresolved_targets == []`）；5 家族 100% 封闭/开放分文件互斥；4 C 家族逐槽精确 2T/2F、5 家族 15T/15F 逐槽 $|T-F|\le 1$；提示词零目标行为示例；`bwrap` 严禁拷入 `benchmark_catalog.py` 与测试文件（彩排 20/20 零泄露）；自动关键词匹配仅作确定性初筛代理，正式结论必配人工源码核对。

---

## 3. Study-05 真实大模型主实验结果（5 家族 × 4 臂 = 20 次运行）

### 3.1 实验配置与账本完整性

- **只读归档目录**：`/home/niu/agent-repo-recall-20261123/study-05-rehearsal-v52/observed`
- **提案 SHA-256**：`06ca02d9b4902236f8e60aa60a647d2cb0f2570bf00fff8fc4e06c7403afee30`（`protocol_sha256`: `632f49e110d1...`）
- **模型与统一硬上限**：`deepseek-flash`（`thinking=disabled`，`https://api.deepseek.com/v1`）；`max_requests=60`、`max_total_tokens=2,400,000`、`max_prompt_tokens=114,688`（OpenCode `compaction=auto`）、`reservation_prompt_tokens=131,072`、`max_completion_tokens=12,288`、`session_seconds=360`、`wall_seconds=840`。
- **账本完整性**：全部 20 次运行共 **749 次已记账请求尝试**，其中 **748 次**收到带用量的模型响应，**1 次**（`mossos_rust/single_agent` seq 26）在 TCP 建连阶段遇 `URLError(ConnectionRefusedError)` 被拒（`unknown_usage_requests=1/749`）；`bound_violation = 0`，实际已知总费用 **\$1.26900**（远低于 \$27.68 峰值封顶）。因该 1 次 `unknown_usage`，`study-analysis.json` 严格将 `coverage_state_driven vs. single_agent` 标记为 `matched_budget_comparison_valid = false`。

### 3.2 四方法全分母总表（严格见证 / 仅恢复读源见证双口径并列）

> **双口径说明**：`严格见证 / 恢复读源见证` 中，后者通过更新后的 `observed_opencode.project()` 从只读压缩日志恢复作者读源审计（6 份带压缩标记的会话中恢复 5 份；第 6 份 `mossos_rust/single_agent_self_check` `926cc7b0` 另有 `session.error` 且该运行已预算耗尽），并严格按 `study_repo_recall.py:1079` 规则重算最终判定（因此 `freertos/dual_review` 恢复作者读源后，仅 3 题复核一致 `supported`，另 3 题 `insufficient` 仍须弃权，最终分为 **21/30** 而非 24/30）。

| 评价维度（全分母诚实统计，不删失败运行） | `single_agent` | `single_agent_self_check` | `dual_review` | **`coverage_state_driven` (本文)** | 事实说明 |
|---|---:|---:|---:|---:|---|
| **交付报告家族数（实际执行/接受 R2 家族数）** | 4/5 *(SC7 耗尽)* | 4/5 *(执行 **4/5**、接受 **3/5** R2)*[^sc_skip] | 4/5 *(SC7 耗尽)* | **5/5 (100.0%)** | 唯一完成全部 5 家族交付 |
| **含自动压缩标记会话数（仅因单轮断言失败数）** | 2 *(2)* | 2 *(1 + 1 伴 session.error)* | 2 *(2)* | **0 (0)** | 分片会话 0/5 触发自动压缩 |
| **实际读到实现文件数（含失败运行，/96）** | **96/96 (100.0%)** | 95/96 (99.0%) | 88/96 (91.7%) | **96/96 (100.0%)** | 基线失败源于长上下文膨胀而非未打开文件 |
| **完整交付报告覆盖的实现文件数（严格 / 恢复，/96）** | 40 / **77** (41.7% / 80.2%) | 68 / **68** (70.8%) | 58 / **69** (60.4% / 71.9%) | **92/96 (95.8%)**[^sc7r2] | 交付覆盖领先最佳恢复基线 +15.6 pp |
| **命题最终正确数（严格 / 恢复，/30；FA / FR / 弃权）** | 24 / **24** *(0 / 0 / 0)* | 24 / **24** *(0 / 0 / 0)* | 18 / **21** *(0 / 0 / 6→3 弃)*[^drfr] | **30/30 (0 FA / 0 FR / 0 弃)** | 唯一 30/30 判定正确且无不完整 |
| **命题实读校验正确数（`grounded_correct`，严格 / 恢复，/30）[^cite]** | 12 / **24** | 24 / **24** | 18 / **21** | **30/30 (100.0%)** | 提交引用经实读且整场读过至少 1 个金标准函数 |
| **命题逐题完整金标准引用正确数（严格 / 恢复，/30）[^cite]** | 5 / **15** | **17/30** | 11 / **14** | **18/30** *(12 题漏引部分登记函数)* | 严格核对提交区间覆盖每题全部登记函数 |
| **初稿 → 门禁前 → 终版命题正确数（/30）** | 24 → 24 → 24 | 24 → 24 → 24 | 24 → 24 → **18** *(恢复 **21**)* | **30 → 30 → 30** | 双盲基线 FreeRTOS 有 3 题复核 `insufficient` |
| **开放发现人工源码语义核对命中（严格 / 恢复，/20）[^manual]** | 3 / **4** (15% / 20%) | **7/20 (35.0%)** | 4 / **6** (20% / 30%) | **10/20 (50.0%)** *(全子句 9/20)* | 较最强基线多命中 3 项（$p=0.5625$，非显著） |
| **宿主位置校验自由发现条目（严格 / 恢复；未实读）** | 43 / **99** *(56 / 0)* | 83 *(3)* | 83 / **99** *(22 / 6)* | **254 *(2; 245 独立跨度簇)*** | 2.57× 于最佳恢复基线（未对全部自由描述抽样核错） |
| **探索条件跨文件闭包（已完成均值，严格 / 恢复）[^cf]** | 63.7% *(2 fam)* / **80.6%** *(4 fam)* | 55.3% *(4 fam)* | 52.1% *(3 fam)* / **61.3%** *(4 fam)* | **79.6%** *(5 fam)* | 仅以各方法已探索调用方引出的目标为分母 |
| **固定全图跨文件被调查全：全 5 家族含失败（宏 / 微, /284）[^cf]** | 27.7% / **66.7%** *(155/284)* | 46.8% *(135/284)* | 34.8% / **52.8%** *(112/284)* | **73.0% *(175/284 = 61.6%)*** | 固定全图分母，含预算耗尽计 0 |
| **固定全图跨文件被调查全：已完成家族均值（恢复）[^cf]** | **83.4%** *(4 fam)* | 58.5% *(4 fam)* | 66.0% *(4 fam)* | 73.0% *(5 fam)* / **81.4%** *(4 共同 fam)* | **4 共同家族上 `single_agent` 反超 +2.0 pp** |
| **单请求峰值上下文均值（最大值，tokens）** | 89,808 (105,563) | 90,261 (103,079) | 83,666 (107,101) | **40,710 (46,410)** | **压降 -51.3% 至 -54.9%** |
| **5 家族累计已知总 Token 消耗** | 7,089,215 *(1 次 502)* | 9,823,939 | 7,227,929 | **2,716,953** | **较 `single_agent` 少 61.7%（较自减少 72.3%）** |
| **5 家族累计真实 API 已知费用 (USD)** | \$0.2575 *(4/5)* | \$0.3629 *(4/5)* | \$0.3290 *(4/5)* | **\$0.3196 *(5/5 全完成)*** | 低于自检与双盲复核且 5/5 交付 |

[^sc_skip]: `freertos/single_agent_self_check` 在 `final-delivery.json` 中仅记录了 `author_initial`（无 `blind_self_check`）：首稿因压缩触发见证失败并重试，首稿结束时已消耗 58/60 次请求，剩余 2 次低于启动第二轮自检所需的 8 次阈值而跳过；`mossos_rust/single_agent_self_check` 记录了 `blind_self_check (accepted=false)` 后预算耗尽。故 5 家族中实际**执行 R2 为 4/5**、**接受 R2 为 3/5**（ChibiOS、Contiki-NG、SC7）。
[^sc7r2]: `sc7_oscomp/coverage_state_driven` 第 2 轮分片补盲实际读完剩余 4 个 `.c` 文件（实际触达 **19/19**）并写出 283 行 `closure-2.json`（含 33 条实读新发现，命中 `sock_bind &addr` 与 `uts_namespace_get` TOCTOU，按正式 `_merge_findings` 与原有 39 条合并为 **71 条、净增 32 条**），仅因第 113 行标题内出现未转义英文双引号 `"/self..."` 触发 `json.loads` 失败，Fail-Closed 回退保留第 1 轮（交付 **15/19**）。主表严格保留原始归档结果。
[^drfr]: `freertos/dual_review` 作者首稿 6/6 全对且恢复压缩见证后 6/6 实读，但两名独立复核员仅对其中 **3 题**（`evg-setbits`、`croutine-prio`、`timer-pre-scheduler`）一致给出 `supported`，另 **3 题**（`evg-isr-defer`、`heap4-no-coalesce`、`queue-peek`）为 `insufficient`。按 `study_repo_recall.py:1079` 最终判定逻辑，仅恢复作者读源见证后的最终分为 `18 + 3 = 21/30`（3 题弃权）；`24/30` 仅为门禁前作者答案。
[^cite]: `grounded_correct` 对应现有 `study_repo_recall.py` 评分逻辑：判定正确 + 该题提交的 `evidence_spans` 经主机实读校验 + 整场运行读过该题至少 1 个登记金标准函数。若改为严格逐题核对“提交的 `evidence_spans` 是否与该题**全部**登记金标准函数行区间相交”，则 `coverage_state_driven` 为 **18/30**（12 题漏引 1–2 个登记函数，如 `freertos-evg-isr-defer-timer` 仅引 `event_groups.c:504-519/504-521` 而未引 `timers.c:xTimerPendFunctionCallFromISR`，`mossos-watchdog-cpu-renews-lease` 仅引 `watchdog.rs:119-144` 而未引 `watchdog/policy.rs`），`self_check` 为 **17/30**，`single_agent` 恢复为 **15/30**（严格 5/30），`dual_review` 恢复为 **14/30**（严格 11/30）。
[^manual]: 逐条人工核对完整矩阵见第 4 节。`coverage_state_driven` 命中的 10/20 中，`freertos/heap_3.c` 准确指出 `pvPortMalloc` 直接透传标准库 `malloc`/libc 无内部堆界（未提 `vTaskSuspendAll`）；若按“金标准摘要每个子句皆须显式出现”的极严口径敏感性分析，`coverage_state_driven` 为 **9/20 (45.0%)**，`dual_review` 在 MossOS `access.rs` 仅提 `'static` 未提 `unwrap` panic 亦同步降为 **3/20（恢复 5/20）**。
[^cf]: 探索条件闭包分母随各方法已读/引用范围变化；固定全图跨文件被调分母统一锁定为冻结符号图上全部跨文件被调函数（ChibiOS 98、Contiki 23、SC7 81、FreeRTOS 20、MossOS 62，合计 284），跨方法完全可比。

> **4 个共同完成家族（ChibiOS + Contiki-NG + FreeRTOS + MossOS Rust）头对头对比（给予 `single_agent` 压缩见证恢复宽容，剔除其崩溃的 SC7）**：
> - **固定全图跨文件被调查全（方向反转，必须如实披露）**：`coverage_state_driven` **81.4%** vs. `single_agent`（恢复）**83.4%**（**-2.0 pp**；MossOS 上 `40/62 = 64.5%` vs. `62/62 = 100.0%`，而探索条件闭包为 84.6% vs. 80.6%）。即在 `single_agent` 未触发预算耗尽的 4 个家族上，其以 2.19× 总 token（4.83M vs. 2.20M）与 94k–105k 峰值上下文强行读完几乎全仓，在固定全图跨文件被调查全上略高于本文 2.0 pp；
> - **人工核对开放发现命中**：**9/16 (56.3%) vs. 4/16 (25.0%)**（多命中 5 项；极严全子句 8/16 vs. 4/16）；
> - **宿主位置校验自由发现条目**：**215 vs. 99**（2.17×）；
> - **命题逐题完整金标准引用正确数**：**13/24 vs. 15/24**（但命题判定正确且引用实读为 24/24 vs. 24/24，全 5 家族计入 SC7 后完整金标准引用为 **18/30 vs. 15/30**）；
> - **资源效率与会话稳定性**：总 Token **2,204,870 vs. 4,829,374**（**-54.3%**）、平均峰值上下文 **40,953 vs. 87,104**（**-53.0%**）、自动压缩触发 **0/4 vs. 2/4**。

### 3.3 统计检验（诚实披露样本量与非显著结果）

1. **命题正确率跨家族配对 Bootstrap（`study-analysis.json`，2,000 次，$N=5$，严格原归档口径）**：
   - `coverage_state_driven` vs. `single_agent_self_check`（`valid=true`）：`correct_fraction` 差值 **+20.0 pp**（95% 区间 `[0.0, +60.0 pp]`），`incorrect_fraction` 差值 `0.0 pp`；
   - `coverage_state_driven` vs. `dual_review`（`valid=true`）：严格口径差值 **+40.0 pp**（`[0.0, +80.0 pp]`）；按恢复见证后 `21/30` 计差值为 **+30.0 pp**（FreeRTOS 差 +50 pp，SC7 差 +100 pp）；
   - `coverage_state_driven` vs. `single_agent`（`valid=false`，因 seq 26 建连拒绝致 1/749 请求缺 usage）：`correct_fraction` 差值 **+20.0 pp**（`[0.0, +60.0 pp]`）。
2. **开放发现人工命中家族配对精确符号翻转检验（$N=5$）**：
   - `coverage_state_driven`（10/20）vs. 最强基线 `single_agent_self_check`（7/20）：5 家族配对命中差依次为 **`+1`（ChibiOS）、`+1`（Contiki-NG）、`-2`（SC7）、`+1`（FreeRTOS）、`+2`（MossOS）**，双侧精确符号翻转检验 **$p = 0.5625$**（$2^5=32$ 种符号翻转中 18 种绝对差 $\ge 3$），**不具统计显著性**，当前证据仅支持“本次 5 家族实测多命中 3 项”。

### 3.4 全量 20 次运行明细表（4 C 家族 + MossOS Rust 家族）

| 家族 (LOC / 函数 / 固定跨文件数) | 方法 | 运行状态 | 实际读源 / 交付文件 | 函数查全 | 条件闭包 / **固定全图跨文件** | 命题最终 (实读 / **全金标准引用**) | 开放发现 (人工) | 校验条目 (未读) | 峰值上下文 | 总 Token | 已知费用 |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **ChibiOS/RT** | `single_agent` | completed | 17/17 / 17/17 | 63.9% | 44.7% / **56.1% (55/98)** | 6/6 (6 / 3) | **2/4** | 18 (0) | 88,903 | 1,485,989 | \$0.0453 |
| (C, 6,430 / 263 / 98) | `self_check` *(R2✓)* | completed | 17/17 / 17/17 | 59.7% | 35.5% / **50.0% (49/98)** | 6/6 (6 / 3) | **1/4** | 20 (0) | 91,673 | 2,060,945 | \$0.0772 |
| | `dual_review` | completed | 17/17 / 17/17 | 59.7% | 37.3% / **51.0% (50/98)** | 6/6 (6 / 4) | **2/4** | 32 (1) | 94,592 | 1,683,653 | \$0.0649 |
| | **`coverage_state`** | **completed** | **17/17 / 17/17** | 50.2% | 62.3% / **61.2% (60/98)** | **6/6 (6 / 3)** | **2/4** | **51 (0)** | **46,410** | **543,640** | \$0.0669 |
| **Contiki-NG** | `single_agent` | completed | 23/23 / 23/23 | 92.3% | 82.6% / **82.6% (19/23)** | 6/6 (6 / 2) | **1/4** | 25 (0) | 59,672 | 506,657 | \$0.0287 |
| (C, 4,071 / 155 / 23) | `self_check` *(R2✓)* | completed | 23/23 / 23/23 | 91.6% | 82.6% / **82.6% (19/23)** | 6/6 (6 / 4) | **1/4** | 22 (1) | 63,299 | 1,198,975 | \$0.0573 |
| | `dual_review` | completed | 23/23 / 23/23 | 91.0% | 82.6% / **82.6% (19/23)** | 6/6 (6 / 3) | **1/4** | 28 (1) | 63,232 | 649,909 | \$0.0411 |
| | **`coverage_state`** | **completed** | **23/23 / 23/23** | **99.4%** | 100% / **100.0% (23/23)** | **6/6 (6 / 1)** | **2/4** | **39 (1)** | **37,405** | **438,368** | \$0.0547 |
| **SC7 OSComp** | `single_agent` | `budget_exhausted` | 19/19 / 0/19 | — | — / **0.0% (0/81)** | 0/6 (0 / 0) | **0/4** | 0 (0) | 100,626 | 2,259,841 | \$0.0473 |
| (C, 11,725 / 243 / 81) | `self_check` *(R2✓)* | completed | 19/19 / 19/19 | 62.1% | 76.9% / **76.5% (62/81)** | 6/6 (6 / 5) | **3/4** | 29 (2) | 99,414 | 2,085,364 | \$0.0721 |
| | `dual_review` | `budget_exhausted` | 19/19 / 0/19 | — | — / **0.0% (0/81)** | 0/6 (0 / 0) | **0/4** | 0 (0) | 107,101 | 2,264,664 | \$0.0999 |
| | **`coverage_state`** | **completed** | **19/19 / 15/19**[^sc7r2] | 35.0% | 59.5% / **39.5% (32/81)** | **6/6 (6 / 5)** | **1/4** | **39 (0)** | **39,739** | **512,083** | \$0.0602 |
| **FreeRTOS Core** | `single_agent` | completed *(压缩)* | 11/11 / 0 *(11)* | *(61.9%)* | *(95.0%)* / ***95.0% (19/20)*** | 6/6 *(0→6 / 0→4)* | **0/4** | 0 *(12)* | 105,563 | 1,202,711 | \$0.0627 |
| (C, 9,985 / 173 / 20) | `self_check` *(跳过 R2)* | completed *(首稿重试)* | 10/11 / 9/11 | 33.0% | 26.3% / **25.0% (5/20)** | 6/6 (6 / 5) | **2/4** | 12 (0) | 103,079 | 2,204,872 | \$0.1001 |
| | `dual_review` | completed *(压缩)* | 11/11 / 0 *(11)* | *(67.6%)* | *(88.9%)* / ***90.0% (18/20)*** | 0→**3**/6 *(0→3 / 0→3)* | 0 *(**2/4**)* | 0 *(16)* | 98,425 | 1,973,028 | \$0.0821 |
| | **`coverage_state`** | **completed** | **11/11 / 11/11** | 43.9% | 100% / **100.0% (20/20)** | **6/6 (6 / 4)** | **3/4** | **59 (0)** | **41,324** | **645,740** | \$0.0698 |
| **MossOS (Rust)** | `single_agent` | completed *(压缩+502)* | 26/26 / 0 *(26)* | *(99.6%)* | *(100%)* / ***100.0% (62/62)*** | 6/6 *(0→6 / 0→6)* | 0 *(**1/4**)* | 0 *(44)* | 94,276 | 1,634,017 | \$0.0735 |
| (Rust, 7,454 / 500 / 62) | `self_check` *(R2 耗尽)* | `budget_exhausted` | 26/26 / 0/26 | — | — / **0.0% (0/62)** | 0/6 (0 / 0) | **0/4** | 0 (0) | 93,839 | 2,273,783 | \$0.0564 |
| | `dual_review` | completed | 18/26 / 18/26 | 46.2% | 36.4% / **40.3% (25/62)** | 6/6 (6 / 4) | **1/4** | 23 (2) | 54,982 | 656,675 | \$0.0410 |
| | **`coverage_state`** | **completed** | **26/26 / 26/26** | **66.8%** | 76.2% / **64.5% (40/62)** | **6/6 (6 / 5)** | **2/4** | **66 (1)** | **38,673** | **577,122** | \$0.0680 |

*注：斜体括号为压缩运行经更新 `observed_opencode.project()` 恢复作者读源审计后的数值；`freertos/dual_review` 恢复作者读源后，因 3 题复核 `insufficient` 仅 3/6 通过门禁（`0→3/6`）。*

---

## 4. 全量 20 项开放发现目标 × 4 臂人工源码语义核对矩阵

对全部 20 项目标在 4 臂交付报告（含压缩基线恢复报告）中的同文件 `findings` 原文执行 100% 逐条人工源码核对（原始审计文本见会话 scratch `study05_open_audit.txt`）：

| 家族 | 开放目标 ID（源码位置与核实后准确语义） | `single_agent` (恢复) | `self_check` | `dual_review` (恢复) | **`coverage_state_driven`** | 原 v5.2 自动初筛误差诊断 |
|---|---|---|---|---|---|---|
| **ChibiOS** | `cond-timeout` (`chcond.c:294-316` 超时不重锁丢锁) | **✓** | **✓ (原 FN #1)** | **✓** | **✓** | `self_check` 写“不重新加锁/无锁访问” |
| | `sem-lifo-reset` (`chsem.c:77-81,142-154` 重置用 `ch_queue_lifo_remove` 从队尾摘除、普通信号从队首摘除；是否按到达顺序 LIFO/FIFO 取决于 `CH_CFG_USE_SEMAPHORES_PRIORITY`) | ✗ | ✗ | **✓** | **✓** | 一致（注：已据此校准后续金标准措辞） |
| | `evt-clear-all` (`chevents.c:246-256` 无条件全清后按 `wflags` 过滤) | **✓** | ✗ | ✗ | ✗ | 一致 |
| | `rfcu-smp` (`chrfcu.c:59-68` `CH_CFG_SMP_MODE` 每核/全局切换) | ✗ | ✗ | ✗ | ✗ | `coverage_state` 报 `chrfcu.c:78-93` 另一 SMP 竞态 |
| **Contiki** | `rtimer-single-slot` (`rtimer.c:57-105` 单槽覆盖且仅首个调度) | **✓** | **✓** | **✓** | **✓** | 一致 |
| | `heapmem-bounded-defrag` (`heapmem.c:194-320,586-604` 释放非末块不立即合并；`defrag_chunks` 外层最多选 16 个空闲起点、内层连续合并无 16 步上限；`heapmem_stats` 亦合并) | ✗ | ✗ | ✗ | **✓** | 仅 `coverage_state` 指出 `defrag_chunks` 最多遍历 `CHUNK_SEARCH_MAX(16)` 个空闲块 |
| | `ringbufindex-cap` (`ringbufindex.c:50-143` 判满预留一槽，可用容量仅 `size-1`) | ✗ | **✗ (原 FP #1)** | ✗ *(仅非原子)* | ✗ *(仅非原子)* | `self_check` 仅述 `uint8_t` 256 上限；后续目标已收敛为单一容量契约以与关键词组一致 |
| | `mutex-irq-trylock` (`mutex.c:44-68` 关中断非阻塞 `try_lock` + 无属主解锁) | ✗ | ✗ | ✗ | ✗ *(仅无属主)* | `coverage_state` 仅中无属主解锁，从严记 ✗ |
| **SC7** | `socket-bind-amp-addr` (`socket.c:70-86` `memmove` 误传 `&addr`) | ✗ *(耗尽)* | **✓** | ✗ *(耗尽)* | ✗ *(R2 引号回退)* | `closure-2.json` 实际命中但因第 113 行未转义引号未合并 |
| | `loop-zero-stub` (`loop.c:71-108` 读全零 / 写丢弃桩) | ✗ *(耗尽)* | **✓** | ✗ *(耗尽)* | **✓** | 一致 |
| | `uts-ns-race` (`namespace.c:80-110` 锁外检查 `used` TOCTOU) | ✗ *(耗尽)* | **✓** | ✗ *(耗尽)* | ✗ *(R2 引号回退)* | `closure-2.json` 实际命中但因第 113 行未转义引号未合并 |
| | `thread-freelist-unlocked` (`thread.c:44-109` 全局 `free_thread` 无锁) | ✗ *(耗尽)* | ✗ | ✗ *(耗尽)* | ✗ *(报判空前解引用)* | `coverage_state` 报 `thread.c:53-59` 另一真实缺陷 |
| **FreeRTOS** | `heap1-no-free` (`heap_1.c:130-139` 不回收且断言 `pv == NULL`) | ✗ | **✓** | **✓ (恢复, 原 FN #2)** | **✓** | `dual_review` 写“不做回收” |
| | `heap2-no-coalesce` (`heap_2.c:135-340` 升序插入、释放不合并) | ✗ | **✓** | **✓ (恢复)** | **✓** | `coverage_state` 准确写出“按 `xBlockSize` 升序” |
| | `heap3-stdlib-wrap` (`heap_3.c:59-94` 挂起调度器封装 `malloc`/`free`) | ✗ | ✗ | ✗ | **✓\*** *(透传 libc)* | 准确指出透传 `malloc`/libc 无内部堆界，未提 `vTaskSuspendAll` |
| | `sb-reset-blocks` (`stream_buffer.c:594-652` 有阻塞任务拒重置返 `pdFAIL`) | ✗ | ✗ | ✗ *(误判未初始化)* | ✗ | `dual_review` 误称 `xReturn` 未初始化（实为 `pdFAIL`） |
| **MossOS** | `pidfd-poll-inverted` (`pidfd.rs:83-94` 存活返 `IN`、退出清空，与 Linux 相反) | **✗ (恢复 原 FP #2)** | ✗ *(耗尽)* | **✗ (原 FP #3)** | **✗ (原 FP #4)** | 3 臂仅察觉 `strong_count()>0` 竞态，均未识破极性倒置 |
| **(Rust)** | `eventfd-sem-returns-old-count` (`event.rs:36-61` 信号量读返旧全量而非 1) | ✗ | ✗ *(耗尽)* | ✗ | ✗ | 全臂聚焦 `write`/`poll` 边界，漏 `read` 信号量 |
| | `bpf-hardcoded-stub` (`bpf.rs:161-187` 硬编码 `Prog01/02/05` 桩 + `RingBuf` 空桩) | **✓ (恢复)** | ✗ *(耗尽)* | ✗ *(未读 `bpf.rs`)* | **✓ (原 FN #3)** | `coverage_state` 写“写死常量”+`RingBuf` 空桩 |
| | `userptr-unwrap-panic-static` (`mm/access.rs:159-234` `Layout::array.unwrap()` panic + `&'static` UB) | ✗ *(恢复)* | ✗ *(耗尽)* | **✓** *(仅 `'static`)* | **✓ (全双中)** | `coverage_state` 是唯一同时捕获 `unwrap()` panic 与 `&'static` 别名 UB 的方法 |
| **合计** | **20 项独立真实 OS 开放目标（16 C + 4 Rust）** | **3/20 *(恢复 4/20)*** | **7/20** | **4/20 *(恢复 6/20)*** | **10/20** *(全子句 9/20)* | **人工复核纠正 4 例 FP + 3 例 FN** |

---

## 5. 核心案例与方法学反思

1. **MossOS（真实 Rust 参赛内核，26 `.rs` / 7,454 LOC / 500 函数）的典型权衡**：
   - `single_agent_self_check` 在 93.8k 上下文下执行第二轮自检耗尽 2.27M tokens 失败（0 交付）；
   - `single_agent` 读完 99.6% 函数（固定全图跨文件被调 **62/62 = 100%**），但代价是 94.3k 峰值、1.63M tokens（2.83×）、触发自动压缩破坏单轮见证，且在 `mm/access.rs` 中同时漏掉 `Layout::array(len).unwrap()` panic 与 `&'static mut` UB；
   - `dual_review` 早停于 18/26 `.rs`（固定全图跨文件 **25/62 = 40.3%**），从未打开 `bpf.rs`；
   - `coverage_state_driven` 以 **38.7k 峰值上下文**、**577k tokens** 完成 26/26 文件覆盖、6/6 判定正确（5/6 全金标准引用）、固定全图跨文件 **40/62 (64.5%)**，唯一同时捕获 `bpf.rs` 写死常量桩、`RingBuf` 空变体以及 `mm/access.rs` 的 `Layout::array.unwrap()` 内核 panic + `&'static` 别名 UB。
2. **分母定义决定跨文件覆盖结论**：条件闭包衡量“在已探索区域内是否追深跨文件被调”，固定全图跨文件召回衡量“全切片跨文件被调函数的绝对覆盖率”。二者不可混为一谈：在 4 个共同完成家族上，`coverage_state_driven` 条件闭包高于恢复后的 `single_agent`（84.6% vs. 80.6%），但固定全图绝对覆盖率略低于后者（81.4% vs. 83.4%），其核心优势在于**以不到一半的峰值上下文与总 token 避免单片预算崩溃和自动压缩，从而在全 5 家族全分母上实现更高交付覆盖（73.0% vs. 66.7%）与更稳定的任务完成率（5/5 vs. 4/5）**。
3. **命题判定正确 vs. 完整引用链交付**：12/30 题虽判定正确且整场读过全部金标准函数，却在单题 `evidence_spans` 中遗漏了次要登记函数（如跨文件调用目标或辅助判别函数）。这对评委可读报告的直接启示是：后续应在提示词与验证门禁中明确鼓励/检查跨文件命题同时引用调用方与关键被调方。

---

## 6. 全周期 7 轮真实大模型实证总账（累计 3,085 次已记账尝试 / 实耗 \$5.3049）

| 阶段 | 实验范围 | 已记账尝试 | 实耗 USD | 核心定位 |
|---|---|---:|---:|---|
| Stage A–C4（前期 6 轮，见 [2026-11-24 报告](multi-family-repo-recall-2026-11-24.md)） | FreeRTOS 先导 + Contiki 7 臂消融 + Study-01..04 (C 4 家族) | 2,336 | \$4.0359 | 架构演化、亚秒级隔离执行消融与历史审校 |
| **Stage C5：Study-05（本报告，v5.2 复核勘误版）** | **C + Rust 5 家族 × 4 臂（20 次运行，100% 人工复核）** | **749** *(748 响应 + 1 建连拒)* | **\$1.2690** | **C + Rust 多语言同预算诊断与基线实证** |
| **累计** | **7 轮只读可复算实证** | **3,085** | **\$5.3049** | 全程账本归档、零失败隐藏 |

---

## 7. 效度威胁与已完成的离线代码加固（历史归档只读未改）

### 7.1 仍须公开披露的方法学局限

1. **单模型、单重复（$R=1$）与样本量（$N=5$）**：Study-05 仅跑了 `deepseek-flash` 单次重复，开放发现 10/20 vs. 7/20 精确符号翻转检验 $p=0.5625$ 不具统计显著性；
2. **自由发现事实准确率未做全量双盲抽样**：254 条宿主位置校验条目仅证明源码已实读，不代表零描述偏差；
3. **自动关键词初筛的固有上限**：即便补齐全部 20 项 `forbidden_patterns` 后在 Study-05 归档矩阵上复现 80/80（其中含 12 格协议失败统一计零），该一致率只反映对该批样本的拟合程度，**不能排除新样本上的语义误判**，正式论文实验必须继续坚持人工逐条源码核对。

### 7.2 已在主干代码完成并经离线验证的 7 项工程加固

1. **[observed_opencode.py](../../experiments/freertos_pilot_20261117/observed_opencode.py)**：保持严格单主用户消息（`len(primary_users) == 1`）与事件/transcript 双端一致不变量，合法放行 OpenCode 自动压缩注入的成对合成消息；Study-05 全部 6 份含压缩标记会话中，5 份仅因单轮断言失败者全部恢复为 `stream_status="complete"`，第 6 份因另有 `session.error` 继续 fail-closed 拒收；
2. **[llm_batch.py](../../src/oskernel_agent/engines/llm_batch.py) + [read_repair.py](../../src/oskernel_agent/engines/read_repair.py) + [study_repo_recall.py](../../experiments/repo_recall_benchmark_20261123/study_repo_recall.py)**：新增零依赖上下文感知确定性 JSON 语法修复，并增加**防吞字段守卫**（遇缺失逗号后紧跟下一 `"key":` 或同行找不到闭合引号时立即放弃修复返回 `None`，经实测删除 `closure-2.json` 副本 `title`/`category` 间逗号时安全拒收，不再吞字段）；同时在 `validate_report_shape` 强制校验非空 `category` 与单行 `title`/`location`，在 `llm_batch`/`read_repair` 中修复 `json_repair` 覆盖作者 `result_read_audit` 的隐患；在 Study-05 只读 `closure-2.json` 上零额外请求恢复 33/33 条实读发现（按正式 `_merge_findings` 与原 39 条合并为 **71 条、净增 32 条**）；
3. **[repo_coverage.py](../../src/oskernel_agent/analysis/repo_coverage.py) + [study_repo_recall.py](../../experiments/repo_recall_benchmark_20261123/study_repo_recall.py)**：并列输出**探索条件闭包**与**固定全图跨文件被调查全（`full_graph_cross_file_recall` 及全分母宏/微平均）**，并列输出**逐题完整金标准引用命中（`exact_gold_cited_correct` / `cited_gold_targets`）**；
4. **[study_repo_recall.py](../../experiments/repo_recall_benchmark_20261123/study_repo_recall.py)**：第二轮自检因剩余请求 < 8 被跳过时显式写入 `blind_self_check_skipped_low_budget` 并在汇总表独立统计 `self_check_executed_families` / `self_check_accepted_families`；
5. **[request_recorder.py](../../src/oskernel_agent/engines/request_recorder.py)**：仅针对 TCP 建连拒绝 `ConnectionRefusedError`（零 HTTP 字节离端）增加最多 2 次退避重试并记录 `connect_retries`，保持全部 `HTTPError`/超时/畸形响应的 fail-closed 记账；
6. **[benchmark_catalog.py](../../experiments/repo_recall_benchmark_20261123/benchmark_catalog.py)**：修正 Contiki `heapmem` 金标准摘要（准确限定 `CHUNK_SEARCH_MAX=16` 仅作用于 `defrag_chunks` 外层起点数并补充 `heapmem_stats` 路径），并为全部 **20/20** 项开放发现目标补齐反义/否定极性守卫 `forbidden_patterns`（含 `ringbufindex` 拒绝“不是 `size-1` / 使用全部槽位”）。
