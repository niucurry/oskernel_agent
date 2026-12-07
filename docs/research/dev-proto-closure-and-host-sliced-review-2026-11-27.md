# 开发原型封版与宿主切片复核实验记录（2026-11-27）

> **归档与口径声明**：全部冻结归档目录在实验与复核阶段均保持只读未改、原 SHA-256 哈希与冻结成绩不变（仓库整理时已清理 3.9 GB 的历史 Study-07b/dev-proto 原始运行归档，保留了两条宿主切片回归夹具于 `benchmarks/fixtures/`）。本文严格区分：
> 1. **已封版开发基线**：补盲精简增量输出 + 连续范围合并 + 阶段请求预算上限 + 搜索命中与实读分离调度修正；
> 2. **固定 12 条归档发现宿主切片批量复核诊断**（开发标签均为运行前对照冻结源码核定，非多人双盲专家裁决）；
> 3. **开放发现复核分支结果状态接入与零费用回放**；
> 4. **未纳入开发诊断集的 FreeRTOS 8 条归档发现跟进小批次验证**（独立可选分支定型，明确不替换默认工具复核）；
> 5. **下一阶段研究重点**。

---

## 一、补盲阶段精简增量、请求上限与调度修复原型（已封版基线）

本轮基于 `study-07b-v54-planner-ablation`（`proposal_sha256=4c03d54fbc1c286ec5fae7492a15974885b84b786bfb473e9d3342ef7cb9e835`）冻结初稿，仅复用初始草稿与初始读源回执重跑下游（补盲 + 复核 + 定向修订），验证文件簇合并、delta 精简输出、阶段请求上限与「搜索定位等同已读」调度修正（相关代码位于 `src/oskernel_agent/analysis/repo_coverage.py`、`src/oskernel_agent/engines/read_repair.py`、`experiments/freertos_pilot_20261117/gateway.py` 与 `experiments/repo_recall_benchmark_20261123/study_repo_recall.py`）。

| 目录（外部归档） | 提案 SHA-256 | 范围 | 命题正确 *(纠错口径)* | 自动开放语义命中 | 下游费用 *(含初稿合算)* | 请求数 *(含初稿/上限)* | 核心发现与局限 |
|---|---|---|---:|---:|---:|---:|---|
| `dev-proto-closure-20261127` | `3b52fd794a36c6c26008fc89662c8d8cf684902f72020527344bd5dd995d27f4` | `contiki_ng` + `mossos_rust`（无阶段上限） | `12/12` | `2/8` *(Contiki 1/4, MossOS 1/4)* | \$0.10606 *(+16.7% vs Study-07b 下游 \$0.09088)* | Contiki 24 *(+13=37/60)*；MossOS 54 *(+9=63>60)* | 补盲 JSON 字符虽紧凑，但计费输出 Token 仅降约 13.2%（19,728 vs 22,736），总下游费用反增；已撤回『下游耗时对比完整耗时降 39.1%』错配比较。 |
| `dev-proto-closure-capped-20261127` | `775fe0514e2ac300f4fb98dd43e66a6b47df08a3e2f78b5d908acf3f4657e807` | `mossos_rust`（加每轮 `max_requests=9`, `reserve=2`） | `6/6` | **`0/4`** *(开放目标读取 2/4)* | \$0.05104 *(vs \$0.05248)* | 下游 32 *(+9=41/60)*；三轮实际 5/4/4，`wrapup_injected=0`, `hard_blocked=0` | 上限机制通过单测但在本次运行未触发；暴露『仅通过 search 命中 1–2 行的文件被计为已探索，导致被逐出第 2 轮补盲队列』。 |
| **`dev-proto-closure-searchfix-20261127`（已封版基线）** | `224fb94673f92715197d41e94a95f8ac46814a2ba3794ae82238df1275e7ca1b` | `mossos_rust`（修复仅 search 文件仍作盲区，减除已实读区间） | **`6/6`** | **`1/4`** *(开放目标读取 3/4；函数 86.2% / 行 83.47%)* | **\$0.04392** *(-16.3% vs \$0.05248)*；**合算 \$0.05955** *(-12.6% vs \$0.06810)* | 下游 32 *(+9=41/60)*；三轮实际 5/4/4，`wrapup_injected=0`, `hard_blocked=0` | 全流程峰值上下文从 41,964 降至 **35,276 (-15.9%)**（仅下游峰值 31,240, -25.6%）。 |

**归因边界与诚实披露（摘自历史复核文件 `analysis-searchfix-review-20261127/review.json`，原始大体积归档已清理）**：
- 该开发样本上两项主评分与 Study-07b 持平（命题 6/6、自动开放命中 1/4），下游与合算费用下降，但**未证明整体开放发现精度持平**（被工具复核错误放行的 `timer.rs` 两条发现属模型误判，另 `Socket::nonblocking` 仅见 `.unwrap()` 不足以证明后端错误可达、`File::read` 标题与 `read.is_ok()` 矛盾）。
- 本次实测未触发 `wrapup_injected`、`hard_blocked` 或 `search_only_or_sparse_files` 降级分支（均为 0），节省是对整版运行轨迹的观测，不能因果归因于单个未触发守卫。
- **工程封版决定**：冻结当前补盲调度、delta 输出与预算约束版本，不再继续微调补盲策略。

---

## 二、固定 12 条归档发现的宿主切片批量复核诊断（`host_sliced_review.py`）

为在不修改原工具复核和冻结归档的前提下验证「宿主静态提取封装函数 + 调用方/被调方/同文件同伴/宏与仓外依赖提示 + 无工具批量复核」对降低开放发现误报放行的效果，从 5 个家族冻结归档抽取 **12 条多语言样本**（8 C + 4 Rust，5 `supported` / 5 `contradicted` / 2 `insufficient`），于运行前对照冻结源码逐条核定开发标签（[adjudication_ledger.json](../../experiments/s1_m1_stability_20261129/results_summary/dev12_adjudication_ledger.json)）。

- 冻结目录：`dev-proto-host-sliced-review-20261127`（`proposal_sha256=fdc65ffaff6302fafa672ca5d1208c78d36d72b0fd164495a427dd3ed91029dd`，`implementation_sha256=c7ce6310313f9ea79870e2643c9ef957dc2a6a6e4aa449e982139935a4a9261d`）
- 执行条件：`deepseek-flash`（`thinking: disabled`），4 个批次（每批 3 条），无工具调用；严格记录 `evidence_source="host_supplied_source_slices"` 与 `tool_read_audit=null`，引用通过独立 `check_host_slice_span` 校验（29/29 有效，0 报错、0 降级）。
- 运行账本：共 **5 次请求**（含 `batch-04` 因 `rf-10` 行格式校验未过触发的 1 次格式重试），`22.6s`，峰值上下文 `11,621` tokens，总计 `46,441` tokens（`11,776` hit + `32,243` miss + `2,422` out），实付 **\$0.01265**。

| 评估维度 | 原工具复核 *(归档复用)* | 宿主切片批量复核 | 变化与解释边界 |
|---|---:|---:|---|
| 精确一致 | `7/12` (58.3%) | **`9/12` (75.0%)** | `+2`（增量全部来自 `rf-11`, `rf-12` 正确识别仓外依赖证据不足） |
| 误报放行（`contradicted -> supported`） | `3/5` (`rf-08,09,10`) | **`1/5` (`rf-08`)** | `-2`（`rf-09`, `rf-10` 降为 `insufficient`，阻止错误背书，但未形成显式反驳） |
| 误报显式反驳（`contradicted -> contradicted`） | `2/5` (`rf-06,07`) | `2/5` (`rf-06,07`) | `0`（显式反例推理能力未见显著提升；`rf-08` 仍误把读存活节点指针字段当解引用已释放页） |
| 成立发现保留（`supported -> supported`） | `5/5` | **`5/5`** | `0` 误杀、`0` 弃判（注：`rf-03` 为不释放内存实现契约，非新确认漏洞） |
| 证据不足保留（`insufficient -> insufficient`） | `0/2` | **`2/2`** | `rf-11`（缺 `PORT_SETUP_CONTEXT`）、`rf-12`（缺 `axnet`）均准确定位仓外依赖 |
| 可判定项弃判率 | `0/10` | `2/10` (`rf-09,10`) | 均落在原会误放行的误报项，未伤及成立发现 |

> **费用与泛化口径**：涉及的 5 个家族原工具复核整场会话共 71 次请求、\$0.07780、峰值 20.2k–39.0k tokens，因其同时审查 6 项封闭命题与最多 8 条发现，**只作背景参考，不可折算成『节省约 84%』**。另 `rf-09` 所给切片含 `read.is_ok()` 但不含 `set_status_flags`，模型未抓住标题『失败仍可能记录访问』与 `read.is_ok()` 的直接矛盾而判 `insufficient`。

---

## 三、开放发现复核分支接入与零费用回放验证（`finding_review_branch.py`）

将宿主切片复核作为**独立可选分支入口**实现于 `experiments/repo_recall_benchmark_20261123/finding_review_branch.py`（配套单测 `test_finding_review_branch.py`），不修改已封版 `study_repo_recall.py`，直接运转旧主程序不会自动启用该分支：

- **交付报告四态落地**：
  - `supported`：留存并标记 `verification_evidence_source="host_supplied_source_slices"`，计入 `supported_findings_count`；
  - `contradicted`：移出 `findings`，保留反驳理由与核验引用至 `retracted_findings_by_review` 并在 HTML 渲染可折叠反驳区块；
  - `insufficient`：保留为『待核实』，**明确不计入 `supported_findings_count`**；
  - `not_reviewed`：原样保留为未复核。
- **命题与工具回执隔离**：强断言合并前后 `claims`、`decisions`、`merged_author_audit` 与 `merged_all_audit` 的 SHA-256 完全不变。
- **零费用回放验证**（`dev-proto-branch-replay-20261127`，`0` 新请求 / `\$0.00`）：复用 12 条观测回答叠加至全部 5 个源归档单元并按 `by_evidence_source` 分源计数（支持 / 待核实 / 移出 / 未复核）：
  - `dev-proto-closure-searchfix-20261127:mossos_rust`：`6/1/1/36` → **`3/4/1/36`**（3 条降级出支持清单）
  - `study-07b:chibios/coverage_state_driven`：`3/0/5/42` → **`2/1/5/42`**
  - `study-07b:contiki_ng/coverage_state_driven`：`5/2/1/22` → `5/2/1/22`
  - `study-07b:freertos/coverage_state_driven`：`1/0/2/9` → `1/0/2/9`
  - `study-07b:sc7_oscomp/coverage_state_driven`：`5/0/3/39` → `5/0/3/39`

---

## 四、未纳入开发诊断集的 FreeRTOS 归档发现小批次跟进实测

- 冻结目录：`dev-proto-branch-holdout-freertos-20261127`（`proposal_sha256=1c795ca2d918b8c86bfe227ba3bff12996ccd7a3bd99e0e52c556af92bd3ac93`，`implementation_sha256=e8a9901de3b50121f27cda0c29294d7454745f6f2609b5e45fb2856325161855`）。
- **源单元与重叠边界**：复用 `study-07b:freertos/sharded_sequential` 的全部 24 条复核前发现、初稿/补盲回执及 6 项封闭命题；经 `prepare_findings_for_review(..., max_items=8)` 选出的 8 条高风险发现（`hf-01`..`hf-08`，位于 `queue.c`、`heap_4.c`、`croutine.c`）与 12 条开发集零条目/主定位文件重合，但来自同一 FreeRTOS 快照且切片中 `queue.c` 存在 44 行公共头/辅助函数重合，因此定性为**未纳入开发诊断集的归档发现小批次跟进验证**，不承担跨仓库泛化证明。
- **执行账本**：`deepseek-flash`（`thinking: disabled`），3 批次 **3 次请求**（0 重试、0 拒绝），`12.3s`，峰值 `15,198` tokens，累计 `41,408` tokens（`768` hit + `39,428` miss + `1,212` out），实付 **\$0.013287**；16/16 引用核验通过，合并交付（留存 22 项：`supported=3, insufficient=3, not_reviewed=16`；移出 2 项）且 `claims`/`decisions`/`read_audit` 哈希全不变。

| 口径 | 原工具复核 *(全 8 项)* | 宿主切片复核 *(全 8 项)* | 原工具复核 *(剔除 `hf-05` 后 7 项)* | 宿主切片复核 *(剔除 `hf-05` 后 7 项)* |
|---|---:|---:|---:|---:|
| 精确一致 | **`7/8` (87.5%)** | `4/8` (50.0%) | **`6/7` (85.7%)** | `3/7` (42.9%) |
| 误报放行（`contradicted -> supported`） | `1/5` (`hf-08`) | `1/5` (`hf-01`) | `1/5` (`hf-08`) | `1/5` (`hf-01`) |
| 误报显式反驳（`contradicted -> contradicted`） | **`4/5` (80.0%)** | `2/5` (`hf-02,03`) | **`4/5` (80.0%)** | `2/5` (`hf-02,03`) |
| 误报转 `insufficient` | `0/5` | `2/5` (`hf-07,08`) | `0/5` | `2/5` (`hf-07,08`) |
| 成立发现保留（`supported -> supported`） | `3/3` | `2/3` (`hf-05,06`) | `2/2` | `1/2` (`hf-06`) |
| 成立发现降为 `insufficient` / 误杀 | `0/3` / `0/3` | `1/3` (`hf-04`) / `0/3` | `0/2` / `0/2` | `1/2` (`hf-04`) / `0/2` |

> **关键退化归因与 `hf-05` 敏感性边界**：
> 1. **大文件静态切片挤占退化**：在 `queue.c`（3,300+ 行）上，宿主切片按同文件共享标识符纳入了大量 `queue.c:303-637` 通用创建/重置代码，占满 360 行上限，挤掉了跨文件被调实现（`croutine.c`、`tasks.c`）、同文件远端配对函数（`prvUnlockQueue`/`xQueueReceive`）以及小写前缀错误码宏（`include/projdefs.h:61-62` 中 `errQUEUE_FULL == errQUEUE_EMPTY == 0`），导致原可反驳的 `hf-01` 重新误放行，同时 `hf-04`、`hf-07`、`hf-08` 因缺上下文退回 `insufficient`。
> 2. **`hf-05` 证据边界单列**：`queue.c:3060-3088` 确实无锁访问注册表，但原发现声称『可能取得悬空名称指针』超出 `include/queue.h:1559-1562`（要求长期有效字符串存储，注销只清字段不释放）所支持的范围，因此上表同时给出剔除 `hf-05` 后的 7 项敏感性对照。

---

## 五、本阶段定型决定与后续研究方向

1. **宿主切片复核定位**：正式冻结为**可选轻量防误背书分支**（`finding_review_branch.py` + `host_sliced_review.py`），**不替换默认工具复核**，停止围绕复核题继续微调提示词或魔改静态切片器。
2. **下一步研究重点**：转向核心召回与识别瓶颈——先对 Study-07b 中 **8 个已完整读到目标函数却在自动开放语义评分中漏报的目标**做零费用离线逐项归因，区分评分器关键词漏判、报告条目筛选截断与模型语义漏判三类原因，再设计最小改进。
