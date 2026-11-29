# 描述系统演进计划（C + Rust 多语言 OS 内核适配与 Study-05/06/07 实验）与新会话交接提示词（2026-11-25）

> **【2026-11-26 Study-07b 四规划器单因素控制消融已完成】**：在只读归档 `/home/niu/agent-repo-recall-20261123/study-07b-v54-planner-ablation`（`proposal_sha256=4c03d54fbc1c...`，5 家族 × 4 规划器 = 20 组，`deepseek-flash`，实耗 **\$1.4095**；前序熔断试跑 `study-07-v54-planner-ablation` 已只读留档并如实披露 **\$0.9163**）上完成 **20/20 零预算拒发交付**，全量开放目标、60 条分层抽样自由发现与 70 条复核撤回项均已源码级审计落盘：
> - 完整报告：**[study07-planner-ablation-2026-11-26.md](study07-planner-ablation-2026-11-26.md)** · 审计账本：**[study07-planner-ablation-audit-ledger-2026-11-26.json](study07-planner-ablation-audit-ledger-2026-11-26.json)**。
> - **核心实证发现**：(1) v5.4 跨文件反例发现复核共撤回 **70 条**高危误报，人工源码核对确认 **64/70（91.4%）为纯粹误报、5/70（7.1%）为夸大定性、仅 1/70（1.4%）过度撤回、0 开放目标受损**，使 `coverage_state_driven` 的抽样自由发现误报率由 Study-06 的 **24.0%** 降至 **6.7%**（支持率 **80.0%**）；(2) 单因素消融揭示真实权衡——`coverage_state_driven`（`evidence_state`）取得 **100%（96/96）实现文件触达、最高全图跨文件被调覆盖（79.9%）、30/30 命题（0 FA/0 FR）、最高发现精度（80.0% / 6.7% FP）与最低成本/耗时（\$0.3126 / 905.4s）**；`sharded_sequential` 凭借 200 行连续块打包（22,067 行 vs 9,425 行）取得更高行覆盖（88.2%）、函数覆盖（77.9%）、边共读（65.0%）与人工开放目标命中（13/20 vs 11/20），但成本高 +18.5% 且漏读 `timers.c`（29/30）；`sharded_graph_hubs_only` 因 25.1 行/槽碎片化全面垫底；(3) 同步登记了 `sc7-slab-free-page-asymmetry` 跨文件措辞勘误（`pmem_free_pages` 实际按 buddy `actual_order` 整块释放），并明确了 v5.5 最高杠杆方向（`plan_coverage_closure` 块级合并打包 range coalescing）。
>
> **【2026-11-26 Study-06 审校订正与 v5.4 单因素消融就绪更新】**：针对只读归档 `/home/niu/agent-repo-recall-20261123/study-06-v53-multilingual` 的 15 项同行审校问题，已完成统计口径拆解、51 条自由发现分层抽样源码核对与 v5.4 代码修复：
> 1. **诚实双口径统计**：拆解 **有效产物交付（`valid_delivery`）** 与 **预算零拒发合规（`strict_zero_denial`）**——`single_agent_self_check` 实际完成 **5/5 有效交付（含 4 组 R2 触顶后的 R1 有效回退）、命题 30/30（全金标准引用 23/30）、开放目标严格 8/20（含单子句 9/20）**，而 `coverage_state_driven` 为 **5/5 零拒发交付、命题 29/30（0 FA / 1 FR）、开放目标 13/20**；在共同有效交付的 4 个家族上，相对 `single_agent` 总 Token **-38.9%**，但因未命中输入与输出 Token 增加，实际 API 费用 **+59.8%**、墙钟耗时 **+66.7%**；相对 `dual_review` 总 Token **-51.0%**、费用持平（-0.1%）、耗时 **+6.3%**。
> 2. **开放发现精度与 v5.4 质量门禁**：51 条分层抽样源码核对账本持久化于 **[study06-manual-audit-ledger-2026-11-26.json](study06-manual-audit-ledger-2026-11-26.json)**（披露 `coverage_state_driven` 在未开启发现复核与撤回时存在 6/25 抽样误报及 SC7 两例误报、ChibiOS 模块—命题冲突）；v5.4 已补齐 `retracted_findings` 撤回、附带跨文件被调函数的 `finding_reviews` 反例复核、模块—命题一致性校验、已读代码重新推理双版本对质、部分已读长函数续读分块、跨文件边双端共读指标 `cross_file_edge_coread`、中性题目编号 `claim-01..06` 以及 `--suite planner_ablation` 四规划器单因素对照。完整订正报告见 **[study06-c-rust-multilingual-2026-11-25.md](study06-c-rust-multilingual-2026-11-25.md)**。
>
> 本文档取代 [action-plan-and-prompt-2026-11-23.md](action-plan-and-prompt-2026-11-23.md)，记录阶段 1–3 行动纲领与当时交接提示词。

---

## 一、截至 2026-11-25 的已验证现状（请勿重复返工）

1. **核心生产架构已完成并本地通过验证**：
   - 证据状态机与预算感知调度器：[evidence_scheduler.py](../../src/oskernel_agent/engines/evidence_scheduler.py)、[read_repair.py](../../src/oskernel_agent/engines/read_repair.py)
   - Claim-First 评委可读 HTML 绑定渲染：[html_tree.py](../../src/oskernel_agent/reports/html_tree.py)、[description_scope.py](../../src/oskernel_agent/analysis/description_scope.py)、[tree_builder.py](../../src/oskernel_agent/pipeline/tree_builder.py)
   - GCC `-E` 宏密集内核编译视图二级回退索引：[compiled_view.py](../../src/oskernel_agent/analysis/compiled_view.py)、[read_coverage.py](../../src/oskernel_agent/analysis/read_coverage.py)
   - 仓库级符号图、宿主实读查全度量与盲区优先补盲规划：[repo_coverage.py](../../src/oskernel_agent/analysis/repo_coverage.py)（已修复 C `static` 内部链接与同文件优先解析，且不误删跨文件明确调用）
2. **已完成 6 轮真实大模型实证（累计 2,336 次请求，实耗 \$4.0359，归档均在外部目录且保持只读）**：
   - 完整数据与两轮独立审校勘误见 [multi-family-repo-recall-2026-11-24.md](multi-family-repo-recall-2026-11-24.md)。
   - Study-04 经两轮独立审校严格重算后仍获归档支持的核心结论：`coverage_state_driven` **4/4 完成交付**（基线为 3/4、2/4、2/4）、相对 `single_agent` **总 token 减少 46.2%**（3.31M vs 6.15M）、**峰值上下文降低 43.3%**（49.5k vs 87.4k）、修正标签后有证据正确数领先 **+5 题**（20/24 vs 15/24）、C 作用域跨文件调用闭包 **90.1% vs 66.8%**；同时确认三组基线实际触达了 **65/70–70/70** 个 `.c` 文件，其失败源于单片长上下文二次方预算崩溃而非未打开文件。
   - 由于历史 Study-04 存在提示词行为示例、FreeRTOS 越界题、位置极性偏斜、容器曾拷入 `benchmark_catalog.py` 与旧版 HTML 缺题干/模块绑定等问题，**Study-04 仅作演进诊断记录，不作为顶刊最终主表**。
3. **4 家族 C 评测框架已加固至 v5.1 并通过 167 项定向与核心单测 + `git diff --check`**：
   - [benchmark_catalog.py](../../experiments/repo_recall_benchmark_20261123/benchmark_catalog.py)：24 题全部 100% 切片自包含可判定（真实源码 `unresolved_targets == []`）、4 家族 100% 封闭/开放分文件互斥、6 槽位逐槽精确 2 真 / 2 假（固定猜测 = 12/24）；开放初筛采用精确跨度 + 合取 `keyword_groups` + `forbidden_patterns` 极性守卫。
   - [study_repo_recall.py](../../experiments/repo_recall_benchmark_20261123/study_repo_recall.py)：已清除提示词行为示例；`_prepare_worker_impl` 仅复制最小运行时进 `bwrap`（严禁复制 `benchmark_catalog.py` 或测试文件，`WORKER_ISOLATION_OK` 已实测）；`_merge_findings` 改为跨度重叠 + 文本相似联合去重（不再误删同跨度不同有效结论）；`summarize_run`/`aggregate_metrics` 并列统计实际读源（含失败运行）与交付覆盖、拆分 FA/FR 与初稿/门禁前成绩；HTML 完整展示题干与模块—命题双向锚点。

---

## 二、当前核心短板：OS 比赛内核的 Rust 完整适配

全国大学生 OS 比赛真实参赛内核不仅有 C 实现，还有大量 **Rust 编写的内核**（例如用户指定的真实比赛作品：`https://gitlab.eduxiji.net/educg-group-48535-3229427/T202610617999569-3165`）。经离线静态扫描，本仓库已安装 `tree_sitter_rust`，但当前链路存在 **5 处明确的 Rust 适配缺口**：

| # | 文件与位置 | 当前状态 / 缺口 | 必须完成的适配目标 |
|---|---|---|---|
| **1** | [read_coverage.py](../../src/oskernel_agent/analysis/read_coverage.py#L50-L97) | 已用 `tree_sitter_rust` 解析 `function_item`，但：<br>• `is_static` 仅对 C `function_definition` 生效，Rust 私有函数（无 `visibility_modifier`）被当成全局导出符号；<br>• `symbol` 仅为裸方法名，未记录外层 `impl Type` / `impl Trait for Type`；<br>• `calls` 直接取 `call_expression.function.text`，导致 `mod::func(...)`（`scoped_identifier`）与 `self.foo()` / `obj.bar()`（`field_expression`）无法匹配索引符号，且忽略常见 `macro_invocation` | • 为 Rust 提取可见性（`is_private` / 模块私有判定，对应 C 内部链接规则，禁止跨文件错误连边到私有 `fn`）；<br>• 为 `impl` 块内方法记录限定名（如 `Type::method`）及 `trait` 信息，避免 `new`/`drop`/`fmt`/`lock`/`read`/`write`/`default`/`clone` 等高频方法名产生跨文件假边爆炸；<br>• 正确解析 `scoped_identifier`（`a::b::func` / `Type::func`）与 `self.method()`（绑定当前 `impl` 类型），并处理 `use` 导入路径而不靠裸名乱连边 |
| **2** | [repo_coverage.py](../../src/oskernel_agent/analysis/repo_coverage.py#L70-L150) | `_CODE_SUFFIXES` / `_IMPL_SUFFIXES` 已含 `.rs` 且跳过 `target/`，但连边仍按裸 `symbol` 扁平匹配，且未识别 Rust `mod.rs`/`lib.rs` 模块路径与多 crate Cargo workspace 结构 | • 连边遵守 Rust 私有可见性与同文件/同 `impl`/限定路径优先解析；<br>• 对 `new`/`fmt`/`drop`/`default`/`from`/`clone` 等跨类型高频 trait/方法名，禁止在缺乏类型或路径依据时做全仓笛卡尔积连边；<br>• 适配多 crate workspace（如 `os/src/`、`crates/*/src/`、`kernel/src/`） |
| **3** | [source_inventory.py](../../src/oskernel_agent/analysis/source_inventory.py#L22)（并排查 [symbol_db.py](../../src/oskernel_agent/parsers/symbol_db.py#L429)、[tool_handlers.py](../../src/oskernel_agent/tools/tool_handlers.py#L132)） | `source_inventory.py:22` 后缀白名单仅含 `{".c", ".h", ".cc", ".cpp", ".hpp"}`，漏掉 `.rs` | 补齐 `.rs` 支持并确认生产链路（`tree_builder`、`description_scope`、`read_audit`、`source_evidence`）对 `.rs` 文件端到端畅通 |
| **4** | [study_repo_recall.py](../../experiments/repo_recall_benchmark_20261123/study_repo_recall.py#L464)、[benchmark_catalog.py](../../experiments/repo_recall_benchmark_20261123/benchmark_catalog.py#L482) | `build_author_prompt` 硬编码 `f.endswith(".c")` 且提示词全写“`.c` 实现文件”；`collect_family_files` 硬编码 `{".c", ".h"}` | • 改为按 `_IMPL_SUFFIXES`（`.c`/`.cc`/`.cpp`/`.rs`）语言自适应；<br>• 提示词与开放发现分类同步兼容 C 与 Rust 内核常见审查关注点（如 Rust `unsafe` 块/裸指针/生命周期与 `Send`/`Sync` 健全性、`todo!()`/`unimplemented!()` 占位桩、中断/自旋锁死锁与 ABI 边界等，严禁透露具体目标行为） |
| **5** | 真实 Rust 比赛内核接入与基准扩展 | 目前基准仅有 4 个 C 内核家族，缺少真实 Rust 参赛内核样本 | 克隆/冻结用户提供的真实 Rust OS 比赛内核 `https://gitlab.eduxiji.net/educg-group-48535-3229427/T202610617999569-3165` 到 `/home/niu/agent` 之外的独立数据目录，先验证生产描述与符号图链路在其上的真实效果，并可作为第 5 家族（Rust 参赛内核）纳入多语言基准 |

---

## 三、收敛后的三阶段推进顺序

| 阶段 | 核心目标 | 验收标准（严谨但不做验证膨胀） |
|---|---|---|
| **阶段 1：Rust 全链路适配与真实比赛内核验证（免费本地）** | 1. 补齐 `read_coverage.py`、`repo_coverage.py`、`source_inventory.py` 对 Rust 可见性、`impl`/模块限定符号、作用域/方法调用解析与防假边规则；<br>2. 解除 `study_repo_recall.py` 与 `benchmark_catalog.py` 的 `.c` 硬编码；<br>3. 拉取 `T202610617999569-3165` 到仓库外目录（如 `/home/niu/agent-rust-kernel-20261125/`），分析其 crate 结构并验证 `source_functions` + `build_repo_symbol_graph` + `plan_coverage_closure` 无假边爆炸、可生成有效补盲计划；<br>4. 基于 `T202610617999569-3165` 构造第 5 个基准家族（严格满足 v5.1 全部科学不变量：切片自包含、封闭/开放 100% 分文件互斥、逐槽极性平衡、无行为剧透、容器隔离）。 | • 新增针对 Rust 私有函数、`impl` 同名方法防假边、`mod::fn` / `self.method` 跨文件解析、以及 C+Rust 混合/多语言测试；<br>• 全部相关 pytest 通过 + `git diff --check` 零错误；<br>• 对全部家族（含 Rust）完成一次免费本地 `freeze + rehearse`（`bwrap` 容器隔离校验通过，无 `benchmark_catalog.py` 渗入）。 |
| **阶段 2：Study-05 多语言同预算真实大模型主实验（启动付费 API 前必须请用户确认）** | 在加固后的 **C + Rust 多家族基准**（4 个 C 内核 + 1 个 Rust 参赛内核 = 5 家族 × 4 臂，或按用户确认的范围与模型）上跑通干净的同预算对比，产出可直接入稿 TSE/TOSEM 的主实验结果表与人工语义复核表。 | • 启动前列出精简方案、受试模型与费用上限请用户批准；<br>• 全分母保留失败/预算耗尽，并列报告“实际读源 vs 交付覆盖”、FA/FR、初稿/门禁前/终版；<br>• **全部开放发现命中与抽样自由发现均经人工逐条核对源码语义**，不把关键词自动匹配直接当最终真值。 |
| **阶段 3：跨模型稳健性、消融整合与人工评委效用评估（论文收尾）** | 1. 在至少 1–2 个异构前沿模型（及必要时 $R=3$ 重复）上复现核心对比；<br>2. 整合既有 Contiki-NG 7 臂消融（含亚秒级隔离执行）与 Study-05 C+Rust 主实验；<br>3. 输出双盲评委 HTML 评测方案与论文核心图表/Threats to Validity。 | 诚实披露全部局限、样本量与误差分类，不夸大自动指标。 |

---

## 四、科学严谨与防偏离硬约束（两轮独立复审沉淀）

1. **绝不篡改历史归档**：`/home/niu/agent-repo-recall-20261123/study-01..04` 及更早归档目录保持只读，不编写多余的历史哈希重复复算脚本。
2. **严格遵守 6 条基准科学不变量**：
   - 金标准 100% 在冻结切片内自包含可判定（不得依赖切片外文件）；
   - 封闭命题与开放发现目标 100% 严格分文件互斥（单测强校验）；
   - 题序逐槽极性平衡（无固定位置猜测优势）；
   - 提示词零目标行为示例、不冒称“文件盲”（准确表述为“提供仓库完整源码清单，但不点名目标文件或函数”）；
   - `benchmark_catalog.py`、金标准与测试文件严禁复制/挂载进入 `bwrap` 容器；
   - 自动关键词匹配仅定位为“确定性初筛代理”，论文计分必须配合人工语义核对。
3. **严格遵守 4 条统计诚实规则**：
   - 绝不将失败/预算耗尽运行计为“0 文件触达”，必须并列报告“实际读源（含失败运行）”与“完整交付覆盖”；
   - 严格拆分 FA（假题答真）与 FR（真题答假），并区分初稿（`accepted-initial.json`）与补盲门禁前成绩；
   - 合并去重仅折叠“跨度重叠且内容同义重复”，绝不误删同跨度内不同的有效结论；
   - 符号图连边不得使用过宽的整文件互斥规则误删真实跨文件调用。
4. **工程底线**：
   - 付费 API 运行前必须先向用户列出方案、模型和最高费用上限获批；
   - 不修改全局 OpenCode 配置，不放宽生产工具权限，不新增重型外部依赖，不输出密钥，不触碰 `.devin/`，未经明确要求不 `git commit` / `push`。

---

## 五、可直接复制的新会话启动提示词

```markdown
你正在接手 `/home/niu/agent`（面向 OS 比赛评委的仓库级代码描述与可核验评价系统），目标兼顾两件事：
1. 让核心描述、仓库级查全与可核验评价架构完整适配 **C + Rust 双语言真实 OS 内核**（包括真实 Rust OS 比赛参赛作品 `https://gitlab.eduxiji.net/educg-group-48535-3229427/T202610617999569-3165`）；
2. 在加固后的 **v5.1+ 多语言基准**上产出经得起顶刊（TSE/TOSEM）同行严格复查的同预算对比实验证据。

请先阅读以下三份核心文档掌握当前精确状态（不要重读大量早期历史归档）：
- `/home/niu/agent/AGENTS.md`
- `/home/niu/agent/docs/research/action-plan-and-prompt-2026-11-25.md`
- `/home/niu/agent/docs/research/multi-family-repo-recall-2026-11-24.md`

【当前最高优先级推进顺序】
1. **阶段 1（免费本地：Rust 全链路适配与真实比赛内核接入）**：
   - 修复 `src/oskernel_agent/analysis/read_coverage.py` 与 `repo_coverage.py` 的 Rust 解析与调用图缺口：提取 Rust 可见性（私有 `fn` 禁止跨文件误连）、记录 `impl Type` / `trait` 限定名并解析 `mod::fn` / `Type::method` / `self.method()`，避免 `new`/`drop`/`fmt`/`lock`/`read`/`write` 等高频方法名造成跨文件假边爆炸，同时不引入过宽规则误删真实跨文件调用；补齐 `source_inventory.py` 等处的 `.rs` 支持。
   - 解除 `experiments/repo_recall_benchmark_20261123/study_repo_recall.py` 与 `benchmark_catalog.py` 的 `.c` 硬编码，使提示词、覆盖率统计、开放发现与容器隔离同时支持 C 与 Rust 仓库。
   - 将真实 Rust OS 比赛内核 `https://gitlab.eduxiji.net/educg-group-48535-3229427/T202610617999569-3165` 克隆到 `/home/niu/agent` 之外的独立数据目录，实测符号图与补盲规划效果，并按 v5.1 全部科学不变量（切片内 100% 自包含、封闭/开放 100% 分文件互斥、逐槽极性平衡、零行为剧透、容器隔离严禁拷入 `benchmark_catalog.py`）将其构造成 Rust 内核基准家族。
   - 配套精准单元测试 + 免费本地 `freeze + rehearse` 端到端验证 + `git diff --check`。
2. **阶段 2（真实大模型 Study-05 主实验 — 需先请我确认预算）**：
   - 阶段 1 本地全绿后，列出 Study-05（C + Rust 多家族同预算对比）的精简范围、受试模型和最高费用上限请我确认，获批后再启动付费 API，并在完成后对开放发现命中做人工源码语义核对。

【硬性底线与反偏离约束】
1. 绝不改动历史归档（`study-01..04` 等），不做重复的历史复算脚手架膨胀。
2. 严格保留全分母统计，并列报告“实际读源（含失败运行）”与“完整交付覆盖”，严格区分 FA 与 FR、初稿与门禁前、自动初筛与人工语义核对，合并去重不得误删同跨度不同有效发现。
3. 保持所有改进服务于“OS 评委可读、可核验的代码描述报告（含完整命题原文与模块绑定 HTML）”。
4. 不修改全局 OpenCode 配置，不放宽生产工具权限，不新增重型外部依赖，不输出密钥，不触碰 `.devin/`，未经明确要求不 commit/push。

【工作方式】
- 每一步先用简洁清晰的中文说明：改什么、解决什么问题、验收标准是什么，然后直接执行。
- 完成后只汇报：实际改了什么、核心测试/实测数据、下一步唯一最优先的阻塞项。
```
