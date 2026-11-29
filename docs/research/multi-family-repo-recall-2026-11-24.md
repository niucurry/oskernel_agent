# 多家族真实 OS 内核仓库级代码查全与可核验审计实验报告（2026-11-24；2026-11-25 复审勘误版 v5.1）

> 本文档汇总 `/home/niu/agent` 系统架构升级及跨 **4 个独立真实 OS 内核家族**（ChibiOS/RT、Contiki-NG、全国大学生 OS 比赛真实参赛内核 SC7、FreeRTOS-Kernel Core）的同预算实证研究结果，并整合前期 FreeRTOS 先导与 Contiki-NG 7 臂消融证据。所有实验均保留全分母（包含失败、超时、拒判与预算耗尽），历史归档目录（`study-01..04`）保持只读未改。
>
> **【2026-11-25 两轮独立复审勘误说明】**：经两轮逐行核对冻结源码、请求日志（`egress/requests.jsonl.gz`）与逐题回执，我们公开记录并修正了 Study-04 归档结果与基准实现中的全部已知缺陷，并在 v5.1 代码中逐一修复：
> 1. **实际文件触达 vs 交付报告覆盖分离**：此前主表将预算耗尽未交付的运行按 0 文件触达计入，误写成“`.c` 文件触达领先 +25 pp”。直接核对 16 次运行的全部模型请求日志（含预算耗尽运行）证实：**基线实际上几乎读遍了全部 `.c` 文件**（`single_agent` **65/70 = 92.9%**、`self_check` **70/70 = 100.0%**、`dual_review` **69/70 = 98.6%**、`coverage_state_driven` **70/70 = 100.0%**）；基线失败的真实根因是**单片长上下文膨胀（87k–104k tokens）引发 2.18M–2.32M token 预算耗尽而无法交付报告**，而非未打开文件；
> 2. **FreeRTOS 越界金标准与位置极性偏斜**：Study-04 `freertos-queue-mutex-timeout-disinherit` 依赖切片外 `tasks.c:6792-6825` 且错标为 `true`（修正后候选方法有证据正确数 `20/24`、`FA=1, FR=0`，单智能体 `15/24`、`FA=1, FR=1`）；Study-04 四家族题序存在位置偏斜（固定猜测可得 20/24 裸标签）；Study-04 FreeRTOS 的封闭命题与开放目标共用 `stream_buffer.c`。v5.1 已将 FreeRTOS 越界题替换为切片自包含的 `freertos-queue-peek-wakes-receivers`（`queue.c`），将流缓冲区封闭题替换为 `freertos-croutine-prio-rejects-overflow`（`croutine.c`）实现 **4 家族 100% 严格分文件互斥**，并重排全 6 槽位至精确 **2 真 / 2 假**（固定猜测 = `12/24`）；
> 3. **开放发现提示词与自动评分器局限**：Study-04 首轮提示词含具体目标行为示例，且给模型提供完整 `.c` 清单（因此是**目标文件/符号不点名但带行为类别示例**的评测，而非“文件盲”或“零剧透”）。此外，原 `±5` 行放宽与宽松关键词曾造成 4 例自动错分（ChibiOS `chrfcu.c:78-93` 2 例、Contiki `ringbufindex.c:57-74` 1 例、`dual_review` `heapmem.c:284-320` 仅写搜索步数未写延迟合并 1 例），以及英文极性词未带否定导致正反表述同得分的问题。v5.1 已删除全部行为示例、取消 `±5` 放宽、改为严格合取 `keyword_groups` + `forbidden_patterns` 极性守卫；但仍明确声明**自动关键词匹配仅作确定性初筛代理，正式论文结论须配套人工逐条语义复核**；
> 4. **FA/FR 拆分与初稿/门禁前分阶段**：修正主表脚本原将 ChibiOS `single_agent` 的 `FR=1` 误记为 `FA=1`、以及将终版门禁前（原 `24/24`）误称为初稿（实测 `accepted-initial.json` 为修正后 `22/24` / 原 `23/24`）的统计错误；
> 5. **跨度+内容去重避免误删有效发现**：此前按纯跨度去重会误删同一函数内两条不同的有效发现（如 ChibiOS `chmtx.c:415-435` 的“逆序解锁”与“递归计数归零才解锁”）；v5.1 改为**跨度重叠（Jaccard $\ge 0.5$）且文本相似（全文 2-gram $\ge 0.22$ 或标题 $\ge 0.45$）** 才折叠，既折叠同义重复又完整保留同跨度不同结论（213 条位置校验条目 → 196 条内容去重条目 / 184 个独立跨度簇），并明确注明其为位置实读校验数而非人工核验无误的真缺陷数（如 `heap_2.c` 排序方向误述为降序）；
> 6. **C 链接作用域调用图修复**：仅按 C `static` 内部链接与同文件优先解析即可消除 FreeRTOS 全部 20 条跨 `heap_1..5.c` 假边（`19/19` vs `12/18`），已移除此前过宽的整文件互斥过滤（该规则会误删共享 `#ifdef` 同名函数但同时可链接调用 `main -> helper` 的真实跨文件边）；
> 7. **容器隔离与 HTML 完整性修复**：历史 Study-04 中 `benchmark_catalog.py` 曾随整个实验目录被只读复制到 `bwrap` 实现目录（尽管 MCP `read_file` 限制在 `/inputs/repo` 且请求日志无任何读取尝试），且实验版 HTML 未展示命题原文与模块绑定；v5.1 已通过 `_prepare_worker_impl` 彻底禁止 `benchmark_catalog.py` 与测试文件进入容器，并在 HTML 中完整展示 24 条题干与模块—命题锚点绑定；
> 8. **全周期请求总数修正**：修正 FreeRTOS 先导 4 轮请求为 `30+44+61+84 = 219`（原误记 185），6 轮合计 **2,336** 次（原误记 2,302）。

---

## 1. 核心科学命题与架构贡献

在仓库级 OS 内核代码审查与评委报告生成任务中，单一长上下文智能体（`single_agent`）面临一个根本性的**上下文膨胀—交付崩溃两难（Context-Bloat vs. Delivery-Collapse Trade-off）**：
1. **早停漏读**：在 6k–12k LOC 的真实多文件内核中，若单智能体仅按关键词局部检索，会遗漏未提及文件中的缺陷与跨文件被调函数；
2. **单片上下文二次方崩溃**：即便单智能体努力打开几乎全部 `.c` 实现文件（Study-04 中三组基线实际触达了 **65/70–70/70** 个 `.c` 文件），在单一会话内持续累积源码会使单请求 prompt 膨胀至 **87k–104k tokens**，总 token 消耗按轮次二次方飙升至 **2.18M–2.32M tokens**，导致 12 次基线运行中有 **5 次触发硬预算耗尽无法交付报告**（SC7 三基线全败、FreeRTOS 自检与双盲复核全败）；即使侥幸交付，长上下文注意力稀释仍引发已读函数的语义误判（ChibiOS `single_agent` 在完整读过 `chMtxLockS` 后仍出现 `FR=1`）与隐藏契约漏报。

为此，本系统提出并实现了 **宿主审计分片增量查全闭合与验证保留调度架构（Host-Audited Sharded Delta Coverage Closure with Verification Reserve，`coverage_state_driven`）**：

```mermaid
flowchart LR
    A["Phase 1: 受控上下文初扫<br/>(聚焦核心命题与入口模块, 峰值 <45k)"] --> B["宿主读取审计与 C 链接作用域符号图<br/>(MCP read_audit + repo_coverage)"]
    B --> C{"预算与验证保留守卫<br/>(remaining_req >= 16 且存在盲区?)"}
    C -- "是 (最多 2 轮)" --> D["盲区优先增量补盲计划<br/>(Tier1 引用补全 -> Tier2 未触达跨文件被调<br/>-> Tier3 未覆盖 .c 文件 -> Tier4/5 深化)"]
    D --> E["干净上下文分片补盲会话<br/>(_compact_draft + 并行批量 read_file<br/>+ 跨度与文本联合去重合并)"]
    E --> B
    C -- "否 (保留验证额度)" --> F["主机原样源码回填与全函数核验<br/>(check_source_span, 100% 反伪造)"]
    F --> G["独立对抗反例复核 + 定向修订<br/>(counterexample review -> targeted revision)"]
    G --> H["Claim-First 评委可核验 HTML<br/>(完整命题原文 + 模块绑定锚点 + 主机实测查全)"]
```

核心工程实现位于：
- 仓库级 C 作用域符号图（尊重 `static` 内部链接与同文件优先解析，不误删跨文件明确调用）、宿主查全度量与盲区优先补盲规划：[read_coverage.py](../../src/oskernel_agent/analysis/read_coverage.py)、[repo_coverage.py](../../src/oskernel_agent/analysis/repo_coverage.py)
- 主机原样回填与容错防伪引文核验（含注释省略、子片段、省略号分段、`±2` 行对齐与 160 行函数级回填）：[source_evidence.py](../../src/oskernel_agent/analysis/source_evidence.py)
- 状态驱动证据调度器与定向修订闭环：[evidence_scheduler.py](../../src/oskernel_agent/engines/evidence_scheduler.py)、[read_repair.py](../../src/oskernel_agent/engines/read_repair.py)
- GCC `-E` 宏密集内核编译视图二级回退索引：[compiled_view.py](../../src/oskernel_agent/analysis/compiled_view.py)
- Claim-First 评委可读 HTML 绑定与宿主实测查全渲染：[html_tree.py](../../src/oskernel_agent/reports/html_tree.py)、[description_scope.py](../../src/oskernel_agent/analysis/description_scope.py)、[tree_builder.py](../../src/oskernel_agent/pipeline/tree_builder.py)
- 4 家族 v5.1 加固基准与同预算评测框架（切片自包含金标准、4 家族严格分文件互斥、逐槽 2T/2F 平衡、零行为示例提示词、严格容器最小文件隔离、失败运行实际读源统计、跨度+文本去重、完整题干与模块绑定 HTML）：[benchmark_catalog.py](../../experiments/repo_recall_benchmark_20261123/benchmark_catalog.py)、[study_repo_recall.py](../../experiments/repo_recall_benchmark_20261123/study_repo_recall.py)

---

## 2. 4 家族评测基准设计与 v5.1 审校加固

基准覆盖 **4 个完全独立的真实 OS 内核代码库**（合计 **193 个源码文件、70 个 `.c` 实现文件、32,211 行 `.c` 代码、834 个索引函数**）。在 v5.1 实现中，`bwrap` 隔离容器仅挂载最小运行时（`src/`、`study_repo_recall.py`、`gateway.py`、`observed_opencode.py`）与公开任务 JSON，**`benchmark_catalog.py`、`gold/*.json` 与全部测试文件严格保留在宿主机侧，绝不复制或挂载进容器**：

| OS 内核家族 | 源码范围 | 文件数 (`.c` 实现) | 实现代码行 (LOC) | 索引函数数 | 开放发现目标 | 命题核验 (真/假) |
|---|---|---:|---:|---:|---:|---:|
| **ChibiOS/RT** | `os/rt/` | 43 (17) | 6,430 | 263 | 4 | 6 (3T / 3F) |
| **Contiki-NG Core** | `os/sys/` + 10 核心 `os/lib/` | 60 (23) | 4,071 | 155 | 4 | 6 (3T / 3F) |
| **SC7 OS 比赛内核** | `kernel/` 核心 + `include/kernel/` | 58 (19) | 11,725 | 243 | 4 | 6 (3T / 3F) |
| **FreeRTOS-Kernel Core** | `list/queue/timers/event_groups/stream_buffer/croutine.c` + `MemMang/heap_{1..5}.c` + `include/` | 32 (11) | 9,985 | 173 | 4 | 6 (3T / 3F) |
| **合计** | **4 个独立真实内核家族** | **193 (70)** | **32,211** | **834** | **16** | **24 (12T / 12F)** |

两类任务（**严格区分历史 Study-04 与加固后 v5.1 的口径差异**）：
1. **目标文件/符号不点名的开放式发现（16 项 `OPEN_DISCOVERY_TARGETS`，每家族 4 项）**：向所有受试方法提供仓库全部 `.c` 文件清单（与真实代码审查场景一致），但**不点名任何目标文件或目标函数**。
   - *Study-04 历史局限*：首轮提示词列举了部分具体目标行为描述；FreeRTOS 开放目标与封闭命题共用 `stream_buffer.c`；原评分器采用 `±5` 行放宽与单关键词 `any`。
   - *v5.1 加固修复*：彻底删除提示词中全部目标行为举例；4 家族开放目标与封闭命题 100% 严格分文件互斥（含单元测试强制校验）；自动初筛器改为**精确行段重叠 + 多概念组全合取 `keyword_groups` + `forbidden_patterns` 极性守卫**（并明确要求正式结论配合人工语义核对）。
2. **不点名函数/文件的子系统级命题核验（24 项 `BENCHMARK_ITEMS`，每家族 3 真 / 3 假）**：
   - *Study-04 历史局限*：FreeRTOS 第 4 题依赖切片外 `tasks.c` 且标签错误；4 家族题序存在固定位置极性规律（固定猜测裸标签可得 20/24）。
   - *v5.1 加固修复*：全部 24 题 100% 切片内自包含可判定（FreeRTOS 替换为 `queue.c` `xQueuePeek` 与 `croutine.c` `xCoRoutineCreate`），且 6 个槽位逐槽精确平衡为 **2 真 / 2 假**（固定猜测恒为 12/24 = 50.0%）。

---

## 3. Study-04 历史主实验结果（只读严格复审重算版）

- **归档实验目录（只读未改）**：`/home/niu/agent-repo-recall-20261123/study-04`
- **冻结提案 SHA-256**：`e815c764c33d96b6d368e2f5d4432203b427a31e9a215338a97991415164c7f4`
- **受试模型与统一硬预算**：`deepseek-flash`（`DeepSeek-V4.1-Flash-1017`，`thinking=disabled`），所有 4 组方法共享相同硬上限：`max_requests=60`、`max_total_tokens=2,400,000`、`max_prompt_tokens=114,688`（OpenCode `compaction=auto`）、`reservation_prompt_tokens=131,072`、`max_completion_tokens=12,288`、`session_seconds=360`、`wall_seconds=840`。
- **账本完整性**：全部 16 次运行共 **647 次真实模型请求**，`unknown_usage_requests = 0`、`bound_violation = 0`，实际已知总费用 **\$1.1285**。

### 3.1 四方法全分母总表（跨 4 个 OS 内核家族，v5.1 只读复审口径，分母 = 24 命题 / 16 目标 / 70 `.c` 文件）

| 评价维度（全分母诚实统计，复审修正后） | `single_agent` | `single_agent_self_check` | `dual_review` | **`coverage_state_driven` (本文)** | 相对最佳基线对比 |
|---|---:|---:|---:|---:|---|
| **完成并交付报告的家族数** | 3/4 (SC7 耗尽) | 2/4 (SC7/FreeRTOS 耗尽) | 2/4 (SC7/FreeRTOS 耗尽) | **4/4 (100.0%)** | **唯一完成全部 4 大内核** |
| **实际读到 `.c` 文件数（含预算耗尽，请求日志实测 / 70）[^read]** | 65/70 (92.9%) | **70/70 (100.0%)** | 69/70 (98.6%) | **70/70 (100.0%)** | **基线也读了 93%–100%，并非懒于读文件** |
| **成功交付报告覆盖的 `.c` 文件数（仅计完整交付 / 70）** | 51/70 (72.9%) | 40/70 (57.1%) | 40/70 (57.1%) | **70/70 (100.0%)** | **完整交付覆盖率 +27.1 pp** |
| **开放发现自动+人工复核命中（Study-04 带提示词，/16）[^guide]** | 8/16 (50.0%) | 5/16 (31.3%) *(原 7)* | 4/16 (25.0%) *(原 5)* | **14/16 (87.5%)** *(原 15)* | **+37.5 pp (1.75× vs 单智能体)** |
| **宿主位置校验条目 / 文本去重 / 独立跨度簇 (未实读)[^vf]** | 61 / 61 / 60 (2) | 67 / 66 / 64 (1) | 46 / 46 / 45 (1) | **213 / 196 / 184 (0)** | **3.21× 去重实读条目，0% 未读虚构** |
| **命题实证正确数（修正标签，/24）[^gold]** | 15/24 (62.5%) *(原 16)* | 12/24 (50.0%) | 11/24 (45.8%) | **20/24 (83.3%)** *(原 21)* | **+20.8 pp（+5 题实证领先）** |
| **命题最终正确 / FA / FR / 弃权（修正标签）** | 16/24 / **FA=1, FR=1** / 0 | 12/24 / FA=0, FR=0 / 0 | 11/24 / FA=0, FR=0 / 1 | **20/24 / FA=1, FR=0 / 3** | 已答精确率 **95.2%** vs 88.9% |
| **初稿 → 门禁前正确数（修正 / 原标签）** | 16→16 *(17→17)* | 12→12 | 11→11 | **22→23** *(原 23→24)* | 补盲第 2 轮实测修正 ChibiOS 误判 |
| **跨文件调用闭包（C `static` 作用域重算，已完成均值）** | 66.8% *(原 65.8%)* | 60.0% | 62.4% | **90.1%** *(FreeRTOS 19/19)* | **+23.3 pp (1.35×)** |
| **单请求峰值上下文均值（最大值）** | 87,399 (96,603) | 92,157 (104,543) | 91,514 (104,409) | **49,549 (59,129)** | **-43.3% 峰值上下文** |
| **4 家族累计总 Token 消耗** | 6,149,375 | 7,256,381 | 7,144,355 | **3,309,691** | **-46.2% vs 单智能体 / -54.4% vs 自检** |
| **累计真实 API 费用 (USD)** | \$0.1719 (3/4) | \$0.3697 (2/4) | \$0.2767 (2/4) | **\$0.3103 (4/4 全部完成)** | **低于自检基线且完成度翻倍** |

[^read]: 从全部 16 次运行的 `egress/requests.jsonl.gz` 工具返回消息与宿主 `read_audit` 合并提取。预算耗尽的 5 次运行实际触达 `.c` 数为：SC7 `single_agent` 14/19、`self_check` 19/19、`dual_review` 18/19；FreeRTOS `self_check` 11/11、`dual_review` 11/11。这证明基线失败源于单片长上下文预算崩溃，而非未读取文件。
[^guide]: Study-04 首轮提示词含行为类别举例（并非零行为提示）；按 v5.1 严格合取+极性守卫评分器重算并人工复核后，剔除全部 4 例假阳性（ChibiOS `chrfcu.c:78-93` 2 例、Contiki `ringbufindex.c:57-74` 1 例、`dual_review` `heapmem.c:284-320` 仅写搜索步数未写延迟合并 1 例）。
[^vf]: 213 为宿主位置校验条目数；按 v5.1 跨度+文本联合去重保留 196 条（保留 `chmtx.c:415-435` 两条不同有效结论，折叠 17 条同义重复）；按纯跨度聚类为 184 簇。三者均仅保证“引用源码行确已实读”，不保证全部自由描述零事实误差（如 `heap_2.c:243-260` 将升序插入误写为降序）。
[^gold]: 仅按题面纠正 FreeRTOS `freertos-queue-mutex-timeout-disinherit`（原标 `true` → `false`，因 `tasks.c:6792-6825` 取 `max(base, highest_waiter)` 且要求 `uxMutexesHeld == 1`）；双方均答 `true`，各减 1 正确、各增 1 FA，实证领先幅度仍为 +5 题（20/24 vs 15/24）。

### 3.2 分家族逐一对比（v5.1 复审修正口径）

| 家族 (LOC / 函数) | 方法 | 状态 | 实际读源 / 交付 `.c` | 命题正确 (实证 / FA / FR) | 复核开放发现 (校验/去重/未读) | 跨文件闭包(C作用域) | 峰值上下文 | 总 Token | 已知费用 |
|---|---|---|---|---:|---:|---:|---:|---:|---:|
| **ChibiOS/RT** | `single_agent` | completed | 17/17 / 17/17 | 5/6 (5 / 0 / **FR=1**) | 2/4 (12 / 12 / 0) | 42.3% (33/78) | 94,028 | 1,814,809 | \$0.0472 |
| (6,430 LOC / 263 fn) | `single_agent_self_check` | completed | 17/17 / 17/17 | 6/6 (6 / 0 / 0) | **3/4** (46 / 45 / 0) | 37.3% (28/75) | 98,046 | 1,706,003 | \$0.0967 |
| | `dual_review` | completed | 17/17 / 17/17 | 5/6 (5 / 0 / 0) | **3/4** (25 / 25 / 0) | 42.1% (32/76) | 96,758 | 1,902,057 | \$0.0647 |
| | **`coverage_state_driven`** | **completed** | 17/17 / 17/17 | **6/6 (6 / 0 / 0)**[^chi] | 2/4 (**53 / 49 / 0**) | **70.3%** (52/74) | **45,375** | **680,950** | \$0.0683 |
| **Contiki-NG** | `single_agent` | completed | 23/23 / 23/23 | 6/6 (6 / 0 / 0) | 3/4 (32 / 32 / 1) | 91.3% (21/23) | 63,357 | 670,804 | \$0.0329 |
| (4,071 LOC / 155 fn) | `single_agent_self_check` | completed | 23/23 / 23/23 | 6/6 (6 / 0 / 0) | 2/4 (21 / 21 / 1) | 82.6% (19/23) | 62,408 | 1,052,334 | \$0.0605 |
| | `dual_review` | completed | 23/23 / 23/23 | 6/6 (6 / 0 / 0) | 1/4 (21 / 21 / 1) | 82.6% (19/23) | 61,942 | 683,818 | \$0.0407 |
| | **`coverage_state_driven`** | **completed** | 23/23 / 23/23 | **6/6 (6 / 0 / 0)** | **4/4 (37 / 35 / 0)** | **100.0%** (23/23) | **50,548** | 681,206 | \$0.0707 |
| **SC7 OSComp** | `single_agent` | `budget_exhausted` | 14/19 / 0/19 | 0/6 | 0/4 | — | 96,603 | 2,312,810 | \$0.0458 |
| (11,725 LOC / 243 fn) | `single_agent_self_check` | `budget_exhausted` | 19/19 / 0/19 | 0/6 | 0/4 | — | 103,629 | 2,180,525 | \$0.0963 |
| | `dual_review` | `budget_exhausted` | 18/19 / 0/19 | 0/6 | 0/4 | — | 104,409 | 2,264,633 | \$0.0713 |
| | **`coverage_state_driven`** | **completed** | **19/19 / 19/19** | **3/6 (3 / 0 / 0)**[^sc7] | **4/4 (73 / 62 / 0)** | **90.0%** (63/70) | **43,143** | **901,090** | \$0.0944 |
| **FreeRTOS Core** | `single_agent` | completed | 11/11 / 11/11 | 5/6 (4 / **FA=1** / 0, 1 ungrd) | 3/4 (17 / 17 / 1) | 66.7% (12/18) | 95,607 | 1,350,952 | \$0.0459 |
| (9,985 LOC / 173 fn) | `single_agent_self_check` | `budget_exhausted` | 11/11 / 0/11 | 0/6 | 0/4 | — | 104,543 | 2,317,519 | \$0.1162 |
| | `dual_review` | `budget_exhausted` | 11/11 / 0/11 | 0/6 | 0/4 | — | 102,946 | 2,293,847 | \$0.1000 |
| | **`coverage_state_driven`** | **completed** | **11/11 / 11/11** | **5/6 (5 / FA=1 / 0)** | **4/4 (50 / 50 / 0)** | **100.0%** (19/19) | **59,129** | **1,046,445** | \$0.0768 |

[^chi]: ChibiOS 上 `coverage_state_driven` 初稿 `accepted-initial.json` 与第 1 轮补盲在 `chibios-mtx-pi-transitive` 上均答 `false`（初稿 5/6），经第 2 轮分片补盲（`closure-2.json`）深入读取 `chMtxLockS` 与队列原语后自主修正为 `true`（终稿 6/6）。
[^sc7]: SC7 上 `coverage_state_driven` 初稿与门禁前 6 项命题均为 **6/6 正确且 100% grounded**，3 条弃权源于反例复核员的否定命题极性倒置（详见第 5 节）。

> **3 个共同完成家族（ChibiOS + Contiki-NG + FreeRTOS）的头对头对比（复审修正后）**：剔除 `single_agent` 在 SC7 上的预算崩溃，仅在这 3 个 `single_agent` 顺利完成的内核上，`coverage_state_driven` vs `single_agent` 为：
> - 复核开放发现查全（带提示词）：**10/12 (83.3%) vs 8/12 (66.7%)**（+16.7 pp；ChibiOS 2/4 vs 2/4、Contiki-NG 4/4 vs 3/4、FreeRTOS 4/4 vs 3/4）；
> - 宿主实读去重条目数：**134（原始 140，独立跨度 125，0 未读） vs 61（原始 61，独立跨度 60，2 未读）**（2.20×）；
> - 修正标签命题实证正确数：**17/18 (94.4%, FA=1, FR=0) vs 15/18 (83.3%, 总正确 16/18, FA=1, FR=1, 1 ungrounded)**；
> - C 作用域跨文件调用闭包：**90.1% vs 66.8%**（+23.3 pp；三内核分别为 70.3% vs 42.3%、100.0% vs 91.3%、100.0% vs 66.7%）；
> - 总 Token 消耗：**2,408,601 vs 3,836,565**（**-37.2% tokens**）；
> - 平均峰值上下文：**51,684 vs 84,331**（**-38.7% peak context**）。

### 3.3 跨家族配对描述性统计（修正 FreeRTOS 标签后 `analyze_study` 重算，2,000 次家族级 Bootstrap，$N=4$）

- **`coverage_state_driven` vs `single_agent`（主对比）**：`matched_budget_comparison_valid = true`，`correct_fraction` 差值 **+16.7 pp**（95% 描述区间 `[0.0, +37.5 pp]`），`incorrect_fraction` 差值 **-4.2 pp**（`[-12.5 pp, 0.0]`；`FA` 差值 `0.0 pp`，`FR` 差值 `-4.2 pp`），`coverage` 差值 **+12.5 pp**（`[0.0, +37.5 pp]`）；
- **`coverage_state_driven` vs `single_agent_self_check`**：`correct_fraction` 差值 **+33.3 pp**（`[0.0, +66.7 pp]`），`incorrect_fraction` 差值 **+4.2 pp**（`[0.0, +12.5 pp]`）；
- **`coverage_state_driven` vs `dual_review`**：`correct_fraction` 差值 **+37.5 pp**（`[+8.3 pp, +66.7 pp]`，95% 区间完全高于 0），`incorrect_fraction` 差值 **+4.2 pp**（`[0.0, +12.5 pp]`）。

---

## 4. 全周期 6 轮真实大模型实证演化总账（累计 2,336 请求 / 实耗 \$4.0359）

全部历史运行均归档于外部目录（FreeRTOS 先导 4 轮已转发请求为 `30 + 44 + 61 + 84 = 219`，修正原表少记 34 次的统计错误）：

| 阶段 / 目录 | 实验范围与受试臂 | 真实请求 | 实耗 USD | 核心发现与推动的架构演进 |
|---|---|---:|---:|---|
| **Stage A**: FreeRTOS 先导 (`state-report-20261123-{04..07}`) | 开发集 8 断言 × 3 臂（4 轮：30+44+61+84） | **219** *(原误记 185)* | \$0.5564 | 暴露思考模式输出枯竭（改 `thinking=disabled`）；首次观测到 **Canary 27/27 (100%) 与语义误判 `queue_peek` 共存**；状态驱动补读消除 `3/8 → 0/8` 未读缺口 |
| **Stage B**: Contiki-NG 7 臂消融 (`ablation-study-01`) | 留出家族 8 断言 × 7 臂（含 4 核心消融） | 131 | \$0.3072 | **亚秒级隔离执行（<0.1s）拦截 7/11 (63.6%) 作者原始错误**（0% FA，省 40.9%–45.5% token）；跨家族复现 Canary 19/19 (100%) 却在 4 条假命题全误判的负向发现；定位注释省略致引文误拒 |
| **Stage C-1**: `study-01`（含剧透诊断） | 4 家族 × 4 臂（16 运行） | 369 | \$0.4993 | `coverage_state_driven` 平均函数查全 **1.85×**、跨文件闭包 **2.47×**；同时暴露命题含函数名剧透使单智能体可 grep 投机，催生不点名符号基准 |
| **Stage C-2**: `study-02`（65k 上限诊断） | 4 家族 × 4 臂（16 运行） | 334 | \$0.4722 | 65,536 预算上限导致 15/16 单片读仓触发 `bound_violation`；Contiki-NG 完成的 `single_agent` 读完 100% 文件仍漏 2/4 隐藏目标，实证单片长上下文注意力稀释 |
| **Stage C-3**: `study-03`（3 轮分片补盲） | 4 家族 × 4 臂（16 运行） | 636 | \$1.0723 | 验证分片干净上下文将峰值上下文压降 **31%**（57.1k vs 82.2k）；定位第 3 轮补盲饿死复核、40 行回填上限误杀与工具文件挤占未读盲区 3 项缺陷 |
| **Stage C-4**: `study-04`（4 家族实验，复审重算） | 4 家族 × 4 臂（16 运行） | 647 | \$1.1285 | **4/4 全部交付**（vs 3/4、2/4、2/4）、**-43.3% 峰值上下文**、**-46.2% 总 token**、**C 作用域跨文件闭包 90.1%**、复核开放发现 **14/16**、修正标签实证正确 **20/24 (FA=1, FR=0)**；两轮复审同时定位并推动修复了 v5.1 全部基准/隔离/评分/渲染缺陷 |
| **合计** | **6 轮完整真实实证** | **2,336** *(原误记 2,302)* | **\$4.0359** | 全程账本可审计、零失败删除、归档只读可复算 |

---

## 5. 误差分类与典型案例（Error Taxonomy & Qualitative Insights）

1. **单片长上下文崩溃与注意力稀释（基线全读文件却仍失败的真实根因）**：
   - 请求日志实测表明，`single_agent_self_check` 在 SC7 实际读到了 **19/19** 个 `.c`、在 FreeRTOS 读到了 **11/11** 个 `.c`（四家族合计 **70/70**），`dual_review` 也读到了 **69/70** 个 `.c`，`single_agent` 读到了 **65/70** 个 `.c`。它们并不是“没读文件”，而是因为单片会话不断重传膨胀至 **96k–104k tokens** 的历史上下文，在 2.4M token 预算耗尽前未能写出最终报告。
   - 即使在完成的 ChibiOS 上，`single_agent` 上下文膨胀至 94.0k tokens 后仍在完整读过的 `chMtxLockS` 上发生真题答假（**FR=1**），而 `coverage_state_driven` 在 45.4k 峰值上下文下经第 2 轮补盲（`closure-2.json`）自主修正初稿误判达到 6/6 全对，且省去 **62.5%** token。

2. **切片边界缺失导致的共同误判（FreeRTOS `FA=1`）**：
   - Study-04 FreeRTOS 切片未包含 `tasks.c`，模型仅在 `queue.c:1847-1856` 看到 `vTaskPriorityDisinheritAfterTimeout(pxQueue->u.xSemaphore.xMutexHolder, uxHighestWaitingPriority)`，据此推断“持锁者优先级降到其余等待者的最高优先级”并给出 `true`，而真实 `tasks.c:6792-6825` 实际取 `max(uxBasePriority, uxHighestPriorityWaitingTask)` 且仅在 `uxMutexesHeld == 1` 时回退。v5.1 已替换为 100% 切片内自包含的 `freertos-queue-peek-wakes-receivers`。

3. **真实 OS 比赛内核高危缺陷发现案例（SC7，11,725 LOC）**：
   - 三组单片基线在 SC7 全部耗尽 2.18M–2.31M token 失败，而 `coverage_state_driven` 仅用 43.1k 峰值上下文与 901k token 完成交付并 4/4 命中全部开放目标（62 条内容去重实读条目，0 未读虚构）：`kernel/socket.c:70-85`（`&addr` 指针误传）、`kernel/loop.c:71-108`（全零读/丢弃写桩）、`kernel/namespace.c:80-88`（锁外 TOCTOU）、`kernel/thread.c:44-59`（无锁 `free_thread`）。

4. **开放发现条目的事实精确度与自动评分局限**：
   - 宿主 `check_source_span` 只能证明模型完整读过所引源码行，不能保证自然语言描述零偏差（如 `heap_2.c:243-260` 正确指出不合并碎片，却将升序插入误写为降序）。
   - 同样，确定性关键词组（即便加上合取与极性守卫）本质上仍是**初筛代理**而非完整语义判定器；正式论文实验对开放发现的最终计分必须结合独立人工语义核验。

5. **反例复核员的否定命题极性倒置（SC7 3 项弃权）**：
   - `study-04/observed/sc7_oscomp/coverage_state_driven/run/worker/reviews/review-counterexample.json` 显示，复核员在 SC7 全部 3 条 `false` 命题的理由中明确认同作者判断正确，却将 `verdict="contradicted"` 误解为“命题原文为假”。Fail-Closed 门禁将其转为良性弃权；[claim_review.py](../../src/oskernel_agent/engines/claim_review.py) 与 [study_repo_recall.py](../../experiments/repo_recall_benchmark_20261123/study_repo_recall.py) 均已加固极性规范。

6. **Canary 保留探针的负向实证结论（两家族一致复现）**：
   - 在 FreeRTOS（27/27 = 100%）与 Contiki-NG（19/19 = 100%）中，Canary 召回率与语义正确性均显著解耦，证实 Canary 仅宜作低成本上下文留存诊断，不能替代源码实读审计与对抗/执行核验。

---

## 6. 威胁分析（Threats to Validity）与投稿前必做清单

- **Study-04 的历史效度威胁（均已在 v5.1 修复，故 Study-04 仅作架构演进与诊断记录，不作顶刊最终主表）**：
  1. **提示词行为示例与文件重叠**：Study-04 提示词含部分具体行为示例且 FreeRTOS 封闭/开放共用 `stream_buffer.c`；v5.1 已全部清除并保证 4 家族 100% 分文件互斥；
  2. **题序偏斜、单题越界与容器文件拷贝范围**：Study-04 存在位置极性规律（20/24 固定猜测）、1 道 FreeRTOS 越界题，且历史启动器曾将 `benchmark_catalog.py` 随实验目录只读拷入容器（虽受限于 MCP `read_file` 路径白名单且无读取记录）；v5.1 已全部修复并通过单测锁定；
  3. **实验版 HTML 完整性**：Study-04 交付 HTML 缺题干原文与模块绑定；v5.1 已补齐完整题干与模块—命题双向锚点；
- **正式投稿前收尾清单**：
  1. **Rust OS 比赛内核全链路适配**：补齐 `read_coverage.py` / `repo_coverage.py` / `source_inventory.py` 与评测框架对 Rust 可见性、`impl`/模块限定调用解析与 `.rs` 文件的支持，并接入真实 Rust 比赛内核（如 `https://gitlab.eduxiji.net/educg-group-48535-3229427/T202610617999569-3165`），将基准从纯 C 升级为 **C + Rust 多语言 OS 内核基准**（详见 [action-plan-and-prompt-2026-11-25.md](action-plan-and-prompt-2026-11-25.md)）；
  2. 基于加固后的 **v5.1+（C + Rust）基准**执行全新 **Study-05**（先零费用完成 `freeze + rehearse`，再运行真模型）并对全部开放发现命中做人工语义复核；
  3. 在至少 1–2 个异构模型家族与 $R=3$ 重复上复现主实验以验证跨模型稳健性与方差；
  4. 组织 2 位 OS 内核评审背景标注员对 Claim-First HTML 报告与自由发现抽样做双盲事实准确率与评委效用评估（报告 Cohen's $\kappa$）。
