# FreeRTOS 真实大模型三臂先导结果与误差分析（2026-11-23）

本记录汇总阶段 1 架构升级后，在冻结开发集 **FreeRTOS-Kernel**（8 项共享断言报告、4 真 / 4 假有限执行观测）上执行的全部真实 `deepseek-flash`（`DeepSeek-V4.1-Flash-1017`）对比运行。全部失败、超时、格式拒收与预算拒发均保留在全分母中，原始请求/响应日志与请求前账本保留在对应外部目录。

> 适用边界：FreeRTOS 为开发家族（题目在观察过开发执行后选定），本先导用于验证架构可行性与同预算行为对比，不替代留出家族（Contiki-NG）主实验与双人人工标注。

---

## 一、四轮真实运行全分母总表（累计实耗 \$0.5564）

所有运行均通过宿主唯一 `RequestBudget` 账本在每次请求前预留扣账。已知费用按 DeepSeek 峰时公开单价（input hit \$0.006/M、input miss \$0.30/M、output \$1.20/M）由原始回执计算；含 `unk > 0`（流中断 `IncompleteRead`）的轮次标明存在 1 笔未知用量请求。

| 轮次与目录 | 配置口径（三臂相同） | 臂 | 交付状态 | 请求数（拒发） | 输入 Hit / Miss | 输出（思考） | 未知用量 | 已知费用（USD） | 墙钟耗时 | 执行耗时 | 核心观察 |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `state-report-20261123-04` | thinking 默认开，MCP 20 步，max_out 8k，46 req / 2M | `author` | `failed` | 11 (0) | 350,976 / 24,544 | 13,390 (11,732) | 0 | \$0.0255 | 110.9s | 0.0s | 触发 MCP 20 步上限；req#11 思考耗尽 8,192（output=0） |
| | | `review` | `failed` | 11 (0) | 325,120 / 19,709 | 13,112 (11,318) | 0 | \$0.0236 | 113.1s | 0.0s | 同上：MCP 20 步上限 + 思考耗尽 8,192 |
| | | `state-driven` | `failed` | 8 (0) | 137,984 / 58,433 | 2,071 (492) | 1 | \$0.0208 | 174.9s | 0.0s | MCP 20 步上限；req#8 思考流中断 `IncompleteRead` |
| `state-report-20261123-05` | thinking 默认开，MCP 80 步，max_out 16k，36 req / 1.6M | `author` | `failed` | 17 (0) | 628,224 / 61,326 | 29,131 (26,154) | 0 | \$0.0571 | 323.5s | 0.0s | req#17 思考块 57.7 KB 耗尽 16,384（output=0）且超时 300s |
| | | `review` | `failed` | 17 (0) | 588,672 / 30,135 | 5,550 (3,332) | 1 | \$0.0192 | 373.0s | 0.0s | req#17 思考流中断 `IncompleteRead` 且超时 300s |
| | | `state-driven` | `failed` | 10 (0) | 289,024 / 73,336 | 20,474 (18,448) | 0 | \$0.0483 | 329.0s | 0.0s | req#10 思考块 58.5 KB 耗尽 16,384（output=0）且超时 300s |
| `state-report-20261123-06` | `thinking=disabled`，MCP 80 步，max_out 16k，36 req / 1.6M | `author` | `failed` | 19 (0) | 612,608 / 74,228 | 2,314 (0) | 1 | \$0.0287 | 511.0s | 0.0s | req#19 写报告流中断 `IncompleteRead` |
| | | `review` | `failed` | 13 (0) | 465,408 / 27,964 | 14,025 (0) | 0 | \$0.0280 | 125.3s | 0.0s | 落盘 43.6 KB 候选（raw 7/8 对，错 `queue_peek`）；`heap_lifecycle` 混入 `prvHeapInit` 被严格 ID 校验拒收 |
| | | `state-driven` | `budget_exhausted` | 29 (7) | 1,091,200 / 237,024 | 19,147 (0) | 0 | \$0.1006 | 293.3s | 0.0s | 落盘 46.2 KB 报告 + 24.6 KB Claim-First HTML；Canary 27/27（100%）；补读阶段触及 1.6M token 上限；`conditions` 附加文本致执行未命中 |
| `state-report-20261123-07` | `thinking=disabled`，MCP 80 步，max_out 16k，44 req / 2.2M | `author` | **`completed`** | 13 (0) | 413,568 / 54,507 | 12,712 (0) | 0 | \$0.0341 | 117.2s | 0.0s | 落盘 35.7 KB 报告 + 25.3 KB HTML；raw 8/8 对，但 7/8 缺完整引文/未读全（源码合格 1/8） |
| | | `review` | `failed` | 27 (0) | 1,176,704 / 37,950 | 3,563 (0) | 0 | \$0.0227 | 307.3s | 0.0s | 27 次工具调用在 300s 会话时限内尚未写出 JSON |
| | | `state-driven` | `budget_exhausted` | 44 (3) | 1,556,096 / 335,889 | 31,164 (0) | 0 | \$0.1475 | 523.5s | 5.181s | 完整跑通 `probe → reread → probe → execute(×2) → review(×2)`；补读消除全部未读范围；落盘 38.0 KB 报告 + 30.0 KB HTML；在复核阶段触及 44 req 上限 |

---

## 二、已落盘报告的逐项对比（Run 06 & Run 07，分母 = 8 题）

| 指标（全分母 8 题） | Run 07 `author`（`raw`） | Run 07 `author`（源码门禁 `src`） | Run 06 `state-driven`（`raw` → `sched`） | Run 07 `state-driven`（`raw` → `sched`） |
|---|---:|---:|---:|---:|
| 正确接受数 / 比例 | 8/8 (100.0%) | 1/8 (12.5%) | 7/8 → 0/8 | 7/8 → **1/8 (12.5%)** |
| 错误接受数 / 比例（False Acceptance） | 0/8 (0.0%) | 0/8 (0.0%) | **1/8 (12.5%) → 0/8 (0.0%)** | **1/8 (12.5%) → 0/8 (0.0%)** |
| 拒判 / 未知数（Abstained） | 0/8 (0.0%) | 7/8 (87.5%) | 0/8 → 8/8 | 0/8 → 7/8 (87.5%) |
| 未返回必要源码的题数（`required_evidence_not_returned`） | 2/8 | 2/8 | 3/8（补读因 1.6M 上限未完成） | **0/8（定向补读全部消除）** |
| Canary 标记保留 / 召回 / 对照误报 | 未启 | 未启 | 27/27 (100%) / 27/27 (100%) / 0 | 27/27 (100%) / 27/27 (100%) / 0 |
| 关键函数调用列表题正确率 | 未启 | 未启 | 7/10 (70.0%) | 7/10 (70.0%) |
| 有限隔离执行结果 | 未运行 | 未运行 | 未命中（`conditions` 附加元素） | 2 题执行：1 题 `bounded_observations`（`heap_oversize` 正确接受）、1 题 5s 超时 `execution_inconclusive`（`heap_free_null` 保守拒判） |

---

## 三、典型误差与机制案例分析

1. **高 Canary 召回与真实语义错误共存（`queue_peek`）**：
   - 在 Run 06（`review` 候选与 `state-driven`）和 Run 07（`state-driven`）共三次独立作者生成中，`deepseek-flash` 均在 `freertos-posix-queue_peek` 上预测“成立：peek 之后紧接的一次接收得到 22”（有限执行真值为 `False`，实际返回 `11`）。
   - 同时在 Run 06 与 Run 07 的报告后探针中，`state-driven` 的 Canary 召回率均为 **27/27（100%）**、对照误报为 **0**，且 `xQueuePeek` 的直接调用列表题也回答正确，但模型仍产生该语义误判，并对 `xQueueReceive` / `xQueueSemaphoreTake` / `prvCopyDataToQueue` 连续给出 3/10 调用列表错误。
   - **架构作用**：源码证据门禁检出 `queue_peek` 缺少全部目标引文（`missing_target_quotes`），将其从 `raw=true` 自动阻断为 `unknown`，避免了错误接受进入最终评委报告。

2. **状态驱动定向补读与隔离执行闭环（Run 07 `state-driven`）**：
   - 调度器实际执行序列：`retention_probe → reread → retention_probe → execute(heap_oversize) → execute(heap_free_null) → independent_review → counterexample_review`。
   - 补读后，8 项断言中 `required_evidence_not_returned` 由初始的未读缺口降为 **0/8**；`heap_oversize` 通过源码门禁后经隔离执行获得 `bounded_observations`（`returned_null=1, free_unchanged=1`）并被正确接受；`heap_free_null` 复现 FreeRTOS POSIX 5 秒取消超时，调度器诚实记为 `execution_inconclusive` 并保留为 `unknown`，未用 LLM 投票掩盖执行不确定性。
   - 生成的 29.96 KB 评委 HTML 报告显式绑定全部 8 个 `data-claim-id`，零 `READ_AUDIT_CANARY` 泄露。

3. **真实工程约束暴露（为阶段 3 定标）**：
   - **Thinking 模型输出枯竭**（Run 04/05）：多断言带原文引文的批量 JSON 写入场景下，默认开启 thinking 会把 8k–16k 输出额度全部消耗在草拟引文的 `reasoning_tokens` 上；显式设置 `thinking.type=disabled` 后单次写作恢复正常。
   - **请求数与单会话时限瓶颈**（Run 07）：`review` 27 次工具调用超 300s 时限；`state-driven` 在完整跑完补读和执行后于最后 2 轮独立复核处触及 44 请求硬上限（拒发 3 次）。后续阶段 3（留出家族 Contiki-NG 主实验与消融）应据此预先标定请求数上限与单会话时限。
