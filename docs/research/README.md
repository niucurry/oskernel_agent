# 研究文档与实证报告总索引

本目录汇总本项目的**两大核心研究主线**（① **基于 2026 竞赛标准的内核功能完整性评价、自研工程亮点归属与分级缺陷检测**；② **前瞻冻结双层基准下的多视角跨范围静态缺陷审计系统**）的全部论文级技术报告、形式化标准与审计账本。

---

## 一、主线 A：基于标准的内核功能评价、工程亮点归属与分级缺陷检测（2026 最新方向）

| 顺序 | 文档 | 定位 | 核心内容与关键指标 |
|---:|---|---|---|
| 1 | **[kernel-evaluation-v2.md](kernel-evaluation-v2.md)** | **v2 最终主实验总报告（`joint-witness-3`）** | 提出**多分辨率仓库入口制图 + 离散句柄 Def-Use 偏移污点检查 + 存在性动作见证 + Selective-K3 自适应三读**，严格执行“百炼 `deepseek-v4.1-flash` 独立答题锁分 + GPT/Gemini 仅做事后审核旁注”协议：<br>• **81 个可执行程序（9 臂对比）**：总准确率 **`93.8%`（76/81）**、有效判定准确率 **`100.0%`**、正例召回 **`100.0%`（31/31）**、缺陷召回 **`90.0%`（45/50，0 误放行）**、亮点归属 **3/3 自研 & 0/3 库误计**；<br>• **MIT xv6 + Rust rCore 外部真值集**：跨语言准确率 **`96.2%`（25/26，0 缺失入口）**；<br>• **3 轮清空缓存真实独立重跑稳定性**：81 程序 **Fleiss' $\kappa = 0.928$**（92.6% 三轮全一致），外部集 **$\kappa = 1.000$**（100% 全一致）；<br>• **三份参赛内核（Kairix / SC7 / MossOS）**：62 项基础功能 `no_entry` 全部清零，基础确认分别达 **49/62、59/62、55/62**，328 题全部完成双模型事后独立盲审。配套脱敏数据见 [`results_v2.json`](../../experiments/standard_evaluation/deepseek/results_v2.json)，复现说明见 [`deepseek/README.md`](../../experiments/standard_evaluation/deepseek/README.md)。 |
| 2 | [kernel-standard-2026.md](kernel-standard-2026.md) | **2026 内核十域评判标准逐项规范** | 按操作系统设计赛内核赛道十个能力域（`K01–K10`）结构化定义 62 项基础功能、19 项兼容扩展、3 项预设工程机制（共 168 个源码子要求）与 15 项运行态验收项，逐条绑定赛规页码与 POSIX / Linux / ISA 权威规范。 |
| 3 | [standard-evaluation.md](standard-evaluation.md) | 使用手册、归属口径与历史附录 | CLI 参数（`--engine v2 / coherent`、`--bailian`、`--replay`、`--ownership`、`--observations`）、第三方库“功能计入 vs 亮点排除”双口径说明，以及早期 `kernel-v1` 冒烟附录。 |
| 4 | [kernel-evaluation-study.md](kernel-evaluation-study.md) | `v1` 静态路径求解与早期消融报告 | 记录 `joint-witness-2` 阶段在 81 个对照程序上的静态分支消融（误通过从 `32/50` 降至 `4/50`）与暴露的双读过度拒判瓶颈（为 `v2` 升级提供问题基线）。 |
| 5 | [kernel-panel.md](kernel-panel.md) | 历史双模型直接投票对照归档 | 早期由 Codex 与 Antigravity 直接投票评估源码证据包的对照研究记录（仅作历史方法学参考，不计入百炼主实验成绩）。 |

---

## 二、主线 B：前瞻冻结多视角静态缺陷审计系统（`v4.0` – `v5.0`）

| 顺序 | 文档 | 定位 | 核心内容 |
|---:|---|---|---|
| 1 | **[v50-paper-experiments-2026-12-13.md](v50-paper-experiments-2026-12-13.md)** | **v5.0 前瞻冻结双层基准主报告** | `Tier-1: Dev-20` 与目标零重叠 `Tier-2: Fresh-Holdout-v5`（代码冻结后 `+3986.6s` 封存）全量 353 动态格 + 22 静态格实证结果（配套图表汇总 [`v50-charts-and-tables-summary.md`](v50-charts-and-tables-summary.md)、全阶段提示词参考 [`v50-all-stage-prompts-reference.md`](v50-all-stage-prompts-reference.md) 与总账 [`v50_paper_benchmark_20261213.json`](../../experiments/s1_m1_stability_20261129/results_summary/v50_paper_benchmark_20261213.json)）。 |
| 2 | [v4-top-journal-algorithmic-upgrades-2026-12-08.md](v4-top-journal-algorithmic-upgrades-2026-12-08.md) | v4.0 五大核心算法形式化与百炼先导实证 | 次模预算最大覆盖、Laplace/MAD 偏离度、排列不变凝聚相关聚类、3 跳薄包装展开与序贯似然比校准。 |
| 3 | [s1-m1-dual-self-consistency-2026-11-29.md](s1-m1-dual-self-consistency-2026-11-29.md) | Phase 1–5 双层多视角制图架构主报告 | `FrozenRepoIndex` + `HostCartographer` + `GapVerify` + `Selective-K2` 在 6 个真实 C/Rust 内核 6,687 次请求上的实证。 |
| 4 | [dev-proto-closure-and-host-sliced-review-2026-11-27.md](dev-proto-closure-and-host-sliced-review-2026-11-27.md) · [study08](study08-v54p-reanalysis-and-main-comparison-2026-11-26.md) · [study07](study07-planner-ablation-2026-11-26.md) · [early](early-experiments-synthesis-2026-10-to-11.md) | 专项消融与历史手工审计账本 | 宿主切片复核、五家族主对比、四规划器消融及机器可读手工审计账本（[`study07-ledger.json`](study07-planner-ablation-audit-ledger-2026-11-26.json)、[`study06-ledger.json`](study06-manual-audit-ledger-2026-11-26.json)）。 |

---

## 三、关联代码与评测目录导航

- **标准功能评价、亮点归属与事后审核子系统**：[`src/oskernel_agent/evaluation/`](../../src/oskernel_agent/evaluation/)（单测：`tests/test_*evaluation*.py`、`tests/test_contest_standard.py`、`tests/test_kernel_judging.py`；实验与汇总：[`experiments/standard_evaluation/`](../../experiments/standard_evaluation/README.md)）
- **自由发现静态缺陷审计子系统**：[`src/oskernel_agent/audit/`](../../src/oskernel_agent/audit/)（实验与汇总：[`experiments/s1_m1_stability_20261129/`](../../experiments/README.md)）
- **代码克隆与语义比对子系统**：[`src/oskernel_agent/comparison/`](../../src/oskernel_agent/comparison/)
