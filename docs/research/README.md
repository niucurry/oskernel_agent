# 研究文档与实证报告索引

本目录收录当前多视角跨范围自一致审计系统的完整架构与实证报告，以及配套的专项分析与手工审计账本。

---

## 一、核心文档清单

| 顺序 | 文件 | 定位 | 核心内容 |
|---:|---|---|---|
| 1 | [v4-top-journal-algorithmic-upgrades-2026-12-08.md](v4-top-journal-algorithmic-upgrades-2026-12-08.md) | **v4.0 核心算法形式化、零成本基准与百炼小规模在线实证报告** | 汇总面向顶刊标准的五大核心算法升级（完整见证单调次模预算最大覆盖 `0.405` 近似下界、去一法 Laplace/MAD 同级偏离度、严格全输出排列不变约束符号图确定性凝聚相关聚类与 $O(n^3)$ Hungarian 匹配、Cargo 版本校验 + `#[extern_trait]` 3 跳同 crate 薄包装展开 + 两阶段容器 Def-Use 普查、先验加权序贯似然比与三口径有限样本校准，以及 `comparison/` 先阈值单调保序对齐 DP 与 `PYTHONHASHSEED` 确定性 SimHash 防错配）、多轮 Codex（`gpt-6.2-astra`）对抗审查与释放门禁闭环，以及阿里云百炼 `deepseek-v4.1-flash` 小规模在线配对与 4 臂端到端实证；47/47 纯标准库测试通过，历史账本逐字节一致。 |
| 2 | [s1-m1-dual-self-consistency-2026-11-29.md](s1-m1-dual-self-consistency-2026-11-29.md) | **系统架构与 Phase 1–5 主实证报告** | 完整阐述 `FrozenRepoIndex` + `HostCartographer` 双层多视角制图 + `GapVerify` 跨范围义务解析与全仓普查证明 + `Selective-K2` 非对称早停裁决架构；汇总 6 个真实 C/Rust 内核 6,687 次有效计费请求实证结果（MossOS 18 文件与 SC7 14 文件三臂正面对比分别达到满覆盖强单智能体的 **2.33×** 与 **5.13×** 严格有效唯一根因，标准精确率 **87.7%–93.6%**）。 |
| 3 | [dev-proto-closure-and-host-sliced-review-2026-11-27.md](dev-proto-closure-and-host-sliced-review-2026-11-27.md) | 专项分析：宿主切片复核分支 | 评估无工具宿主静态切片批量复核在 12 条多语言样本与 FreeRTOS 8 条大文件队列样本上的防误报效果与切片挤占边界。 |
| 4 | [study08-v54p-reanalysis-and-main-comparison-2026-11-26.md](study08-v54p-reanalysis-and-main-comparison-2026-11-26.md) | 专项分析：五家族仓库级主对比 | 五家族 C+Rust 工作流对比（有效交付与零拒发双口径）及成本与覆盖权衡分析。 |
| 5 | [study07-planner-ablation-2026-11-26.md](study07-planner-ablation-2026-11-26.md) | 专项分析：四规划器单因素消融 | 五家族 × 4 规划器单因素控制消融与 70 条跨文件反例撤回的源码精度审计（64/70 = 91.4% 确认误报）。 |
| 6 | [study07-planner-ablation-audit-ledger-2026-11-26.json](study07-planner-ablation-audit-ledger-2026-11-26.json) | 手工审计账本 | 支撑 Study-07 报告的机器可读逐条源码核对账本。 |
| 7 | [study06-manual-audit-ledger-2026-11-26.json](study06-manual-audit-ledger-2026-11-26.json) | 手工审计账本 | 固定随机种子（`seed=20261126`）51 条自由发现分层抽样源码核对账本。 |
| 8 | [early-experiments-synthesis-2026-10-to-11.md](early-experiments-synthesis-2026-10-to-11.md) | 历史参考归档 | 早期机制探索负结果、五层可核验描述闭环、Canary 召回分析及隔离执行先导的浓缩档案。 |

---

## 二、关联代码与实证产物

- **核心审计子系统代码**：[src/oskernel_agent/audit/](../../src/oskernel_agent/audit/)（配套纯标准库测试 [tests/test_s1_m1_audit.py](../../tests/test_s1_m1_audit.py) 与 [tests/test_v4_top_journal_algorithms.py](../../tests/test_v4_top_journal_algorithms.py)）
- **代码比对算法升级代码**：[src/oskernel_agent/comparison/segment/alignment.py](../../src/oskernel_agent/comparison/segment/alignment.py)、[verify.py](../../src/oskernel_agent/comparison/segment/verify.py) 与 [src/oskernel_agent/comparison/simhash/](../../src/oskernel_agent/comparison/simhash/)
- **评测驱动与离线复算脚本**：[experiments/s1_m1_stability_20261129/](../../experiments/s1_m1_stability_20261129/)（含零成本 v4.0 评测脚本 [evaluate_v4_algorithms.py](../../experiments/s1_m1_stability_20261129/evaluate_v4_algorithms.py) 与百炼小规模在线实证驱动 [run_v4_small_scale_pilot.py](../../experiments/s1_m1_stability_20261129/run_v4_small_scale_pilot.py)，说明见 [experiments/README.md](../../experiments/README.md)）
- **仓库内实证汇总与人工盲评包**：[experiments/s1_m1_stability_20261129/results_summary/](../../experiments/s1_m1_stability_20261129/results_summary/)（含 [v4_algorithmic_eval_20261208.json](../../experiments/s1_m1_stability_20261129/results_summary/v4_algorithmic_eval_20261208.json) 与 [v4_small_scale_pilot_bailian_20261208.json](../../experiments/s1_m1_stability_20261129/results_summary/v4_small_scale_pilot_bailian_20261208.json)；外部 6 个冻结内核源码树与完整阶段结果位于工作区同级 `../benchmarks/`）
