# 审计与标准评价实验脚本与实证汇总目录

本目录包含两大核心实验体系的基准清单、受控评测驱动、零费用离线复算脚本以及脱敏实证汇总包：

1. **[`standard_evaluation/`](standard_evaluation/README.md)（基于 2026 赛规标准的内核功能评价、工程亮点归属与分级缺陷检测）**：
   - [`standard_evaluation/deepseek/`](standard_evaluation/deepseek/README.md)：**百炼 `deepseek-v4.1-flash` 主实验（`v2` `joint-witness-3` 与 `v1` 基线）+ GPT/Gemini 独立事后审核流水线**（产出 [`results_v2.json`](standard_evaluation/deepseek/results_v2.json) 与 [`results.json`](standard_evaluation/deepseek/results.json)，论文级总结见 [`docs/research/kernel-evaluation-v2.md`](../docs/research/kernel-evaluation-v2.md)）。
   - [`standard_evaluation/study/`](standard_evaluation/study/README.md)：81 个 C/Rust 可执行行为对照生成器、外部 `xv6 + rCore` 参照清单（`external.json`）及静态路径消融实验。
   - [`standard_evaluation/judging/`](standard_evaluation/judging/README.md)：历史双模型直接投票面板对照实验。
2. **`s1_m1_stability_20261129/`（无标准自由发现静态缺陷审计系统 `v4.0` / `v5.0` 前瞻冻结双层基准）**：见下方清单及 [`docs/research/v50-paper-experiments-2026-12-13.md`](../docs/research/v50-paper-experiments-2026-12-13.md)。

## `s1_m1_stability_20261129/` 文件清单

| 文件 | 用途 |
|---|---|
| [catalog.py](s1_m1_stability_20261129/catalog.py) | 6 个真实 C/Rust 内核（SC7、MossOS、FreeRTOS、Contiki-NG、ChibiOS、ThreadX）路径映射与事前登记基准清单（指向 `../benchmarks/kernels/`） |
| [run_experiments.py](s1_m1_stability_20261129/run_experiments.py) | 固定池裁决稳定性、切片器回归与端到端多轮稳定性评测驱动 |
| [run_phase2_experiments.py](s1_m1_stability_20261129/run_phase2_experiments.py) | 无混淆 `.md` 指南消融、同深度配对对比、2×2 交叉控制与 SARIF/内置插件门禁评测驱动 |
| [p0_blind_audit.py](s1_m1_stability_20261129/p0_blind_audit.py) | 盲态源码评审包（HTML/CSV/JSON）生成与解盲计分工具 |
| [p0_exact_occurrence_audit.py](s1_m1_stability_20261129/p0_exact_occurrence_audit.py) | 零费用精确发生级离线重算与双匹配器敏感性审计（零重构残差） |
| [offline_reanalysis.py](s1_m1_stability_20261129/offline_reanalysis.py) | 零费用离线统计重算脚本 |
| [run_phase3_gapverify.py](s1_m1_stability_20261129/run_phase3_gapverify.py) | `GapVerify` 跨范围义务解析、三方因果回放与子系统迁移配对实测驱动 |
| [run_phase4_multiview_pilot.py](s1_m1_stability_20261129/run_phase4_multiview_pilot.py) | 仓库级多视角制图先导对比驱动（MossOS 18 文件 5,792 行） |
| [run_phase5_v3_experiments.py](s1_m1_stability_20261129/run_phase5_v3_experiments.py) | 双语多子系统论文级受控评测驱动（显式 SHA-256 版本化臂：`strong_single_agent`、`horizontal_flat_v31`、`multiview_v34`、`horizontal_flat_v4_msprt`、`multiview_v4_selective_k2`、`multiview_v4_msprt`，含 4 并发多故障 `rehearse` 释放门禁、日志保留 `--resume` 与相关聚类封缄 `build_blind`） |
| [evaluate_v4_algorithms.py](s1_m1_stability_20261129/evaluate_v4_algorithms.py) | 零 API 费用 v4.0 五大核心算法离线实证评测与确定性复现脚本（产出 `results_summary/v4_algorithmic_eval_20261208.json`） |
| [run_v4_small_scale_pilot.py](s1_m1_stability_20261129/run_v4_small_scale_pilot.py) | 阿里云百炼（`deepseek-v4.1-flash`）小规模配对因果验证与 `gate_s2_sc7_6files` 4 臂在线实证辅助脚本（汇总至 `results_summary/v4_small_scale_pilot_bailian_20261208.json`） |
| [run_paper_benchmark_v50.py](s1_m1_stability_20261129/run_paper_benchmark_v50.py) / [run_paper_benchmark_v42.py](s1_m1_stability_20261129/run_paper_benchmark_v42.py) | `v5.0` 前瞻冻结双层基准（`Dev-20` + `Fresh-Holdout-v5`）与 `v4.2` 纵向对照评测驱动（汇总至 `results_summary/v50_paper_benchmark_20261213.json`） |
| [results_summary/](s1_m1_stability_20261129/results_summary/) | 仓库内归档的核心汇总 JSON、财务总账、人工盲评包（HTML/CSV）、评委报告、`dev12` 账本、v4.0/v5.0 实证总账 |

## 零 API 费用自检

```bash
# 运行审计与 v4.0 顶刊算法全部 47 项纯标准库单测（含 7 场景多故障释放门禁演练）
PYTHONPATH=src python3 -m unittest tests/test_s1_m1_audit.py tests/test_v4_top_journal_algorithms.py -v

# 运行零费用 v4.0 算法实证基准复算
PYTHONPATH=src:experiments/s1_m1_stability_20261129 python3 experiments/s1_m1_stability_20261129/evaluate_v4_algorithms.py

# 运行正式论文实验驱动 7 场景 4 并发多故障免费演练（不写正式归档目录）
PYTHONPATH=src:experiments/s1_m1_stability_20261129 python3 experiments/s1_m1_stability_20261129/run_phase5_v3_experiments.py --out-dir /tmp/v4_release_gate rehearse

# 运行零费用离线重算验证（读取 ../benchmarks/results/s1-m1-stability-20261129/）
PYTHONPATH=src:experiments/s1_m1_stability_20261129 python3 experiments/s1_m1_stability_20261129/offline_reanalysis.py
PYTHONPATH=src:experiments/s1_m1_stability_20261129 python3 experiments/s1_m1_stability_20261129/p0_exact_occurrence_audit.py
```

完整架构说明与实证分析见 [docs/research/s1-m1-dual-self-consistency-2026-11-29.md](../docs/research/s1-m1-dual-self-consistency-2026-11-29.md)。
