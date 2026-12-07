# 实验脚本目录

本目录保留当前主线研究——**面向操作系统内核评审的多视角关系制图、覆盖闭合与跨范围自一致审计（Phase 1–5）**的完整实验驱动、基准清单与离线复核脚本（早期 2026-10 至 2026-11 的 14 个阶段性验证脚本目录已清理，其有效结论已浓缩保存于 [docs/research/README.md](../docs/research/README.md) 与 [early-experiments-synthesis-2026-10-to-11.md](../docs/research/early-experiments-synthesis-2026-10-to-11.md)）。

## `s1_m1_stability_20261129/` 脚本清单

| 文件 | 用途 |
|---|---|
| [catalog.py](s1_m1_stability_20261129/catalog.py) | 6 个真实 C/Rust 内核（SC7、MossOS、FreeRTOS、Contiki-NG、ChibiOS、ThreadX）路径映射与事前登记基准清单（指向 `../benchmarks/kernels/`） |
| [run_experiments.py](s1_m1_stability_20261129/run_experiments.py) | Phase 1 实验驱动（Exp 1 历史 20 项切片器回归、Exp 2 30 项跨核固定池、Exp 3 端到端多轮稳定性） |
| [run_phase2_experiments.py](s1_m1_stability_20261129/run_phase2_experiments.py) | Phase 2 无混淆消融驱动（Exp 2b `.md` 指南消融、Exp 4 配对同深度与 2×2 交叉控制、Slicer v2.1 回放、Exp 5 SARIF/内置插件门禁） |
| [p0_blind_audit.py](s1_m1_stability_20261129/p0_blind_audit.py) | Phase 3 P0 盲评包生成（HTML/CSV/JSON）与解盲计分工具 |
| [p0_exact_occurrence_audit.py](s1_m1_stability_20261129/p0_exact_occurrence_audit.py) | Phase 3 P0 零费用精确发生级离线重算与双匹配器敏感性审计（零重构残差） |
| [offline_reanalysis.py](s1_m1_stability_20261129/offline_reanalysis.py) | Exp 1–3 零费用离线统计重算脚本 |
| [run_phase3_gapverify.py](s1_m1_stability_20261129/run_phase3_gapverify.py) | Phase 3 `GapVerify` + 在线 `Adaptive-K2` 实测驱动（Exp 6A、Diag7 因果回放与 Exp 6B MossOS 子系统迁移） |
| [run_phase4_multiview_pilot.py](s1_m1_stability_20261129/run_phase4_multiview_pilot.py) | Phase 4 仓库级多视角制图先导实验（Exp 7：MossOS 18 文件 5,792 行 `StrongSingleAgent` vs `Multi-View v2`） |
| [run_phase5_v3_experiments.py](s1_m1_stability_20261129/run_phase5_v3_experiments.py) | Phase 5 `Multi-View v3.1→v3.4` 小到大双语闭环三臂验证驱动（`Gate S-1/S-2` + `Large-Scale L-1` MossOS + `Large-Scale L-2` SC7 14 文件） |
| [results_summary/](s1_m1_stability_20261129/results_summary/) | 仓库内归档的 Phase 1–5 核心汇总 JSON、财务总账、人工盲评包（HTML/CSV）、评委报告与 `dev12` 账本（42 个文件，共约 1.92 MB，不含大体积内核源码与原始请求流） |

## 零 API 费用自检

```bash
# 运行 S1/M1 多视角审计子系统全部 16 项纯标准库单测（含 FreeRTOS 回归夹具）
PYTHONPATH=src python3 -m unittest tests/test_s1_m1_audit.py -v

# 运行零费用离线重算验证（读取 ../benchmarks/results/s1-m1-stability-20261129/）
PYTHONPATH=src:experiments/s1_m1_stability_20261129 python3 experiments/s1_m1_stability_20261129/offline_reanalysis.py
PYTHONPATH=src:experiments/s1_m1_stability_20261129 python3 experiments/s1_m1_stability_20261129/p0_exact_occurrence_audit.py
```

详细研究报告与全实验汇总见 [docs/research/s1-m1-dual-self-consistency-2026-11-29.md](../docs/research/s1-m1-dual-self-consistency-2026-11-29.md)。
