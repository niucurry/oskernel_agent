# 审计评测脚本与实证汇总目录

本目录存放面向多语言操作系统内核审计子系统（`src/oskernel_agent/audit/`）的基准清单、受控评测驱动、零费用离线复算脚本以及轻量实证汇总包。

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
| [run_phase5_v3_experiments.py](s1_m1_stability_20261129/run_phase5_v3_experiments.py) | 双语多子系统三臂受控评测驱动（`StrongSingleAgent` vs `Horizontal Flat` vs 完整 `Multi-View + GapVerify + Selective-K2`） |
| [results_summary/](s1_m1_stability_20261129/results_summary/) | 仓库内归档的核心汇总 JSON、财务总账、人工盲评包（HTML/CSV）、评委报告与 `dev12` 账本（42 个文件，约 1.92 MB） |

## 零 API 费用自检

```bash
# 运行审计子系统全部 16 项纯标准库单测（含 FreeRTOS 回归夹具）
PYTHONPATH=src python3 -m unittest tests/test_s1_m1_audit.py -v

# 运行零费用离线重算验证（读取 ../benchmarks/results/s1-m1-stability-20261129/）
PYTHONPATH=src:experiments/s1_m1_stability_20261129 python3 experiments/s1_m1_stability_20261129/offline_reanalysis.py
PYTHONPATH=src:experiments/s1_m1_stability_20261129 python3 experiments/s1_m1_stability_20261129/p0_exact_occurrence_audit.py
```

完整架构说明与实证分析见 [docs/research/s1-m1-dual-self-consistency-2026-11-29.md](../docs/research/s1-m1-dual-self-consistency-2026-11-29.md)。
