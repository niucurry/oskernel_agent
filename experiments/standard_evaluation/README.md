# 基于 2026 赛规标准的内核功能评价、亮点归属与分级缺陷实验目录

本目录存放面向 `src/oskernel_agent/evaluation/` 子系统的全部实验脚本、对照生成器、事后独立审核流水线及脱敏汇总数据（包含源码片段与平台 API 回执的大体积中间产物统一保留在 Git 忽略的 `data/output/` 下）。

## 目录结构与演进总览

| 子目录 / 文件 | 阶段定位 | 核心职责与对应报告 |
|---|---|---|
| **[`deepseek/`](deepseek/README.md)** | **主实验最终版（`v2` `joint-witness-3` + `v1` 对照）** | **百炼 `deepseek-v4.1-flash` 独立完成全部主实验并冻结锁分**（`run_v2.py`、`report_v2.py`、`results_v2.json`），涵盖 81 个可执行程序 9 臂基线/消融对比、MIT `xv6` + Rust `rCore` 外部基准、**3 轮清空缓存真实独立运行稳定性**与 Kairix / SC7 / MossOS 三份参赛内核；GPT（Codex）与 Gemini（Antigravity）仅在锁分后做独立事后审核旁注，绝不改分。详见 [`docs/research/kernel-evaluation-v2.md`](../../docs/research/kernel-evaluation-v2.md)。 |
| [`study/`](study/README.md) | 基础对照与 `v1` 消融基线（`joint-witness-2`） | 生成并编译运行 81 个 C/Rust 行为对照程序（`controls.py` + `stateful.py`，共 405 次观测）、锁定 `external.json`（`xv6` + `rCore` 26 项参照行号），并执行静态路径消融与离线台账复算（`analysis.py` → `results.json`）。详见 [`docs/research/kernel-evaluation-study.md`](../../docs/research/kernel-evaluation-study.md)。 |
| [`judging/`](judging/README.md) | 历史双模型面板对照（`kernel-panel-1`） | 早期由 Codex 与 Antigravity 直接对冻结源码证据包独立投票的历史实验脚本与脱敏汇总（`results.json`），仅留作方法学对照，不计入百炼主实验成绩。详见 [`docs/research/kernel-panel.md`](../../docs/research/kernel-panel.md)。 |
| `controls.py` / `verify.py` | 早期原型冒烟脚本 | 66 项旧版标准（`kernel-v1`）开发期的 5 个最小 C 样例冒烟与回执对账工具。 |

## 零 API 费用离线复算自检（在 `agent/` 根目录运行）

```bash
export PYTHONPATH=src
py=python3   # 若本地使用虚拟环境可设为 data/output/kernel_study/.venv/bin/python

# 1. 运行标准评价、v2 制图/数据流/Selective-K3 与事后审核全部 79 项单元测试
"$py" -m unittest \
  tests/test_contest_standard.py \
  tests/test_standard_evaluation.py \
  tests/test_kernel_evaluation.py \
  tests/test_joint_evaluation.py \
  tests/test_v2_evaluation.py \
  tests/test_kernel_judging.py -v

# 2. 拥有本地 data/output 缓存时，一键离线核验 v2 主实验冻结摘要与 HTML 报告
"$py" experiments/standard_evaluation/deepseek/run_v2.py freeze
"$py" experiments/standard_evaluation/deepseek/report_v2.py \
  --out experiments/standard_evaluation/deepseek/results_v2.json
```
