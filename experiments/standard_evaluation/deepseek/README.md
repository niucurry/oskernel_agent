# 百炼 DeepSeek V4.1 主实验与独立事后审核（v2 升级版 & v1 历史基线）

[v2 实验总览 HTML](../../../data/output/kernel_deepseek_v2/index.html) · [v2 完整研究报告](../../../docs/research/kernel-evaluation-v2.md) · [v2 冻结主实验成绩](../../../data/output/kernel_deepseek_v2/primary-v2-results.json) · [v2 审核意见统计](../../../data/output/kernel_deepseek_v2/audit-v2-results.json) · [v2 脱敏综合 JSON](results_v2.json) · [v1 历史总览 HTML](../../../data/output/kernel_deepseek/index.html) · [分工与计数规则](protocol.md)

本目录包含百炼平台 `deepseek-v4.1-flash` 主实验与 GPT / Gemini 独立事后审核的完整实现与复现入口：

1. **主实验模型（唯一计分来源）**：统一使用阿里云百炼平台 `deepseek-v4.1-flash`。`v2`（`joint-witness-3`）在 `v1`（`joint-witness-2`）基础上升级了多分辨率仓库入口制图、离散句柄 Def-Use 偏移完整性、存在性动作见证验证与 Selective-K3 自适应三读裁决：
   - **81 个可执行对照程序**：总准确率从 `32.1%` 提升至 **`93.8%`（76/81）**，有效判定准确率 **`100.0%`**，正常程序召回率 **`100.0%`（31/31）**，缺陷检出召回率从 `10.0%` 提升至 **`90.0%`（45/50，0 误放行）**，亮点自研归属 **3/3**、第三方误计 **0/3**。
   - **MIT xv6 + Rust rCore 外部真值集（26 项）**：跨语言准确率从 `65.4%`（17/26）提升至 **`96.2%`（25/26，有效判定准确率 100%，0 缺失入口）**。
   - **3 轮清空缓存真实独立重跑稳定性**：81 程序三轮完全一致率 **`92.6%`（Fleiss' $\kappa = 0.928$）**，外部真值集三轮完全一致率 **`100.0%`（$\kappa = 1.000$）**。
   - **三份真实参赛内核（Kairix / SC7 / MossOS）**：62 项基础功能的静态入口漏检（`no_entry`）全部降至 **`0` 项**，基础功能确认数分别提升至 **49/62、59/62、55/62**。
2. **独立事后审核模型（只写旁注、绝不改分）**：GPT（Codex CLI `gpt-6-astra`）与 Gemini（Antigravity CLI `gemini-4-neon-medium`）在主实验冻结后独立审阅全部 328 道有原始答卷的题目，输出 `agree / challenge / unclear` 及引用行。任何审核意见均单独存盘，绝不修改 `primary-v2-results.json`。

---

## 一、离线校验与生成 v2 完整对比报告

在 `agent/` 目录下执行（全程离线，不发起任何网络请求）：

```bash
export PYTHONPATH=src
py=data/output/kernel_study/.venv/bin/python

# 1. 校验全部百炼 API 回执、冻结主实验汇总与跨轮稳定性统计
"$py" experiments/standard_evaluation/deepseek/run_v2.py freeze

# 2. 离线生成 v2 可视化网页总览（含 9 臂消融对比、外部集对比、3 轮稳定性与事后审核批注）
"$py" experiments/standard_evaluation/deepseek/report_v2.py \
  --out experiments/standard_evaluation/deepseek/results_v2.json
```

---

## 二、在线复现或增量运行 v2 实验（需百炼与审核 CLI 凭证）

```bash
export PYTHONPATH=src
py=data/output/kernel_study/.venv/bin/python

# 运行 81 个可执行程序（含静态基线、裸调 LLM、消融与 3 轮独立运行）
"$py" experiments/standard_evaluation/deepseek/run_v2.py programs --online --workers 6

# 运行外部 xv6 + rCore 基准（含基线、消融与 3 轮独立运行）
"$py" experiments/standard_evaluation/deepseek/run_v2.py external --online --workers 6

# 运行三份参赛内核并冻结主实验成绩
"$py" experiments/standard_evaluation/deepseek/run_v2.py kernels --online --workers 6
"$py" experiments/standard_evaluation/deepseek/run_v2.py freeze

# 运行独立事后审核并生成 HTML 报告
"$py" experiments/standard_evaluation/deepseek/run_v2.py audit --online --workers 3
"$py" experiments/standard_evaluation/deepseek/report_v2.py
```

---

## 三、历史 v1 基线离线重放（完整保留作前后对照）

```bash
export PYTHONPATH=src
py=data/output/kernel_study/.venv/bin/python
"$py" experiments/standard_evaluation/deepseek/run.py freeze
"$py" experiments/standard_evaluation/deepseek/run.py report \
  --out experiments/standard_evaluation/deepseek/results.json
```
