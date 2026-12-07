# 研究文档与实证报告总索引

本目录按研究演进顺序保留了所有高价值的定稿研究报告、手工审计账本与阶段汇总（已清理过时的会话交接提示词与重复过程草稿，并将早期 33 份探索记录提炼为一份总览文档）。

---

## 一、推荐阅读顺序与文件清单

| 顺序 | 文件 | 覆盖阶段与日期 | 核心定位与关键结论 |
|---:|---|---|---|
| 1 | [s1-m1-dual-self-consistency-2026-11-29.md](s1-m1-dual-self-consistency-2026-11-29.md) | **Phase 1–5 完整实证总报告**<br>（2026-11-29 ~ 12-02） | **核心主成果**：提出 `HostCartographer` 多视角关系制图 + `GapVerify v3.4` 跨范围义务解析与全仓缺席普查证明 + `Selective-K2` 非对称早停。6 个真实 C/Rust 内核 6,687 次有效计费请求（\$7.295）；在 MossOS 18 文件（5,792 行）与 SC7 14 文件（7,487 行）大规模三臂对比中，严格有效唯一根因分别达到满覆盖强单智能体的 **2.33×（28 vs 12）** 与 **5.13×（77 vs 15，100% 严超集）**，标准精确率 **87.7%–93.6%**，同时显著超越同验证器水平分片基线。 |
| 2 | [dev-proto-closure-and-host-sliced-review-2026-11-27.md](dev-proto-closure-and-host-sliced-review-2026-11-27.md) | **阶段 II-B 原型封版与宿主切片复核**<br>（2026-11-27） | 确立补盲调度修复封版基线（MossOS 峰值上下文 -15.9%、下游费用 -16.3%），以及 12 条开发集 + FreeRTOS 8 条跟进批次的宿主切片复核诊断，直接暴露大文件切片挤占与小写前缀宏盲区（催生 Phase 1 `Reserved-Quota Slicer v2`）。 |
| 3 | [study08-v54p-reanalysis-and-main-comparison-2026-11-26.md](study08-v54p-reanalysis-and-main-comparison-2026-11-26.md) | **阶段 II-A v5.4+ 主对比汇总**<br>（2026-11-26） | 五家族 C+Rust 新版主对比（15 组新基线 + 5 组 Study-07b 复用候选）与 2 组图策略补跑；严格区分有效交付与零拒发合规，诚实界定工作流级成本与覆盖权衡。 |
| 4 | [study07-planner-ablation-2026-11-26.md](study07-planner-ablation-2026-11-26.md) | **阶段 II-A 四规划器单因素消融**<br>（2026-11-26） | 五家族 × 4 规划器单因素控制消融（20/20 零拒发，\$1.4095）；v5.4 跨文件反例复核撤回 70 条高危发现，源码复核确认 **64/70（91.4%）** 为纯误报、将自由发现误报率从 24.0% 降至 **6.7%**。 |
| 5 | [study07-planner-ablation-audit-ledger-2026-11-26.json](study07-planner-ablation-audit-ledger-2026-11-26.json) | 阶段 II-A 审计账本（2026-11-26） | 支撑 Study-07 报告的完整机器可读源码复核与 SC7 金标准纠错账本。 |
| 6 | [study06-manual-audit-ledger-2026-11-26.json](study06-manual-audit-ledger-2026-11-26.json) | 阶段 II-A 审计账本（2026-11-26） | Study-06 固定种子（`seed=20261126`）51 条自由发现分层随机抽样源码核对账本。 |
| 7 | [early-experiments-synthesis-2026-10-to-11.md](early-experiments-synthesis-2026-10-to-11.md) | **阶段 I-A ~ II-A 早期实验总览**<br>（2026-10-08 ~ 11-26） | 浓缩早期 33 份文档的核心实证与负结果：描述机理淘汰结论、名称污染控制（18/22→0/22）、五层可核验流水线、7 模型 2,632 条 Canary 召回与语义解耦、SC7 睡眠锁隔离执行短路反例、FreeRTOS/Contiki-NG 7 臂消融及 Study-01..06 演进。 |

---

## 二、研究演进主线概览

```text
2026-10 阶段 I-A：描述机理探索与负结果
   └─ 淘汰行为图/职责预算等复杂中间表示；发现 API 名称污染与 OpenCode agent.prompt 缺陷
2026-10~11 阶段 I-B/C：五层可核验闭环 + 隔离执行 + 跨家族先导
   └─ 建立读取审计/独立复核/证据清单/断言/召回核对；证实 Canary 召回≠语义正确；Contiki-NG 7 臂消融
2026-11-24~27 阶段 II：五家族 C+Rust 仓库级查全基准（Study-05..08 + Host-Sliced Review）
   └─ 发现单会话 402 瓶颈、自由发现 24% FP→6.7% FP（跨文件反例撤回）与大文件静态切片挤占问题
2026-11-29~12-02 阶段 III（Phase 1–5）：多视角关系制图 + GapVerify v3.4 + Selective-K2
   └─ 提出 HostCartographer 双层无损发现单元、全仓缺席普查证明与非对称早停，正面大幅击败满覆盖强单智能体与水平分片
```

---

## 三、关联代码与基准资产

- **核心审计子系统代码**：[src/oskernel_agent/audit/](../../src/oskernel_agent/audit/)（配套纯标准库测试 [tests/test_s1_m1_audit.py](../../tests/test_s1_m1_audit.py)）
- **最新 Phase 1–5 实验与离线复算脚本**：[experiments/s1_m1_stability_20261129/](../../experiments/s1_m1_stability_20261129/)（说明见 [experiments/README.md](../../experiments/README.md)）
- **仓库内 Phase 1–5 汇总与人工盲评包（1.92 MB）**：[experiments/s1_m1_stability_20261129/results_summary/](../../experiments/s1_m1_stability_20261129/results_summary/)（外部 6 个冻结内核源码树与全量阶段产物位于工作区同级 `../benchmarks/`）
