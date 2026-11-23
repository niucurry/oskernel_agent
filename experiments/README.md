# 实验脚本与验证结果归档

本目录汇总围绕 OS 代码描述系统与可核验评价闭环开展的核心实验脚本、配置清单与验证结果摘要（已排除私有凭据、虚拟环境、大体积运行缓存及过时/偏离主线的元复算脚本）：

## 一、核心机制验收与离线探针

- `description_research/`：描述系统前期机理实验与生产基线诊断（接口注册取证、职责预算、名称先验污染控制、RepoDoc 提取器核对、代数解释预检、生产基线探测、真实 OpenCode/MCP 运行时诊断、系统提示传递对照）。
- `read_audit_validation_20261011/`：第一步源码读取记录、自动补读与 Canary 访问审计验证产物（参见 [read-audit-2026-10-11.md](../docs/research/read-audit-2026-10-11.md)）。
- `claim_review_validation_20261012/`：第二步关键结论独立复核与有限修订验证产物（参见 [claim-review-2026-10-12.md](../docs/research/claim-review-2026-10-12.md)）。
- `evidence_plan_validation_20261013/`：评价项必要证据清单与漏读自动补齐对照实验产物（参见 [evidence-plan-2026-10-13.md](../docs/research/evidence-plan-2026-10-13.md)）。
- `assertions_validation_20261013/`：按评价项生成带范围事实断言、来源核对与注入错误计数修订实验产物（参见 [evaluation-assertions-2026-10-13.md](../docs/research/evaluation-assertions-2026-10-13.md)）。
- `recall_probe_20261029/`：报告后源码上下文保留与多模型无工具召回探针实验脚本、各运行评测结果及汇总分析（参见 [recall-paired-2026-11-19.md](../docs/research/recall-paired-2026-11-19.md)、[recall-length-2026-11-20.md](../docs/research/recall-length-2026-11-20.md)）。
- `recall_integration_20261101/`：生产 SUBSYS/VERDICT 报告后保留与召回核对集成验收配置与脚本（参见 [recall-check-2026-11-01.md](../docs/research/recall-check-2026-11-01.md)）。

## 二、隔离执行与跨内核家族基线

- `execution_validation_20261114/`：SC7 固定睡眠锁场景的隔离执行、版本冻结与短路边界反例复现（参见 [execution-validation-2026-11-14.md](../docs/research/execution-validation-2026-11-14.md)、[execution-integration-2026-11-14.md](../docs/research/execution-integration-2026-11-14.md)）。
- `claim_execution_20261116/`：SC7 同一历史报告全部 6 条普通结论的 12 个条件化执行场景及未验证范围（参见 [claim-execution-2026-11-16.md](../docs/research/claim-execution-2026-11-16.md)）。
- `freertos_posix_20261117/`：FreeRTOS V11.1.0 原生 POSIX 端口开发验证、三组 Canary 编译等价性对照与 GCC `-E` 编译视图索引原型（参见 [freertos-execution-2026-11-17.md](../docs/research/freertos-execution-2026-11-17.md)）。
- `freertos_pilot_20261117/`：FreeRTOS 8 题开发先导、公开输入、三臂冻结运行器与本地 OpenCode 演练（参见 [freertos-report-2026-11-18.md](../docs/research/freertos-report-2026-11-18.md)）。
- `threadx_execution_20261119/`：Eclipse ThreadX v6.4.1 Linux/GNU 移植的 8 项前瞻性有限断言执行与双人盲审包导出（参见 [threadx-execution-2026-11-19.md](../docs/research/threadx-execution-2026-11-19.md)）。
- `contiki_native_20261120/`：Contiki-NG v4.9 候选留出家族的 8 项事前登记断言执行与同预算源码覆盖对比（参见 [contiki-execution-2026-11-20.md](../docs/research/contiki-execution-2026-11-20.md)）。

## 三、最新推进计划

后续架构演进与核心实证矩阵以 [action-plan-and-prompt-2026-11-23.md](../docs/research/action-plan-and-prompt-2026-11-23.md) 为准。
