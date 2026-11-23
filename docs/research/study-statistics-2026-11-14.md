# 预定试次、拒判分母与配对统计

2026-11-16 更新：下文“共享运行级容器和请求前预算待做”是 11 月 14 日历史状态。已增加 version=2 共享任务成本、显式代理预算及免费验证，见[最新记录](shared-budget-2026-11-16.md)。真实方法比较和完整研究运行器接入仍未完成。

接在[执行证据接入](execution-integration-2026-11-14.md)之后，落实原计划第 9 项的离线统计基础。没有新增模型调用或真实方法对比；独立数据与人工金标准的位置已询问，仍未收到答复。

## 实现与范围

`analysis/study_results.py` 接收评测方冻结协议和运行账本；`cli/study_results.py` 向新目录生成 JSON/Markdown，拒绝覆盖历史分析。协议声明 `synthetic_fixture` 或 `observed`，合成夹具输出有醒目标记。

当前评价单元是固定源码版本、单条布尔断言、范围和条件的一次独立评测。按单元×方法×重复编号生成全部应有格子，不从成功结果反推分母。协议包含方法实现哈希、家族／划分、外部金标准依据和共同预算；结果绑定协议、评价单元和方法版本。重复结果、未知组合、同家族跨划分、相同源码更名跨家族、重复断言、数字冒充布尔值均拒绝。

现有生产报告一次可生成多条断言，这种共享成本的完整运行还需增加运行级容器。**不能把同一账本复制给每条断言，假装独立试次并重复计费。** 当前拒绝 receipt_id 复用，尚未接入完整 SUBSYS 研究统计。

金标准与家族划分来自评测方；哈希不能证明标注正确、人工独立性、预注册或盲评。同源检查不能仅靠源码哈希。分析器不从模型正文猜真值，不自动计算比赛分数或判断方法优越。

## 分母与失败

| 输出 | 定义 |
| --- | --- |
| 正确／错误判断比例 | 对应数量／有金标准的全部预定试次，包括失败和缺失 |
| 错误接受比例 | 接受实际不成立断言的次数／同一分母 |
| 错误否定比例 | 否定实际成立断言的次数／同一分母 |
| 覆盖率 | 已做布尔判断数／有金标准的全部预定试次 |
| 已判断准确率 | 正确数／已做布尔判断数，不能脱离覆盖率单报 |
| 全清单覆盖率 | 包括金标准未知条目的已判断数／全部预定试次 |

failed、budget_exhausted、not_started、missing 不视为正确／错误判断，也不删除；完成但 null 为拒判。未知金标准不变成 False，仍报告清单、判断和费用。零判断没有准确率，零已知金标准没有正确率。已知运行失败是结果；尚未启动或缺失会影响完整比较资格。

微观比例和家族等权比例分列。先在家族内平均断言与重复试次，再对家族等权，比较同家族候选与基线差值。描述性 95% percentile 区间按家族配对重采样，种子和次数固定；增加同仓库断言／种子不增加家族数，少于两个家族不生成区间，运算量有上限。

这些区间不是自动成功门槛，尚未作多重比较校正；少量家族的统计覆盖性质未被证明。论文主分析仍需冻结样本量、实际意义的最小效应、覆盖损失容忍度与多重性方案。

## 成本

请求按 `(segment, sequence)` 核对，初始段与续跑段的同号请求均计入；同段重复拒绝。输入＋输出须等于总 token；缓存属于输入，reasoning 属于输出，不重复相加。输入、输出、cache hit/miss、reasoning 的已知量和完整总量分别保留。

缺 usage、账本不完整或试次缺失时，总量为 null，已知量另列，不能填 0。缺少缓存分项不会伪造为零。时间、执行时间、请求数与总 token 对照共同预算。超额观测保留，但不能称有效同预算比较。

当前是**事后账本检查**，不是请求前阻止超额派发。账本完整性是评测方声明，须用原始代理日志核验；没有真实授权时不能凭该协议调用模型。

## 已执行验证

目录 `/home/niu/agent-study-statistics-20261114/`：

- 新统计测试 31 项；与执行证据 32 项一起，`analysis-tests.xml` 共 63 项通过。
- 新 31 项加原 444 项相关回归，最新 `regression-final.xml` 共 **475 项通过**；没有重跑 OpenCode/API 路径和全项目依赖缺失部分。
- [手算样例输出](/home/niu/agent-study-statistics-20261114/example-01/analysis/analysis.md)及[核对记录](/home/niu/agent-study-statistics-20261114/example-01/verification.json)：6 个预定格子、5 条合成结果。候选只回答 1/3，即使条件准确率 100% 也没有判优；基线缺一次结果，费用保持不完整。
- 样例预测、请求和 token 是明确标注的**合成账本**；实际模型调用数 0。算术 oracle、两个合成家族仅验证统计规则，不是仓库级方法效果数据。

复现（输出必须是新目录）：

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src \
/home/niu/agent-recall-probe-20261029/venv/bin/python \
  experiments/study_statistics_20261114/example.py --output /tmp/NEW-STUDY-EXAMPLE
```

分析已有协议／账本：

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src \
/home/niu/agent-recall-probe-20261029/venv/bin/python -m oskernel_agent.cli.study_results \
  --protocol /path/to/protocol.json --records /path/to/records.json --output /path/to/NEW-ANALYSIS
```

## 公共验证资源核对

只读取论文及官方 README／数据卡／来源说明，未打开测试标签、未下载或运行其模型评判器。

[RuVerBench 论文](https://arxiv.org/html/2606.29920v2)的 Agentic Coding 输入是序列化轨迹。[官方数据卡](https://github.com/THU-KEG/RuVerBench/blob/main/DATASET_CARD.md)说明标签是 rubric 满足与否，发布包不含全部论文模型预测。可作为外部评判可靠性候选资源，但不能直接替代本项目的完整仓库、必要证据和可执行真值。代码与数据有分别的[来源及许可说明](https://github.com/THU-KEG/RuVerBench/blob/main/DATA_LICENSE.md)，当前未并入项目数据集。

[CodeJudgeBench](https://arxiv.org/html/2507.10535v2)关注代码生成、修复、测试生成的执行外判断，与完整仓库分项评价不同。这里仅核对适用范围，不据排行榜宣称已完成跨数据集验证。

下一步：共享运行级成本容器、请求前硬预算；独立数据和人工金标准；具体模型与付费预算的可审查方案。研究证据矩阵中未完成项继续保留。
