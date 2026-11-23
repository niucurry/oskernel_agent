> 最新进度（2026-11-14）：第二次验收已续完同一次剩余工作，流程完成但仍有读取缺口和核心断言不足；最新测试、用量和边界见[续跑记录](recall-check-resumed-2026-11-14.md)。下文保留编写时的历史状态。

# 报告后召回核对：审查后修正（2026-11-08/09）

本页记录对[独立审查](recall-check-audit-2026-11-08.md)所列缺陷的修正。审查报告本身保持原样，作为修正前的状态记录。本轮没有调用付费 API，没有恢复第二次验收，没有 commit/push。默认关闭 `AGENT_RECALL_CHECK` 时的行为仅有两处变化：超时时连同子进程组一起终止（M7）；新增 `BatchTask.recall_scope` 字段（关闭时不使用）。

## 修正内容

| 编号 | 问题 | 修正 | 位置 |
| --- | --- | --- | --- |
| H1 | VERDICT 辅助修复（硬编码复核、一句话、相似度）也进入召回门槛 | 只对 `audit_source_reads=True` 的报告生成及其补读、修订启用；辅助修复不开启读取审计，因此不再建副本、不提问、不补读 | `engines/recall_check.py` `enabled()` |
| H2 | 引用函数在语法解析不完整的文件中被静默排除 | `selection.excluded` 列出被引用或清单要求、但不在候选清单的函数及原因（`parser_partial` 等），HTML 展示 | `analysis/recall_check.py` `priorities`/`select_functions`；`reports/html_tree.py` |
| M1 | 主任务提示被追加“定位补充”，对照固定为全仓最后两个函数，污染交付报告 | 删除提示追加；从任务自己的文件（SUBSYS 子系统文件）按随机种子预留 2 个不插标记的函数；种子和范围写入 `session.json` | `analysis/recall_check.py` `choose_controls`；`engines/recall_check.py` `run_once`；`pipeline/tree_builder.py` 设置 `recall_scope` |
| M2 | “最终请求”取最后一个带工具请求，写报告后压缩会误判 dropped | 以响应中含最后一次写入调用的请求为准，记录 `request_basis`、`last_generation_seq`；写后压缩表现为 `probe_context_changed` | `analysis/recall_check.py` `assess` |
| M3 | VERDICT 召回补读把旧会话的 `dimensions`（含理由和引文）整体拼回 | 只保留数值分数，理由取新会话；维度无法一一对应时才保留旧维度 | `engines/recall_check.py` `_keep_scores` |
| M4 | 召回补读一轮内含隐藏重试；无效交付直接中止 | 每轮只运行一个会话；交付不合格占用一轮、保留合法报告、用剩余额度继续，额度用尽报错停止；失败后不重复提问；与覆盖补读共用 `failure_feedback` | `engines/recall_check.py` `verify`；`engines/read_repair.py` |
| M5 | 对照题只问签名行，可被推断 | 生产门槛中对照题按标记位置规则出题（`{` 行及 mid/end 语句行）；CLI 实验工具保持原题型，以免改变已有实验协议 | `analysis/read_canary.py` `marker_points`；`analysis/recall_probe.py` `build_probes(marker_positions=True)` |
| M6 | 判分过严 | 规范化答案：去空白、忽略大小写、去前缀、只取唯一 32 位十六进制值；`null`/`none`/空串视为 null；对照多题任一误报即记误报 | `analysis/recall_check.py` `normal_answer` |
| M7 | 超时只杀 node 启动器，原生 OpenCode 成为孤儿 | `_run_process`：新会话启动，超时或中断时 `killpg` 整个进程组；主任务和探针都使用 | `engines/llm_batch.py`；`engines/recall_check.py` `_probe` |
| M8 | 随机抽查无名额；HTML 不显示答对率和抽查缺额 | 必要证据之后预留 1 个抽查名额；`omitted` 标注角色；HTML 显示全部标记答对率、抽查计划/纳入数、未纳入核对函数 | `analysis/recall_check.py`；`reports/html_tree.py` |
| M9 | echo 只在被核对运行中落盘 | 每次运行结束都写入 `session.json`（异常时也写） | `engines/recall_check.py` `run_once` |
| L1 | 非 UTF-8 源文件映射清空、`source_present` 抛错 | 按字节精确去除插入标记后比较；源码按 `errors='replace'` 解码 | `analysis/recall_check.py` `without_markers`；`engines/recall_check.py` |
| L2 | 副本读取审计未落盘时 `check_latest` 抛 TypeError | 返回 `unknown`，原因 `copy_read_audit_unavailable` | `engines/recall_check.py` |
| L3 | 结尾标记可能插到函数体外 | 语句结束字节不得超过函数体结尾（`source_functions` 新增 `body_end_byte`） | `analysis/read_canary.py`；`analysis/read_coverage.py` |
| L4 | 无效交付恢复后重复记录旧轮次；失败记录不展示、修订后丢失 | 失败后不再追加旧报告的重复 attempt；覆盖表显示“其中 N 轮交付未通过校验”；修订后保留 `prior_failed_deliveries` | `engines/read_repair.py`；`reports/html_tree.py`；`engines/claim_review.py` |
| L5 | 探针日志写失败时仍可能判有效 | 探针代理有 `recording_errors` 时记为无效（`probe_log_incomplete`） | `engines/recall_check.py` `_probe` |

外部验收脚本（`/home/niu/agent-recall-integration-20261101/`，不在 Git 中）：

- `analyze_acceptance.py`：两段日志（`all-model-requests`、`continued-model-requests`）各自按 seq 配对后再汇总，并分段报告；模型取自 `spec.json`，完成状态取自 `resume-result.json`，不再写死；密钥检查覆盖总日志和各运行的 main/probe 日志；不覆盖已有的 `report.html`/`acceptance-summary.json`，改写带时间戳的新文件；输出 `excluded_functions` 与各会话 echo。
- `resume_acceptance.py`：离线预检阶段就用真实的 SUBSYS 交付校验（正文完整性与 `_validate_subsys_result`）核对上一份合法报告，并重算评价清单快照（文件字节哈希和已解析证据及其文件哈希），都通过后才写 `resume-plan.json`；计划中记录 `code_head` 与未提交 diff 的哈希，说明前 23 次请求和续跑使用不同代码版本。
- `run_acceptance.py`：异常退出时也压缩总日志并写入 `source-check.json`。

## 验证

产物位于 `/home/niu/agent-recall-integration-20261101/fixes-20261109/`：

| 检查 | 结果 |
| --- | --- |
| 单元：AGENTS.md 规定 5 个文件 + recall_check、claim_review、evidence_plan、evaluation_assertions | 202 通过（`unit-20261109.xml`），其中新增或改写的用例覆盖上表各项 |
| 免费 OpenCode 联调（本地假模型）：read_audit、recall_probe、recall_check | 12 通过（`live-20261109.xml`）；联调新增断言：主任务用户消息不含对照名或“定位补充”，`request_basis` 为 `report_write`，每次运行 `session.json` 含 echo |
| 扩大回归（followup-unit 的 17 个文件，含报表与 PDF） | 411 通过（`wide-20261109.xml`） |
| 审查复现脚本重跑 | R1：辅助任务 `enabled=False`，不建副本、不提问；R2b（真实 OpenCode）：判定基于写报告请求，写后压缩记为 `probe_context_changed`，补读 0 轮（`r2b_postfix.py`）；R6：大小写/前缀/空白正确，带前缀的他函数值判误归属；R11：结尾标记在函数体内；R12：返回 unknown |
| 外部脚本 | `resume_acceptance.py` 在目录副本上离线预检通过，原目录的 `resume-plan.json` 哈希未变；`analyze_acceptance.py` 在第一次验收目录副本上复算得到 94 次请求、1,998,912 总 token（与历史一致），双段合并为 188 次，原 summary 未被覆盖 |
| `git diff --check` | 通过 |
| 孤儿进程 | 每轮测试后 `.opencode run` 进程数为 0 |

改动测试的说明：`test_read_coverage.py`、`test_read_audit.py`、`test_evidence_plan.py` 原先通过替换 `llm_batch.subprocess.run` 伪造 OpenCode，现改为替换 `llm_batch._run_process`，伪造函数本身未变。召回联调中对照选择被固定为 `control_a`/`control_b`，以保持各场景断言稳定；真实选择逻辑由单元测试覆盖。

## 仍未解决或未验证

- 修正均未经过真实 API 运行。第二次验收（`acceptance-fa1a8acf`）剩余一轮尚未恢复；恢复时代码版本与前 23 次请求不同，对照改为从子系统文件预留、不再提示读取，结果须按版本分别说明。
- 语法解析不完整文件中的函数现在只做披露，仍不插标记、不核对。比赛仓库 30 个 partial 文件含 618 个函数，其中包括同步机制相关的 `kernel/process.c`。
- 对照预留在 SUBSYS 范围内的 2 个函数后，这 2 个函数（可能是核心函数）不再有随机值标记，只能做 null 对照、源码保留和调用题；这是“已读未标记对照”与标记覆盖之间的取舍。VERDICT 没有范围，对照从全仓随机预留，很可能缺额。
- VERDICT 路径仍没有真实 OpenCode 联调或真实运行。
- 待验证风险 P1–P6（provider 适配器强制、全仓布标记失败即整体失败、探针期间压缩续轮重答、复核员可见召回状态、同用户隔离边界、持久数据目录旧配置）未处理。
- 原计划后续工作（独立执行验证、评分映射、无标记/等长注释/只收集标记基线、自动查全、预算调度、RSI、攻击实验）未开展。
