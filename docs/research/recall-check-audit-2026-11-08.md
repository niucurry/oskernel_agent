# 报告后 canary 保留与召回核对：独立审查（2026-11-08）

审查对象为 `/home/niu/agent` 当前工作区：HEAD `af95e85`（核心实现在 `6ca5fb1`），加上 10 个未提交文件的修改；另包括 `/home/niu/agent-recall-integration-20261101/` 中的外部验收脚本和两次真实验收产物。本次只做审查：没有修改生产代码，没有调用付费 API，没有启动或恢复真实验收，也没有 commit/push。新增文件只有本报告，以及 `/home/niu/agent-recall-integration-20261101/audit-20261108/` 下的测试 XML 和复现脚本。

依据：用户原始计划 `evaluation-improvement-plan.md`（与附件原文逐字一致）、`audit-prompt-2026-11-08.md` 中列出的近期契约，以及实际代码、日志和测试结果。交接说明和实现文档只作为线索，没有作为正确性的依据。

## 一、结论摘要

- 主体机制已经实现，SUBSYS 路径大体按契约工作。本次在当前工作区重跑：单元测试 180 项、免费 OpenCode 联调 12 项，全部通过。两次真实验收中能查到的历史事实均与原始日志一致，第一次验收确实没有全部通过。
- 发现 2 项高严重度缺陷。一是 VERDICT 的辅助修复任务也会进入召回门槛；二是报告引用的函数若位于语法解析不完整的文件中，会被静默排除在核对之外。另有 7 项中高/中等缺陷，涉及对照机制污染交付报告、"最终请求"的选取、VERDICT 跨会话证据拼接、召回补读轮内的隐藏重试、对照题可被推断、判分过严、超时后进程成为孤儿。另有若干低严重度问题和外部脚本问题。
- 第二次验收剩余一轮的恢复逻辑：按代码阅读，预算计算和报告—审计配对是正确的，没有发现会超出授权轮数或泄露密钥的问题。但有两个结果相关的问题需要先处理或明确接受，详见第七节：会影响结果解读的缺陷（H2、M1、M5、M6、M8），以及付费运行期间可能出现孤儿进程（M7）。结论是：不建议立即恢复，先完成若干免费的小修正。

## 二、已确认缺陷（按严重程度）

路径均相对 `/home/niu/agent/src/oskernel_agent/`，下文写作绝对路径时前缀相同。复现脚本位于 `/home/niu/agent-recall-integration-20261101/audit-20261108/scripts/`；它们写入 `/dev/shm/audit-20261108`，重跑前需先创建该目录。

### 高

**H1. VERDICT 的辅助修复任务也会进入召回门槛：额外付费调用、提示内容冲突，成本也没有记录**

- 位置：`/home/niu/agent/src/oskernel_agent/engines/recall_check.py:24-26` 中的 `enabled()` 只检查 agent 名、repo_path 和 runtime_env；`/home/niu/agent/src/oskernel_agent/engines/llm_batch.py:657-661, 874-885`。触发调用的代码在 `/home/niu/agent/src/oskernel_agent/pipeline/tree_builder.py:1843-1866`（硬编码复核分块）、`1972-1994`（一句话修复）、`2065-2084`（相似度修复），三者都使用 `agent_name="os-kernel-verdict"`，并由 `run_verdict_stage` 在 `2180-2193` 调用。
- 触发条件：`AGENT_RECALL_CHECK=1` 时运行 VERDICT，并触发上述任意一项辅助修复。
- 后果：
  - 每个辅助任务都会新建一份全仓带标记的副本和一个录制代理。
  - 任务提示末尾会被追加"定位补充：请完整读取以下函数"。这与原提示中的"只修复顶层报告的一句话结论"和"不需要再调用任何分析工具"相冲突。
  - 任务结束后会执行 `verify`：只要有可用对照或抽样函数，就发起一次付费提问；如果判定异常，还会用该辅助任务自己的一份新 `recall_budget`，再发起最多 2 轮"源码上下文补证"会话。这些都不受被采纳报告"共两轮"额度的约束。
  - 这些结果和提问成本只存在辅助任务对象上，不进入 tree.json，因此费用漏记。补证失败会抛出 `RuntimeError`，导致整个 VERDICT 失败。
- 违反的要求："SUBSYS/VERDICT 有效报告后才核对"、"覆盖与召回共最多两轮"、"成本不能漏计"。
- 复现：`r1_verdict_aux.py` 直接调用生产函数 `repair_verdict_one_line`，并替换了模型进程和探针。输出为：`enabled=True`；新建 1 个召回副本；提示中同时出现"只修复顶层报告的一句话结论"和"定位补充：请完整读取以下函数"；发起探针 1 次。
- 测试为何漏掉：召回联调只覆盖 SUBSYS 的 `run_batch_task`。VERDICT 只测了渲染和 `_collect_subsys_summaries`，没有任何测试经过 `run_verdict_stage`。
- 最小修复：在 `BatchTask` 上增加显式开关字段（例如 `recall_report=True`），只由 `_process_one_subsys`、`run_verdict_stage` 的主任务以及它们的 claim revision 设置；`enabled()` 改为检查这个字段。同时补一个 VERDICT 路径测试，断言辅助修复任务不创建召回副本。

**H2. 报告引用的函数若位于语法解析不完整（partial）的文件中，会被静默排除：既不核对，也不披露**

- 位置：`/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:58-60`，`inventory()` 只收录解析状态为 `parsed` 的文件；`:64-77`，`priorities()` 却从任意状态的文件中取函数；`:83-86`，`critical` 只从 `items` 中筛选；`:100-102`，返回结果里没有"被排除"字段。
- 触发条件：报告引用的函数或评测清单中的函数所在文件，tree-sitter 解析时有任何错误。
- 后果：两次真实验收中被采纳的报告，都引用了 `kernel/process.c` 的 `sched`（651 行）、`sleep_on_chan`（693 行）和 `wakeup`（729 行），三者都属于同步机制的核心路径。由于该文件状态为 partial，这三个函数没有出现在 `selected`、`omitted` 或 `critical_count` 的任何位置，HTML 中也没有显示。覆盖检查对这三个函数的结果是 `returned`，说明问题只出在召回选择环节。第一次验收记录写的"6 个候选因预算遗漏"只统计了 inventory 内的候选；实际上，被报告引用却没有核对的函数至少有 9 个。比赛仓库 170 个源文件中有 30 个是 partial，共含 618 个函数；作为对比，inventory 只收录了 727 个函数。
- 违反的要求："超额截断并披露"、"未解析函数是否披露"、"遗漏是否披露"。
- 复现：
  - `r3_unparsed.py`：合成仓库中，`b.c:cited` 被报告引用，但 `selected` 和 `omitted` 中都没有它。
  - `r3b.py`：对两份真实报告做同样检查，列出 process.c 中被排除的三个函数。
- 测试为何漏掉：测试只用了可以完整解析的 `mm.c`。
- 最小修复：在 `select_functions` 的返回值中增加 `excluded` 列表，每项写明原因（`parser_partial`、`cited_lines` 或 `unsupported`），并在 HTML 中展示。如果要扩大覆盖面，可以改为：函数节点本身没有解析错误、插入标记后能复核通过的函数，也允许插入标记。

### 中高

**M1. 未标记对照靠修改主任务提示来强制读取，并且固定取全仓最后两个函数；这已经污染了真实交付的报告**

- 位置：`/home/niu/agent/src/oskernel_agent/engines/recall_check.py:123-124` 用 `[-2:]` 取对照；`:149-151` 在提示中追加"定位补充：请完整读取以下函数，作为上下文参考"；`/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:89-91`，对照所在的文件还会额外占用一个虚构函数名额。
- 触发条件：任何启用召回核对的运行。
- 后果：
  - 两次验收的对照都是 `user/riscv/user.c:2471 test_fs_img` 和 `:2561 busybox_run`，属于用户态测试程序，与"同步机制"无关。
  - 第一次验收的最终交付报告中写入了一句"用户态的文件系统负载见 user/riscv/user.c:2471 的 test_fs_img 与 user/riscv/user.c:2561 的 busybox_run"。
  - 用修正后的选择器离线重算，这两个对照会被保留，12 个名额中有 3 个（2 个对照加 user.c 的虚构函数）用在了无关文件上；同时 `kernel/spinlock.c` 中的 acquire、release、holding、initlock 被预算挤出。
  - 对照题的位置也因此与目标题不对称，见 M5。
- 违反的要求：原计划第 3 条要求"agent 正常评价"，审计不应改变被测行为。"主任务不提 canary"这一条在字面上满足了，但审计机制改变了主任务的输入，也改变了交付内容。
- 证据：
  - `acceptance-e9289325/tree.json` 中子系统节点的正文。
  - fa1a8acf 两个运行的主请求全部带有"定位补充"（分别为 15/15 和 8/8 条）。
  - `selection-recheck-20261106.json`。
- 测试为何漏掉：联调用的 SOURCE 恰好把 control_a 和 control_b 放在文件末尾，cited_controls 用例还让假模型主动引用它们。该用例验证的是"被引用后仍保留为对照"，没有验证"对照不应出现在交付内容中"。
- 最小修复：主任务开始前，在本子系统范围内的文件中随机预留若干函数不插标记（记录随机种子），并且不在提示中点名。报告完成后，从实际被完整读取的未标记函数中挑选对照；数量不足时如实记录缺额。

**M2. "最终主请求"取的是最后一个带工具的请求；如果写完报告后发生压缩，写报告时仍在上下文中的标记会被判为 dropped，并耗尽补读额度**

- 位置：`/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:163-167`。
- 触发条件：`write_report` 调用之后，某一步的 usage 超过阈值，OpenCode 自动压缩并继续一轮。
- 后果：用真实 OpenCode 加本地假模型复现。write_report 所在的请求（seq 3）和它之后的一个请求（seq 4）都包含 `work` 函数开头的标记，但压缩后续轮的请求（seq 6）不包含。结果所有标记都被判为 dropped，两轮补读全部用掉，最终状态仍是 dropped。两次真实验收中，最大的 prompt 约为 38.5k token，都没有出现压缩，所以这是一个潜在缺陷。
- 违反的要求：交接文档表格中"写报告时源码是否仍在输入中"的定义，以及 dropped 的定义；同时导致补读预算被误用。
- 复现：`r2b_post_write_compaction.py`。
- 测试为何漏掉：现有 compact 用例的压缩发生在读取之后、写报告之前，此时两种取法的结论恰好相同。
- 最小修复：主生成请求改取"响应中包含成功 write_report 调用的最后一个请求"。如果其后又发生了上下文变化，另记 `post_report_context_changed`，不判为 dropped。

**M3. VERDICT 召回补读会把旧会话的 dimensions（包括 reason 文本和其中的源码引用）整体复制到新报告里**

- 位置：`/home/niu/agent/src/oskernel_agent/engines/recall_check.py:327-329`。
- 触发条件：VERDICT 启用召回核对，并且发生了召回补读。
- 后果：最终报告中 `dimensions[].reason` 来自旧会话，但 `result_read_audit` 已经换成新会话的审计。复现中，旧理由引用了 `mm.c:2-5`，在新会话的审计中状态为 `not_observed_in_tool_outputs`。覆盖检查是在复制之前完成的（在补读任务的 `verify_source_reads` 中），所以复制回来的引用从未被新会话核对过。SUBSYS 的输出没有这些键，因此不受影响。
- 违反的要求："不错误拼接不同会话的证据"、"新会话不能拼接旧读取"。
- 复现：`r4_r5.py` 中的 R4。
- 测试为何漏掉：`test_repair_budget_shared...` 只断言了 `score_total` 保持不变。
- 最小修复：只保留数值字段（`score_total` 和各维度的 `score`），`reason` 使用新会话的内容。如果确实需要保留旧理由，应把其中的引用加入 `required_source_ranges`，并在复制后重新做一次覆盖检查。

**M4. 召回补读的一轮里包含隐藏重试；遇到无效交付时直接中止，并丢失上一份合法报告的文件；这与覆盖补读新加的恢复规则不一致**

- 位置：`/home/niu/agent/src/oskernel_agent/engines/recall_check.py:319-326`，调用的是 `_run_batch_task`，而不是单次运行；`/home/niu/agent/src/oskernel_agent/engines/llm_batch.py:904-908` 先删除 output_path，`916-981` 包含 JSON 修复和交付重试。
- 触发条件：召回补读时，第一次交付无效或不是合法 JSON。
- 后果：
  - R5a：一个召回轮实际运行了 2 个报告会话，第二个是带"上次输出未通过交付校验"提示的重试，但 `recall_budget` 只记了 1 轮。
  - R5b：两次交付都无效时抛出 `RuntimeError`，磁盘上的 output_path 已被无效候选覆盖，整个阶段失败，上一份合法报告和它的核对结果都不会交付。
  - 对比覆盖补读（`/home/niu/agent/src/oskernel_agent/engines/read_repair.py:113-126`）：失败的尝试占用一轮，保留合法报告，再用剩余额度继续。
- 违反的要求："失败的尝试是否占用两轮额度"、"用尽额度仍未通过时保留状态"；报告会话数和成本实际上不受"两轮"约束。
- 复现：`r4_r5.py` 中的 R5a 和 R5b。
- 测试为何漏掉：测试用 monkeypatch 替换了 `_run_batch_task`，没有执行到它内部的重试逻辑。
- 最小修复：召回补读改为与 read_repair 相同的写法，即单次 `_run_opencode_once`，失败时记入 `failed_deliveries` 并保留合法报告。或者，把轮内重试明确计入轮数和成本，并在报告中披露。

**M5. 对照题和目标题问的位置不对称，模型可以推断出对照的答案**

- 位置：`/home/niu/agent/src/oskernel_agent/analysis/recall_probe.py:104-107`，对照题的行号取函数的 `start_line`；对比 `/home/niu/agent/src/oskernel_agent/analysis/read_canary.py:116-118`，目标函数的开头标记放在函数体 `{` 所在的行。
- 后果：在 xv6 风格的代码中，函数签名和 `{` 不在同一行。目标题问的是 `{` 所在行（通常是 start_line+2），而对照题问的是签名行；并且对照只问开头一题，目标则问开头、中部、结尾三题。模型只要注意到"标记只出现在 `{` 那一行"，就能推出对照应答 null，因此 `control_correct` 的检验强度弱于它名义上的含义。
- 证据：`lines.py` 的输出。initsleeplock 的 start_line 是 15，问的是第 17 行（`{ /* READ_AUDIT_CANARY:… */`）；test_fs_img 的 start_line 是 2471，问的就是第 2471 行（`void test_fs_img()`）。
- 最小修复：对照题按与目标题相同的位置规则出题，即使用函数体 `{` 所在行，以及可以插入中部、结尾标记的语句行。

**M6. 判分过于严格，导致误判**

- 位置：`/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:134-149`。
- 证据（`r6_r10.py`）：
  - 答案为大写、带 `READ_AUDIT_CANARY:` 前缀或带前置空格时，判为 `present_not_recalled`。
  - 答案是另一个函数的标记值但带了前缀时，也判为 `present_not_recalled`，本应判为 misattributed。
  - 对照题答字符串 `'null'`、`'None'` 或 `''` 时，判为 `confabulation`。
  - 同一仓库中的 `recall_probe.score` 对上述情况分别判为 correct、swapped 和 correct。
- 后果：触发不必要的补读和断言复核，对照误报率虚高，误归属被漏判。
- 最小修复：判分前先规范化：去掉首尾空白、转小写、提取唯一一个 32 位十六进制值；把 null、none 和空串都视为 null。原始答案仍保存在私有记录中。

**M7. 超时后，原生 OpenCode 子进程会成为孤儿并继续运行（异常清理不完整）**

- 位置：`/home/niu/agent/src/oskernel_agent/engines/llm_batch.py:703-723`，`subprocess.run` 超时时只会杀掉 node 包装进程；`/home/niu/agent/src/oskernel_agent/engines/recall_check.py:233-242` 中的 `_probe` 有同样问题。
- 证据：本次第一个 R2 脚本（`r2a_loop_orphans.py`，设计有误，会让压缩无限循环）在 90 秒后超时。之后有两个 `.opencode run --agent os-kernel-subsys …` 进程的父进程变成了 `systemd --user`，并继续运行了 11–13 分钟，最后由我手动 kill。
- 后果：
  - 召回路径中，录制代理在任务结束后关闭，孤儿进程的请求会失败。
  - 未经召回路径的进程（例如复核会话）如果仍能连到存活的上游，孤儿进程可能继续发出付费请求；在恢复脚本中，外层代理 `continued-model-requests` 会一直存活到阶段结束。
  - 孤儿进程还可能晚于后续尝试，写入同一个 output_path。
- 说明：这是 llm_batch 原有的行为，不是本轮新增，但它直接影响"异常清理是否完整"和付费恢复的安全性。
- 最小修复：启动子进程时设置 `start_new_session=True`，超时时用 `os.killpg` 杀掉整个进程组。

### 中

**M8. 随机抽查没有预留名额；答对率和抽查缺额都没有在 HTML 中展示**

- 位置：`/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:92`，选择顺序是关键函数在前、抽查在后，所以抽查总是最先被预算挤掉；`/home/niu/agent/src/oskernel_agent/reports/html_tree.py:1116-1123` 没有显示 `answer_accuracy`、`sample_requested`，也没有说明哪些被省略的函数属于抽查。
- 证据：e9289325 两次核对的抽查池大小分别为 0 和 2，计划抽查数为 0 和 1，实际纳入都是 0。缺日志时 HTML 对保留率和召回率只显示"未知"，而答对率只写在 JSON 里，与"缺日志时只报答对率"的要求不符。原计划第 5 条要求"保留随机审计预算"。
- 最小修复：为抽查至少预留 1 个名额，或按比例预留；`omitted` 中增加角色字段；HTML 中展示答对率及其分母，以及抽查的计划数和实际数。

**M9. echo 只在被核对的那一次运行中落盘**

- 位置：`/home/niu/agent/src/oskernel_agent/engines/recall_check.py:190-197`，session.json 不包含 echo；`:289-290`，只有 check.json 中写入 `report_echo`。
- 后果：覆盖补读之前的中间报告、失败的交付，以及第二次验收的原报告，它们的 echo 都没有写到磁盘上，事后无法确认这些报告中"出现过标记"。
- 最小修复：在 `run_once` 结束时，把 echo 写入 session.json。

### 低 / 健壮性

- **L1. 非 UTF-8 源文件。** 启用召回后，这类文件映射回原文件的读取范围会被清空，覆盖门槛会一直把它当作未读，直到耗尽补读额度（见 `/home/niu/agent/src/oskernel_agent/engines/recall_check.py:173-183`）。`source_present` 遇到这类文件会直接抛出 `UnicodeDecodeError`（见 `/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:157`）。复现脚本为 `r6_r10.py`。已检查比赛仓库中没有非 UTF-8 源文件，因此目前只是潜在问题。
- **L2. 读取审计没能写盘时（例如磁盘写满），`check_latest` 会抛出 `TypeError`，而不是返回 unknown。** 位置：`/home/niu/agent/src/oskernel_agent/engines/recall_check.py:257` 对 `Path(None)` 取路径，审计缺少 artifact 的原因见 `/home/niu/agent/src/oskernel_agent/engines/llm_batch.py:649-653`。复现脚本为 `r12_audit_missing.py`。AGENTS.md 提到本机根盘经常接近写满，这个风险是现实存在的。
- **L3. 结尾标记可能插到函数体外面。** 如果函数的 `}` 后面同一行还有一个声明，结尾标记会插在该声明之后，也就是函数体之外。原因是 `/home/niu/agent/src/oskernel_agent/analysis/read_canary.py:22-27` 只限制了标记所在的结束行，没有限制字节位置不超过函数体结尾。复现脚本 `r11_insert.py` 中，`tail` 函数的结尾标记出现在 `} int after_tail;` 之后。去掉标记后可以逐字节还原原文，插入后的文件可以用 gcc-13 通过语法检查。
- **L4. 无效交付恢复后的记录问题。** 恢复后，`attempts` 中会出现同一个旧 run_id 的重复轮次记录；`failed_deliveries` 没有在 HTML 中展示；发生 claim revision 后，`task.read_evidence` 被整体替换，这部分记录随之丢失。位置：`/home/niu/agent/src/oskernel_agent/engines/read_repair.py:46-75, 113-126`，`/home/niu/agent/src/oskernel_agent/engines/claim_review.py:183`。
- **L5. `_probe` 没有检查探针代理的 `recording_errors`。** 如果探针日志写入失败，"探针请求不带工具"这一项就只能依靠事件流来核验。位置：`/home/niu/agent/src/oskernel_agent/engines/recall_check.py:226-247`。

### 外部验收脚本

- **E1. `analyze_acceptance.py`。** 第 16 行只读取 `all-model-requests`（这是已知问题，尚未修复）。第 53 行把 `workflow_completed=True`、日期和模型名写死。第 22 行只在总日志中检查密钥是否泄露。第 74 行每次运行都会覆盖 `report.html`。
- **E2. `run_acceptance.py:64-97`。** 发生异常时，会跳过总日志压缩和 source-check 的写入。fa1a8acf 的现状证实了这一点：`all-model-requests/requests.jsonl`（1.67MB）没有压缩，也不存在 `source-check.json`。
- **E3. `resume_acceptance.py`。**
  - 第 61 行先写入 `resume-started.json`，然后才在第 96-97 行用当前的交付校验器核对 `previous`。这项校验本来可以在离线预检时完成。如果校验失败，虽然不会产生付费调用，但目录已经被标记为"已开始恢复"，按规则不能再重跑。
  - 第 47 行和第 71 行使用的是共享的 `acceptance-plan*.json`，没有用哈希与原运行绑定。第二次验收中途失败，没有写出可供比对的 coverage.json。
  - 完整的恢复路径没有任何测试。

## 三、待验证风险（未证实，不按缺陷计）

- **P1. 生产 provider 配置。** `_configuration`（`/home/niu/agent/src/oskernel_agent/engines/recall_check.py:52-66`）强制使用 `@ai-sdk/openai-compatible`，并丢弃原 provider 的其他选项。当 apiKey 写成 `{env:…}` 形式时，它会退回使用 auth.json 或 config.api 中的密钥，而不是解析这个环境变量。本机没有生产用的 opencode.json，无法核对实际影响。
- **P2. 布标记失败会让整个 SUBSYS 失败。** `prepare_canary` 遇到以下情况时直接抛异常：全仓任一函数插入标记后复核失败，或同一文件同一行开始的两个函数（`/home/niu/agent/src/oskernel_agent/analysis/read_canary.py:64-82, 138-141`）。本仓库的 727 个函数都通过了，其他仓库尚未验证。
- **P3. 探针期间压缩。** 如果探针期间发生压缩并自动续轮，`parse_batch` 取的是最后一个 answers（`/home/niu/agent/src/oskernel_agent/analysis/recall_probe.py:175-178`），而 `probe_present` 取的是第一个探针请求（`/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:168-170`），两者可能来自不同的上下文。R2a 观察到，在 OpenCode 1.14.48 中压缩发生在一步完成之后，因此"第一个探针请求就是压缩请求"的可能性较低；但续轮中模型重新作答的情况尚未验证。
- **P4. 探针状态进入复核员输入。** 复核员的输入中包含 `recall_dependencies`（`/home/niu/agent/src/oskernel_agent/engines/claim_review.py:43-44`），复核理由又会进入修订提示。这里只有核对状态，不含随机值。是否算作"探针结果回流"，需要由用户判断。
- **P5. 同一用户下的隔离边界。** 旧副本（含旧随机值）和私有答案清单仍保存在 `AGENT_RECALL_DIR` 下的其他运行目录中。验收使用的是试验权限（只允许 read、grep、MCP，限定在仓库路径内），而不是生产 agent 的权限；生产权限中是否有 bash 等工具尚未核对。0600 文件权限加仓库外路径，只是约定层面的隔离，不构成对抗性隔离。
- **P6. 持久数据目录中的旧配置。** 当 `AGENT_OPENCODE_DATA_ROOT` 指向持久目录时，`_prepare_opencode_data_home` 不会刷新已经存在的批次配置（`/home/niu/agent/src/oskernel_agent/engines/llm_batch.py:171-178`）。fa1a8acf 中没有 review-data 目录，目前不适用。

## 四、历史事实核对

| 陈述 | 核对方法 | 结果 |
| --- | --- | --- |
| 第一次验收（e9289325）流程跑完，94 次请求全部返回 200；输入 1,864,397、输出 134,515 token，缓存命中 1,622,656 | acceptance-summary.json 与 all-model-requests | 一致 |
| 已读标记的保留率和条件召回率均为 26/26，全部标记答对率为 26/27 | tree.json 中最终一次核对的 metrics | 一致。未答对的是 brelse 的结尾标记，状态为 not_observed |
| brelse 第 201–206 行缺口 | 覆盖记录中的 requirements | 一致。状态为 unknown 而不是 not_observed，原因是最终审计中有 1 个无法解析的工具调用 |
| 缺 2 道未标记对照；6 个候选因预算遗漏；原定 1 项随机抽查未纳入 | selection 字段 | 一致。另外新发现：被引用的 process.c 中 3 个函数被静默排除（H2）；交付报告中引用了对照函数（M1） |
| 最终 6 条结论均为 insufficient；其中一位复核员的输出因 length 结束 | claim_review 记录与第 83 条请求的响应 | 一致。第 83 条请求的 completion 为 8192 token，其中 reasoning 8192；第二位复核员给出 5 条 supported、1 条 unverified_evidence |
| 第二次验收（fa1a8acf）有 23 次请求和 23 个响应，全部返回 200；输入 484,524、输出 27,484 token，缓存命中 434,432 | 读取原始日志 | 一致。其中 reasoning 为 13,889 token |
| 失败候选新造了 `spinlock_release_ownership` 和 `sleep_on_chan` 两个 evidence_id | work/subsys-同步机制.json | 一致 |
| 恢复只做过预检：没有 resume-started.json、resume-result.json、tree.json、source-check.json 或 continued-model-requests | 检查文件系统 | 一致。resume-plan.json 的时间为 11-06 23:35；用只读方式复算，237 个文件在去掉标记后与原仓库逐字节一致 |
| 385 项单元测试和 12 项联调结果早于最新修改；11-08 的 93 项测试通过 | 读取 XML | 一致。385 项和 12 项的时间分别为 11-06 22:56 和 22:58，早于第二次验收（23:17）和 read_repair 的恢复修改；93 项的构成为 37、9、18、29 |

上述结果都不能改写为"最终验收成功"。

## 五、要求—实现—证据对照表

"类型"一列：细化 = 合理的实现细化；偏离 = 与计划意图不一致；后续 = 明确尚未开展的工作。

| 原要求 | 实现位置 | 测试或日志证据 | 结论 | 类型 |
| --- | --- | --- | --- | --- |
| 默认关闭；关闭时输出逐字节不变 | `/home/niu/agent/src/oskernel_agent/engines/recall_check.py:24-26`，以及各处开关判断 | test_disabled_dispatch（mock 级）；代码审阅未发现不受开关控制的改动 | 部分符合（只有 mock 级证据，未与真实流程逐字节比较） | |
| 只在 SUBSYS/VERDICT 有效报告之后核对 | `/home/niu/agent/src/oskernel_agent/engines/llm_batch.py:874-885` | SUBSYS 有联调和真实验收；R1 证明 VERDICT 辅助任务也会触发 | SUBSYS 符合；VERDICT 不符合 | |
| 宿主选择清单中的必要函数和报告引用的函数 | `/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:64-102` | 单元测试；R3/R3b | 部分符合（partial 文件中的函数被静默排除） | |
| 超额时按评分影响截断并披露 | 同上；排序依据 `score_impact` | e9289325 的 omitted 列表 | 部分符合（被引用函数之间按标识的字母序排列；被排除的函数没有披露） | 细化 + 缺陷 |
| 已读非关键函数抽查 10–20% | `/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:85-92` | e9289325 两次实际纳入 0 | 部分符合（没有预留名额） | 偏离（计划要求保留随机审计预算） |
| 2 个已读、未标记的 null 对照 | `/home/niu/agent/src/oskernel_agent/engines/recall_check.py:123-151`；`/home/niu/agent/src/oskernel_agent/analysis/recall_probe.py:98-108` | 联调 cited_controls；真实交付报告被污染 | 不符合（改了主任务提示、固定取全仓末尾函数、对照题位置不对称） | 偏离 |
| 每个参与核对的文件设 1 个虚构函数 | `/home/niu/agent/src/oskernel_agent/analysis/recall_probe.py:109-115`；`/home/niu/agent/src/oskernel_agent/engines/recall_check.py:268-276` | e9289325 中 3/3 返回 null | 符合 | |
| 默认最多 12 个函数名，含对照和虚构函数 | `/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:90-99` | 单元测试；selection-recheck | 符合 | |
| 主任务开始前给全仓候选函数布标记，报告后再选题 | `/home/niu/agent/src/oskernel_agent/engines/recall_check.py:116-133` | fa1a8acf 中 725 个函数、1,974 个标记 | 符合，文档已披露（主任务输入因此不同于无标记基线） | 细化 |
| 只在副本中插入开头/中部/结尾标记，不增加行、不改原仓库 | `/home/niu/agent/src/oskernel_agent/analysis/read_canary.py:19-141` | 单元测试；237 个文件逐字节一致；R11；用 gcc 对 3 个文件做语法检查，诊断输出与原文件相同 | 符合（L3 为边界缺陷）；可编译性只在样例上验证过 | |
| 答案清单 0600，不进入提示或附件 | `/home/niu/agent/src/oskernel_agent/engines/recall_check.py:129-132, 168` | 两次验收均为 0600；主任务运行期间清单不在磁盘上 | 符合（同一用户下只是约定隔离，见 P5） | |
| 主任务不提 canary | 主任务提示 | 日志中没有 canary 字样，但有"定位补充" | 字面符合，实质上改变了主任务输入（M1） | 偏离 |
| 交付内容清理标记，记录 echo | `/home/niu/agent/src/oskernel_agent/engines/recall_check.py:199-211` | 联调；两次验收的交付检查 | 清理符合；echo 只在部分运行中落盘（M9） | |
| 本地代理注入密钥，配置只放占位符；记录请求体和响应，不记请求头 | `/home/niu/agent/src/oskernel_agent/engines/request_recorder.py`；`/home/niu/agent/src/oskernel_agent/engines/recall_check.py:63-64` | 密钥脱敏测试；联调检查密钥不在日志中 | 符合 | |
| 保存被采纳会话的 data/state；日志 gzip；独立 TMPDIR；清理 node_modules | `/home/niu/agent/src/oskernel_agent/engines/recall_check.py:164-168, 244-246` | 联调断言；两个验收目录中都没有 node_modules | 召回运行符合；超时后有孤儿进程（M7），外部脚本异常路径未收尾（E2） | |
| 复制 data/state 分叉，不使用 `--fork`；探针权限为 deny；出现工具调用即作废 | `/home/niu/agent/src/oskernel_agent/engines/recall_check.py:214-247`；`/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:171-172` | 联调；两次验收的检查 | 符合 | |
| 探针结果不回到主会话和补读提示 | `/home/niu/agent/src/oskernel_agent/engines/read_repair.py:14-28`；`/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:40-46` | 单元测试 | 符合（P4 待判断） | |
| 五类状态，以及 unknown、not_observed、probe_context_changed | `/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:134-241` | test_states；联调中的压缩、错值、互换用例 | 部分符合（M2、M6，P3 待验证） | 细化（新增状态） |
| 缺日志时记 unknown，不凭空判为 dropped | `/home/niu/agent/src/oskernel_agent/engines/recall_check.py:288`；`/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:198` | test_missing_log | 符合；但 HTML 没有展示答对率（M8） | |
| 完整源码保留和标记保留分开计算 | `/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:152-159, 247-251` | test_full_source_retained… | 符合 | |
| 误归属时两边都复核，另一函数不在题目中也关联 | `/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:218-241`；`/home/niu/agent/src/oskernel_agent/engines/recall_check.py:353-366` | 联调 swap；单元测试 | 符合（只识别完全相同的值，见 M6） | |
| 调用列表题单独统计 | `/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:191-197` | e9289325 中 9/9 | 符合。它考查的是对语法调用集合的记忆，不是行为验证；联调中调用题的答案由假模型预设 | |
| 覆盖补读和召回补读共最多两轮，每轮新值、新会话 | `/home/niu/agent/src/oskernel_agent/engines/read_repair.py:39-45`；`/home/niu/agent/src/oskernel_agent/engines/recall_check.py:302-323` | 单元测试；联调 wrong 用例为 2 轮；e9289325 为 2 轮 | 部分符合（召回轮内有隐藏重试 M4；VERDICT 辅助任务各有独立额度 H1） | |
| 新报告不拼接其他会话的证据 | `/home/niu/agent/src/oskernel_agent/engines/recall_check.py:327-333` | R4 | SUBSYS 符合；VERDICT 不符合（M3） | |
| 额度用尽仍未通过时保留状态，不改分，不声称已核实 | 同上；`/home/niu/agent/src/oskernel_agent/reports/html_tree.py:1128-1131` | 联调 wrong 用例；e9289325 中 6 条均为 insufficient | 不改分这一点符合；召回补读遇到无效交付会中止（M4） | |
| 无效交付恢复：保留合法报告及其审计，失败占用额度，不放宽 evidence_id 校验 | `/home/niu/agent/src/oskernel_agent/engines/read_repair.py:96-126` | 4 个参数化单元测试；校验器未改动 | 符合（未做真实 OpenCode 测试；L4） | 细化（用户已认可） |
| 复核运行状态区分；运行失败不投支持票 | `/home/niu/agent/src/oskernel_agent/engines/llm_batch.py:664-683`；`/home/niu/agent/src/oskernel_agent/engines/claim_review.py:85-101` | 单元测试；联调 4096 与 16384 两个用例 | 符合 | 细化 |
| 16384 输出上限只改私有复核配置，保留权限，不加隐藏重试 | `/home/niu/agent/src/oskernel_agent/engines/llm_batch.py:247-268` | 联调断言 max_tokens、源配置和权限均未变 | 符合（16384 在真实模型上的效果尚未验证） | |
| 报告展示函数和断言状态、历史、保留率、条件召回率、误归属、对照误报、提问 token | `/home/niu/agent/src/oskernel_agent/reports/html_tree.py:1083-1131` | 渲染测试 | 部分符合（缺答对率、抽查缺额和被排除的函数） | |
| 成本不漏计，前缀缓存不夸大 | `/home/niu/agent/src/oskernel_agent/analysis/recall_check.py:246-261`；analyze 脚本 | e9289325 的提问用量 | 部分符合（H1 漏计；E1 尚未合并续跑日志） | |
| 不改生产权限和全局配置，不提交密钥，不新增依赖 | 配置都写在副本中 | 联调断言源配置未变 | 符合；验收用的是试验权限，没有验证生产权限 | |
| SUBSYS 与 VERDICT 两条路径都有覆盖 | — | VERDICT 没有召回路径测试，也没有真实运行 | 未验证（且存在 H1） | |
| 第二次验收的恢复 | resume_acceptance.py | 只有离线预检，本次只读复算 | 未验证 | |
| 独立执行验证、评分映射、无标记/等长注释/只收集标记的基线、自动查全、预算调度、RSI、攻击实验 | — | — | 未开展 | 后续 |

两组概念需要分开看。

- 标记召回不等于语义理解：第一次验收中 26/26 全部答对，复核仍发现并修正了 holdingsleep 短路条件被忽略的问题。
- 有源码支持也不等于已经计分或执行验证：所有断言仍保持 `execution_status=not_run` 和 `score_status=not_computed`。

## 六、实际运行的检查、复现结果与限制

已运行的检查：

1. 运行 `git status`、`git log` 和 `git diff`；完整阅读召回相关的已提交代码（`6ca5fb1`）和未提交的修改；阅读计划附件、全部研究文档和外部脚本。
2. 单元测试：`tests/test_recall_probe.py`、`test_read_canary.py`、`test_read_coverage.py`、`test_read_audit.py`、`test_llm_batch.py`、`test_recall_check.py`、`test_claim_review.py`、`test_evidence_plan.py`、`test_evaluation_assertions.py`，共 **180 项通过**（2.5 秒）。
3. 免费 OpenCode 联调（`OSKERNEL_TEST_OPENCODE=1`）：`test_read_audit_opencode.py` 2 项、`test_recall_probe_opencode.py` 2 项、`test_recall_check_opencode.py` 8 项，共 **12 项通过**（97.7 秒）。XML 保存在 `/home/niu/agent-recall-integration-20261101/audit-20261108/`。这是当前工作区（含最新的恢复修改）上的结果；没有包含 385 项中依赖额外报表环境和字体的那部分测试。
4. 离线只读分析：用 `run1.py`、`run2.py`、`run2b.py`、`compaction_check.py`、`resume_precheck_ro.py` 核对第四节的全部事实。没有运行 `resume_acceptance.py`，因为它即使不带 `--run` 也会改写 resume-plan.json。
5. 复现脚本：R1、R2b、R3/R3b、R4/R5、R6/R10、R11、R12，以及 lines.py，结果见第二节。R2b 使用真实 OpenCode 1.14.48 和本地假模型，不产生付费调用。
6. 用 `x86_64-linux-gnu-gcc-13 -fsyntax-only` 对比了 3 个内核文件原件和带标记副本的诊断输出，两者相同。由于缺少 RISC-V 头文件，这项检查不能代替真实编译。

本次产生的副作用：新建了本报告和 audit-20261108 目录；R2a 设计有误，留下了两个孤儿 OpenCode 进程，已由我手动终止；临时目录在 `/dev/shm/audit-20261108`。

限制：

- 没有调用付费 API，因此修正后真实模型的行为，以及 16384 输出上限在真实模型上的效果，都尚不清楚。
- 本机没有生产用的 opencode.json，P1 和 P5 无法核对。
- VERDICT 路径只做了单元级复现，没有跑真实 OpenCode 的 VERDICT 流程。
- R2b、M7 的触发条件依赖用量和超时，在真实运行中出现的概率没有量化。
- 审查范围以召回核对及其衔接代码为主；没有逐行复审 `evidence_plan.py`、`evaluation_assertions.py` 中与本轮无关的部分。

## 七、是否适合继续第二次验收剩余的一轮

按代码阅读，恢复路径中以下环节是正确的：

- 额度计算：已用覆盖补读 1 轮，剩余 1 轮；恢复后 `verify` 时额度为 0；claim revision 中可用补读轮数为 0。
- 合法报告与它的映射审计正确配对。
- 旧随机值会从提示中清除，补读使用新副本和新随机值。
- 去掉标记后 237 个文件逐字节一致。
- 剩余一轮如果再次失败，会抛出异常并停止，不会追加轮数。

H1（只涉及 VERDICT）和 M4（召回额度为 0，执行不到）不会影响这次只含 SUBSYS 的恢复；M2 只会影响状态标签，不会再消耗额度。

但是，在继续这次付费运行之前，建议先完成以下免费的小修正，或者明确接受相应的风险：

1. 在 `resume_acceptance.py` 中，把用真实交付校验器核对 `previous` 这一步移到写入 `resume-started.json` 之前（E3），并在 started 文件中记录当前代码版本：git HEAD 加未提交 diff 的哈希。这样做的原因是，前 23 次请求使用的是旧版代码。
2. 修复 M7，让超时时终止整个进程组；或者在运行结束后检查并清理孤儿 `.opencode` 进程。否则，复核会话一旦超时，可能会经由仍存活的外层代理继续产生付费请求。
3. 让 `analyze_acceptance.py` 分别按各自的 seq 汇总两段日志（E1）。日志会保留下来，所以这一步也可以在运行之后再做。
4. 明确接受一点：本次结果会受 H2、M1、M5、M6、M8 影响。具体是：process.c 中被引用的 3 个函数会被静默排除；对照仍是 user.c 中的测试函数，提示里仍有"定位补充"，这与前半段保持一致；对照题可以被推断出答案；判分过严；随机抽查很可能为零。更好的做法是先修正 H2 的披露和 M6 的规范化，再恢复运行，并把版本差异写进记录。

即使恢复成功，也只能说明"同一 SUBSYS 的剩余一轮及其后续提问和复核已经完成"，不能据此声称 VERDICT 路径、全部关键函数、语义正确性或整份研究计划已经得到验证。
