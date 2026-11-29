# FreeRTOS 有限行为先导材料

`prepare.py` 只离线核验既有执行证据并导出 8 个开发题目，不发模型请求、不启动新内核测试、不计算比赛得分。

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src \
/home/niu/agent-recall-probe-20261029/venv/bin/python \
experiments/freertos_pilot_20261117/prepare.py \
  --evidence-root /home/niu/agent-independent-data-20261117 \
  --output /path/to/new/task-pack
```

输出必须是新目录且与证据根目录分离：

- `public/tasks.json`、原执行版本的 `harness.c` 与 `FreeRTOSConfig.h`：题目、具体条件和形式等式，不含派生标签或原始执行输出。
- `private/derived-oracle.json`：由严格 JSON 类型比较计算的有限行为标签，附两次历史运行的状态、观测、回执和各自测试程序哈希。首次超时没有被删除。
- `independent-review-template.json`：空白审查表；未伪造人工身份或判断。
- `manifest.json`：全部来源版本与角色、仍未完成的研究条件；`paid_run_ready=false`。

首次包为 `/home/niu/agent-freertos-pilot-20261117/task-pack-01/`，8 题、4 真／4 假，9 项导出检查通过。真值只对应列出的字段等式和固定条件；题目是在看到开发运行后选择的，平衡标签不代表缺陷发生率。它不是独立测试集、完整代码正确性评价或已经完成的方法实验。

`report_contract.py` 冻结逐题清单和判断提取规则。`local_run.py --method {author,review,state-driven} --evidence /home/niu/agent-independent-data-20261117 --contract /home/niu/agent-freertos-pilot-20261117/report-contract-01 --output /path/to/new/run` 在独立网络命名空间中启动脚本模型和真实 OpenCode。每组共享一个请求前预算账本。三组结果、早期失败和可核验文件见[联调记录](../../docs/research/freertos-report-2026-11-18.md)。真实模型先导须另行确认，原验收额度已耗尽。

2026-11-23 版用同一套公开材料生成模块描述、逐项断言与评委 HTML。A 只派发一次作者会话，B 用两个互盲会话复核全部八项，C 根据状态分配十六份核验额度。C 的执行观测与开发标签共享固定测试程序，先导只检验这一配置。各臂最多 44 次请求、220 万总 token、单次输出 16,384 token（`thinking.type=disabled`）、MCP 80 步与 20 分钟。附加配对使用首个冻结评价项，在同一位置插入等 token 普通注释或 Canary，两次请求共享 32 万总 token 上限。

生产 SUBSYS 和 VERDICT 的核验额度由 `AGENT_VALIDATION_BUDGET` 设置，默认每份报告 6 份。`AGENT_EXECUTION_CASES` 可显式指定评测方的有限执行清单，格式见 [validation_execution.py](../../src/oskernel_agent/engines/validation_execution.py)。`AGENT_COMPILED_INDEX` 指向评测方的 GCC 预处理索引目录。符号定位要求源码快照匹配，索引保留未绑定函数。

`study.py freeze` 沿用 evidence、contract、pack、output 参数，并通过 `--tokenizer` 接收该模型官方 tokenizer.json，离线匹配两份输入。冻结后用 `study.py rehearse --study DIR` 做本地联调。获批的真实运行使用 `execute-approved` 和同一份 proposal 的 SHA-256。
