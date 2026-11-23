# 六条历史结论的分项执行开发实验

固定 `acceptance-fa1a8acf` 原报告的全部六条普通结论。`protocol.json` 在本轮执行前列明 12 个场景、预期 JSON、原文/源码/清单版本、结论关系和未验证部分。原报告及旧 8 场景实验保持不变。这不是独立测试集、模型准确率或完整内核实验。

`run.py` 逐字提取 6 个自旋锁和 4 个睡眠锁函数，使用原始锁结构头文件。CPU／进程结构只保留本测试需要的字段，硬件中断为状态桩，panic 为捕获字符串后 longjmp，调度器不模拟。GCC 的原子操作和屏障在 x86_64 主机实际编译，但不据此验证目标架构的弱内存行为。

复用 `../execution_validation_20261114/run.py` 的 bwrap 隔离与资源限额：无宿主 home／网络，执行阶段源码及程序只读；编译 15 秒、场景各 5 秒、CPU 10 秒、地址空间 512 MiB、输出 1 MiB。运行前保存协议、源码、原文提取、编译器、运行器及辅助模块版本；不重试或覆盖已有目录。旧脚本入口仍保持原 8 场景协议。

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src \
/home/niu/agent-recall-probe-20261029/venv/bin/python \
  experiments/claim_execution_20261116/run.py \
  --repo /home/niu/agent-recall-probe-20261029/original/T202510486995194-334 \
  --report /home/niu/agent-recall-integration-20261101/acceptance-fa1a8acf/tree.json \
  --plan-snapshot /home/niu/agent-recall-integration-20261101/acceptance-fa1a8acf/resume-plan.snapshot.json \
  --output /home/niu/agent-claim-execution-20261116/NEW-RUN
```

已经执行的 `run-01`：12/12 观测符合预设，模型请求 0。六条原结论中，3 条有有限观测，1 条复现已知短路反例，2 条仍 `not_run`。没有任何整条结论被升级为全面验证；源码核心项仍 `insufficient`，分数 `not_computed`。

结果和限制见[分项研究记录](../../docs/research/claim-execution-2026-11-16.md)。
