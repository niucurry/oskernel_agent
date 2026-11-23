# 独立执行验证的第一组开发实验：睡眠锁

> 当日后续：已完成[显式执行证据接入和冻结版本复现](execution-integration-2026-11-14.md)，下面保留首组开发实验发生时的状态和局限。

在[第二次真实验收续跑](recall-check-resumed-2026-11-14.md)封存后，按原计划推进独立执行证据。此实验不调用模型、不增加验收轮数、不改原仓库或已交付报告，不进行攻击实验。它完成了一个有版本绑定的函数级执行记录及分项结果，**尚未接入生产自动执行器，也不是完整内核运行或比赛评分**。

## 实验机制与可信边界

评测端脚本从原仓库 `kernel/sleeplock.c` 按语法解析的完整行范围，逐字节提取 `initsleeplock`、`acquiresleep`、`releasesleep`、`holdingsleep`；保留原始 `sleeplock.h`、`spinlock.h`、`types.h`、`config.h`。四个函数体没有重新实现，也没有布置标记。提取片段哈希、原文件哈希、头文件哈希、测试程序哈希、清单快照和实际报告文件哈希均落盘。

`initlock/acquire/release/myproc/sleep_on_chan/wakeup` 由评测方固定的桩函数提供。`struct proc` 仅建模被测函数使用的 pid；真实调度、CPU、中断、原子指令与多核互斥不在本实验内。测试条件和预期观测先写入 spec.json，再编译执行。测试不是模型自行生成或宣称通过的。

使用已有 GCC 13，以 `-std=c11 -O0 -Wall -Wextra -Werror` 编译。编译及每个测试均在已有 Bubblewrap 的独立 user/network/PID/IPC/mount 命名空间中执行：不挂载宿主 home/config，清空环境，无网络访问，只挂载系统编译运行库与实验目录；设置 CPU、地址空间、文件大小、描述符和墙钟时间限制。另实际检查沙箱内 `/home/niu` 不存在。记录命令数组、退出码、stdout、stderr、耗时；超时杀进程组。

这不是任意参赛代码的安全执行平台审计。它只是当前已读、固定源码上的有限开发实验；桩函数也是实验假设，不能把模拟等待的结果推断成内核调度正确。

## 观测与分项结果

| 分项 | 输入及依赖条件 | 真实观测 | 可支持的限定结论 |
| --- | --- | --- | --- |
| 初始化 | locked、pid 初值为 99；初始化阶段独占对象 | 两字段变 0；名字正确；调用 initlock，没有 acquire | 初始化字段赋值与桩环境下的调用顺序符合预期 |
| 空闲获取 | locked=0，当前 pid=7 | acquire → myproc → release，最终 locked=1、pid=7 | 该路径写入当前持有者 |
| 等待重检 | 初始占用；第一次模拟唤醒仍占用，第二次解除 | 两次 sleep_on_chan 后才写入 pid=7 | while 会重新检查状态；不证明真实并发下不会丢唤醒 |
| 持有者释放 | 当前 pid 与持有者均为 7 | 两字段清零后 wakeup；没有调用 myproc | 该直接调用路径按先清状态后唤醒的顺序执行 |
| 非持有者直接释放 | 持有者 pid=9，当前 pid=7；调用方没有额外校验 | 同样清零并唤醒，没有调用 myproc | 函数内部不检查当前 pid；尚未证明正常调用者能触发错误 |
| 持有判断 | locked=1、pid=7，当前 pid=7 | 返回 1 | 该条件下判断为持有 |
| 非持有判断 | locked=1、pid=9，当前 pid=7 | 返回 0 | 该条件下判断为非持有 |
| 短路边界 | locked=0、pid=0，当前进程指针为 NULL | 返回 0，myproc 调用次数为 0，无崩溃 | locked=0 时右侧表达式未执行 |

8 个场景均匹配预设观测。**这不是八项代码质量通过**：例如非持有者释放的预期就是观察到缺少函数内部校验。四个分项仅有指定条件下的行为证据，数值分数保持 `not_computed`。

最后一例是具体诊断价值：验收最终报告中 `d26cd2f66b2ec6dd945d` 这条说法获得两位源码复核员支持，但其“无当前进程上下文调用会空指针”没有限定 `holdingsleep` 的 locked 必须为真。执行证明在 locked=0 的合法短路路径中没有调用 myproc，更没有解引用。此结果说明该表述需要补充条件；不宣称其他路径不存在空指针风险，也不替代完整调用约束分析。

原始 tree.json 及其 supported、insufficient、not_run 原样保留。新反例保存在独立结果中，不倒写成“本轮真实验收已经通过执行验证”。

## 可复查产物

项目外目录：`/home/niu/agent-execution-validation-20261114/`，没有新依赖。

- [执行脚本](/home/niu/agent-execution-validation-20261114/run_execution.py)、[固定测试程序](/home/niu/agent-execution-validation-20261114/harness.c)。
- [最终结果](/home/niu/agent-execution-validation-20261114/run-a7d8b34d/result.json)、[冻结条件和哈希](/home/niu/agent-execution-validation-20261114/run-a7d8b34d/spec.json)。
- [短路边界原始执行记录](/home/niu/agent-execution-validation-20261114/run-a7d8b34d/holding_unlocked_no_process.json)、[构建记录](/home/niu/agent-execution-validation-20261114/run-a7d8b34d/build.json)。
- [免费测试 XML](/home/niu/agent-execution-validation-20261114/tests.xml)：3 项通过，覆盖错配源码快照、错配报告在执行前拒绝，以及原始记录与结论绑定。8 个行为场景另列，不能与 3 项框架检查混为一个准确率分母。

源码全文件快照前后一致；测试 spec 和原报告哈希未变。前一份开发运行 `run-7f8fec14` 也保留；最终运行增加实际断言绑定和沙箱目录可见性检查，不是为获得更好模型结果而重试。

复现（每次创建新实验产物，不调用 API）：

```bash
cd /home/niu/agent
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src \
/home/niu/agent-recall-probe-20261029/venv/bin/python \
/home/niu/agent-execution-validation-20261114/run_execution.py \
  --repo /home/niu/agent-recall-probe-20261029/original/T202510486995194-334 \
  --plan-snapshot /home/niu/agent-recall-integration-20261101/acceptance-fa1a8acf/resume-plan.snapshot.json \
  --report /home/niu/agent-recall-integration-20261101/acceptance-fa1a8acf/tree.json
```

## 下一步与研究口径

1. 将评测方执行记录按清单、源码、断言版本和适用条件接入生产报告；保留源码支持、执行反例、未覆盖部分等相互独立状态，不把若干用例匹配升级为整条断言证明。
2. 增加可复现的真实内核构建/运行及并发条件；明确调用者前置条件和实际错误可达性。当前函数桩测试不足以证明互斥、丢唤醒或性能。
3. 在正式评分细则与人工确认的映射可用后再计数值分；目前的分项是行为证据表。
4. 为论文准备独立验证集、人工金标准和同预算消融。这个测试是看到实际错误后写出的开发案例，不能作为独立测试集准确率，也不能单独证明方法有效或达到顶刊贡献要求。
