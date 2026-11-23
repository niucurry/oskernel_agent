# FreeRTOS 候选仓库：原生执行与测量边界

2026-11-17。目标是扩大可执行的客观评价候选，沿原计划补齐评测方控制的行为证据。此次不调用模型，不运行攻击，不生成比赛分数。新增仓库不是自动成立的独立测试集：家族独立性尚待复核，本阶段已查看源码并编写测试，永久标为 `execution_feasibility_development`。

## 固定来源与运行范围

来源为 [FreeRTOS-Kernel 官方仓库的固定提交](https://github.com/FreeRTOS/FreeRTOS-Kernel/tree/dbf70559b27d39c1fdb68dfb9a32140b6a6777a0)，V11.1.0 标签对应提交 `dbf70559b27d39c1fdb68dfb9a32140b6a6777a0`。本机目录 `/home/niu/agent-independent-data-20261117/FreeRTOS-Kernel`；`acquisition.json` 固定 811 个文件的完整清单及哈希，保留 MIT 许可和两个其他端口子模块未拉取的事实。不能称完整递归克隆。

使用上游未改动的 [POSIX 端口](https://github.com/FreeRTOS/FreeRTOS-Kernel/blob/dbf70559b27d39c1fdb68dfb9a32140b6a6777a0/portable/ThirdParty/GCC/Posix/port.c)、队列、任务、链表与 `heap_4` 实现，评测方提供配置和调用程序。没有用桩替代内核 API；仍是 Linux x86_64 POSIX 端口，不是 RISC-V／LoongArch 硬件、实时性或完整内核正确性验证。API 预期依据固定版本 `include/queue.h`、`include/semphr.h` 和实现，不能将本助手的解释称双人金标准。

代码在 `experiments/freertos_posix_20261117/`。复用既有 `bwrap` 隔离：无网络／宿主 home，执行时源码只读；GCC 13、`-Wall -Wextra -Werror`；编译 15 秒、每例 5 秒、地址空间 512 MiB、输出文件 1 MiB、禁止 core dump。配置固定 100 Hz tick、1 MiB 内核堆、抢占调度；测试进程分别创建，未安装依赖。

## 完整保留的两次运行

全部产物位于 `/home/niu/agent-independent-data-20261117/`。两次运行均在派发前冻结协议、源码、测试器、工具哈希和资源限制，结束后核验原件及副本；不复用或覆盖输出目录。

| 预定场景 | `posix-run-01`：协议 v1 | `posix-run-02-phases`：协议 v2 |
| --- | --- | --- |
| 队列 FIFO、满队列拒绝 | matched | matched |
| peek 不消耗消息 | matched | matched |
| 空队列零等待返回 | matched | matched |
| 二值信号量初始空及饱和 | matched | matched |
| 两块分配、内容、对齐、释放与堆统计 | matched | matched |
| 超过总堆容量的分配 | **5 秒超时，无输出** | matched |
| 释放 NULL | matched | matched |
| 高优先级任务阻塞、唤醒与消息交接 | matched | matched |

首次为 7/8 符合、1/8 未完成；第二次为 8/8 符合。**第二次不能覆盖首次超时，也不能证明偶发问题已经修复。** 二者是相同开发场景的不同测量版本，不是 16 个独立样本或评价方法准确率。

v2 仅改评测方测量：控制任务依次写 `api_started`、结构化 `api_observation`、`cleanup_started` 到 stderr，退出成功后才写最终 stdout。运行器分开保存 API 观测及进程状态。超时／非零退出始终未完成；即使 API 观测符合也不晋升为 matched；正常退出还要求最终 JSON 严格相等、阶段序列完整且一致。重复字段、缺阶段、相反结果、布尔值冒充数字均不接受。

## 诊断及证据限度

- `posix-diagnostic-strace-01`：对冻结原二进制跟踪一次，正常返回预期 JSON；不是首次超时根因证据。
- `posix-diagnostic-gdb-01`：预定 8 次均因隔离环境无 `/bin/sh` 而未启动被测程序。GDB 自身退出码 0 不能算程序通过，记录全部保留。
- `posix-diagnostic-gdb-02`：增加 GDB `set startup-with-shell off`，直接启动原二进制；固定 8 次均正常返回预期 JSON。3 秒中断取栈、5 秒总限额不变，未增加隔离挂载。调试改变时序，未复现不代表排除问题。
- `cancellation-diagnostic-01`：使用未修改的上游 `wait_for_event.c/.h`，以链接包装观测条件等待入口，并用 join 人为选择“取消完成后再发信号”的顺序。正常唤醒退出；取消后互斥锁忙；随后调用 `event_signal` 超时。三个预定诊断现象均出现，第三例的超时是阻塞观察，不能称 API 通过。

上游 `vPortCancelThread` 调用 `pthread_cancel → event_signal → pthread_join`；辅助等待函数没有取消时解锁的清理处理。诊断证明在本机所选顺序下辅助函数可阻塞，**尚未取得首次超时的线程栈，不能断言它就是首次超时的根因**。未修改上游代码，也未绕过调度器退出来制造通过。

## 当前检查与未完成项

- `preflight-tests.xml`：10 项通过；`phase-tests.xml`：最新 23 项通过，包含来源拒绝、准备失败落盘、输出不可覆盖、隔离资源限制，以及部分观测不得替代完成结果。测试数包含既有共用执行器检查，不能相加为新覆盖。
- `integrity-summary.json`：两次运行原始回执／已冻结文件哈希重核通过，811 个上游文件未变；原验收 237 个源码文件、报告和清单未变；受保护配置及上一阶段生产代码／测试哈希未变；无遗留 subject/bwrap/GDB/strace 进程。
- 原验收仍为 23+54=77 次请求，1,418,213 token，usage 77/77；本阶段 0 模型请求。原有 9 条读取缺口、核心 insufficient、不计分和 OpenCode 副本权限路径限制没有消失。
- 当前解析器对 9 个编译单元仅 `list.c`、POSIX `port.c`、`wait_for_event.c` 为完整 parsed，共识别 37 个函数；其余 6 个为 partial，包括 `queue.c`、`tasks.c`、`heap_4.c`。canary 插入器保持拒绝 partial 文件；识别出部分函数不能冒充完整解析或查全。

## Canary 编译兼容性对照

`canary_compatibility.py` 已完成一次预定三组编译，记录在 `canary-compiler-01/`。三组分别是原文、生产插入器生成的 canary、在相同位置放置等字节长度普通注释。仅选择原文完整解析的 3 个文件全部 37 个函数，实际插入 106 个 start/mid/end 标记；其余 6 个文件保留为不具备插入资格。函数选择用于兼容性检查，不是人工相关证据金标准。

派发前固定源版本、配置、插入位置规则、三组和编译参数。每次精确删除已生成完整标记块都能还原原文字节；普通注释保留行数和字节长度。私有映射为 0600，仅实验副本保留标记。三组在相同 `/work` 路径、`-O0 -g0` 和相同 9 个源文件下运行 27 次 `-E -P` 及 3 次严格编译，无失败／重试，没有执行被测程序或调用模型。

结果：9 个单元的预处理输出在三组间均逐字节相同；三个完整可执行文件也逐字节相同。`compiler-integrity-summary.json` 重新核验 3,359 个冻结文件、编译回执和二进制哈希；原件与受保护配置未变，无遗留进程。`canary-preflight-tests.xml` 为 40 项通过，含生产 canary／覆盖检查及实验预检；与前述 23 项范围重叠，不相加。

该结果支持**固定 POSIX 配置与当前插入位置下的编译兼容性**，不证明其他配置、6 个被拒绝文件的插入、实时调度等价或模型评价收益。普通注释只等字节，模型 token 长度未测；尚不是正式的等 token 模型控制组。

`parse-diagnostic.json` 保存 6 个 partial 文件的错误位置，不修改源码：错误包含宏修饰声明、多行宏等。已保存的 `-E -P` 输出中，这 6 个单元均可完整解析；反而 POSIX `port.c` 的预处理输出因系统头语法不完整，尽管其原文完整可解析。因此不能统一替换解析器，也不能把编译配置下的视图冒充全部原文／全部配置索引。

## 固定配置的编译视图索引

随后新增实验脚本 `compiled_index.py`，首次结果在 `compiled-index-01/`。它不改生产解析器，不插入标记。派发前冻结源码、配置、编译器和脚本；隔离执行 9 次带 GCC 行标记的 `-E`。仅清空行标记而不改变物理字节偏移／行数，保留其来源表；要求整个编译视图 AST 无错误，然后逐函数核对单一来源文件、单调行号、原文中唯一已有函数及开闭括号所在行。任何条件不满足都不建立绑定。

| 编译单元 | 原文／编译视图解析 | 已绑定函数 | 活跃但无法绑定 |
| --- | --- | ---: | ---: |
| tasks.c | partial／parsed | 47 | 5 |
| queue.c | partial／parsed | 28 | 0 |
| list.c | parsed／parsed | 5 | 0 |
| timers.c | partial／parsed | 0 | 0；当前配置 `configUSE_TIMERS=0`，本单元无活跃函数 |
| event_groups.c | partial／parsed | 10 | 0 |
| stream_buffer.c | partial／parsed | 23 | 1 |
| heap_4.c | partial／parsed | 10 | 0 |
| POSIX port.c | parsed／partial | 0 | 不进行绑定；编译视图解析失败 |
| wait_for_event.c | parsed／parsed | 5 | 0 |

总计 128 个绑定，其中包含 `xQueueGenericSend`、`xQueueReceive`、`xQueuePeek`、`pvPortMalloc`、`vPortFree`、`xTaskCreate`、`vTaskDelete`、`vTaskStartScheduler`、`vTaskEndScheduler`。**不是全部相关证据召回率，也没有据此给 partial 文件发放生产插入资格。** 每个绑定明确 `insertion_authorized=false`，含原文片段、编译片段和全文件哈希。

六个活跃但无法绑定的函数为 `vTaskResume`、`xTaskResumeAll`、`xTaskIncrementTick`、`xTaskCheckForTimeOut`、`prvIdleTask`、`xStreamBufferGenericCreate`，均为 `no_unique_original_body`，保留原始范围和原因；不能视为函数不存在。外部头文件函数与原文中尚无绑定函数另列，不把配置排除和映射失败混为“无实现”。

`index-preflight-tests.xml` 52 项通过。审查后补强索引脚本及取消诊断脚本的收尾：最终源码读取失败不能掩盖原错误，完整性异常落盘为 `integrity_failed`，包含故障注入的 `index-delivery-tests.xml` 最新 54 项通过。该收尾修改只做离线测试，历史首次运行及其冻结脚本不重跑、不覆盖。`index-integrity-summary.json` 重核 856 个冻结文件，并从全部原始预处理回执重新计算出相同索引。

## 宏密集文件的编译器验证插入原型

新增 `compiled_canary.py`，明确为外部实验原型，不修改生产 `prepare_canary` 或 `checks.inventory`。原型不将 `partial` 改写成 `parsed`，也不把索引标志直接当许可：先重核索引全部文件、源码、配置、编译器、原始预处理回执及 128 个绑定，再只选择原文已有完整函数子树且对应当前配置活跃行的位置。6 个活跃未绑定函数、系统头解析失败、配置未启用和原文无绑定范围继续留档。

固定候选为 **128 函数／361 位置／7 文件**；另有 19 个原候选位置不在当前配置活跃行，明确省略，不替换位置到成功。7 文件包括 5 个原文 partial 单元（任务、队列、事件组、流缓冲区、堆）和原文完整解析的链表、等待事件辅助文件。POSIX port 在此次编译视图失败，未加入本原型；之前 37 函数的对照与本次有重叠，不相加成独立样本。

派发前冻结三组及 39 个命令：先在新隔离副本中执行 9 次原文 `-E`，要求逐字节复现索引的编译视图；随后生成新随机值，精确检查移除标记能还原原文，普通注释保持字节长度；最后运行 27 次 `-E -P` 和 3 次严格编译。插入前重核原文件哈希，重复随机值直接失败；不重新抽样或静默重试。私有清单永远标为 `provisional_before_compiler_comparison`，最终是否观察到兼容性由独立 `result.json` 决定，不能只凭清单使用。

完整保留两个输出目录：

- `compiled-canary-01`：9 次原文预处理复核完成，随后因脚本误将 `opener` 参数传给 `Path.open()` 而失败，三组编译尚未开始。失败、冻结脚本、原始回执与三组未准备状态均保留；不能计为兼容性成功。此前 62 项检查没有覆盖真实私有清单写入，此缺口如实记录。
- 修复为 `os.open(O_CREAT|O_EXCL, 0600)` 加 `os.fdopen`，增加真实写入、权限与禁止覆盖检查。`compiled-canary-fixed-tests.xml` 最新 **63 项通过**，包括索引篡改、原文变化、重复随机值、复现视图变化及准备失败等。
- `compiled-canary-02`：修复后的首次完整对照，39 个预定命令全部完成。9 个预处理输出在三组之间逐字节相同，三个完整二进制逐字节相同。没有执行 subject 或调用模型，也没有修改校验阈值。

`compiled-canary-integrity-summary.json` 复核 2,574 个冻结文件、39 个回执、私有清单权限以及随机值与上一轮不重复。二进制没有 canary 前缀或随机值，811 个原文件与来源索引未变，受保护配置和此前生产模块／测试版本未变，无遗留执行进程。原型失败和普通 POSIX 首次超时是不同记录，均未被后续成功覆盖。

这支持固定编译配置下、这些已绑定函数和位置的插入兼容性；**生产仍拒绝原文 partial 文件**，没有接入真实模型流程。模型 token 长度仍未测，0 模型请求，不是 canary 增益、方法准确率或完整仓库正确性结果。

## 下一阶段优先项

准备有限先导实验的可审查材料：固定客观题目、执行真值的适用范围和失败记录、方法及上下文对照、全部预算和停止条件。宏密集文件原型尚需作为显式外部验证结果接入实验流程，不能自动替换生产门槛。真实模型运行器及免费联调完成后，才提交具体的新付费请求范围供用户确认；当前不调用原验收 runner，不沿用其已耗尽授权。

尚无新仓库上的模型判断、独立人工金标准、同预算方法比较或可信计分；这些仍是论文证据缺口。现有 FreeRTOS 材料为已观察和改进过的开发数据，不能重新命名为独立验证集。
