# ThreadX 前瞻性有限行为验证

**2026-11-20 更正家族归类。** 早先的职责预算实验已将 ThreadX portable core 登记为开发材料，旧提交为 `06dabb0ad0403f59889ce85eeb3d48dbd9d3759b`。逐文件读取两个版本后，197 个旧路径全部重合，196 个内容完全相同，仅 `common/inc/tx_api.h` 不同。当前八题证据清单涉及的 14 个实现文件全部与旧开发材料逐字节相同。ThreadX 归入项目开发家族。八题执行前固定的事实、16 次进程观测以及手册对照仍可作为限定条件下的行为证据。[旧开发划分](../../experiments/description_research/description_responsibility_budget/protocol.json) · [逐文件重合记录](/home/niu/agent-public-evidence-20261119/threadx-family-exposure-01.json)

更新：已从早于本实验发布的 Eclipse ThreadX API 手册整理八题解释，逐项与两次进程观测相符。自拟量表和手册行号已归档，人类独立审查记录仍为零。[官方手册对照与研究量表](public-materials-2026-11-19.md#threadx-八题的参考判断)

2026-11-19，在首次运行被测内核前固定了八个断言、调用参数、判断等式、预期观测和每题两次新进程的规则。八个断言均获得两次相同的原始观测，为另一个内核家族提供了可复查的执行标签。ThreadX 上的人类判断、模型判断和方法比较仍无数据。

## 来源与运行条件

使用 Eclipse ThreadX 发布标签 `v6.4.1_rel`，提交 `07eac307405dbf09d409844e31c37b0649d6c074`。宿主为 x86-64，编译器为 GCC 13。32 位 pthread 预检因缺少系统头文件失败。官方示例 Makefile 提供 `ARCH64=1` 分支，本实验用该分支构建上游静态库并链接公开测试程序。提前固定一个可用 CPU，保留默认 API 错误检查，使用一个自动启动的应用线程。进程在无外网、无宿主家目录的命名空间执行，观察阶段源码和二进制只读，每进程超时为 6 秒。[上游固定版本](https://github.com/eclipse-threadx/threadx/tree/07eac307405dbf09d409844e31c37b0649d6c074) · [官方构建规则](https://github.com/eclipse-threadx/threadx/blob/07eac307405dbf09d409844e31c37b0649d6c074/ports/linux/gnu/example_build/Makefile) · [上游许可](https://github.com/eclipse-threadx/threadx/blob/07eac307405dbf09d409844e31c37b0649d6c074/LICENSE.txt)

首次冻结在一个 Windows 批处理文件上退出。上游要求该文件检出为 CRLF，工作树比 Git 对象多 238 个换行字节。运行器现同时保存实际文件 SHA-256 和 Git 对象标识，只在上游明确声明且实际转换可逆时核对 CRLF。共核对 8,217 个跟踪条目，其中 195 个按声明转换换行，两个符号链接按链接文本核对。首个失败发生于编译前。[预检失败诊断](/home/niu/agent-threadx-evidence-20261119/initial-freeze-diagnostic.json) · [冻结协议](/home/niu/agent-threadx-evidence-20261119/finite-01/freeze.json)

冻结版本 SHA-256 为 `72dcdf8e5f89d388ef005adeb9c57b1d510ce9d519ee756158635462be9010a7`。每个进程须正常退出，且 stderr 依次包含对应题目的内核入口、应用线程入口和观测完成记录。两次观测向量一致后才将实际值代入公开断言。测试覆盖有效观测与预期不同的情况。此前没有外部带时间戳的预注册。

## 实际分项结果

下列数值在每题两次新进程中均相同。所有可等待操作均使用 `TX_NO_WAIT`。两个重复共享同一内核版本、二进制和配置。比较单位为一个 ThreadX 家族。[原始回执目录](/home/niu/agent-threadx-evidence-20261119/finite-01/execution) · [逐题独立复算](/home/niu/agent-threadx-evidence-20261119/raw-verification-01.json)

| 固定断言 | 实际返回或观测 | 有限判断 |
| --- | --- | --- |
| 普通入队 17、队首入队 29 后依次读出 29 和 17 | 首次 29，第二次 17 | 成立 |
| 容量为一的队列已存 13，再发送 34 仍成功 | 发送返回 11，取出 13 | 不成立 |
| 初值和上限均为一，ceiling_put 后还能连续获取两次 | ceiling_put 返回 33，两次获取分别返回 0、13 | 不成立 |
| 初值为零，put 一次后仅第一次获取成功 | 初始获取 13，put 后两次获取分别返回 0、13 | 成立 |
| 取走 0x2 后立刻再按 OR 取 0x2 仍成功 | 重取返回 7，另一位 0x4 仍可取，返回 0 | 不成立 |
| 先后设置 0x1、0x4 后，连续两次 AND 查询 0x5 均成功 | 两次返回 0 | 成立 |
| 同一线程获取互斥锁两次并释放一次，仍为所有者且计数为一 | 当前线程与所有者相同，持有计数 1 | 成立 |
| 从块池分配两块，归还第一块就恢复初始可用块数 | 两块地址不同，可用块仍比初始少一块 | 不成立 |

两次构建命令和 16 个被测进程均完成，没有补跑或剔除。独立核对从 stdout、stderr、退出码重新计算以上判断，核对 211 个构建输入、含 193 个对象的静态库和最终 ELF 中的移植与 API 函数符号。上游、冻结输入和编译副本源码哈希一致，模型请求为 0。程序写出观测后显式退出，结论限于表中的调用序列。优先级抢占、其他调度顺序、实时性、关闭流程和目标板行为仍未测量。

## 人工材料和下一步证据

ZIP 包包含完整固定源码、上游许可、测试程序、公开题目和一份空白答卷，导出器逐文件核对归档。两位审查者可分别填写范围、判断、充分证据和替代证据组合。收表入口核对版本、逐行引文和原始分歧。身份与独立性依赖本人声明，证据充分性的裁决需要人工完成。目前收到的答卷为 0。[人工审查包](/home/niu/agent-threadx-evidence-20261119/human-packet-01/threadx-review.zip) · [归档哈希](/home/niu/agent-threadx-evidence-20261119/human-packet-01/export.json) · [14 项免费检查](/home/niu/agent-threadx-evidence-20261119/evidence-review-tests.xml)

FreeRTOS 八题在观察后选取，继续用于开发。ThreadX 题目在执行前固定，API、题目和预期均由项目研究流程选择。已发现该家族的先前开发使用。公开仓库还存在预训练暴露的可能。两者均缺人工独立标注的证据召回分母。跨家族泛化、真实模型同预算收益、等 token 注释消融和与同版本正式成绩的比较仍待验证。

## 经编译器定位的证据清单

八题对应 19 条读取要求，涉及 14 个唯一文件范围。所有文件的通用源码解析状态均为 `partial`。对已经核过的 ELF，按每个函数的符号地址和大小查询 DWARF 行表，只取该编译单元和该原文件的记录，用 `addr2line` 另行核对入口。原文、编译用副本和历史构建输入的各文件哈希相同。清单给出最小到最大命中行的范围，这个范围包含中间行和宏展开附近的代码；它只约束固定 Linux/GNU 构建中要阅读的位置。[清单生成器](../../experiments/research_verification_20261119/threadx_plan.py) · [地址、行号及版本核对](/home/niu/agent-public-evidence-20261119/threadx-plan-01/bindings.json)

使用生产的外部清单入口和带断言的任务绑定后，读取审计已启用、缓存已关闭、14 个唯一范围进入任务。缺少实际模型读取回执时，八题都显示读取 0 条，全部保持 `not_verified`、`not_computed`。公开资料只有问题、判断范围和读取位置，主机侧保存答案。没有运行模型，也没有修改生产解析门槛。[可加载的公开清单](/home/niu/agent-public-evidence-20261119/threadx-plan-01/public/evidence-plan.json) · [47 项相关测试](/home/niu/agent-public-evidence-20261119/materials-plan-tests-01.xml)

复现时先用 `freeze --repo <固定检出> --output <新目录>` 产生版本，再用 `run --frozen <该目录> --spec-sha256 <冻结哈希>` 执行。每个冻结目录只允许一次执行。[执行与冻结](../../experiments/threadx_execution_20261119/run.py) · [原始回执复核](../../experiments/threadx_execution_20261119/verify.py) · [人工审查材料导出](../../experiments/threadx_execution_20261119/human_review.py)
