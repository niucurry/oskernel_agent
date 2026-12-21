# 内核功能与项目亮点的双模型复核

[工作区总览](../../data/output/kernel_judge/index.html) · [汇总数据](../../experiments/standard_evaluation/judging/results.json) · [复现步骤](../../experiments/standard_evaluation/judging/README.md) · [标准与逐条依据](kernel-standard-2026.md)

本轮把模型用于证据审核，全程不需要人工给仓库发现打标签。研究者负责定义标准、确定源码范围和改进检索。两个模型各自读代码、给理由并引用具体行。程序检查引用、路径和第三方归属，最后决定哪些结论可以采信。真实内核上的一致率只描述两位评审的意见。正确性另用具有输入输出观测的程序对照检查。

## Kairix 的结论

评估版本为 [Kairix fbe3ce5](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/tree/fbe3ce550e622265babd347996f92b8abc9dc2fa)。首轮覆盖 84 项源码标准，其中 82 项送审，DV-A2 缺少可提交的源码证据，AR-A2 从 AR07 与 AR08 的独立架构入口推导。首轮之后，对九项补充了 Rust 调用、回调归属或标准定义。系统分别保存两批结果，诊断视图中每项只取一次，明确列出采用复审的九项。没有执行参赛代码，15 项运行与工程验收不在本轮结论内。

| 评审范围 | 已支持 | 部分实现 | 明确缺失 | 待证 |
|---|---:|---:|---:|---:|
| 首轮核心 62 项 | 24 | 0 | 0 | 38 |
| 补证后核心 62 项 | 28 | 1 | 0 | 33 |
| 补证后扩展 19 项 | 3 | 0 | 1 | 15 |
| 补证后机制 3 项 | 2 | 0 | 0 | 1 |

### 具体反证及其边界

- **SY04 进程用时统计，部分实现，P2 / D3。** 首轮双方对统计口径有分歧。复审加入了[启动时刻的赋值](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/blob/fbe3ce550e622265babd347996f92b8abc9dc2fa/os/src/task/process.rs#L1513)和 [getrusage(2) 对 ru_utime 的定义](https://man7.org/linux/man-pages/man2/getrusage.2.html)。两方均确认 [RUSAGE_SELF 分支](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/blob/fbe3ce550e622265babd347996f92b8abc9dc2fa/os/src/syscall/time.rs#L500)用当前时刻减去启动时刻，填入用户态 CPU 用时字段。统计结构能写回，但进程睡眠也会增加经过时间。该结论限于所选接口与分支。
- **FS-A1 文件页缓存统计，扩展缺失。** [meminfo 读取逻辑](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/blob/fbe3ce550e622265babd347996f92b8abc9dc2fa/os/src/fs/procfs/meminfo.rs#L51)将 cached_kb 固定为 0 并格式化进入 Cached。[proc_meminfo(5)](https://man7.org/linux/man-pages/man5/proc_meminfo.5.html)将此字段定义为文件页缓存占用。核心项 FS12 另行通过，[空闲页统计](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/blob/fbe3ce550e622265babd347996f92b8abc9dc2fa/os/src/mm/frame_allocator.rs#L1220)随分配器状态变化。这里只确认有动态数据来源，未实测数值精度。
- 分级沿用[原研究规则](kernel-evaluation-study.md)。P1 表示明确不支持、固定伪结果或整项缺失，P2 表示其他部分反证。D1 为直接证据，D2 涉及函数内条件，D3 需要跨函数或文件取证。扩展缺失单列。优先级和难度是研究定义，赛规没有指定这套分数。

### 可计入项目的增量

| 条目 | 相对基础能力增加了什么 | 采信依据 |
|---|---|---|
| MM-A3 写时复制 | 在 MM07 缺页分派之上，分辨共享页，为写入方建立独立映射 | [写故障分派](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/blob/fbe3ce550e622265babd347996f92b8abc9dc2fa/os/src/trap/mod.rs#L285)、[检查共享并替换页帧](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/blob/fbe3ce550e622265babd347996f92b8abc9dc2fa/os/src/mm/vm_set.rs#L1129)、[页复制](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/blob/fbe3ce550e622265babd347996f92b8abc9dc2fa/os/src/mm/frame_allocator.rs#L1091)、[更新页表](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/blob/fbe3ce550e622265babd347996f92b8abc9dc2fa/os/src/mm/vm_set.rs#L1171)。功能证据含库调用，增量只用项目代码 |
| FS-A6 目录项缓存与回退 | 在 FS14 路径解析之上，按路径键查缓存，未命中时回退并回填 | 同一解析函数中的[查缓存](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/blob/fbe3ce550e622265babd347996f92b8abc9dc2fa/os/src/fs/vfs/path.rs#L518)、[后端查找](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/blob/fbe3ce550e622265babd347996f92b8abc9dc2fa/os/src/fs/vfs/path.rs#L568)和[写回同键](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/blob/fbe3ce550e622265babd347996f92b8abc9dc2fa/os/src/fs/vfs/path.rs#L581)。尚未实测命名空间变更后的缓存一致性或性能 |

SC-A3 多核均衡仍待证。[入队目标选择](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/blob/fbe3ce550e622265babd347996f92b8abc9dc2fa/os/src/task/manager.rs#L1900)考虑了亲和性和负载，[取任务](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/blob/fbe3ce550e622265babd347996f92b8abc9dc2fa/os/src/task/manager.rs#L1106)所示路径使用本核队列。按现有 SC-A3 的要求，还要确认如何按负载选择迁移来源。两方对机制是否足够存在分歧。此处的参考为 [Linux 调度域的负载均衡](https://docs.kernel.org/scheduler/sched-domains.html)，判定范围不涵盖所有可行的调度设计。

### 范围和归属

[快照脚本](../../experiments/standard_evaluation/judging/kairix.py)只提取内核构建相关的 os、polyhal、lwext4_rust 和 patches。未将用户态系统调用封装、工具与压测程序当作内核入口。索引包含 4,831 个源码文件，4,632 个归入第三方，10 个归属待定。按项目目录和[仓库说明](https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776/-/blob/fbe3ce550e622265babd347996f92b8abc9dc2fa/README.md)将 os/vendor、os/sunset、polyhal、lwext4_rust 和 patches 作为第三方，os/src/devices 与 os/src/drivers 保守标为待定。归属映射能替换，替换后必须重新冻结证据。这里的项目归属只用于工程增量评价，不推断作者或原创性。

## 复核协议

1. 从原评判结果重建有界调用路径。冻结标准、源码与归属摘要、检索片段、分支条件、初筛结果。对评审仅展示要求、代码和证据类型。答案、对照预期、初筛结论及另一位评审的意见都不进入问题。开放亮点只评初筛提出的候选，未穷举仓库所有创新。
2. Codex CLI 0.179.0 使用 gpt-6-astra，Antigravity CLI 1.6.1 使用 gemini-4-neon-medium。两位评审在独立临时目录内按相同规则读同一批证据，题目顺序相反。每条功能有两个子要求，机制另核增量。每项输出支持、反证或待证，以及本题行号和理由。该设计只缓解部分位置影响，共享检索仍可能造成共同误判，参见 [MT-Bench 评审偏差分析](https://arxiv.org/abs/2306.05685)。
3. [汇总器](../../src/oskernel_agent/evaluation/judging/consensus.py)要求两个子项分别取得一致意见和有效证据。双支持、双反证、支持与反证并存，分别对应已支持、明确缺失和部分实现。缺证、冲突、未连接的补充检索或无效回答保持待证。入口注册行不能单独证明功能。模型理由完整保留，路径检查独立运行。
4. 功能计算允许使用已接入的第三方实现。亮点要求基础功能及增强机制成立，且两方都认可增量、各自引用中有实质状态改变。增量引用逐一检查文件和调用归属，任何第三方或归属不明的引用均不计入项目亮点。普通扩展功能不自动加分。
5. 仓库双评没有使用人工真值。来源范围、检索词、补充上下文和评分规则仍由研究者设计。摘要和台账提供本地一致性校验，没有第三方签名。评审工具出现 CLI 错误时不计票，只有结构或行号无效的回答可按原题重试一次。

### 实际评审量

| 范围 | 条目送审数 | 功能子项原始一致 | 双方都明确表态时一致 | 增量一致 |
|---|---:|---:|---:|---:|
| [Kairix 首轮](../../data/output/kernel_judge/kairix/report.html) | 82 | 149/164 | 110/111 | 3/3 |
| [Kairix 定向复审](../../data/output/kernel_judge/focus/report.html) | 9 | 17/18 | 16/16 | 2/3 |
| [SC7](../../data/output/kernel_judge/sc7/report.html) | 20 | 37/40 | 36/36 | 1/1 |
| [MossOS](../../data/output/kernel_judge/mossos/report.html) | 17 | 32/34 | 28/28 | 无候选 |
| [可执行对照及基础项](../../data/output/kernel_judge/programs/report.html) | 87 | 146/174 | 132/143 | 6/6 |

原始一致含双方均待证。Kairix 首轮 149 个一致子项中有 39 个属于双方待证。两个模型各有 39 条有效批次回执，共 78 条，另有 4 次失败记录，续跑仅补齐缺失批次。连接测试和未采用的试准备目录不进统计。两个模型共同认可增量，也可能因归属或基础条件不足而被挡下。

SC7 与 MossOS 复用已存的初筛报告，范围仅覆盖发现、复核队列、发生变化的判定及所需基础项，不能当作整仓得分。SC7 的 FS12 在 kernel/fs/fs.c 第 234 至 239 行按条件创建节点，MemFree 固定为 935008 kB，分为 P1 / D2。SC05 在 kernel/process.c 第 552 至 566 行选择到期线程并使其回到可运行态，复核通过。MossOS 的 FS02 缺少充分的读取调用证据，仍待证。

## 可执行对照如何评价审核质量

沿用[既有编译实验](kernel-evaluation-study.md)的 78 个有状态程序与 3 个 meminfo 程序，将输入对应的观测序列与预期序列逐一比较。额外 6 个 SC05 基础项仅用来检查亮点前提。样本难度沿用构造时的分组，和从实际引用推断的取证难度分开。表中检出包含部分实现和明确缺失。

| 样本 | 数量 | 原联合路径方法 | 双模型与证据检查 |
|---|---:|---|---|
| 行为符合预期 | 31 | 31 支持 | 30 支持，1 待证 |
| D1 直接反证 | 5 | 5 检出 | 5 检出 |
| D2 局部逻辑 | 32 | 4 检出，4 误通过，24 待证 | 8 检出，24 待证 |
| D3 跨函数或文件 | 13 | 9 检出，4 待证 | 7 检出，6 待证 |
| 全部异常样本 | 50 | 18 检出，4 误通过，28 待证 | 20 检出，0 误通过，30 待证 |

四个句柄偏移错误由误通过转为待证。动态 meminfo 正例有一个转为待证。D3 的检出减少两例，结果不能支持“难度越高收益越大”。对照由有限的变换族构造，不外推真实内核的准确率。

四个库读写正例均获功能支持。六个调度结构对照的增量意见与程序组成全部相符，三种项目机制获双支持，三种库实现或转发获双反证。前者的简化 switch_to 只改变当前任务编号，两位评审对其能否证明真实任务交接意见不同。因此正式亮点获批为 0/3，库机制误计为 0/3。该对照能检查归属判断，无法验证完整内核调度交接的端到端召回。

## 补证与离线重评分

Kairix 的 9 项补证使用[专用检索脚本](../../experiments/standard_evaluation/judging/focus.py)。它按固定版本检查 Rust 函数、调用点和回调接收类型，补充了缺失的缓存未命中分支、写故障链和时间定义。两位模型独立重新读取这 9 项，既有意见未发送给它们。该复审属于观察首轮后的定向诊断。

另有一次仅改汇总器的离线重评分。v1 要求全部引用同时位于同一可达路径，容易把备用示例和单独的分支分隔符当成操作。v2 忽略无操作的分隔符，仅在双方共同引用且锚点命中既有标准操作时缩减冲突背景。缓存命中和未命中允许分支互补，要求同函数、同缓存、同路径键的查询和回填均被双方引用，未命中回填与查询的分支约束相容。第三方归属检查仍覆盖全部增量引用。

相同回答下，Kairix 首轮核心支持由 19 项变为 24 项，补证轮的 FS14 与 FS-A6 由待证变为支持，MossOS 的 MM-A2 与 IP04 也由待证变为支持。SC7 及 81 个对照的最终状态不变。[原汇总](../../data/output/kernel_judge/strict-v1/summary.json)与[新汇总](../../experiments/standard_evaluation/judging/results.json)分开保存。规则改进使用了本次诊断样本，尚未在新仓库上验证泛化效果。
