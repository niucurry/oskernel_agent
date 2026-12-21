# 2026 年操作系统设计赛内核实现赛道评判标准

版本 `contest-kernel-2026.1`，资料核对日期 2026-12-18。此表直接从[可执行标准](../../src/oskernel_agent/evaluation/standards/2026/)生成。

## 使用方法

1. 以评审说明第 2 页第四节列出的十个能力域组织证据。赛规给出目标，表中的接口选择、拆分、归一化公式和验证方法由研究者制定。文中的“核心”指本研究选取的基础检查。
2. 每行两项源码检查共用该行依据，分别在实现路径上取证。验收目标描述还应核对的行为。规则命中只说明找到了这两步，不能单独证明通过运行验收。运行项需要外部记录。
3. POSIX.1-2024 用作可移植接口契约。涉及原始系统调用和 Linux 扩展时采用 Linux ABI 与 man-pages。体系结构和设备专用条目使用相应架构或设备规范。Linux 内核文档和工具示例只提供可选实现或测量方法，不限定数据结构、函数名、调度器或驱动。
4. 源码检查分为基础、兼容扩展和工程机制。符合常规接口的扩展独立展示。工程机制只在满足关联基础项、能证明增量来自项目代码时列为亮点候选。没有性能对照时不声明加速。

## 计量和证据规则

- **分域归一化**　按能力域单列基础实现数除以适用基础项数，证据不足保留在分母。扩展、运行记录及亮点分开，不折算比赛成绩。此公式属研究口径。 [R2][R2]、[T3][T3]、[T4][T4]
- **通用性与取证难度**　固定测试输入的伪造结果需要路径反证。合法常量、平台选择和未检索到的代码不作为违规结论。P1/P2 和 D1–D3 是研究分组。 [R2][R2]、[R3][R3]、[R4][R4]
- **工程增量**　基础及兼容扩展本身不自动计亮点。与已实现基础项相比，另有项目机制且证据可定位时才列候选。已接入的第三方计入功能，增量归属按本研究要求排除第三方。 [R1][R1]、[R3][R3]、[T2][T2]、[T4][T4]
- **运行范围**　初赛检查两种 QEMU，决赛再检查两种真机。外部记录需绑定索引、标准、输入与可核对的产物。以下验收场景和记录格式是研究设计。 [T3][T3]、[T4][T4]、[T7][T7]、[R3][R3]

初赛目标为 QEMU RISC-V64 和 QEMU LoongArch64。决赛还需 VisionFive 2 和 2K1000LA 两块开发板。技术方案第 3 至 4 页的测例占比用于比赛阶段计分，不能套用到源码条目覆盖率。两份文件未规定十个能力域的固定分数权重。 [R2][R2]、[T3][T3]、[T4][T4]、[T7][T7]

## K01　Linux 系统调用兼容性

评审说明 四.1、三.5。[R2][R2]

| 编号与性质 | 两项源码检查 | 语义及验收目标 | 依据 |
|---|---|---|---|
| **SY01 系统调用号分派**<br>基础 | 1. 从执行上下文或参数取得系统调用号<br>2. 根据调用号选择处理函数 | 按目标架构取得调用号并分派到对应处理路径，区分系统调用入口和普通函数调用。 | [R2][R2]、[man-syscall][man-syscall]、[entry][entry] |
| **SY02 读取系统时钟**<br>基础 | 1. 取得动态时间值<br>2. 向调用方写入时间数据 | 读取实际时钟状态并按所选接口的数据结构交给调用方。 | [R2][R2]、[posix-clock_gettime][posix-clock_gettime]、[man-clock_gettime][man-clock_gettime]、[man-gettimeofday][man-gettimeofday] |
| **SY03 报告系统标识**<br>基础 | 1. 构造或读取系统标识信息<br>2. 向调用方交付标识信息 | 构造并返回包含系统名、版本及机器类型等字段的系统标识。合法的常量字段不自动构成缺陷。 | [R2][R2]、[posix-uname][posix-uname]、[man-uname][man-uname] |
| **SY04 读取进程时间统计**<br>基础 | 1. 取得进程或线程的计时数据<br>2. 向调用方传递统计数据 | 使用所选接口约定的时间单位和统计对象，向调用者提供进程或线程用时。 | [R2][R2]、[posix-times][posix-times]、[man-times][man-times]、[man-getrusage][man-getrusage] |
| **SY05 获取进程资源限额**<br>基础 | 1. 按资源类型或编号选择限额<br>2. 读取当前限额并准备旧值 | 按照所选资源种类返回当前软、硬限额，区分合法的无限值和查询错误。 | [R2][R2]、[posix-getrlimit][posix-getrlimit]、[man-getrlimit][man-getrlimit] |
| **SY06 系统调用 ABI 参数和结果**<br>基础 | 1. 取得用户寄存器参数或已解码的参数数组<br>2. 将结果写入返回寄存器或返回上下文 | RISC-V 和 LoongArch 按各自约定取得参数并回填结果，区分内核返回和用户库转换。 | [R2][R2]、[man-syscall][man-syscall]、[entry][entry] |
| **SY07 未实现的系统调用号**<br>基础 | 1. 存在未识别调用号的分派路径<br>2. 该路径按系统调用 ABI 报告 ENOSYS | 未识别的调用号应表达 ENOSYS 语义。负错误号或内部错误枚举需要跟踪到 ABI 出口。 | [R2][R2]、[man-syscall][man-syscall]、[man-errno][man-errno] |
| **SY-A1 多类时钟选择**<br>兼容扩展 · 关联 SY02 | 1. 存在实时时钟分支<br>2. 存在单调时钟分支 | 区分实时时钟与单调时钟，后者不应随设置墙上时钟而倒退。 | [R2][R2]、[posix-clock_gettime][posix-clock_gettime]、[man-clock_gettime][man-clock_gettime] |
| **SY-A2 周期性间隔定时器**<br>兼容扩展 · 关联 SY02 | 1. 从定时器请求读取周期属性<br>2. 把定时器请求交给进程或定时器后端 | 区分首次到期值和重装间隔，非零间隔用于周期触发，零间隔用于单次到期。 | [R2][R2]、[man-setitimer][man-setitimer] |

- **RT01 系统调用结果、错误码和边界**（本阶段各目标）　在同一 ABI 下比较成功值、EOF、无效描述符的 EBADF 和零长度 mmap 的 EINVAL，记录接口层次、输入及预期值。 [R2][R2]、[R3][R3]、[R4][R4]、[man-syscall][man-syscall]、[man-read][man-read]、[man-mmap][man-mmap]、[posix-read][posix-read]

## K02　进程与线程管理

评审说明 四.2、三.2。[R2][R2]

| 编号与性质 | 两项源码检查 | 语义及验收目标 | 依据 |
|---|---|---|---|
| **PR01 进程标识查询**<br>基础 | 1. 取得当前进程或线程上下文<br>2. 读取所属进程标识 | 查询返回当前进程标识。Linux 同一线程组内各线程的 getpid 结果相同。 | [R2][R2]、[posix-getpid][posix-getpid]、[man-getpid][man-getpid] |
| **PR02 派生执行单元**<br>基础 | 1. 进入派生或复制实现<br>2. 准备子任务上下文或提交子任务 | 由当前执行上下文创建可调度的子执行单元。clone 的共享选项与 fork 等价路径分开核对。 | [R2][R2]、[posix-fork][posix-fork]、[man-clone][man-clone] |
| **PR03 装载用户程序**<br>基础 | 1. 取得程序路径与调用参数<br>2. 提交映像装载或进程替换 | 路径、参数和环境交给映像装载逻辑。成功替换后不再从旧映像的调用点返回。 | [R2][R2]、[posix-exec][posix-exec]、[man-execve][man-execve] |
| **PR04 等待子进程状态**<br>基础 | 1. 按子进程标识或等待范围选择对象<br>2. 进入等待或子进程回收路径 | 按子进程选择范围等待并交付状态，已终止子进程的状态在消费后可回收。 | [R2][R2]、[posix-wait][posix-wait]、[man-wait][man-wait] |
| **PR05 进程退出**<br>基础 | 1. 接收或编码退出值<br>2. 提交退出操作 | 传递退出状态并终止对应执行单元。Linux 原始 exit 与 exit_group 的终止范围不同。 | [R2][R2]、[posix-_Exit][posix-_Exit]、[man-_exit][man-_exit] |
| **PR06 fork 的父子返回语义**<br>基础 | 1. 准备子任务的零返回值<br>2. 父任务取得新进程标识 | 核对 fork 或其等价 clone 分支。子进程获得零，父进程获得子进程标识。 | [R2][R2]、[posix-fork][posix-fork]、[man-fork][man-fork] |
| **SC01 主动让出处理器**<br>基础 | 1. 调用让出或重调度原语<br>2. 返回处理结果 | 提交主动让出请求并报告执行结果。不强制假设另一个任务一定获得处理器。 | [R2][R2]、[posix-sched_yield][posix-sched_yield]、[man-sched][man-sched] |
| **SC02 定时睡眠**<br>基础 | 1. 获取睡眠时间参数<br>2. 进入睡眠或定时等待操作 | 按请求的时间等待，区分正常到期和被打断的返回结果。 | [R2][R2]、[posix-nanosleep][posix-nanosleep]、[posix-clock_nanosleep][posix-clock_nanosleep] |
| **SC03 读取处理器亲和集合**<br>基础 | 1. 取得任务或处理器集合信息<br>2. 向调用方写入掩码 | 取得目标任务实际可运行的处理器掩码并写给调用者。 | [R2][R2]、[man-sched_getaffinity][man-sched_getaffinity] |
| **SC04 读取当前处理器编号**<br>基础 | 1. 获取运行时 CPU 标识<br>2. 向调用方传递 CPU 编号 | 按非空输出参数交付调用当时的 CPU 编号，不能把固定编号视为多核查询结果。 | [R2][R2]、[man-getcpu][man-getcpu] |
| **SC05 就绪任务选择与切换**<br>基础 | 1. 按就绪状态或队列挑选任务<br>2. 执行调度交接 | 按当前调度策略从可运行任务中选择对象并交接执行。无需复制 Linux 调度算法。 | [R2][R2]、[man-sched][man-sched]、[sched][sched] |
| **PR-A1 克隆时的线程组共享**<br>兼容扩展 · 关联 PR02 | 1. 根据线程克隆标志选择创建方式<br>2. 共享已有进程对象或线程组 | 明确识别 CLONE_THREAD 并让新线程加入既有线程组。单独共享地址空间不足以证实线程组共享。 | [R2][R2]、[man-clone][man-clone]、[man-getpid][man-getpid] |
| **PR-A2 选择非阻塞等待方式**<br>兼容扩展 · 关联 PR04 | 1. 读取非阻塞等待选项<br>2. 该选项有提前返回分支 | WNOHANG 且存在符合条件但尚未就绪的子进程时立即返回零。 | [R2][R2]、[posix-wait][posix-wait]、[man-wait][man-wait] |
| **SC-A1 按掩码更新任务亲和集合**<br>兼容扩展 · 关联 SC03 | 1. 读取用户提供的掩码<br>2. 把掩码交给目标任务或调度器 | 取得调用方掩码并更新目标任务的运行约束，考虑实际可用 CPU 集合。 | [R2][R2]、[man-sched_getaffinity][man-sched_getaffinity] |
| **SC-A2 绝对时刻睡眠**<br>兼容扩展 · 关联 SC02 | 1. 区分绝对和相对时刻<br>2. 按目标时刻安排等待或计算剩余时长 | TIMER_ABSTIME 以指定时钟的绝对时刻为准，已过去的截止时间无需再等一段相对时间。 | [R2][R2]、[posix-clock_nanosleep][posix-clock_nanosleep]、[man-clock_nanosleep][man-clock_nanosleep] |
| **SC-A3 多处理器就绪队列负载均衡**<br>工程机制 · 关联 SC05 | 1. 根据队列负载、空闲状态或可运行任务数选择来源<br>2. 将可运行任务迁移或从其他队列取回 | 根据负载或空闲状态在处理器之间重新分配可运行任务，保持亲和约束。不得仅凭迁移函数名推断负载均衡。 | [R2][R2]、[smp][smp]、[R3][R3] |

- **RT02 进程、管道与文件组合**（本阶段各目标）　组合 fork、exec、pipe、文件及 wait，核对子程序输出、端点关闭与父进程取得的退出状态。 [R3][R3]、[posix-fork][posix-fork]、[posix-exec][posix-exec]、[posix-wait][posix-wait]、[posix-pipe][posix-pipe]

## K03　虚拟内存与地址变换

评审说明 四.3、三.3。[R2][R2]

| 编号与性质 | 两项源码检查 | 语义及验收目标 | 依据 |
|---|---|---|---|
| **MM01 物理页申请**<br>基础 | 1. 使用页分配器或可用页集合<br>2. 产生分配结果或物理地址 | 页分配器在可用内存内交付可用页或页帧。具体分配算法和返回类型不限。 | [R2][R2]、[alloc][alloc] |
| **MM02 调整进程堆边界**<br>基础 | 1. 取得进程或堆状态<br>2. 提交堆边界变动 | 按请求改变进程数据段边界，区分 Linux 内核返回的实际边界与 libc 包装函数返回值。 | [R2][R2]、[man-brk][man-brk] |
| **MM03 建立虚拟地址区间**<br>基础 | 1. 处理区间长度或页对齐<br>2. 向地址空间或映射后端提交区间 | 建立指定长度和属性的有效映射，校验长度与对齐。Linux 对零长度请求应报告 EINVAL。 | [R2][R2]、[posix-mmap][posix-mmap]、[man-mmap][man-mmap] |
| **MM04 解除地址映射**<br>基础 | 1. 接收地址与区间长度<br>2. 调用解除映射操作 | 按起始地址与长度移除目标区间的映射，保留无关区域。 | [R2][R2]、[posix-munmap][posix-munmap]、[man-mmap][man-mmap] |
| **MM05 内存区域属性调整**<br>基础 | 1. 将请求的保护模式转换为映射属性<br>2. 提交区域保护属性变化 | 按页调整指定范围的访问保护，后续访问应遵循更新后的属性。 | [R2][R2]、[posix-mprotect][posix-mprotect] |
| **MM06 页表遍历与地址转换**<br>基础 | 1. 依据虚拟地址定位页表项或映射层级<br>2. 读取有效映射的物理页号或物理地址 | 使用虚拟地址定位有效页表项并取得物理页。页表层数与条目格式随体系结构而定。 | [R2][R2]、[pt][pt]、[riscv][riscv]、[loongisa][loongisa] |
| **MM07 缺页处理与地址空间更新**<br>基础 | 1. 取得故障地址或访问类型<br>2. 交给缺页处理器解析映射或按故障结果分流 | 区分缺页原因和地址，成功补映射后可恢复执行，无法处理时走异常结果路径。 | [R2][R2]、[pt][pt]、[riscv][riscv]、[loongisa][loongisa] |
| **MM08 页表访问属性与用户态隔离**<br>基础 | 1. 区分用户可访问的映射或地址范围<br>2. 按访问方式或页表属性选择处理路径 | 核对用户页属性与访问类型的判断，以及访问不允许时的结果分流。具体标志名不限。 | [R2][R2]、[pt][pt]、[riscv][riscv]、[loongisa][loongisa]、[user][user] |
| **MM-A1 文件映射的偏移与后端选择**<br>兼容扩展 · 关联 MM03 | 1. 区分匿名映射与文件映射<br>2. 在文件映射中使用文件偏移 | 区分匿名与文件映射，在文件映射路径使用与页对齐约束相符的文件偏移。 | [R2][R2]、[posix-mmap][posix-mmap]、[man-mmap][man-mmap] |
| **MM-A2 内存映射区间迁移**<br>兼容扩展 · 关联 MM03 | 1. 处理区间移动或固定目标选项<br>2. 建立目标区域或执行迁移 | 区分允许移动和固定目标的请求，迁移映射应保留原区间有效内容。 | [R2][R2]、[man-mremap][man-mremap] |
| **MM-A3 写时复制的写故障处理**<br>工程机制 · 关联 MM07 | 1. 写入时区分共享只读页和普通映射<br>2. 复制页内容并切换写入方的映射 | 共享只读页出现写故障时为写入方创建独立副本并更新映射。写时复制是可选优化，普通复制同样可满足 fork。 | [R2][R2]、[man-fork][man-fork]、[pt][pt]、[R3][R3] |

- **RT03 映射与文件交互**（本阶段各目标）　比较共享映射与私有映射的数据可见性，核对区域保护变更后的访问结果和解除映射后无关区间的有效性。 [R3][R3]、[posix-mmap][posix-mmap]、[posix-munmap][posix-munmap]、[man-mmap][man-mmap]、[posix-mprotect][posix-mprotect]

## K04　文件系统与文件描述符管理

评审说明 四.4、三.4。[R2][R2]

| 编号与性质 | 两项源码检查 | 语义及验收目标 | 依据 |
|---|---|---|---|
| **FS01 打开文件并分配描述符**<br>基础 | 1. 从路径发起文件打开操作<br>2. 为结果分配或登记文件描述符 | 路径命中后返回关联打开文件的有效描述符。失败不交付可用描述符。 | [R2][R2]、[posix-open][posix-open]、[man-open][man-open]、[vfs][vfs] |
| **FS02 按描述符读取**<br>基础 | 1. 按描述符查找文件对象<br>2. 向文件读取操作传入目标缓冲区 | 用已打开的描述符读取到指定缓冲区。普通文件允许短读，到达 EOF 返回零。 | [R2][R2]、[posix-read][posix-read]、[man-read][man-read] |
| **FS03 按描述符写入**<br>基础 | 1. 按描述符查找文件对象<br>2. 向文件写操作传入源缓冲区 | 从调用方缓冲区向指定文件写入，按实际写入量返回，允许合法短写。 | [R2][R2]、[posix-write][posix-write]、[man-write][man-write] |
| **FS04 关闭描述符**<br>基础 | 1. 从描述符表移除对应条目<br>2. 执行关闭操作或取出对象并释放持有的引用 | 成功关闭后原描述符失效。其他仍引用同一打开文件的描述符应能继续访问。 | [R2][R2]、[posix-close][posix-close]、[man-close][man-close]、[vfs][vfs] |
| **FS05 复制描述符**<br>基础 | 1. 从原描述符取得文件对象<br>2. 将同一对象登记到新描述符 | 新旧描述符指向同一打开文件描述，顺序定位与读取可观察到共享偏移。 | [R2][R2]、[posix-dup][posix-dup]、[man-dup][man-dup] |
| **FS06 文件定位**<br>基础 | 1. 根据定位基准选择或约束偏移计算<br>2. 传递偏移或定位参数并调用后端 | 按起点、当前位置或文件末尾计算偏移，成功返回新位置。不可定位的管道应报告 ESPIPE。 | [R2][R2]、[posix-lseek][posix-lseek] |
| **FS07 建立目录**<br>基础 | 1. 解析父目录或目标路径<br>2. 发起目录节点创建操作 | 在父目录下创建可查询的目录。已有同名对象时报告 EEXIST。 | [R2][R2]、[posix-mkdir][posix-mkdir] |
| **FS08 枚举目录项**<br>基础 | 1. 调用目录迭代后端<br>2. 将结果写入调用者缓冲区 | 交付可解析目录记录并在目录末尾结束。Linux 原始接口的布局以 getdents64 为准。 | [R2][R2]、[man-getdents][man-getdents]、[posix-readdir][posix-readdir] |
| **FS09 调整文件长度**<br>基础 | 1. 查找需要调整的文件<br>2. 将请求的长度传给截断或设置长度操作 | 将可写普通文件调到指定长度。验证收缩后的文件大小及扩展段读出零字节值。 | [R2][R2]、[posix-ftruncate][posix-ftruncate] |
| **FS10 同步文件数据**<br>基础 | 1. 根据描述符选择目标文件<br>2. 向后端提交同步或缓存刷新请求 | 向文件后端提交同步，正确返回成功或错误。静态调用不能证明持久化已经完成。 | [R2][R2]、[posix-fsync][posix-fsync]、[man-fsync][man-fsync] |
| **FS11 挂载文件系统**<br>基础 | 1. 处理用户指定的挂载路径<br>2. 提交文件系统和目标路径到挂载操作 | 目标挂载点按指定文件系统和源建立挂载关系，后续查找可进入挂载树。 | [R2][R2]、[man-mount][man-mount]、[vfs][vfs] |
| **FS12 动态内存信息节点**<br>基础 | 1. 注册或创建 meminfo 节点<br>2. 从内存管理状态获取空闲量并生成 MemFree | 节点提供当前空闲物理内存统计。固定样例值不能支持动态统计，MemAvailable 不能替代 MemFree。 | [R2][R2]、[man-proc_meminfo][man-proc_meminfo] |
| **FS13 无效描述符的读取结果**<br>基础 | 1. 对读取目标进行描述符表查找或合法性判断<br>2. 无效描述符路径产生 EBADF 或等价内部错误 | 对未打开的描述符读取时报告 EBADF，区分内核错误值与用户库 errno。 | [R2][R2]、[man-read][man-read]、[posix-read][posix-read] |
| **FS14 VFS 路径查找与节点交接**<br>基础 | 1. 使用目录上下文或根节点解析目标路径<br>2. 将节点或解析后的路径交给文件操作层 | 从绝对路径根或相对目录起点查找并将结果交给文件层。具体 VFS 对象类型不限。 | [R2][R2]、[vfs][vfs]、[paths][paths]、[posix-open][posix-open] |
| **FS-A1 缓存占用统计**<br>兼容扩展 · 关联 FS12 | 1. 从内存统计中取出页缓存用量<br>2. 将缓存用量写入 Cached 字段 | Cached 反映文件页缓存。仅展示总内存或交换缓存无法满足此项。 | [R2][R2]、[man-proc_meminfo][man-proc_meminfo] |
| **FS-A2 挂载点迁移与登记维护**<br>兼容扩展 · 关联 FS11 | 1. 按迁移标志将源挂载点接入目标位置<br>2. 卸载旧位置并更新挂载路径集合 | MS_MOVE 将已有挂载树移至新位置，原位置不再保留该挂载。路径登记是可选的内部实现证据。 | [R2][R2]、[man-mount][man-mount]、[vfs][vfs] |
| **FS-A3 文件监视项增量更新**<br>兼容扩展 · 关联 FS01 | 1. 已监视对象支持增量合并事件掩码<br>2. 新对象分配监视编号并加入监视集合 | 已有监视项在 IN_MASK_ADD 下合并掩码。新监视项取得可识别的监视描述符。 | [R2][R2]、[man-inotify][man-inotify]、[man-inotify_add_watch][man-inotify_add_watch] |
| **FS-A4 目录分批读取的游标管理**<br>兼容扩展 · 关联 FS08 | 1. 根据剩余容量中止目录项写入<br>2. 提交成功写入后的目录游标供后续读取 | 缓冲区不足时停止提交不完整记录，后续调用从正确位置继续。目录游标可以是不透明值。 | [R2][R2]、[man-getdents][man-getdents]、[posix-readdir][posix-readdir] |
| **FS-A5 按事件选择写入通知**<br>兼容扩展 · 关联 FS03 | 1. 写入有进展时才触发修改事件<br>2. 对写入文件发起两类独立事件通知 | 在两种通知机制均启用并订阅时，检查有效修改可触发相应事件。双通道组合是研究选项。 | [R2][R2]、[man-inotify][man-inotify]、[man-fanotify][man-fanotify] |
| **FS-A6 路径查找缓存与回退**<br>工程机制 · 关联 FS14 | 1. 按目录项或路径键查缓存<br>2. 未命中时回退到后端并填入或更新缓存 | 额外实现目录项缓存命中与未命中回退，在命名空间变动后仍应返回有效结果。需要对照实测才能宣称提速。 | [R2][R2]、[vfs][vfs]、[paths][paths]、[R3][R3] |

- **RT04 非固定路径与描述符序列**（本阶段各目标）　固定随机种子，变化文件名、路径、内容、长度和调用顺序，验证重复打开、共享偏移和关闭后的状态。 [R3][R3]、[posix-open][posix-open]、[posix-dup][posix-dup]、[posix-lseek][posix-lseek]、[posix-close][posix-close]

## K05　IPC、块设备管理、I/O 与事件机制

评审说明 四.5、三.4、九.3。[R2][R2]、[R4][R4]

| 编号与性质 | 两项源码检查 | 语义及验收目标 | 依据 |
|---|---|---|---|
| **DV01 控制台输出**<br>基础 | 1. 处理输出字节或字符序列<br>2. 交给串口、固件或终端输出接口 | 将实际字符或字节序列提交给平台控制台、串口或终端输出接口。 | [R2][R2]、[R4][R4]、[console][console]、[tty][tty] |
| **DV02 控制台输入**<br>基础 | 1. 从串口、固件或输入队列读取<br>2. 返回字符或拷贝到读取缓冲区 | 从终端输入路径取得可用字符并交付读取方。允许中断或轮询方式。 | [R2][R2]、[R4][R4]、[tty][tty]、[ntty][ntty] |
| **DV03 块设备初始化**<br>基础 | 1. 探测设备或读取设备标识<br>2. 设置队列、注册设备或保存设备实例 | 识别块设备并完成设备初始化或注册，交给块层使用。Virtio 的队列流程仅适用于 Virtio 设备。 | [R2][R2]、[R4][R4]、[virtio][virtio]、[virt14][virt14]、[block][block] |
| **DV04 块数据传输**<br>基础 | 1. 使用块号或扇区位置<br>2. 提交块请求到设备或驱动队列 | 将指定块号或扇区和数据缓冲区交给设备请求路径。区分读取与写入，驱动接口不限定为 Virtio。 | [R2][R2]、[R4][R4]、[block][block]、[virt14][virt14] |
| **DV05 终端设备控制分派**<br>基础 | 1. 取得描述符对应设备对象<br>2. 将命令传递至文件或设备控制接口 | 由描述符选择设备并按 ioctl 命令分派至设备或终端操作。 | [R2][R2]、[R4][R4]、[man-ioctl][man-ioctl]、[man-ioctl_tty][man-ioctl_tty]、[tty][tty] |
| **IO01 就绪事件等待与交付**<br>基础 | 1. 按请求的描述符或事件集启动等待或轮询<br>2. 回传就绪集合、事件标志或就绪数量 | 依据请求的描述符或事件集等待，交付已就绪的事件及数量。超时和就绪结果分开处理。 | [R2][R2]、[R4][R4]、[posix-poll][posix-poll]、[man-poll][man-poll]、[man-epoll][man-epoll] |
| **IP01 建立管道**<br>基础 | 1. 创建成对管道端点<br>2. 将描述符对交给调用方 | 成功创建相互连通的读写端并将两个描述符交给调用方。 | [R2][R2]、[R4][R4]、[posix-pipe][posix-pipe]、[man-pipe][man-pipe] |
| **IP02 管道数据传输**<br>基础 | 1. 访问管道缓冲区或游标<br>2. 传输字节或推进游标 | 管道按字节传输，写端全部关闭且数据耗尽时读取应得到 EOF。 | [R2][R2]、[R4][R4]、[posix-pipe][posix-pipe]、[man-pipe][man-pipe] |
| **IP03 Futex 等待与唤醒分派**<br>基础 | 1. 等待操作转入等待处理<br>2. 唤醒操作转入唤醒处理 | 比较 futex 字后按需等待，唤醒操作针对对应等待对象。等待值不匹配时不应入睡。 | [R2][R2]、[R4][R4]、[man-futex][man-futex]、[man-FUTEX_WAIT][man-FUTEX_WAIT]、[man-FUTEX_WAKE][man-FUTEX_WAKE] |
| **IP04 发送进程信号**<br>基础 | 1. 根据目标标识选择接收者<br>2. 传递信号给目标处理逻辑 | 根据目标进程、进程组或线程选择接收者并交给信号逻辑。信号零只作检查。 | [R2][R2]、[R4][R4]、[posix-kill][posix-kill]、[man-kill][man-kill]、[man-tkill][man-tkill] |
| **IP05 共享内存段获取**<br>基础 | 1. 按键或创建标志处理共享段<br>2. 索引现有段或建立新段 | 根据键和创建标志复用或创建共享段，成功返回段标识。 | [R2][R2]、[R4][R4]、[posix-shmget][posix-shmget]、[man-shmget][man-shmget] |
| **DV-A1 块设备多描述符请求**<br>兼容扩展 · 关联 DV04 | 1. 取得一组描述符或队列槽<br>2. 构造前后相连的描述符或散布列表 | 核对基于描述符链的请求构造与前后关系。此项仅针对使用相应队列的实现。 | [R2][R2]、[R4][R4]、[virt14][virt14]、[virtio][virtio] |
| **DV-A2 控制台行编辑**<br>兼容扩展 · 关联 DV02 | 1. 识别回退或删除键<br>2. 修改输入缓冲区或游标 | 规范模式中识别配置的擦除字符并修改当前输入行。原始模式不要求相同处理。 | [R2][R2]、[R4][R4]、[man-termios][man-termios]、[ntty][ntty] |
| **IP-A1 Futex 等待队列迁移**<br>兼容扩展 · 关联 IP03 | 1. 区分队列重排操作<br>2. 向重排操作传入目标地址或队列 | 识别重排操作，将符合条件的等待者移往第二个 futex 所在等待队列。 | [R2][R2]、[R4][R4]、[man-FUTEX_REQUEUE][man-FUTEX_REQUEUE] |
| **IP-A2 共享段附加到进程地址空间**<br>兼容扩展 · 关联 IP05 | 1. 按段标识取得共享对象<br>2. 创建共享映射或附加记录 | 按共享段标识取得后端并附加到调用进程的地址空间，使共享内容可见。 | [R2][R2]、[R4][R4]、[posix-shmat][posix-shmat]、[man-shmat][man-shmat] |

- **RT05 I/O 就绪与块设备读写**（本阶段各目标）　核对设备文件打开和控制命令、管道就绪与读尽后的 EOF。使用可丢弃测试镜像核对多个块位置的写入与读回内容。 [R3][R3]、[man-pipe][man-pipe]、[man-poll][man-poll]、[block][block]、[man-ioctl][man-ioctl]、[tty][tty]

## K06　异常、中断与上下文切换

评审说明 四.6、三.1。[R2][R2]

| 编号与性质 | 两项源码检查 | 语义及验收目标 | 依据 |
|---|---|---|---|
| **AR01 内核启动初始化**<br>基础 | 1. 进入平台或通用内核初始化逻辑<br>2. 配置运行环境或传递启动参数 | 进入内核初始化并建立运行环境或传递启动参数。RISC-V 的入口约定只适用于该架构。 | [R2][R2]、[boot][boot]、[entry][entry]、[T2][T2] |
| **AR02 陷入事件分派**<br>基础 | 1. 取得中断或异常原因<br>2. 按事件选择处理路径 | 取得陷入原因并按事件进入相应处理器。异常与中断不应混为同一类处理。 | [R2][R2]、[entry][entry]、[riscv][riscv]、[loongisa][loongisa] |
| **AR03 下一次时钟事件**<br>基础 | 1. 取得当前计数或定时间隔<br>2. 配置下一次定时通知 | 依据当前计数或定时间隔安排下一次定时通知，平台可采用固件服务或定时器寄存器。 | [R2][R2]、[timer][timer]、[riscv][riscv]、[loongisa][loongisa] |
| **AR04 任务上下文交接**<br>基础 | 1. 引用待保存与恢复的任务状态<br>2. 调用体系结构切换原语 | 调度交接涉及保存当前任务状态并恢复目标状态。具体保存集合依赖体系结构和调用约定。 | [R2][R2]、[sched][sched]、[man-sched][man-sched] |
| **AR05 返回用户程序**<br>基础 | 1. 取得或准备用户寄存器上下文<br>2. 进入用户态恢复或执行原语 | 准备用户寄存器上下文和返回地址，按目标平台的返回原语移交执行。 | [R2][R2]、[entry][entry]、[riscv][riscv]、[loongisa][loongisa] |
| **AR06 中断来源识别与中断处理**<br>基础 | 1. 识别外部中断或定时器中断来源<br>2. 调用相应处理器或注册明确的处理回调 | 辨认外部或定时器中断并分派到相应处理程序，注册路径需要能关联对应中断源。 | [R2][R2]、[intr][intr]、[entry][entry]、[riscv][riscv]、[loongisa][loongisa] |

- **RT06 异常、中断与任务恢复**（本阶段各目标）　记录任务交替运行时的时钟事件、正常缺页及返回用户态后的进度，对比切换前后任务私有数据。 [R2][R2]、[R3][R3]、[entry][entry]、[intr][intr]

## K07　并发同步与资源回收

评审说明 四.7、三.6。[R2][R2]

| 编号与性质 | 两项源码检查 | 语义及验收目标 | 依据 |
|---|---|---|---|
| **CC01 互斥访问与释放**<br>基础 | 1. 获取锁或执行等价互斥操作<br>2. 临界操作有匹配的解锁或受作用域约束的锁守卫 | 共享状态的临界操作由匹配的获取和释放保护。允许作用域锁守卫，类型和上下文应匹配。 | [R2][R2]、[locking][locking]、[R3][R3] |
| **CC02 条件等待和唤醒**<br>基础 | 1. 在条件未满足时等待或注册等待者<br>2. 状态改变后通知相应的等待者 | 条件不满足时等待或注册，条件改变后通知相应的等待者。并发时序仍需运行验证。 | [R2][R2]、[wait][wait]、[man-pipe][man-pipe] |
| **CC03 对象最后一次引用与资源回收**<br>基础 | 1. 递减引用或检查最后持有者<br>2. 进入对象释放、后端关闭或销毁路径 | 对象引用消耗后在最后持有者释放时回收相关资源，关闭单个描述符不应破坏其他持有者的对象。 | [R2][R2]、[kref][kref]、[vfs][vfs]、[man-close][man-close] |

- **RT07 单核与多核并发同步**（本阶段各目标）　比较单核和多核的并发生产消费、共享计数和唤醒结果，记录锁顺序、完成进度和最终计数。排查竞态和死锁时不能仅凭超时定因。 [R3][R3]、[R4][R4]、[locking][locking]、[lockdep][lockdep]、[wait][wait]
- **RT08 资源压力及回收**（本阶段各目标）　在限定资源预算内重复申请、释放、再申请，记录达到限额的错误结果和释放后的恢复情况。 [R3][R3]、[kref][kref]、[man-getrlimit][man-getrlimit]

## K08　RISC-V 与 LoongArch 适配

评审说明 四.8、三.7。[R2][R2]

| 编号与性质 | 两项源码检查 | 语义及验收目标 | 依据 |
|---|---|---|---|
| **AR07 RISC-V 启动与内核入口**<br>基础 | 1. 启动链出现 RISC-V 特有的交接或寄存器操作<br>2. 建立执行环境或移交内核主流程 | 识别 RISC-V 启动交接和本机初始化。启动代码可以由平台固件配合完成。 | [R2][R2]、[boot][boot]、[riscv][riscv]、[T7][T7] |
| **AR08 LoongArch 启动与内核入口**<br>基础 | 1. 启动链使用 LoongArch 专有寄存器或平台入口<br>2. 建立本机执行环境或调用本机硬件初始化逻辑 | 识别 LoongArch 平台的初始化或寄存器配置及内核交接。硬件可用性需启动记录。 | [R2][R2]、[loong][loong]、[loongisa][loongisa]、[T7][T7] |
| **AR-A1 多核启动协调**<br>兼容扩展 · 关联 AR01 | 1. 选择其他处理器或遍历处理器集合<br>2. 请求启动其他处理器 | 识别多个处理器并请求其他处理器启动或加入。Linux 的引导方式只作实现参考。 | [R2][R2]、[boot][boot]、[smp][smp]、[T7][T7] |
| **AR-A2 分架构启动路径**<br>兼容扩展 · 关联 AR01 | 1. 在启动链中存在 RISC-V 专用调用或寄存器配置<br>2. 在启动链中存在 LoongArch 专用调用或寄存器配置 | 双架构入口可独立实现。分别核对 RISC-V 和 LoongArch 启动证据，不能从一个平台的行为外推另一个。 | [R2][R2]、[boot][boot]、[loong][loong]、[loongisa][loongisa]、[T7][T7] |

- **RT09 目标架构启动与基准运行**（本阶段各目标）　在本阶段各目标上以对应镜像完成启动，留存平台、镜像标识、启动日志和同版基准运行记录。 [T3][T3]、[T4][T4]、[T7][T7]、[T8][T8]、[oscomp][oscomp]、[kself][kself]

## K09　QEMU 与物理硬件一致性

评审说明 四.9、三.7、六.7。[R2][R2]、[R3][R3]

- **RT10 RISC-V 虚实行为一致性**（RISC-V 虚实配对）　同源构建在 QEMU RISC-V64 和 VisionFive 2 运行同一输入，比较归一后的功能结果摘要，排除时间戳等非确定字段。 [R2][R2]、[R3][R3]、[R4][R4]、[T7][T7]、[kself][kself]
- **RT11 LoongArch 虚实行为一致性**（LoongArch 虚实配对）　同源构建在 QEMU LoongArch64 和 2K1000LA 运行同一输入，比较归一后的功能结果摘要。 [R2][R2]、[R3][R3]、[R4][R4]、[T7][T7]、[kself][kself]

## K10　长期稳定性与性能

评审说明 四.10、六.2–6、七。[R2][R2]、[R3][R3]

- **RT12 持续运行稳定性**（本阶段各目标）　预先约定时长和负载，保留持续时间、迭代次数、进度与资源曲线，检查测试能完成且结果保持正确。 [R3][R3]、[R4][R4]、[ltp][ltp]、[kself][kself]
- **RT13 通用性与可解释性**（本阶段各目标）　用独立于公开样例的输入、进程名、路径、顺序及随机种子重复功能测试，核对操作语义并说明通用实现路径。特殊分支需检查是否绕过实际机制。 [R2][R2]、[R3][R3]、[R4][R4]、[ltp][ltp]
- **RT14 正确性前提下的单核与多核性能**（本阶段各目标）　同一平台及资源配置上对照测量 CPU、内存、I/O 的单核及多核结果，保留基线、单位、重复次数、离散度和优化原理。仅核验实测记录，不从单次结果推断提速。 前提为同平台的 RT01、RT02、RT03、RT04、RT05、RT06、RT07、RT08、RT09、RT12、RT13 均有通过记录。 [R3][R3]、[T2][T2]、[T3][T3]、[perf][perf]
- **RT15 构建与测评可重现性**（工程记录）　记录源版本、Docker 配置、构建命令、产物摘要和一次测试平台完整运行的功能与性能记录。赛方没有在此要求所有产物逐字节相同。 [R1][R1]、[T5][T5]、[T6][T6]、[T8][T8]、[repro][repro]、[oscomp][oscomp]

## 出处与具体章节

赛规链接定位至原始 PDF 对应页，R 表示评审准则说明，T 表示技术方案。引用的标准页及手册可点开查阅。网页会更新，赛规原件摘要附在表后。

| 标识 | 文档类型与版本 | 文档 | 位置 |
|---|---|---|---|
| [R1][R1] | 2026 赛规 | 内核实现赛道评审准则进一步说明 | 第1页 一 · 通用内核、工程逻辑与可重现性 |
| [R2][R2] | 2026 赛规 | 内核实现赛道评审准则进一步说明 | 第2页 二至四 · 通用性、核心机制和十个能力域 |
| [R3][R3] | 2026 赛规 | 内核实现赛道评审准则进一步说明 | 第3页 五至七 · 通用实现、组合测试与性能前提 |
| [R4][R4] | 2026 赛规 | 内核实现赛道评审准则进一步说明 | 第4页 九第 1 至 5 项 · 模块、接口、平台与测试 |
| [T2][T2] | 2026 赛规 | 操作系统设计赛全国赛技术方案 | 第2页 §1.2 第 1 至 3 项 · 内核目标、正确性与改进 |
| [T3][T3] | 2026 赛规 | 操作系统设计赛全国赛技术方案 | 第3页 §2.1 第 1 至 2 项 · 测试环境、功能及性能基准与初赛 |
| [T4][T4] | 2026 赛规 | 操作系统设计赛全国赛技术方案 | 第4页 §2.1 第 2 至 3 项 · 决赛平台和评审准则 |
| [T5][T5] | 2026 赛规 | 操作系统设计赛全国赛技术方案 | 第5页 §3.1 第 1 项（1）· 工程文件与有效测评记录 |
| [T6][T6] | 2026 赛规 | 操作系统设计赛全国赛技术方案 | 第6页 §4.1 至 §4.3 · 基准测试与 Docker 环境 |
| [T7][T7] | 2026 赛规 | 操作系统设计赛全国赛技术方案 | 第7页 §4.3 · 两种架构的 QEMU 和指定开发板 |
| [T8][T8] | 2026 赛规 | 操作系统设计赛全国赛技术方案 | 第8页 第五节 · 公开测试资源 |
| [alloc][alloc] | Linux 内核文档 | Memory Allocation Guide | Selecting memory allocator |
| [block][block] | Linux 内核文档 | Multi-Queue Block IO Queueing Mechanism (blk-mq) | Introduction · Submission queues |
| [boot][boot] | Linux 内核文档 | RISC-V Kernel Boot Requirements and Constraints | Pre-kernel Requirements / Early Boot Requirements |
| [console][console] | Linux 内核文档 | Console | Struct Console |
| [entry][entry] | Linux 内核文档 | Entry/exit handling for exceptions, interrupts, syscalls and KVM | Syscalls / Interrupts and regular exceptions |
| [intr][intr] | Linux 内核文档 | Linux generic IRQ handling | Abstraction layers |
| [kref][kref] | Linux 内核文档 | Adding reference counters (krefs) to kernel objects | Kref rules |
| [kself][kself] | Linux 内核文档 | Linux Kernel Selftests | Running the selftests / Running a subset of selftests |
| [lockdep][lockdep] | Linux 内核文档 | Runtime locking correctness validator | Multi-lock dependency rules |
| [locking][locking] | Linux 内核文档 | Lock types and their rules | Lock categories / Owner semantics / Lock type nesting rules |
| [loong][loong] | Linux 内核文档 | 1. Introduction to LoongArch | §1.1 Registers / §1.3 Virtual Memory |
| [loongisa][loongisa] | LoongArch 架构参考手册 | LoongArch Reference Manual Vol. 1 | §4.2.6.1 ERTN、§5.4 页表、§6 中断和异常、§7.6 定时器 |
| [ltp][ltp] | 行业测试实践 | Linux Test Project | Running tests |
| [man-FUTEX_REQUEUE][man-FUTEX_REQUEUE] | Linux man-pages 6.20 | FUTEX_REQUEUE(2const) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-FUTEX_WAIT][man-FUTEX_WAIT] | Linux man-pages 6.20 | FUTEX_WAIT(2const) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-FUTEX_WAKE][man-FUTEX_WAKE] | Linux man-pages 6.20 | FUTEX_WAKE(2const) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-_exit][man-_exit] | Linux man-pages 6.18 | _exit(2) | DESCRIPTION / RETURN VALUE |
| [man-brk][man-brk] | Linux man-pages 6.20 | brk(2) | DESCRIPTION / RETURN VALUE |
| [man-clock_gettime][man-clock_gettime] | Linux man-pages 6.20 | clock_gettime(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-clock_nanosleep][man-clock_nanosleep] | Linux man-pages 6.20 | clock_nanosleep(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-clone][man-clone] | Linux man-pages 6.20 | clone(2) | DESCRIPTION · CLONE_THREAD、CLONE_VM / RETURN VALUE |
| [man-close][man-close] | Linux man-pages 6.20 | close(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-dup][man-dup] | Linux man-pages 6.20 | dup(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-epoll][man-epoll] | Linux man-pages 6.20 | epoll(7) | DESCRIPTION |
| [man-errno][man-errno] | Linux man-pages 6.20 | errno(3) | DESCRIPTION |
| [man-execve][man-execve] | Linux man-pages 6.20 | execve(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-fanotify][man-fanotify] | Linux man-pages 6.20 | fanotify(7) | DESCRIPTION · FAN_MODIFY |
| [man-fork][man-fork] | Linux man-pages 6.20 | fork(2) | DESCRIPTION / RETURN VALUE / NOTES · copy-on-write |
| [man-fsync][man-fsync] | Linux man-pages 6.20 | fsync(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-futex][man-futex] | Linux man-pages 6.20 | futex(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-getcpu][man-getcpu] | Linux man-pages 6.20 | getcpu(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-getdents][man-getdents] | Linux man-pages 6.20 | getdents(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-getpid][man-getpid] | Linux man-pages 6.20 | getpid(2) | DESCRIPTION / ERRORS |
| [man-getrlimit][man-getrlimit] | Linux man-pages 6.20 | getrlimit(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-getrusage][man-getrusage] | Linux man-pages 6.20 | getrusage(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-gettimeofday][man-gettimeofday] | Linux man-pages 6.20 | gettimeofday(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-inotify][man-inotify] | Linux man-pages 6.20 | inotify(7) | DESCRIPTION · IN_MASK_ADD、IN_MODIFY |
| [man-inotify_add_watch][man-inotify_add_watch] | Linux man-pages 6.20 | inotify_add_watch(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-ioctl][man-ioctl] | Linux man-pages 6.20 | ioctl(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-ioctl_tty][man-ioctl_tty] | Linux man-pages 6.20 | ioctl_tty(2) | DESCRIPTION / RETURN VALUE |
| [man-kill][man-kill] | Linux man-pages 6.20 | kill(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-mmap][man-mmap] | Linux man-pages 6.20 | mmap(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-mount][man-mount] | Linux man-pages 6.20 | mount(2) | DESCRIPTION · MS_MOVE |
| [man-mremap][man-mremap] | Linux man-pages 6.20 | mremap(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-open][man-open] | Linux man-pages 6.20 | open(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-pipe][man-pipe] | Linux man-pages 6.20 | pipe(7) | DESCRIPTION |
| [man-poll][man-poll] | Linux man-pages 6.20 | poll(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-proc_meminfo][man-proc_meminfo] | Linux man-pages 6.20 | proc_meminfo(5) | DESCRIPTION · MemFree、Cached |
| [man-read][man-read] | Linux man-pages 6.20 | read(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-sched][man-sched] | Linux man-pages 6.20 | sched(7) | DESCRIPTION · Scheduling policies |
| [man-sched_getaffinity][man-sched_getaffinity] | Linux man-pages 6.20 | sched_getaffinity(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-setitimer][man-setitimer] | Linux man-pages 6.20 | setitimer(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-shmat][man-shmat] | Linux man-pages 6.20 | shmat(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-shmget][man-shmget] | Linux man-pages 6.20 | shmget(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-syscall][man-syscall] | Linux man-pages 6.20 | syscall(2) | ERRORS / NOTES · Architecture calling conventions |
| [man-termios][man-termios] | Linux man-pages 6.18 | termios(3) | DESCRIPTION / RETURN VALUE |
| [man-times][man-times] | Linux man-pages 6.20 | times(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-tkill][man-tkill] | Linux man-pages 6.20 | tkill(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-uname][man-uname] | Linux man-pages 6.20 | uname(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [man-wait][man-wait] | Linux man-pages 6.20 | wait(2) | DESCRIPTION · WNOHANG / RETURN VALUE |
| [man-write][man-write] | Linux man-pages 6.20 | write(2) | DESCRIPTION / ERRORS / RETURN VALUE |
| [ntty][ntty] | Linux 内核文档 | N_TTY | Internal Functions · eraser |
| [oscomp][oscomp] | 赛方公开用例 | 内核赛道公开测试 | README |
| [paths][paths] | Linux 内核文档 | Pathname lookup | Introduction to pathname lookup / RCU-walk |
| [perf][perf] | Linux 性能工具 | perf-stat(1) | OPTIONS · --repeat |
| [posix-_Exit][posix-_Exit] | POSIX.1-2024 · Issue 8 | _Exit() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-clock_gettime][posix-clock_gettime] | POSIX.1-2024 · Issue 8 | clock_gettime() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-clock_nanosleep][posix-clock_nanosleep] | POSIX.1-2024 · Issue 8 | clock_nanosleep() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-close][posix-close] | POSIX.1-2024 · Issue 8 | close() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-dup][posix-dup] | POSIX.1-2024 · Issue 8 | dup() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-exec][posix-exec] | POSIX.1-2024 · Issue 8 | exec() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-fork][posix-fork] | POSIX.1-2024 · Issue 8 | fork() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-fsync][posix-fsync] | POSIX.1-2024 · Issue 8 | fsync() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-ftruncate][posix-ftruncate] | POSIX.1-2024 · Issue 8 | ftruncate() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-getpid][posix-getpid] | POSIX.1-2024 · Issue 8 | getpid() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-getrlimit][posix-getrlimit] | POSIX.1-2024 · Issue 8 | getrlimit() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-kill][posix-kill] | POSIX.1-2024 · Issue 8 | kill() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-lseek][posix-lseek] | POSIX.1-2024 · Issue 8 | lseek() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-mkdir][posix-mkdir] | POSIX.1-2024 · Issue 8 | mkdir() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-mmap][posix-mmap] | POSIX.1-2024 · Issue 8 | mmap() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-mprotect][posix-mprotect] | POSIX.1-2024 · Issue 8 | mprotect() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-munmap][posix-munmap] | POSIX.1-2024 · Issue 8 | munmap() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-nanosleep][posix-nanosleep] | POSIX.1-2024 · Issue 8 | nanosleep() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-open][posix-open] | POSIX.1-2024 · Issue 8 | open() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-pipe][posix-pipe] | POSIX.1-2024 · Issue 8 | pipe() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-poll][posix-poll] | POSIX.1-2024 · Issue 8 | poll() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-read][posix-read] | POSIX.1-2024 · Issue 8 | read() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-readdir][posix-readdir] | POSIX.1-2024 · Issue 8 | readdir() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-sched_yield][posix-sched_yield] | POSIX.1-2024 · Issue 8 | sched_yield() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-shmat][posix-shmat] | POSIX.1-2024 · Issue 8 | shmat() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-shmget][posix-shmget] | POSIX.1-2024 · Issue 8 | shmget() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-times][posix-times] | POSIX.1-2024 · Issue 8 | times() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-uname][posix-uname] | POSIX.1-2024 · Issue 8 | uname() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-wait][posix-wait] | POSIX.1-2024 · Issue 8 | wait() | DESCRIPTION / RETURN VALUE / ERRORS |
| [posix-write][posix-write] | POSIX.1-2024 · Issue 8 | write() | DESCRIPTION / RETURN VALUE / ERRORS |
| [pt][pt] | Linux 内核文档 | Page Tables | MMU, TLB, and Page Faults |
| [repro][repro] | Linux 内核文档 | Reproducible builds | Reproducible builds · Timestamps / Absolute filenames |
| [riscv][riscv] | RISC-V 特权架构 v20260120 | Supervisor ISA | §11.1.1 监督态寄存器、§11.1.3 地址转换 |
| [sched][sched] | Linux 内核文档 | CFS Scheduler | §6 Scheduling classes · pick_next_task |
| [smp][smp] | Linux 内核文档 | Scheduler Domains | Scheduler Domains · load_balance |
| [timer][timer] | Linux 内核文档 | High resolution timers and dynamic ticks design notes | clock event management |
| [tty][tty] | Linux 内核文档 | TTY Driver and TTY Operations | TTY Operations Reference |
| [user][user] | Linux 内核文档 | Unreliable Guide To Hacking The Linux Kernel | Common Routines · copy_to_user / copy_from_user |
| [vfs][vfs] | Linux 内核文档 | Overview of the Linux Virtual File System | The File Object / Directory Entry Cache (dcache) |
| [virt14][virt14] | OASIS 委员会规范 | Virtual I/O Device (VIRTIO) 1.4 CS01 | §2.7.5 描述符表、§3.1 初始化、§5.2 块设备 |
| [virtio][virtio] | Linux 内核文档 | Virtio on Linux | Device discovery and probing / virtqueues |
| [wait][wait] | Linux 内核文档 | Driver Basics | Wait queues and Wake events |

- 评审说明 SHA-256 `d3428033fea8334fe3f35afad92804dc9776bb2bf2aad4f36cd54ade9e5112f5`
- 技术方案 SHA-256 `088d4d98940d414d474219e962878c9945c574d0057be3abd136ee0fe5a06dde`
- 评判标准 SHA-256 `68773c47df20271d962b8808febfb5af1bf0725fd281f0ff7b615a809b58ab09`

[R1]: https://gitlab.eduxiji.net/csc1/csc-os/os2026/-/raw/main/%E6%93%8D%E4%BD%9C%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E8%B5%9B-%E5%85%B3%E4%BA%8E%E8%AF%84%E5%AE%A1%E5%87%86%E5%88%99%E7%9A%84%E8%BF%9B%E4%B8%80%E6%AD%A5%E8%AF%B4%E6%98%8E-%E7%BB%88%E7%89%88.pdf#page=1
[R2]: https://gitlab.eduxiji.net/csc1/csc-os/os2026/-/raw/main/%E6%93%8D%E4%BD%9C%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E8%B5%9B-%E5%85%B3%E4%BA%8E%E8%AF%84%E5%AE%A1%E5%87%86%E5%88%99%E7%9A%84%E8%BF%9B%E4%B8%80%E6%AD%A5%E8%AF%B4%E6%98%8E-%E7%BB%88%E7%89%88.pdf#page=2
[R3]: https://gitlab.eduxiji.net/csc1/csc-os/os2026/-/raw/main/%E6%93%8D%E4%BD%9C%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E8%B5%9B-%E5%85%B3%E4%BA%8E%E8%AF%84%E5%AE%A1%E5%87%86%E5%88%99%E7%9A%84%E8%BF%9B%E4%B8%80%E6%AD%A5%E8%AF%B4%E6%98%8E-%E7%BB%88%E7%89%88.pdf#page=3
[R4]: https://gitlab.eduxiji.net/csc1/csc-os/os2026/-/raw/main/%E6%93%8D%E4%BD%9C%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E8%B5%9B-%E5%85%B3%E4%BA%8E%E8%AF%84%E5%AE%A1%E5%87%86%E5%88%99%E7%9A%84%E8%BF%9B%E4%B8%80%E6%AD%A5%E8%AF%B4%E6%98%8E-%E7%BB%88%E7%89%88.pdf#page=4
[T2]: https://gitlab.eduxiji.net/csc1/csc-os/os2026/-/raw/main/2026%E5%B9%B4%E5%85%A8%E5%9B%BD%E5%A4%A7%E5%AD%A6%E7%94%9F%E8%AE%A1%E7%AE%97%E6%9C%BA%E7%B3%BB%E7%BB%9F%E8%83%BD%E5%8A%9B%E5%A4%A7%E8%B5%9B%E6%93%8D%E4%BD%9C%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E8%B5%9B%E5%85%A8%E5%9B%BD%E8%B5%9B-%E6%8A%80%E6%9C%AF%E6%96%B9%E6%A1%88.pdf#page=2
[T3]: https://gitlab.eduxiji.net/csc1/csc-os/os2026/-/raw/main/2026%E5%B9%B4%E5%85%A8%E5%9B%BD%E5%A4%A7%E5%AD%A6%E7%94%9F%E8%AE%A1%E7%AE%97%E6%9C%BA%E7%B3%BB%E7%BB%9F%E8%83%BD%E5%8A%9B%E5%A4%A7%E8%B5%9B%E6%93%8D%E4%BD%9C%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E8%B5%9B%E5%85%A8%E5%9B%BD%E8%B5%9B-%E6%8A%80%E6%9C%AF%E6%96%B9%E6%A1%88.pdf#page=3
[T4]: https://gitlab.eduxiji.net/csc1/csc-os/os2026/-/raw/main/2026%E5%B9%B4%E5%85%A8%E5%9B%BD%E5%A4%A7%E5%AD%A6%E7%94%9F%E8%AE%A1%E7%AE%97%E6%9C%BA%E7%B3%BB%E7%BB%9F%E8%83%BD%E5%8A%9B%E5%A4%A7%E8%B5%9B%E6%93%8D%E4%BD%9C%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E8%B5%9B%E5%85%A8%E5%9B%BD%E8%B5%9B-%E6%8A%80%E6%9C%AF%E6%96%B9%E6%A1%88.pdf#page=4
[T5]: https://gitlab.eduxiji.net/csc1/csc-os/os2026/-/raw/main/2026%E5%B9%B4%E5%85%A8%E5%9B%BD%E5%A4%A7%E5%AD%A6%E7%94%9F%E8%AE%A1%E7%AE%97%E6%9C%BA%E7%B3%BB%E7%BB%9F%E8%83%BD%E5%8A%9B%E5%A4%A7%E8%B5%9B%E6%93%8D%E4%BD%9C%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E8%B5%9B%E5%85%A8%E5%9B%BD%E8%B5%9B-%E6%8A%80%E6%9C%AF%E6%96%B9%E6%A1%88.pdf#page=5
[T6]: https://gitlab.eduxiji.net/csc1/csc-os/os2026/-/raw/main/2026%E5%B9%B4%E5%85%A8%E5%9B%BD%E5%A4%A7%E5%AD%A6%E7%94%9F%E8%AE%A1%E7%AE%97%E6%9C%BA%E7%B3%BB%E7%BB%9F%E8%83%BD%E5%8A%9B%E5%A4%A7%E8%B5%9B%E6%93%8D%E4%BD%9C%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E8%B5%9B%E5%85%A8%E5%9B%BD%E8%B5%9B-%E6%8A%80%E6%9C%AF%E6%96%B9%E6%A1%88.pdf#page=6
[T7]: https://gitlab.eduxiji.net/csc1/csc-os/os2026/-/raw/main/2026%E5%B9%B4%E5%85%A8%E5%9B%BD%E5%A4%A7%E5%AD%A6%E7%94%9F%E8%AE%A1%E7%AE%97%E6%9C%BA%E7%B3%BB%E7%BB%9F%E8%83%BD%E5%8A%9B%E5%A4%A7%E8%B5%9B%E6%93%8D%E4%BD%9C%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E8%B5%9B%E5%85%A8%E5%9B%BD%E8%B5%9B-%E6%8A%80%E6%9C%AF%E6%96%B9%E6%A1%88.pdf#page=7
[T8]: https://gitlab.eduxiji.net/csc1/csc-os/os2026/-/raw/main/2026%E5%B9%B4%E5%85%A8%E5%9B%BD%E5%A4%A7%E5%AD%A6%E7%94%9F%E8%AE%A1%E7%AE%97%E6%9C%BA%E7%B3%BB%E7%BB%9F%E8%83%BD%E5%8A%9B%E5%A4%A7%E8%B5%9B%E6%93%8D%E4%BD%9C%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E8%B5%9B%E5%85%A8%E5%9B%BD%E8%B5%9B-%E6%8A%80%E6%9C%AF%E6%96%B9%E6%A1%88.pdf#page=8
[alloc]: https://docs.kernel.org/core-api/memory-allocation.html
[block]: https://docs.kernel.org/block/blk-mq.html
[boot]: https://docs.kernel.org/arch/riscv/boot.html
[console]: https://docs.kernel.org/driver-api/tty/console.html
[entry]: https://docs.kernel.org/core-api/entry.html
[intr]: https://docs.kernel.org/core-api/genericirq.html
[kref]: https://docs.kernel.org/core-api/kref.html
[kself]: https://docs.kernel.org/dev-tools/kselftest.html
[lockdep]: https://docs.kernel.org/locking/lockdep-design.html
[locking]: https://docs.kernel.org/locking/locktypes.html
[loong]: https://docs.kernel.org/arch/loongarch/introduction.html
[loongisa]: https://loongson.github.io/LoongArch-Documentation/LoongArch-Vol1-EN.html
[ltp]: https://linux-test-project.readthedocs.io/en/latest/users/quick_start.html
[man-FUTEX_REQUEUE]: https://man7.org/linux/man-pages/man2/FUTEX_REQUEUE.2const.html
[man-FUTEX_WAIT]: https://man7.org/linux/man-pages/man2/FUTEX_WAIT.2const.html
[man-FUTEX_WAKE]: https://man7.org/linux/man-pages/man2/FUTEX_WAKE.2const.html
[man-_exit]: https://man7.org/linux/man-pages/man2/_exit.2.html
[man-brk]: https://man7.org/linux/man-pages/man2/brk.2.html
[man-clock_gettime]: https://man7.org/linux/man-pages/man2/clock_gettime.2.html
[man-clock_nanosleep]: https://man7.org/linux/man-pages/man2/clock_nanosleep.2.html
[man-clone]: https://man7.org/linux/man-pages/man2/clone.2.html
[man-close]: https://man7.org/linux/man-pages/man2/close.2.html
[man-dup]: https://man7.org/linux/man-pages/man2/dup.2.html
[man-epoll]: https://man7.org/linux/man-pages/man7/epoll.7.html
[man-errno]: https://man7.org/linux/man-pages/man3/errno.3.html
[man-execve]: https://man7.org/linux/man-pages/man2/execve.2.html
[man-fanotify]: https://man7.org/linux/man-pages/man7/fanotify.7.html
[man-fork]: https://man7.org/linux/man-pages/man2/fork.2.html
[man-fsync]: https://man7.org/linux/man-pages/man2/fsync.2.html
[man-futex]: https://man7.org/linux/man-pages/man2/futex.2.html
[man-getcpu]: https://man7.org/linux/man-pages/man2/getcpu.2.html
[man-getdents]: https://man7.org/linux/man-pages/man2/getdents.2.html
[man-getpid]: https://man7.org/linux/man-pages/man2/getpid.2.html
[man-getrlimit]: https://man7.org/linux/man-pages/man2/getrlimit.2.html
[man-getrusage]: https://man7.org/linux/man-pages/man2/getrusage.2.html
[man-gettimeofday]: https://man7.org/linux/man-pages/man2/gettimeofday.2.html
[man-inotify]: https://man7.org/linux/man-pages/man7/inotify.7.html
[man-inotify_add_watch]: https://man7.org/linux/man-pages/man2/inotify_add_watch.2.html
[man-ioctl]: https://man7.org/linux/man-pages/man2/ioctl.2.html
[man-ioctl_tty]: https://man7.org/linux/man-pages/man2/ioctl_tty.2.html
[man-kill]: https://man7.org/linux/man-pages/man2/kill.2.html
[man-mmap]: https://man7.org/linux/man-pages/man2/mmap.2.html
[man-mount]: https://man7.org/linux/man-pages/man2/mount.2.html
[man-mremap]: https://man7.org/linux/man-pages/man2/mremap.2.html
[man-open]: https://man7.org/linux/man-pages/man2/open.2.html
[man-pipe]: https://man7.org/linux/man-pages/man7/pipe.7.html
[man-poll]: https://man7.org/linux/man-pages/man2/poll.2.html
[man-proc_meminfo]: https://man7.org/linux/man-pages/man5/proc_meminfo.5.html
[man-read]: https://man7.org/linux/man-pages/man2/read.2.html
[man-sched]: https://man7.org/linux/man-pages/man7/sched.7.html
[man-sched_getaffinity]: https://man7.org/linux/man-pages/man2/sched_getaffinity.2.html
[man-setitimer]: https://man7.org/linux/man-pages/man2/setitimer.2.html
[man-shmat]: https://man7.org/linux/man-pages/man2/shmat.2.html
[man-shmget]: https://man7.org/linux/man-pages/man2/shmget.2.html
[man-syscall]: https://man7.org/linux/man-pages/man2/syscall.2.html
[man-termios]: https://man7.org/linux/man-pages/man3/termios.3.html
[man-times]: https://man7.org/linux/man-pages/man2/times.2.html
[man-tkill]: https://man7.org/linux/man-pages/man2/tkill.2.html
[man-uname]: https://man7.org/linux/man-pages/man2/uname.2.html
[man-wait]: https://man7.org/linux/man-pages/man2/wait.2.html
[man-write]: https://man7.org/linux/man-pages/man2/write.2.html
[ntty]: https://docs.kernel.org/driver-api/tty/n_tty.html
[oscomp]: https://github.com/oscomp/testsuits-for-oskernel
[paths]: https://docs.kernel.org/filesystems/path-lookup.html
[perf]: https://man7.org/linux/man-pages/man1/perf-stat.1.html
[posix-_Exit]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/_Exit.html
[posix-clock_gettime]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/clock_gettime.html
[posix-clock_nanosleep]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/clock_nanosleep.html
[posix-close]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/close.html
[posix-dup]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/dup.html
[posix-exec]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/exec.html
[posix-fork]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/fork.html
[posix-fsync]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/fsync.html
[posix-ftruncate]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/ftruncate.html
[posix-getpid]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/getpid.html
[posix-getrlimit]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/getrlimit.html
[posix-kill]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/kill.html
[posix-lseek]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/lseek.html
[posix-mkdir]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/mkdir.html
[posix-mmap]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/mmap.html
[posix-mprotect]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/mprotect.html
[posix-munmap]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/munmap.html
[posix-nanosleep]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/nanosleep.html
[posix-open]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/open.html
[posix-pipe]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/pipe.html
[posix-poll]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/poll.html
[posix-read]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/read.html
[posix-readdir]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/readdir.html
[posix-sched_yield]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/sched_yield.html
[posix-shmat]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/shmat.html
[posix-shmget]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/shmget.html
[posix-times]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/times.html
[posix-uname]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/uname.html
[posix-wait]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/wait.html
[posix-write]: https://pubs.opengroup.org/onlinepubs/9799919799/functions/write.html
[pt]: https://docs.kernel.org/mm/page_tables.html
[repro]: https://docs.kernel.org/kbuild/reproducible-builds.html
[riscv]: https://docs.riscv.org/reference/isa/v20260120/priv/supervisor.html
[sched]: https://docs.kernel.org/scheduler/sched-design-CFS.html
[smp]: https://docs.kernel.org/scheduler/sched-domains.html
[timer]: https://docs.kernel.org/timers/highres.html
[tty]: https://docs.kernel.org/driver-api/tty/tty_driver.html
[user]: https://docs.kernel.org/kernel-hacking/hacking.html
[vfs]: https://docs.kernel.org/filesystems/vfs.html
[virt14]: https://docs.oasis-open.org/virtio/virtio/v1.4/cs01/virtio-v1.4-cs01.html
[virtio]: https://docs.kernel.org/driver-api/virtio/virtio.html
[wait]: https://docs.kernel.org/driver-api/basics.html
