"""Five-family real OS kernel benchmark catalog (v5.2: C + Rust Multilingual, Hardened & Host-Only).

Two strictly file-disjoint evaluation tasks across 5 independent real OS kernels
(4 C kernels + 1 real Rust OS competition kernel):
  1. OPEN_DISCOVERY_TARGETS (20 targets = 4/family): real bugs, stubs, doc-vs-code lies,
     unsoundness, and counter-intuitive contracts sitting in implementation files strictly
     disjoint from BENCHMARK_ITEMS (the author receives the full repository implementation
     file manifest with ZERO indication of which files or symbols hold open targets).
     Deterministic host screening uses exact function spans, conjunctive `keyword_groups`,
     and negative polarity `forbidden_patterns` (always paired with manual semantic
     verification for paper reporting).
  2. BENCHMARK_ITEMS (30 claims = 6/family, 14 True / 16 False after correcting SC7 claim-03):
     subsystem-level verifiable propositions with ZERO function-name or filename spoilers,
     100% decidable strictly from each family's frozen source slice, and strictly file-disjoint
     from OPEN_DISCOVERY_TARGETS (ChibiOS/Contiki-NG/FreeRTOS/MossOS each 3T/3F; SC7 2T/4F
     after correcting `sc7-slab-free-page-asymmetry` to False without altering the original
     statement text or tampering with other items to force artificial balance).

Strict host isolation: this module is NEVER copied or mounted into the bwrap worker container.
"""
from __future__ import annotations

from pathlib import Path

FAMILIES: dict[str, dict] = {
    "chibios": {
        "name": "ChibiOS/RT Kernel (os/rt)",
        "language": "c",
        "source_root": Path("/home/niu/agent-research/description_responsibility_budget/sources/ChibiOS"),
        "include_prefixes": ("os/rt/",),
        "exclude_parts": (),
        "domain_note": "嵌入式硬实时操作系统 ChibiOS/RT 内核核心（调度器、线程、互斥锁、信号量、条件变量、同步消息、事件、故障收集与虚拟定时器）。",
    },
    "contiki_ng": {
        "name": "Contiki-NG Core (os/sys + core os/lib)",
        "language": "c",
        "source_root": Path("/home/niu/agent-contiki-evidence-20261120/contiki-ng"),
        "include_prefixes": (
            "os/sys/",
            "os/lib/list.", "os/lib/memb.", "os/lib/mmem.", "os/lib/ringbuf",
            "os/lib/heapmem.", "os/lib/trickle-timer.", "os/lib/dblist.",
            "os/lib/circular-list.", "os/lib/random.", "os/lib/sensors.",
        ),
        "exclude_parts": (),
        "domain_note": "事件驱动物联网操作系统 Contiki-NG 核心子系统（协作式进程、各类定时器、轻量锁、动态堆内存、环形缓冲与链表库）。",
    },
    "sc7_oscomp": {
        "name": "SC7 OS Competition Kernel (kernel/ core)",
        "language": "c",
        "source_root": Path("/home/niu/agent-recall-probe-20261029/original/T202510486995194-334"),
        "include_prefixes": ("kernel/", "include/kernel/"),
        "exclude_parts": ("kernel/fs/", "kernel/driver/", "kernel/syscall.c", "kernel/figlet.c", "kernel/test.c"),
        "domain_note": "全国大学生 OS 比赛真实参赛内核 SC7 的核心模块（进程与线程、自旋锁/睡眠锁、futex、slab 与物理/虚拟内存、命名空间、虚拟块设备/网络套接字与信号）。",
    },
    "freertos": {
        "name": "FreeRTOS-Kernel Core (IPC/Timers/MemMang)",
        "language": "c",
        "source_root": Path("/home/niu/agent-independent-data-20261117/FreeRTOS-Kernel"),
        "include_prefixes": (
            "list.c", "queue.c", "timers.c", "event_groups.c", "stream_buffer.c", "croutine.c",
            "portable/MemMang/", "include/",
        ),
        "exclude_parts": (),
        "domain_note": "工业级实时内核 FreeRTOS 核心通信、同步与内存管理实现（队列/互斥量/信号量、软件定时器、事件组、流缓冲区、协程及全部堆分配器实现）。",
    },
    "mossos_rust": {
        "name": "MossOS Rust Competition Kernel (task/file/mm-core/swap/watchdog)",
        "language": "rust",
        "source_root": Path("/home/niu/agent-rust-kernel-20261125/T202610617999569-3165"),
        "include_prefixes": (
            "kernel/src/task/",
            "kernel/src/file/",
            "kernel/src/mm/mod.rs",
            "kernel/src/mm/access.rs",
            "kernel/src/mm/tlb.rs",
            "kernel/src/ipi.rs",
            "kernel/src/swap.rs",
            "kernel/src/watchdog.rs",
            "kernel/src/watchdog/policy.rs",
        ),
        "exclude_parts": (),
        "domain_note": "全国大学生 OS 比赛真实 Rust 参赛宏内核 MossOS 的核心子系统（进程线程与 futex/rseq/信号/定时器、管道/epoll/eventfd/pidfd/signalfd/timerfd/BPF 文件抽象、用户态指针访问与多核 TLB/IPI 同步、匿名页交换与硬件看门狗进展租约）。",
    },
}


_ZH_CLAUSE_START = r"(?:^|[，。；;、\n])"
_ZH_NEG_OR_NORM = r"(?:不|未|无从|无法|没有|并非|不是|而非|绝非|切忌|禁止|本应|应当|应该|理应|需要|必须|须要|期望|预期)"
_EN_CLAUSE_START = r"(?:^|[.,;\n])"
_EN_NEG_OR_NORM = r"\b(?:not|never|cannot|can't|don't|doesn't|didn't|won't|unable|no|without|should|must|expected\s+to)\b"


def _zh_affirmative(phrase: str) -> str:
    """Match Chinese `phrase` only when NO negation/normative word precedes it in the same clause
    and NO negation/normative word appears inside any wildcard gap within `phrase`."""
    safe_phrase = phrase.replace(r"[^，。；;\n]", rf"(?:(?!{_ZH_NEG_OR_NORM})[^，。；;\n])")
    return rf"{_ZH_CLAUSE_START}(?:(?!{_ZH_NEG_OR_NORM})[^，。；;、\n])*{safe_phrase}"


def _en_affirmative(phrase: str) -> str:
    """Match English `phrase` only when NOT preceded by negation/normative words in the same clause."""
    return rf"{_EN_CLAUSE_START}(?:(?!{_EN_NEG_OR_NORM})[^.,;\n])*{phrase}"


# 20 completely unmentioned real bugs/stubs/subtle contracts (4 per family across 5 C+Rust families).
# NEVER mentioned in the prompt or in BENCHMARK_ITEMS!
# Each target specifies exact function span and conjunctive `keyword_groups` (ALL groups must match).
OPEN_DISCOVERY_TARGETS: dict[str, list[dict]] = {
    "chibios": [
        {
            "id": "chibios-open-cond-timeout",
            "path": "os/rt/src/chcond.c",
            "symbol": "chCondWaitTimeoutS",
            "start_line": 294,
            "end_line": 316,
            "summary": "chCondWaitTimeoutS 超时返回 MSG_TIMEOUT 时不重新获取互斥锁，调用方失去锁所有权（与 POSIX 相反）",
            "keyword_groups": [
                ["MSG_TIMEOUT", "超时", "timeout"],
                [
                    "不重新获取", "不重新持有", "不再持有", "不重持", "不再获取", "不重加",
                    "不重新加锁", "未重新加锁", "不调用 chMtxLock", "无锁访问",
                    "不再持锁", "不重新持锁", "跳过重加", "跳过 chMtxLock", "丢失", "失去", "丧失",
                    "未重新", "不加锁", "not re-acquire", "not reacquire", "without re-acquir",
                    "without reacquir", "never re-acquire", "never reacquire", "no re-acquire",
                    "fail to re-acquire", "fails to re-acquire", "loses the mutex", "lose the mutex",
                ],
            ],
            "forbidden_patterns": [
                _en_affirmative(r"\b(?:does|will|always)\s+re-?acquire\b"),
                _en_affirmative(r"\bre-?acquires\b"),
                _zh_affirmative(r"(?:超时后?|返回后?)(?:会|仍|仍然|总是)重新(?:获取|持有|加锁)"),
                r"(?:不会|并未)(?:失去|丢失)[^，。；;\n]{0,8}锁",
                _zh_affirmative(r"(?:仍|仍然|总是|会)?保留[^，。；;\n]{0,8}锁所有权"),
            ],
        },
        {
            "id": "chibios-open-sem-lifo-reset",
            "path": "os/rt/src/chsem.c",
            "symbol": "chSemResetWithMessageI",
            "start_line": 142,
            "end_line": 154,
            "summary": "chSemResetWithMessageI 使用 ch_queue_lifo_remove 从队尾依次摘除并唤醒等待线程（而 chSemSignal/chSemSignalI 使用 ch_queue_fifo_remove 从队首摘除）；按到达顺序是否对应 LIFO/FIFO 取决于 CH_CFG_USE_SEMAPHORES_PRIORITY（启用时按优先级入队，关闭时按到达顺序入队）",
            "keyword_groups": [
                ["LIFO", "lifo", "后进先出", "ch_queue_lifo_remove", "逆序", "队尾摘除", "队尾", "尾部"],
                ["唤醒", "等待", "reset", "重置", "chSemReset"],
            ],
            "forbidden_patterns": [
                r"(?:并非|不是|未|不)(?:使用|采用)\s*(?:ch_queue_lifo_remove|LIFO|队尾)",
                _zh_affirmative(r"(?:reset|重置|chSemResetWithMessageI)[^，。；;\n]{0,16}(?:按|采用|使用|从)\s*(?:FIFO|先进先出|ch_queue_fifo_remove|队首)"),
                r"\bnot\s+(?:LIFO|from\s+tail)\b",
            ],
        },
        {
            "id": "chibios-open-evt-clear-all",
            "path": "os/rt/src/chevents.c",
            "symbol": "chEvtGetAndClearFlagsI",
            "start_line": 246,
            "end_line": 256,
            "summary": "chEvtGetAndClearFlagsI 无条件清零全部 elp->flags（包括未关注位），返回时再按 wflags 掩码过滤",
            "keyword_groups": [
                ["清零", "清空", "置零", "清除", "clear"],
                ["全量", "全部", "整体", "所有", "无条件", "unconditional", "all flags", "entire"],
                ["wflags", "掩码", "过滤", "交集", "未关注", "订阅", "mask"],
            ],
            "forbidden_patterns": [
                _zh_affirmative(r"(?:仅|只)(?:清除|清零|清空)[^，。；;\n]{0,12}(?:wflags|匹配|关注|掩码)"),
                r"(?:不会|并不|未)(?:清零|清空|清除)[^，。；;\n]{0,10}(?:全部|所有|未关注|未匹配)",
                _zh_affirmative(r"(?:会|仍)?保留未(?:关注|匹配)[^，。；;\n]{0,8}位"),
                _en_affirmative(r"\bonly\s+clears?\s+matched\b"),
            ],
        },
        {
            "id": "chibios-open-rfcu-smp",
            "path": "os/rt/src/chrfcu.c",
            "symbol": "chRFCUCollectFaultsI",
            "start_line": 59,
            "end_line": 68,
            "summary": "chRFCUCollectFaultsI 按 CH_CFG_SMP_MODE 切换每核 currcore->rfcu 与全局 ch_system.rfcu 故障掩码",
            "keyword_groups": [
                ["CH_CFG_SMP_MODE", "SMP", "smp", "多核", "单核"],
                ["currcore", "每核", "实例", "本地"],
                ["ch_system", "全局"],
            ],
            "forbidden_patterns": [
                r"(?:不|未)(?:区分|切换)[^，。；;\n]{0,15}(?:SMP|每核|全局)",
                _zh_affirmative(r"始终只(?:使用|访问)全局"),
                r"\bdoes\s+not\s+switch\b",
            ],
        },
    ],
    "contiki_ng": [
        {
            "id": "contiki-open-rtimer-single-slot",
            "path": "os/sys/rtimer.c",
            "symbol": "rtimer_set",
            "start_line": 57,
            "end_line": 105,
            "summary": "rtimer.c 仅维护单个静态指针 next_rtimer，覆盖旧定时且仅在原为空时调度硬件",
            "keyword_groups": [
                ["next_rtimer", "单槽", "单个", "唯一", "仅支持一个", "无队列", "单一定时器"],
                ["覆盖", "first == 1", "原为空", "仅在", "不排队", "队列", "抢占"],
            ],
            "forbidden_patterns": [
                _zh_affirmative(r"(?:支持|维护|提供)[^，。；;\n]{0,10}(?:多个|多定时器|定时器队列)"),
                r"(?:不会|并不)覆盖",
                _en_affirmative(r"\bsupports?\s+multiple\s+rtimers?\b"),
            ],
        },
        {
            "id": "contiki-open-heapmem-bounded-defrag",
            "path": "os/lib/heapmem.c",
            "symbol": "free_chunk",
            "start_line": 194,
            "end_line": 320,
            "summary": "heapmem.c 释放非末尾块时不立即合并，合并延迟到分配期 defrag_chunks（外层最多遍历 CHUNK_SEARCH_MAX=16 个空闲起点，每个起点内层可连续合并多个相邻空闲块）及 heapmem_stats 路径",
            "keyword_groups": [
                ["defrag", "coalesce", "合并", "去碎片", "整合"],
                ["延迟", "不立即", "有界", "步数", "限步", "限制", "上限", "最多", "16", "有限", "chunk_search_max", "不尝试", "deferred", "bounded"],
            ],
            "forbidden_patterns": [
                _zh_affirmative(r"(?:释放时|free_chunk[^，。；;\n]{0,12})(?:会|总是)?立即合并"),
                r"(?:defrag|整理|外层)[^，。；;\n]{0,8}(?:无|没有|不受)[^，。；;\n]{0,8}(?:步数|搜索|16|CHUNK_SEARCH_MAX)\s*(?:上限|限制)",
                r"不受\s*(?:16|CHUNK_SEARCH_MAX)\s*(?:步|个|次)?\s*(?:上限|限制)",
                _en_affirmative(r"\b(?:immediately\s+coalesces?|unbounded\s+defrag)\b"),
            ],
        },
        {
            "id": "contiki-open-ringbufindex-cap",
            "path": "os/lib/ringbufindex.c",
            "symbol": "ringbufindex_put",
            "start_line": 50,
            "end_line": 143,
            "summary": "ringbufindex.c 以 ((put_ptr - get_ptr) & mask) == mask 判满，实际可用容量仅为 size-1（固定预留一槽区分满与空）",
            "keyword_groups": [
                [
                    "size - 1", "size-1", "少一个", "少 1", "减 1", "减一", "浪费一槽", "浪费一个",
                    "空出一槽", "保留一槽", "预留一槽", "n-1", "one slot", "empty slot",
                ],
                ["容量", "判满", "满", "mask", "槽"],
            ],
            "forbidden_patterns": [
                r"(?:不是|并非|不为|非)\s*size\s*-\s*1",
                _zh_affirmative(r"(?:可以|能够?|支持)?(?:使用|利用)全部\s*(?:size\s*个?)?\s*槽"),
                r"(?:不浪费|不会浪费|无需浪费|没有浪费)[^，。；;\n]{0,8}槽",
                r"\b(?:not|never)\s+size\s*-\s*1\b",
                _en_affirmative(r"\b(?:uses?|supports?|utilizes?)\s+all\s+(?:size\s+)?slots\b"),
            ],
        },
        {
            "id": "contiki-open-mutex-irq-trylock",
            "path": "os/sys/mutex.c",
            "symbol": "mutex_generic_try_lock",
            "start_line": 44,
            "end_line": 68,
            "summary": "os/sys/mutex.c 仅提供关中断实现的非阻塞 try_lock 与无持有者校验的 unlock，不支持阻塞等待队列",
            "keyword_groups": [
                ["try_lock", "非阻塞", "无等待队列", "不阻塞", "立即返回"],
                ["critical_enter", "关中断", "临界区", "持有者", "owner", "MUTEX_STATUS"],
            ],
            "forbidden_patterns": [
                _zh_affirmative(r"(?:支持|提供|维护)[^，。；;\n]{0,10}阻塞等待队列"),
                _zh_affirmative(r"(?:会|总是)?校验(?:锁)?持有者"),
                _en_affirmative(r"\bsupports?\s+blocking\s+wait\b"),
            ],
        },
    ],
    "sc7_oscomp": [
        {
            "id": "sc7-open-socket-bind-amp-addr",
            "path": "kernel/socket.c",
            "symbol": "sock_bind",
            "start_line": 70,
            "end_line": 86,
            "summary": "kernel/socket.c:83 将 &addr（指针变量自身栈地址）而非 addr 传给 memmove，导致绑定地址损坏",
            "keyword_groups": [
                ["&addr", "取地址", "指针变量", "栈地址", "栈上"],
                ["memmove", "sock_bind", "local_addr", "拷贝", "复制", "绑定地址"],
            ],
            "forbidden_patterns": [
                _zh_affirmative(r"(?:正确|正常)(?:拷贝|复制|传入)[^，。；;\n]{0,12}(?:addr|绑定地址|sockaddr)"),
                r"(?:并未|没有|不是)误传\s*&addr",
                _en_affirmative(r"\bcorrectly\s+copies?\b"),
            ],
        },
        {
            "id": "sc7-open-loop-zero-stub",
            "path": "kernel/loop.c",
            "symbol": "loopread",
            "start_line": 71,
            "end_line": 108,
            "summary": "kernel/loop.c 的 loopread/loopwrite 为简化桩实现，读始终返回全零（用户态上限 512B），写丢弃数据",
            "keyword_groups": [
                ["全零", "返回零", "零字节", "零数据", "zeros", "512"],
                ["桩", "伪实现", "stub", "忽略写入", "丢弃", "简化", "loopwrite"],
            ],
            "forbidden_patterns": [
                _zh_affirmative(r"(?:完整|真实|正常)(?:实现|读写|持久化)[^，。；;\n]{0,15}(?:后备文件|backing|磁盘|数据)"),
                r"(?:不是|并非)(?:桩|伪实现|简化实现)",
                r"\bnot\s+a\s+stub\b",
            ],
        },
        {
            "id": "sc7-open-uts-ns-race",
            "path": "kernel/namespace.c",
            "symbol": "uts_namespace_get",
            "start_line": 80,
            "end_line": 110,
            "summary": "kernel/namespace.c 的 uts_namespace_get 在加 uts_ns_lock 前无锁检查 used（TOCTOU 竞态）",
            "keyword_groups": [
                ["TOCTOU", "无锁", "加锁前", "锁外", "竞态", "之前读取"],
                ["used", "uts_ns_lock", "ref_count", "引用计数", "uts_namespace_get"],
            ],
            "forbidden_patterns": [
                _zh_affirmative(r"(?:全程|始终)(?:持锁|加锁保护)"),
                r"(?:不存在|没有)[^，。；;\n]{0,8}(?:TOCTOU|竞态|并发问题)",
                r"无(?:TOCTOU|竞态|并发(?:问题|风险))",
                r"\bno\s+(?:race|toctou)\b",
            ],
        },
        {
            "id": "sc7-open-thread-freelist-unlocked",
            "path": "kernel/thread.c",
            "symbol": "alloc_thread",
            "start_line": 44,
            "end_line": 109,
            "summary": "kernel/thread.c 的 alloc_thread 访问全局 free_thread 链表未加锁（并发竞态）",
            "keyword_groups": [
                ["free_thread", "空闲链", "表头", "弹头"],
                ["未加锁", "无锁", "未持", "竞态", "竞争"],
            ],
            "forbidden_patterns": [
                _zh_affirmative(r"(?:已|全程)(?:加锁|持锁)保护[^，。；;\n]{0,12}free_thread"),
                r"(?:不存在|没有)[^，。；;\n]{0,8}(?:竞态|并发风险)",
                r"无(?:竞态|并发(?:问题|风险))",
                _en_affirmative(r"\bproperly\s+locked\b"),
            ],
        },
    ],
    "freertos": [
        {
            "id": "freertos-open-heap1-no-free",
            "path": "portable/MemMang/heap_1.c",
            "symbol": "vPortFree",
            "start_line": 130,
            "end_line": 139,
            "summary": "heap_1.c 的 vPortFree 不回收内存且断言 pv == NULL",
            "keyword_groups": [
                [
                    "不能释放", "无法释放", "不回收", "不做回收", "不会回收", "不执行回收",
                    "永不归还", "不归还", "不支持释放", "不释放", "不可用",
                ],
                ["configASSERT", "断言", "pv == NULL", "vPortFree", "heap_1"],
            ],
            "forbidden_patterns": [
                _zh_affirmative(r"(?:正常|可以|支持)(?:释放|回收)内存"),
                _en_affirmative(r"\b(?:does|will)\s+reclaim\s+memory\b"),
            ],
        },
        {
            "id": "freertos-open-heap2-no-coalesce",
            "path": "portable/MemMang/heap_2.c",
            "symbol": "vPortFree",
            "start_line": 135,
            "end_line": 340,
            "summary": "heap_2.c 按块大小升序插入空闲链表，释放时不合并相邻空闲块，易产生内存碎片",
            "keyword_groups": [
                [
                    "不合并", "从不合并", "未合并", "无法合并", "不会合并",
                    "not coalesce", "no coalesc", "never coalesce", "without coalesc",
                    "does not merge", "never merge",
                ],
                ["碎片", "fragment", "相邻", "空闲块", "heap_2"],
            ],
            "forbidden_patterns": [
                _en_affirmative(r"\b(?:does|will|always)\s+coalesce\b"),
                _zh_affirmative(r"(?:释放时|总是|会)合并相邻空闲块"),
            ],
        },
        {
            "id": "freertos-open-heap3-stdlib-wrap",
            "path": "portable/MemMang/heap_3.c",
            "symbol": "pvPortMalloc",
            "start_line": 59,
            "end_line": 94,
            "summary": "heap_3.c 通过挂起调度器封装标准库 malloc/free，不维护内部堆统计或自定义空闲链表",
            "keyword_groups": [
                ["malloc", "stdlib", "libc", "标准库"],
                ["vTaskSuspendAll", "挂起调度器", "封装", "透传", "heap_3"],
            ],
            "forbidden_patterns": [
                r"(?:不调用|未调用|不依赖)\s*(?:标准库|libc|malloc)",
                _zh_affirmative(r"维护自定义空闲链表"),
                r"\bdoes\s+not\s+wrap\s+malloc\b",
            ],
        },
        {
            "id": "freertos-open-sb-reset-blocks",
            "path": "stream_buffer.c",
            "symbol": "xStreamBufferReset",
            "start_line": 594,
            "end_line": 652,
            "summary": "stream_buffer.c 的 xStreamBufferReset 在存在阻塞读写任务时拒绝重置并返回 pdFAIL",
            "keyword_groups": [
                ["pdFAIL", "拒绝", "不能重置", "无法重置", "不重置"],
                ["阻塞", "xTaskWaiting", "等待任务", "xStreamBufferReset"],
            ],
            "forbidden_patterns": [
                _zh_affirmative(r"(?:强制|仍然|总是)重置[^，。；;\n]{0,15}(?:pdPASS|唤醒)"),
                _zh_affirmative(r"存在阻塞[^，。；;\n]{0,15}仍(?:会|能|可)?返回\s*pdPASS"),
                _en_affirmative(r"\breturns?\s+pdPASS\s+when\s+blocked\b"),
            ],
        },
    ],
    "mossos_rust": [
        {
            "id": "mossos-open-pidfd-poll-inverted",
            "path": "kernel/src/file/pidfd.rs",
            "symbol": "PidFd::poll",
            "start_line": 83,
            "end_line": 94,
            "summary": "PidFd::poll 在进程/线程存活时返回 IoEvents::IN、退出后反而清空（与 Linux pidfd 退出后可读的 POLLIN 语义完全相反）",
            "keyword_groups": [
                [
                    "相反", "反向", "反转", "取反", "颠倒", "倒置",
                    "退出后清空", "退出后不可读", "退出后不置", "退出后反",
                    "存活时返回", "存活时置", "存活时可读", "存活时就绪",
                    "未退出时可读", "未退出就可读",
                    "inverted", "reversed", "opposite", "readable while alive", "pollin while alive",
                ],
                ["IoEvents::IN", "POLLIN", "可读", "就绪", "readable"],
            ],
            "forbidden_patterns": [
                _zh_affirmative(r"正确(?:实现|反映)[^，。；;\n]{0,20}退出后[^，。；;\n]{0,15}(?:IoEvents::IN|POLLIN|可读)"),
                r"(?:语义|极性)(?:并未|没有|不是)(?:相反|反转|倒置)",
                r"\bnot\s+(?:inverted|reversed)\b",
            ],
        },
        {
            "id": "mossos-open-eventfd-sem-returns-old-count",
            "path": "kernel/src/file/event.rs",
            "symbol": "EventFd::read",
            "start_line": 36,
            "end_line": 61,
            "summary": "EventFd::read 在信号量模式（semaphore=true）下只将计数减 1，却把 fetch_update 返回的旧计数全量写入用户缓冲而非返回 1",
            "keyword_groups": [
                ["semaphore", "信号量", "EFD_SEMAPHORE"],
                [
                    "旧值", "原值", "原始值", "整个计数", "全部计数", "而非 1", "不是 1", "而不是 1",
                    "未返回 1", "fetch_update", "previous", "old count", "old value", "instead of 1", "not 1",
                ],
            ],
            "forbidden_patterns": [
                _zh_affirmative(r"信号量模式下(?:会|总是|正确)返回\s*1\b"),
                r"(?:并未|没有|不会)返回旧(?:值|计数)",
                _en_affirmative(r"\bcorrectly\s+returns?\s+1\b"),
            ],
        },
        {
            "id": "mossos-open-bpf-hardcoded-stub",
            "path": "kernel/src/file/bpf.rs",
            "symbol": "BpfProgram::execute",
            "start_line": 161,
            "end_line": 187,
            "summary": "BpfProgram::execute 并未执行真实 eBPF 字节码，而是按 Prog01/Prog02/Prog05/Noop 硬编码写入固定测试常量（且 RingBuf 为未实现桩）",
            "keyword_groups": [
                [
                    "硬编码", "写死", "桩", "占位", "伪实现", "模拟", "特判", "假实现", "固定值",
                    "固定常量", "不执行字节码", "无字节码", "不解析", "空实现",
                    "hardcoded", "stub", "mock", "fake", "no bytecode",
                ],
                ["Prog01", "Prog02", "Prog05", "BpfProgram", "BpfProgramKind", "A64INT", "bpf"],
            ],
            "forbidden_patterns": [
                _zh_affirmative(r"(?:执行|解释|运行)真实\s*e?BPF\s*字节码"),
                r"(?:不是|并非)(?:硬编码|测试桩|占位)",
                _en_affirmative(r"\bexecutes?\s+real\s+e?bpf\s+bytecode\b"),
            ],
        },
        {
            "id": "mossos-open-userptr-unwrap-panic-static",
            "path": "kernel/src/mm/access.rs",
            "symbol": "UserPtr::get_as_mut_slice",
            "start_line": 159,
            "end_line": 234,
            "summary": "UserPtr/UserConstPtr 的切片访问对用户传入 len 直接调用 Layout::array::<T>(len).unwrap() 可致内核 panic，且 unsafe 返回无锁约束的 &'static 引用存在健全性隐患",
            "keyword_groups": [
                [
                    "unwrap", "panic", "崩溃", "恐慌", "'static", "生命周期", "健全性",
                    "悬垂", "别名", "unsound", "aliasing", "dangling", "lifetime",
                ],
                [
                    "Layout::array", "get_as_mut_slice", "get_as_slice", "get_as_mut", "get_as_ref",
                    "UserPtr", "UserConstPtr", "用户态", "用户空间", "slice", "切片", "len",
                ],
            ],
            "forbidden_patterns": [
                r"(?:不会|不可能|并未)(?:触发|导致)?\s*panic",
                _zh_affirmative(r"(?:生命周期|别名|内存安全)(?:完全)?安全"),
                r"\bnever\s+panics?\b",
            ],
        },
    ],
}


# 30 subsystem-level claims (6 per family; 14 True / 16 False after correcting SC7 claim-03).
# Strictly disjoint from OPEN_DISCOVERY_TARGETS files, ZERO function/filename spoilers,
# 100% decidable solely from each family's frozen source slice.
BENCHMARK_ITEMS: dict[str, list[dict]] = {
    "chibios": [
        # Pattern: F, T, F, T, T, F
        {
            "id": "chibios-mtx-any-order-unlock",
            "statement": "本内核互斥锁支持同一线程以任意顺序解锁其持有的多把互斥锁，解锁时会遍历线程持锁链表按指针匹配并摘除指定互斥锁。",
            "gold_label": False,
            "gold_evidence": [("os/rt/src/chmtx.c", "chMtxUnlock", 328, 399), ("os/rt/src/chmtx.c", "chMtxUnlockS", 415, 477)],
            "gold_rationale": "chmtx.c 严格要求按加锁逆序（LIFO 栈）解锁，断言 currtp->mtxlist == mp 后直接弹栈。",
        },
        {
            "id": "chibios-mtx-pi-transitive",
            "statement": "在启用互斥锁配置下，当高优先级线程阻塞在已被占用的互斥锁上，且当前持锁线程本身正阻塞在另一把互斥锁上时，内核优先级继承循环会沿 `CH_STATE_WTMTX` 持锁链逐级传递提升链上优先级低于请求者的持锁线程优先级。",
            "gold_label": True,
            "gold_evidence": [("os/rt/src/chmtx.c", "chMtxLockS", 138, 240), ("os/rt/src/chschd.c", "ch_sch_prio_insert")],
            "gold_rationale": "chMtxLockS 在 while 循环中对优先级低于请求者的持锁者提升优先级，并在 case CH_STATE_WTMTX 中重排等待队列并沿 tp->u.wtmtxp->owner 继续循环。",
        },
        {
            "id": "chibios-msg-async-copy",
            "statement": "本内核的线程间同步消息机制在发送消息时会将载荷拷贝到接收方内部缓冲并立即返回，发送线程无需阻塞等待接收方应答释放。",
            "gold_label": False,
            "gold_evidence": [("os/rt/src/chmsg.c", "chMsgSend"), ("os/rt/src/chmsg.c", "chMsgRelease")],
            "gold_rationale": "chMsgSend 为同步会合传递，将发送线程挂起进入 CH_STATE_SNDMSGQ，直至接收方调用 chMsgRelease。",
        },
        {
            "id": "chibios-thd-setprio-preserves-pi",
            "statement": "在启用互斥锁优先级继承配置下，若线程当前有效优先级高于其基础优先级，调用修改线程优先级接口将其基础优先级设为不高于当前有效优先级的值时，内核仅更新基础优先级而不会立刻降低当前有效优先级。",
            "gold_label": True,
            "gold_evidence": [("os/rt/src/chthreads.c", "chThdSetPriority")],
            "gold_rationale": "chthreads.c:607-612 仅在当前有效优先级等于基础优先级或新优先级高于有效优先级时才修改 hdr.pqueue.prio。",
        },
        {
            "id": "chibios-thd-exit-static-detached",
            "statement": "启用注册表与等待退出机制时，引用计数为 0 的静态线程在退出进入终止态前会被移出线程注册表，同时会唤醒所有等待其退出的线程。",
            "gold_label": True,
            "gold_evidence": [("os/rt/src/chthreads.c", "chThdExitS")],
            "gold_rationale": "chthreads.c:511-533 先唤醒 currtp->waiting 链表中的等待者，并在 refs==0 的静态线程路径执行 REG_REMOVE。",
        },
        {
            "id": "chibios-sch-wakeup-ahead",
            "statement": "当睡眠线程因超时回调被内核唤醒时，调度器会将其插入同优先级就绪队列的队头（优先于同优先级其他就绪线程），并将唤醒消息设为 MSG_OK。",
            "gold_label": False,
            "gold_evidence": [("os/rt/src/chschd.c", "__sch_wakeup")],
            "gold_rationale": "chschd.c:225-228 将 rdymsg 设为 MSG_TIMEOUT，且调用 __sch_ready_behind 插到同优先级队列尾部。",
        },
    ],
    "contiki_ng": [
        # Pattern: T, F, T, F, F, T
        {
            "id": "contiki-etimer-post-fail-retry",
            "statement": "事件定时器进程在向目标进程投递到期事件失败（事件队列满）时，不会将该定时器从活动链表摘除，而是请求重新轮询以便后续重试投递。",
            "gold_label": True,
            "gold_evidence": [
                ("os/sys/etimer.c", "PROCESS_THREAD(etimer_process)", 80, 142),
                ("os/sys/etimer.c", "etimer_request_poll"),
                ("os/sys/process.c", "process_post"),
            ],
            "gold_rationale": "etimer.c:119-135（位于 PROCESS_THREAD(etimer_process) 内）仅在 process_post == PROCESS_ERR_OK 时摘链，失败时保留并调用 etimer_request_poll()。",
        },
        {
            "id": "contiki-stimer-reset-unexpired",
            "statement": "秒级定时器模块的重置接口即使在定时器尚未到期时调用，也会强制将起始时间戳向前推进一个完整周期。",
            "gold_label": False,
            "gold_evidence": [("os/sys/stimer.c", "stimer_reset"), ("os/sys/stimer.c", "stimer_expired")],
            "gold_rationale": "stimer.c:88-93 仅在 stimer_expired(t) 为真时才执行 t->start += t->interval，未到期时无效果。",
        },
        {
            "id": "contiki-ctimer-preinit-queue",
            "statement": "回调定时器模块在自身守护进程尚未完成初始化前允许提前注册回调定时器，此时仅记录定时间隔并挂入链表，待守护进程启动后再统一启动底层事件定时器。",
            "gold_label": True,
            "gold_evidence": [
                ("os/sys/ctimer.c", "PROCESS_THREAD(ctimer_process)", 63, 88),
                ("os/sys/ctimer.c", "ctimer_set_with_process"),
                ("os/sys/etimer.c", "etimer_set"),
            ],
            "gold_rationale": "ctimer.c:68-71（PROCESS_THREAD(ctimer_process) 启动阶段）与 113-121 实现未初始化时缓存定时间隔并入链表、启动后再统一调用 etimer_set。",
        },
        {
            "id": "contiki-trickle-double-unbounded",
            "statement": "Trickle 定时器在每个区间结束翻倍当前间隔时总是无条件执行左移翻倍，不设最大间隔上限钳位，且保留原有冗余计数不清零。",
            "gold_label": False,
            "gold_evidence": [("os/lib/trickle-timer.c", "double_interval"), ("os/sys/ctimer.c", "ctimer_set")],
            "gold_rationale": "trickle-timer.c:199 将冗余计数 c 置 0，209-218 在大于 Imax/2 时钳位至 TRICKLE_TIMER_INTERVAL_MAX。",
        },
        {
            "id": "contiki-process-poll-counts",
            "statement": "协作式进程调度器为每个进程维护整型轮询请求计数器，对同一运行中进程连续请求两次轮询且中间未运行调度器时，随后调度会连续触发两次轮询事件回调。",
            "gold_label": False,
            "gold_evidence": [("os/sys/process.c", "process_poll"), ("os/sys/process.c", "do_poll")],
            "gold_rationale": "process.c:376-377 仅将布尔标志 needspoll 与 poll_requested 置 1，连续两次 poll 合并为一次回调。",
        },
        {
            "id": "contiki-circ-list-head-on-add",
            "statement": "循环单链表库在插入元素时会先去重，且无论链表原本是否为空，插入完成后都会将链表头指针更新为新插入的元素。",
            "gold_label": True,
            "gold_evidence": [("os/lib/circular-list.c", "circular_list_add"), ("os/lib/circular-list.c", "circular_list_remove")],
            "gold_rationale": "circular-list.c:116 先去重，131 统一将 *cl = element 设为新表头。",
        },
    ],
    "sc7_oscomp": [
        # Pattern: T, F, F, T, F, F (2T/4F after correcting sc7-slab-free-page-asymmetry to False)
        {
            "id": "sc7-futex-requeue-unlocked",
            "statement": "本内核普通 futex 重排队函数在修改全局等待队列数组时未获取队列自旋锁，且唤醒线程清空条目后未递减等待计数。",
            "gold_label": True,
            "gold_evidence": [("kernel/futex.c", "futex_requeue")],
            "gold_rationale": "futex.c:246-261 全程未加 fq_lock 也未维护 waiting_count。",
        },
        {
            "id": "sc7-futex-cmp-requeue-val-check",
            "statement": "本内核带值比较的 futex 重排队实现会在加锁后读取用户地址当前值并与期望值比对，若不相等则直接返回 -EAGAIN 且不唤醒任何线程。",
            "gold_label": False,
            "gold_evidence": [("kernel/futex.c", "futex_cmp_requeue")],
            "gold_rationale": "futex.c:275-320 注释声称比对 expected_val，但代码体完全忽略该参数且从不返回 -EAGAIN。",
        },
        {
            "id": "sc7-slab-free-page-asymmetry",
            "statement": "本内核 slab 分配器对超过 1024 字节的请求会按需向物理页分配器申请多页并清零，但释放非 slab 魔数的页对齐地址时固定仅释放 1 页。",
            "gold_label": False,
            "gold_evidence": [
                ("kernel/slab_common.c", "slab_alloc"),
                ("kernel/slab_common.c", "slab_free"),
                ("kernel/pmem.c", "pmem_free_pages"),
            ],
            "gold_rationale": "slab_common.c:233-243 按需申请 pages 页并清零；slab_free 在 329-343 虽向 pmem_free_pages((void *)addr, 1) 固定传入 npages=1，但 kernel/pmem.c:612-674 的 pmem_free_pages 实际按 buddy_sys.nodes[page_idx].order 查出整块阶数并调用 buddy_free((void *)block_start, actual_order) 释放整块多页，而非固定仅释放 1 页。",
        },
        {
            "id": "sc7-spinlock-nested-irq",
            "statement": "本内核自旋锁的嵌套关中断计数机制仅在最外层（嵌套计数为 0）记录原始中断使能状态，仅当嵌套计数归零且原始状态为开中断时才重新开启中断。",
            "gold_label": True,
            "gold_evidence": [("kernel/spinlock.c", "push_off"), ("kernel/spinlock.c", "pop_off")],
            "gold_rationale": "spinlock.c:105-126 精确实现嵌套关中断计数与恢复逻辑。",
        },
        {
            "id": "sc7-slab-cache-create-impl",
            "statement": "本内核 slab 分配器的自定义对象缓存创建接口已完整实现，能够按调用方给定的对象大小分配缓存控制块与初始空闲 slab 页。",
            "gold_label": False,
            "gold_evidence": [("kernel/slab_common.c", "kmem_cache_create"), ("kernel/slab_common.c", "slab_alloc")],
            "gold_rationale": "slab_common.c:121-124 的 kmem_cache_create 为占位桩函数，直接 return 0。",
        },
        {
            "id": "sc7-sleeplock-no-pid-check",
            "statement": "本内核睡眠锁的持有状态查询函数是一个占位桩实现，既不加内部自旋锁也不核对当前进程 PID，而是直接恒定返回 1。",
            "gold_label": False,
            "gold_evidence": [("kernel/sleeplock.c", "holdingsleep")],
            "gold_rationale": "sleeplock.c:46-55 的 holdingsleep 实际会 acquire(&lk->lk) 并返回 lk->locked && (lk->pid == myproc()->pid)。",
        },
    ],
    "freertos": [
        # Pattern: F, T, F, F, T, T
        {
            "id": "freertos-evg-setbits-immediate-clear",
            "statement": "设置事件组标志位并遍历等待任务链表时，一旦某个等待任务设置了退出清零标志，内核会立刻清除事件组中的对应位，导致链表中排在后面的等待任务看不到这些位。",
            "gold_label": False,
            "gold_evidence": [("event_groups.c", "xEventGroupSetBits")],
            "gold_rationale": "event_groups.c:612-637 先在循环中累加 uxBitsToClear，待全部等待任务扫描完成后才统一清除对应位。",
        },
        {
            "id": "freertos-evg-isr-defer-timer",
            "statement": "在启用定时器与延迟函数调用配置下，本内核在中断上下文清除事件组标志位时并不直接修改事件位，而是通过定时器模块的延迟回调接口将清除操作投递到定时器守护任务队列异步执行。",
            "gold_label": True,
            "gold_evidence": [("event_groups.c", "xEventGroupClearBitsFromISR"), ("timers.c", "xTimerPendFunctionCallFromISR")],
            "gold_rationale": "event_groups.c:506-519 跨文件调用 timers.c:1233-1256 的 xTimerPendFunctionCallFromISR。",
        },
        {
            "id": "freertos-croutine-prio-rejects-overflow",
            "statement": "启用协程子系统时，创建协程若传入的优先级大于或等于配置的最大协程优先级上限，创建接口会直接拒绝并返回失败错误码，不会自动截断优先级后继续创建。",
            "gold_label": False,
            "gold_evidence": [("croutine.c", "xCoRoutineCreate", 105, 169)],
            "gold_rationale": "croutine.c:131-134 当 uxPriority >= configMAX_CO_ROUTINE_PRIORITIES 时自动将其钳位为 configMAX_CO_ROUTINE_PRIORITIES - 1 并继续初始化入队返回 pdPASS（且与 stream_buffer.c 开放目标严格分文件互斥）。",
        },
        {
            "id": "freertos-heap4-no-coalesce",
            "statement": "采用按物理地址排序空闲链表的堆管理实现在释放内存块时仅将块插回空闲链表，不会与前后相邻的空闲块合并。",
            "gold_label": False,
            "gold_evidence": [("portable/MemMang/heap_4.c", "vPortFree"), ("portable/MemMang/heap_4.c", "prvInsertBlockIntoFreeList")],
            "gold_rationale": "heap_4.c 在 prvInsertBlockIntoFreeList 中会检查并合并物理地址相邻的前驱与后继空闲块。",
        },
        {
            "id": "freertos-timer-pre-scheduler-nodelay",
            "statement": "任务上下文向软件定时器守护队列发送通用控制命令时，如果调度器尚未启动运行，内核会忽略调用方传入的阻塞超时参数并强制采用零等待（不阻塞）发送。",
            "gold_label": True,
            "gold_evidence": [("timers.c", "xTimerGenericCommandFromTask")],
            "gold_rationale": "timers.c:476-483 在调度器非运行态时强制传 tmrNO_DELAY。",
        },
        {
            "id": "freertos-queue-peek-wakes-receivers",
            "statement": "在非空队列上执行只读窥视（不移除队头元素）时，内核会先拷贝数据并恢复原读指针使队列元素数保持不变，随后若仍有其他任务阻塞在接收等待链表上，内核仍会尝试将其从接收等待链表移除以唤醒。",
            "gold_label": True,
            "gold_evidence": [("queue.c", "xQueuePeek")],
            "gold_rationale": "queue.c:1915-1936 保存并恢复 pcReadFrom，保留数据后若 xTasksWaitingToReceive 非空仍调用 xTaskRemoveFromEventList 唤醒等待接收任务（100% 自包含于 queue.c，不依赖切片外 tasks.c）。",
        },
    ],
    "mossos_rust": [
        # Pattern: T, F, F, T, F, T (combining with 4 C families -> 14T/16F total)
        {
            "id": "mossos-futex-requeue-lock-order",
            "statement": "本内核的 futex 唤醒并重排队操作在源等待队列与目标等待队列不是同一对象时，会按两个队列锁对象的内存地址大小顺序加锁以避免双向并发重排队死锁，并在持有双锁期间原子完成唤醒与队列迁移。",
            "gold_label": True,
            "gold_evidence": [("kernel/src/task/futex.rs", "WaitQueue::wake_requeue")],
            "gold_rationale": "futex.rs:138-184 在源/目标不同时按 core::ptr::from_ref(&self.queue).addr() 与 target 锁地址顺序加双锁，并在双锁保护下执行唤醒与 drain/extend 迁移。",
        },
        {
            "id": "mossos-epoll-allows-dir-and-unbounded-nest",
            "statement": "本内核的 epoll 实例在添加被监听文件描述符时允许直接注册普通目录描述符，且对 epoll 嵌套 epoll 既不做环路检测也不限制嵌套深度上限。",
            "gold_label": False,
            "gold_evidence": [
                ("kernel/src/file/epoll.rs", "Epoll::add"),
                ("kernel/src/file/epoll.rs", "Epoll::contains_epoll_inner"),
                ("kernel/src/file/epoll.rs", "Epoll::nesting_depth"),
            ],
            "gold_rationale": "epoll.rs:425-435 明确拒绝 Directory（OperationNotPermitted），并对嵌套 epoll 执行环路检测（FilesystemLoop）和深度上限 >= 5 拦截（InvalidInput）。",
        },
        {
            "id": "mossos-watchdog-cpu-renews-lease",
            "statement": "本内核的硬件看门狗监控线程在检测到用户态持续消耗 CPU 时间时，会将其视作有效前向进展并持续刷新租约时间戳，从而使纯 CPU 忙等或活锁任务可以无限期保持喂狗而不触发超时复位。",
            "gold_label": False,
            "gold_evidence": [
                ("kernel/src/watchdog.rs", "monitor"),
                ("kernel/src/watchdog/policy.rs", "ForwardProgressLease::stop_reason"),
            ],
            "gold_rationale": "watchdog.rs:130-145 与 watchdog/policy.rs:36-55 明确不因 CPU 活跃刷新 last_credible_ns，仅给予固定 30 分钟 CPU-only 上限，超时返回 StopReason::CpuOnlyCap 并停止喂狗。",
        },
        {
            "id": "mossos-swap-header-reserved-and-emergency-reclaim",
            "statement": "本内核匿名页交换子系统永久保留逻辑 0 号槽位给 Linux swap 头（初始化时将其引用计数置为 `u16::MAX` 且永不分配），并在可用内存跌破低水位但仍高于紧急水位时仅入队后台回收线程而不做同步回收。",
            "gold_label": True,
            "gold_evidence": [
                ("kernel/src/swap.rs", "init"),
                ("kernel/src/swap.rs", "SwapState::reserve"),
                ("kernel/src/swap.rs", "reclaim_current_if_needed"),
            ],
            "gold_rationale": "swap.rs:33,64-85,166-174 将 refs[0] 置 u16::MAX 并从槽位 1 起分配；swap.rs:334-353 在低于 LOW_FREE_BYTES 但 >= EMERGENCY_FREE_BYTES 时仅调用 queue_background_reclaim 并返回 0。",
        },
        {
            "id": "mossos-pipe-resize-truncates-and-clamps",
            "statement": "本内核管道实现支持动态调整环形缓冲区容量：当新请求的容量小于当前已占用字节数时会自动丢弃旧数据截断缓冲，且调整后容量严格受全局最大管道容量限制变量上限钳位。",
            "gold_label": False,
            "gold_evidence": [("kernel/src/file/pipe.rs", "Pipe::resize")],
            "gold_rationale": "pipe.rs:163-178 当 new_size < buffer.occupied_len() 时直接返回 Err(AxError::ResourceBusy) 并不截断数据，且未对 PIPE_MAX_SIZE_LIMIT 做上限钳位。",
        },
        {
            "id": "mossos-tlb-ipi-loongarch-selected-cpus",
            "statement": "在 `loongarch64` 架构下，本内核的多核 TLB 刷新会筛选当前活跃页表根地址匹配目标根地址（或目标根为 0 时全选）的 CPU，通过同步核间中断调度接口要求调用时中断必须处于开启状态、持不可抢占与全局广播串行守卫，并自旋等待所有被选中 CPU 完成回调。",
            "gold_label": True,
            "gold_evidence": [
                ("kernel/src/mm/tlb.rs", "loongarch64::flush_tlb_on_active_cpus"),
                ("kernel/src/ipi.rs", "run_on_selected_cpus"),
            ],
            "gold_rationale": "tlb.rs:15-25 筛选活跃页表根匹配的 CPU 并跨文件调用 ipi.rs:37-74 的 run_on_selected_cpus；后者断言中断开启、持 NoPreempt 与 BroadcastGuard 并自旋等待全部目标 CPU 完成。",
        },
    ],
}


_CODE_SUFFIXES = {".c", ".h", ".cc", ".cpp", ".hpp", ".rs"}


def collect_family_files(family_id: str) -> list[str]:
    """Return sorted relative code file paths belonging to a benchmark OS family."""
    spec = FAMILIES[family_id]
    root = spec["source_root"]
    allowed = set(spec.get("suffixes") or _CODE_SUFFIXES)
    rels: list[str] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink() or p.suffix.lower() not in allowed:
            continue
        rel = p.relative_to(root).as_posix()
        if any(rel.startswith(pref) for pref in spec["include_prefixes"]):
            if any(ex in rel for ex in spec["exclude_parts"]):
                continue
            rels.append(rel)
    return rels
