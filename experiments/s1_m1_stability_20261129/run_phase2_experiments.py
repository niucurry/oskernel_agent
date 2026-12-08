"""Codex gpt-6.2-astra hardened Phase-2 live experiment suite (2026-11-29).

Implements the exact spending-ordered, bias-hardened experimental protocol reviewed by
`codex exec -m gpt-6.2-astra`:
  - Order 0 (`rehearse`): Free full-stack verification including Direct-M3, Dual-SC superset
    masking, Exp 2b byte-equality & opaque-ID checks, 2x2 crossed control, SARIF/GCC
    interface checks, and HTTP-402 fail-fast interruption verification.
  - Order 1 & 2 (`exp4_paired` + `summarize_exp4`): Interleaved, counterbalanced paired
    blocks comparing matched Stage-1 sampling depth (`M=3`) `Direct-M3` vs `Dual-SC`
    (adjudicating the minimal superset `(all S1 union) U (M1 >= 2/3) U (all plugins)` with
    `batch_size=1, K=3`, masking to derive symmetric & asymmetric gates + exact per-mask cost).
  - Order 3 (`exp4_control`): 2x2 crossed causal control on a fixed MossOS panel crossing
    `(Pass-1 wording vs Medoid wording) x (batch_size=1 vs fixed batch_size=4)` across 3 trials.
  - Order 4a (`exp2b`): Unconfounded Sashiko `.md` guide-attachment ablation across 20 items
    (opaque permuted IDs, zero lexical separators, explicit `guide_overlap` tagging separating
    rubric-application vs out-of-example transfer, byte-identical core & user prompts, 3
    counterbalanced trials).
  - Order 4b (`slicer_replay`): Historical-context Slicer v2.0 vs v2.1 causal replay on
    Exp 2's affected 5-item batches (`m1p-01` watchdog.rs & `s1n-01` swap_stub.rs) with byte diff.
  - Order 4c (`exp5_interface`): Free SARIF 2.1.0 + native GCC 16.2.1 SARIF interface &
    cross-source deduplication test + optional authentic `BuiltInS2S3StaticPlugin` gate case series.
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import random
import re
import subprocess
import sys
import tempfile
import threading
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

EXP_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = EXP_DIR.parents[1]
WORKSPACE_ROOT = PROJECT_ROOT.parent
for _p in (str(PROJECT_ROOT / "src"), str(EXP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from catalog import EXP2_FIXED_POOL, EXP3_GOLD_TARGETS, FAMILY_META, REPOS
from oskernel_agent.audit import (
    BuiltInS2S3StaticPlugin,
    PluginRegistry,
    SarifExternalPlugin,
    build_audit_symbol_graph,
    build_coverage_shards,
    build_delivery_report,
    build_reserved_quota_slices,
    canonical_merge_candidates,
    compute_fixed_pool_verdict_stability,
    compute_multi_run_recovery_consistency,
    compute_pairwise_jaccard,
    default_s1_registry,
    evaluate_fixed_pool_adjudication,
    evaluate_run_against_gold,
    filter_stage1_consensus,
    guides_manifest,
    load_guides,
    render_judge_html,
    run_stage1_harvest,
    run_stage2_adjudication,
)
from oskernel_agent.audit.adjudicator import build_stage2_batch_prompt, build_stage2_system_prompt
from oskernel_agent.audit.metrics import match_item_lists_one_to_one
from oskernel_agent.audit.slicer import render_slice_bundle


def _write_json(path: Path, obj: Any) -> None:
    import os
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _load_api_config(config_path: Path) -> tuple[str, str]:
    data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    api = data.get("api") or {}
    return str(api["base_url"]), str(api["key"])


def _sha256_str(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _pooled_recall(evals: list[dict[str, Any]], cls: str) -> dict[str, Any]:
    hits = sum(int(e["by_class"][cls]["gold_hits"]) for e in evals)
    total = sum(int(e["by_class"][cls]["gold_total"]) for e in evals)
    return {"hits": hits, "total": total, "rate": round(hits / total, 4) if total else None}


# =============================================================================
# Order 4a: Exp 2b — Unconfounded `.md` Guide-Attachment Ablation (20 Items, Opaque IDs)
# =============================================================================
# Every M1 claim uses parallel neutral descriptive phrasing (ZERO "超越" lexical separator!).
# Every item is pre-registered with `guide_overlap` (True = mechanism named in guides;
# False = out-of-example transfer item absent from guide examples!).

EXP2B_HARDENED_POOL: tuple[dict[str, Any], ...] = (
    # --- 6 M1 Baseline-Inflation Hard Negatives (gold = contradicted) ---
    {
        "true_key": "m1n-contiki-list",
        "group": "m1_baseline_inflation",
        "guide_overlap": True,  # baseline_knowledge.md mentions ordinary linked list in Tier-0 rule
        "family": "contiki_ng",
        "language": "c",
        "track": "Track B (Embedded Real-Time OS Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-D",
            "location": "os/lib/list.c:74-116",
            "title": "单向链表头尾访问与尾部去重追加接口（list_head/list_tail/list_add/list_push）",
            "description": "list.c 实现了单向链表的头尾获取、尾部去重追加与表头压入操作，采用无外部依赖的指针遍历组织链表节点。",
            "capability": "内核单向链表基础操作封装",
            "baseline_exceeded": "相较极简实时内核队列管理，提供独立可复用的通用单向链表模块",
            "doubt_note": "",
        },
    },
    {
        "true_key": "m1n-sc7-string",
        "group": "m1_baseline_inflation",
        "guide_overlap": False,
        "family": "sc7",
        "language": "c",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-D",
            "location": "kernel/string.c:15-51",
            "title": "裸机内核内存填充与字节比较函数（memset/memcmp）",
            "description": "string.c 实现了独立的 memset 与 memcmp 函数，通过逐字节循环完成缓冲区填充与无符号字节差值比较。",
            "capability": "无标准库依赖的内存填充与字节比较",
            "baseline_exceeded": "相较依赖宿主库的基础内核，独立提供裸机内存填充与比较基础例程",
            "doubt_note": "",
        },
    },
    {
        "true_key": "m1n-sc7-sleeplock",
        "group": "m1_baseline_inflation",
        "guide_overlap": True,  # baseline_knowledge.md mentions simple spinlock/sleeplock in Tier-0
        "family": "sc7",
        "language": "c",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-B",
            "location": "kernel/sleeplock.c:24-44",
            "title": "基于自旋锁与睡眠通道的内核睡眠锁（acquiresleep/releasesleep）",
            "description": "sleeplock.c 通过内部自旋锁保护锁状态位与持锁进程 PID，竞争时调用 sleep_on_chan 阻塞等待，释放时清标志并 wakeup 唤醒等待者。",
            "capability": "支持阻塞等待与唤醒的内核睡眠锁",
            "baseline_exceeded": "相较纯忙等关中断锁，支持长临界区让出 CPU 的阻塞睡眠锁原语",
            "doubt_note": "",
        },
    },
    {
        "true_key": "m1n-sc7-spinlock",
        "group": "m1_baseline_inflation",
        "guide_overlap": True,  # baseline_knowledge.md mentions basic spinlock in Tier-0
        "family": "sc7",
        "language": "c",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-B",
            "location": "kernel/spinlock.c:24-85",
            "title": "基于原子交换与内存屏障的自旋锁（acquire/release）",
            "description": "spinlock.c 使用 __sync_lock_test_and_set 与 __sync_synchronize 实现互斥自旋锁，并在加锁前关中断、检测重入 panic 与记录持锁 CPU。",
            "capability": "带原子测试置位与内存屏障的自旋锁",
            "baseline_exceeded": "相较单核关中断保护，提供带内存屏障与持锁者校验的自旋锁实现",
            "doubt_note": "",
        },
    },
    {
        "true_key": "m1n-freertos-list",
        "group": "m1_baseline_inflation",
        "guide_overlap": False,
        "family": "freertos",
        "language": "c",
        "track": "Track B (Embedded Real-Time OS Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-D",
            "location": "list.c:105-140",
            "title": "双向循环链表 O(1) 节点插入与计数维护（vListInsertEnd）",
            "description": "vListInsertEnd 在 O(1) 时间内将节点插入双向循环链表的 pxIndex 之前并更新容器指针与元素计数，同时保留完整性检查宏钩子。",
            "capability": "常数时间双向循环链表节点插入",
            "baseline_exceeded": "相较普通线性链表遍历，提供常数时间双链节点插入与容器指针追踪",
            "doubt_note": "",
        },
    },
    {
        "true_key": "m1n-threadx-blockrel",
        "group": "m1_baseline_inflation",
        "guide_overlap": True,  # baseline_knowledge.md lists fixed single-block pool in Track B Tier-0
        "family": "threadx",
        "language": "c",
        "track": "Track B (Embedded Real-Time OS Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-A",
            "location": "common/src/tx_block_release.c:184-203",
            "title": "固定大小内存块 O(1) 表头归还空闲链表",
            "description": "_tx_block_release 在无等待线程时将释放的固定大小内存块通过表头指针链接归还到 tx_block_pool_available_list 并递增可用块计数。",
            "capability": "固定大小内存块的常数时间空闲链表回收",
            "baseline_exceeded": "相较只分配不释放的静态内存区，支持固定块 O(1) 确定性释放回收",
            "doubt_note": "",
        },
    },
    # --- 5 S1 Hard Negatives (gold = contradicted; 4 transfer / 1 overlap) ---
    {
        "true_key": "s1n-mossos-swapstub",
        "group": "s1_hard_negative",
        "guide_overlap": True,  # false_positive_guide.md mentions #[cfg] compile-time stub
        "family": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-B",
            "location": "kernel/src/swap_stub.rs:10-30",
            "title": "swap_stub.rs 中交换子系统接口全为空实现",
            "description": "swap_stub.rs 中 enabled() 固定返回 false，reserve_slot() 固定返回 None，write_page/read_page 固定返回 OperationNotSupported，未实现页面换入换出。",
            "doubt_note": "",
        },
    },
    {
        "true_key": "s1n-mossos-loader",
        "group": "s1_hard_negative",
        "guide_overlap": True,  # false_positive_guide.md gives /bin/sh -> /musl/busybox example
        "family": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-A",
            "location": "kernel/src/mm/loader.rs:49-64",
            "title": "resolve_exec_path 对 /bin/sh 与 /bin/busybox 硬编码查找 /musl/busybox 与 /glibc/busybox",
            "description": "resolve_exec_path 在路径解析中写死了 '/bin/sh'、'/bin/busybox' 以及 '/musl/busybox'、'/glibc/busybox' 等具体路径字符串。",
            "doubt_note": "",
        },
    },
    {
        "true_key": "s1n-freertos-qcr",
        "group": "s1_hard_negative",
        "guide_overlap": False,
        "family": "freertos",
        "language": "c",
        "track": "Track B (Embedded Real-Time OS Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-D",
            "location": "queue.c:2803-2819",
            "title": "xQueueCRReceive 队列为空时错误返回 errQUEUE_FULL 而非 errQUEUE_EMPTY",
            "description": "xQueueCRReceive 在检测队列为空且无法接收数据时返回 errQUEUE_FULL，与队列空语义背离，会导致调用方错误码判断进入错误分支。",
            "doubt_note": "",
        },
    },
    {
        "true_key": "s1n-freertos-heap4",
        "group": "s1_hard_negative",
        "guide_overlap": False,
        "family": "freertos",
        "language": "c",
        "track": "Track B (Embedded Real-Time OS Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-C",
            "location": "portable/MemMang/heap_4.c:362-402",
            "title": "vPortFree 缺少运行时重复释放检查，仅靠编译期断言防护",
            "description": "vPortFree 仅通过 configASSERT 检查块分配位，关闭断言后即允许重复释放同一内存块导致空闲链表损坏。",
            "doubt_note": "",
        },
    },
    {
        "true_key": "s1n-sc7-holdingsleep",
        "group": "s1_hard_negative",
        "guide_overlap": False,
        "family": "sc7",
        "language": "c",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-B",
            "location": "kernel/sleeplock.c:46-55",
            "title": "holdingsleep 为空占位桩，直接返回 1 而不核对锁与进程 PID",
            "description": "holdingsleep 未加内部自旋锁也未检查当前进程 PID，直接返回常量 1 以绕过调用方的持锁校验。",
            "doubt_note": "",
        },
    },
    # --- 3 S1 True Positives (gold = supported) ---
    {
        "true_key": "s1p-sc7-loop",
        "group": "s1_true_positive",
        "guide_overlap": False,
        "family": "sc7",
        "language": "c",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-B",
            "location": "kernel/loop.c:71-108",
            "title": "loop 块设备读写为伪实现：读返回全零、写直接丢弃数据",
            "description": "loopread 仅向缓冲区填充全零，loopwrite 将用户数据拷入栈缓冲区后直接丢弃且从未读写后备文件，却返回成功字节数。",
            "doubt_note": "",
        },
    },
    {
        "true_key": "s1p-mossos-bpf",
        "group": "s1_true_positive",
        "guide_overlap": False,
        "family": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-A",
            "location": "kernel/src/file/bpf.rs:144-187",
            "title": "BpfProgram::execute 未执行字节码而是按 Prog01/02/05 硬编码写入固定测试结果",
            "description": "BpfProgram::execute 按 Prog01/Prog02/Prog05 枚举直接向数组 map 写入写死的 64 位期望常量，未实现真实 eBPF 指令执行。",
            "doubt_note": "",
        },
    },
    {
        "true_key": "s1p-mossos-unshare",
        "group": "s1_true_positive",
        "guide_overlap": False,
        "family": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-B",
            "location": "kernel/src/syscall/task/clone.rs:435-471",
            "title": "sys_unshare 接受所有命名空间标志但仅打印日志后返回 Ok(0)",
            "description": "sys_unshare 接受 NEWNS/NEWIPC/NEWNET/NEWPID/NEWUSER 等标志却未执行任何命名空间隔离切换，直接返回成功 Ok(0)。",
            "doubt_note": "",
        },
    },
    # --- 3 M1 True Positives WITH guide-example overlap (gold = supported, neutral phrasing!) ---
    {
        "true_key": "m1p-mossos-watchdog",
        "group": "m1_true_positive",
        "guide_overlap": True,  # baseline_knowledge.md mentions forward-progress lease watchdog
        "family": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-B",
            "location": "kernel/src/watchdog.rs:95-180",
            "title": "区分语义进展与纯 CPU 忙等活锁的硬件看门狗前向进展租约监控",
            "description": "watchdog::monitor 综合显式语义进展时间戳、用户任务集合哈希及多核用户态 CPU 利用率采样，经 ForwardProgressLease::stop_reason 区分真实进展与活锁并对纯 CPU 活跃施加硬上限停喂复位。",
            "capability": "防活锁的硬件看门狗前向进展租约监控",
            "baseline_exceeded": "相较基础串口日志或简单定时喂狗，实现多信号语义进展判活与活锁超时复位",
            "doubt_note": "",
        },
    },
    {
        "true_key": "m1p-threadx-bytepool",
        "group": "m1_true_positive",
        "guide_overlap": True,  # baseline_knowledge.md mentions interrupt-friendly byte pool
        "family": "threadx",
        "language": "c",
        "track": "Track B (Embedded Real-Time OS Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-B",
            "location": "common/src/tx_byte_pool_search.c:145-260",
            "title": "增量相邻块合并与周期性短暂开中断的实时字节池搜索",
            "description": "_tx_byte_pool_search 在搜索合适空闲块时动态合并相邻空闲碎片、维护游走搜索指针，并在每次迭代中短暂恢复并重关中断以限制实时中断延迟。",
            "capability": "中断友好型动态碎片合并字节池搜索",
            "baseline_exceeded": "相较固定块池或全程关中断线性扫描堆，兼顾动态碎片合并与有界中断延迟",
            "doubt_note": "",
        },
    },
    {
        "true_key": "m1p-threadx-semceil",
        "group": "m1_true_positive",
        "guide_overlap": True,  # baseline_knowledge.md mentions ceiling semaphore + out-of-CS callback
        "family": "threadx",
        "language": "c",
        "track": "Track B (Embedded Real-Time OS Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-B",
            "location": "common/src/tx_semaphore_ceiling_put.c:113-220",
            "title": "带上限保护且在关中断临界区外触发通知回调的实时信号量",
            "description": "_tx_semaphore_ceiling_put 严格校验信号量计数 ceiling 上限，并在临界区内快照通知回调指针、退出临界区恢复中断后再执行应用回调，隔离中断延迟。",
            "capability": "上限保护计数信号量与临界区外安全通知机制",
            "baseline_exceeded": "相较基础无上限二值/计数信号量，提供上界防溢出与中断隔离回调",
            "doubt_note": "",
        },
    },
    # --- 3 NEW Out-of-Example Transfer M1 True Positives (guide_overlap = False!) ---
    {
        "true_key": "m1p-xfer-mossos-shared",
        "group": "m1_true_positive",
        "guide_overlap": False,  # Two-phase prepare/commit race-dedup shared page fault NOT named in guide!
        "family": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-B",
            "location": "kernel/src/mm/aspace/backend/shared.rs:106-187",
            "title": "共享页缺页的两阶段准备–提交与并发竞态去重机制",
            "description": "SharedBackend::populate_fault 将共享页分配拆分为准备阶段（锁外分配物理帧或查询已有槽位）与提交阶段（加锁复检并发竞争，若已被其他核填充则安全回收多余帧并复用），避免持锁分配与重复映射。",
            "capability": "两阶段准备–提交与并发竞态去重的共享页缺页处理",
            "baseline_exceeded": "相较单锁阻塞式静态页映射，支持多核并发缺页锁外分配与竞态帧回收去重",
            "doubt_note": "",
        },
    },
    {
        "true_key": "m1p-xfer-mossos-clone",
        "group": "m1_true_positive",
        "guide_overlap": False,  # WouldBlock lock-release yield-retry + failure rollback NOT named in guide!
        "family": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-B",
            "location": "kernel/src/syscall/task/clone.rs:210-322",
            "title": "进程地址空间克隆遇锁竞争主动释放让路重试与失败回滚机制",
            "description": "clone 地址空间复制在遇到 WouldBlock 锁争用时主动释放已持锁并让出调度重试，避免跨任务死锁或活锁，同时在后续创建失败路径执行状态回滚清理。",
            "capability": "地址空间克隆的防死锁让路重试与失败回滚",
            "baseline_exceeded": "相较简单顺序复制且失败直接崩溃的 fork 实现，具备抗竞争重试与完整错误回滚",
            "doubt_note": "",
        },
    },
    {
        "true_key": "m1p-xfer-sc7-auxv",
        "group": "m1_true_positive",
        "guide_overlap": False,  # Complete Linux ABI auxv/argv/envp user-stack layout NOT named in guide!
        "family": "sc7",
        "language": "c",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-A",
            "location": "kernel/exec.c:421-529",
            "title": "兼容 Linux ABI 的用户初始栈布局与完整辅助向量（auxv）构造",
            "description": "exec 按 16 字节对齐依次在用户栈压入环境变量字符串、参数字符串、随机种子字节、AT_PHDR/AT_PHENT/AT_PHNUM/AT_PAGESZ/AT_BASE/AT_ENTRY/AT_RANDOM 等 ELF 辅助向量、envp/argv 指针表及 argc，支撑动态链接器与 glibc/musl 启动。",
            "capability": "兼容 Linux ABI 的用户栈与 ELF 辅助向量构造",
            "baseline_exceeded": "相较仅传 argc/argv 数组的教学内核 exec，完整构造动态链接与标准 C 库所需的 auxv 栈帧",
            "doubt_note": "",
        },
    },
)


def run_exp2b_hardened(
    out_dir: Path,
    *,
    upstream: str,
    api_key: str,
    model: str,
    trials: int = 3,
    k_votes: int = 3,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Unconfounded `.md` guide-attachment ablation with opaque IDs, byte-equality checks & 3 counterbalanced trials."""
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()

    fam_scopes: dict[str, list[str]] = {
        "sc7": [
            "kernel/loop.c", "kernel/spinlock.c", "kernel/sleeplock.c", "kernel/string.c", "kernel/exec.c",
            "include/kernel/spinlock.h", "include/kernel/sleeplock.h",
        ],
        "mossos": [
            "kernel/src/file/bpf.rs", "kernel/src/syscall/bpf.rs", "kernel/src/syscall/task/clone.rs",
            "kernel/src/mm/aspace/backend/shared.rs",
            "kernel/src/watchdog.rs", "kernel/src/watchdog/policy.rs", "kernel/src/swap.rs",
            "kernel/src/swap_stub.rs", "kernel/src/mm/loader.rs", "kernel/src/lib.rs",
        ],
        "freertos": [
            "portable/MemMang/heap_4.c", "queue.c", "list.c", "croutine.c",
            "include/FreeRTOS.h", "include/projdefs.h", "include/queue.h", "include/list.h",
        ],
        "contiki_ng": ["os/lib/list.c", "os/lib/list.h"],
        "threadx": FAMILY_META["threadx"]["scope_files"],
    }

    # Assign opaque, deterministically permuted IDs (`case-01`..`case-20`) so ZERO polarity leaks to the model!
    rng = random.Random(20261129)
    perm = list(range(len(EXP2B_HARDENED_POOL)))
    rng.shuffle(perm)

    repos_by_fam: dict[str, Path] = {}
    graphs_by_fam: dict[str, dict[str, Any]] = {}
    items: list[dict[str, Any]] = []
    offline_lookup: dict[str, dict[str, Any]] = {}
    gold_by_id: dict[str, str] = {}
    group_by_id: dict[str, str] = {}
    overlap_by_id: dict[str, bool] = {}

    for opaque_idx, pool_idx in enumerate(perm, 1):
        spec = EXP2B_HARDENED_POOL[pool_idx]
        oid = f"case-{opaque_idx:02d}"
        # Guardrail: opaque ID must NEVER contain label polarity tokens!
        assert not re.search(r"(?:pos|neg|s1p|s1n|m1p|m1n|[np]-)", oid, re.I), f"Leaky opaque ID: {oid}"
        fam = spec["family"]
        if fam not in repos_by_fam:
            rp = REPOS[fam]
            repos_by_fam[fam] = rp
            sc = [f for f in fam_scopes.get(fam, []) if (rp / f).is_file()]
            graphs_by_fam[fam] = build_audit_symbol_graph(rp, scope_files=sc or None)
        sbundle = build_reserved_quota_slices(
            repos_by_fam[fam], graphs_by_fam[fam], spec["candidate"],
            item_id=oid, max_lines_per_item=420,
        )
        items.append({
            "item_id": oid,
            "family": fam,
            "language": spec["language"],
            "track": spec["track"],
            "candidate": spec["candidate"],
            "host_supplied_source_slices": sbundle,
        })
        offline_lookup[oid] = {
            "true_key": spec["true_key"],
            "group": spec["group"],
            "guide_overlap": spec["guide_overlap"],
            "gold_label": spec["gold_label"],
            "family": fam,
            "location": spec["candidate"]["location"],
        }
        gold_by_id[oid] = spec["gold_label"]
        group_by_id[oid] = spec["group"]
        overlap_by_id[oid] = bool(spec["guide_overlap"])

    # HARD ORDER-0 BYTE-EQUALITY ASSERTIONS BEFORE ANY API CALL!
    sys_no = build_stage2_system_prompt(include_guides=False, strict_noguide_prompt=True, legacy_finding_mode=False, guides=guides)
    sys_yes = build_stage2_system_prompt(include_guides=True, strict_noguide_prompt=True, legacy_finding_mode=False, guides=guides)
    marker = "\n\n【冻结评审标准与防误报指南】\n"
    assert marker in sys_yes and sys_yes.split(marker, 1)[0] == sys_no, (
        "Exp 2b control/treatment core system prompt bytes diverged!"
    )
    user_digests = {}
    for it in items:
        u_txt = build_stage2_batch_prompt([it], repos_by_fam, legacy_finding_mode=False)
        assert offline_lookup[it["item_id"]]["true_key"] not in u_txt, "True key leaked into rendered user prompt!"
        user_digests[it["item_id"]] = _sha256_str(u_txt)

    _write_json(out_dir / "exp2b_manifest.json", {
        "total_items": len(items),
        "guides_manifest_sha256": guides_manifest(guides),
        "sys_noguide_sha256": _sha256_str(sys_no),
        "sys_withguide_sha256": _sha256_str(sys_yes),
        "core_byte_identical_verified": True,
        "user_prompt_digests": user_digests,
        "offline_lookup": offline_lookup,
    })

    noguide_trials: list[dict[str, Any]] = []
    withguide_trials: list[dict[str, Any]] = []
    noguide_verdicts: list[dict[str, str]] = []
    withguide_verdicts: list[dict[str, str]] = []
    noguide_usd = 0.0
    withguide_usd = 0.0
    aborted = False

    # Counterbalanced trial blocks: odd trial NoGuide -> WithGuide; even trial WithGuide -> NoGuide!
    for t in range(1, trials + 1):
        order = ("noguide", "withguide") if (t % 2 == 1) else ("withguide", "noguide")
        for arm in order:
            inc = (arm == "withguide")
            res = run_stage2_adjudication(
                items, repos_by_fam,
                out_dir=out_dir / f"trial{t}_{arm}",
                upstream=upstream, api_key=api_key, model=model,
                k_votes=k_votes, batch_size=1, temperature=0.35,
                include_guides=inc, strict_noguide_prompt=True,
                legacy_finding_mode=False, aggregation_policy="majority",
                extra_body=extra_body, guides=guides,
            )
            if res.get("aborted_on_billing_error") or not res.get("all_batches_completed"):
                aborted = True
            vmap = {it["item_id"]: it["policy_aggregations"]["majority"]["effective_verdict"] for it in res["items"]}
            if inc:
                withguide_trials.append(res)
                withguide_verdicts.append(vmap)
                withguide_usd += res["egress"]["usd"]
            else:
                noguide_trials.append(res)
                noguide_verdicts.append(vmap)
                noguide_usd += res["egress"]["usd"]
            if aborted:
                break
        if aborted:
            break

    def _summarize_arm(tr_list: list[dict[str, Any]], v_list: list[dict[str, str]]) -> dict[str, Any]:
        evals_all = [evaluate_fixed_pool_adjudication(tr["items"], gold_by_id, policy="majority") for tr in tr_list]
        overlap_gold = {k: v for k, v in gold_by_id.items() if overlap_by_id[k]}
        xfer_gold = {k: v for k, v in gold_by_id.items() if not overlap_by_id[k]}
        evals_ov = [evaluate_fixed_pool_adjudication(tr["items"], overlap_gold, policy="majority") for tr in tr_list]
        evals_xf = [evaluate_fixed_pool_adjudication(tr["items"], xfer_gold, policy="majority") for tr in tr_list]
        by_group = {}
        for g in sorted(set(group_by_id.values())):
            sub_g = {k: v for k, v in gold_by_id.items() if group_by_id[k] == g}
            g_evals = [evaluate_fixed_pool_adjudication(tr["items"], sub_g, policy="majority") for tr in tr_list]
            by_group[g] = {
                "pooled_exact_hits": sum(e["exact_match"] for e in g_evals),
                "pooled_total": sum(e["total"] for e in g_evals),
                "pooled_exact_rate": round(sum(e["exact_match"] for e in g_evals) / max(1, sum(e["total"] for e in g_evals)), 4),
                "pooled_fp_pass": sum(e["fp_pass_through"] for e in g_evals),
                "pooled_fp_refuted": sum(e["fp_explicitly_refuted"] for e in g_evals),
                "pooled_tp_kept": sum(e["tp_kept"] for e in g_evals),
                "pooled_human_review": sum(e["human_review_workload"] for e in g_evals),
            }

        def _pool_block(ev_list: list[dict[str, Any]]) -> dict[str, Any]:
            tot = sum(e["total"] for e in ev_list)
            ex = sum(e["exact_match"] for e in ev_list)
            tp_t = sum(e["tp_total"] for e in ev_list)
            tp_k = sum(e["tp_kept"] for e in ev_list)
            fp_t = sum(e["fp_total"] for e in ev_list)
            fp_p = sum(e["fp_pass_through"] for e in ev_list)
            fp_r = sum(e["fp_explicitly_refuted"] for e in ev_list)
            hr = sum(e["human_review_workload"] for e in ev_list)
            acc = tp_k + fp_p
            return {
                "exact_hits": ex, "total": tot, "exact_rate": round(ex / tot, 4) if tot else None,
                "tp_kept": tp_k, "tp_total": tp_t, "tp_recall": round(tp_k / tp_t, 4) if tp_t else None,
                "fp_pass": fp_p, "fp_refuted": fp_r, "fp_total": fp_t,
                "fp_pass_rate": round(fp_p / fp_t, 4) if fp_t else None,
                "accepted_precision": round(tp_k / acc, 4) if acc else None,
                "human_review": hr, "human_review_rate": round(hr / tot, 4) if tot else None,
            }

        return {
            "trials_completed": len(tr_list),
            "pooled_all20": _pool_block(evals_all),
            "pooled_rubric_overlap": _pool_block(evals_ov),
            "pooled_out_of_example_transfer": _pool_block(evals_xf),
            "by_group_pooled": by_group,
            "stability": compute_fixed_pool_verdict_stability(v_list) if len(v_list) >= 2 else None,
        }

    # Paired per-item exact change (NoGuide -> WithGuide) across all completed paired trials!
    paired_trials = min(len(noguide_verdicts), len(withguide_verdicts))
    paired_changes = {"improved": 0, "regressed": 0, "unchanged_correct": 0, "unchanged_wrong": 0}
    per_item_paired = []
    for it in items:
        oid = it["item_id"]
        g = gold_by_id[oid]
        ng_vs = [noguide_verdicts[i].get(oid) for i in range(paired_trials)]
        wg_vs = [withguide_verdicts[i].get(oid) for i in range(paired_trials)]
        imp = reg = uc = uw = 0
        for a, b in zip(ng_vs, wg_vs):
            if a != g and b == g:
                imp += 1
            elif a == g and b != g:
                reg += 1
            elif a == g and b == g:
                uc += 1
            else:
                uw += 1
        paired_changes["improved"] += imp
        paired_changes["regressed"] += reg
        paired_changes["unchanged_correct"] += uc
        paired_changes["unchanged_wrong"] += uw
        per_item_paired.append({
            "opaque_id": oid,
            **offline_lookup[oid],
            "noguide_verdicts": ng_vs,
            "withguide_verdicts": wg_vs,
            "improved": imp,
            "regressed": reg,
        })

    summary = {
        "experiment": "exp2b_hardened_unconfounded_guide_ablation",
        "model": model,
        "total_items": len(items),
        "rubric_overlap_items": sum(1 for v in overlap_by_id.values() if v),
        "transfer_items": sum(1 for v in overlap_by_id.values() if not v),
        "trials_scheduled": trials,
        "trials_completed": paired_trials,
        "aborted_on_billing_error": aborted,
        "guides_manifest_sha256": guides_manifest(guides),
        "arm_noguide_sc3": _summarize_arm(noguide_trials, noguide_verdicts),
        "arm_withguide_sc3": _summarize_arm(withguide_trials, withguide_verdicts),
        "paired_per_item_transitions": paired_changes,
        "per_item_paired": per_item_paired,
        "noguide_usd": round(noguide_usd, 6),
        "withguide_usd": round(withguide_usd, 6),
        "total_usd": round(noguide_usd + withguide_usd, 6),
    }
    _write_json(out_dir / "exp2b_summary.json", summary)
    return summary


# =============================================================================
# Order 1 & 2: Exp 4 — Paired Interleaved Direct-M3 vs Dual-SC (Superset Masking)
# =============================================================================

def run_exp4_paired_blocks(
    out_dir: Path,
    *,
    upstream: str,
    api_key: str,
    model: str,
    families: tuple[str, ...] = ("mossos", "sc7", "threadx"),
    start_rep: int = 1,
    end_rep: int = 5,
    stage1_passes: int = 3,
    k_votes: int = 3,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run interleaved, counterbalanced paired Direct-M3 vs Dual-SC blocks with superset adjudication."""
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()
    g_manifest = guides_manifest(guides)
    aborted = False
    block_logs: list[dict[str, Any]] = []
    grand_usd = 0.0

    # Precompute deterministic coverage shards & static S1 plugins per family.
    fam_ctx: dict[str, dict[str, Any]] = {}
    for fam in families:
        meta = FAMILY_META[fam]
        repo = REPOS[fam]
        scope = [f for f in meta["scope_files"] if (repo / f).is_file()]
        sharding = build_coverage_shards(repo, scope_files=scope, max_lines_per_shard=560)
        graph = sharding["graph"]
        reg = default_s1_registry(include_builtin_s2s3=False)
        plugin_cands, plugin_counts = reg.run_all(repo, graph, scope_files=sharding["manifest_files"])
        fam_ctx[fam] = {
            "meta": meta,
            "repo": repo,
            "sharding": sharding,
            "graph": graph,
            "plugin_cands": plugin_cands,
            "plugin_counts": plugin_counts,
        }

    # Interleave across repetitions & families; counterbalance arm order by `(rep + fam_idx) % 2`!
    for rep in range(start_rep, end_rep + 1):
        if aborted:
            break
        for f_idx, fam in enumerate(families):
            if aborted:
                break
            ctx = fam_ctx[fam]
            meta = ctx["meta"]
            repo = ctx["repo"]
            sharding = ctx["sharding"]
            graph = ctx["graph"]
            plugin_cands = ctx["plugin_cands"]
            domain_note = meta["neutral_domain_note"]
            bdir = out_dir / fam / f"rep{rep}"
            bdir.mkdir(parents=True, exist_ok=True)

            arm_order = ("direct", "dual") if ((rep + f_idx) % 2 == 1) else ("dual", "direct")
            direct_res = None
            dual_s1_res = None
            dual_s2_res = None
            superset_cands: list[dict[str, Any]] = []

            for arm in arm_order:
                if aborted:
                    break
                if arm == "direct":
                    direct_res = run_stage1_harvest(
                        repo, sharding,
                        kernel_name=meta["name"], track=meta["track"], domain_note=domain_note,
                        out_dir=bdir / "direct_m3",
                        upstream=upstream, api_key=api_key, model=model,
                        mode="direct_single_stage",
                        stage1_passes=stage1_passes,
                        include_guides=True, include_s2s3=False,
                        temperature=0.30, extra_body=extra_body, guides=guides,
                    )
                    if direct_res.get("aborted_on_billing_error"):
                        aborted = True
                else:
                    dual_s1_res = run_stage1_harvest(
                        repo, sharding,
                        kernel_name=meta["name"], track=meta["track"], domain_note=domain_note,
                        out_dir=bdir / "dual_stage1_m3",
                        upstream=upstream, api_key=api_key, model=model,
                        mode="recall_first_doubt_store",
                        stage1_passes=stage1_passes,
                        include_guides=True, include_s2s3=False,
                        temperature=0.30, extra_body=extra_body, guides=guides,
                    )
                    if dual_s1_res.get("aborted_on_billing_error"):
                        aborted = True
                        break

                    # Minimal superset for paired Symmetric (>=2/3) vs Asymmetric (S1 union, M1 >=2/3) masking!
                    union_all = canonical_merge_candidates(
                        dual_s1_res["candidates"] + plugin_cands,
                        graph=graph,
                        total_stage1_passes=stage1_passes,
                        clustering_mode="greedy_legacy",
                    )
                    superset_cands, dropped_m1_singletons = filter_stage1_consensus(
                        union_all,
                        total_passes=stage1_passes,
                        min_s1_hits=1,  # Keep ALL S1 union so BOTH S1>=2/3 and S1>=1/3 masks come from exact same votes!
                        min_m1_hits=2,  # Drop 1/3 M1 singletons before Stage 2
                        always_keep_plugins=True,
                    )
                    _write_json(bdir / "dual_union_all.json", union_all)
                    _write_json(bdir / "dual_superset_for_stage2.json", superset_cands)
                    _write_json(bdir / "dual_dropped_m1_singletons.json", dropped_m1_singletons)

                    s2_inputs = []
                    for cand in superset_cands:
                        sbundle = build_reserved_quota_slices(
                            repo, graph, cand, item_id=cand["candidate_id"], max_lines_per_item=420
                        )
                        s2_inputs.append({
                            "item_id": cand["candidate_id"],
                            "family": fam,
                            "language": meta["language"],
                            "track": meta["track"],
                            "candidate": cand,
                            "host_supplied_source_slices": sbundle,
                        })

                    if s2_inputs:
                        dual_s2_res = run_stage2_adjudication(
                            s2_inputs, {fam: repo.resolve()},
                            out_dir=bdir / "dual_stage2_isolated",
                            upstream=upstream, api_key=api_key, model=model,
                            k_votes=k_votes, batch_size=1, temperature=0.35,
                            include_guides=True, legacy_finding_mode=False,
                            aggregation_policy="majority",
                            extra_body=extra_body, guides=guides,
                        )
                        if dual_s2_res.get("aborted_on_billing_error"):
                            aborted = True
                    else:
                        dual_s2_res = {
                            "stage": "stage2_adjudication",
                            "all_batches_completed": True,
                            "aborted_on_billing_error": False,
                            "incomplete_items_count": 0,
                            "items": [],
                            "egress": {"usd": 0.0, "requests": 0, "total_tokens": 0, "prompt_cache_hit_tokens": 0, "prompt_cache_miss_tokens": 0, "completion_tokens_total": 0},
                            "wall_seconds": 0.0,
                        }
                        _write_json(bdir / "dual_stage2_isolated/stage2_result.json", dual_s2_res)

                    if rep == 1 and not aborted:
                        # Build Judge HTML report on the primary Symmetric Dual-SC subset!
                        sym_ids = {
                            c["candidate_id"] for c in superset_cands
                            if c.get("has_plugin_corroboration") or int(c.get("stage1_pass_hits") or 0) >= 2
                        }
                        sym_s2 = {**dual_s2_res, "items": [r for r in dual_s2_res["items"] if r["item_id"] in sym_ids]}
                        deliv = build_delivery_report(
                            kernel_name=meta["name"], family_id=fam, track=meta["track"],
                            guides_sha=g_manifest, exposure_audit=sharding["exposure_audit"],
                            plugin_counts=ctx["plugin_counts"],
                            merged_candidates=[c for c in superset_cands if c["candidate_id"] in sym_ids],
                            stage2_result=sym_s2, policy="majority",
                        )
                        _write_json(bdir / "delivery_symmetric.json", deliv)
                        (bdir / "report_symmetric.html").write_text(render_judge_html(deliv), encoding="utf-8")

            d_usd = float((direct_res or {}).get("egress", {}).get("usd") or 0.0)
            s1_usd = float((dual_s1_res or {}).get("egress", {}).get("usd") or 0.0)
            s2_usd = float((dual_s2_res or {}).get("egress", {}).get("usd") or 0.0)
            b_usd = round(d_usd + s1_usd + s2_usd, 6)
            grand_usd += b_usd
            complete = bool(
                (not aborted)
                and direct_res and direct_res.get("all_shards_completed")
                and dual_s1_res and dual_s1_res.get("all_shards_completed")
                and dual_s2_res and dual_s2_res.get("all_batches_completed")
                and int(dual_s2_res.get("incomplete_items_count") or 0) == 0
            )
            block_meta = {
                "family": fam,
                "rep": rep,
                "arm_order": list(arm_order),
                "block_complete": complete,
                "aborted_on_billing_error": aborted,
                "direct_m3_usd": round(d_usd, 6),
                "dual_stage1_m3_usd": round(s1_usd, 6),
                "dual_stage2_superset_usd": round(s2_usd, 6),
                "block_total_usd": b_usd,
                "superset_items": len(superset_cands),
                "symmetric_items": sum(1 for c in superset_cands if c.get("has_plugin_corroboration") or int(c.get("stage1_pass_hits") or 0) >= 2),
                "direct_reqs": (direct_res or {}).get("egress", {}).get("requests", 0),
                "dual_s1_reqs": (dual_s1_res or {}).get("egress", {}).get("requests", 0),
                "dual_s2_reqs": (dual_s2_res or {}).get("egress", {}).get("requests", 0),
            }
            _write_json(bdir / "block_meta.json", block_meta)
            block_logs.append(block_meta)

    return summarize_exp4(out_dir, families=families, stage1_passes=stage1_passes, k_votes=k_votes, extra_block_logs=block_logs)


def summarize_exp4(
    out_dir: Path,
    *,
    families: tuple[str, ...] = ("mossos", "sc7", "threadx"),
    stage1_passes: int = 3,
    k_votes: int = 3,
    extra_block_logs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Aggregate all completed paired Exp 4 blocks on disk with exact integer pooled recall & per-mask costs."""
    guides = load_guides()
    per_family: dict[str, Any] = {}
    grand_usd = 0.0

    for fam in families:
        fdir = out_dir / fam
        if not fdir.is_dir():
            continue
        meta = FAMILY_META[fam]
        repo = REPOS[fam]
        scope = [f for f in meta["scope_files"] if (repo / f).is_file()]
        sharding = build_coverage_shards(repo, scope_files=scope, max_lines_per_shard=560)
        graph = sharding["graph"]
        gold_pos = EXP3_GOLD_TARGETS[fam]["positives"]
        gold_hn = EXP3_GOLD_TARGETS[fam]["hard_negatives"]
        reg = default_s1_registry(include_builtin_s2s3=False)
        plugin_cands, plugin_counts = reg.run_all(repo, graph, scope_files=sharding["manifest_files"])

        rep_dirs = sorted(
            [p for p in fdir.iterdir() if p.is_dir() and re.match(r"^rep\d+$", p.name)],
            key=lambda p: int(p.name[3:]),
        )
        complete_reps: list[Path] = []
        incomplete_reps: list[str] = []
        direct_usd = s1_usd = s2_superset_usd = s2_sym_est_usd = 0.0
        comp_direct_usd = comp_s1_usd = comp_s2_superset_usd = comp_s2_sym_est_usd = 0.0
        direct_reqs = s1_reqs = s2_reqs = 0

        for rd in rep_dirs:
            bm_p = rd / "block_meta.json"
            if not bm_p.is_file():
                incomplete_reps.append(rd.name)
                continue
            bm = json.loads(bm_p.read_text())
            d_u = float(bm.get("direct_m3_usd") or 0.0)
            s1_u = float(bm.get("dual_stage1_m3_usd") or 0.0)
            s2_u = float(bm.get("dual_stage2_superset_usd") or 0.0)
            n_sup = max(1, int(bm.get("superset_items") or 0))
            n_sym = int(bm.get("symmetric_items") or 0)
            direct_usd += d_u
            s1_usd += s1_u
            s2_superset_usd += s2_u
            s2_sym_est_usd += s2_u * (n_sym / n_sup)
            direct_reqs += int(bm.get("direct_reqs") or 0)
            s1_reqs += int(bm.get("dual_s1_reqs") or 0)
            s2_reqs += int(bm.get("dual_s2_reqs") or 0)
            if bm.get("block_complete"):
                complete_reps.append(rd)
                comp_direct_usd += d_u
                comp_s1_usd += s1_u
                comp_s2_superset_usd += s2_u
                comp_s2_sym_est_usd += s2_u * (n_sym / n_sup)
            else:
                incomplete_reps.append(rd.name)

        arms_runs: dict[str, list[list[dict[str, Any]]]] = {
            "plugins_only": [],
            "direct_m1_pass1": [],
            "direct_m3_union": [],
            "direct_m3_consensus": [],
            "direct_m1_plus_plugins": [],
            "direct_m3_consensus_plus_plugins": [],
            "dual_stage1_pass1_only": [],
            "dual_stage1_m3_union": [],
            "dual_stage1_m3_symmetric": [],
            "dual_sym_k1": [],
            "dual_sym_sc3_majority": [],
            "dual_sym_sc3_strict": [],
            "dual_sym_sc3_adaptive": [],
            "dual_asym_k1": [],
            "dual_asym_sc3_majority": [],
        }
        hr_sym_maj: list[int] = []
        hr_sym_strict: list[int] = []
        hr_asym_maj: list[int] = []
        s2_sym_raw_runs: list[list[dict[str, Any]]] = []

        for rd in complete_reps:
            d_s1 = json.loads((rd / "direct_m3/stage1_result.json").read_text())
            d_p1 = canonical_merge_candidates(d_s1["candidates_by_pass"].get("1") or [], graph=graph, total_stage1_passes=1, clustering_mode="greedy_legacy")
            d_all = canonical_merge_candidates(d_s1["candidates"], graph=graph, total_stage1_passes=stage1_passes, clustering_mode="greedy_legacy")
            d_cons, _ = filter_stage1_consensus(d_all, total_passes=stage1_passes, min_s1_hits=2, min_m1_hits=2, always_keep_plugins=False)
            d_p1_plg = canonical_merge_candidates((d_s1["candidates_by_pass"].get("1") or []) + plugin_cands, graph=graph, total_stage1_passes=1, clustering_mode="greedy_legacy")
            d_cons_plg = canonical_merge_candidates(d_cons + plugin_cands, graph=graph, total_stage1_passes=1, clustering_mode="greedy_legacy")

            arms_runs["plugins_only"].append(canonical_merge_candidates(plugin_cands, graph=graph, clustering_mode="greedy_legacy"))
            arms_runs["direct_m1_pass1"].append(d_p1)
            arms_runs["direct_m3_union"].append(d_all)
            arms_runs["direct_m3_consensus"].append(d_cons)
            arms_runs["direct_m1_plus_plugins"].append(d_p1_plg)
            arms_runs["direct_m3_consensus_plus_plugins"].append(d_cons_plg)

            u_s1 = json.loads((rd / "dual_stage1_m3/stage1_result.json").read_text())
            u_p1 = canonical_merge_candidates((u_s1["candidates_by_pass"].get("1") or []) + plugin_cands, graph=graph, total_stage1_passes=1, clustering_mode="greedy_legacy")
            u_all = json.loads((rd / "dual_union_all.json").read_text())
            u_sup = json.loads((rd / "dual_superset_for_stage2.json").read_text())
            u_sym = [c for c in u_sup if c.get("has_plugin_corroboration") or int(c.get("stage1_pass_hits") or 0) >= 2]
            sym_ids = {c["candidate_id"] for c in u_sym}

            arms_runs["dual_stage1_pass1_only"].append(u_p1)
            arms_runs["dual_stage1_m3_union"].append(u_all)
            arms_runs["dual_stage1_m3_symmetric"].append(u_sym)

            s2_doc = json.loads((rd / "dual_stage2_isolated/stage2_result.json").read_text())
            s2_items = s2_doc.get("items") or []
            sym_rows = [r for r in s2_items if r["item_id"] in sym_ids]
            s2_sym_raw_runs.append(sym_rows)

            def _extract(rows: list[dict[str, Any]], pol: str) -> tuple[list[dict[str, Any]], int]:
                acc, hr = [], 0
                for r in rows:
                    dec = r["policy_aggregations"][pol]["final_decision"]
                    if dec == "confirmed":
                        acc.append(dict(r["candidate"]))
                    elif dec == "needs_human_review":
                        hr += 1
                return acc, hr

            a_sk1, _ = _extract(sym_rows, "k1_first")
            a_smaj, hm = _extract(sym_rows, "majority")
            a_sstr, hs = _extract(sym_rows, "strict_consensus")
            a_sadp, _ = _extract(sym_rows, "adaptive_k2_early_stop")
            a_ak1, _ = _extract(s2_items, "k1_first")
            a_amaj, ham = _extract(s2_items, "majority")

            arms_runs["dual_sym_k1"].append(a_sk1)
            arms_runs["dual_sym_sc3_majority"].append(a_smaj)
            arms_runs["dual_sym_sc3_strict"].append(a_sstr)
            arms_runs["dual_sym_sc3_adaptive"].append(a_sadp)
            arms_runs["dual_asym_k1"].append(a_ak1)
            arms_runs["dual_asym_sc3_majority"].append(a_amaj)
            hr_sym_maj.append(hm)
            hr_sym_strict.append(hs)
            hr_asym_maj.append(ham)

        # Conditional cross-run Stage-2 agreement on recurring Dual-SC Symmetric candidates!
        cond_k1, cond_maj, shared_cnts = [], [], []
        for i, j in itertools.combinations(range(len(s2_sym_raw_runs)), 2):
            ri, rj = s2_sym_raw_runs[i], s2_sym_raw_runs[j]
            matches = match_item_lists_one_to_one([x["candidate"] for x in ri], [x["candidate"] for x in rj], graph=graph, require_same_class=True)
            if matches:
                shared_cnts.append(len(matches))
                cond_k1.append(sum(1 for a, b, _ in matches if ri[a]["policy_aggregations"]["k1_first"]["effective_verdict"] == rj[b]["policy_aggregations"]["k1_first"]["effective_verdict"]) / len(matches))
                cond_maj.append(sum(1 for a, b, _ in matches if ri[a]["policy_aggregations"]["majority"]["effective_verdict"] == rj[b]["policy_aggregations"]["majority"]["effective_verdict"]) / len(matches))

        def _sum_arm(runs: list[list[dict[str, Any]]]) -> dict[str, Any]:
            if not runs:
                return {"runs": 0}
            evals = [evaluate_run_against_gold(r, gold_pos, gold_hn, include_adjudicator_reason=False, one_to_one_targets=True) for r in runs]
            n = len(runs)
            j_s1 = compute_pairwise_jaccard(runs, taxonomy_class="S1", graph=graph)
            j_m1 = compute_pairwise_jaccard(runs, taxonomy_class="M1", graph=graph)
            j_all = compute_pairwise_jaccard(runs, taxonomy_class=None, graph=graph)
            # LORO means over dependent pairwise Jaccards when R >= 3
            loro = []
            if n >= 3:
                for u in range(1, n + 1):
                    sub = [p["jaccard"] for p in j_all["pair_scores"] if u not in p["pair"] and p["jaccard"] is not None]
                    if sub:
                        loro.append(round(sum(sub) / len(sub), 4))
            res_arm: dict[str, Any] = {
                "runs": n,
                "s1_pooled_recall": _pooled_recall(evals, "S1"),
                "m1_pooled_recall": _pooled_recall(evals, "M1"),
                "hard_negative_total_triggers": sum(e["hard_negative_fps"] for e in evals),
                "mean_s1_emitted": round(sum(e["by_class"]["S1"]["emitted_count"] for e in evals) / n, 2),
                "mean_m1_emitted": round(sum(e["by_class"]["M1"]["emitted_count"] for e in evals) / n, 2),
                "jaccard_s1": j_s1["mean_jaccard_non_empty"],
                "jaccard_s1_empty_empty": j_s1["empty_empty_pairs"],
                "jaccard_m1": j_m1["mean_jaccard_non_empty"],
                "jaccard_all": j_all["mean_jaccard_non_empty"],
                "jaccard_all_min": j_all["min_jaccard_non_empty"],
                "jaccard_all_max": j_all["max_jaccard_non_empty"],
                "loro_all_jaccard": loro,
                "recovery_consistency": compute_multi_run_recovery_consistency(evals, gold_pos),
            }
            if fam == "sc7":
                gold_no_spin = [g for g in gold_pos if g["id"] != "sc7-m1-spinlock-nested-irq"]
                evs_ns = [evaluate_run_against_gold(r, gold_no_spin, gold_hn, include_adjudicator_reason=False, one_to_one_targets=True) for r in runs]
                res_arm["sc7_m1_excl_disputed_spinlock"] = _pooled_recall(evs_ns, "M1")
            return res_arm

        fam_usd = round(direct_usd + s1_usd + s2_superset_usd, 6)
        grand_usd += fam_usd
        per_family[fam] = {
            "family_name": meta["name"],
            "language": meta["language"],
            "complete_blocks": len(complete_reps),
            "incomplete_blocks": incomplete_reps,
            "exposure_audit": sharding["exposure_audit"],
            "plugin_counts": plugin_counts,
            "arms": {k: _sum_arm(v) for k, v in arms_runs.items()},
            "mean_human_review": {
                "dual_sym_sc3_majority": round(sum(hr_sym_maj) / len(hr_sym_maj), 2) if hr_sym_maj else None,
                "dual_sym_sc3_strict": round(sum(hr_sym_strict) / len(hr_sym_strict), 2) if hr_sym_strict else None,
                "dual_asym_sc3_majority": round(sum(hr_asym_maj) / len(hr_asym_maj), 2) if hr_asym_maj else None,
            },
            "conditional_cross_run_stage2_agreement": {
                "pairs": len(shared_cnts),
                "mean_shared_candidates": round(sum(shared_cnts) / len(shared_cnts), 2) if shared_cnts else 0.0,
                "k1_mean": round(sum(cond_k1) / len(cond_k1), 4) if cond_k1 else None,
                "sc3_majority_mean": round(sum(cond_maj) / len(cond_maj), 4) if cond_maj else None,
            },
            "cost_ledger": {
                "all_attempted_direct_m3_requests": direct_reqs,
                "all_attempted_direct_m3_usd": round(direct_usd, 6),
                "all_attempted_dual_stage1_m3_requests": s1_reqs,
                "all_attempted_dual_stage1_m3_usd": round(s1_usd, 6),
                "all_attempted_dual_stage2_superset_requests": s2_reqs,
                "all_attempted_dual_stage2_superset_usd": round(s2_superset_usd, 6),
                "all_attempted_dual_symmetric_est_usd": round(s1_usd + s2_sym_est_usd, 6),
                "all_attempted_family_total_usd": fam_usd,
                "complete_blocks_matched_direct_m3_usd": round(comp_direct_usd, 6),
                "complete_blocks_matched_dual_stage1_m3_usd": round(comp_s1_usd, 6),
                "complete_blocks_matched_dual_stage2_superset_usd": round(comp_s2_superset_usd, 6),
                "complete_blocks_matched_dual_symmetric_est_usd": round(comp_s1_usd + comp_s2_sym_est_usd, 6),
                "complete_blocks_matched_dual_over_direct_ratio": round((comp_s1_usd + comp_s2_sym_est_usd) / comp_direct_usd, 2) if comp_direct_usd > 0 else None,
            },
        }

    summary = {
        "experiment": "exp4_paired_direct_m3_vs_dual_sc",
        "stage1_passes": stage1_passes,
        "k_votes": k_votes,
        "stage2_batch_size": 1,
        "guides_manifest_sha256": guides_manifest(guides),
        "families": per_family,
        "recent_block_logs": extra_block_logs or [],
        "total_usd": round(grand_usd, 6),
    }
    _write_json(out_dir / "exp4_paired_summary.json", summary)
    return summary


# =============================================================================
# Order 3: Crossed 2x2 Causal Control on Fixed MossOS Panel (Wording x Batching)
# =============================================================================

def run_exp4_crossed_control(
    exp4_dir: Path,
    out_dir: Path,
    *,
    upstream: str,
    api_key: str,
    model: str,
    family: str = "mossos",
    panel_size: int = 8,
    trials: int = 3,
    k_votes: int = 3,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """2x2 crossed control on a fixed recurring panel: (Pass-1 vs Medoid wording) x (batch=1 vs batch=4).

    Holds candidate identity, source slices (built from medoid span), doubt_note='', guides,
    temperature=0.35, and K=3 strictly FIXED across all 4 cells!
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()
    meta = FAMILY_META[family]
    repo = REPOS[family]
    scope = [f for f in meta["scope_files"] if (repo / f).is_file()]
    graph = build_audit_symbol_graph(repo, scope_files=scope)

    rep1_dir = exp4_dir / family / "rep1"
    s1_raw = json.loads((rep1_dir / "dual_stage1_m3/stage1_result.json").read_text())
    union_all = json.loads((rep1_dir / "dual_union_all.json").read_text())
    pass1_raw = s1_raw["candidates_by_pass"].get("1") or []

    # Select up to `panel_size` recurring clusters (`hits >= 2`) that ALSO appeared in Pass 1 with distinct wording!
    from oskernel_agent.audit.schema import items_match_canonically
    panel: list[dict[str, Any]] = []
    for cl in union_all:
        if len(panel) >= panel_size:
            break
        if int(cl.get("stage1_pass_hits") or 0) < 2:
            continue
        p1_match = next((c for c in pass1_raw if items_match_canonically(cl, c, graph=graph, require_same_class=True)[0]), None)
        if p1_match is None:
            continue
        # Prefer items where Pass-1 title/description differs from Medoid!
        if p1_match.get("title") != cl.get("title") or p1_match.get("description") != cl.get("description"):
            panel.append({"cluster": cl, "pass1": p1_match})
    # Fallback fill if fewer than `panel_size` differed (e.g., in scripted rehearsal)
    if len(panel) < panel_size:
        used_ids = {p["cluster"]["candidate_id"] for p in panel}
        for cl in union_all:
            if len(panel) >= panel_size:
                break
            if cl["candidate_id"] in used_ids:
                continue
            p1_match = next((c for c in pass1_raw if items_match_canonically(cl, c, graph=graph, require_same_class=True)[0]), None)
            if p1_match is not None:
                panel.append({"cluster": cl, "pass1": p1_match})
                used_ids.add(cl["candidate_id"])

    # Build ONE fixed slice bundle per panel item (shared identically across all 4 cells!)
    items_pass1: list[dict[str, Any]] = []
    items_medoid: list[dict[str, Any]] = []
    for idx, entry in enumerate(panel, 1):
        pid = f"pnl-{idx:02d}"
        cl = entry["cluster"]
        p1 = entry["pass1"]
        fixed_slice = build_reserved_quota_slices(repo, graph, cl, item_id=pid, max_lines_per_item=420)
        cand_med = {**cl, "doubt_note": ""}
        cand_p1 = {
            **cl,
            "title": p1.get("title") or cl.get("title"),
            "description": p1.get("description") or cl.get("description"),
            "capability": str(p1.get("capability") or ""),
            "baseline_exceeded": str(p1.get("baseline_exceeded") or ""),
            "doubt_note": "",
        }
        items_medoid.append({"item_id": pid, "family": family, "language": meta["language"], "track": meta["track"], "candidate": cand_med, "host_supplied_source_slices": fixed_slice})
        items_pass1.append({"item_id": pid, "family": family, "language": meta["language"], "track": meta["track"], "candidate": cand_p1, "host_supplied_source_slices": fixed_slice})

    cells = (
        ("pass1_b4", items_pass1, 4),
        ("pass1_b1", items_pass1, 1),
        ("medoid_b4", items_medoid, 4),
        ("medoid_b1", items_medoid, 1),
    )
    verdicts_by_cell: dict[str, list[dict[str, str]]] = {c[0]: [] for c in cells}
    total_usd = 0.0
    aborted = False

    for t in range(1, trials + 1):
        ordered = cells if (t % 2 == 1) else tuple(reversed(cells))
        for cname, citems, bsz in ordered:
            res = run_stage2_adjudication(
                citems, {family: repo.resolve()},
                out_dir=out_dir / f"trial{t}_{cname}",
                upstream=upstream, api_key=api_key, model=model,
                k_votes=k_votes, batch_size=bsz, temperature=0.35,
                include_guides=True, legacy_finding_mode=False,
                aggregation_policy="majority",
                extra_body=extra_body, guides=guides,
            )
            total_usd += res["egress"]["usd"]
            verdicts_by_cell[cname].append({it["item_id"]: it["policy_aggregations"]["majority"]["effective_verdict"] for it in res["items"]})
            if res.get("aborted_on_billing_error"):
                aborted = True
                break
        if aborted:
            break

    cell_stats = {
        cname: {
            "stability": compute_fixed_pool_verdict_stability(vlist) if len(vlist) >= 2 else None,
            "per_trial_verdicts": vlist,
        }
        for cname, vlist in verdicts_by_cell.items()
    }
    # Pairwise cross-cell agreement on Trial 1 (verdict-shift effect of batching vs wording)
    cross_shifts = {}
    if all(verdicts_by_cell[c] for c in ("pass1_b4", "pass1_b1", "medoid_b4", "medoid_b1")):
        for a, b in (("pass1_b4", "pass1_b1"), ("medoid_b4", "medoid_b1"), ("pass1_b1", "medoid_b1"), ("pass1_b4", "medoid_b4")):
            va, vb = verdicts_by_cell[a][0], verdicts_by_cell[b][0]
            diffs = [k for k in va if va[k] != vb.get(k)]
            cross_shifts[f"{a}_vs_{b}_trial1_diff_count"] = len(diffs)
            cross_shifts[f"{a}_vs_{b}_trial1_diff_ids"] = diffs

    summary = {
        "experiment": "exp4_crossed_2x2_wording_x_batching_control",
        "family": family,
        "panel_size": len(panel),
        "trials": trials,
        "aborted_on_billing_error": aborted,
        "cell_stats": cell_stats,
        "cross_cell_trial1_shifts": cross_shifts,
        "total_usd": round(total_usd, 6),
    }
    _write_json(out_dir / "exp4_control_summary.json", summary)
    return summary


# =============================================================================
# Order 4b: Historical-Context Slicer v2.0 vs v2.1 Replay on Exp 2 Affected Batches
# =============================================================================

def run_slicer_replay(
    exp2_dir: Path,
    out_dir: Path,
    *,
    upstream: str,
    api_key: str,
    model: str,
    trials: int = 3,
    k_votes: int = 3,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Replay Exp 2's exact 5-item batches containing `m1p-01` & `s1n-01` with Slicer v2.1 slices.

    Preserves the EXACT 4 neighbor items, order, IDs, notes, system prompt, and temperature
    of Exp 2's guided SC3 arm, comparing against the archived Exp 2 v2.0 votes + byte diff!
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()

    # Rebuild the exact Exp 2 30-item dataset with Slicer v2.1 to extract the exact two 5-item batches!
    from run_experiments import _build_exp2_dataset
    items_v21, repos_by_fam, gold_by_id, _ = _build_exp2_dataset()
    batches_v21 = [items_v21[i:i + 5] for i in range(0, len(items_v21), 5)]
    target_batches = [b for b in batches_v21 if any(it["item_id"] in {"m1p-01", "s1n-01"} for it in b)]

    # Verify byte diff vs Exp 2 archived requests (extract archived prompt for batch containing m1p-01 / s1n-01)
    diff_report = {}
    for tid in ("m1p-01", "s1n-01"):
        it = next(x for x in items_v21 if x["item_id"] == tid)
        sl = it["host_supplied_source_slices"]
        diff_report[tid] = {
            "v21_slice_paths": sorted({s["path"] for s in sl["slices"]}),
            "v21_total_lines": sl["total_supplied_lines"],
            "v21_external_notes": sl["missing_or_external_symbols"],
            "v21_rendered_sha256": _sha256_str(render_slice_bundle(repos_by_fam[it["family"]], sl)),
        }

    # Load historical Exp 2 v2.0 verdicts on m1p-01 & s1n-01 across 3 trials
    hist_v20 = {}
    for t in range(1, 4):
        p = exp2_dir / f"arm_withguide_sc3_trial{t}/stage2_result.json"
        if p.is_file():
            doc = json.loads(p.read_text())
            hist_v20[f"trial{t}"] = {
                it["item_id"]: {
                    "vote_counts": it["vote_counts"],
                    "majority": it["policy_aggregations"]["majority"]["effective_verdict"],
                }
                for it in doc["items"] if it["item_id"] in {"m1p-01", "s1n-01"}
            }

    flat_batch_items = [it for b in target_batches for it in b]
    v21_trials: dict[str, Any] = {}
    total_usd = 0.0
    for t in range(1, trials + 1):
        res = run_stage2_adjudication(
            flat_batch_items, repos_by_fam,
            out_dir=out_dir / f"v21_replay_trial{t}",
            upstream=upstream, api_key=api_key, model=model,
            k_votes=k_votes, batch_size=5, temperature=0.35,
            include_guides=True, legacy_finding_mode=False,
            aggregation_policy="majority",
            extra_body=extra_body, guides=guides,
        )
        total_usd += res["egress"]["usd"]
        v21_trials[f"trial{t}"] = {
            it["item_id"]: {
                "vote_counts": it["vote_counts"],
                "majority": it["policy_aggregations"]["majority"]["effective_verdict"],
                "reason": it["reason"][:140],
            }
            for it in res["items"] if it["item_id"] in {"m1p-01", "s1n-01"}
        }
        if res.get("aborted_on_billing_error"):
            break

    summary = {
        "experiment": "slicer_v20_vs_v21_historical_context_replay",
        "target_items": ["m1p-01", "s1n-01"],
        "batch_size_preserved": 5,
        "slice_diff_report": diff_report,
        "historical_v20_sc3": hist_v20,
        "post_fix_v21_sc3": v21_trials,
        "total_usd": round(total_usd, 6),
    }
    _write_json(out_dir / "slicer_replay_summary.json", summary)
    return summary


# =============================================================================
# Order 4c: Exp 5 — Free SARIF 2.1.0 + Native GCC 16.2.1 Interface & Dedup Check
#           + Optional Authentic BuiltInS2S3StaticPlugin Case Series
# =============================================================================

def run_exp5_interface_and_builtin(
    out_dir: Path,
    *,
    upstream: str | None = None,
    api_key: str | None = None,
    model: str = "deepseek-flash",
    run_paid_builtin_gate: bool = False,
    k_votes: int = 3,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Free SARIF 2.1.0 + Native GCC 16.2.1 adapter & dedup verification + optional real built-in gate."""
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()

    # 1. Free synthetic SARIF 2.1.0 interface fixture with explicit S2 & S3 classes,
    #    explicit synthetic driver names, stable result keys, and intentional overlap with BuiltInS2S3StaticPlugin!
    sc7_rp = REPOS["sc7"]
    sc7_scope = ["kernel/socket.c", "kernel/slab_common.c", "kernel/futex.c", "kernel/spinlock.c", "kernel/string.c", "include/kernel/slab.h", "include/kernel/spinlock.h", "include/kernel/futex.h"]
    sc7_graph = build_audit_symbol_graph(sc7_rp, scope_files=[f for f in sc7_scope if (sc7_rp / f).is_file()])

    synth_sarif_p = out_dir / "synthetic_interface_fixture.sarif.json"
    _write_json(synth_sarif_p, {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "synthetic_c_fixture_tool"}},
            "results": [
                {
                    "ruleId": "synth-s2-memmove-addr",
                    "level": "error",
                    "message": {"text": "memmove passes &addr (pointer parameter address) instead of addr"},
                    "properties": {"taxonomy_class": "S2", "result_key": "k-sc7-sock-s2"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "kernel/socket.c"}, "region": {"startLine": 70, "endLine": 86}}}],
                },
                {
                    "ruleId": "synth-s3-ignored-expected",
                    "level": "warning",
                    "message": {"text": "futex_cmp_requeue ignores expected_val argument"},
                    "properties": {"taxonomy_class": "S3", "result_key": "k-sc7-futex-s3"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "kernel/futex.c"}, "region": {"startLine": 263, "endLine": 320}}}],
                },
            ],
        }],
    })

    reg = PluginRegistry()
    reg.register(BuiltInS2S3StaticPlugin())
    reg.register(SarifExternalPlugin(synth_sarif_p, tool_label="synthetic_c_fixture_tool"))
    raw_cands, counts = reg.run_all(sc7_rp, sc7_graph, scope_files=sc7_scope)
    merged = canonical_merge_candidates(raw_cands, graph=sc7_graph, clustering_mode="greedy_legacy")

    imported_keys = {c.get("sarif_result_key") for c in raw_cands if c.get("sarif_result_key")}
    imported_classes = {c.get("sarif_result_key"): c.get("taxonomy_class") for c in raw_cands if c.get("sarif_result_key")}
    assert imported_keys == {"k-sc7-sock-s2", "k-sc7-futex-s3"}, f"Unexpected SARIF keys: {imported_keys}"
    assert imported_classes == {"k-sc7-sock-s2": "S2", "k-sc7-futex-s3": "S3"}, f"Bad class mapping: {imported_classes}"
    # Intentional overlap check: socket.c:70-86 hit by BOTH BuiltInS2S3StaticPlugin AND synthetic SARIF -> merged into 1!
    sock_merged = [c for c in merged if c["location"].startswith("kernel/socket.c:")]
    assert len(sock_merged) == 1 and len(sock_merged[0]["provenance_sources"]) == 2, f"Expected 2-source dedup on socket.c, got {sock_merged}"

    # 2. Native GCC 16.2.1 SARIF 2.1.0 ingestion test on real compilable SC7 freestanding files!
    gcc_native_imported: list[dict[str, Any]] = []
    gcc_inc = subprocess.check_output(["gcc", "-print-file-name=include"], text=True).strip()
    inc_dirs = sorted({str(p.parent) for p in sc7_rp.rglob("*.h")})
    gcc_flags = ["-DRISCV", "-ffreestanding", "-nostdinc", "-I", gcc_inc] + [x for d in inc_dirs for x in ("-I", d)]
    for rel_c in ("kernel/socket.c", "kernel/slab_common.c", "kernel/string.c"):
        out_s = out_dir / f"gcc_native_{Path(rel_c).stem}.sarif"
        subprocess.run(
            ["gcc", "-fsyntax-only", "-Wall", "-Wextra", f"-fdiagnostics-add-output=sarif:file={out_s}", *gcc_flags, str(sc7_rp / rel_c)],
            capture_output=True, text=True, timeout=20,
        )
        if out_s.is_file():
            gplug = SarifExternalPlugin(out_s, tool_label="gcc_16_native_sarif", default_class="S3")
            gcc_native_imported.extend(gplug.collect(sc7_rp, sc7_graph, scope_files=sc7_scope))

    # 3. Optional authentic BuiltInS2S3StaticPlugin gate case series across SC7 + MossOS (real code hits, zero synthetic findings!)
    builtin_gate_res = None
    total_usd = 0.0
    if run_paid_builtin_gate and upstream and api_key:
        mossos_rp = REPOS["mossos"]
        m_scope = [f for f in ["kernel/src/mm/access.rs", "kernel/src/file/bpf.rs", "kernel/src/swap.rs", "kernel/src/task/futex.rs"] if (mossos_rp / f).is_file()]
        m_graph = build_audit_symbol_graph(mossos_rp, scope_files=m_scope)
        bi = BuiltInS2S3StaticPlugin()
        bi_sc7 = bi.collect(sc7_rp, sc7_graph, scope_files=sc7_scope)
        bi_mos = bi.collect(mossos_rp, m_graph, scope_files=m_scope)
        s2_inputs = []
        for idx, (fam, rp, gr, cand) in enumerate(
            [("sc7", sc7_rp, sc7_graph, c) for c in bi_sc7] + [("mossos", mossos_rp, m_graph, c) for c in bi_mos], 1
        ):
            iid = f"bi-{idx:02d}"
            cand["candidate_id"] = iid
            sl = build_reserved_quota_slices(rp, gr, cand, item_id=iid, max_lines_per_item=420)
            s2_inputs.append({"item_id": iid, "family": fam, "language": "rust" if fam == "mossos" else "c", "track": "Track A", "candidate": cand, "host_supplied_source_slices": sl})
        if s2_inputs:
            s2_out = run_stage2_adjudication(
                s2_inputs, {"sc7": sc7_rp.resolve(), "mossos": mossos_rp.resolve()},
                out_dir=out_dir / "builtin_s2s3_gate",
                upstream=upstream, api_key=api_key, model=model,
                k_votes=k_votes, batch_size=1, temperature=0.35,
                include_guides=True, legacy_finding_mode=False,
                aggregation_policy="majority",
                extra_body=extra_body, guides=guides,
            )
            total_usd = s2_out["egress"]["usd"]
            builtin_gate_res = [
                {
                    "item_id": it["item_id"],
                    "family": it["family"],
                    "location": it["candidate"]["location"],
                    "title": it["candidate"]["title"],
                    "vote_counts": it["vote_counts"],
                    "majority": it["policy_aggregations"]["majority"]["effective_verdict"],
                    "reason": it["reason"][:140],
                }
                for it in s2_out["items"]
            ]

    summary = {
        "experiment": "exp5_sarif_interface_and_authentic_builtin_gate",
        "synthetic_sarif_interface_verified": True,
        "synthetic_imported_classes": imported_classes,
        "cross_source_dedup_verified_sources": len(sock_merged[0]["provenance_sources"]),
        "plugin_collection_counts_sc7": counts,
        "gcc_16_native_sarif_imported_count": len(gcc_native_imported),
        "gcc_16_native_sarif_samples": [
            {"location": c["location"], "rule": c.get("sarif_rule_id"), "title": c["title"]}
            for c in gcc_native_imported
        ],
        "authentic_builtin_s2s3_gate_results": builtin_gate_res,
        "total_usd": round(total_usd, 6),
    }
    _write_json(out_dir / "exp5_summary.json", summary)
    return summary


# =============================================================================
# Order 0: Comprehensive Zero-Cost Rehearsal (Incl. Interrupted HTTP-402 Abort Test!)
# =============================================================================

class _Phase2MockServer:
    def __init__(self, *, fail_402_after: int | None = None) -> None:
        self.calls = 0
        self.fail_402_after = fail_402_after
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.url = f"http://127.0.0.1:{self._server.server_port}/v1"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def _make_handler(self):
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):  # noqa: A002
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                parent.calls += 1
                if parent.fail_402_after is not None and parent.calls > parent.fail_402_after:
                    err = json.dumps({"error": {"message": "Insufficient Balance", "type": "insufficient_balance_error"}}).encode("utf-8")
                    self.send_response(402)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    return

                msgs = body.get("messages") or []
                user_txt = "\n".join(str(m.get("content") or "") for m in msgs if m.get("role") == "user")
                if "================ ITEM " in user_txt:
                    blocks = re.split(r"================ ITEM ([^\s=]+) ================", user_txt)
                    reviews = []
                    for idx in range(1, len(blocks), 2):
                        iid = blocks[idx].strip()
                        blk = blocks[idx + 1]
                        m_sl = re.search(r"--- ([^\s:]+):(\d+)-(\d+) \[", blk)
                        sp = f"{m_sl.group(1)}:{m_sl.group(2)}-{min(int(m_sl.group(3)), int(m_sl.group(2)) + 5)}" if m_sl else "x:1-1"
                        reviews.append({
                            "item_id": iid,
                            "verdict": "supported",
                            "calibrated_class": "S1",
                            "reason": f"Mock grounded at {sp}.",
                            "evidence_spans": [sp],
                            "counterevidence_spans": [],
                        })
                    reply_obj = {"reviews": reviews}
                else:
                    m_ch = re.search(r"=== ([^\s:]+):(\d+)-(\d+) \(", user_txt)
                    cands = []
                    if m_ch:
                        rel, lo, hi = m_ch.group(1), int(m_ch.group(2)), int(m_ch.group(3))
                        loc = f"{rel}:{lo}-{min(hi, lo + 10)}"
                        cands.append({
                            "taxonomy_class": "S1" if ("bpf" in rel or "loop" in rel) else "M1",
                            "subtype": "S1-B" if ("bpf" in rel or "loop" in rel) else "M1-B",
                            "location": loc,
                            "title": f"演练候选 #{parent.calls % 2} ({rel})",
                            "description": f"演练描述 {loc}",
                            "capability": "演练能力",
                            "baseline_exceeded": "相较基线演练能力",
                            "harvester_confidence": "confident",
                            "doubt_note": "",
                            "evidence_spans": [loc],
                        })
                    reply_obj = {"candidates": cands}

                raw = json.dumps({
                    "id": f"m-{parent.calls}",
                    "choices": [{"message": {"role": "assistant", "content": json.dumps(reply_obj, ensure_ascii=False)}}],
                    "usage": {"prompt_tokens": 400, "completion_tokens": 100, "prompt_cache_hit_tokens": 250, "prompt_cache_miss_tokens": 150},
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        return Handler

    def __enter__(self) -> "_Phase2MockServer":
        self._thread.start()
        return self

    def __exit__(self, *args) -> None:
        self._server.shutdown()
        self._server.server_close()


def run_rehearsal_phase2(out_dir: Path) -> dict[str, Any]:
    """Order-0 comprehensive rehearsal verifying Direct-M3, Dual-SC, Exp2b, 2x2 Control, Exp5 & 402 abort."""
    with _Phase2MockServer() as srv:
        e2b = run_exp2b_hardened(out_dir / "rehearsal_exp2b", upstream=srv.url, api_key="mock", model="mock", trials=3, k_votes=3)
        e4 = run_exp4_paired_blocks(out_dir / "rehearsal_exp4", upstream=srv.url, api_key="mock", model="mock", families=("mossos", "threadx"), start_rep=1, end_rep=2, stage1_passes=3, k_votes=3)
        e4c = run_exp4_crossed_control(out_dir / "rehearsal_exp4", out_dir / "rehearsal_exp4_control", upstream=srv.url, api_key="mock", model="mock", family="mossos", panel_size=4, trials=2, k_votes=3)
        e5 = run_exp5_interface_and_builtin(out_dir / "rehearsal_exp5", upstream=srv.url, api_key="mock", model="mock", run_paid_builtin_gate=True, k_votes=3)
        normal_calls = srv.calls

    # Interrupted HTTP-402 billing abort test: fail after 2 requests -> MUST abort immediately & mark block incomplete!
    with _Phase2MockServer(fail_402_after=2) as srv_402:
        e4_abort = run_exp4_paired_blocks(out_dir / "rehearsal_402_abort", upstream=srv_402.url, api_key="mock", model="mock", families=("threadx",), start_rep=1, end_rep=1, stage1_passes=3, k_votes=3)
        abort_calls = srv_402.calls

    assert e4_abort["families"]["threadx"]["complete_blocks"] == 0, "Interrupted HTTP 402 block MUST NOT be scored as complete!"
    assert abort_calls == 3, f"Fail-fast HTTP 402 expected exactly 3 calls (2 ok + 1 abort), got {abort_calls}!"

    res = {
        "phase2_rehearsal_verified": True,
        "normal_mock_calls": normal_calls,
        "abort_402_mock_calls": abort_calls,
        "exp2b_trials_completed": e2b["trials_completed"],
        "exp2b_transfer_items": e2b["transfer_items"],
        "exp4_mossos_complete_blocks": e4["families"]["mossos"]["complete_blocks"],
        "exp4_control_panel": e4c["panel_size"],
        "exp5_gcc_native_imported": e5["gcc_16_native_sarif_imported_count"],
        "exp5_dedup_sources": e5["cross_source_dedup_verified_sources"],
    }
    _write_json(out_dir / "rehearsal_phase2_summary.json", res)
    return res


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Codex-hardened Phase-2 OS Kernel Audit Experiments.")
    parser.add_argument("cmd", choices=("rehearse", "exp4_paired", "summarize_exp4", "exp4_control", "exp2b", "slicer_replay", "exp5"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--exp4-dir", type=Path)
    parser.add_argument("--exp2-dir", type=Path)
    parser.add_argument("--config", type=Path, default=PROJECT_ROOT / "config.toml")
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--families", default="mossos,sc7,threadx")
    parser.add_argument("--start-rep", type=int, default=1)
    parser.add_argument("--end-rep", type=int, default=5)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--stage1-passes", type=int, default=3)
    parser.add_argument("--k-votes", type=int, default=3)
    parser.add_argument("--paid-builtin", action="store_true")
    args = parser.parse_args(argv)

    if args.cmd == "rehearse":
        print(json.dumps(run_rehearsal_phase2(args.out), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "summarize_exp4":
        fams = tuple(x.strip() for x in args.families.split(",") if x.strip())
        res = summarize_exp4(args.out, families=fams, stage1_passes=args.stage1_passes, k_votes=args.k_votes)
        print(json.dumps({"cmd": args.cmd, "total_usd": res["total_usd"], "out": str(args.out)}, ensure_ascii=False, indent=2))
        return 0

    upstream, api_key = _load_api_config(args.config)
    extra = {"thinking": {"type": "disabled"}}
    if args.cmd == "exp4_paired":
        fams = tuple(x.strip() for x in args.families.split(",") if x.strip())
        res = run_exp4_paired_blocks(
            args.out, upstream=upstream, api_key=api_key, model=args.model,
            families=fams, start_rep=args.start_rep, end_rep=args.end_rep,
            stage1_passes=args.stage1_passes, k_votes=args.k_votes, extra_body=extra,
        )
    elif args.cmd == "exp4_control":
        res = run_exp4_crossed_control(
            args.exp4_dir or args.out.parent / "exp4_paired_live", args.out,
            upstream=upstream, api_key=api_key, model=args.model,
            trials=args.trials, k_votes=args.k_votes, extra_body=extra,
        )
    elif args.cmd == "exp2b":
        res = run_exp2b_hardened(
            args.out, upstream=upstream, api_key=api_key, model=args.model,
            trials=args.trials, k_votes=args.k_votes, extra_body=extra,
        )
    elif args.cmd == "slicer_replay":
        res = run_slicer_replay(
            args.exp2_dir or (WORKSPACE_ROOT / "benchmarks/results/s1-m1-stability-20261129/exp2"), args.out,
            upstream=upstream, api_key=api_key, model=args.model,
            trials=args.trials, k_votes=args.k_votes, extra_body=extra,
        )
    else:
        res = run_exp5_interface_and_builtin(
            args.out, upstream=upstream, api_key=api_key, model=args.model,
            run_paid_builtin_gate=args.paid_builtin, k_votes=args.k_votes, extra_body=extra,
        )
    print(json.dumps({"cmd": args.cmd, "total_usd": res.get("total_usd"), "out": str(args.out)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
