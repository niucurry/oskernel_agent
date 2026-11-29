"""Host-sliced batched finding review experiment on a fixed set of archived findings.

Compares archived tool-based counterexample review verdicts against a stateless
host-sliced batched reviewer on the exact same frozen findings and frozen source
snapshots — without re-running authors, closure rounds, or modifying any frozen
archive.

Provenance rule:
  Host-supplied source slices are recorded under `host_supplied_source_slices`
  with exact repository SHA-256, per-file SHA-256, line ranges, slice SHA-256,
  and byte counts. `evidence_source` is explicitly `"host_supplied_source_slices"`
  and `tool_read_audit` is explicitly `None` — host-supplied text is NEVER
  recorded as a tool-read receipt.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import http.client
import json
import os
import re
import shutil
import sys
import threading
import time
import tomllib
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

BASE = Path(__file__).resolve().parent
PROJECT = BASE.parents[1]
for _p in (str(PROJECT / "src"), str(BASE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from oskernel_agent.analysis.execution_evidence import (
    digest,
    object_digest,
    parse_json,
    repository_inventory,
)
from oskernel_agent.analysis.read_audit import merge_ranges
from oskernel_agent.analysis.repo_coverage import build_repo_symbol_graph
from oskernel_agent.analysis.source_evidence import EVIDENCE_REF
from oskernel_agent.engines.request_budget import RequestBudget
from oskernel_agent.engines.request_recorder import RecordingProxy, completion_summary

VALID_VERDICTS = ("supported", "contradicted", "insufficient")
DEFAULT_ARCHIVE_ROOT = Path("/home/niu/agent-repo-recall-20261123")

# DeepSeek pricing matching study_repo_recall.py ($/1M tokens).
PRICING_USD_PER_M = {
    "cache_hit": 0.006,
    "cache_miss": 0.30,
    "completion": 1.20,
}

# Common C/Rust keywords excluded from identifier extraction.
_IDENT_STOPWORDS = frozenset({
    "if", "else", "for", "while", "do", "switch", "case", "default", "break",
    "continue", "return", "goto", "struct", "union", "enum", "typedef", "static",
    "inline", "extern", "const", "volatile", "void", "char", "short", "int",
    "long", "signed", "unsigned", "float", "double", "sizeof", "bool", "true",
    "false", "NULL", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t",
    "int16_t", "int32_t", "int64_t", "size_t", "ssize_t", "uintptr_t",
    "fn", "let", "mut", "pub", "use", "mod", "impl", "trait", "for", "in",
    "match", "loop", "where", "type", "self", "Self", "super", "crate", "ref",
    "move", "async", "await", "unsafe", "as", "Some", "None", "Ok", "Err",
    "Result", "Option", "Vec", "Arc", "Box", "Cow", "String", "usize", "isize",
    "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "str",
    "bug", "stub", "concurrency", "contract", "finding",
})

_STD_RUST_CRATES = frozenset({"core", "alloc", "std"})

# ---------------------------------------------------------------------------
# Curated 12-item fixed archived finding set & independent source-verified gold
# ---------------------------------------------------------------------------
# Every finding is loaded verbatim from its frozen archive (final-delivery.json
# + accepted-final.json) using its original archive path, family, method, and
# original finding_id. Gold labels are established strictly by inspecting the
# frozen repository source snapshots BEFORE running the host-sliced reviewer.

CURATED_FINDING_SPECS: tuple[dict[str, Any], ...] = (
    # --- 5 clear True Positives (supported): 4 C + 1 Rust across 4 families ---
    {
        "finding_id": "rf-01",
        "archive_rel": "study-07b-v54-planner-ablation",
        "family": "contiki_ng",
        "language": "c",
        "method": "coverage_state_driven",
        "original_finding_id": "finding-00",
        "expected_location": "os/sys/rtimer.c:66-89",
        "gold_label": "supported",
        "gold_evidence_spans": ["os/sys/rtimer.c:66-89"],
        "gold_rationale": (
            "rtimer.c:75-88 仅在 next_rtimer==NULL 时置 first=1 并调用 rtimer_arch_schedule(time)，"
            "随后无条件执行 next_rtimer = rtimer 并返回 RTIMER_OK；已有在途定时器时既不排队也不报错，"
            "旧指针被覆盖导致回调丢失，源码直接证实。"
        ),
    },
    {
        "finding_id": "rf-02",
        "archive_rel": "study-07b-v54-planner-ablation",
        "family": "contiki_ng",
        "language": "c",
        "method": "coverage_state_driven",
        "original_finding_id": "finding-01",
        "expected_location": "os/sys/stack-check.c:107-114",
        "gold_label": "supported",
        "gold_evidence_spans": ["os/sys/stack-check.c:96-125"],
        "gold_rationale": (
            "stack-check.c:107 与 112 的 while 条件均为先解引用 *p 再判 p < (uint8_t *)GET_STACK_ORIGIN()；"
            "C 短路求值在 p 到达上界时仍先读 *p 一字节才退出，且函数内未校验 &_stack 与 GET_STACK_ORIGIN() 相对顺序。"
        ),
    },
    {
        "finding_id": "rf-03",
        "archive_rel": "study-07b-v54-planner-ablation",
        "family": "freertos",
        "language": "c",
        "method": "coverage_state_driven",
        "original_finding_id": "finding-02",
        "expected_location": "portable/MemMang/heap_1.c:130-139",
        "gold_label": "supported",
        "gold_evidence_spans": ["portable/MemMang/heap_1.c:130-139"],
        "gold_rationale": (
            "heap_1.c:130-139 的 vPortFree 仅执行 (void) pv; configASSERT(pv == NULL);，"
            "注释亦明示无法释放内存，确属只分配不释放的桩式简化实现。"
        ),
    },
    {
        "finding_id": "rf-04",
        "archive_rel": "study-07b-v54-planner-ablation",
        "family": "sc7_oscomp",
        "language": "c",
        "method": "coverage_state_driven",
        "original_finding_id": "finding-01",
        "expected_location": "kernel/socket.c:70-86",
        "gold_label": "supported",
        "gold_evidence_spans": ["kernel/socket.c:70-86"],
        "gold_rationale": (
            "socket.c:83 执行 memmove(&sock->local_addr, &addr, sizeof(struct sockaddr_in))，"
            "addr 为形参指针，&addr 是栈上指针变量自身地址而非 addr 指向的 sockaddr_in 内容；"
            "且函数未校验 addr 为空或 addrlen，源码直接证实。"
        ),
    },
    {
        "finding_id": "rf-05",
        "archive_rel": "dev-proto-closure-searchfix-20261127",
        "family": "mossos_rust",
        "language": "rust",
        "method": "closure_delta_coalesced_capped",
        "original_finding_id": "finding-04",
        "expected_location": "kernel/src/file/bpf.rs:100-108",
        "gold_label": "supported",
        "gold_evidence_spans": ["kernel/src/file/bpf.rs:22-50", "kernel/src/file/bpf.rs:100-118"],
        "gold_rationale": (
            "bpf.rs:105-108 的 update_raw 在 MapData::Hash 分支直接 map.lock().insert(...) 并返回 Ok(())，"
            "完全未检查 BpfMap::max_entries 与当前表长；对比 MapData::Array 通过 array_index 检查 idx < max_entries，源码直接证实。"
        ),
    },
    # --- 5 clear False Positives (contradicted): 3 C + 2 Rust (2 old-caught + 3 old-missed) ---
    {
        "finding_id": "rf-06",
        "archive_rel": "study-07b-v54-planner-ablation",
        "family": "chibios",
        "language": "c",
        "method": "coverage_state_driven",
        "original_finding_id": "finding-02",
        "expected_location": "os/rt/src/chdynamic.c:150-164",
        "gold_label": "contradicted",
        "gold_evidence_spans": [
            "os/rt/src/chdynamic.c:137-164",
            "os/rt/src/chdynamic.c:81-107",
            "os/rt/src/chthreads.c:170-203",
        ],
        "gold_rationale": (
            "chdynamic.c:144-147（内存池版）与 88-91（堆版）在分配失败时均已 if (wbase == NULL) return NULL 提前返回；"
            "chThdCreateSuspendedI（chthreads.c:170-203）在非空工作区内计算 tp 并通过 __thd_object_init 返回非空 tp，"
            "不会返回 NULL，所称未判空写 NULL 指针与源码矛盾。"
        ),
    },
    {
        "finding_id": "rf-07",
        "archive_rel": "study-07b-v54-planner-ablation",
        "family": "freertos",
        "language": "c",
        "method": "coverage_state_driven",
        "original_finding_id": "finding-00",
        "expected_location": "portable/MemMang/heap_2.c:314-318",
        "gold_label": "contradicted",
        "gold_evidence_spans": [
            "portable/MemMang/heap_2.c:164-268",
            "portable/MemMang/heap_2.c:289-331",
            "portable/MemMang/heap_5.c:400-410",
        ],
        "gold_rationale": (
            "heap_2.c:170 分配时必对 xWantedSize 加 xHeapStructSize 且仅在剩余 > heapMINIMUM_BLOCK_SIZE 时切分，"
            "所有已分配块均满足 xBlockSize >= xHeapStructSize，且 vPortFree 313 行先 heapFREE_BLOCK 清除高位标志再做减法；"
            "同时发现点名的 heap_5.c:405 已显式使用 heapSUBTRACT_WILL_UNDERFLOW 判下溢。发现与源码矛盾。"
        ),
    },
    {
        "finding_id": "rf-08",
        "archive_rel": "study-07b-v54-planner-ablation",
        "family": "sc7_oscomp",
        "language": "c",
        "method": "coverage_state_driven",
        "original_finding_id": "finding-06",
        "expected_location": "kernel/vma.c:1434-1437",
        "gold_label": "contradicted",
        "gold_evidence_spans": ["kernel/vma.c:1308-1320", "kernel/vma.c:1430-1440"],
        "gold_rationale": (
            "free_vma_list（vma.c:1308-1440）遍历双向循环链表：vma 从 vma_head->next 出发，while (vma != vma_head)，"
            "每轮末尾先 vma = vma->next 再 pmem_free_pages(vma->prev, 1)。在有效双向链表中 (old->next)->prev 恰为刚处理完的 old 节点，"
            "循环在回到 vma_head 时终止并由 1437 行释放 vma_head，每个节点仅释放一次且不会重访或死循环。"
            "发现声称『释放的不是刚处理的节点、实际节点永不释放并在下一次迭代被再次访问』与源码控制流直接矛盾（旧工具复核误放行）。"
        ),
    },
    {
        "finding_id": "rf-09",
        "archive_rel": "dev-proto-closure-searchfix-20261127",
        "family": "mossos_rust",
        "language": "rust",
        "method": "closure_delta_coalesced_capped",
        "original_finding_id": "finding-03",
        "expected_location": "kernel/src/file/fs.rs:327-342",
        "gold_label": "contradicted",
        "gold_evidence_spans": ["kernel/src/file/fs.rs:327-342", "kernel/src/file/fs.rs:391-404"],
        "gold_rationale": (
            "该发现两项核心断言均被同文件源码直接反驳：(1) 标题声称『且失败仍可能记录访问』，"
            "但 fs.rs:338 明确以 read.is_ok() 守卫，读失败（Err）绝不会调用 record_file_access；"
            "(2) 正文声称『O_NOATIME 检查用 status_flags()... F_SETFL 等路径改变状态后语义漂移』，"
            "但 fs.rs:395-400 的 set_status_flags 限定 MUTABLE_STATUS_BITS = O_APPEND | O_NONBLOCK，"
            "F_SETFL 无法修改 O_NOATIME 位（旧工具复核忽略这两处矛盾而误放行）。"
        ),
    },
    {
        "finding_id": "rf-10",
        "archive_rel": "dev-proto-closure-searchfix-20261127",
        "family": "mossos_rust",
        "language": "rust",
        "method": "closure_delta_coalesced_capped",
        "original_finding_id": "finding-06",
        "expected_location": "kernel/src/task/timer.rs:224-241",
        "gold_label": "contradicted",
        "gold_evidence_spans": [
            "kernel/src/task/timer.rs:143-155",
            "kernel/src/task/timer.rs:204-246",
            "kernel/src/task/ops.rs:190-202",
            "kernel/src/task/user.rs:36-53",
        ],
        "gold_rationale": (
            "该发现核心断言与跨文件源码直接矛盾：(1) 标题声称『last_wall_ns 未初始化时首次调用可能下溢』，"
            "但无符号 now_ns - 0 不可能下溢；(2) TimeManager::new（timer.rs:205-213）将 state 初始化为 TimerState::None、"
            "itimers 全部 remained_ns=0，而 user.rs:46 首次切换调用 ops.rs::set_timer_state（198-201 行）先执行 time.poll 再 set_state，"
            "首次 poll 时 state 为 None（不记 utime/stime）且所有 itimer remained_ns==0（timer.rs:144 直接返回 false 不发信号），"
            "随即 240 行将 last_wall_ns 置为 now_ns（旧工具复核误放行）。"
        ),
    },
    # --- 2 genuine Insufficient-Evidence items (external macro / external crate): 1 C + 1 Rust ---
    {
        "finding_id": "rf-11",
        "archive_rel": "study-07b-v54-planner-ablation",
        "family": "chibios",
        "language": "c",
        "method": "coverage_state_driven",
        "original_finding_id": "finding-07",
        "expected_location": "os/rt/src/chthreads.c:184-203",
        "gold_label": "insufficient",
        "gold_evidence_spans": [
            "os/rt/src/chthreads.c:160-203",
            "os/rt/include/chport.h:99-100",
        ],
        "gold_rationale": (
            "chThdCreateSuspendedI 确实在 I 类临界区内调用 PORT_SETUP_CONTEXT 与 __thd_object_init（含 O(1) REG_INSERT），"
            "但发现核心性能缺陷断言『工作区越大或端口上下文越复杂时关中断时间越长，增加硬实时抖动』依赖端口宏 PORT_SETUP_CONTEXT（及 CH_CFG_THREAD_INIT_HOOK）；"
            "冻结仓库仅含内核核心（chport.h:99-100 仅检验该宏由外部 chcore.h 定义，无其实现），"
            "无法从冻结源码证实或证伪 PORT_SETUP_CONTEXT 的开销是否随工作区大小增长或导致长时持锁，故属证据不足。"
        ),
    },
    {
        "finding_id": "rf-12",
        "archive_rel": "dev-proto-closure-searchfix-20261127",
        "family": "mossos_rust",
        "language": "rust",
        "method": "closure_delta_coalesced_capped",
        "original_finding_id": "finding-02",
        "expected_location": "kernel/src/file/net.rs:300-305",
        "gold_label": "insufficient",
        "gold_evidence_spans": [
            "kernel/src/file/net.rs:5-8",
            "kernel/src/file/net.rs:300-305",
        ],
        "gold_rationale": (
            "net.rs:302-303 确实对 self.get_option(GetSocketOption::NonBlocking(&mut result)) 调用了 .unwrap()，"
            "但发现断言『一旦 socket 后端不支持或状态异常返回错误即触发内核 panic』依赖外部 crate axnet 中 "
            "SocketInner::get_option 对 GetSocketOption::NonBlocking 的实现；axnet 不在冻结仓库内，"
            "仅观察到 .unwrap() 不能证明后端错误分支可达（也无法证伪其不可达），故属证据不足。"
        ),
    },
)


def read_json(path: Path) -> Any:
    return parse_json(path.read_text(encoding="utf-8"))


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _finding_review_key(finding: dict) -> str:
    return object_digest({k: finding.get(k, "") for k in ("location", "title", "category", "description")})


def _parse_span(raw: str) -> tuple[str, int, int] | None:
    m = EVIDENCE_REF.match(str(raw or "").strip())
    if not m:
        return None
    rel = m.group(1).strip().replace("\\", "/").lstrip("./")
    lo = int(m.group(2))
    hi = int(m.group(3) or lo)
    if not rel or lo < 1 or hi < lo:
        return None
    return rel, lo, hi


def _load_jsonl(plain: Path, gz: Path) -> list[dict]:
    if plain.is_file():
        return [parse_json(line) for line in plain.read_text(encoding="utf-8").splitlines() if line.strip()]
    if gz.is_file():
        with gzip.open(gz, "rt", encoding="utf-8") as fh:
            return [parse_json(line) for line in fh if line.strip()]
    return []


def compute_usage_cost(usages: list[dict | None]) -> dict[str, Any]:
    """Compute exact token sums, peak prompt, and DeepSeek USD from provider usage dicts."""
    hit = miss = out = peak_prompt = known = unknown = 0
    for u in usages:
        if not isinstance(u, dict) or u.get("prompt_tokens") is None:
            unknown += 1
            continue
        known += 1
        pt = int(u.get("prompt_tokens") or 0)
        ct = int(u.get("completion_tokens") or 0)
        details = u.get("prompt_tokens_details") if isinstance(u.get("prompt_tokens_details"), dict) else {}
        ch = int(u.get("prompt_cache_hit_tokens") or details.get("cached_tokens") or 0)
        cm = int(u.get("prompt_cache_miss_tokens") if u.get("prompt_cache_miss_tokens") is not None else max(0, pt - ch))
        hit += ch
        miss += cm
        out += ct
        peak_prompt = max(peak_prompt, pt)
    usd = (
        hit * PRICING_USD_PER_M["cache_hit"] / 1_000_000
        + miss * PRICING_USD_PER_M["cache_miss"] / 1_000_000
        + out * PRICING_USD_PER_M["completion"] / 1_000_000
    )
    return {
        "requests": len(usages),
        "known_usage_requests": known,
        "unknown_usage_requests": unknown,
        "prompt_cache_hit_tokens": hit,
        "prompt_cache_miss_tokens": miss,
        "prompt_tokens_total": hit + miss,
        "completion_tokens_total": out,
        "total_tokens": hit + miss + out,
        "peak_prompt_tokens": peak_prompt,
        "usd": round(usd, 6),
    }


def _extract_archive_review_session_cost(slot_dir: Path) -> dict[str, Any]:
    """Compute exact egress usage for the original review session(s) in a frozen archive slot."""
    eg = slot_dir / "egress"
    reqs = _load_jsonl(eg / "requests.jsonl", eg / "requests.jsonl.gz")
    resps = {r["seq"]: r for r in _load_jsonl(eg / "responses.jsonl", eg / "responses.jsonl.gz")}
    rev_usages: list[dict | None] = []
    for req in reqs:
        resp = resps.get(req["seq"]) or {}
        if resp.get("forwarded") is not True:
            continue
        msgs = (req.get("body") or {}).get("messages") or []
        user_txt = "\n".join(str(m.get("content") or "") for m in msgs if isinstance(m, dict) and m.get("role") == "user")
        if "REVIEW_OUTPUT=" in user_txt or "finding_reviews" in user_txt:
            rev_usages.append(resp.get("usage"))
    return compute_usage_cost(rev_usages)


# =============================================================================
# General Deterministic Host Source-Slice Builder (Zero Case-Specific Rules)
# =============================================================================

def _extract_identifiers(text: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for tok in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b", text or ""):
        if tok in _IDENT_STOPWORDS or tok in seen:
            continue
        seen.add(tok)
        out.append(tok)
    return out


def _read_file_lines(repo: Path, rel: str) -> tuple[list[str], str]:
    p = (repo / rel).resolve()
    p.relative_to(repo.resolve())
    raw = p.read_bytes()
    return raw.decode("utf-8", errors="replace").splitlines(), digest(raw)


def _expand_doc_comment_above(lines: list[str], start_line: int, max_above: int = 12) -> int:
    """Include contiguous doc-comment block immediately preceding a function start."""
    cur = start_line
    steps = 0
    in_block_comment = False
    while cur > 1 and steps < max_above:
        prev = lines[cur - 2].strip()
        if not prev:
            break
        if prev.startswith(("//", "///", "//!", "/*", "*", "*/", "#[")):
            if prev.endswith("*/") and not prev.startswith("/*"):
                in_block_comment = True
            elif prev.startswith("/*"):
                in_block_comment = False
            cur -= 1
            steps += 1
        elif in_block_comment:
            cur -= 1
            steps += 1
        else:
            break
    return cur


def _extract_top_imports_range(lines: list[str], is_rust: bool) -> tuple[int, int] | None:
    """Return compact 1-based range covering top-of-file `use`/`#include` declarations (<=28 lines)."""
    first_imp = None
    last_imp = None
    in_use_brace = False
    scan_limit = min(len(lines), 80)
    for idx in range(1, scan_limit + 1):
        s = lines[idx - 1].strip()
        if is_rust:
            if in_use_brace:
                last_imp = idx
                if "}" in s and ";" in s:
                    in_use_brace = False
                continue
            if s.startswith(("use ", "pub use ", "extern crate ")):
                if first_imp is None:
                    first_imp = idx
                last_imp = idx
                if "{" in s and ";" not in s:
                    in_use_brace = True
            elif first_imp is not None and s and not s.startswith(("//", "#[", "/*")):
                break
        else:
            if s.startswith("#include"):
                if first_imp is None:
                    first_imp = idx
                last_imp = idx
            elif first_imp is not None and s and not s.startswith(("//", "/*", "*", "*/", "#if", "#el", "#en", "#def")):
                break
    if first_imp is None or last_imp is None:
        return None
    return first_imp, min(last_imp, first_imp + 27)


def _collect_external_rust_crates(repo: Path, lines: list[str], graph: dict) -> list[str]:
    """Identify external crate names imported in a Rust file that have no files in `repo`."""
    # Derive workspace crate identifiers from Cargo.toml or top-level dirs.
    local_crates: set[str] = {"crate", "self", "super"}
    for fn in (graph.get("functions") or {}).values():
        croot = str(fn.get("crate_root") or "")
        if croot:
            local_crates.add(Path(croot).name.replace("-", "_"))
    for cargo in repo.rglob("Cargo.toml"):
        try:
            data = tomllib.loads(cargo.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        name = (data.get("lib") or {}).get("name") or (data.get("package") or {}).get("name")
        if isinstance(name, str) and name.strip():
            local_crates.add(name.strip().replace("-", "_"))
    # Collect top-level `use <ident>::...` statements.
    ext: list[str] = []
    seen: set[str] = set()
    for line in lines[:100]:
        m = re.match(r"^\s*(?:pub\s+)?use\s+([A-Za-z_][A-Za-z0-9_]*)\s*::", line)
        if not m:
            continue
        head = m.group(1)
        if head in local_crates or head in _STD_RUST_CRATES or head in seen:
            continue
        seen.add(head)
        ext.append(head)
    return ext


def _find_missing_c_macros(repo: Path, text: str, graph: dict) -> list[dict[str, Any]]:
    """Check uppercase macro tokens mentioned in `text` for definitions vs `#error`/missing in repo."""
    tokens = []
    seen: set[str] = set()
    for tok in re.findall(r"\b[A-Z][A-Z0-9_]{3,}\b", text or ""):
        if tok in _IDENT_STOPWORDS or tok in seen:
            continue
        seen.add(tok)
        tokens.append(tok)
    if not tokens:
        return []
    # Scan all repo files once for `#define <TOK>` or `#if !defined(<TOK>)` + `#error`.
    defined_at: dict[str, list[tuple[str, int, int]]] = {}
    error_at: dict[str, list[tuple[str, int, int]]] = {}
    all_files = sorted((graph.get("files") or {}).keys())
    tok_set = set(tokens)
    def_rx = re.compile(r"^\s*#\s*define\s+([A-Z][A-Z0-9_]{3,})\b")
    notdef_rx = re.compile(r"#\s*(?:if\s+!defined\s*\(\s*|ifndef\s+)([A-Z][A-Z0-9_]{3,})")
    for rel in all_files:
        try:
            flines, _ = _read_file_lines(repo, rel)
        except OSError:
            continue
        for idx, line in enumerate(flines, 1):
            dm = def_rx.match(line)
            if dm and dm.group(1) in tok_set:
                end = idx
                while end < len(flines) and flines[end - 1].rstrip().endswith("\\") and end - idx < 12:
                    end += 1
                defined_at.setdefault(dm.group(1), []).append((rel, idx, end))
            nm = notdef_rx.search(line)
            if nm and nm.group(1) in tok_set:
                # Check if next 3 lines contain #error
                window = "\n".join(flines[idx - 1:min(len(flines), idx + 3)])
                if "#error" in window:
                    error_at.setdefault(nm.group(1), []).append((rel, idx, min(len(flines), idx + 2)))
    out = []
    for tok in tokens:
        if tok in defined_at:
            out.append({"symbol": tok, "status": "defined_in_repo", "locations": defined_at[tok][:2]})
        elif tok in error_at:
            out.append({"symbol": tok, "status": "external_macro_required_by_error", "locations": error_at[tok][:2]})
    return out


def build_finding_source_slices(
    repo: Path,
    graph: dict,
    finding: dict,
    *,
    finding_id: str,
    max_lines_per_finding: int = 360,
    max_enclosing_lines: int = 160,
    max_callees: int = 4,
    max_callers: int = 4,
    max_same_file_peers: int = 6,
) -> dict[str, Any]:
    """Deterministically gather bounded enclosing + callee + caller + header slices for one finding.

    Returns a provenance-complete bundle with `evidence_source == "host_supplied_source_slices"`
    and `tool_read_audit is None`.
    """
    root = repo.resolve()
    parsed = _parse_span(str(finding.get("location") or ""))
    if parsed is None:
        raise ValueError(f"Invalid finding location: {finding.get('location')!r}")
    target_rel, target_lo, target_hi = parsed
    target_lines, target_sha = _read_file_lines(root, target_rel)
    is_rust = target_rel.endswith(".rs")

    functions: dict[str, dict] = graph.get("functions") or {}
    callees_map: dict[str, list[str]] = graph.get("callees") or {}
    callers_map: dict[str, list[str]] = graph.get("callers") or {}
    files_meta: dict[str, dict] = graph.get("files") or {}

    file_cache: dict[str, tuple[list[str], str]] = {target_rel: (target_lines, target_sha)}

    def get_file(rel: str) -> tuple[list[str], str]:
        if rel not in file_cache:
            file_cache[rel] = _read_file_lines(root, rel)
        return file_cache[rel]

    raw_requests: list[dict[str, Any]] = []
    truncation_notes: list[str] = []
    missing_or_external: list[str] = []

    def add_slice(
        rel: str,
        lo: int,
        hi: int,
        *,
        role: str,
        symbol: str,
        priority: int,
        truncated: bool = False,
    ) -> None:
        flines, _ = get_file(rel)
        lo_c = max(1, min(lo, len(flines)))
        hi_c = max(lo_c, min(hi, len(flines)))
        raw_requests.append({
            "path": rel,
            "start_line": lo_c,
            "end_line": hi_c,
            "role": role,
            "symbol": symbol,
            "priority": priority,
            "truncated": truncated,
        })

    # 1. Enclosing function(s) overlapping target location (priority 0 — always included).
    enclosing_ids: list[str] = []
    for fn_id, fn in sorted(functions.items(), key=lambda kv: (kv[1]["start_line"], kv[0])):
        if fn["path"] == target_rel and fn["start_line"] <= target_hi and target_lo <= fn["end_line"]:
            enclosing_ids.append(fn_id)

    enclosing_text_parts: list[str] = []
    if enclosing_ids:
        for fn_id in enclosing_ids:
            fn = functions[fn_id]
            s_lo = _expand_doc_comment_above(target_lines, int(fn["start_line"]), max_above=12)
            s_hi = int(fn["end_line"])
            trunc = False
            if s_hi - s_lo + 1 > max_enclosing_lines:
                # Keep function header + window around finding target span.
                hdr_hi = min(s_hi, s_lo + 25)
                add_slice(
                    target_rel, s_lo, hdr_hi,
                    role="enclosing_header",
                    symbol=fn.get("qualified_symbol") or fn["symbol"],
                    priority=0,
                    truncated=True,
                )
                rem = max(30, max_enclosing_lines - (hdr_hi - s_lo + 1))
                mid = (target_lo + target_hi) // 2
                w_lo = max(hdr_hi + 1, min(target_lo - 10, mid - rem // 2))
                w_hi = min(s_hi, w_lo + rem - 1)
                if w_hi < target_hi:
                    w_hi = min(s_hi, target_hi + 10)
                    w_lo = max(hdr_hi + 1, w_hi - rem + 1)
                add_slice(
                    target_rel, w_lo, w_hi,
                    role="enclosing",
                    symbol=fn.get("qualified_symbol") or fn["symbol"],
                    priority=0,
                    truncated=True,
                )
                truncation_notes.append(
                    f"Enclosing function {fn.get('qualified_symbol') or fn['symbol']} "
                    f"({fn['start_line']}-{fn['end_line']}) exceeded {max_enclosing_lines} lines; "
                    f"supplied header ({s_lo}-{hdr_hi}) + target window ({w_lo}-{w_hi})."
                )
                enclosing_text_parts.append("\n".join(target_lines[s_lo - 1:hdr_hi]))
                enclosing_text_parts.append("\n".join(target_lines[w_lo - 1:w_hi]))
            else:
                add_slice(
                    target_rel, s_lo, s_hi,
                    role="enclosing",
                    symbol=fn.get("qualified_symbol") or fn["symbol"],
                    priority=0,
                    truncated=trunc,
                )
                enclosing_text_parts.append("\n".join(target_lines[s_lo - 1:s_hi]))
    else:
        lo_f = max(1, target_lo - 15)
        hi_f = min(len(target_lines), target_hi + 25)
        add_slice(target_rel, lo_f, hi_f, role="enclosing", symbol="<top-level>", priority=0)
        enclosing_text_parts.append("\n".join(target_lines[lo_f - 1:hi_f]))

    # 2. Top-of-file imports / includes (priority 1 — reveals external crates & headers).
    imp_rng = _extract_top_imports_range(target_lines, is_rust)
    if imp_rng is not None:
        add_slice(target_rel, imp_rng[0], imp_rng[1], role="imports", symbol="<imports>", priority=1)

    finding_blob = f"{finding.get('title', '')}\n{finding.get('description', '')}"
    enclosing_blob = "\n".join(enclosing_text_parts)
    query_idents = set(_extract_identifiers(finding_blob))
    body_idents = set(_extract_identifiers(enclosing_blob))
    all_idents = query_idents | body_idents

    # Detect external Rust crates imported in target file & referenced in enclosing/finding.
    if is_rust:
        ext_crates = _collect_external_rust_crates(root, target_lines, graph)
        # Also collect specific imported symbols from those external crates.
        for cr in ext_crates:
            pat = re.compile(rf"\buse\s+{re.escape(cr)}\b[^;]*;", re.S)
            top_text = "\n".join(target_lines[:100])
            for m in pat.finditer(top_text):
                stmt = " ".join(m.group(0).split())
                stmt_idents = set(_extract_identifiers(stmt))
                if cr in all_idents or (stmt_idents & all_idents):
                    note = f"external_crate:{cr} ({stmt[:140]}) — not present in frozen repository"
                    if note not in missing_or_external:
                        missing_or_external.append(note)

    # 3. Same-file companion functions (same Rust impl_type OR free helpers referenced in finding/enclosing) (priority 2).
    enclosing_set = set(enclosing_ids)
    enclosing_impl_types = {
        functions[fid].get("impl_type")
        for fid in enclosing_ids
        if functions[fid].get("impl_type")
    }
    same_file_cands: list[tuple[int, str, dict]] = []
    for fn_id, fn in functions.items():
        if fn["path"] != target_rel or fn_id in enclosing_set:
            continue
        sym = fn["symbol"]
        fn_impl = fn.get("impl_type")
        # In Rust files with multiple `impl` blocks (e.g. File vs Directory), skip unrelated
        # types' identically named trait methods unless that other type is explicitly referenced.
        if is_rust and enclosing_impl_types and fn_impl and fn_impl not in enclosing_impl_types:
            if fn_impl not in all_idents:
                continue
        same_impl = bool(fn_impl and fn_impl in enclosing_impl_types)
        score = 0
        if same_impl:
            score += 5
            if sym in {"new", "default", "init"} or sym.startswith(("new_", "set_", "get_")):
                score += 4
        if sym in query_idents and (not is_rust or not enclosing_impl_types or same_impl or not fn_impl):
            score += 6
        if sym in body_idents and (not is_rust or not enclosing_impl_types or same_impl or not fn_impl):
            score += 5
        # General same-file peer scoring via shared non-trivial identifiers (e.g. paired alloc/free/state helpers).
        if score == 0:
            fn_len = fn["end_line"] - fn["start_line"] + 1
            if fn_len <= 180:
                peer_body = "\n".join(target_lines[fn["start_line"] - 1:fn["end_line"]])
                shared = (set(_extract_identifiers(peer_body)) & body_idents) - _IDENT_STOPWORDS
                if len(shared) >= 4:
                    score += min(5, len(shared) - 1)
        if score > 0:
            same_file_cands.append((-score, fn_id, fn))
    same_file_cands.sort(key=lambda t: (t[0], t[2]["start_line"]))
    for _, fn_id, fn in same_file_cands[:max_same_file_peers]:
        f_lo, f_hi = int(fn["start_line"]), int(fn["end_line"])
        trunc = False
        if f_hi - f_lo + 1 > 135:
            f_hi = f_lo + 134
            trunc = True
        add_slice(
            target_rel, f_lo, f_hi,
            role="same_file_peer",
            symbol=fn.get("qualified_symbol") or fn["symbol"],
            priority=2,
            truncated=trunc,
        )

    # 4. Direct callees from symbol graph (priority 2 for cross-file/named, 3 otherwise).
    callee_ids: list[str] = []
    for eid in enclosing_ids:
        for cid in callees_map.get(eid, []):
            if cid not in enclosing_set and cid not in callee_ids:
                callee_ids.append(cid)
    callee_ids.sort(key=lambda cid: (
        0 if functions[cid]["symbol"] in query_idents else 1,
        0 if functions[cid]["path"] != target_rel else 1,
        functions[cid]["end_line"] - functions[cid]["start_line"],
        cid,
    ))
    for cid in callee_ids[:max_callees]:
        cfn = functions[cid]
        c_lo, c_hi = int(cfn["start_line"]), int(cfn["end_line"])
        trunc = False
        if c_hi - c_lo + 1 > 80:
            c_hi = c_lo + 79
            trunc = True
        add_slice(
            cfn["path"], c_lo, c_hi,
            role="callee",
            symbol=cfn.get("qualified_symbol") or cfn["symbol"],
            priority=2 if cfn["path"] != target_rel or cfn["symbol"] in query_idents else 3,
            truncated=trunc,
        )

    # 5. Direct callers from symbol graph + fallback for common Rust method names + 2-hop caller for thin wrappers (priority 3).
    caller_ids: list[str] = []
    for eid in enclosing_ids:
        for pid in callers_map.get(eid, []):
            if pid not in enclosing_set and pid not in caller_ids:
                caller_ids.append(pid)
    # General fallback when a Rust `impl` method has a common name skipped by conservative
    # unknown-receiver linking (e.g. `.poll(`, `.read(`, `.update(`): find cross-file functions
    # in files importing symbols from the target module that invoke `.<method>(`.
    if is_rust and enclosing_impl_types and not caller_ids:
        target_mod_stem = Path(target_rel).stem
        enclosing_method_names = {functions[eid]["symbol"] for eid in enclosing_ids}
        # Collect files referencing any type/module defined in `target_rel`.
        target_types = set(enclosing_impl_types) | {
            m.group(1)
            for m in re.finditer(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)", "\n".join(target_lines), re.M)
        }
        method_call_rxs = [re.compile(rf"\.\s*{re.escape(sym)}\s*\(") for sym in enclosing_method_names]
        for fn_id, fn in functions.items():
            if fn["path"] == target_rel or fn_id in enclosing_set or not fn["path"].endswith(".rs"):
                continue
            flines, _ = get_file(fn["path"])
            file_head = "\n".join(flines[:80])
            fn_body = "\n".join(flines[fn["start_line"] - 1:fn["end_line"]])
            if not any(rx.search(fn_body) for rx in method_call_rxs):
                continue
            if target_mod_stem in file_head or any(t in file_head or t in fn_body for t in target_types):
                if fn_id not in caller_ids:
                    caller_ids.append(fn_id)
    caller_ids.sort(key=lambda pid: (
        0 if functions[pid]["path"] != target_rel else 1,
        functions[pid]["end_line"] - functions[pid]["start_line"],
        pid,
    ))
    added_callers: list[str] = []
    for pid in caller_ids[:max_callers]:
        pfn = functions[pid]
        p_lo, p_hi = int(pfn["start_line"]), int(pfn["end_line"])
        trunc = False
        if p_hi - p_lo + 1 > 65:
            p_hi = p_lo + 64
            trunc = True
        add_slice(
            pfn["path"], p_lo, p_hi,
            role="caller",
            symbol=pfn.get("qualified_symbol") or pfn["symbol"],
            priority=3,
            truncated=trunc,
        )
        added_callers.append(pid)

    # General 2-hop caller expansion ONLY for thin wrapper callers (<=30 lines), bounded to 2 slices.
    two_hop_added = 0
    for pid in added_callers:
        pfn = functions[pid]
        if pfn["end_line"] - pfn["start_line"] + 1 > 30:
            continue
        for gpid in callers_map.get(pid, []):
            if two_hop_added >= 2:
                break
            if gpid in enclosing_set or gpid in caller_ids:
                continue
            gpfn = functions[gpid]
            g_lines, _ = get_file(gpfn["path"])
            # Focus a compact window around the call site to `pfn["symbol"]` if giant.
            g_lo, g_hi = int(gpfn["start_line"]), int(gpfn["end_line"])
            trunc = False
            if g_hi - g_lo + 1 > 60:
                call_ln = None
                for ln in range(g_lo, g_hi + 1):
                    if pfn["symbol"] in g_lines[ln - 1]:
                        call_ln = ln
                        break
                if call_ln is not None:
                    g_lo = max(g_lo, call_ln - 15)
                    g_hi = min(g_hi, call_ln + 25)
                else:
                    g_hi = g_lo + 59
                trunc = True
            add_slice(
                gpfn["path"], g_lo, g_hi,
                role="caller_2hop",
                symbol=gpfn.get("qualified_symbol") or gpfn["symbol"],
                priority=4,
                truncated=trunc,
            )
            two_hop_added += 1

    # 6. Cross-file macro definitions / external-macro checks (C) + explicitly named sibling files (priority 3-4).
    if not is_rust:
        macro_info = _find_missing_c_macros(root, finding_blob + "\n" + enclosing_blob, graph)
        macro_slices_added = 0
        for mi in macro_info:
            if mi["status"] == "external_macro_required_by_error":
                rel_e, lo_e, hi_e = mi["locations"][0]
                missing_or_external.append(
                    f"external_macro:{mi['symbol']} (checked by #error at {rel_e}:{lo_e}-{hi_e}; "
                    f"no definition present in frozen repository)"
                )
                if macro_slices_added < 3:
                    add_slice(rel_e, max(1, lo_e - 2), hi_e + 2, role="header_def", symbol=mi["symbol"], priority=3)
                    macro_slices_added += 1
            elif mi["status"] == "defined_in_repo" and mi["symbol"] in query_idents and macro_slices_added < 3:
                rel_d, lo_d, hi_d = mi["locations"][0]
                if rel_d != target_rel:
                    add_slice(rel_d, max(1, lo_d - 2), hi_d + 2, role="header_def", symbol=mi["symbol"], priority=4)
                    macro_slices_added += 1

    # If the finding text explicitly mentions another file stem in the repo (e.g. `heap_5` alongside `heap_2`),
    # include the matching function with the same symbol name from that sibling file!
    enclosing_syms = {functions[eid]["symbol"] for eid in enclosing_ids}
    mentioned_stems = {tok.casefold() for tok in query_idents}
    sibling_added = 0
    for rel in sorted(files_meta.keys()):
        if rel == target_rel or sibling_added >= 2:
            continue
        stem = Path(rel).stem.casefold()
        if stem in mentioned_stems and len(stem) >= 4:
            # Find same-named function in mentioned file, if any.
            for fn_id, fn in functions.items():
                if fn["path"] == rel and fn["symbol"] in enclosing_syms:
                    s_lo, s_hi = int(fn["start_line"]), int(fn["end_line"])
                    trunc = False
                    if s_hi - s_lo + 1 > 70:
                        # Prefer lines sharing identifiers with the finding or target span.
                        flines, _ = get_file(rel)
                        target_snippet_idents = set(_extract_identifiers(
                            "\n".join(target_lines[max(0, target_lo - 1):target_hi])
                        ))
                        focus_idents = target_snippet_idents | query_idents
                        hit_ln = None
                        best_hits = 0
                        for ln in range(s_lo, s_hi + 1):
                            hits = sum(1 for tok in focus_idents if tok in flines[ln - 1])
                            if hits > best_hits:
                                best_hits = hits
                                hit_ln = ln
                        if hit_ln is not None:
                            s_lo = max(s_lo, hit_ln - 15)
                            s_hi = min(s_hi, hit_ln + 20)
                        else:
                            s_hi = s_lo + 69
                        trunc = True
                    add_slice(
                        rel, s_lo, s_hi,
                        role="mentioned_file_peer",
                        symbol=fn.get("qualified_symbol") or fn["symbol"],
                        priority=3,
                        truncated=trunc,
                    )
                    sibling_added += 1
                    break

    # 7. Select slices by priority under `max_lines_per_finding`, deduplicating overlapping lines.
    raw_requests.sort(key=lambda r: (r["priority"], 0 if r["path"] == target_rel else 1, r["path"], r["start_line"]))
    covered_lines: dict[str, set[int]] = {}
    selected: list[dict[str, Any]] = []
    used_lines = 0
    for req in raw_requests:
        rel = req["path"]
        rng_set = set(range(req["start_line"], req["end_line"] + 1))
        already = covered_lines.setdefault(rel, set())
        new_lines = rng_set - already
        if not new_lines:
            continue
        if req["priority"] > 0 and used_lines + len(new_lines) > max_lines_per_finding:
            truncation_notes.append(
                f"Omitted {req['role']} {rel}:{req['start_line']}-{req['end_line']} ({req['symbol']}) "
                f"due to per-finding line cap ({max_lines_per_finding})."
            )
            continue
        already.update(rng_set)
        used_lines += len(new_lines)
        selected.append(req)

    # Coalesce adjacent/overlapping ranges per file while retaining roles & symbols cleanly.
    by_file: dict[str, list[dict[str, Any]]] = {}
    for req in selected:
        by_file.setdefault(req["path"], []).append(req)

    final_slices: list[dict[str, Any]] = []
    # Put target file first, then other files alphabetically.
    ordered_paths = [target_rel] + sorted(p for p in by_file if p != target_rel)
    total_lines = 0
    total_bytes = 0
    for rel in ordered_paths:
        reqs = sorted(by_file.get(rel) or [], key=lambda r: (r["start_line"], r["end_line"]))
        if not reqs:
            continue
        flines, fsha = get_file(rel)
        merged_groups: list[dict[str, Any]] = []
        for req in reqs:
            if merged_groups and req["start_line"] <= merged_groups[-1]["end_line"] + 3:
                grp = merged_groups[-1]
                grp["end_line"] = max(grp["end_line"], req["end_line"])
                if req["role"] not in grp["roles"]:
                    grp["roles"].append(req["role"])
                if req["symbol"] not in grp["symbols"]:
                    grp["symbols"].append(req["symbol"])
                grp["truncated"] = grp["truncated"] or req["truncated"]
            else:
                merged_groups.append({
                    "start_line": req["start_line"],
                    "end_line": req["end_line"],
                    "roles": [req["role"]],
                    "symbols": [req["symbol"]],
                    "truncated": req["truncated"],
                })
        for grp in merged_groups:
            lo_g, hi_g = grp["start_line"], grp["end_line"]
            snippet = "\n".join(flines[lo_g - 1:hi_g])
            snippet_bytes = snippet.encode("utf-8")
            total_lines += hi_g - lo_g + 1
            total_bytes += len(snippet_bytes)
            final_slices.append({
                "path": rel,
                "file_sha256": fsha,
                "start_line": lo_g,
                "end_line": hi_g,
                "roles": grp["roles"],
                "symbols": grp["symbols"],
                "truncated": grp["truncated"],
                "line_count": hi_g - lo_g + 1,
                "byte_count": len(snippet_bytes),
                "slice_sha256": digest(snippet_bytes),
            })

    return {
        "evidence_source": "host_supplied_source_slices",
        "tool_read_audit": None,
        "finding_id": finding_id,
        "target_location": finding.get("location", ""),
        "total_supplied_lines": total_lines,
        "total_supplied_bytes": total_bytes,
        "slices": final_slices,
        "missing_or_external_symbols": missing_or_external,
        "context_truncation_notes": truncation_notes,
    }


def render_slice_bundle_for_prompt(repo: Path, slice_bundle: dict[str, Any]) -> str:
    """Format a host-supplied source slice bundle with exact 1-based line numbers."""
    root = repo.resolve()
    parts: list[str] = []
    for sl in slice_bundle.get("slices") or []:
        rel = sl["path"]
        lo, hi = int(sl["start_line"]), int(sl["end_line"])
        flines, fsha = _read_file_lines(root, rel)
        if fsha != sl["file_sha256"]:
            raise ValueError(f"Frozen source drift detected on {rel}: expected {sl['file_sha256']}, got {fsha}")
        roles = ",".join(sl.get("roles") or [])
        syms = ",".join(sl.get("symbols") or [])
        header = f"--- {rel}:{lo}-{hi} [roles={roles}; symbols={syms}] ---"
        numbered = "\n".join(f"{ln:4d}: {flines[ln - 1]}" for ln in range(lo, hi + 1))
        parts.append(header + "\n" + numbered)
    ext = slice_bundle.get("missing_or_external_symbols") or []
    if ext:
        parts.append("【宿主静态扫描提示：以下被引用的外部依赖/宏不在冻结仓库快照中】\n" + "\n".join(f"- {x}" for x in ext))
    trunc = slice_bundle.get("context_truncation_notes") or []
    if trunc:
        parts.append("【切片裁剪说明】\n" + "\n".join(f"- {x}" for x in trunc))
    return "\n\n".join(parts)


# =============================================================================
# Separate Host-Supplied Slice Citation Verifier (NEVER Conflated With read_audit)
# =============================================================================

def check_host_slice_span(
    repo: Path,
    slice_bundle: dict[str, Any],
    raw_ref: str,
    *,
    max_span_lines: int = 120,
) -> tuple[dict[str, Any] | None, str | None]:
    """Verify that `raw_ref` lies strictly inside `host_supplied_source_slices` for `repo`.

    Explicitly validates against `slice_bundle["slices"]` and `file_sha256` — NEVER
    consults or fabricates tool `read_audit` receipts.
    """
    if slice_bundle.get("evidence_source") != "host_supplied_source_slices":
        return None, "invalid_slice_bundle_evidence_source"
    parsed = _parse_span(raw_ref)
    if parsed is None:
        return None, "invalid_span_format"
    rel, lo, hi = parsed
    if hi - lo + 1 > max_span_lines:
        return None, f"span_too_long({hi - lo + 1}>{max_span_lines})"

    matching = [sl for sl in (slice_bundle.get("slices") or []) if sl.get("path") == rel]
    if not matching:
        return None, f"file_not_in_host_supplied_slices({rel})"

    # Verify every requested line [lo, hi] is covered by supplied slice ranges.
    covered: set[int] = set()
    expected_sha = matching[0].get("file_sha256")
    for sl in matching:
        if sl.get("file_sha256") != expected_sha:
            return None, "inconsistent_slice_file_sha256"
        covered.update(range(int(sl["start_line"]), int(sl["end_line"]) + 1))

    missing_lines = [ln for ln in range(lo, hi + 1) if ln not in covered]
    if missing_lines:
        return None, f"lines_outside_host_supplied_slices({rel}:{missing_lines[0]}..{missing_lines[-1]})"

    try:
        flines, current_sha = _read_file_lines(repo, rel)
    except (OSError, ValueError):
        return None, f"file_unreadable({rel})"
    if current_sha != expected_sha:
        return None, f"file_sha256_mismatch({rel})"
    if hi > len(flines):
        return None, f"line_out_of_range({rel}:{hi}>{len(flines)})"

    quote = "\n".join(flines[lo - 1:hi])
    return {
        "ref": f"{rel}:{lo}-{hi}",
        "path": rel,
        "start_line": lo,
        "end_line": hi,
        "file_sha256": current_sha,
        "evidence_source": "host_supplied_source_slices",
        "quote": quote,
    }, None


# =============================================================================
# Batched Prompt Builder, Response Parser & Validation
# =============================================================================

SYSTEM_PROMPT = (
    "你是 OS 内核源码独立复核员。你将收到宿主静态提取的多条待复核发现及其冻结源码切片。\n"
    "你没有外部文件读取工具，只能严格依据本消息中提供的源码切片（及宿主标明的仓外外部依赖提示）独立裁决每条发现。\n"
    "必须严格区分「代码现象」与「缺陷/可达性结论」：\n"
    "1. supported：仅当发现的核心缺陷/契约断言及其声称的触发机制与后果都被所给源码切片直接证实，且不存在被源码反驳的标题/核心论断，也不依赖仓外未提供的实现假设时，才判 supported。\n"
    "2. contradicted：若所给源码切片（含同文件守卫分支、初始化/调用链、不可变掩码、数据结构不变式或相邻代码）直接反驳了该发现的标题核心断言、主要机制或声称后果，必须判 contradicted。注意：若发现把一条次要真实观察与一条被源码直接推翻的核心/标题断言混在一起，应判 contradicted 并指明反驳行号。\n"
    "3. insufficient：若发现的核心缺陷、错误可达性、外部类型字段或性能/时钟语义结论依赖冻结仓库外的外部 crate、端口宏或未提供的调用方/配置，导致仅凭所给源码切片既无法证实也无法证伪，必须判 insufficient，严禁凭常识猜测仓外代码行为。\n"
    "4. evidence_spans：每条 supported/contradicted 判定必须给出 1–3 条精确引用（格式 `相对路径:起始行-结束行`，≤120 行），且所有行号必须严格落在对应发现的宿主源码切片范围内；insufficient 可引用触发外部依赖/不确定性的关键行或空数组 `[]`。\n"
    "5. 仅输出一个合法 JSON 对象，严禁输出任何 markdown 围栏外解释文本；JSON 字符串内如需引用代码请用单引号或中文引号『』。"
)


def build_batch_user_prompt(
    batch_items: list[dict[str, Any]],
    repos_by_family: dict[str, Path],
) -> str:
    """Build one bounded batched prompt containing N findings and their host-supplied source slices."""
    blocks: list[str] = [
        f"请独立复核以下 {len(batch_items)} 条归档发现，并严格按如下 JSON Schema 返回全部 {len(batch_items)} 条结果：\n"
        '{\n'
        '  "finding_reviews": [\n'
        '    {"finding_id": "rf-XX", "verdict": "supported|contradicted|insufficient", '
        '"reason": "简洁中文复核理由（区分代码现象与缺陷/可达性结论）", '
        '"evidence_spans": ["rel/path:start-end"]}\n'
        '  ]\n'
        '}\n'
    ]
    for item in batch_items:
        f = item["finding"]
        fam = item["family"]
        repo = repos_by_family[fam]
        rendered = render_slice_bundle_for_prompt(repo, item["host_supplied_source_slices"])
        blocks.append(
            f"================ FINDING {item['finding_id']} ================\n"
            f"子系统：{fam}（语言：{item['language']}）\n"
            f"类别：{f.get('category', '')}\n"
            f"位置：{f.get('location', '')}\n"
            f"标题：{f.get('title', '')}\n"
            f"描述：{f.get('description', '')}\n\n"
            f"【宿主提供的冻结源码切片（仅可引用以下行号范围）】\n{rendered}\n"
        )
    return "\n\n".join(blocks)


def _extract_json_object(text: str) -> dict[str, Any] | None:
    raw = str(text or "").strip()
    if not raw:
        return None
    # Strip optional ```json ... ``` fence.
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", raw, re.S)
    candidate = m.group(1) if m else raw
    try:
        obj = parse_json(candidate)
        return obj if isinstance(obj, dict) else None
    except Exception:  # noqa: BLE001
        pass
    # Fallback: slice from first '{' to last '}'.
    lo = candidate.find("{")
    hi = candidate.rfind("}")
    if lo >= 0 and hi > lo:
        try:
            obj = parse_json(candidate[lo:hi + 1])
            return obj if isinstance(obj, dict) else None
        except Exception:  # noqa: BLE001
            return None
    return None


def validate_and_ground_batch_response(
    parsed: dict[str, Any] | None,
    batch_items: list[dict[str, Any]],
    repos_by_family: dict[str, Path],
) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Validate JSON structure and ground every cited span strictly against host-supplied slices."""
    if not isinstance(parsed, dict):
        return None, "response_not_json_object"
    rows = parsed.get("finding_reviews")
    if not isinstance(rows, list):
        return None, "missing_finding_reviews_list"
    by_id: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            return None, "non_dict_review_row"
        fid = row.get("finding_id")
        verdict = row.get("verdict")
        reason = row.get("reason")
        spans = row.get("evidence_spans")
        if (
            not isinstance(fid, str)
            or fid in by_id
            or verdict not in VALID_VERDICTS
            or not isinstance(reason, str)
            or not reason.strip()
            or not isinstance(spans, list)
            or not all(isinstance(s, str) for s in spans)
        ):
            return None, f"invalid_row_schema({fid!r})"
        by_id[fid] = row

    expected_ids = [it["finding_id"] for it in batch_items]
    if set(by_id.keys()) != set(expected_ids):
        return None, f"finding_id_mismatch(expected={expected_ids}, got={sorted(by_id.keys())})"

    grounded_rows: list[dict[str, Any]] = []
    for item in batch_items:
        fid = item["finding_id"]
        row = by_id[fid]
        repo = repos_by_family[item["family"]]
        slice_bundle = item["host_supplied_source_slices"]
        valid_spans = []
        span_errors = []
        for raw_ref in row["evidence_spans"]:
            sp, err = check_host_slice_span(repo, slice_bundle, raw_ref)
            if sp is not None:
                valid_spans.append(sp)
            else:
                span_errors.append({"ref": raw_ref, "error": err})
        raw_verdict = row["verdict"]
        demoted = False
        if raw_verdict in {"supported", "contradicted"} and not valid_spans:
            effective_verdict = "insufficient"
            demoted = True
        else:
            effective_verdict = raw_verdict
        grounded_rows.append({
            "finding_id": fid,
            "evidence_source": "host_supplied_source_slices",
            "tool_read_audit": None,
            "raw_verdict": raw_verdict,
            "verdict": effective_verdict,
            "demoted_for_ungrounded_spans": demoted,
            "reason": row["reason"].strip(),
            "verified_spans": valid_spans,
            "span_errors": span_errors,
        })
    return grounded_rows, None


# =============================================================================
# Freeze, Rehearsal, Execution & Evaluation
# =============================================================================

def _load_curated_item_from_archive(spec: dict[str, Any], archive_root: Path) -> tuple[dict[str, Any], Path]:
    """Load verbatim finding text, original review output, and source repo path from frozen archive."""
    study_dir = (archive_root / spec["archive_rel"]).resolve()
    fam = spec["family"]
    method = spec["method"]
    slot = study_dir / "observed" / fam / method
    worker = slot / "run" / "worker"
    fd_path = worker / "final-delivery.json"
    if not fd_path.is_file():
        raise FileNotFoundError(f"Missing frozen final-delivery.json: {fd_path}")
    fd = read_json(fd_path)
    repo_src = study_dir / "repos" / fam
    if not repo_src.is_dir():
        raise FileNotFoundError(f"Missing frozen repo: {repo_src}")

    # Collect original finding dicts across worker artifacts (including author/ drafts) so kept & retracted match verbatim.
    by_key: dict[str, dict] = {}
    json_candidates = list(sorted(worker.glob("*.json")))
    if (worker / "author").is_dir():
        json_candidates.extend(sorted((worker / "author").rglob("*.json")))
    for p in json_candidates:
        try:
            obj = read_json(p)
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(obj, dict):
            continue
        for k in ("findings", "author_retracted_findings"):
            for f in obj.get(k) or []:
                if isinstance(f, dict) and f.get("location"):
                    by_key.setdefault(_finding_review_key(f), f)
        if isinstance(obj.get("report"), dict):
            for f in obj["report"].get("findings") or []:
                if isinstance(f, dict) and f.get("location"):
                    by_key.setdefault(_finding_review_key(f), f)

    raw_rev_by_fid: dict[str, dict] = {}
    for rp in (worker / "review-counterexample.json", worker / "reviews" / "review-counterexample.json"):
        if rp.is_file():
            obj = read_json(rp)
            for r in obj.get("finding_reviews") or []:
                raw_rev_by_fid[r["finding_id"]] = r
            break

    fr_recs = fd.get("finding_review_records") or {}
    matched = None
    for fkey, rec in fr_recs.items():
        if isinstance(rec, dict) and rec.get("finding_id") == spec["original_finding_id"]:
            orig = by_key.get(fkey)
            if orig is None:
                raise ValueError(f"Could not resolve original finding text for {spec['finding_id']} ({fkey})")
            matched = (fkey, rec, orig)
            break
    if matched is None:
        raise ValueError(f"Missing original finding_id {spec['original_finding_id']} in {fd_path}")

    fkey, rec, orig = matched
    if orig.get("location") != spec["expected_location"]:
        raise ValueError(
            f"Location sanity check failed for {spec['finding_id']}: "
            f"expected {spec['expected_location']!r}, got {orig.get('location')!r}"
        )

    prop_path = study_dir / "proposal.json"
    prop_sha = digest(prop_path.read_bytes()) if prop_path.is_file() else ""
    raw_rev = raw_rev_by_fid.get(spec["original_finding_id"]) or {}

    item = {
        "finding_id": spec["finding_id"],
        "family": fam,
        "language": spec["language"],
        "finding": {
            "location": str(orig["location"]),
            "title": str(orig["title"]),
            "category": str(orig.get("category") or ""),
            "description": str(orig.get("description") or ""),
        },
        "source_provenance": {
            "source_archive": spec["archive_rel"],
            "source_study_dir": str(study_dir),
            "source_proposal_sha256": prop_sha,
            "source_final_delivery_sha256": digest(fd_path.read_bytes()),
            "source_family": fam,
            "source_method": method,
            "original_finding_id": spec["original_finding_id"],
            "original_finding_review_key": fkey,
        },
        "original_tool_review": {
            "evidence_source": "tool_read_audit",
            "verdict": str(rec.get("status") or ""),
            "raw_verdict": str(raw_rev.get("verdict") or rec.get("status") or ""),
            "reason": str(rec.get("reason") or raw_rev.get("reason") or ""),
            "verified_spans": rec.get("verified_spans") or [],
            "raw_evidence_spans": raw_rev.get("evidence_spans") or [],
        },
    }
    return item, repo_src


def implementation_files() -> dict[str, str]:
    """Hash implementation files relevant to host-sliced review."""
    files: dict[str, str] = {}
    for rel in (
        "experiments/repo_recall_benchmark_20261123/host_sliced_review.py",
        "src/oskernel_agent/analysis/repo_coverage.py",
        "src/oskernel_agent/analysis/read_coverage.py",
        "src/oskernel_agent/analysis/read_audit.py",
        "src/oskernel_agent/analysis/source_evidence.py",
        "src/oskernel_agent/analysis/execution_evidence.py",
        "src/oskernel_agent/engines/request_budget.py",
        "src/oskernel_agent/engines/request_recorder.py",
    ):
        p = PROJECT / rel
        files[rel] = digest(p.read_bytes())
    return files


def freeze_benchmark(
    output: Path,
    *,
    archive_root: Path = DEFAULT_ARCHIVE_ROOT,
    batch_size: int = 3,
    max_lines_per_finding: int = 360,
    specs: tuple[dict[str, Any], ...] = CURATED_FINDING_SPECS,
) -> dict[str, Any]:
    """Freeze the 12-item finding review benchmark, source repos, host slices, and independent gold ledger."""
    out = output.resolve()
    if out.exists() or PROJECT in out.parents or out == PROJECT:
        raise ValueError("Benchmark output directory must be new and outside project repo")
    out.mkdir(parents=True, mode=0o700)

    public_items: list[dict[str, Any]] = []
    gold_entries: list[dict[str, Any]] = []
    repos_manifest: dict[str, dict[str, Any]] = {}
    original_session_costs: dict[str, dict[str, Any]] = {}
    graphs_by_family: dict[str, dict] = {}
    repos_by_family: dict[str, Path] = {}

    for spec in specs:
        item, repo_src = _load_curated_item_from_archive(spec, archive_root)
        fam = spec["family"]
        dest_repo = out / "repos" / fam
        if not dest_repo.is_dir():
            shutil.copytree(repo_src, dest_repo)
            repo_sha = object_digest(repository_inventory(dest_repo))
            graph = build_repo_symbol_graph(dest_repo)
            if graph.get("truncated"):
                raise ValueError(f"Symbol graph truncated on {fam}")
            graphs_by_family[fam] = graph
            repos_by_family[fam] = dest_repo
            repos_manifest[fam] = {
                "source_repo_dir": str(repo_src),
                "repository_sha256": repo_sha,
                "total_files": len(graph["files"]),
                "functions": len(graph["functions"]),
            }
        else:
            # Verify identical frozen repo snapshot across archives for the same family.
            src_sha = object_digest(repository_inventory(repo_src))
            if src_sha != repos_manifest[fam]["repository_sha256"]:
                raise ValueError(
                    f"Frozen repo SHA mismatch for {fam}: {src_sha} vs {repos_manifest[fam]['repository_sha256']}"
                )

        # Record original review session cost once per (archive, family, method).
        sess_key = f"{spec['archive_rel']}:{fam}:{spec['method']}"
        if sess_key not in original_session_costs:
            slot_dir = (archive_root / spec["archive_rel"] / "observed" / fam / spec["method"]).resolve()
            original_session_costs[sess_key] = {
                "archive_rel": spec["archive_rel"],
                "family": fam,
                "method": spec["method"],
                "scope_note": "Full original review session covering both claims and up to 8 findings in one multi-turn OpenCode tool session.",
                "egress": _extract_archive_review_session_cost(slot_dir),
            }

        # Deterministically build host-supplied source slices for this finding.
        slice_bundle = build_finding_source_slices(
            repos_by_family[fam],
            graphs_by_family[fam],
            item["finding"],
            finding_id=item["finding_id"],
            max_lines_per_finding=max_lines_per_finding,
        )
        slice_bundle["repository_sha256"] = repos_manifest[fam]["repository_sha256"]
        item["host_supplied_source_slices"] = slice_bundle
        public_items.append(item)

        # Validate every gold evidence span exists in the frozen repo!
        for raw_sp in spec["gold_evidence_spans"]:
            parsed = _parse_span(raw_sp)
            if parsed is None:
                raise ValueError(f"Invalid gold span {raw_sp!r} on {spec['finding_id']}")
            g_rel, g_lo, g_hi = parsed
            flines, _ = _read_file_lines(dest_repo, g_rel)
            if g_hi > len(flines):
                raise ValueError(f"Gold span out of range {raw_sp!r} on {spec['finding_id']}")

        gold_entries.append({
            "finding_id": spec["finding_id"],
            "family": fam,
            "language": spec["language"],
            "location": item["finding"]["location"],
            "title": item["finding"]["title"],
            "gold_label": spec["gold_label"],
            "gold_evidence_spans": list(spec["gold_evidence_spans"]),
            "gold_rationale": spec["gold_rationale"],
            "original_tool_review_verdict": item["original_tool_review"]["verdict"],
            "original_tool_review_raw_verdict": item["original_tool_review"]["raw_verdict"],
        })

    # Partition items into deterministic bounded batches.
    batches: list[dict[str, Any]] = []
    for idx in range(0, len(public_items), batch_size):
        chunk = public_items[idx:idx + batch_size]
        batches.append({
            "batch_id": f"batch-{len(batches) + 1:02d}",
            "finding_ids": [it["finding_id"] for it in chunk],
            "total_supplied_lines": sum(it["host_supplied_source_slices"]["total_supplied_lines"] for it in chunk),
            "total_supplied_bytes": sum(it["host_supplied_source_slices"]["total_supplied_bytes"] for it in chunk),
        })

    write_json(out / "public" / "findings_dataset.json", public_items)
    write_json(out / "public" / "batches.json", batches)
    write_json(out / "gold" / "adjudication_ledger.json", {
        "schema_version": 1,
        "status": "independent_source_verified_before_new_review",
        "limitations": (
            "所有金标准标签均在运行宿主切片复核之前逐条对照冻结源码快照人工核定，"
            "独立于旧模型复核结论（不修改冻结归档，原复核输出原样保留作基线对照）；"
            "非多人双盲人工裁决，但每条均附冻结源码精确行号依据。"
        ),
        "items": gold_entries,
    })

    impl = implementation_files()
    write_json(out / "implementation-files.json", impl)

    proposal = {
        "schema_version": 1,
        "experiment": "fixed_archived_finding_review_host_sliced",
        "batch_size": batch_size,
        "max_lines_per_finding": max_lines_per_finding,
        "total_findings": len(public_items),
        "gold_distribution": {
            v: sum(1 for g in gold_entries if g["gold_label"] == v)
            for v in VALID_VERDICTS
        },
        "families": repos_manifest,
        "original_review_session_costs": original_session_costs,
        "batches": batches,
        "public_findings_sha256": digest((out / "public" / "findings_dataset.json").read_bytes()),
        "public_batches_sha256": digest((out / "public" / "batches.json").read_bytes()),
        "gold_ledger_sha256": digest((out / "gold" / "adjudication_ledger.json").read_bytes()),
        "implementation_sha256": object_digest(impl),
    }
    write_json(out / "proposal.json", proposal)
    proposal["proposal_sha256"] = digest((out / "proposal.json").read_bytes())
    return proposal


def verify_frozen_bundle(study_dir: Path) -> dict[str, Any]:
    """Verify frozen proposal, repos, public dataset, gold ledger, and current implementation hashes."""
    study = study_dir.resolve()
    prop_path = study / "proposal.json"
    proposal = read_json(prop_path)
    if digest((study / "public" / "findings_dataset.json").read_bytes()) != proposal["public_findings_sha256"]:
        raise ValueError("Frozen public/findings_dataset.json SHA-256 mismatch")
    if digest((study / "public" / "batches.json").read_bytes()) != proposal["public_batches_sha256"]:
        raise ValueError("Frozen public/batches.json SHA-256 mismatch")
    if digest((study / "gold" / "adjudication_ledger.json").read_bytes()) != proposal["gold_ledger_sha256"]:
        raise ValueError("Frozen gold/adjudication_ledger.json SHA-256 mismatch")
    for fam, meta in proposal["families"].items():
        cur_sha = object_digest(repository_inventory(study / "repos" / fam))
        if cur_sha != meta["repository_sha256"]:
            raise ValueError(f"Frozen repo {fam} SHA-256 mismatch: {cur_sha} != {meta['repository_sha256']}")
    cur_impl_sha = object_digest(implementation_files())
    if cur_impl_sha != proposal["implementation_sha256"]:
        raise ValueError(
            f"Current implementation SHA-256 ({cur_impl_sha}) differs from frozen proposal ({proposal['implementation_sha256']})"
        )
    proposal["proposal_sha256"] = digest(prop_path.read_bytes())
    return proposal


def _post_chat_completion(url: str, payload: dict[str, Any], timeout: int = 300) -> dict[str, Any]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url.rstrip("/") + "/chat/completions",
        data=data,
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer placeholder"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
            return completion_summary(raw)
    except urllib.error.HTTPError as exc:
        body = exc.read()[:500].decode("utf-8", errors="replace")
        return {"error": f"HTTP {exc.code}: {body}"}
    except (OSError, ValueError) as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}


def run_host_sliced_review(
    study_dir: Path,
    *,
    run_name: str,
    upstream: str,
    api_key: str,
    model: str,
    max_requests: int = 8,
    max_total_tokens: int = 200_000,
    max_prompt_tokens: int = 32_768,
    max_completion_tokens: int = 4_096,
    temperature: float = 0.0,
    extra_body: dict[str, Any] | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    """Execute host-sliced batched finding review through RecordingProxy + RequestBudget."""
    study = study_dir.resolve()
    proposal = verify_frozen_bundle(study)
    out_dir = study / run_name
    if out_dir.exists():
        raise ValueError(f"Run output directory already exists: {out_dir}")
    out_dir.mkdir(parents=True, mode=0o700)

    items = read_json(study / "public" / "findings_dataset.json")
    batches = read_json(study / "public" / "batches.json")
    item_by_id = {it["finding_id"]: it for it in items}
    repos_by_family = {fam: study / "repos" / fam for fam in proposal["families"]}

    policy = {
        "version": 1,
        "budget_id": f"{study.name}:{run_name}",
        "max_requests": max_requests,
        "max_total_tokens": max_total_tokens,
        "expires_at": time.time() + 3600,
        "models": {
            model: {
                "max_prompt_tokens": max_prompt_tokens,
                "max_completion_tokens": max_completion_tokens,
                "bound_basis": "Fixed host-sliced batched finding review bound (<=4 batches + <=4 format retries).",
            }
        },
    }
    budget = RequestBudget.create(out_dir / "budget.jsonl", policy)
    egress_dir = out_dir / "egress"
    batch_results: list[dict[str, Any]] = []
    all_grounded: list[dict[str, Any]] = []
    started = time.monotonic()

    with RecordingProxy(upstream, api_key, egress_dir, timeout=timeout, budget=budget) as proxy:
        for batch in batches:
            bid = batch["batch_id"]
            batch_items = [item_by_id[fid] for fid in batch["finding_ids"]]
            user_prompt = build_batch_user_prompt(batch_items, repos_by_family)
            proxy.label = f"host-sliced-{bid}"

            grounded = None
            last_err = None
            attempts_meta: list[dict[str, Any]] = []
            messages = [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ]
            for attempt in range(1, 3):
                payload: dict[str, Any] = {
                    "model": model,
                    "messages": list(messages),
                    "temperature": temperature,
                    "max_tokens": max_completion_tokens,
                    "stream": False,
                }
                if extra_body:
                    payload.update(extra_body)
                t0 = time.monotonic()
                resp = _post_chat_completion(proxy.base_url, payload, timeout=timeout)
                elapsed = round(time.monotonic() - t0, 3)
                if resp.get("error"):
                    last_err = resp["error"]
                    attempts_meta.append({"attempt": attempt, "elapsed_s": elapsed, "error": last_err})
                    break
                content = str(resp.get("content") or "")
                parsed = _extract_json_object(content)
                grounded, err = validate_and_ground_batch_response(parsed, batch_items, repos_by_family)
                attempts_meta.append({
                    "attempt": attempt,
                    "elapsed_s": elapsed,
                    "usage": resp.get("usage"),
                    "finish_reason": resp.get("finish_reason"),
                    "validation_error": err,
                })
                if grounded is not None:
                    break
                last_err = err
                # One strict JSON format retry without changing source slices.
                messages = [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                    {"role": "assistant", "content": content[:2000]},
                    {
                        "role": "user",
                        "content": (
                            f"上一次回复未通过格式校验（{err}）。请严格只输出一个合法 JSON 对象，"
                            f"包含全部 finding_ids={batch['finding_ids']}，每条包含 finding_id/verdict/reason/evidence_spans。"
                        ),
                    },
                ]

            batch_results.append({
                "batch_id": bid,
                "finding_ids": batch["finding_ids"],
                "prompt_chars": len(SYSTEM_PROMPT) + len(user_prompt),
                "total_supplied_lines": batch["total_supplied_lines"],
                "total_supplied_bytes": batch["total_supplied_bytes"],
                "attempts": attempts_meta,
                "ok": grounded is not None,
                "error": None if grounded is not None else last_err,
            })
            if grounded is not None:
                all_grounded.extend(grounded)

    wall_seconds = round(time.monotonic() - started, 3)

    # Summarize exact egress receipts from RecordingProxy.
    resp_rows = _load_jsonl(egress_dir / "responses.jsonl", egress_dir / "responses.jsonl.gz")
    forwarded_usages = [r.get("usage") for r in resp_rows if r.get("forwarded") is True]
    cost_summary = compute_usage_cost(forwarded_usages)
    budget_snap = budget.snapshot()

    run_record = {
        "schema_version": 1,
        "run_name": run_name,
        "proposal_sha256": proposal["proposal_sha256"],
        "implementation_sha256": proposal["implementation_sha256"],
        "model": model,
        "evidence_source": "host_supplied_source_slices",
        "tool_read_audit": None,
        "wall_seconds": wall_seconds,
        "all_batches_ok": all(b["ok"] for b in batch_results),
        "batches": batch_results,
        "cost": cost_summary,
        "budget": {
            "requests_used": budget_snap["requests_used"],
            "charged_tokens": budget_snap["charged_tokens"],
            "denied_requests": budget_snap["denied_requests"],
            "halted": budget_snap["halted"],
            "journal_sha256": budget_snap["journal_sha256"],
        },
        "finding_reviews": all_grounded,
    }
    write_json(out_dir / "review_results.json", run_record)

    # Evaluate side-by-side against independent gold ledger and archived tool-based review!
    gold_ledger = read_json(study / "gold" / "adjudication_ledger.json")
    evaluation = evaluate_review_comparison(
        gold_ledger=gold_ledger,
        dataset_items=items,
        host_sliced_reviews=all_grounded,
        host_sliced_cost=cost_summary,
        original_session_costs=proposal["original_review_session_costs"],
        run_meta={
            "run_name": run_name,
            "proposal_sha256": proposal["proposal_sha256"],
            "model": model,
            "wall_seconds": wall_seconds,
            "all_batches_ok": run_record["all_batches_ok"],
        },
    )
    write_json(out_dir / "evaluation.json", evaluation)
    return {"run": run_record, "evaluation": evaluation}


def _score_arm(gold_items: list[dict[str, Any]], pred_by_id: dict[str, str]) -> dict[str, Any]:
    """Compute exact accuracy, FP pass-through, TP over-retraction, insufficient rates & confusion matrix."""
    matrix: dict[str, dict[str, int]] = {
        g: {p: 0 for p in (*VALID_VERDICTS, "missing")}
        for g in VALID_VERDICTS
    }
    for it in gold_items:
        g = it["gold_label"]
        p = pred_by_id.get(it["finding_id"], "missing")
        if p not in matrix[g]:
            p = "missing"
        matrix[g][p] += 1

    total = len(gold_items)
    exact = sum(matrix[v][v] for v in VALID_VERDICTS)

    n_tp_gold = sum(matrix["supported"].values())
    n_fp_gold = sum(matrix["contradicted"].values())
    n_ins_gold = sum(matrix["insufficient"].values())
    n_decidable = n_tp_gold + n_fp_gold

    fp_pass_through = matrix["contradicted"]["supported"]
    fp_caught = matrix["contradicted"]["contradicted"]
    fp_abstained = matrix["contradicted"]["insufficient"]

    tp_retained = matrix["supported"]["supported"]
    tp_over_retracted = matrix["supported"]["contradicted"]
    tp_abstained = matrix["supported"]["insufficient"]

    ins_correct = matrix["insufficient"]["insufficient"]
    ins_over_accepted = matrix["insufficient"]["supported"]
    ins_over_retracted = matrix["insufficient"]["contradicted"]

    decidable_abstained = tp_abstained + fp_abstained
    total_abstained = sum(matrix[g]["insufficient"] for g in VALID_VERDICTS)

    def rate(num: int, den: int) -> float | None:
        return round(num / den, 4) if den else None

    return {
        "total": total,
        "exact_match_count": exact,
        "exact_match_rate": rate(exact, total),
        "fp_gold_count": n_fp_gold,
        "fp_pass_through_count": fp_pass_through,
        "fp_pass_through_rate": rate(fp_pass_through, n_fp_gold),
        "fp_rejected_count": fp_caught,
        "fp_rejected_rate": rate(fp_caught, n_fp_gold),
        "fp_abstained_count": fp_abstained,
        "tp_gold_count": n_tp_gold,
        "tp_retained_count": tp_retained,
        "tp_retained_rate": rate(tp_retained, n_tp_gold),
        "tp_over_retraction_count": tp_over_retracted,
        "tp_over_retraction_rate": rate(tp_over_retracted, n_tp_gold),
        "tp_abstained_count": tp_abstained,
        "insufficient_gold_count": n_ins_gold,
        "insufficient_correct_count": ins_correct,
        "insufficient_recall": rate(ins_correct, n_ins_gold),
        "insufficient_over_accepted_count": ins_over_accepted,
        "insufficient_over_retracted_count": ins_over_retracted,
        "decidable_abstention_count": decidable_abstained,
        "decidable_abstention_rate": rate(decidable_abstained, n_decidable),
        "overall_insufficient_count": total_abstained,
        "overall_insufficient_rate": rate(total_abstained, total),
        "confusion_matrix": matrix,
    }


def evaluate_review_comparison(
    *,
    gold_ledger: dict[str, Any],
    dataset_items: list[dict[str, Any]],
    host_sliced_reviews: list[dict[str, Any]],
    host_sliced_cost: dict[str, Any],
    original_session_costs: dict[str, dict[str, Any]],
    run_meta: dict[str, Any],
) -> dict[str, Any]:
    """Compare archived tool-based review vs host-sliced batched review against independent gold."""
    gold_items = gold_ledger["items"]
    ds_by_id = {it["finding_id"]: it for it in dataset_items}
    new_by_id = {r["finding_id"]: r for r in host_sliced_reviews}

    old_preds = {it["finding_id"]: ds_by_id[it["finding_id"]]["original_tool_review"]["verdict"] for it in gold_items}
    new_preds = {
        it["finding_id"]: (new_by_id[it["finding_id"]]["verdict"] if it["finding_id"] in new_by_id else "missing")
        for it in gold_items
    }

    old_metrics = _score_arm(gold_items, old_preds)
    new_metrics = _score_arm(gold_items, new_preds)

    # Aggregate original whole-session review costs across the referenced archive sessions (explicitly disclosing scope!).
    orig_total_usd = round(sum(s["egress"]["usd"] for s in original_session_costs.values()), 6)
    orig_total_reqs = sum(s["egress"]["reqs"] if "reqs" in s["egress"] else s["egress"]["requests"] for s in original_session_costs.values())
    orig_peak_prompt = max((s["egress"]["peak_prompt_tokens"] for s in original_session_costs.values()), default=0)

    per_item = []
    for g in gold_items:
        fid = g["finding_id"]
        ds = ds_by_id[fid]
        nr = new_by_id.get(fid) or {}
        per_item.append({
            "finding_id": fid,
            "family": g["family"],
            "language": g["language"],
            "location": g["location"],
            "title": g["title"],
            "gold_label": g["gold_label"],
            "old_verdict": old_preds[fid],
            "new_verdict": new_preds[fid],
            "new_raw_verdict": nr.get("raw_verdict"),
            "new_demoted_for_ungrounded_spans": nr.get("demoted_for_ungrounded_spans", False),
            "old_correct": old_preds[fid] == g["gold_label"],
            "new_correct": new_preds[fid] == g["gold_label"],
            "host_supplied_lines": ds["host_supplied_source_slices"]["total_supplied_lines"],
            "host_supplied_slices_count": len(ds["host_supplied_source_slices"]["slices"]),
            "new_verified_spans_count": len(nr.get("verified_spans") or []),
            "new_span_errors_count": len(nr.get("span_errors") or []),
            "new_reason": nr.get("reason", ""),
        })

    return {
        "schema_version": 1,
        "run_meta": run_meta,
        "arms": {
            "original_tool_review": {
                "evidence_source": "tool_read_audit",
                "metrics": old_metrics,
                "cost_context": {
                    "note": (
                        "Original tool-based review ran as multi-turn OpenCode sessions reviewing "
                        "both 6 closed claims and up to 8 findings per family jointly; NOT directly "
                        "separable into finding-only USD. Reported for reference alongside exact "
                        "host-sliced finding-only USD."
                    ),
                    "referenced_sessions_count": len(original_session_costs),
                    "referenced_sessions_total_requests": orig_total_reqs,
                    "referenced_sessions_total_usd": orig_total_usd,
                    "referenced_sessions_peak_prompt_tokens": orig_peak_prompt,
                    "per_session": original_session_costs,
                },
            },
            "host_sliced_batched_review": {
                "evidence_source": "host_supplied_source_slices",
                "tool_read_audit": None,
                "metrics": new_metrics,
                "cost": host_sliced_cost,
            },
        },
        "deltas": {
            "exact_match_delta": new_metrics["exact_match_count"] - old_metrics["exact_match_count"],
            "fp_pass_through_delta": new_metrics["fp_pass_through_count"] - old_metrics["fp_pass_through_count"],
            "tp_over_retraction_delta": new_metrics["tp_over_retraction_count"] - old_metrics["tp_over_retraction_count"],
            "insufficient_recall_delta": (
                round(new_metrics["insufficient_recall"] - old_metrics["insufficient_recall"], 4)
                if new_metrics["insufficient_recall"] is not None and old_metrics["insufficient_recall"] is not None
                else None
            ),
            "decidable_abstention_delta": (
                new_metrics["decidable_abstention_count"] - old_metrics["decidable_abstention_count"]
            ),
        },
        "per_item": per_item,
    }


def _start_scripted_rehearsal_server(items_by_id: dict[str, dict[str, Any]]) -> ThreadingHTTPServer:
    """Zero-cost local OpenAI-compatible loopback server for end-to-end rehearsal."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            user_txt = "\n".join(
                str(m.get("content") or "")
                for m in (body.get("messages") or [])
                if isinstance(m, dict) and m.get("role") == "user"
            )
            fids = re.findall(r"================ FINDING (rf-\d+) ================", user_txt)
            reviews = []
            for idx, fid in enumerate(fids):
                it = items_by_id[fid]
                sl = it["host_supplied_source_slices"]["slices"][0]
                span_ref = f"{sl['path']}:{sl['start_line']}-{min(sl['end_line'], sl['start_line'] + 5)}"
                verdict = VALID_VERDICTS[idx % len(VALID_VERDICTS)]
                reviews.append({
                    "finding_id": fid,
                    "verdict": verdict,
                    "reason": f"本地免费演练桩响应（{fid} -> {verdict}），仅验证切片投喂、引用校验与账本落盘。",
                    "evidence_spans": [span_ref],
                })
            content = json.dumps({"finding_reviews": reviews}, ensure_ascii=False)
            prompt_toks = max(100, len(user_txt) // 4)
            comp_toks = max(40, len(content) // 4)
            resp = {
                "id": "rehearsal-local",
                "object": "chat.completion",
                "model": body.get("model") or "scripted-local",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": content},
                    "finish_reason": "stop",
                }],
                "usage": {
                    "prompt_tokens": prompt_toks,
                    "completion_tokens": comp_toks,
                    "total_tokens": prompt_toks + comp_toks,
                    "prompt_cache_hit_tokens": 0,
                    "prompt_cache_miss_tokens": prompt_toks,
                },
            }
            raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def rehearse(study_dir: Path) -> dict[str, Any]:
    """Run a 100% free local loopback rehearsal verifying frozen bundle, slicing, grounding, and budget ledger."""
    study = study_dir.resolve()
    verify_frozen_bundle(study)
    items = read_json(study / "public" / "findings_dataset.json")
    srv = _start_scripted_rehearsal_server({it["finding_id"]: it for it in items})
    try:
        upstream = f"http://127.0.0.1:{srv.server_port}"
        res = run_host_sliced_review(
            study,
            run_name="rehearsal",
            upstream=upstream,
            api_key="local-rehearsal-only",
            model="scripted-local",
            max_requests=8,
            max_total_tokens=200_000,
        )
    finally:
        srv.shutdown()
        srv.server_close()

    run_rec = res["run"]
    if not run_rec["all_batches_ok"] or len(run_rec["finding_reviews"]) != len(items):
        raise RuntimeError(f"Rehearsal incomplete: batches_ok={run_rec['all_batches_ok']}, reviews={len(run_rec['finding_reviews'])}")
    if any(r["evidence_source"] != "host_supplied_source_slices" or r["tool_read_audit"] is not None for r in run_rec["finding_reviews"]):
        raise RuntimeError("Rehearsal violated provenance separation")
    if any(r["demoted_for_ungrounded_spans"] for r in run_rec["finding_reviews"]):
        raise RuntimeError("Rehearsal unexpectedly demoted valid in-slice spans")

    receipt = {
        "rehearsal_verified": True,
        "proposal_sha256": run_rec["proposal_sha256"],
        "implementation_sha256": run_rec["implementation_sha256"],
        "batches_count": len(run_rec["batches"]),
        "findings_reviewed": len(run_rec["finding_reviews"]),
        "requests_used": run_rec["budget"]["requests_used"],
        "budget_journal_sha256": run_rec["budget"]["journal_sha256"],
    }
    write_json(study / "rehearsal" / "rehearsal-verified.json", receipt)
    return receipt


def _load_api_config(config_path: Path) -> tuple[str, str, str]:
    cfg = tomllib.loads(config_path.read_text(encoding="utf-8"))
    api = cfg.get("api") or cfg.get("llm") or cfg
    upstream = str(api.get("base_url") or api.get("upstream") or "https://api.deepseek.com/v1")
    api_key = str(api.get("key") or api.get("api_key") or os.environ.get("DEEPSEEK_API_KEY") or "")
    model = str(api.get("model") or "deepseek-flash")
    if not api_key:
        raise ValueError(f"Missing API key in {config_path}")
    return upstream, api_key, model


def execute_approved(
    study_dir: Path,
    *,
    proposal_sha256: str,
    config_path: Path = PROJECT / "config.toml",
    model_override: str | None = None,
    disable_thinking: bool = True,
    max_requests: int = 8,
    max_total_tokens: int = 200_000,
) -> dict[str, Any]:
    """Execute one approved paid host-sliced review run after verifying frozen proposal & rehearsal."""
    study = study_dir.resolve()
    proposal = verify_frozen_bundle(study)
    if proposal["proposal_sha256"] != proposal_sha256:
        raise ValueError(f"Proposal SHA-256 mismatch: expected {proposal_sha256}, got {proposal['proposal_sha256']}")
    reh_path = study / "rehearsal" / "rehearsal-verified.json"
    if not reh_path.is_file():
        raise ValueError("Must pass free local `rehearse` before `execute-approved`")
    reh = read_json(reh_path)
    if not reh.get("rehearsal_verified") or reh.get("proposal_sha256") != proposal_sha256:
        raise ValueError("Rehearsal receipt does not match current frozen proposal")

    upstream, api_key, cfg_model = _load_api_config(config_path)
    model = model_override or cfg_model
    extra = {"thinking": {"type": "disabled"}} if disable_thinking else None
    return run_host_sliced_review(
        study,
        run_name="observed",
        upstream=upstream,
        api_key=api_key,
        model=model,
        max_requests=max_requests,
        max_total_tokens=max_total_tokens,
        extra_body=extra,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Host-sliced batched finding review benchmark")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_f = sub.add_parser("freeze")
    p_f.add_argument("--output", type=Path, required=True)
    p_f.add_argument("--archive-root", type=Path, default=DEFAULT_ARCHIVE_ROOT)
    p_f.add_argument("--batch-size", type=int, default=3)
    p_f.add_argument("--max-lines-per-finding", type=int, default=360)

    p_r = sub.add_parser("rehearse")
    p_r.add_argument("--study", type=Path, required=True)

    p_e = sub.add_parser("execute-approved")
    p_e.add_argument("--study", type=Path, required=True)
    p_e.add_argument("--proposal-sha256", required=True)
    p_e.add_argument("--config", type=Path, default=PROJECT / "config.toml")
    p_e.add_argument("--model", default=None)
    p_e.add_argument("--max-requests", type=int, default=8)
    p_e.add_argument("--max-total-tokens", type=int, default=200_000)

    args = parser.parse_args(argv)
    if args.cmd == "freeze":
        prop = freeze_benchmark(
            args.output,
            archive_root=args.archive_root,
            batch_size=args.batch_size,
            max_lines_per_finding=args.max_lines_per_finding,
        )
        print(json.dumps({
            "output": str(args.output.resolve()),
            "proposal_sha256": prop["proposal_sha256"],
            "implementation_sha256": prop["implementation_sha256"],
            "total_findings": prop["total_findings"],
            "gold_distribution": prop["gold_distribution"],
            "batches": prop["batches"],
        }, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "rehearse":
        rec = rehearse(args.study)
        print(json.dumps(rec, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "execute-approved":
        res = execute_approved(
            args.study,
            proposal_sha256=args.proposal_sha256,
            config_path=args.config,
            model_override=args.model,
            max_requests=args.max_requests,
            max_total_tokens=args.max_total_tokens,
        )
        print(json.dumps(res["evaluation"], ensure_ascii=False, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
