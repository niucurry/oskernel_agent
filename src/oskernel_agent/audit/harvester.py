"""Stage-1 Coverage-Complete Candidate Harvester (Recall-First Doubt-Store & Direct Baseline).

Operates over deterministic 100%-coverage shards produced by `sharding.py`, routing all
LLM calls through `RecordingProxy` + `RequestBudget` with exact token & USD accounting.

Supports two controlled modes on the EXACT SAME deterministic shard inputs:
  - `recall_first_doubt_store` (Stage 1 of our proposed two-stage system):
      Instructs the model NOT to prematurely self-censor uncertain candidates ("有疑问的就先存起来");
      records every plausible S1 defect and M1 merit with `harvester_confidence` (`confident`|`uncertain`)
      and an objective `doubt_note` for Stage-2 cross-file adjudication.
  - `direct_single_stage` (Baseline):
      Taxonomy-aware single-stage direct reporting on the exact same coverage shards & guides,
      requiring the model to filter and emit final S1 & M1 decisions in one pass without
      doubt-store buffering or Stage-2 self-consistent adjudication.
"""
from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
from contextlib import nullcontext
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from oskernel_agent.analysis.execution_evidence import parse_json
from oskernel_agent.engines.request_budget import RequestBudget
from oskernel_agent.engines.request_recorder import RecordingProxy, completion_summary

from .guides_loader import load_guides, render_guides_for_prompt
from .schema import (
    VALID_HARVESTER_CONFIDENCE,
    normalize_taxonomy,
    parse_span,
    resolve_enclosing_symbol,
)
from .sharding import render_shard_for_prompt

PRICING_USD_PER_M = {
    "cache_hit": 0.006,
    "cache_miss": 0.30,
    "completion": 1.20,
}


def compute_usage_cost(usages: list[dict[str, Any] | None]) -> dict[str, Any]:
    """Exact token sums, peak prompt, and DeepSeek USD from provider usage dicts."""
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


def post_chat_completion(
    url: str,
    payload: dict[str, Any],
    *,
    timeout: int = 240,
    max_transient_retries: int = 6,
    label: str | None = None,
) -> dict[str, Any]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    last_err = ""
    hdrs = {"Content-Type": "application/json", "Authorization": "Bearer placeholder"}
    if label:
        hdrs["X-Request-Label"] = label
    for retry in range(max_transient_retries + 1):
        req = urllib.request.Request(
            url.rstrip("/") + "/chat/completions",
            data=data,
            method="POST",
            headers=hdrs,
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
                return completion_summary(raw)
        except urllib.error.HTTPError as exc:
            body = exc.read()[:500].decode("utf-8", errors="replace")
            last_err = f"HTTP {exc.code}: {body}"
            if exc.code in {429, 500, 502, 503, 504} and retry < max_transient_retries:
                time.sleep(1.2 * (2 ** retry))
                continue
            return {"error": last_err}
        except (OSError, ValueError) as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            if isinstance(exc, OSError) and retry < max_transient_retries:
                time.sleep(1.2 * (2 ** retry))
                continue
            return {"error": last_err}
    return {"error": last_err}


def is_local_request_budget_denial(err_msg: str) -> bool:
    """Return True iff `err_msg` came from a local proxy / RequestBudget refusal (never an upstream provider billing error)."""
    low = str(err_msg or "").lower()
    return (
        ("request budget unavailable or exhausted" in low)
        or ("local_request_budget_refused" in low)
        or ("local_proxy_budget_exceeded" in low)
        or ("cell_max_requests_reached" in low)
        or ("cell_rmb_cap_reached" in low)
        or ("phase_rmb_cap_reached" in low)
        or ("global_rmb_cap_reached" in low)
    )


def is_provider_billing_402(err_msg: str) -> bool:
    """Return True iff `err_msg` reflects an upstream provider HTTP 402 billing failure."""
    s = str(err_msg or "")
    if is_local_request_budget_denial(s):
        return False
    return ("HTTP 402" in s) or ("insufficient_balance" in s.lower())


def _is_retryable_transport_error(err_msg: str) -> bool:
    s = str(err_msg or "")
    for code in ("HTTP 429", "HTTP 500", "HTTP 502", "HTTP 503", "HTTP 504"):
        if code in s:
            return True
    for exc_name in ("URLError:", "TimeoutError:", "ConnectionResetError:", "RemoteDisconnected:", "OSError:"):
        if exc_name in s:
            return True
    return False


def dispatch_budgeted_chat_completion(
    url: str,
    payload: dict[str, Any],
    *,
    timeout: int = 240,
    max_transient_retries: int = 2,
    label: str | None = None,
    dollar_budget: Any | None = None,
    budget_tag: str = "",
    state_lock: threading.Lock | None = None,
    abort_state: dict[str, Any] | None = None,
    usages: list[dict[str, Any] | None] | None = None,
    max_completion_tokens: int | None = None,
) -> dict[str, Any]:
    """Execute a chat completion with strict 1-to-1 per-physical-attempt budget reservation & settlement.

    Every physical HTTP attempt through `RecordingProxy` checks shared abort flags under
    `state_lock`, reserves `dollar_budget` independently, settles missing/failed usage as
    retained ambiguous liability (never silently `$0.00`), and cleanly separates local
    `RequestBudget` denials from upstream provider HTTP 402 billing failures.
    """
    lock_ctx = state_lock if state_lock is not None else nullcontext()
    max_out = int(
        max_completion_tokens
        or payload.get("max_tokens")
        or payload.get("max_completion_tokens")
        or 1024
    )
    pchars = sum(len(str(m.get("content") or "")) for m in (payload.get("messages") or []))
    attempts_made = 0

    def _aborted() -> bool:
        if abort_state is None:
            return False
        return bool(
            abort_state.get("aborted_on_billing_error")
            or abort_state.get("aborted_on_dollar_cap")
            or abort_state.get("aborted_on_request_budget")
        )

    last_comp: dict[str, Any] = {"error": "not_attempted"}
    for retry in range(max(0, int(max_transient_retries)) + 1):
        with lock_ctx:
            if _aborted():
                return {
                    "error": "aborted_before_dispatch",
                    "aborted_skip": True,
                    "physical_attempts": attempts_made,
                }
            if dollar_budget is not None:
                reserved_wc = dollar_budget.reserve(pchars, max_out, tag=f"{budget_tag}-t{retry + 1}")
                if reserved_wc is None:
                    reason = dollar_budget.stop_reason or "dollar_cap_reached"
                    if abort_state is not None:
                        abort_state["aborted_on_dollar_cap"] = True
                        abort_state["dollar_cap_stop_reason"] = reason
                    return {
                        "error": reason,
                        "dollar_cap_refused": True,
                        "physical_attempts": attempts_made,
                    }
            else:
                reserved_wc = None

        comp = post_chat_completion(url, payload, timeout=timeout, max_transient_retries=0, label=label)
        attempts_made += 1
        last_comp = dict(comp)
        last_comp["physical_attempts"] = attempts_made

        should_retry = False
        with lock_ctx:
            err = comp.get("error")
            if err:
                err_s = str(err)
                if is_local_request_budget_denial(err_s):
                    if dollar_budget is not None and reserved_wc is not None:
                        dollar_budget.settle(reserved_wc, actual_usd=0.0, tag=f"{budget_tag}-t{retry + 1}-local-budget")
                    if abort_state is not None:
                        abort_state["aborted_on_request_budget"] = True
                        abort_state["request_budget_stop_reason"] = err_s
                    last_comp["local_request_budget_refused"] = True
                    return last_comp
                if is_provider_billing_402(err_s):
                    if usages is not None:
                        usages.append(comp.get("usage"))
                    if dollar_budget is not None and reserved_wc is not None:
                        dollar_budget.settle(reserved_wc, actual_usd=0.0, tag=f"{budget_tag}-t{retry + 1}-402")
                    if abort_state is not None:
                        abort_state["aborted_on_billing_error"] = True
                    last_comp["provider_billing_402"] = True
                    return last_comp
                # Forwarded attempt failed with transient or non-retryable error:
                # record usage slot and retain ambiguous liability in dollar_budget!
                if usages is not None and "ConnectionRefusedError" not in err_s:
                    usages.append(comp.get("usage"))
                if dollar_budget is not None and reserved_wc is not None:
                    settle_val = 0.0 if "ConnectionRefusedError" in err_s else None
                    dollar_budget.settle(reserved_wc, actual_usd=settle_val, tag=f"{budget_tag}-t{retry + 1}-err")
                if retry < max_transient_retries and _is_retryable_transport_error(err_s) and not _aborted():
                    should_retry = True
                else:
                    return last_comp
            else:
                u = comp.get("usage")
                has_known = isinstance(u, dict) and u.get("prompt_tokens") is not None
                if usages is not None:
                    usages.append(u)
                if dollar_budget is not None and reserved_wc is not None:
                    actual_u = compute_usage_cost([u])["usd"] if has_known else None
                    dollar_budget.settle(
                        reserved_wc,
                        actual_usd=actual_u,
                        usage=(u if has_known else None),
                        tag=f"{budget_tag}-t{retry + 1}",
                    )
                return last_comp
        if should_retry:
            time.sleep(min(4.0, 0.35 * (2 ** retry)))
    return last_comp


def reconcile_egress_ledger(
    stage_dir: Path,
    recorded_usages_count: int,
    budget: RequestBudget | None = None,
) -> dict[str, Any]:
    """Reconcile physical proxy response records against recorded usages and RequestBudget ledger.

    Enforces ID-level bijection between forwarded proxy receipts and RequestBudget
    reservations, rejecting duplicate receipts, missing receipts, pending settlements,
    settlement errors, malformed receipt lines, and halted/bound-violation journals.
    """
    resp_path = stage_dir / "egress" / "responses.jsonl"
    resp_exists = resp_path.exists()
    total_records = 0
    malformed_lines = 0
    settlement_error_records = 0
    forwarded_attempts = 0
    local_refusals = 0
    local_refusal_reasons: list[str] = []
    forwarded_receipt_ids: list[str] = []
    missing_receipt_id_count = 0
    seq_ids: list[Any] = []

    if resp_exists:
        for raw_line in resp_path.read_text(encoding="utf-8").splitlines():
            if not raw_line.strip():
                continue
            try:
                rec = json.loads(raw_line)
            except ValueError:
                malformed_lines += 1
                continue
            if not isinstance(rec, dict):
                malformed_lines += 1
                continue
            total_records += 1
            if "seq" in rec:
                seq_ids.append(rec["seq"])
            if rec.get("budget_settlement_error"):
                settlement_error_records += 1
            if rec.get("forwarded") is False:
                local_refusals += 1
                if rec.get("budget_reason"):
                    local_refusal_reasons.append(str(rec["budget_reason"]))
            else:
                forwarded_attempts += 1
                rid = rec.get("budget_request_id")
                if isinstance(rid, str) and rid.strip():
                    forwarded_receipt_ids.append(rid.strip())
                else:
                    missing_receipt_id_count += 1

    budget_snap = budget.snapshot() if budget is not None else None
    budget_res_used = int(budget_snap["requests_used"]) if budget_snap is not None else None
    budget_denied = int(budget_snap["denied_requests"]) if budget_snap is not None else None
    budget_halted = bool(budget_snap["halted"]) if budget_snap is not None else False
    duplicate_receipt_ids = len(forwarded_receipt_ids) - len(set(forwarded_receipt_ids))

    pending_reservations = 0
    bound_violation_reservations = 0
    receipt_id_set_matches: bool | None = None
    if budget_snap is not None:
        reservations_map = budget_snap.get("reservations") or {}
        if isinstance(reservations_map, dict):
            pending_reservations = sum(
                1 for r in reservations_map.values() if isinstance(r, dict) and r.get("state") == "pending"
            )
            bound_violation_reservations = sum(
                1 for r in reservations_map.values() if isinstance(r, dict) and r.get("state") == "bound_violation"
            )
            receipt_id_set_matches = set(forwarded_receipt_ids) == set(reservations_map.keys())
        else:
            receipt_id_set_matches = False

        reconciled = (
            malformed_lines == 0
            and settlement_error_records == 0
            and forwarded_attempts == int(recorded_usages_count)
            and budget_res_used == forwarded_attempts
            and missing_receipt_id_count == 0
            and duplicate_receipt_ids == 0
            and receipt_id_set_matches is True
            and pending_reservations == 0
            and bound_violation_reservations == 0
            and (not budget_halted)
            and ((total_records > 0) or (forwarded_attempts == 0 and int(budget_denied or 0) == 0))
        )
    else:
        seq_unique = (len(seq_ids) == len(set(seq_ids))) and (not seq_ids or len(seq_ids) == total_records)
        reconciled = (
            malformed_lines == 0
            and settlement_error_records == 0
            and forwarded_attempts == int(recorded_usages_count)
            and (int(recorded_usages_count) == 0 or resp_exists)
            and seq_unique
        )

    return {
        "proxy_total_records": total_records,
        "malformed_lines": malformed_lines,
        "settlement_error_records": settlement_error_records,
        "proxy_forwarded_attempts": forwarded_attempts,
        "proxy_local_refusals": local_refusals,
        "local_refusal_reasons": sorted(set(local_refusal_reasons)),
        "recorded_usages_count": int(recorded_usages_count),
        "budget_reservations_used": budget_res_used,
        "budget_denied_requests": budget_denied,
        "budget_halted": budget_halted,
        "duplicate_receipt_ids": duplicate_receipt_ids,
        "missing_receipt_id_count": missing_receipt_id_count,
        "pending_reservations": pending_reservations,
        "bound_violation_reservations": bound_violation_reservations,
        "receipt_id_set_matches": receipt_id_set_matches,
        "ledger_reconciled": reconciled,
    }


def extract_json_object(text: str) -> dict[str, Any] | None:
    raw = str(text or "").strip()
    if not raw:
        return None
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", raw, re.S)
    candidate = m.group(1) if m else raw
    try:
        obj = parse_json(candidate)
        return obj if isinstance(obj, dict) else None
    except Exception:  # noqa: BLE001
        pass
    lo = candidate.find("{")
    hi = candidate.rfind("}")
    if lo >= 0 and hi > lo:
        try:
            obj = parse_json(candidate[lo:hi + 1])
            return obj if isinstance(obj, dict) else None
        except Exception:  # noqa: BLE001
            return None
    return None


def extract_stage1_payload(text: str) -> dict[str, Any] | None:
    """Parse Stage-1 JSON object, also tolerating a bare empty JSON array `[]`."""
    obj = extract_json_object(text)
    if obj is not None:
        return obj
    raw = str(text or "").strip()
    if not raw:
        return None
    m = re.search(r"```(?:json)?\s*(\[.*\])\s*```", raw, re.S)
    cand = m.group(1).strip() if m else raw
    try:
        arr = parse_json(cand)
        if isinstance(arr, list) and len(arr) == 0:
            return {"candidates": []}
    except Exception:  # noqa: BLE001
        return None
    return None


def build_stage1_system_prompt(
    *,
    mode: str = "recall_first_doubt_store",
    include_guides: bool = True,
    include_s2s3: bool = False,
    guides: dict[str, dict[str, Any]] | None = None,
) -> str:
    """Build Stage-1 system prompt with pinned Sashiko-style markdown guides."""
    guide_block = ""
    if include_guides:
        guide_block = "\n\n【领域评审标准与基线知识（已冻结版本）】\n" + render_guides_for_prompt(
            include_taxonomy=True,
            include_baseline=True,
            include_false_positive=(mode == "direct_single_stage"),
            guides=guides,
        )

    scope_line = (
        (
            "核心主检目标：全面覆盖仓库级真实缺陷（`S1` 重大功能实现缺口/空桩/硬编码/契约背离，`S2` 安全与崩溃漏洞，`S3` 跨层逻辑/状态机/生命周期泄漏缺陷）与超越基线优点（`M1`）。"
        )
        if include_s2s3 else
        "核心主检目标：`S1`（重大功能缺陷与评测捷径：S1-A/B/C/D）与 `M1`（超越基线的工程优点：M1-A/B/C/D）；**请勿**将零碎边界小错或普通防御性空判建议报为 S1。"
    )

    if mode == "recall_first_doubt_store":
        if include_s2s3:
            policy = (
                "你是操作系统内核仓库级源码审计的**第一阶段（高查全多视角候选采集器，Multi-View Recall-First Harvester）**。\n"
                "你的目标是把当前审计单元（含纵向契约链、同级实现对比矩阵、生命周期获取/释放对偶及覆盖残差）中所有具有真实源码迹象的 `S1`/`S2`/`S3` 仓库级缺陷与突出的 `M1` 优点完整入池，交由后续独立的第二阶段跨文件切片多票复核裁决。\n"
                + scope_line + "\n"
                "【仓库级多视角采集准则（精准存疑 + 严防输出截断）】\n"
                "1. **三类核心缺陷并重核查**：\n"
                "   - `S1`（重大功能与契约缺口）：面向测试硬编码/路径特判（S1-A）、伪实现/空桩/哑句柄/忽略关键标志或参数（S1-B）、严重算法或协议语义退化（S1-C）、对外语义或注释与实际实现背离（S1-D）；\n"
                "   - `S2`（安全与内核崩溃漏洞）：缺失特权/权限位清理检查（如 `chroot`/suid/sgid 等）、未受控用户态长度分配或越界写、持自旋锁/关中断锁期间调用经底层实现核实确实可能休眠或触发阻塞缺页的原语、用户态可达的 `todo!()`/`unreachable!()`/下标失配内核 panic、竞态与生命周期悬挂（S2-Mem/S2-Race/S2-Input）；\n"
                "   - `S3`（跨层逻辑与资源泄漏缺陷）：系统调用分派参数位宽掩码或用户指针宽度（如 `u8` vs `c_int`）失配、同级实现间错误码/阻塞/缓存/粘滞位语义不一致、全局表/伪终端槽位/后台任务获取后未对称释放导致永久泄漏、行规程或作业控制状态机逻辑错误（S3-Logic/S3-Leak/S3-Error）。\n"
                "2. **锚定具体源码异常迹象入池，严禁空想凑数**：仅当当前单元内存在具体可定位的代码异常（如缺失边界/长度/空指针守卫、未校验算术溢出或越界下标、持锁/关中断临界区调用阻塞原语、资源/链表获取后错误路径未对称释放、或明确的返回值/状态机契约失配）且需跨文件核实调用方/消费方/释放路径时，才标 `harvester_confidence: \"uncertain\"` 入池并在 `doubt_note` 中指明待核实点；严禁为凑条数对正常内部辅助函数、无异常迹象的设计风格假设、或已被本单元只读头文件附录/一跳上下文直接解释的合法不变式刷屏入池。\n"
                "3. **跨文件多区间联合举证（关键）**：若某缺陷由本单元内多个文件或区间共同揭示（如入口分派 + 后端实现、同级实现 A vs B、获取路径 + 释放路径），请将主缺陷位置填在 `location`，并在 `evidence_spans` 中**同时列出本单元内所有关键佐证区间**（以便第二阶段完整继承多视角证据链）！\n"
                "4. **精选高信号缺陷候选、允许干净代码零上报**：每单元精选证据扎实的 **≤ 8 条**高信号缺陷候选（若本单元确无真实缺陷迹象，必须直接返回空数组 `{\"candidates\": []}`）；`M1` 仅收录本单元最突出的 **≤ 1 条**真正超越 Tier-0 基线的高级机制（无突出 M1 则不报）。引用方法时务必核对其所属 `struct/impl` 类型（勿将 `File` 与 `Directory` 混淆），切勿凭错误臆造的 Linux 规则（如误以为 `/dev/full` 读返 EOF 或只读目录 `write` 不返 `EBADF`）产生误报。\n"
                "5. 每条候选的 `location` 与 `evidence_spans` 必须精确落在当前单元已交付源码行号范围内（`相对路径:起始行-结束行`）；对 `M1` 必填 `capability` 与 `baseline_exceeded`（缺陷类留空字符串）。\n"
                "6. 仅输出一个合法完整的 JSON 对象，严禁输出 JSON 之外的任何说明；字符串内引用代码请用单引号或中文引号『』。"
            )
        else:
            policy = (
                "你是操作系统内核评审的**第一阶段（高查全候选采集器，Recall-First Doubt-Store）**。\n"
                "你的唯一目标是把当前源码分片中所有值得评委关注的 `S1` 大缺陷候选与 `M1` 超越基线优点候选完整入池，交由后续独立的第二阶段跨文件切片多票复核裁决。\n"
                + scope_line + "\n"
                "【存疑全收协议（严禁过早自说服漏报）】\n"
                "1. **有疑问的先存起来**：凡是看到疑似面向测试硬编码/路径特判（S1-A）、伪实现/空桩/哑句柄（S1-B）、严重算法退化/仅处理简单情况（S1-C）、注释与代码背离（S1-D），"
                "或者看到明显超越 Tier-0 基线的完整内核机制/并发鲁棒性/跨架构设计（M1-A/B/C/D），即使你不确定跨文件调用方、外部宏或编译配置是否能解释它，**也必须先存入 `candidates`**！\n"
                "2. 对把握明确者标 `harvester_confidence: \"confident\"`；对存在跨文件疑问、边界模糊或可能是合法兼容/编译桩者标 `harvester_confidence: \"uncertain\"`，"
                "并在 `doubt_note` 中用 1 句中文写明「第二阶段需要核对什么（如跨文件宏、调用方、条件编译或基线对比）」！\n"
                "3. **严禁给明显的 Tier-0 教学基线代码（如普通链表、简单 getter/setter、基础自旋锁）刷屏报 M1**；只收集真正可能超越基线的机制。\n"
                "4. 每条候选必须给出当前分片内真实存在的精确 `location`（`相对路径:起始行-结束行`，≤120 行）。\n"
                "5. 对每一条 `M1` 候选，必须同时填写 `capability`（具体能力）与 `baseline_exceeded`（超越哪一项 Tier-0 基线）。\n"
                "6. 仅输出一个合法 JSON 对象，严禁输出 JSON 之外的任何说明；字符串内引用代码请用单引号或中文引号『』。"
            )
    elif mode == "direct_single_stage":
        policy = (
            "你是操作系统内核源码评审专家（单阶段直接评审模式）。\n"
            "请严格依据下方源码分片及冻结评审标准，直接输出本分片最终确认的 `S1` 重大功能缺陷与 `M1` 超越基线优点。\n"
            + scope_line + "\n"
            "【严格裁决要求】\n"
            "1. 仅输出你确信成立的最终条目；排斥误报、合法编译期条件桩、通用根目录兼容回退、零碎防御性建议与 Tier-0 常规基线代码。\n"
            "2. 每条输出必须给出当前分片内真实存在的精确 `location`（`相对路径:起始行-结束行`，≤120 行）。\n"
            "3. 对每一条 `M1` 必须同时填写 `capability` 与 `baseline_exceeded`。\n"
            "4. 仅输出一个合法 JSON 对象，严禁输出 JSON 之外的任何说明；字符串内引用代码请用单引号或中文引号『』。"
        )
    else:
        raise ValueError(f"Unknown Stage-1 mode: {mode!r}")

    return policy + guide_block


def build_stage1_user_prompt(
    repo: Path,
    shard: dict[str, Any],
    *,
    kernel_name: str,
    track: str,
    domain_note: str,
    mode: str = "recall_first_doubt_store",
    include_s2s3: bool = False,
    repo_index: Any | None = None,
) -> str:
    if shard.get("view_kind"):
        from .cartographer import render_multi_view_unit_for_prompt
        from .repo_index import FrozenRepoIndex
        idx = repo_index if repo_index is not None else (shard.get("_repo_index") or FrozenRepoIndex(repo))
        rendered = render_multi_view_unit_for_prompt(repo, idx, shard)
    else:
        rendered = render_shard_for_prompt(repo, shard)
    conf_field = (
        '      "harvester_confidence": "confident|uncertain",\n'
        '      "doubt_note": "若存在跨文件/宏/条件编译/基线疑问，写明待核实问题；无则留空",\n'
        if mode == "recall_first_doubt_store" else ""
    )
    cls_enum = "S1|S2|S3|M1" if include_s2s3 else "S1|M1"
    sub_enum = (
        "S1-A|S1-B|S1-C|S1-D|S2-Mem|S2-Race|S2-Input|S3-Logic|S3-Leak|S3-Error|M1-A|M1-B|M1-C|M1-D"
        if include_s2s3 else
        "S1-A|S1-B|S1-C|S1-D|M1-A|M1-B|M1-C|M1-D"
    )
    empty_hint = "S1/S2/S3 缺陷或 M1 优点" if include_s2s3 else "S1 或 M1 条目"
    return (
        f"待评内核：{kernel_name}（赛道：{track}）\n"
        f"领域说明：{domain_note}\n"
        f"当前覆盖分片：{shard['shard_id']}（共 {shard['total_lines']} 行，文件：{', '.join(shard['files'])}）\n\n"
        f"请通读以下全部源码行（及宿主结构笔记），并严格按如下 JSON Schema 返回结果（若本分片确无符合条件的 {empty_hint}，返回 `{{\"candidates\": []}}`）：\n"
        "{\n"
        '  "candidates": [\n'
        "    {\n"
        f'      "taxonomy_class": "{cls_enum}",\n'
        f'      "subtype": "{sub_enum}",\n'
        '      "location": "rel/path:start-end",\n'
        '      "title": "15-45字简体中文标题",\n'
        '      "description": "40-140字简体中文源码依据与跨层/同级/生命周期可观测行为说明",\n'
        '      "capability": "仅 M1 填写：具体实现的高级能力；缺陷类填空字符串",\n'
        '      "baseline_exceeded": "仅 M1 填写：超越哪项 Tier-0 基线；缺陷类填空字符串",\n'
        + conf_field
        + '      "evidence_spans": ["rel/path:start-end"]\n'
        "    }\n"
        "  ]\n"
        "}\n\n"
        "【当前单元源码（100% 宿主实读提供，行号精确到行）】\n"
        + rendered
    )


def _span_in_range_list(location: str, ranges: list[dict[str, Any]]) -> bool:
    parsed = parse_span(location)
    if parsed is None:
        return False
    rel, lo, hi = parsed
    if hi - lo + 1 > 160:
        return False
    intervals = sorted(
        (int(ch["start_line"]), int(ch["end_line"]))
        for ch in ranges
        if isinstance(ch, dict) and ch.get("path") == rel
    )
    if not intervals:
        return False
    merged: list[tuple[int, int]] = []
    for s, e in intervals:
        if not merged or s > merged[-1][1] + 1:
            merged.append((s, e))
        else:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
    return any(s <= lo and hi <= e for s, e in merged)


def _location_in_shard(location: str, shard: dict[str, Any]) -> bool:
    """Strictly verify full containment of `[lo, hi]` in the union of delivered PRIMARY manifest shard chunks.

    Read-only supplementary sections (`readonly_context_ranges`, `readonly_header_appendix`) are
    intentionally excluded here so primary `location` anchors strictly inside `manifest_files`.
    """
    chunks = shard.get("chunks") or shard.get("file_ranges") or []
    return _span_in_range_list(location, list(chunks))


def _evidence_span_in_shard_or_readonly(span: str, shard: dict[str, Any]) -> bool:
    """Verify corroborating `evidence_spans` fall inside primary chunks OR delivered read-only context."""
    if _location_in_shard(span, shard):
        return True
    ro = list(shard.get("readonly_context_ranges") or []) + list(shard.get("readonly_header_appendix") or [])
    return _span_in_range_list(span, ro)


def validate_stage1_response_with_stats(
    parsed: dict[str, Any] | None,
    shard: dict[str, Any],
    graph: dict[str, Any],
    *,
    mode: str,
    allow_s2s3: bool = False,
) -> tuple[list[dict[str, Any]] | None, str | None, dict[str, int]]:
    stats = {"raw_candidates_count": 0, "dropped_out_of_shard_count": 0, "dropped_disallowed_class_count": 0}
    if not isinstance(parsed, dict):
        return None, "response_not_json_object", stats
    rows = parsed.get("candidates")
    if rows is None and isinstance(parsed.get("findings"), list):
        rows = parsed["findings"]
    if not isinstance(rows, list):
        return None, "missing_candidates_list", stats

    stats["raw_candidates_count"] = len(rows)
    allowed_classes = {"S1", "M1", "S2", "S3"} if allow_s2s3 else {"S1", "M1"}
    accepted: list[dict[str, Any]] = []
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            return None, f"candidate_{idx}_not_dict", stats
        loc = str(row.get("location") or "").strip()
        title = str(row.get("title") or "").strip()
        desc = str(row.get("description") or "").strip()
        if not title or not desc or not _location_in_shard(loc, shard):
            # Drop ungrounded/out-of-shard hallucinations rather than failing the whole shard
            # if other valid entries exist, unless schema is totally broken.
            if not loc and not title:
                return None, f"candidate_{idx}_empty", stats
            stats["dropped_out_of_shard_count"] += 1
            continue
        cls, sub = normalize_taxonomy(row.get("taxonomy_class"), row.get("subtype"))
        if cls not in allowed_classes:
            stats["dropped_disallowed_class_count"] += 1
            continue
        conf = str(row.get("harvester_confidence") or "confident").strip().lower()
        if conf not in VALID_HARVESTER_CONFIDENCE:
            conf = "confident"
        ev_spans = [
            str(s).strip()
            for s in (row.get("evidence_spans") or [loc])
            if isinstance(s, str) and _evidence_span_in_shard_or_readonly(s, shard)
        ] or [loc]
        accepted.append({
            "taxonomy_class": cls,
            "subtype": sub,
            "location": loc,
            "enclosing_symbol": resolve_enclosing_symbol(loc, graph),
            "title": title,
            "description": desc,
            "capability": str(row.get("capability") or "").strip(),
            "baseline_exceeded": str(row.get("baseline_exceeded") or "").strip(),
            "doubt_note": str(row.get("doubt_note") or "").strip(),
            "harvester_confidence": conf if mode == "recall_first_doubt_store" else "confident",
            "stage1_evidence_spans": ev_spans,
            "shard_id": shard["shard_id"],
            "view_kind": str(shard.get("view_kind") or "clean_base"),
            "source_kind": "llm_stage1",
            "source_name": f"llm_{mode}",
        })
    return accepted, None, stats


def validate_stage1_response(
    parsed: dict[str, Any] | None,
    shard: dict[str, Any],
    graph: dict[str, Any],
    *,
    mode: str,
    allow_s2s3: bool = False,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    accepted, err, _stats = validate_stage1_response_with_stats(
        parsed, shard, graph, mode=mode, allow_s2s3=allow_s2s3
    )
    return accepted, err


def run_stage1_harvest(
    repo: Path,
    sharding_bundle: dict[str, Any],
    *,
    kernel_name: str,
    track: str,
    domain_note: str,
    out_dir: Path,
    upstream: str,
    api_key: str,
    model: str,
    mode: str = "recall_first_doubt_store",
    stage1_passes: int = 1,
    include_guides: bool = True,
    include_s2s3: bool = False,
    temperature: float = 0.25,
    max_requests: int | None = None,
    max_total_tokens: int | None = None,
    max_prompt_tokens: int = 65_536,
    max_completion_tokens: int = 4_096,
    budget_ttl_seconds: int = 86_400,
    extra_body: dict[str, Any] | None = None,
    timeout: int = 240,
    max_workers: int = 1,
    guides: dict[str, dict[str, Any]] | None = None,
    dollar_budget: Any | None = None,
    repo_index: Any | None = None,
    clean_truncation_retry: bool = False,
) -> dict[str, Any]:
    """Execute Stage-1 harvesting across all deterministic coverage shards through RecordingProxy.

    When `stage1_passes >= 2` (Dual-SC Stage-1 Self-Consistency), executes `stage1_passes`
    independent passes sequentially per shard over identical prefix-cached prompts so passes
    2..M hit provider prompt caching while quantifying per-candidate discovery consensus!
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    loaded_guides = guides if guides is not None else load_guides()
    system_prompt = build_stage1_system_prompt(
        mode=mode,
        include_guides=include_guides,
        include_s2s3=include_s2s3,
        guides=loaded_guides,
    )
    shards = sharding_bundle["shards"]
    graph = sharding_bundle["graph"]
    shared_repo_index = repo_index if repo_index is not None else sharding_bundle.get("repo_index")
    n_passes = max(1, int(stage1_passes))
    # Keep explicit caller request/token caps strictly binding; auto-size only when omitted.
    eff_max_requests = int(max_requests) if max_requests is not None else (len(shards) * n_passes * 3 + 8)
    eff_max_tokens = (
        int(max_total_tokens)
        if max_total_tokens is not None
        else (eff_max_requests * (max_prompt_tokens + max_completion_tokens))
    )

    policy = {
        "version": 1,
        "budget_id": f"stage1:{mode}:m{n_passes}:{out_dir.name}",
        "max_requests": eff_max_requests,
        "max_total_tokens": eff_max_tokens,
        "expires_at": time.time() + max(60, int(budget_ttl_seconds)),
        "models": {
            model: {
                "max_prompt_tokens": max_prompt_tokens,
                "max_completion_tokens": max_completion_tokens,
                "bound_basis": f"Stage-1 deterministic coverage-complete shard harvesting (M={n_passes}).",
            }
        },
    }
    budget = RequestBudget.create(out_dir / "budget.jsonl", policy)
    proxy = RecordingProxy(upstream, api_key, out_dir / "egress", timeout=timeout, budget=budget)
    started = time.monotonic()

    state_lock = threading.Lock()
    usages: list[dict[str, Any] | None] = []
    abort_state: dict[str, Any] = {
        "aborted_on_billing_error": False,
        "aborted_on_dollar_cap": False,
        "aborted_on_request_budget": False,
        "request_budget_stop_reason": "",
        "dollar_cap_stop_reason": "",
    }

    def _run_one_shard(shard: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
        sh_all: list[dict[str, Any]] = []
        sh_by_pass: dict[str, list[dict[str, Any]]] = {str(p): [] for p in range(1, n_passes + 1)}
        sh_logs: list[dict[str, Any]] = []
        with state_lock:
            if (
                abort_state["aborted_on_billing_error"]
                or abort_state["aborted_on_dollar_cap"]
                or abort_state["aborted_on_request_budget"]
            ):
                return sh_all, sh_by_pass, sh_logs
        user_prompt = build_stage1_user_prompt(
            repo,
            shard,
            kernel_name=kernel_name,
            track=track,
            domain_note=domain_note,
            mode=mode,
            include_s2s3=include_s2s3,
            repo_index=shared_repo_index,
        )
        for pass_idx in range(1, n_passes + 1):
            with state_lock:
                if (
                    abort_state["aborted_on_billing_error"]
                    or abort_state["aborted_on_dollar_cap"]
                    or abort_state["aborted_on_request_budget"]
                ):
                    break
            lbl = f"stage1-{mode}-{shard['shard_id']}-p{pass_idx}"
            messages = [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ]
            parsed_items: list[dict[str, Any]] | None = None
            val_stats: dict[str, int] = {"raw_candidates_count": 0, "dropped_out_of_shard_count": 0, "dropped_disallowed_class_count": 0}
            last_err: str | None = None
            attempts = 0
            physical_attempts = 0
            for attempt in range(2):
                with state_lock:
                    if (
                        abort_state["aborted_on_billing_error"]
                        or abort_state["aborted_on_dollar_cap"]
                        or abort_state["aborted_on_request_budget"]
                    ):
                        if not last_err:
                            last_err = "aborted_before_retry"
                        break
                attempts += 1
                payload: dict[str, Any] = {
                    "model": model,
                    "messages": messages,
                    "temperature": temperature,
                    "max_tokens": max_completion_tokens,
                    "stream": False,
                }
                if extra_body:
                    payload.update(extra_body)
                comp = dispatch_budgeted_chat_completion(
                    proxy.base_url,
                    payload,
                    timeout=timeout,
                    max_transient_retries=2,
                    label=lbl,
                    dollar_budget=dollar_budget,
                    budget_tag=f"stage1-{shard['shard_id']}-p{pass_idx}-a{attempt + 1}",
                    state_lock=state_lock,
                    abort_state=abort_state,
                    usages=usages,
                    max_completion_tokens=max_completion_tokens,
                )
                physical_attempts += int(comp.get("physical_attempts") or 0)
                if comp.get("error"):
                    last_err = str(comp["error"])
                    break
                content = str(comp.get("content") or "")
                parsed = extract_stage1_payload(content)
                items, verr, val_stats = validate_stage1_response_with_stats(
                    parsed, shard, graph, mode=mode, allow_s2s3=include_s2s3
                )
                if items is not None:
                    parsed_items = items
                    last_err = None
                    break
                last_err = verr or "validation_failed"
                if clean_truncation_retry:
                    messages = [
                        {"role": "system", "content": system_prompt},
                        {
                            "role": "user",
                            "content": (
                                user_prompt
                                + f"\n\n【重试格式与长度硬约束：上一次输出因 `{last_err}` 未通过 JSON 校验（可能发生输出截断）。"
                                "请仅保留高确信核心候选（≤ 8 条）、每条 description 控制在 80 字内，严格仅输出一个完整闭合的 JSON 对象！】"
                            ),
                        },
                    ]
                else:
                    messages = messages + [
                        {"role": "assistant", "content": content},
                        {
                            "role": "user",
                            "content": (
                                f"上一次输出未通过格式校验（原因：{last_err}）。"
                                "请严格仅输出一个合法 JSON 对象，顶层包含 `candidates` 数组，且每条 location 必须落在当前分片行范围内。"
                            ),
                        },
                    ]
            if parsed_items is not None:
                for it in parsed_items:
                    it["stage1_pass_index"] = pass_idx
                sh_all.extend(parsed_items)
                sh_by_pass[str(pass_idx)].extend(parsed_items)
            if parsed_items is not None:
                st = "ok"
            elif abort_state["aborted_on_billing_error"]:
                st = "billing_aborted"
            elif abort_state["aborted_on_dollar_cap"] or abort_state["aborted_on_request_budget"]:
                st = "budget_stopped"
            else:
                st = "failed"
            sh_logs.append({
                "shard_id": shard["shard_id"],
                "pass_index": pass_idx,
                "files": shard["files"],
                "total_lines": shard["total_lines"],
                "attempts": attempts,
                "physical_attempts": physical_attempts,
                "status": st,
                "error": last_err,
                "raw_candidates_count": val_stats["raw_candidates_count"],
                "dropped_out_of_shard_count": val_stats["dropped_out_of_shard_count"],
                "candidates_count": len(parsed_items or []),
            })
        return sh_all, sh_by_pass, sh_logs

    all_candidates: list[dict[str, Any]] = []
    candidates_by_pass: dict[str, list[dict[str, Any]]] = {str(p): [] for p in range(1, n_passes + 1)}
    shard_logs: list[dict[str, Any]] = []

    with proxy:
        if max_workers > 1 and len(shards) > 1:
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                shard_outputs = list(pool.map(_run_one_shard, shards))
        else:
            shard_outputs = [_run_one_shard(sh) for sh in shards]
        for sh_all, sh_by_pass, sh_logs in shard_outputs:
            all_candidates.extend(sh_all)
            for p_k, p_vals in sh_by_pass.items():
                candidates_by_pass[p_k].extend(p_vals)
            shard_logs.extend(sh_logs)

    wall_s = round(time.monotonic() - started, 3)
    cost = compute_usage_cost(usages)
    egress_rec = reconcile_egress_ledger(out_dir, len(usages), budget)
    aborted_on_billing_error = bool(abort_state["aborted_on_billing_error"])
    aborted_on_dollar_cap = bool(abort_state["aborted_on_dollar_cap"])
    aborted_on_request_budget = bool(abort_state["aborted_on_request_budget"])
    result = {
        "stage": "stage1_harvest",
        "mode": mode,
        "stage1_passes": n_passes,
        "model": model,
        "temperature": temperature,
        "include_guides": include_guides,
        "include_s2s3": include_s2s3,
        "aborted_on_billing_error": aborted_on_billing_error,
        "aborted_on_dollar_cap": aborted_on_dollar_cap,
        "aborted_on_request_budget": aborted_on_request_budget,
        "request_budget_stop_reason": str(abort_state["request_budget_stop_reason"] or ""),
        "shards_completed": sum(1 for s in shard_logs if s["status"] == "ok"),
        "shards_total": len(shards) * n_passes,
        "all_shards_completed": (
            (not aborted_on_billing_error)
            and (not aborted_on_dollar_cap)
            and (not aborted_on_request_budget)
            and len(shard_logs) == len(shards) * n_passes
            and all(s["status"] == "ok" for s in shard_logs)
        ),
        "dropped_out_of_shard_total": sum(int(s.get("dropped_out_of_shard_count") or 0) for s in shard_logs),
        "candidates": all_candidates,
        "candidates_by_pass": candidates_by_pass,
        "shard_logs": shard_logs,
        "egress": cost,
        "egress_reconciliation": egress_rec,
        "dollar_budget": dollar_budget.to_dict() if dollar_budget is not None else None,
        "wall_seconds": wall_s,
    }
    (out_dir / "stage1_result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return result
