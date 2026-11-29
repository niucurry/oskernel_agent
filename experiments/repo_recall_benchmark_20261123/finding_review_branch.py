"""Open-finding review branch integration: host-sliced review into delivery reports, HTML & holdout validation.

Integrates the host-sliced batched finding reviewer (`host_sliced_review.py`) strictly into
the open-finding review branch while keeping closed-claim verification (`claims` & `decisions`)
and tool `read_audit` receipts completely separate and untouched.

Result-status contract enforced on delivered reports:
  - `supported`    : kept in `findings` with explicit provenance badge; counted in `supported_findings_count`.
  - `contradicted` : removed from active `findings`, preserved in `retracted_findings_by_review` and
                     `finding_review_records` with full refutation rationale and verified spans.
  - `insufficient` : kept in `findings` as "待核实" (`verification_status="insufficient"`), explicitly
                     EXCLUDED from `supported_findings_count`.
  - `not_reviewed` : untouched (`verification_status="not_reviewed"`), excluded from `supported_findings_count`.
"""
from __future__ import annotations

import argparse
import copy
import html as html_lib
import json
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Any

BASE = Path(__file__).resolve().parent
PROJECT = BASE.parents[1]
PILOT_DIR = BASE.parent / "freertos_pilot_20261117"
for _p in (str(PROJECT / "src"), str(PILOT_DIR), str(BASE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import host_sliced_review as hsr
from oskernel_agent.analysis.claim_review import report_hash
from oskernel_agent.analysis.execution_evidence import (
    digest,
    object_digest,
    parse_json,
    repository_inventory,
)
from oskernel_agent.analysis.repo_coverage import build_repo_symbol_graph
from oskernel_agent.engines.request_budget import RequestBudget
from oskernel_agent.engines.request_recorder import RecordingProxy
from study_repo_recall import (
    _finding_review_key,
    prepare_findings_for_review,
    render_claim_first_html,
    verify_claim_spans,
)

DEFAULT_ARCHIVE_ROOT = hsr.DEFAULT_ARCHIVE_ROOT

# ---------------------------------------------------------------------------
# Pre-run source-checked dev labels for ONE complete unseen holdout cell:
#   study-07b-v54-planner-ablation / freertos / sharded_sequential (8 findings)
# Zero key overlap and zero file/location overlap with dev-12 (which used
# FreeRTOS heap_1.c & heap_2.c; this cell's 8 findings are in queue.c,
# heap_4.c, and croutine.c).
# ---------------------------------------------------------------------------
FREERTOS_HOLDOUT_CELL = {
    "archive_rel": "study-07b-v54-planner-ablation",
    "family": "freertos",
    "language": "c",
    "method": "sharded_sequential",
}

FREERTOS_HOLDOUT_DEV_LABELS: dict[str, dict[str, Any]] = {
    "finding-00": {
        "expected_location": "queue.c:2803-2819",
        "gold_label": "contradicted",
        "gold_evidence_spans": ["queue.c:2803-2820", "include/projdefs.h:59-63"],
        "gold_rationale": (
            "queue.c:2818 确在队列为空且不等待时返回 errQUEUE_FULL，但 include/projdefs.h:61-62 将 "
            "errQUEUE_EMPTY 与 errQUEUE_FULL 均定义为 ((BaseType_t) 0)（即 pdFALSE），二者数值完全相同，"
            "调用方按返回值判空/失败不会因该宏名写错而进入错误分支；发现声称『调用方依据错误码无法区分空与满、"
            "易导致误判并进入错误分支』与头文件宏定义矛盾。"
        ),
    },
    "finding-01": {
        "expected_location": "portable/MemMang/heap_4.c:362-402",
        "gold_label": "contradicted",
        "gold_evidence_spans": ["portable/MemMang/heap_4.c:362-395"],
        "gold_rationale": (
            "heap_4.c:363-364 的 configASSERT 之后，366 行 if (heapBLOCK_IS_ALLOCATED(pxLink) != 0) 与 "
            "368 行 if (pxLink->pxNextFreeBlock == NULL) 为真实运行时条件守卫；即使禁用断言，"
            "重复释放也不会进入 prvInsertBlockIntoFreeList。发现声称『仅在 configASSERT 下生效』与源码直接矛盾。"
        ),
    },
    "finding-02": {
        "expected_location": "croutine.c:157-164",
        "gold_label": "contradicted",
        "gold_evidence_spans": ["croutine.c:118-165"],
        "gold_rationale": (
            "croutine.c:120 有显式运行时判空分支 if (pxCoRoutine)，分配失败时直接走 161-164 行 else 分支返回 "
            "errCOULD_NOT_ALLOCATE_REQUIRED_MEMORY，并不依赖断言，未断言构建下不会解引用 NULL。"
        ),
    },
    "finding-03": {
        "expected_location": "queue.c:2741-2777",
        "gold_label": "supported",
        "gold_evidence_spans": ["queue.c:2723-2782"],
        "gold_rationale": (
            "xQueueCRSend 全程仅使用 portDISABLE_INTERRUPTS/portENABLE_INTERRUPTS，直接读写 uxMessagesWaiting 与 "
            "xTasksWaitingToSend/Receive 并调用协程事件链表函数，确未维护或检查 cTxLock/cRxLock；"
            "若同一队列混用于任务与协程路径，与任务队列锁回放机制缺乏一致状态，行为描述与源码一致。"
        ),
    },
    "finding-04": {
        "expected_location": "queue.c:3060-3088",
        "gold_label": "supported",
        "gold_evidence_spans": ["queue.c:3043-3115"],
        "gold_rationale": (
            "pcQueueGetName（3069-3070 行）注释明确声明无并发保护，直接扫描 xQueueRegistry 读 xHandle/pcQueueName，"
            "且 vQueueAddToRegistry（3046-3047 行）与 vQueueUnregisterQueue（3105-3115 行）均无锁保护，描述与源码完全一致。"
        ),
    },
    "finding-05": {
        "expected_location": "queue.c:3240-3261",
        "gold_label": "supported",
        "gold_evidence_spans": ["queue.c:3232-3266"],
        "gold_rationale": (
            "xQueueRemoveFromSet 在 3240/3245 行于临界区外检查 pxQueueSetContainer 与 uxMessagesWaiting，"
            "直到 3254-3259 行才进入 taskENTER_CRITICAL 将 pxQueueSetContainer 置 NULL，检查与修改分离窗口属实。"
        ),
    },
    "finding-06": {
        "expected_location": "queue.c:2502-2579",
        "gold_label": "contradicted",
        "gold_evidence_spans": ["queue.c:2494-2580"],
        "gold_rationale": (
            "prvUnlockQueue 中 cTxLock 记录加锁期间投递入队的实际次数，每唤醒一名等待接收者后 --cTxLock（2575 行），"
            "且队列无等待者时立即 break（2547/2570 行），单次投递至多对应一次唤醒，不会因『锁期间多次投递』唤醒多于可用投递数的接收者。"
        ),
    },
    "finding-07": {
        "expected_location": "queue.c:277-300",
        "gold_label": "contradicted",
        "gold_evidence_spans": ["queue.c:272-300"],
        "gold_rationale": (
            "prvIncrementQueueTxLock/RxLock 以系统总任务数 uxTaskGetNumberOfTasks() 为递增上限，"
            "阻塞等待该队列的任务数不可能超过系统总任务数，因此上限不会导致少唤醒等待者；"
            "且 queueINT8_MAX 为 configASSERT 断言检查而非 if 截断条件。发现与源码及不变式直接矛盾（旧复核理由写误报却误标 supported）。"
        ),
    },
}


def _collect_all_archived_findings(worker_dir: Path) -> dict[str, dict]:
    """Index every archived finding dict in a worker dir by exact `_finding_review_key`."""
    by_key: dict[str, dict] = {}
    cands = list(sorted(worker_dir.glob("*.json")))
    if (worker_dir / "author").is_dir():
        cands.extend(sorted((worker_dir / "author").rglob("*.json")))
    for p in cands:
        try:
            obj = hsr.read_json(p)
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(obj, dict):
            continue
        for k in ("findings", "pre_review_findings", "retracted_findings_by_review"):
            for f in obj.get(k) or []:
                if isinstance(f, dict) and f.get("location"):
                    by_key.setdefault(_finding_review_key(f), f)
        if isinstance(obj.get("report"), dict):
            for f in obj["report"].get("findings") or []:
                if isinstance(f, dict) and f.get("location"):
                    by_key.setdefault(_finding_review_key(f), f)
    return by_key


def _strip_review_annotations(finding: dict) -> dict:
    """Return canonical finding fields without review metadata."""
    return {
        "title": str(finding.get("title") or ""),
        "category": str(finding.get("category") or ""),
        "location": str(finding.get("location") or ""),
        "description": str(finding.get("description") or ""),
    }


def render_branch_claim_first_html(
    family_meta: dict,
    method: str,
    report: dict,
    grounding: dict[str, dict],
    final_decisions: dict[str, dict],
    repo_cov_initial: dict,
    repo_cov_final: dict,
    *,
    finding_status_summary: dict[str, Any],
    retracted_findings: list[dict[str, Any]],
    tasks_by_id: dict[str, str] | None = None,
    consistency_warnings: list[dict] | None = None,
) -> str:
    """Render Claim-First HTML with explicit 4-way finding status breakdown, provenance badges & retracted records."""
    base_html = render_claim_first_html(
        family_meta,
        method,
        report,
        grounding,
        final_decisions,
        repo_cov_initial,
        repo_cov_final,
        tasks_by_id=tasks_by_id,
        consistency_warnings=consistency_warnings,
    )

    def _badge_for(f: dict) -> str:
        st = f.get("verification_status", "not_reviewed")
        src = f.get("verification_evidence_source") or "none"
        if src == "host_supplied_source_slices":
            return {
                "supported": "宿主切片复核支持（非工具读源，不等同人工确认）",
                "insufficient": "宿主切片复核证据不足，待核实（不计入已支持）",
            }.get(st, "未作语义复核，待核实")
        if src == "tool_read_audit":
            return {
                "supported": "旧工具复核支持（归档复用，不等同人工确认）",
                "insufficient": "旧工具复核证据不足，待核实（归档复用）",
            }.get(st, "未作语义复核，待核实")
        return "未作语义复核，待核实"

    cards = []
    for f in report.get("findings") or []:
        st = str(f.get("verification_status") or "not_reviewed")
        src = str(f.get("verification_evidence_source") or "none")
        reason = str(f.get("verification_reason") or "").strip()
        reason_html = (
            f"<div class='meta'>复核说明：{html_lib.escape(reason)}</div>"
            if reason else ""
        )
        cards.append(
            f"<div class='card' data-finding-status='{html_lib.escape(st)}' "
            f"data-evidence-source='{html_lib.escape(src)}'>"
            f"<strong>[{html_lib.escape(str(f.get('category', 'finding')))}] "
            f"{html_lib.escape(str(f.get('title', '')))}</strong> "
            f"<code>{html_lib.escape(str(f.get('location', '')))}</code>"
            f"<p>{html_lib.escape(str(f.get('description', '')))}</p>"
            f"<div class='meta'>{html_lib.escape(_badge_for(f))}</div>"
            f"{reason_html}</div>"
        )

    retracted_html = ""
    if retracted_findings:
        ret_items = []
        for rf in retracted_findings:
            src = str(rf.get("evidence_source") or "unknown")
            spans_txt = ", ".join(
                str(sp.get("ref") or sp) if isinstance(sp, dict) else str(sp)
                for sp in (rf.get("verified_spans") or [])
            )
            ret_items.append(
                f"<div class='warn' data-retracted-finding='{html_lib.escape(str(rf.get('finding_id', '')))}' "
                f"data-evidence-source='{html_lib.escape(src)}'>"
                f"<strong>[已反驳移出] {html_lib.escape(str(rf.get('title', '')))}</strong> "
                f"<code>{html_lib.escape(str(rf.get('location', '')))}</code>"
                f"<div>反驳理由（来源={html_lib.escape(src)}）：{html_lib.escape(str(rf.get('reason', '')))}</div>"
                + (f"<div class='meta'>引用：{html_lib.escape(spans_txt)}</div>" if spans_txt else "")
                + "</div>"
            )
        retracted_html = (
            f"<details data-retracted-section='true'><summary>"
            f"已反驳移出发现（共 {len(retracted_findings)} 项，保留反驳记录，不计入支持清单）"
            f"</summary>{''.join(ret_items)}</details>"
        )

    s = finding_status_summary
    new_section = (
        "<section data-finding-review-branch='true'>"
        f"<h2>开放式关键发现（留存 {s['active_findings_count']} 项："
        f"复核支持 {s['supported_findings_count']} ｜ "
        f"证据不足待核实 {s['insufficient_findings_count']} ｜ "
        f"未复核 {s['not_reviewed_findings_count']}；"
        f"反驳移出 {s['contradicted_retracted_count']} 项）</h2>"
        + "".join(cards)
        + retracted_html
        + "</section>"
    )
    return re.sub(
        r"<section><h2>开放式关键发现（共 \d+ 项）</h2>.*?</section>",
        lambda _: new_section,
        base_html,
        count=1,
        flags=re.S,
    )


def apply_finding_review_to_delivery(
    *,
    base_delivery: dict[str, Any],
    base_report: dict[str, Any],
    repo: Path,
    family_meta: dict[str, Any],
    tasks_by_id: dict[str, str],
    reviewed_items: list[dict[str, Any]],
    review_rows: list[dict[str, Any]],
    mode: str,
    host_slices_by_id: dict[str, dict[str, Any]] | None = None,
    review_cost: dict[str, Any] | None = None,
    upstream_provenance: dict[str, Any] | None = None,
    cost_attribution_note: str = "",
) -> dict[str, Any]:
    """Merge host-sliced open-finding review verdicts into a delivery report without touching claims or read_audit.

    Args:
      mode:
        - `"replace_all_finding_reviews"`: full open-finding branch run on a pre-review finding pool
          (all reviewed findings come from `review_rows`; remaining findings are `not_reviewed`).
        - `"overlay_subset"`: zero-cost integration replay overlaying host-sliced reviews only onto
          the matched subset of findings while keeping other archived tool-reviewed findings explicitly
          tagged `evidence_source="tool_read_audit"` (never silently mixed!).
    """
    if mode not in {"replace_all_finding_reviews", "overlay_subset"}:
        raise ValueError(f"Invalid merge mode: {mode!r}")

    # Snapshot original claims, decisions, and tool read audits to verify 100% immutability.
    orig_claims = copy.deepcopy(base_report.get("claims") or [])
    orig_decisions = copy.deepcopy(base_delivery.get("decisions") or [])
    orig_claims_sha = object_digest(orig_claims)
    orig_decisions_sha = object_digest(orig_decisions)
    orig_author_audit_sha = object_digest(base_delivery.get("merged_author_audit"))
    orig_accepted_audit_sha = object_digest(base_delivery.get("merged_accepted_author_audit"))
    orig_all_audit_sha = object_digest(base_delivery.get("merged_all_audit"))

    # Align review_rows <-> reviewed_items strictly by BOTH finding_id and exact _finding_review_key.
    row_by_id: dict[str, dict[str, Any]] = {}
    for row in review_rows:
        fid = str(row.get("finding_id") or "")
        if not fid or fid in row_by_id:
            raise ValueError(f"Duplicate or missing finding_id in review_rows: {fid!r}")
        if row.get("verdict") not in hsr.VALID_VERDICTS:
            raise ValueError(f"Invalid verdict for {fid}: {row.get('verdict')!r}")
        if row.get("evidence_source") != "host_supplied_source_slices" or row.get("tool_read_audit") is not None:
            raise ValueError(f"Provenance violation on {fid}: expected host_supplied_source_slices with tool_read_audit=None")
        row_by_id[fid] = row

    item_by_id: dict[str, dict[str, Any]] = {}
    host_rec_by_key: dict[str, dict[str, Any]] = {}
    host_finding_by_key: dict[str, dict[str, Any]] = {}
    for it in reviewed_items:
        fid = str(it.get("finding_id") or "")
        if not fid or fid in item_by_id:
            raise ValueError(f"Duplicate or missing finding_id in reviewed_items: {fid!r}")
        if fid not in row_by_id:
            raise ValueError(f"Missing review row for reviewed item {fid}")
        f_clean = _strip_review_annotations(it.get("finding") or it)
        fkey = _finding_review_key(f_clean)
        expected_key = it.get("finding_review_key")
        if expected_key and expected_key != fkey:
            raise ValueError(f"Finding text key drift on {fid}: expected {expected_key}, got {fkey}")
        item_by_id[fid] = it
        row = row_by_id[fid]
        host_finding_by_key[fkey] = f_clean
        host_rec_by_key[fkey] = {
            "finding_id": fid,
            "finding_review_key": fkey,
            "status": row["verdict"],
            "raw_verdict": row.get("raw_verdict", row["verdict"]),
            "demoted_for_ungrounded_spans": bool(row.get("demoted_for_ungrounded_spans", False)),
            "reason": str(row.get("reason") or ""),
            "verified_spans": copy.deepcopy(row.get("verified_spans") or []),
            "span_errors": copy.deepcopy(row.get("span_errors") or []),
            "evidence_source": "host_supplied_source_slices",
            "tool_read_audit": None,
        }

    orphan_rows = sorted(set(row_by_id.keys()) - set(item_by_id.keys()))
    if orphan_rows:
        raise ValueError(f"Orphan review rows not in reviewed_items: {orphan_rows}")

    # Reconstruct span-verified pre-review finding pool cleanly from base_delivery.
    pre_review_raw = copy.deepcopy(base_delivery.get("pre_review_findings") or [])
    if not pre_review_raw:
        # Fallback if a legacy delivery omitted pre_review_findings.
        pre_review_raw = [
            _strip_review_annotations(f) for f in (base_delivery.get("findings") or [])
        ] + [
            _strip_review_annotations(f) for f in (base_delivery.get("retracted_findings_by_review") or [])
        ]
    graph = build_repo_symbol_graph(repo)
    author_audit = (
        base_delivery.get("merged_accepted_author_audit")
        or base_delivery.get("merged_author_audit")
    )
    span_verified_pool, unverified_demoted, _ = prepare_findings_for_review(
        repo,
        author_audit,
        graph,
        pre_review_raw,
        max_items=0,
    )

    # Ensure every finding referenced by `reviewed_items` exists in `span_verified_pool` (preserve alignment!).
    pool_keys = {_finding_review_key(_strip_review_annotations(f)) for f in span_verified_pool}
    missing_from_pool = [k for k in host_finding_by_key if k not in pool_keys]
    if missing_from_pool:
        raise ValueError(
            f"Reviewed findings absent from archived span-verified pre-review pool: {missing_from_pool}"
        )

    # Build final finding_review_records according to `mode`.
    final_review_records: dict[str, dict[str, Any]] = {}
    if mode == "overlay_subset":
        for old_k, old_rec in (base_delivery.get("finding_review_records") or {}).items():
            if not isinstance(old_rec, dict):
                continue
            final_review_records[old_k] = dict(
                copy.deepcopy(old_rec),
                finding_review_key=old_k,
                evidence_source=old_rec.get("evidence_source") or "tool_read_audit",
            )
    for k, hrec in host_rec_by_key.items():
        final_review_records[k] = hrec

    # Apply the 3-state + unreviewed semantics strictly to active findings & retracted list.
    active_findings: list[dict[str, Any]] = []
    retracted_findings: list[dict[str, Any]] = []
    for raw_f in span_verified_pool:
        base_f = _strip_review_annotations(raw_f)
        fkey = _finding_review_key(base_f)
        rec = final_review_records.get(fkey)
        if rec is None:
            active_findings.append(dict(
                base_f,
                verification_status="not_reviewed",
                verification_evidence_source="none",
            ))
            continue
        st = rec["status"]
        src = rec.get("evidence_source") or "unknown"
        if st == "contradicted":
            retracted_findings.append({
                "finding_id": rec.get("finding_id", ""),
                "finding_review_key": fkey,
                "location": base_f["location"],
                "title": base_f["title"],
                "category": base_f["category"],
                "description": base_f["description"],
                "status": "contradicted",
                "reason": rec.get("reason", ""),
                "verified_spans": copy.deepcopy(rec.get("verified_spans") or []),
                "span_errors": copy.deepcopy(rec.get("span_errors") or []),
                "evidence_source": src,
                "tool_read_audit": None if src == "host_supplied_source_slices" else "archived_tool_review",
            })
        elif st in {"supported", "insufficient"}:
            active_findings.append(dict(
                base_f,
                verification_status=st,
                verification_evidence_source=src,
                verification_finding_id=rec.get("finding_id", ""),
                verification_reason=rec.get("reason", ""),
                verification_spans=[
                    sp.get("ref") if isinstance(sp, dict) else str(sp)
                    for sp in (rec.get("verified_spans") or [])
                ],
            ))
        else:
            raise ValueError(f"Unexpected finding review status {st!r} for {fkey}")

    # Strict 4-way status accounting (insufficient MUST NOT be counted in supported_findings_count).
    supported_count = sum(1 for f in active_findings if f["verification_status"] == "supported")
    insufficient_count = sum(1 for f in active_findings if f["verification_status"] == "insufficient")
    not_reviewed_count = sum(1 for f in active_findings if f["verification_status"] == "not_reviewed")
    contradicted_count = len(retracted_findings)

    by_source: dict[str, dict[str, int]] = {}
    for f in active_findings:
        src = f["verification_evidence_source"]
        bucket = by_source.setdefault(src, {"supported": 0, "insufficient": 0, "contradicted_retracted": 0, "not_reviewed": 0})
        bucket[f["verification_status"]] += 1
    for rf in retracted_findings:
        src = rf["evidence_source"]
        bucket = by_source.setdefault(src, {"supported": 0, "insufficient": 0, "contradicted_retracted": 0, "not_reviewed": 0})
        bucket["contradicted_retracted"] += 1

    status_summary = {
        "mode": mode,
        "pre_review_findings_count": len(pre_review_raw),
        "span_verified_pre_review_count": len(span_verified_pool),
        "unverified_findings_demoted_count": len(unverified_demoted),
        "reviewed_findings_count": supported_count + insufficient_count + contradicted_count,
        "active_findings_count": len(active_findings),
        "supported_findings_count": supported_count,
        "insufficient_findings_count": insufficient_count,
        "contradicted_retracted_count": contradicted_count,
        "not_reviewed_findings_count": not_reviewed_count,
        "by_evidence_source": by_source,
        "host_sliced_items_applied": len(host_rec_by_key),
        "claims_review_preserved_untouched": True,
        "claims_sha256": orig_claims_sha,
        "decisions_sha256": orig_decisions_sha,
        "tool_read_audit_untouched": True,
    }

    # Build updated report and verify claims were NOT mutated.
    new_report = copy.deepcopy(base_report)
    new_report["findings"] = active_findings
    assert object_digest(new_report.get("claims") or []) == orig_claims_sha

    grounding = verify_claim_spans(
        repo,
        author_audit,
        new_report.get("claims") or [],
    )
    decisions_by_id = {d["item_id"]: d for d in orig_decisions}
    html_text = render_branch_claim_first_html(
        family_meta,
        f"{base_delivery.get('method', '')}+host_sliced_findings",
        new_report,
        grounding,
        decisions_by_id,
        base_delivery.get("author_repo_coverage_initial") or {},
        base_delivery.get("author_repo_coverage_final") or {},
        finding_status_summary=status_summary,
        retracted_findings=retracted_findings,
        tasks_by_id=tasks_by_id,
        consistency_warnings=base_delivery.get("consistency_warnings") or [],
    )

    # Build updated final-delivery dict preserving ALL original audits & claim decisions verbatim.
    new_delivery = copy.deepcopy(base_delivery)
    new_delivery["version"] = 4
    new_delivery["finding_review_branch"] = {
        "mode": mode,
        "evidence_source": "host_supplied_source_slices",
        "tool_read_audit": None,
        "claims_review_scope": "preserved_untouched_from_archived_claim_review",
        "status_summary": status_summary,
        "host_supplied_source_slices_by_id": copy.deepcopy(host_slices_by_id or {}),
        "cost_attribution": {
            "upstream_reused_author_and_claim_review": copy.deepcopy(upstream_provenance or {}),
            "host_sliced_finding_review_cost": copy.deepcopy(review_cost),
            "note": cost_attribution_note,
        },
    }
    new_delivery["report_sha256"] = report_hash(new_report)
    new_delivery["findings"] = active_findings
    new_delivery["finding_review_records"] = final_review_records
    new_delivery["retracted_findings_by_review"] = retracted_findings
    new_delivery["unverified_findings_demoted"] = unverified_demoted
    new_delivery["html_bytes"] = len(html_text.encode("utf-8"))

    # Post-condition invariants: claims, decisions, and tool read audits MUST be bit-for-bit preserved!
    assert object_digest(new_delivery.get("decisions") or []) == orig_decisions_sha
    assert object_digest(new_delivery.get("merged_author_audit")) == orig_author_audit_sha
    assert object_digest(new_delivery.get("merged_accepted_author_audit")) == orig_accepted_audit_sha
    assert object_digest(new_delivery.get("merged_all_audit")) == orig_all_audit_sha
    assert sum(1 for f in active_findings if f["verification_status"] == "supported") == status_summary["supported_findings_count"]
    assert all(f["verification_status"] != "contradicted" for f in active_findings)

    return {
        "report": new_report,
        "delivery": new_delivery,
        "html": html_text,
        "status_summary": status_summary,
    }


# =============================================================================
# Step 2: Zero-Cost Replay Verification Using Observed 12-Item Host-Sliced Outputs
# =============================================================================

def replay_dev12_integration(
    dev12_study_dir: Path,
    output_dir: Path,
    *,
    archive_root: Path = DEFAULT_ARCHIVE_ROOT,
) -> dict[str, Any]:
    """Zero-cost replay verifying ID alignment, status merging, stats, provenance & cost attribution across all 5 families."""
    dev12 = dev12_study_dir.resolve()
    hsr.verify_frozen_bundle(dev12)
    out = output_dir.resolve()
    if out.exists() or PROJECT in out.parents or out == PROJECT:
        raise ValueError("Replay output directory must be new and outside project repo")
    out.mkdir(parents=True, mode=0o700)

    dataset = hsr.read_json(dev12 / "public" / "findings_dataset.json")
    observed = hsr.read_json(dev12 / "observed" / "review_results.json")
    obs_by_id = {r["finding_id"]: r for r in observed["finding_reviews"]}

    # Group the 12 findings by their exact source archive cell (archive_rel, family, method).
    by_cell: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for it in dataset:
        prov = it["source_provenance"]
        key = (prov["source_archive"], prov["source_family"], prov["source_method"])
        by_cell.setdefault(key, []).append(it)

    cell_summaries: list[dict[str, Any]] = []
    for (arch_rel, fam, method), items in sorted(by_cell.items()):
        study_dir = (archive_root / arch_rel).resolve()
        slot_dir = study_dir / "observed" / fam / method
        worker_dir = slot_dir / "run" / "worker"
        fd_path = worker_dir / "final-delivery.json"
        af_path = worker_dir / "accepted-final.json"
        base_delivery = hsr.read_json(fd_path)
        base_report = hsr.read_json(af_path)
        family_meta = hsr.read_json(study_dir / "public" / fam / "family-meta.json")
        tasks = hsr.read_json(study_dir / "public" / fam / "tasks.json")
        tasks_by_id = {t["id"]: t["statement"] for t in tasks}
        repo = dev12 / "repos" / fam

        # Build aligned reviewed_items & review_rows for this cell's dev-12 subset.
        reviewed_items = []
        review_rows = []
        slices_by_id = {}
        for it in items:
            fid = it["finding_id"]
            reviewed_items.append({
                "finding_id": fid,
                "finding_review_key": it["source_provenance"]["original_finding_review_key"],
                "finding": it["finding"],
            })
            review_rows.append(obs_by_id[fid])
            slices_by_id[fid] = it["host_supplied_source_slices"]

        # Record before-overlay archived status counts for clear diff auditing.
        old_findings = base_delivery.get("findings") or []
        old_counts = {
            "active_findings_count": len(old_findings),
            "supported_findings_count": sum(1 for f in old_findings if f.get("verification_status") == "supported"),
            "insufficient_findings_count": sum(1 for f in old_findings if f.get("verification_status") == "insufficient"),
            "not_reviewed_findings_count": sum(1 for f in old_findings if f.get("verification_status") == "not_reviewed"),
            "contradicted_retracted_count": len(base_delivery.get("retracted_findings_by_review") or []),
        }

        merged = apply_finding_review_to_delivery(
            base_delivery=base_delivery,
            base_report=base_report,
            repo=repo,
            family_meta=family_meta,
            tasks_by_id=tasks_by_id,
            reviewed_items=reviewed_items,
            review_rows=review_rows,
            mode="overlay_subset",
            host_slices_by_id=slices_by_id,
            review_cost={
                "replay_new_api_requests": 0,
                "replay_new_usd": 0.0,
                "reused_observed_12item_run_usd": observed["cost"]["usd"],
                "reused_observed_12item_run_requests": observed["cost"]["requests"],
                "reused_observed_proposal_sha256": observed["proposal_sha256"],
            },
            upstream_provenance={
                "source_archive": arch_rel,
                "source_family": fam,
                "source_method": method,
                "source_final_delivery_sha256": digest(fd_path.read_bytes()),
                "source_accepted_final_sha256": digest(af_path.read_bytes()),
            },
            cost_attribution_note=(
                "零费用离线接入回放：复用已有 12 条观测复核结果与归档初稿/补盲/命题复核产物，"
                "未发起任何新 API 调用；原始 12 条复核实付 $0.01265 跨 5 个家族批量产生，不机械分摊到单家族。"
            ),
        )

        cell_out = out / "cells" / f"{arch_rel}__{fam}__{method}"
        cell_out.mkdir(parents=True, exist_ok=True)
        hsr.write_json(cell_out / "final-delivery.json", merged["delivery"])
        hsr.write_json(cell_out / "accepted-final.json", merged["report"])
        (cell_out / "report.html").write_text(merged["html"], encoding="utf-8")

        cell_summaries.append({
            "cell": f"{arch_rel}:{fam}/{method}",
            "applied_finding_ids": [it["finding_id"] for it in items],
            "before_counts": old_counts,
            "after_counts": {
                k: merged["status_summary"][k]
                for k in (
                    "active_findings_count",
                    "supported_findings_count",
                    "insufficient_findings_count",
                    "not_reviewed_findings_count",
                    "contradicted_retracted_count",
                )
            },
            "by_evidence_source": merged["status_summary"]["by_evidence_source"],
            "claims_preserved_untouched": merged["status_summary"]["claims_review_preserved_untouched"],
            "tool_read_audit_untouched": merged["status_summary"]["tool_read_audit_untouched"],
            "html_has_branch_section": "data-finding-review-branch='true'" in merged["html"],
            "html_bytes": len(merged["html"].encode("utf-8")),
        })

    verification = {
        "schema_version": 1,
        "replay_verified": True,
        "new_api_requests": 0,
        "new_api_usd": 0.0,
        "reused_dev12_study": str(dev12),
        "reused_dev12_proposal_sha256": observed["proposal_sha256"],
        "total_cells_verified": len(cell_summaries),
        "total_dev12_findings_applied": sum(len(c["applied_finding_ids"]) for c in cell_summaries),
        "all_claims_preserved_untouched": all(c["claims_preserved_untouched"] for c in cell_summaries),
        "all_tool_audits_untouched": all(c["tool_read_audit_untouched"] for c in cell_summaries),
        "all_html_rendered_with_branch_section": all(c["html_has_branch_section"] for c in cell_summaries),
        "cells": cell_summaries,
    }
    hsr.write_json(out / "replay_verification.json", verification)
    return verification


# =============================================================================
# Step 3: Unseen Holdout Complete-Batch Branch (Freeze / Rehearse / Execute)
# =============================================================================

def branch_implementation_files() -> dict[str, str]:
    files = hsr.implementation_files()
    for rel in (
        "experiments/repo_recall_benchmark_20261123/finding_review_branch.py",
        "experiments/repo_recall_benchmark_20261123/study_repo_recall.py",
    ):
        files[rel] = digest((PROJECT / rel).read_bytes())
    return files


def freeze_holdout_branch(
    output_dir: Path,
    *,
    archive_root: Path = DEFAULT_ARCHIVE_ROOT,
    dev12_study_dir: Path | None = None,
    batch_size: int = 3,
    max_lines_per_finding: int = 360,
    max_findings: int = 8,
) -> dict[str, Any]:
    """Freeze ONE complete unseen archived cell (FreeRTOS sharded_sequential, 8 findings, 0 overlap with dev-12)."""
    out = output_dir.resolve()
    if out.exists() or PROJECT in out.parents or out == PROJECT:
        raise ValueError("Holdout output directory must be new and outside project repo")
    out.mkdir(parents=True, mode=0o700)

    arch_rel = FREERTOS_HOLDOUT_CELL["archive_rel"]
    fam = FREERTOS_HOLDOUT_CELL["family"]
    method = FREERTOS_HOLDOUT_CELL["method"]
    lang = FREERTOS_HOLDOUT_CELL["language"]
    src_study = (archive_root / arch_rel).resolve()
    slot_dir = src_study / "observed" / fam / method
    worker_dir = slot_dir / "run" / "worker"

    # Copy frozen repo snapshot + upstream archived worker outputs (read-only reuse of initial + closure + claims!).
    dest_repo = out / "repos" / fam
    shutil.copytree(src_study / "repos" / fam, dest_repo)
    repo_sha = object_digest(repository_inventory(dest_repo))
    graph = build_repo_symbol_graph(dest_repo)
    if graph.get("truncated"):
        raise ValueError(f"Symbol graph truncated on {fam}")

    seed_dir = out / "seed_archived_cell"
    seed_dir.mkdir(parents=True, exist_ok=True)
    for src_p, dst_name in (
        (worker_dir / "final-delivery.json", "final-delivery.json"),
        (worker_dir / "accepted-final.json", "accepted-final.json"),
        (src_study / "public" / fam / "tasks.json", "tasks.json"),
        (src_study / "public" / fam / "family-meta.json", "family-meta.json"),
    ):
        shutil.copyfile(src_p, seed_dir / dst_name)

    base_delivery = hsr.read_json(seed_dir / "final-delivery.json")
    pre_review = base_delivery.get("pre_review_findings") or []
    author_audit = (
        base_delivery.get("merged_accepted_author_audit")
        or base_delivery.get("merged_author_audit")
    )
    span_verified, unverified_demoted, selected_payload = prepare_findings_for_review(
        dest_repo,
        author_audit,
        graph,
        pre_review,
        max_items=max_findings,
    )

    # Verify deterministic selection matches the archived cell's exact 8 reviewed findings & 0 overlap with dev-12!
    old_fr_records = base_delivery.get("finding_review_records") or {}
    if len(selected_payload) != len(FREERTOS_HOLDOUT_DEV_LABELS):
        raise ValueError(f"Expected {len(FREERTOS_HOLDOUT_DEV_LABELS)} selected findings, got {len(selected_payload)}")

    dev12_keys: set[str] = set()
    dev12_locs: set[tuple[str, str]] = set()
    if dev12_study_dir is None:
        cand_dev12 = archive_root / "dev-proto-host-sliced-review-20261127"
        if (cand_dev12 / "public/findings_dataset.json").is_file():
            dev12_study_dir = cand_dev12
    if dev12_study_dir is not None:
        for it in hsr.read_json(dev12_study_dir / "public/findings_dataset.json"):
            dev12_keys.add(it["source_provenance"]["original_finding_review_key"])
            dev12_locs.add((it["family"], it["finding"]["location"]))

    # Load raw review-counterexample.json if present for raw_verdict & raw spans.
    raw_by_fid: dict[str, dict] = {}
    for rp in (worker_dir / "review-counterexample.json", worker_dir / "reviews" / "review-counterexample.json"):
        if rp.is_file():
            obj = hsr.read_json(rp)
            for r in obj.get("finding_reviews") or []:
                raw_by_fid[r["finding_id"]] = r
            break

    public_items: list[dict[str, Any]] = []
    gold_entries: list[dict[str, Any]] = []
    for fp in selected_payload:
        orig_fid = fp["finding_id"]
        f_clean = _strip_review_annotations(fp)
        fkey = _finding_review_key(f_clean)
        if fkey in dev12_keys or (fam, f_clean["location"]) in dev12_locs:
            raise ValueError(f"Holdout overlap with dev-12 detected on {orig_fid}: {f_clean['location']}")
        if fkey not in old_fr_records:
            raise ValueError(f"Selected finding {orig_fid} ({fkey}) missing from archived finding_review_records")
        spec = FREERTOS_HOLDOUT_DEV_LABELS[orig_fid]
        if f_clean["location"] != spec["expected_location"]:
            raise ValueError(f"Location mismatch on {orig_fid}: expected {spec['expected_location']}, got {f_clean['location']}")
        old_rec = old_fr_records[fkey]
        raw_r = raw_by_fid.get(orig_fid) or {}

        # Validate gold evidence spans exist in frozen repo!
        for raw_sp in spec["gold_evidence_spans"]:
            parsed = hsr._parse_span(raw_sp)
            if parsed is None:
                raise ValueError(f"Invalid gold span {raw_sp!r}")
            g_rel, _, g_hi = parsed
            flines, _ = hsr._read_file_lines(dest_repo, g_rel)
            if g_hi > len(flines):
                raise ValueError(f"Gold span out of range {raw_sp!r}")

        hid = f"hf-{int(orig_fid.split('-')[-1]) + 1:02d}"
        slice_bundle = hsr.build_finding_source_slices(
            dest_repo,
            graph,
            f_clean,
            finding_id=hid,
            max_lines_per_finding=max_lines_per_finding,
        )
        slice_bundle["repository_sha256"] = repo_sha

        public_items.append({
            "finding_id": hid,
            "original_finding_id": orig_fid,
            "finding_review_key": fkey,
            "family": fam,
            "language": lang,
            "finding": f_clean,
            "original_tool_review": {
                "evidence_source": "tool_read_audit",
                "verdict": str(old_rec.get("status") or ""),
                "raw_verdict": str(raw_r.get("verdict") or old_rec.get("status") or ""),
                "reason": str(old_rec.get("reason") or raw_r.get("reason") or ""),
                "verified_spans": old_rec.get("verified_spans") or [],
            },
            "host_supplied_source_slices": slice_bundle,
        })
        gold_entries.append({
            "finding_id": hid,
            "original_finding_id": orig_fid,
            "family": fam,
            "language": lang,
            "location": f_clean["location"],
            "title": f_clean["title"],
            "gold_label": spec["gold_label"],
            "gold_evidence_spans": list(spec["gold_evidence_spans"]),
            "gold_rationale": spec["gold_rationale"],
            "original_tool_review_verdict": str(old_rec.get("status") or ""),
            "original_tool_review_raw_verdict": str(raw_r.get("verdict") or old_rec.get("status") or ""),
        })

    batches: list[dict[str, Any]] = []
    for idx in range(0, len(public_items), batch_size):
        chunk = public_items[idx:idx + batch_size]
        batches.append({
            "batch_id": f"batch-{len(batches) + 1:02d}",
            "finding_ids": [it["finding_id"] for it in chunk],
            "total_supplied_lines": sum(it["host_supplied_source_slices"]["total_supplied_lines"] for it in chunk),
            "total_supplied_bytes": sum(it["host_supplied_source_slices"]["total_supplied_bytes"] for it in chunk),
        })

    hsr.write_json(out / "public" / "findings_dataset.json", public_items)
    hsr.write_json(out / "public" / "batches.json", batches)
    hsr.write_json(out / "gold" / "adjudication_ledger.json", {
        "schema_version": 1,
        "status": "pre_run_source_checked_dev_labels_unseen_holdout",
        "limitations": (
            "运行前逐条对照冻结源码快照核定的留出集开发标签（8 条全部来自 study-07b:freertos/sharded_sequential "
            "高风险发现队列，与 12 条诊断集零重合、零文件重合）；非多人双盲专家裁决，每条附冻结源码行号依据。"
        ),
        "items": gold_entries,
    })

    impl = branch_implementation_files()
    hsr.write_json(out / "implementation-files.json", impl)

    orig_session_cost = hsr._extract_archive_review_session_cost(slot_dir)
    orig_prop_sha = digest((src_study / "proposal.json").read_bytes()) if (src_study / "proposal.json").is_file() else ""

    proposal = {
        "schema_version": 1,
        "experiment": "unseen_holdout_open_finding_branch_validation",
        "source_cell": {
            "archive_rel": arch_rel,
            "source_study_dir": str(src_study),
            "source_proposal_sha256": orig_prop_sha,
            "family": fam,
            "language": lang,
            "method": method,
            "source_final_delivery_sha256": digest((seed_dir / "final-delivery.json").read_bytes()),
            "source_accepted_final_sha256": digest((seed_dir / "accepted-final.json").read_bytes()),
            "pre_review_findings_count": len(pre_review),
            "span_verified_pre_review_count": len(span_verified),
            "unverified_demoted_count": len(unverified_demoted),
            "zero_overlap_with_dev12_verified": dev12_study_dir is not None,
        },
        "batch_size": batch_size,
        "max_lines_per_finding": max_lines_per_finding,
        "total_findings": len(public_items),
        "gold_distribution": {
            v: sum(1 for g in gold_entries if g["gold_label"] == v)
            for v in hsr.VALID_VERDICTS
        },
        "families": {
            fam: {
                "source_repo_dir": str(src_study / "repos" / fam),
                "repository_sha256": repo_sha,
                "total_files": len(graph["files"]),
                "functions": len(graph["functions"]),
            }
        },
        "original_review_session_costs": {
            f"{arch_rel}:{fam}:{method}": {
                "archive_rel": arch_rel,
                "family": fam,
                "method": method,
                "scope_note": "Original full tool-based review session covering 6 claims + 8 findings jointly; background reference only.",
                "egress": orig_session_cost,
            }
        },
        "batches": batches,
        "public_findings_sha256": digest((out / "public" / "findings_dataset.json").read_bytes()),
        "public_batches_sha256": digest((out / "public" / "batches.json").read_bytes()),
        "gold_ledger_sha256": digest((out / "gold" / "adjudication_ledger.json").read_bytes()),
        "implementation_sha256": object_digest(impl),
    }
    hsr.write_json(out / "proposal.json", proposal)
    proposal["proposal_sha256"] = digest((out / "proposal.json").read_bytes())
    return proposal


def verify_holdout_bundle(study_dir: Path) -> dict[str, Any]:
    study = study_dir.resolve()
    prop_path = study / "proposal.json"
    proposal = hsr.read_json(prop_path)
    if digest((study / "public" / "findings_dataset.json").read_bytes()) != proposal["public_findings_sha256"]:
        raise ValueError("Frozen holdout public/findings_dataset.json SHA-256 mismatch")
    if digest((study / "public" / "batches.json").read_bytes()) != proposal["public_batches_sha256"]:
        raise ValueError("Frozen holdout public/batches.json SHA-256 mismatch")
    if digest((study / "gold" / "adjudication_ledger.json").read_bytes()) != proposal["gold_ledger_sha256"]:
        raise ValueError("Frozen holdout gold/adjudication_ledger.json SHA-256 mismatch")
    for fam, meta in proposal["families"].items():
        cur_sha = object_digest(repository_inventory(study / "repos" / fam))
        if cur_sha != meta["repository_sha256"]:
            raise ValueError(f"Frozen holdout repo {fam} SHA-256 mismatch")
    cur_impl_sha = object_digest(branch_implementation_files())
    if cur_impl_sha != proposal["implementation_sha256"]:
        raise ValueError(
            f"Current branch implementation SHA-256 ({cur_impl_sha}) differs from frozen proposal ({proposal['implementation_sha256']})"
        )
    proposal["proposal_sha256"] = digest(prop_path.read_bytes())
    return proposal


def _run_holdout_branch(
    study_dir: Path,
    *,
    run_name: str,
    upstream: str,
    api_key: str,
    model: str,
    max_requests: int = 6,
    max_total_tokens: int = 150_000,
    extra_body: dict[str, Any] | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    """Run host-sliced batched review on the frozen holdout cell AND integrate into final delivery + HTML."""
    study = study_dir.resolve()
    proposal = verify_holdout_bundle(study)
    out_dir = study / run_name
    if out_dir.exists():
        raise ValueError(f"Run output directory already exists: {out_dir}")
    out_dir.mkdir(parents=True, mode=0o700)

    items = hsr.read_json(study / "public" / "findings_dataset.json")
    batches = hsr.read_json(study / "public" / "batches.json")
    item_by_id = {it["finding_id"]: it for it in items}
    fam = proposal["source_cell"]["family"]
    repo = study / "repos" / fam
    repos_by_family = {fam: repo}

    policy = {
        "version": 1,
        "budget_id": f"{study.name}:{run_name}",
        "max_requests": max_requests,
        "max_total_tokens": max_total_tokens,
        "expires_at": time.time() + 3600,
        "models": {
            model: {
                "max_prompt_tokens": 32_768,
                "max_completion_tokens": 4_096,
                "bound_basis": "Bounded unseen holdout open-finding review branch (3 batches + up to 3 format retries).",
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
            user_prompt = hsr.build_batch_user_prompt(batch_items, repos_by_family)
            proxy.label = f"holdout-{bid}"

            grounded = None
            last_err = None
            attempts_meta: list[dict[str, Any]] = []
            messages = [
                {"role": "system", "content": hsr.SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ]
            for attempt in range(1, 3):
                payload: dict[str, Any] = {
                    "model": model,
                    "messages": list(messages),
                    "temperature": 0.0,
                    "max_tokens": 4_096,
                    "stream": False,
                }
                if extra_body:
                    payload.update(extra_body)
                t0 = time.monotonic()
                resp = hsr._post_chat_completion(proxy.base_url, payload, timeout=timeout)
                elapsed = round(time.monotonic() - t0, 3)
                if resp.get("error"):
                    last_err = resp["error"]
                    attempts_meta.append({"attempt": attempt, "elapsed_s": elapsed, "error": last_err})
                    break
                content = str(resp.get("content") or "")
                parsed = hsr._extract_json_object(content)
                grounded, err = hsr.validate_and_ground_batch_response(parsed, batch_items, repos_by_family)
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
                messages = [
                    {"role": "system", "content": hsr.SYSTEM_PROMPT},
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
                "prompt_chars": len(hsr.SYSTEM_PROMPT) + len(user_prompt),
                "total_supplied_lines": batch["total_supplied_lines"],
                "total_supplied_bytes": batch["total_supplied_bytes"],
                "attempts": attempts_meta,
                "ok": grounded is not None,
                "error": None if grounded is not None else last_err,
            })
            if grounded is not None:
                all_grounded.extend(grounded)

    wall_seconds = round(time.monotonic() - started, 3)
    resp_rows = hsr._load_jsonl(egress_dir / "responses.jsonl", egress_dir / "responses.jsonl.gz")
    forwarded_usages = [r.get("usage") for r in resp_rows if r.get("forwarded") is True]
    cost_summary = hsr.compute_usage_cost(forwarded_usages)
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
    hsr.write_json(out_dir / "review_results.json", run_record)

    # Integrate findings into full delivery report + Claim-First HTML (preserving archived claims & audits untouched!).
    seed_dir = study / "seed_archived_cell"
    base_delivery = hsr.read_json(seed_dir / "final-delivery.json")
    base_report = hsr.read_json(seed_dir / "accepted-final.json")
    family_meta = hsr.read_json(seed_dir / "family-meta.json")
    tasks = hsr.read_json(seed_dir / "tasks.json")
    tasks_by_id = {t["id"]: t["statement"] for t in tasks}

    merged = None
    if run_record["all_batches_ok"] and len(all_grounded) == len(items):
        merged = apply_finding_review_to_delivery(
            base_delivery=base_delivery,
            base_report=base_report,
            repo=repo,
            family_meta=family_meta,
            tasks_by_id=tasks_by_id,
            reviewed_items=items,
            review_rows=all_grounded,
            mode="replace_all_finding_reviews",
            host_slices_by_id={it["finding_id"]: it["host_supplied_source_slices"] for it in items},
            review_cost=dict(cost_summary, budget_journal_sha256=budget_snap["journal_sha256"]),
            upstream_provenance=proposal["source_cell"],
            cost_attribution_note=(
                "留出小批次仅补跑开放发现宿主切片复核分支；初稿、补盲及 6 项封闭命题复核均原样复用归档产物，"
                "命题判定与工具读源回执保持不变。"
            ),
        )
        hsr.write_json(out_dir / "final-delivery.json", merged["delivery"])
        hsr.write_json(out_dir / "accepted-final.json", merged["report"])
        (out_dir / "report.html").write_text(merged["html"], encoding="utf-8")

    gold_ledger = hsr.read_json(study / "gold" / "adjudication_ledger.json")
    evaluation = hsr.evaluate_review_comparison(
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
            "integrated_delivery_status_summary": merged["status_summary"] if merged else None,
        },
    )
    hsr.write_json(out_dir / "evaluation.json", evaluation)
    return {"run": run_record, "evaluation": evaluation, "merged": merged}


def _start_holdout_scripted_server(items_by_id: dict[str, dict[str, Any]]):
    """Zero-cost local OpenAI-compatible server for holdout rehearsal (`hf-XX` IDs)."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading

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
            fids = re.findall(r"================ FINDING (hf-\d+) ================", user_txt)
            reviews = []
            for idx, fid in enumerate(fids):
                it = items_by_id[fid]
                sl = it["host_supplied_source_slices"]["slices"][0]
                span_ref = f"{sl['path']}:{sl['start_line']}-{min(sl['end_line'], sl['start_line'] + 5)}"
                verdict = hsr.VALID_VERDICTS[idx % len(hsr.VALID_VERDICTS)]
                reviews.append({
                    "finding_id": fid,
                    "verdict": verdict,
                    "reason": f"留出集免费本地演练桩响应（{fid} -> {verdict}）。",
                    "evidence_spans": [span_ref],
                })
            content = json.dumps({"finding_reviews": reviews}, ensure_ascii=False)
            pt = max(100, len(user_txt) // 4)
            ct = max(40, len(content) // 4)
            raw = json.dumps({
                "id": "holdout-rehearsal",
                "object": "chat.completion",
                "model": body.get("model") or "scripted-local",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
                "usage": {
                    "prompt_tokens": pt,
                    "completion_tokens": ct,
                    "total_tokens": pt + ct,
                    "prompt_cache_hit_tokens": 0,
                    "prompt_cache_miss_tokens": pt,
                },
            }, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def rehearse_holdout_branch(study_dir: Path) -> dict[str, Any]:
    """Zero-cost local rehearsal of the unseen holdout branch + full delivery/HTML integration."""
    study = study_dir.resolve()
    verify_holdout_bundle(study)
    items = hsr.read_json(study / "public" / "findings_dataset.json")
    srv = _start_holdout_scripted_server({it["finding_id"]: it for it in items})
    try:
        res = _run_holdout_branch(
            study,
            run_name="rehearsal",
            upstream=f"http://127.0.0.1:{srv.server_port}",
            api_key="local-rehearsal-only",
            model="scripted-local",
            max_requests=6,
            max_total_tokens=150_000,
        )
    finally:
        srv.shutdown()
        srv.server_close()

    run_rec = res["run"]
    merged = res["merged"]
    if not run_rec["all_batches_ok"] or merged is None:
        raise RuntimeError("Holdout rehearsal failed to complete integrated delivery")
    s = merged["status_summary"]
    if not s["claims_review_preserved_untouched"] or not s["tool_read_audit_untouched"]:
        raise RuntimeError("Holdout rehearsal violated claim/audit immutability")

    receipt = {
        "rehearsal_verified": True,
        "proposal_sha256": run_rec["proposal_sha256"],
        "implementation_sha256": run_rec["implementation_sha256"],
        "batches_count": len(run_rec["batches"]),
        "findings_reviewed": len(run_rec["finding_reviews"]),
        "requests_used": run_rec["budget"]["requests_used"],
        "budget_journal_sha256": run_rec["budget"]["journal_sha256"],
        "integrated_status_summary": s,
    }
    hsr.write_json(study / "rehearsal" / "rehearsal-verified.json", receipt)
    return receipt


def execute_approved_holdout_branch(
    study_dir: Path,
    *,
    proposal_sha256: str,
    config_path: Path = PROJECT / "config.toml",
    model_override: str | None = None,
    disable_thinking: bool = True,
    max_requests: int = 6,
    max_total_tokens: int = 150_000,
) -> dict[str, Any]:
    """Execute one approved paid run of the unseen holdout open-finding branch."""
    study = study_dir.resolve()
    proposal = verify_holdout_bundle(study)
    if proposal["proposal_sha256"] != proposal_sha256:
        raise ValueError(f"Holdout proposal SHA-256 mismatch: expected {proposal_sha256}, got {proposal['proposal_sha256']}")
    reh_path = study / "rehearsal" / "rehearsal-verified.json"
    if not reh_path.is_file():
        raise ValueError("Must pass free local `rehearse-holdout` before `execute-approved-holdout`")
    reh = hsr.read_json(reh_path)
    if not reh.get("rehearsal_verified") or reh.get("proposal_sha256") != proposal_sha256:
        raise ValueError("Holdout rehearsal receipt does not match current frozen proposal")

    upstream, api_key, cfg_model = hsr._load_api_config(config_path)
    model = model_override or cfg_model
    extra = {"thinking": {"type": "disabled"}} if disable_thinking else None
    return _run_holdout_branch(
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
    parser = argparse.ArgumentParser(description="Open-finding review branch integration & holdout validation")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_rep = sub.add_parser("replay-dev12")
    p_rep.add_argument("--dev12-study", type=Path, required=True)
    p_rep.add_argument("--output", type=Path, required=True)
    p_rep.add_argument("--archive-root", type=Path, default=DEFAULT_ARCHIVE_ROOT)

    p_fh = sub.add_parser("freeze-holdout")
    p_fh.add_argument("--output", type=Path, required=True)
    p_fh.add_argument("--archive-root", type=Path, default=DEFAULT_ARCHIVE_ROOT)
    p_fh.add_argument("--batch-size", type=int, default=3)

    p_rh = sub.add_parser("rehearse-holdout")
    p_rh.add_argument("--study", type=Path, required=True)

    p_eh = sub.add_parser("execute-approved-holdout")
    p_eh.add_argument("--study", type=Path, required=True)
    p_eh.add_argument("--proposal-sha256", required=True)
    p_eh.add_argument("--config", type=Path, default=PROJECT / "config.toml")
    p_eh.add_argument("--model", default=None)
    p_eh.add_argument("--max-requests", type=int, default=6)
    p_eh.add_argument("--max-total-tokens", type=int, default=150_000)

    args = parser.parse_args(argv)
    if args.cmd == "replay-dev12":
        res = replay_dev12_integration(args.dev12_study, args.output, archive_root=args.archive_root)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "freeze-holdout":
        prop = freeze_holdout_branch(args.output, archive_root=args.archive_root, batch_size=args.batch_size)
        print(json.dumps({
            "output": str(args.output.resolve()),
            "proposal_sha256": prop["proposal_sha256"],
            "implementation_sha256": prop["implementation_sha256"],
            "source_cell": prop["source_cell"],
            "total_findings": prop["total_findings"],
            "gold_distribution": prop["gold_distribution"],
            "batches": prop["batches"],
        }, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "rehearse-holdout":
        rec = rehearse_holdout_branch(args.study)
        print(json.dumps(rec, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "execute-approved-holdout":
        res = execute_approved_holdout_branch(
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
