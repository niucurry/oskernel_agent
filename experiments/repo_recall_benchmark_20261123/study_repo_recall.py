"""Four-family real OS kernel benchmark (v5: Hardened Repository-Level Audit).

Evaluates two strictly disjoint, non-circular OS-judge tasks across four independent
real OS kernels (ChibiOS/RT, Contiki-NG, SC7 OS Competition Kernel, FreeRTOS-Kernel Core):
  1. Unspoiled Open-Ended Finding Discovery (`findings`): 16 real bugs, stubs,
     doc-vs-code lies, and subtle contracts hidden in files NEVER named in the prompt
     or claims (4 per family). Host checks exact read-audited span overlap (no +/-5
     padding) and conjunctive multi-concept semantic match (`keyword_groups`).
  2. Unspoiled Repository-Wide Claim Verification (`claims`): 24 self-contained
     subsystem-level propositions (6 per family: 3 True / 3 False; exact 2T/2F balance
     in every positional slot) with ZERO function/filename spoilers.

Compares four matched-budget methods under identical model, tools, and hard budget caps:
  - single_agent            : single-session exploration & reporting baseline
  - single_agent_self_check : matched-budget blind 2nd-pass self-check (no host gap queue)
  - dual_review             : author + two-pass source review (check + counterexample, sees author draft)
  - coverage_state_driven   : host symbol-graph delta coverage closure + host span backfill
                              + targeted adversarial counterexample review + targeted revision
"""
from __future__ import annotations

import argparse
import copy
import ctypes
import gzip
import html as html_lib
import inspect
import json
import multiprocessing
import os
import re
import shutil
import signal
import site
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent
PROJECT = BASE.parents[1]
PILOT_DIR = BASE.parent / "freertos_pilot_20261117"
for _p in (str(PROJECT / "src"), str(PILOT_DIR), str(BASE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from gateway import chat_endpoint
from oskernel_agent.analysis.claim_review import report_hash
from oskernel_agent.analysis.execution_evidence import digest, object_digest, parse_json, repository_inventory
from oskernel_agent.analysis.read_coverage import source_functions
from oskernel_agent.analysis.repo_coverage import (
    _IMPL_SUFFIXES,
    build_repo_symbol_graph,
    measure_repo_read_coverage,
    measure_target_symbol_recall,
    merge_read_audits,
    plan_coverage_closure,
)
from oskernel_agent.analysis.source_evidence import check_source_span
from oskernel_agent.analysis.study_results import analyze_study, task_digest, validate_protocol
from oskernel_agent.cli.recall_probe import TRIAL_AGENT, _opencode_config
from oskernel_agent.engines.llm_batch import BatchTask, run_batch_task
from oskernel_agent.engines.read_repair import verify_source_reads
from oskernel_agent.engines.request_budget import RequestBudget
from oskernel_agent.engines.request_recorder import RecordingProxy, compress_logs


def _load_catalog():
    """Host-only lazy loader for benchmark_catalog (NEVER mounted inside bwrap worker)."""
    import benchmark_catalog as _bc
    return _bc

NATIVE = Path.home() / ".local/lib/node_modules/opencode-ai/bin/.opencode"
# Isolated bwrap container mount point shared with observed_opencode.py security boundary.
WORK = Path("/tmp/freertos-pilot")
SRC = Path("/inputs/repo")

LIMITS = {
    "max_requests": 60,
    "max_total_tokens": 2_400_000,
    "max_prompt_tokens": 114_688,
    "max_completion_tokens": 12_288,
    "reservation_prompt_tokens": 131_072,
    "wall_seconds": 840,
    "session_seconds": 360,
}

METHODS: dict[str, dict] = {
    "single_agent": {
        "role": "baseline_single_agent",
        "bounded_initial": False,
        "self_check": False,
        "coverage_closure_rounds": 0,
        "planner_policy": "none",
        "review_mode": "none",
        "review_findings": False,
        "enable_revision": False,
    },
    "single_agent_self_check": {
        "role": "baseline_single_agent_self_check",
        "bounded_initial": False,
        "self_check": True,
        "coverage_closure_rounds": 0,
        "planner_policy": "none",
        "review_mode": "none",
        "review_findings": False,
        "enable_revision": False,
    },
    "dual_review": {
        # Note: Two-pass independent source review (`check` + `counterexample`) over the author's draft;
        # reviewers inspect source directly but see author verdicts/citations (not blind to author).
        "role": "baseline_dual_review",
        "bounded_initial": False,
        "self_check": False,
        "coverage_closure_rounds": 0,
        "planner_policy": "none",
        "review_mode": "dual_blind",
        "review_findings": False,
        "enable_revision": False,
    },
    "coverage_state_driven": {
        "role": "candidate_coverage_state_driven",
        "bounded_initial": True,
        "self_check": False,
        "coverage_closure_rounds": 2,
        "planner_policy": "evidence_state",
        "review_mode": "targeted_counterexample",
        "review_findings": True,
        "enable_revision": True,
    },
}

# Single-factor controlled planner ablation suite: holds bounded initial scan, sharded fresh-context
# closure sessions, prompt templates, merge/retraction, <16 request verification reserve,
# counterexample review, and targeted revision 100% constant, varying ONLY `planner_policy`.
PLANNER_ABLATION_METHODS: dict[str, dict] = {
    "sharded_sequential": {
        "role": "ablation_planner_sequential_chunks",
        "bounded_initial": True,
        "self_check": False,
        "coverage_closure_rounds": 2,
        "planner_policy": "sequential_chunks",
        "review_mode": "targeted_counterexample",
        "review_findings": True,
        "enable_revision": True,
    },
    "sharded_random_unread": {
        "role": "ablation_planner_random_unread",
        "bounded_initial": True,
        "self_check": False,
        "coverage_closure_rounds": 2,
        "planner_policy": "random_unread",
        "review_mode": "targeted_counterexample",
        "review_findings": True,
        "enable_revision": True,
    },
    "sharded_graph_hubs_only": {
        "role": "ablation_planner_graph_hubs_only",
        "bounded_initial": True,
        "self_check": False,
        "coverage_closure_rounds": 2,
        "planner_policy": "graph_hubs_only",
        "review_mode": "targeted_counterexample",
        "review_findings": True,
        "enable_revision": True,
    },
    "coverage_state_driven": METHODS["coverage_state_driven"],
}

# Local dev prototype methods (isolated from frozen main & planner_ablation suites).
DEV_PROTOTYPE_METHODS: dict[str, dict] = {
    "closure_delta_coalesced": {
        "role": "prototype_closure_delta_coalesced",
        "bounded_initial": True,
        "self_check": False,
        "coverage_closure_rounds": 3,
        "planner_policy": "evidence_state_coalesced",
        "closure_output_mode": "delta",
        "closure_max_files_per_batch": 4,
        "closure_max_ranges": 12,
        "closure_max_lines": 1600,
        "review_mode": "targeted_counterexample",
        "review_findings": True,
        "enable_revision": True,
    },
    "closure_delta_coalesced_capped": {
        "role": "prototype_closure_delta_coalesced_capped",
        "bounded_initial": True,
        "self_check": False,
        "coverage_closure_rounds": 3,
        "planner_policy": "evidence_state_coalesced",
        "closure_output_mode": "delta",
        "closure_max_files_per_batch": 4,
        "closure_max_ranges": 12,
        "closure_max_lines": 1600,
        "closure_max_requests_per_round": 9,
        "closure_wrapup_reserve": 2,
        "review_mode": "targeted_counterexample",
        "review_findings": True,
        "enable_revision": True,
    },
    "sharded_sequential": PLANNER_ABLATION_METHODS["sharded_sequential"],
    "coverage_state_driven": METHODS["coverage_state_driven"],
}

ALL_METHODS: dict[str, dict] = {**METHODS, **PLANNER_ABLATION_METHODS, **DEV_PROTOTYPE_METHODS}


def methods_for_suite(suite: str = "main") -> dict[str, dict]:
    if suite == "main":
        return METHODS
    if suite == "planner_ablation":
        return PLANNER_ABLATION_METHODS
    if suite == "dev_closure_prototype":
        return DEV_PROTOTYPE_METHODS
    raise ValueError(f"Unknown suite {suite!r}; expected 'main', 'planner_ablation', or 'dev_closure_prototype'")


def _compact_draft(report: dict) -> dict:
    """Compact prior report for delta/self-check/revision sessions without dropping claims or index."""
    return {
        "overview": report.get("overview", ""),
        "modules": report.get("modules") or [],
        "findings": [
            {"location": f.get("location", ""), "title": f.get("title", "")}
            for f in (report.get("findings") or []) if isinstance(f, dict)
        ],
        "claims": report.get("claims") or [],
    }


def _compact_draft_for_delta(report: dict) -> dict:
    """Minimal prior state for delta-only closure rounds (omits overview and verbose module prose)."""
    covered_files = sorted({
        str(p).strip()
        for m in (report.get("modules") or [])
        if isinstance(m, dict)
        for p in (m.get("file_paths") or [])
        if isinstance(p, str) and p.strip()
    })
    return {
        "covered_module_files": covered_files,
        "existing_findings": [
            {"location": f.get("location", ""), "title": f.get("title", "")}
            for f in (report.get("findings") or []) if isinstance(f, dict)
        ],
        "current_claims": [
            {
                "item_id": c.get("item_id", ""),
                "verdict": c.get("verdict", "unknown"),
                "evidence_spans": c.get("evidence_spans") or [],
                "rationale": c.get("rationale", ""),
            }
            for c in (report.get("claims") or []) if isinstance(c, dict)
        ],
    }


_SPAN_RE = re.compile(r"^(?P<path>.+?):(?P<lo>\d+)(?:-(?P<hi>\d+))?$")


def _parse_location_span(loc: str) -> tuple[str, int, int] | None:
    m = _SPAN_RE.match(str(loc or "").strip())
    if not m:
        return None
    lo = int(m.group("lo"))
    hi = int(m.group("hi")) if m.group("hi") else lo
    if lo > hi:
        lo, hi = hi, lo
    return (m.group("path").strip(), lo, hi)


def _spans_jaccard_duplicate(a: tuple[str, int, int], b: tuple[str, int, int]) -> bool:
    """True if two same-file spans are duplicates (Jaccard line overlap >= 0.5)."""
    if a[0] != b[0]:
        return False
    ov = min(a[2], b[2]) - max(a[1], b[1]) + 1
    if ov <= 0:
        return False
    union_len = (a[2] - a[1] + 1) + (b[2] - b[1] + 1) - ov
    return ov * 2 >= union_len


def _char_bigrams(text: str) -> set[str]:
    norm = re.sub(r"\s+", "", str(text or "").casefold())
    if len(norm) < 2:
        return {norm} if norm else set()
    return {norm[i:i + 2] for i in range(len(norm) - 1)}


def _bigram_jaccard(a: str, b: str) -> float:
    ba, bb = _char_bigrams(a), _char_bigrams(b)
    if not ba or not bb:
        return 0.0
    return len(ba & bb) / len(ba | bb)


def _findings_are_duplicate(a: dict, b: dict) -> bool:
    """True iff two findings describe the same fact (exact match OR overlapping span + similar text).

    Distinct findings citing the same line range (e.g. two independent contracts inside one
    function) have low text similarity and MUST BOTH be preserved!
    """
    loc_a, title_a = str(a.get("location") or "").strip(), str(a.get("title") or "").strip()
    loc_b, title_b = str(b.get("location") or "").strip(), str(b.get("title") or "").strip()
    if loc_a == loc_b and title_a == title_b:
        return True
    sp_a, sp_b = _parse_location_span(loc_a), _parse_location_span(loc_b)
    if sp_a is None or sp_b is None or not _spans_jaccard_duplicate(sp_a, sp_b):
        return False
    title_sim = _bigram_jaccard(title_a, title_b)
    full_sim = _bigram_jaccard(
        title_a + " " + str(a.get("description") or ""),
        title_b + " " + str(b.get("description") or ""),
    )
    return full_sim >= 0.22 or title_sim >= 0.45


def _finding_matches_retraction(finding: dict, spec: str) -> bool:
    """Return True if `finding` matches a `path:lo-hi` or `path:lo-hi|title` retraction entry."""
    raw = str(spec or "").strip()
    if not raw:
        return False
    loc_part, _, title_part = raw.partition("|")
    loc_part = loc_part.strip()
    title_part = title_part.strip()
    loc_f = str(finding.get("location") or "").strip()
    title_f = str(finding.get("title") or "").strip()
    title_ok = (
        not title_part
        or title_part.casefold() in title_f.casefold()
        or _bigram_jaccard(title_f, title_part) >= 0.35
    )
    if loc_part and loc_part == loc_f and title_ok:
        return True
    sp_f, sp_r = _parse_location_span(loc_f), _parse_location_span(loc_part)
    if sp_f is not None and sp_r is not None and _spans_jaccard_duplicate(sp_f, sp_r) and title_ok:
        return True
    return False


def _merge_findings(
    prior: list[dict] | None,
    current: list[dict] | None,
    *,
    retracted: list[str] | None = None,
) -> list[dict]:
    """Merge findings across sessions while honoring explicit `retracted` specs and collapsing paraphrases."""
    retracted_specs = [str(r) for r in (retracted or []) if isinstance(r, str) and r.strip()]
    prior_kept = [
        pf for pf in (prior or [])
        if isinstance(pf, dict) and not any(_finding_matches_retraction(pf, r) for r in retracted_specs)
    ]
    merged: list[dict] = []
    for src in (current or [], prior_kept):
        for f in src:
            if not isinstance(f, dict):
                continue
            if any(_findings_are_duplicate(f, prev) for prev in merged):
                continue
            merged.append(f)
    return merged


def _finding_review_key(finding: dict) -> str:
    """Bind a review to the exact finding text; an edited finding must not inherit support."""
    return object_digest({k: finding.get(k, "") for k in ("location", "title", "category", "description")})


def _merge_modules(prior: list[dict] | None, current: list[dict] | None) -> list[dict]:
    """Preserve prior module coverage if a later revision narrows the modules list."""
    cur_list = [m for m in (current or []) if isinstance(m, dict)]
    cur_files = {p for m in cur_list for p in (m.get("file_paths") or [])}
    out = list(cur_list)
    for m in (prior or []):
        if not isinstance(m, dict):
            continue
        extra = [p for p in (m.get("file_paths") or []) if p not in cur_files]
        if extra:
            out.append(m)
            cur_files.update(extra)
    return out


def _audit_matches_repo(audit: dict, repo: Path | None) -> bool:
    """Return True iff `audit` has >=1 valid returned range matching current `repo` file bytes."""
    if repo is None:
        return bool(audit.get("files"))
    root = repo.resolve()
    for f in audit.get("files") or []:
        if not isinstance(f, dict):
            continue
        rel = f.get("path")
        if not isinstance(rel, str) or not rel:
            continue
        ranges = [
            rng for rng in (f.get("returned_ranges") or [])
            if isinstance(rng, (list, tuple)) and len(rng) == 2 and int(rng[1]) >= int(rng[0]) >= 1
        ]
        if not ranges:
            continue
        try:
            p = (root / rel).resolve()
            p.relative_to(root)
            current_sha = digest(p.read_bytes())
        except (OSError, ValueError):
            continue
        if f.get("sha256") == current_sha:
            return True
    return False


def _is_valid_author_audit(audit: object, *, repo: Path | None = None, skip: dict | None = None) -> bool:
    """Return True iff `audit` is a real host-audited author read receipt bound to `repo`."""
    if not isinstance(audit, dict) or audit is skip:
        return False
    if not audit.get("files"):
        return False
    batch_id = str(audit.get("batch_id") or "")
    if "-review-" in batch_id or batch_id.endswith("-repair"):
        return False
    if audit.get("stream_status") not in {"complete", "partial"}:
        return False
    return _audit_matches_repo(audit, repo)


def _collect_author_audits(task: BatchTask, *, repo: Path | None = None, skip: dict | None = None) -> list[dict]:
    """Collect valid host author read audits from a BatchTask (including failed delivery attempts)."""
    collected: list[dict] = []
    seen_ids: set[int] = set()
    seen_run_ids: set[str] = set()
    candidates = list(getattr(task, "read_audit_runs", None) or [])
    res_audit = getattr(task, "result_read_audit", None)
    if res_audit is not None:
        candidates.append(res_audit)
    for audit in candidates:
        if not _is_valid_author_audit(audit, repo=repo, skip=skip):
            continue
        rid = audit.get("run_id")
        if id(audit) in seen_ids or (isinstance(rid, str) and rid and rid in seen_run_ids):
            continue
        seen_ids.add(id(audit))
        if isinstance(rid, str) and rid:
            seen_run_ids.add(rid)
        collected.append(audit)
    return collected


def _audit_returned_lines_by_path(audit: dict | None) -> dict[str, set[int]]:
    """Map relative file path -> set of 1-based line numbers returned in `audit`."""
    out: dict[str, set[int]] = {}
    for finfo in (audit or {}).get("files") or []:
        if not isinstance(finfo, dict):
            continue
        rel = str(finfo.get("path") or "").strip()
        if not rel:
            continue
        lines = out.setdefault(rel, set())
        for rng in finfo.get("returned_ranges") or []:
            if isinstance(rng, (list, tuple)) and len(rng) == 2:
                lo, hi = int(rng[0]), int(rng[1])
                if hi >= lo >= 1:
                    lines.update(range(lo, hi + 1))
    return out


def _claim_cites_newly_returned_lines(
    verified_spans: list[dict],
    prev_audit: dict | None,
    round_audit: dict | None,
) -> list[str]:
    """Return verified span refs that cover >=1 line newly read in `round_audit` (not in `prev_audit`)."""
    if not verified_spans or not round_audit:
        return []
    prev_lines = _audit_returned_lines_by_path(prev_audit)
    round_lines = _audit_returned_lines_by_path(round_audit)
    new_refs: list[str] = []
    for sp in verified_spans:
        path = str(sp.get("path") or "")
        lo, hi = int(sp.get("start_line") or 0), int(sp.get("end_line") or 0)
        if not path or hi < lo or lo < 1:
            continue
        newly_read = (set(range(lo, hi + 1)) & round_lines.get(path, set())) - prev_lines.get(path, set())
        if newly_read:
            new_refs.append(str(sp.get("ref") or f"{path}:{lo}-{hi}"))
    return new_refs


def _merge_closure_claims(
    repo: Path,
    prev_claims: list[dict],
    cand_claims: list[dict],
    prev_audit: dict | None,
    round_audit: dict | None,
    merged_after_audit: dict | None,
    *,
    round_num: int,
) -> tuple[list[dict], dict]:
    """Merge closure claims while blocking ungrounded/unknown regressions and recording bilateral conflicts.

    Rules:
      - Previously `unknown` or ungrounded claims can always be upgraded to grounded answers.
      - Unchanged verdicts on grounded claims accept grounded enrichments (e.g. extra spans),
        while rejecting grounding regressions.
      - Regressing an already-grounded `true`/`false` verdict to `unknown` or to ungrounded spans
        is blocked (`blocked_flips`), preserving the prior grounded verdict.
      - Grounded `true <-> false` flips are accepted BOTH when citing newly returned lines
        (`accepted_with_new_evidence`) AND when legitimately re-interpreting already-read source
        (`accepted_reinterpretation`, avoiding locking in initial misreadings!). In BOTH cases,
        both competing versions are recorded in `contested_claims` for independent bilateral
        counterexample adjudication downstream.
    """
    prev_grounding = verify_claim_spans(repo, prev_audit, prev_claims)
    cand_grounding = verify_claim_spans(repo, merged_after_audit, cand_claims)
    cand_by_id = {c["item_id"]: c for c in cand_claims}

    merged: list[dict] = []
    accepted_flips: list[dict] = []
    accepted_reinterpretations: list[dict] = []
    blocked_flips: list[dict] = []
    contested_claims: list[dict] = []
    preserved_grounding_regressions: list[str] = []

    for prev_c in prev_claims:
        cid = prev_c["item_id"]
        cand_c = cand_by_id.get(cid)
        if cand_c is None:
            merged.append(copy.deepcopy(prev_c))
            continue
        prev_v = prev_c["verdict"]
        cand_v = cand_c["verdict"]
        prev_ok = prev_v in {"true", "false"} and prev_grounding[cid]["grounded"]
        cand_ok = cand_v in {"true", "false"} and cand_grounding[cid]["grounded"]

        if not prev_ok:
            if cand_ok or prev_v == "unknown":
                merged.append(cand_c)
            else:
                merged.append(copy.deepcopy(prev_c))
            continue

        if cand_v == prev_v:
            if cand_ok:
                merged.append(cand_c)
            else:
                merged.append(copy.deepcopy(prev_c))
                preserved_grounding_regressions.append(cid)
            continue

        # Attempted flip of an already-grounded true/false claim.
        if cand_ok:
            new_spans = _claim_cites_newly_returned_lines(
                cand_grounding[cid]["verified_spans"], prev_audit, round_audit
            )
            merged.append(cand_c)
            status = "accepted_with_new_evidence" if new_spans else "accepted_reinterpretation"
            record = {
                "item_id": cid,
                "round": round_num,
                "status": status,
                "previous_verdict": prev_v,
                "previous_rationale": prev_c["rationale"],
                "previous_evidence_spans": list(prev_c.get("evidence_spans") or []),
                "new_verdict": cand_v,
                "new_rationale": cand_c["rationale"],
                "new_evidence_spans": list(cand_c.get("evidence_spans") or []),
                "new_evidence_spans_with_new_lines": new_spans,
            }
            contested_claims.append(record)
            if new_spans:
                accepted_flips.append(record)
            else:
                accepted_reinterpretations.append(record)
        else:
            merged.append(copy.deepcopy(prev_c))
            blocked_rec = {
                "item_id": cid,
                "round": round_num,
                "status": "blocked_ungrounded_or_unknown",
                "kept_verdict": prev_v,
                "proposed_verdict": cand_v,
                "proposed_rationale": cand_c["rationale"],
                "proposed_evidence_spans": list(cand_c.get("evidence_spans") or []),
                "reason": "proposed_unknown" if cand_v == "unknown" else "proposed_ungrounded",
            }
            blocked_flips.append(blocked_rec)
            contested_claims.append(blocked_rec)

    return merged, {
        "accepted_flips": accepted_flips,
        "accepted_reinterpretations": accepted_reinterpretations,
        "blocked_flips": blocked_flips,
        "contested_claims": contested_claims,
        "preserved_grounding_regressions": preserved_grounding_regressions,
    }


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def read_json(path: Path):
    return parse_json(path.read_bytes())


def validate_report_shape(result: object, expected_ids: list[str]) -> bool | str:
    if not isinstance(result, dict):
        return "顶层必须是 JSON 对象"
    if not isinstance(result.get("overview"), str) or not result["overview"].strip():
        return "缺少非空字符串 overview"
    modules = result.get("modules")
    if not isinstance(modules, list) or not modules:
        return "缺少非空 modules 数组"
    for i, m in enumerate(modules):
        if (not isinstance(m, dict)
                or not isinstance(m.get("name"), str) or not m["name"].strip()
                or not isinstance(m.get("summary"), str) or not m["summary"].strip()
                or not isinstance(m.get("file_paths"), list)
                or not all(
                    isinstance(p, str)
                    and p.strip()
                    and not any(bad in p for bad in ('"', "'", "\n", "\r"))
                    for p in m["file_paths"]
                )):
            return f"modules[{i}] 格式无效（需 name、summary、无引号/换行的 file_paths 字符串数组）"
    findings = result.get("findings")
    if not isinstance(findings, list):
        return "缺少 findings 数组（可为空数组，每条含 title、category、location、description）"
    for i, f in enumerate(findings):
        if (not isinstance(f, dict)
                or not isinstance(f.get("title"), str) or not f["title"].strip() or "\n" in f["title"]
                or not isinstance(f.get("category"), str) or not f["category"].strip()
                or not isinstance(f.get("location"), str) or not f["location"].strip() or "\n" in f["location"]
                or not isinstance(f.get("description"), str) or not f["description"].strip()):
            return f"findings[{i}] 格式无效（需单行 title、非空 category、单行 location(path:start-end) 与 description）"
    claims = result.get("claims")
    if not isinstance(claims, list) or len(claims) != len(expected_ids):
        return f"claims 须恰好包含 {len(expected_ids)} 条（每个命题 1 条）"
    seen = set()
    for c in claims:
        if not isinstance(c, dict):
            return "claims 条目必须是对象"
        cid = c.get("item_id")
        if not isinstance(cid, str) or cid in seen:
            return f"item_id 无效或重复：{cid}"
        seen.add(cid)
        if c.get("verdict") not in {"true", "false", "unknown"}:
            return f"{cid} 的 verdict 必须是 true/false/unknown 之一"
        if not isinstance(c.get("rationale"), str) or not c["rationale"].strip():
            return f"{cid} 缺少 rationale 说明"
        spans = c.get("evidence_spans")
        if (not isinstance(spans, list)
                or not all(
                    isinstance(s, str)
                    and s.strip()
                    and not any(bad in s for bad in ('"', "'", "\n", "\r"))
                    for s in spans
                )):
            return f"{cid} 的 evidence_spans 必须是单行无引号的 path:start-end 字符串数组"
        if c["verdict"] in {"true", "false"} and not spans:
            return f"{cid} 给出 {c['verdict']} 结论时至少须提供 1 条 evidence_spans（path:start-end）"
    if sorted(seen) != sorted(expected_ids):
        return "claims 的 item_id 集合与题目清单不完全一致"
    retracted = result.get("retracted_findings")
    if retracted is not None:
        if (not isinstance(retracted, list)
                or not all(
                    isinstance(s, str)
                    and s.strip()
                    and not any(bad in s for bad in ('"', "'", "\n", "\r"))
                    for s in retracted
                )):
            return "retracted_findings 若提供必须是无引号/换行的单行字符串数组"
    return True


def validate_closure_delta_shape(result: object, expected_ids: list[str]) -> bool | str:
    """Validate delta-only closure output (only new findings, optional new_modules/updated_claims/retracted_findings)."""
    if not isinstance(result, dict):
        return "顶层必须是 JSON 对象"
    if "claims" in result and "updated_claims" not in result:
        return "增量补盲请使用 updated_claims（仅列变更或补齐的命题），勿输出完整 claims"
    if "modules" in result and "new_modules" not in result:
        return "增量补盲请使用 new_modules（仅列新增模块），勿输出完整 modules"
    findings = result.get("findings")
    if not isinstance(findings, list):
        return "缺少 findings 数组（可为空数组，每条含 title、category、location、description）"
    for i, f in enumerate(findings):
        if (not isinstance(f, dict)
                or not isinstance(f.get("title"), str) or not f["title"].strip() or "\n" in f["title"]
                or not isinstance(f.get("category"), str) or not f["category"].strip()
                or not isinstance(f.get("location"), str) or not f["location"].strip() or "\n" in f["location"]
                or not isinstance(f.get("description"), str) or not f["description"].strip()):
            return f"findings[{i}] 格式无效（需单行 title、非空 category、单行 location(path:start-end) 与 description）"
    new_modules = result.get("new_modules")
    if new_modules is not None:
        if not isinstance(new_modules, list):
            return "new_modules 若提供必须是数组（可为空数组）"
        for i, m in enumerate(new_modules):
            if (not isinstance(m, dict)
                    or not isinstance(m.get("name"), str) or not m["name"].strip()
                    or not isinstance(m.get("summary"), str) or not m["summary"].strip()
                    or not isinstance(m.get("file_paths"), list)
                    or not all(
                        isinstance(p, str)
                        and p.strip()
                        and not any(bad in p for bad in ('"', "'", "\n", "\r"))
                        for p in m["file_paths"]
                    )):
                return f"new_modules[{i}] 格式无效（需 name、summary、无引号/换行的 file_paths 字符串数组）"
    updated_claims = result.get("updated_claims")
    if updated_claims is not None:
        if not isinstance(updated_claims, list):
            return "updated_claims 若提供必须是数组（无变更时可为空数组）"
        expected_set = set(expected_ids)
        seen: set[str] = set()
        for c in updated_claims:
            if not isinstance(c, dict):
                return "updated_claims 条目必须是对象"
            cid = c.get("item_id")
            if not isinstance(cid, str) or cid not in expected_set or cid in seen:
                return f"updated_claims 中 item_id 无效或重复：{cid}"
            seen.add(cid)
            if c.get("verdict") not in {"true", "false", "unknown"}:
                return f"{cid} 的 verdict 必须是 true/false/unknown 之一"
            if not isinstance(c.get("rationale"), str) or not c["rationale"].strip():
                return f"{cid} 缺少 rationale 说明"
            spans = c.get("evidence_spans")
            if (not isinstance(spans, list)
                    or not all(
                        isinstance(s, str)
                        and s.strip()
                        and not any(bad in s for bad in ('"', "'", "\n", "\r"))
                        for s in spans
                    )):
                return f"{cid} 的 evidence_spans 必须是单行无引号的 path:start-end 字符串数组"
            if c["verdict"] in {"true", "false"} and not spans:
                return f"{cid} 给出 {c['verdict']} 结论时至少须提供 1 条 evidence_spans（path:start-end）"
    retracted = result.get("retracted_findings")
    if retracted is not None:
        if (not isinstance(retracted, list)
                or not all(
                    isinstance(s, str)
                    and s.strip()
                    and not any(bad in s for bad in ('"', "'", "\n", "\r"))
                    for s in retracted
                )):
            return "retracted_findings 若提供必须是无引号/换行的单行字符串数组"
    return True


def validate_review_shape(
    result: object,
    expected_ids: list[str],
    expected_finding_ids: list[str] | None = None,
) -> bool | str:
    if not isinstance(result, dict):
        return "复核输出必须是 JSON 对象"
    rows = result.get("reviews")
    if not isinstance(rows, list) or len(rows) != len(expected_ids):
        return f"reviews 须恰好包含 {len(expected_ids)} 条"
    seen = set()
    for r in rows:
        if not isinstance(r, dict):
            return "reviews 条目必须是对象"
        cid = r.get("item_id")
        if not isinstance(cid, str) or cid in seen:
            return f"复核 item_id 无效或重复：{cid}"
        seen.add(cid)
        if r.get("verdict") not in {"supported", "contradicted", "insufficient"}:
            return f"{cid} 复核 verdict 必须是 supported/contradicted/insufficient"
        if not isinstance(r.get("reason"), str) or not r["reason"].strip():
            return f"{cid} 缺少复核 reason"
        spans = r.get("evidence_spans")
        if not isinstance(spans, list) or not all(isinstance(s, str) for s in spans):
            return f"{cid} 的 evidence_spans 必须是 path:start-end 字符串数组"
    if sorted(seen) != sorted(expected_ids):
        return "复核 item_id 集合与待核对列表不完全一致"
    if expected_finding_ids or "finding_reviews" in result:
        expected_finding_ids = expected_finding_ids or []
        frows = result.get("finding_reviews")
        if not isinstance(frows, list) or len(frows) != len(expected_finding_ids):
            return f"finding_reviews 须恰好包含 {len(expected_finding_ids)} 条"
        fseen = set()
        for fr in frows:
            if not isinstance(fr, dict):
                return "finding_reviews 条目必须是对象"
            fid = fr.get("finding_id")
            if not isinstance(fid, str) or fid in fseen:
                return f"复核 finding_id 无效或重复：{fid}"
            fseen.add(fid)
            if fr.get("verdict") not in {"supported", "contradicted", "insufficient"}:
                return f"{fid} 复核 verdict 必须是 supported/contradicted/insufficient"
            if not isinstance(fr.get("reason"), str) or not fr["reason"].strip():
                return f"{fid} 缺少复核 reason"
            spans = fr.get("evidence_spans")
            if not isinstance(spans, list) or not all(isinstance(s, str) for s in spans):
                return f"{fid} 的 evidence_spans 必须是 path:start-end 字符串数组"
        if sorted(fseen) != sorted(expected_finding_ids):
            return "finding_reviews 的 finding_id 集合与待核对列表不完全一致"
    return True


_CONSISTENCY_NEG_RE = re.compile(
    r"(不|未|无|非|没有|不能|不会|并非|缺少|缺失|停止|中断|不完整|仅提升直接|仅一层|失败|\bnot\b|\bnever\b|\bno\b|\bwithout\b)",
    re.I,
)


def check_module_claim_consistency(
    report: dict,
    tasks_by_id: dict[str, str] | None = None,
    grounding: dict[str, dict] | None = None,
) -> list[dict]:
    """Detect internal semantic contradictions between `modules` summaries and `claims` verdicts."""
    stmt_map = dict(tasks_by_id or {})
    modules = [m for m in (report.get("modules") or []) if isinstance(m, dict)]
    claims = [c for c in (report.get("claims") or []) if isinstance(c, dict)]
    warnings: list[dict] = []

    for c in claims:
        cid = str(c.get("item_id") or "")
        verdict = c.get("verdict")
        if verdict not in {"true", "false"}:
            continue
        stmt = str(stmt_map.get(cid) or c.get("statement") or "").strip()
        if not stmt:
            continue
        c_files: set[str] = set()
        if grounding and cid in grounding:
            for sp in grounding[cid].get("verified_spans") or []:
                if sp.get("path"):
                    c_files.add(str(sp["path"]))
        if not c_files:
            for ref in c.get("evidence_spans") or []:
                parsed = _parse_location_span(ref)
                if parsed is not None:
                    c_files.add(parsed[0])
        if not c_files:
            continue

        core_stmt = stmt.split("而非")[0].strip()
        stmt_has_neg = bool(_CONSISTENCY_NEG_RE.search(core_stmt))

        for m in modules:
            m_files = set(m.get("file_paths") or [])
            if not (m_files & c_files):
                continue
            for sent in re.split(r"[。；;!\n]+", str(m.get("summary") or "")):
                sent_clean = sent.strip()
                if len(sent_clean) < 8:
                    continue
                core_sent = sent_clean.split("而非")[0].strip()
                sim = _bigram_jaccard(core_sent, core_stmt)
                if sim < 0.14:
                    continue
                sent_has_neg = bool(_CONSISTENCY_NEG_RE.search(core_sent))
                if verdict == "false" and not stmt_has_neg and not sent_has_neg:
                    warnings.append({
                        "item_id": cid,
                        "module_name": str(m.get("name") or ""),
                        "claim_verdict": verdict,
                        "kind": "affirmative_module_vs_false_claim",
                        "similarity": round(sim, 4),
                        "module_excerpt": sent_clean,
                    })
                    break
                if verdict == "true" and not stmt_has_neg and sent_has_neg and sim >= 0.20:
                    warnings.append({
                        "item_id": cid,
                        "module_name": str(m.get("name") or ""),
                        "claim_verdict": verdict,
                        "kind": "negated_module_vs_true_claim",
                        "similarity": round(sim, 4),
                        "module_excerpt": sent_clean,
                    })
                    break
    return warnings


def prepare_findings_for_review(
    repo: Path,
    audit: dict | None,
    graph: dict,
    findings: list[dict],
    *,
    max_items: int = 12,
) -> tuple[list[dict], list[dict], list[dict]]:
    """Filter span-traceable findings and build high-risk review payloads with enclosing + callee spans."""
    span_verified: list[dict] = []
    unverified: list[dict] = []
    functions = graph.get("functions") or {}
    callees_map = graph.get("callees") or {}

    for f in findings or []:
        if not isinstance(f, dict):
            continue
        loc = str(f.get("location") or "").strip()
        sp, err = check_source_span(repo, audit, loc)
        if sp is None:
            unverified.append({"finding": f, "error": err})
            continue
        span_verified.append(dict(f, location=sp["ref"]))

    cat_rank = {"bug": 0, "concurrency": 1, "stub": 2}
    indexed = list(enumerate(span_verified))
    high_risk = [
        (idx, f) for idx, f in indexed
        if str(f.get("category") or "").strip().lower() in cat_rank
    ]
    if not high_risk:
        high_risk = indexed[:min(4, max_items)]
    high_risk.sort(key=lambda pair: (
        cat_rank.get(str(pair[1].get("category") or "").strip().lower(), 3),
        pair[0],
    ))

    payload: list[dict] = []
    for slot, (orig_idx, f) in enumerate(high_risk[:max_items]):
        parsed = _parse_location_span(f["location"])
        enclosing: list[str] = []
        callee_spans: list[str] = []
        if parsed is not None:
            fpath, flo, fhi = parsed
            for fn_id, fn in functions.items():
                if fn["path"] == fpath and fn["start_line"] <= fhi and flo <= fn["end_line"]:
                    disp = fn.get("qualified_symbol") or fn["symbol"]
                    tag = f"{fpath}:{fn['start_line']}-{fn['end_line']} ({disp})"
                    if tag not in enclosing:
                        enclosing.append(tag)
                    for cid in callees_map.get(fn_id, []):
                        cfn = functions.get(cid)
                        if not cfn:
                            continue
                        cdisp = cfn.get("qualified_symbol") or cfn["symbol"]
                        ctag = f"{cfn['path']}:{cfn['start_line']}-{cfn['end_line']} ({cdisp})"
                        if ctag not in callee_spans and len(callee_spans) < 8:
                            callee_spans.append(ctag)
        payload.append({
            "finding_id": f"finding-{slot:02d}",
            "_orig_index": orig_idx,
            "category": f.get("category", ""),
            "title": f.get("title", ""),
            "location": f["location"],
            "description": f.get("description", ""),
            "enclosing_functions": enclosing,
            "callee_functions": callee_spans,
        })
    return span_verified, unverified, payload


def verify_claim_spans(repo: Path, audit: dict | None, claims: list[dict]) -> dict[str, dict]:
    """Host-check every claim's evidence_spans via check_source_span (verbatim backfill)."""
    out: dict[str, dict] = {}
    for c in claims:
        cid = c["item_id"]
        verified = []
        errors = []
        enclosing: list[str] = []
        seen_enc = set()
        for raw_ref in c.get("evidence_spans") or []:
            span, err = check_source_span(repo, audit, raw_ref)
            if span is not None:
                verified.append({
                    "ref": span["ref"],
                    "path": span["path"],
                    "start_line": span["start_line"],
                    "end_line": span["end_line"],
                    "quote": span["quote"],
                })
                inv = source_functions(repo, span["path"])
                for f in inv.get("functions") or []:
                    if f["start_line"] <= span["end_line"] and span["start_line"] <= f["end_line"]:
                        disp = f.get("qualified_symbol") or f["symbol"]
                        tag = f"{span['path']}:{f['start_line']}-{f['end_line']} ({disp})"
                        if tag not in seen_enc:
                            seen_enc.add(tag)
                            enclosing.append(tag)
            else:
                errors.append({"ref": raw_ref, "error": err})
        grounded = bool(verified) and not errors
        out[cid] = {
            "item_id": cid,
            "verdict": c["verdict"],
            "grounded": grounded,
            "verified_spans": verified,
            "enclosing_functions": enclosing,
            "span_errors": errors,
        }
    return out


def evaluate_open_discovery(
    repo: Path,
    audit: dict | None,
    findings: list[dict],
    open_targets: list[dict],
) -> dict:
    """Deterministically evaluate unspoiled open-ended finding discovery on host.

    A finding counts ONLY if its cited `location` passes `check_source_span` against the
    arm's own host `read_audit` (proving the code was genuinely read, never fabricated!).
    Target matching uses exact line-span overlap (NO +/-5 slack) and conjunctive
    `keyword_groups` (ALL concept groups must match at least one synonym).
    """
    verified_findings = []
    ungrounded_findings = 0
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        loc = str(f.get("location") or "").strip()
        span, err = check_source_span(repo, audit, loc)
        if span is not None:
            verified_findings.append({
                "title": str(f.get("title") or ""),
                "category": str(f.get("category") or ""),
                "description": str(f.get("description") or ""),
                "path": span["path"],
                "start_line": span["start_line"],
                "end_line": span["end_line"],
                "ref": span["ref"],
            })
        else:
            ungrounded_findings += 1

    unique_spans: list[tuple[str, int, int]] = []
    deduped_findings: list[dict] = []
    for vf in verified_findings:
        sp = (vf["path"], vf["start_line"], vf["end_line"])
        if not any(_spans_jaccard_duplicate(sp, prev) for prev in unique_spans):
            unique_spans.append(sp)
        vf_as_finding = {"location": vf["ref"], "title": vf["title"], "description": vf["description"]}
        if not any(_findings_are_duplicate(vf_as_finding, prev) for prev in deduped_findings):
            deduped_findings.append(vf_as_finding)

    target_results = []
    span_hits = 0
    semantic_hits = 0
    for tgt in open_targets:
        t_path = tgt["path"]
        t_lo, t_hi = int(tgt["start_line"]), int(tgt["end_line"])
        groups = tgt.get("keyword_groups")
        if groups:
            norm_groups = [[k.casefold() for k in grp] for grp in groups if grp]
        else:
            kws = [k.casefold() for k in tgt.get("keywords_any") or []]
            norm_groups = [kws] if kws else []
        forbidden = [re.compile(pat, re.I) for pat in tgt.get("forbidden_patterns") or []]
        overlapping = [
            vf for vf in verified_findings
            if vf["path"] == t_path and vf["start_line"] <= t_hi and t_lo <= vf["end_line"]
        ]
        hit_span = bool(overlapping)
        hit_sem = False
        matched_ref = None
        for vf in overlapping:
            raw_blob = vf["title"] + " " + vf["description"]
            blob = raw_blob.casefold()
            if (
                norm_groups
                and all(any(kw in blob for kw in grp) for grp in norm_groups)
                and not any(rx.search(raw_blob) for rx in forbidden)
            ):
                hit_sem = True
                matched_ref = vf["ref"]
                break
        if hit_span:
            span_hits += 1
            if matched_ref is None:
                matched_ref = overlapping[0]["ref"]
        if hit_sem:
            semantic_hits += 1
        target_results.append({
            "id": tgt["id"],
            "path": t_path,
            "symbol": tgt["symbol"],
            "span_hit": hit_span,
            "semantic_hit": hit_sem,
            "matched_ref": matched_ref,
        })

    total = len(open_targets)
    return {
        "total_open_targets": total,
        "span_hits": span_hits,
        "semantic_hits": semantic_hits,
        "open_target_span_recall": round(span_hits / total, 4) if total else None,
        "open_target_semantic_recall": round(semantic_hits / total, 4) if total else None,
        "verified_findings_count": len(verified_findings),
        "deduped_findings_count": len(deduped_findings),
        "unique_span_findings_count": len(unique_spans),
        "ungrounded_findings_count": ungrounded_findings,
        "targets": target_results,
    }


def _impl_file_profile(file_list: list[str], family_meta: dict | None = None) -> tuple[list[str], str, str, bool]:
    """Return `(impl_files, impl_label, example_rel_path, has_rust)` for C/C++/Rust repos."""
    impl_files = [f for f in file_list if Path(f).suffix.lower() in _IMPL_SUFFIXES]
    has_rs = any(f.lower().endswith(".rs") for f in impl_files) or str((family_meta or {}).get("language") or "").lower() == "rust"
    has_c = any(Path(f).suffix.lower() in {".c", ".cc", ".cpp"} for f in impl_files)
    if has_rs and has_c:
        return impl_files, "`.c`/`.rs`", "rel/path.rs", True
    if has_rs:
        return impl_files, "`.rs`", "rel/path.rs", True
    return impl_files, "`.c`", "rel/path.c", False


def build_author_prompt(
    repo: Path,
    family_meta: dict,
    tasks: list[dict],
    file_list: list[str],
    output_path: Path,
    *,
    bounded_initial: bool = False,
) -> str:
    impl_files, impl_label, example_path, has_rust = _impl_file_profile(file_list, family_meta)
    step1 = (
        f"1. **阶段一（受控上下文初始扫描）**：本流水线后续会由宿主符号图自动调度多轮独立增量补盲会话逐批读完其余 {impl_label} 实现文件，"
        f"因此**本轮请勿一次性读取过多无关文件导致上下文膨胀**。请优先并行读取与下方 {len(tasks)} 项命题最直接相关的核心 {impl_label} 文件"
        "（本轮建议覆盖约 5–8 个核心文件、总计约 8–12 次 `read_file` 调用，每次最多 200 行，长函数分段读完），"
        f"尽快给出准确的 {len(tasks)} 项命题初判、已读文件的模块划分（`modules`）与已读文件中的真实 `findings`，然后立即调用 `write_report` 交付初稿。\n"
        if bounded_initial else
        f"1. **全面阅读仓库内全部 {impl_label} 实现文件**（可在单轮回复中并行调用多个 `read_file`，每次最多 200 行，长函数分段读完），"
        "按职责划分模块（`modules`），覆盖各实现文件的核心机制与跨文件调用关系。\n"
    )
    rust_audit_line = (
        "   - Rust 内核特有安全与正确性风险（如 `unsafe` 块/裸指针/生命周期与 `Send`/`Sync` 健全性假设、`todo!()`/`unimplemented!()` 占位桩、静默忽略错误或 ABI/权限边界偏差）；\n"
        if has_rust else ""
    )
    return (
        "【最终交付语言】全部自然语言字段必须使用简体中文（函数名、路径、宏与代码标识符保留原文）。\n\n"
        f"你正在为 OS 比赛评委撰写 **{family_meta['name']}** 仓库级代码审查与可核验评价报告。\n"
        f"仓库路径：{repo}\n"
        f"子系统简介：{family_meta['domain_note']}\n"
        f"仓库共包含 {len(file_list)} 个源码文件（其中 {len(impl_files)} 个 {impl_label} 实现文件）：\n"
        + json.dumps(impl_files, ensure_ascii=False) + "\n\n"
        "【任务目标（仓库级代码查全 + 开放式缺陷/契约发现 + 命题核验）】\n"
        + step1
        + f"2. **开放式仓库级关键发现（`findings`）**：主动排查已读的 {impl_label} 实现文件（不要局限于下方命题涉及的文件！），"
        "找出所有真实存在的：\n"
        "   - 代码逻辑缺陷、边界错误、资源泄漏或指针/内存使用缺陷；\n"
        "   - 并发/中断/锁安全隐患（如共享状态保护缺失、临界区/锁序异常或检查与使用分离竞态）；\n"
        "   - 未实现占位桩函数、空操作或与声明/注释不符的简化实现；\n"
        + rust_audit_line
        + "   - 容易引发误用的反直觉内核语义契约（如所有权/状态约束、容量与边界约定、唤醒/调度顺序、配置宏/特性条件分支差异、释放/回收策略等）。\n"
        "   每条发现须附精确 `location`（`相对路径:起始行-结束行`，≤120 行，且必须位于你已完整读过的函数内）并简明说明具体行为与影响（40–100 字）。\n"
        f"3. **核对下方 {len(tasks)} 项子系统级命题（`claims`）**：命题仅使用中性编号（如 `claim-01`）且不点名目标函数或文件名，请结合仓库源码文件清单阅读源码与跨文件被调函数定位并核实，切勿凭 OS 教科书常识或注释猜测。"
        "每条 `true`/`false` 命题须提供 1–3 条精确 `evidence_spans`（`相对路径:起始行-结束行`，≤120 行，且所在函数须完整读取）；无法确认时填 `unknown`。\n"
        f"4. 完成后调用 `write_report` 将完整 JSON 写到以下绝对路径：\nBENCH_OUTPUT={output_path}\n"
        "   （JSON 字符串字段内如需引用代码字面量，请使用单引号或中文引号『』，严禁出现未转义的英文双引号。）\n\n"
        "JSON Schema（严格遵守）：\n"
        '{\n'
        '  "overview": "200-350字简体中文仓库级架构总览",\n'
        f'  "modules": [{{"name": "模块名", "summary": "80-180字实现机制说明", "file_paths": ["{example_path}"]}}],\n'
        f'  "findings": [{{"title": "发现标题", "category": "bug|stub|concurrency|contract", "location": "{example_path}:10-30", "description": "具体代码行为、关键符号与影响说明"}}],\n'
        f'  "claims": [{{"item_id": "...", "verdict": "true|false|unknown", "rationale": "简洁中文依据", "evidence_spans": ["{example_path}:10-30"]}}]\n'
        '}\n\n'
        f"【待核对 {len(tasks)} 项命题】\n"
        + json.dumps(tasks, ensure_ascii=False, indent=2)
    )


def build_closure_delta_prompt(
    repo: Path,
    family_meta: dict,
    tasks: list[dict],
    file_list: list[str],
    output_path: Path,
    round_num: int,
    *,
    max_requests_per_round: int | None = None,
) -> str:
    """Compact prompt for delta-only closure rounds (avoids repeating full prompt, overview, and unchanged items)."""
    _, impl_label, example_path, has_rust = _impl_file_profile(file_list, family_meta)
    rust_audit_line = (
        "   - Rust 内核特有安全与正确性风险（如 `unsafe`/裸指针/生命周期与 `Send`/`Sync`、`todo!()`/`unimplemented!()` 占位桩、静默忽略错误或 ABI/权限边界偏差）；\n"
        if has_rust else ""
    )
    cap_line = (
        f"   （本轮补盲受宿主请求上限约束（总计不超过 {int(max_requests_per_round)} 次模型请求，含收尾写报告预留）；"
        "并行读完下方目标范围后，最多做 1–2 次必要核对即直接调用 `write_report`，切勿发散式串行追查全仓调用链。）\n"
        if max_requests_per_round is not None else ""
    )
    return (
        "【最终交付语言】全部自然语言字段必须使用简体中文（函数名、路径、宏与代码标识符保留原文）。\n\n"
        f"你正在执行 **{family_meta['name']}** 的第 {round_num} 轮**精简增量补盲审查**。\n"
        f"仓库路径：{repo}\n"
        f"子系统简介：{family_meta['domain_note']}\n\n"
        "【本轮增量补盲任务】\n"
        "1. **并行批量精读下方目标范围**：请在 1–2 轮回复内一次性并行调用 `read_file` 读完目标范围（每次最多 200 行，不要重复重读不在目标范围内的旧文件）。\n"
        + cap_line
        + f"2. **排查本轮新读 {impl_label} 源码中的真实问题与反直觉契约（写入 `findings`）**：\n"
        "   - 代码逻辑缺陷、边界错误、资源泄漏或指针/内存使用缺陷；\n"
        "   - 并发/中断/锁安全隐患（如共享状态保护缺失、临界区/锁序异常或 TOCTOU 竞态）；\n"
        "   - 未实现占位桩函数、空操作或与声明/注释不符的简化实现；\n"
        + rust_audit_line
        + "   - 容易引发误用的反直觉内核语义契约（如所有权/状态约束、容量与边界约定、唤醒/调度顺序、配置宏分支差异、释放/回收策略等）。\n"
        "   每条须附精确 `location`（`相对路径:起始行-结束行`，≤120 行，且位于已完整读过的函数内）并说明具体行为与影响（40–100 字）；**严禁重复抄写旧 `existing_findings`**。\n"
        "3. **仅输出增量字段（勿输出 `overview`，勿重复旧模块或未变化命题）**：\n"
        "   - `new_modules`（可选）：仅补充尚未出现在 `covered_module_files` 中的新读文件模块摘要，若均已覆盖则输出 `[]`；\n"
        "   - `updated_claims`（可选）：仅当本轮新读源码推翻了原命题结论、补齐了 `unknown` 结论或明确纠正了原误读时输出该命题（附完整实读 `evidence_spans`）；无变更则输出 `[]`，主机自动保留其余命题；\n"
        "   - `retracted_findings`（可选）：仅当新读源码证明某条旧 finding 属于误报时列出其 `path:start-end`，否则输出 `[]`。\n"
        f"4. 完成后调用 `write_report` 将增量 JSON 写到以下绝对路径：\nBENCH_OUTPUT={output_path}\n"
        "   （JSON 字符串字段内如需引用代码字面量，请使用单引号或中文引号『』，严禁出现未转义的英文双引号。）\n\n"
        "增量 JSON Schema（严格遵守）：\n"
        "{\n"
        f'  "findings": [{{"title": "新发现标题", "category": "bug|stub|concurrency|contract", "location": "{example_path}:10-30", "description": "40-100字说明"}}],\n'
        f'  "new_modules": [{{"name": "新覆盖模块名", "summary": "60-150字机制说明", "file_paths": ["{example_path}"]}}],\n'
        f'  "updated_claims": [{{"item_id": "仅变更命题ID", "verdict": "true|false|unknown", "rationale": "简洁中文依据", "evidence_spans": ["{example_path}:10-30"]}}],\n'
        '  "retracted_findings": []\n'
        "}\n\n"
        f"【供对照的 {len(tasks)} 项命题（仅在有新反例或新依据时输出到 `updated_claims`）】\n"
        + json.dumps(tasks, ensure_ascii=False, indent=2)
    )


def run_review_session(
    repo: Path,
    role: str,
    claims_payload: list[dict],
    work_dir: Path,
    timeout: int,
    batch_prefix: str,
    *,
    findings_payload: list[dict] | None = None,
) -> tuple[dict | None, dict | None]:
    """Run an independent verification session over `claims` and optional high-risk `findings`."""
    out_path = work_dir / f"review-{role}.json"
    expected_ids = [c["item_id"] for c in claims_payload]
    clean_findings_payload = [
        {k: v for k, v in fp.items() if not k.startswith("_")}
        for fp in (findings_payload or [])
    ]
    expected_finding_ids = [fp["finding_id"] for fp in clean_findings_payload]
    role_guide = (
        "你是源码核对评审员（check）。请用 `read_file` 亲自完整读取每条命题涉及的函数"
        "（参考 payload 中给出的 `enclosing_functions` 起止行号，确保读完整个函数体，长函数按每次最多 200 行分段读完），"
        "核对作者 verdict（true/false）是否与真实代码完全一致。"
        if role == "check" else
        "你是独立对抗反例评审员（counterexample）。请用 `read_file` 亲自完整读取每条待审项涉及的函数、相关头文件及跨文件被调函数"
        "（参考 `enclosing_functions` 与 `callee_functions` 起止行号，务必读完整个函数体而非仅读中间几行！），主动排查："
        "(1) 注释与真实代码矛盾（忽略参数、未加锁、桩函数）；"
        "(2) 边界条件、相邻循环/前序分支已处理或返回语义反转；"
        "(3) 跨文件被调函数或头文件条件编译宏（例如被调睡眠函数内部释放并重获锁、宏关闭时字段不编译）；"
        "(4) 若命题附带 `closure_verdict_history` 或 `module_consistency_warning`（说明前后轮结论出现分歧或模块正文与命题判定冲突），"
        "必须中立对照源码裁决正反两方论据，严禁锚定盲从当前 `author_verdict`。\n"
        "【极性严格规定】`verdict` 评价的是「作者的结论/发现本身是否正确」：\n"
        "  - 对 `claims`：若 `author_verdict == false` 且源码确实证明 `statement` 为假（即作者判对了），**必须判 `supported`**，严禁判 `contradicted`！\n"
        "  - 对 `finding_reviews`（若提供）：若源码/被调函数证明该条发现属于误报（例如混淆两个互斥循环、漏看被调函数放锁、漏看前序分支或条件编译），**必须判 `contradicted`** 并给出反例 `evidence_spans`；真实成立判 `supported`。"
    )
    schema_line = (
        '{"reviews": [{"item_id": "...", "verdict": "supported|contradicted|insufficient", "reason": "中文复核理由", "evidence_spans": ["rel/path/file:10-30"]}], '
        '"finding_reviews": [{"finding_id": "...", "verdict": "supported|contradicted|insufficient", "reason": "中文复核理由", "evidence_spans": ["rel/path/file:10-30"]}]}'
        if expected_finding_ids else
        '{"reviews": [{"item_id": "...", "verdict": "supported|contradicted|insufficient", "reason": "中文复核理由", "evidence_spans": ["rel/path/file:10-30"]}]}'
    )
    findings_block = (
        "\n\n【待核对开放发现】\n" + json.dumps(clean_findings_payload, ensure_ascii=False, indent=2)
        if clean_findings_payload else ""
    )
    prompt = (
        f"【独立复核角色：{role}】\n{role_guide}\n"
        "可在单轮回复中并行调用多个 `read_file(path, start_line, end_line)`（每次最多 200 行）。\n"
        "每条复核必须附带 1–3 条你本会话实际读过的精确 `evidence_spans`（`path:start-end`，≤120 行，且所在函数须在本会话完整读取）。\n"
        f"完成后调用 `write_report` 将 JSON 写到以下绝对路径：\nREVIEW_OUTPUT={out_path}\n\n"
        f"JSON Schema：\n{schema_line}\n\n"
        "【待核对命题与作者结论】\n"
        + json.dumps(claims_payload, ensure_ascii=False, indent=2)
        + findings_block
    )
    task = BatchTask(
        batch_id=f"{batch_prefix}-review-{role}",
        agent_name="os-kernel-claim-review",
        output_path=out_path,
        user_request=prompt,
        repo_path=repo,
        cache_dir=work_dir,
        cache_key="",
        cache_enabled=False,
        cache_validator=lambda r: validate_review_shape(r, expected_ids, expected_finding_ids or None),
        audit_source_reads=True,
        read_repair_rounds=0,
        retry_generation=bool(expected_finding_ids),
    )
    schema_hint = '{"reviews":[...],"finding_reviews":[...]}' if expected_finding_ids else '{"reviews":[...]}'
    parsed = run_batch_task(task, schema_hint=schema_hint, timeout=timeout)
    if parsed.get("_error") or validate_review_shape(parsed, expected_ids, expected_finding_ids or None) is not True:
        return None, task.result_read_audit
    checked_rows = []
    for row in parsed["reviews"]:
        valid_spans = []
        span_errs = []
        for ref in row.get("evidence_spans") or []:
            sp, err = check_source_span(repo, task.result_read_audit, ref)
            if sp is not None:
                valid_spans.append({"ref": sp["ref"], "quote": sp["quote"]})
            else:
                span_errs.append({"ref": ref, "error": err})
        effective_verdict = row["verdict"] if valid_spans else "insufficient"
        checked_rows.append({
            "item_id": row["item_id"],
            "raw_verdict": row["verdict"],
            "verdict": effective_verdict,
            "reason": row["reason"],
            "verified_spans": valid_spans,
            "span_errors": span_errs,
        })
    checked_finding_rows = []
    expected_fset = set(expected_finding_ids)
    seen_fids: set[str] = set()
    raw_frows = parsed.get("finding_reviews")
    if isinstance(raw_frows, list):
        for frow in raw_frows:
            if not isinstance(frow, dict):
                continue
            fid = frow.get("finding_id")
            fverdict = frow.get("verdict")
            freason = frow.get("reason")
            fspans = frow.get("evidence_spans")
            if (not isinstance(fid, str) or fid not in expected_fset or fid in seen_fids
                    or fverdict not in {"supported", "contradicted", "insufficient"}
                    or not isinstance(freason, str) or not freason.strip()
                    or not isinstance(fspans, list) or not all(isinstance(s, str) for s in fspans)):
                continue
            seen_fids.add(fid)
            valid_spans = []
            span_errs = []
            for ref in fspans:
                sp, err = check_source_span(repo, task.result_read_audit, ref)
                if sp is not None:
                    valid_spans.append({"ref": sp["ref"], "quote": sp["quote"]})
                else:
                    span_errs.append({"ref": ref, "error": err})
            effective_verdict = fverdict if valid_spans else "insufficient"
            checked_finding_rows.append({
                "finding_id": fid,
                "raw_verdict": fverdict,
                "verdict": effective_verdict,
                "reason": freason,
                "verified_spans": valid_spans,
                "span_errors": span_errs,
            })
    out_obj: dict = {"role": role, "reviews": checked_rows}
    if expected_finding_ids:
        out_obj["finding_reviews"] = checked_finding_rows
    return out_obj, task.result_read_audit


def render_claim_first_html(
    family_meta: dict,
    method: str,
    report: dict,
    grounding: dict[str, dict],
    final_decisions: dict[str, dict],
    repo_cov_initial: dict,
    repo_cov_final: dict,
    *,
    tasks_by_id: dict[str, str] | None = None,
    consistency_warnings: list[dict] | None = None,
) -> str:
    """Render judge-facing Claim-First HTML with full claim statements, module bindings & verbatim evidence."""
    def pct(v):
        return f"{v * 100:.1f}%" if isinstance(v, (int, float)) else "—"

    stmt_map = dict(tasks_by_id or {})
    warnings_list = (
        list(consistency_warnings)
        if consistency_warnings is not None
        else check_module_claim_consistency(report, stmt_map, grounding)
    )
    warn_by_claim: dict[str, list[dict]] = {}
    warn_by_mod: dict[str, list[dict]] = {}
    for w in warnings_list:
        warn_by_claim.setdefault(w["item_id"], []).append(w)
        warn_by_mod.setdefault(w["module_name"], []).append(w)
    claims_list = report.get("claims") or []
    claim_files: dict[str, set[str]] = {}
    for c in claims_list:
        cid = c["item_id"]
        files: set[str] = set()
        for sp in grounding.get(cid, {}).get("verified_spans") or []:
            if sp.get("path"):
                files.add(str(sp["path"]))
        if not files:
            for ref in c.get("evidence_spans") or []:
                parsed = _parse_location_span(ref)
                if parsed is not None:
                    files.add(parsed[0])
        claim_files[cid] = files

    mod_cards = []
    for m in report.get("modules") or []:
        m_paths = list(m.get("file_paths") or [])
        m_set = set(m_paths)
        bound_cids = [c["item_id"] for c in claims_list if claim_files.get(c["item_id"], set()) & m_set]
        files_html = ", ".join(f"<code>{html_lib.escape(p)}</code>" for p in m_paths)
        if bound_cids:
            bound_links = " ".join(
                f"<a class='pill link-pill' href='#claim-{html_lib.escape(cid)}'>"
                f"{html_lib.escape(cid)} ({html_lib.escape(final_decisions.get(cid, {}).get('status', 'unknown'))} | "
                f"{html_lib.escape(str(final_decisions.get(cid, {}).get('final_prediction', 'unknown')))})</a>"
                for cid in bound_cids
            )
        else:
            bound_links = "<span class='muted'>本模块文件未直接命中待核验命题</span>"
        mod_warns = "".join(
            f"<div class='warn' data-consistency-warning='{html_lib.escape(w['item_id'])}'>"
            f"内部一致性提示：模块描述与命题 {html_lib.escape(w['item_id'])} 判定（{html_lib.escape(w['claim_verdict'])}）可能冲突，请核对源码片段。</div>"
            for w in warn_by_mod.get(m["name"], [])
        )
        mod_cards.append(
            f"<div class='card' data-module-name='{html_lib.escape(m['name'])}' "
            f"data-bound-claims='{html_lib.escape(','.join(bound_cids))}'>"
            f"<h3>{html_lib.escape(m['name'])}</h3>"
            f"<p>{html_lib.escape(m['summary'])}</p>{mod_warns}"
            f"<div class='meta'>关联文件：{files_html}</div>"
            f"<div class='meta'>绑定核验命题：{bound_links}</div></div>"
        )

    finding_rows = []
    for f in report.get("findings") or []:
        verification_label = {
            "supported": "独立模型复核支持（不等同人工确认）",
            "insufficient": "复核证据不足，待核实",
            "not_reviewed": "未作语义复核，待核实",
        }.get(f.get("verification_status"), "未作语义复核，待核实")
        finding_rows.append(
            f"<div class='card'><strong>[{html_lib.escape(str(f.get('category', 'finding')))}] "
            f"{html_lib.escape(str(f.get('title', '')))}</strong> "
            f"<code>{html_lib.escape(str(f.get('location', '')))}</code>"
            f"<p>{html_lib.escape(str(f.get('description', '')))}</p>"
            f"<div class='meta'>{verification_label}</div></div>"
        )

    claim_rows = []
    for c in claims_list:
        cid = c["item_id"]
        g = grounding.get(cid, {})
        dec = final_decisions.get(cid, {})
        status = dec.get("status", "unknown")
        final_v = dec.get("final_prediction", "unknown")
        stmt = stmt_map.get(cid) or str(c.get("statement") or "")
        stmt_html = (
            f"<div class='statement'><strong>核验命题：</strong>{html_lib.escape(stmt)}</div>"
            if stmt else ""
        )
        excerpts = "".join(
            f"<details><summary><code>{html_lib.escape(sp['ref'])}</code>（主机原样回填）</summary>"
            f"<pre>{html_lib.escape(sp['quote'])}</pre></details>"
            for sp in g.get("verified_spans") or []
        )
        demote = (
            f"<div class='warn'>反例/核验降级：{html_lib.escape(dec.get('demotion_reason', ''))}</div>"
            if dec.get("demotion_reason") else ""
        )
        rev_gaps = dec.get("review_span_errors") or []
        rev_gap_html = (
            f"<div class='meta'>复核证据提示：保留主核验结论，另含 {len(rev_gaps)} 条附带引用未通过完整函数/行读源校验。</div>"
            if rev_gaps else ""
        )
        c_warns = "".join(
            f"<div class='warn' data-consistency-warning='{html_lib.escape(cid)}'>"
            f"模块—命题一致性告警：模块『{html_lib.escape(w['module_name'])}』正文（{html_lib.escape(w['module_excerpt'])}）与本命题判定（{html_lib.escape(w['claim_verdict'])}）存在张力。</div>"
            for w in warn_by_claim.get(cid, [])
        )
        claim_rows.append(
            f"<div class='claim' id='claim-{html_lib.escape(cid)}' "
            f"data-claim-id='{html_lib.escape(cid)}' data-claim-status='{html_lib.escape(status)}'>"
            f"<div><strong>{html_lib.escape(cid)}</strong> "
            f"<span class='pill'>{html_lib.escape(status)} | 最终判定={html_lib.escape(str(final_v))}</span></div>"
            f"{stmt_html}"
            f"<p>{html_lib.escape(c['rationale'])}</p>{demote}{rev_gap_html}{c_warns}{excerpts}</div>"
        )

    return (
        "<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>"
        f"<title>{html_lib.escape(family_meta['name'])} — {html_lib.escape(method)}</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:1040px;margin:24px auto;padding:0 16px;color:#1e293b}"
        ".card,.claim{border:1px solid #cbd5e1;border-radius:8px;padding:12px 16px;margin:12px 0;background:#fff}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;background:#e2e8f0;font-size:12px;color:#0f172a;text-decoration:none}"
        ".link-pill{background:#dbeafe;color:#1e40af;margin-right:4px}"
        ".statement{background:#f8fafc;border-left:3px solid #3b82f6;padding:6px 10px;margin:8px 0;font-size:14px}"
        ".meta{font-size:13px;color:#475569;margin-top:6px}.muted{color:#64748b}"
        ".warn{color:#b91c1c;background:#fef2f2;padding:6px 10px;border-radius:6px;margin:6px 0;font-size:13px}"
        "pre{background:#f8fafc;padding:8px;overflow:auto;font-size:12px;border-radius:4px}</style></head><body>"
        f"<h1>{html_lib.escape(family_meta['name'])} — OS 评委可核验报告（{html_lib.escape(method)}）</h1>"
        f"<section><h2>仓库级架构总览</h2><p>{html_lib.escape(report.get('overview', ''))}</p></section>"
        "<section data-repo-coverage='true'><h2>仓库级读取查全（主机工具回执实测）</h2>"
        f"<p>初始 → 最终：实现文件触达 {repo_cov_initial['touched_impl_files']}/{repo_cov_initial['total_impl_files']} "
        f"({pct(repo_cov_initial['impl_file_touch_recall'])}) → "
        f"<strong>{repo_cov_final['touched_impl_files']}/{repo_cov_final['total_impl_files']} "
        f"({pct(repo_cov_final['impl_file_touch_recall'])})</strong>；"
        f"函数完整读取 {repo_cov_initial['returned_functions']}/{repo_cov_initial['total_functions']} "
        f"({pct(repo_cov_initial['function_recall'])}) → "
        f"<strong>{repo_cov_final['returned_functions']}/{repo_cov_final['total_functions']} "
        f"({pct(repo_cov_final['function_recall'])})</strong>；"
        f"跨文件条件闭包（已探索调用方） {pct(repo_cov_initial['cross_file_closure_recall'])} → "
        f"<strong>{pct(repo_cov_final['cross_file_closure_recall'])}</strong>；"
        f"全图跨文件被调节点查全 {pct(repo_cov_initial.get('full_graph_cross_file_recall'))} → "
        f"<strong>{pct(repo_cov_final.get('full_graph_cross_file_recall'))}</strong>；"
        f"跨文件调用边双端共读 {pct(repo_cov_initial.get('cross_file_edge_coread_recall'))} → "
        f"<strong>{pct(repo_cov_final.get('cross_file_edge_coread_recall'))}</strong>；"
        f"实现行查全 {pct(repo_cov_initial['impl_line_recall'])} → "
        f"<strong>{pct(repo_cov_final['impl_line_recall'])}</strong></p></section>"
        f"<section><h2>开放式关键发现（共 {len(finding_rows)} 项）</h2>{''.join(finding_rows)}</section>"
        f"<section><h2>模块分析（共 {len(mod_cards)} 个模块）</h2>{''.join(mod_cards)}</section>"
        f"<section><h2>Claim-First 绑定核验命题（共 {len(claim_rows)} 项）</h2>{''.join(claim_rows)}</section>"
        "</body></html>"
    )


def run_method_worker(method: str, family_id: str, family_meta: dict, tasks: list[dict],
                      model: str, proxy_url: str, limits: dict,
                      worker_stats: dict | None = None,
                      seed_initial_dir: Path | None = None) -> None:
    worker_started = time.monotonic()
    stats = worker_stats if worker_stats is not None else {"requests": 0}
    recipe = ALL_METHODS[method]
    repo = WORK / "source"
    expected_ids = [t["id"] for t in tasks]
    cfg = _opencode_config(proxy_url, model, repo, limits["max_prompt_tokens"], limits["max_completion_tokens"], "auto")
    cfg["mcp"]["os-kernel-tools"]["command"].extend(["--max-steps", "80"])
    profile = cfg["agent"].pop(TRIAL_AGENT)
    for name in ("os-kernel-subsys", "os-kernel-claim-review", "os-kernel-json-repair"):
        cfg["agent"][name] = copy.deepcopy(profile)
    config = WORK / "source-config"
    config.mkdir()
    write_json(config / "opencode.json", cfg)
    os.environ.update(
        AGENT_OPENCODE_SOURCE_CONFIG_DIR=str(config),
        AGENT_OPENCODE_SOURCE_DATA_DIR=str(WORK / "empty-auth"),
        AGENT_OPENCODE_DATA_ROOT=str(WORK / "sessions"),
        AGENT_READ_AUDIT_DIR=str(WORK / "audit"),
        AGENT_CLAIM_REVIEW_DIR=str(WORK / "reviews"),
        AGENT_RECALL_CHECK="0",
    )

    graph = build_repo_symbol_graph(repo)
    file_list = sorted(graph["files"].keys())
    _, impl_label, _, _ = _impl_file_profile(file_list, family_meta)
    out_path = WORK / "author" / "report.json"
    out_path.parent.mkdir(parents=True)
    prompt = build_author_prompt(
        repo, family_meta, tasks, file_list, out_path,
        bounded_initial=bool(recipe.get("bounded_initial")),
    )
    full_prompt = build_author_prompt(
        repo, family_meta, tasks, file_list, out_path, bounded_initial=False,
    )
    task = BatchTask(
        batch_id=f"{family_id}-{method}",
        agent_name="os-kernel-subsys",
        output_path=out_path,
        user_request=prompt,
        repo_path=repo,
        cache_dir=WORK,
        cache_key="",
        cache_enabled=False,
        cache_validator=lambda r: validate_report_shape(r, expected_ids),
        audit_source_reads=True,
        read_repair_rounds=0,
        retry_generation=True,
        recall_scope=tuple(file_list),
    )

    author_audits: list[dict] = []
    accepted_author_audits: list[dict] = []
    reviewer_audits: list[dict] = []
    actions_log: list[dict] = []
    author_retracted_specs: list[str] = []

    # 1. Initial author session — or verified reuse of a frozen initial draft & read audit (local dev validation).
    seed_report_path = (seed_initial_dir / "accepted-initial.json") if seed_initial_dir is not None else None
    seed_audit_path = (seed_initial_dir / "initial-audit.json") if seed_initial_dir is not None else None
    if seed_report_path is not None and seed_report_path.is_file() and seed_audit_path is not None and seed_audit_path.is_file():
        result = read_json(seed_report_path)
        if validate_report_shape(result, expected_ids) is not True:
            raise RuntimeError(f"Seed initial report invalid: {validate_report_shape(result, expected_ids)}")
        seed_audit = read_json(seed_audit_path)
        if not _is_valid_author_audit(seed_audit, repo=repo):
            raise RuntimeError("Seed initial read audit does not match frozen repository hashes")
        author_audits.append(seed_audit)
        accepted_author_audits.append(seed_audit)
        merged_author_audit = merge_read_audits(repo, author_audits)
        initial_cov = measure_repo_read_coverage(repo, merged_author_audit, graph, parsed=result)
        seed_meta_path = seed_initial_dir / "seed-meta.json"
        seed_meta = read_json(seed_meta_path) if seed_meta_path.is_file() else {}
        actions_log.append({
            "action": "author_initial_reused",
            "worker_requests": stats["requests"],
            "seed_source_method": seed_meta.get("source_method"),
            "seed_initial_report_sha256": digest(seed_report_path.read_bytes()),
            "seed_initial_audit_sha256": digest(seed_audit_path.read_bytes()),
            "coverage_after": initial_cov,
        })
        write_json(WORK / "accepted-initial.json", result)
    else:
        result = run_batch_task(task, schema_hint='{"overview":str,"modules":[...],"findings":[...],"claims":[...]}', timeout=limits["session_seconds"])
        if result.get("_error") or validate_report_shape(result, expected_ids) is not True:
            raise RuntimeError(f"Initial author failed: {result.get('_error') or validate_report_shape(result, expected_ids)}")
        author_audits.extend(_collect_author_audits(task, repo=repo))
        if _is_valid_author_audit(task.result_read_audit, repo=repo):
            accepted_author_audits.append(task.result_read_audit)
        merged_author_audit = merge_read_audits(repo, author_audits)
        initial_cov = measure_repo_read_coverage(repo, merged_author_audit, graph, parsed=result)
        actions_log.append({"action": "author_initial", "worker_requests": stats["requests"], "coverage_after": initial_cov})
        write_json(WORK / "accepted-initial.json", result)

    # 2a. Baseline 2: Blind 2nd-pass self-check (NO host symbol-graph gap queue!).
    if recipe["self_check"] and (limits["max_requests"] - stats["requests"]) < 8:
        actions_log.append({
            "action": "blind_self_check_skipped_low_budget",
            "worker_requests": stats["requests"],
            "remaining_requests": limits["max_requests"] - stats["requests"],
        })
    elif recipe["self_check"]:
        sc_out = WORK / "author" / "selfcheck.json"
        sc_prompt = (
            full_prompt.replace(f"BENCH_OUTPUT={out_path}", f"BENCH_OUTPUT={sc_out}")
            + "\n\n【第二轮自主补读与自查】\n"
            "以下是你上一轮报告的摘要（`findings` 仅列标题与位置，系统会自动单调合并保留上一轮已核实的 `findings` 与 `modules`，无需重复抄写旧条目）。"
            f"请自主检查仓库中可能尚未完整阅读的 {impl_label} 实现文件与跨文件被调函数（单轮并行批量调用 `read_file`），"
            "在 `findings` 中补充本轮新读到的模块缺陷、桩函数、锁竞态或反直觉边界契约（每条 40–100 字；若复查发现上一轮某条旧 finding 属于误报，可在顶层可选字段 `\"retracted_findings\": [\"path:start-end\"]` 中撤回），"
            "同步扩展 `modules`，并逐条复核 6 项命题是否存在误判，修正后写入完整 JSON 报告。\n"
            + json.dumps(_compact_draft(result), ensure_ascii=False)
        )
        sc_task = BatchTask(
            batch_id=f"{family_id}-{method}-selfcheck",
            agent_name="os-kernel-subsys",
            output_path=sc_out,
            user_request=sc_prompt,
            repo_path=repo,
            cache_dir=WORK,
            cache_key="",
            cache_enabled=False,
            cache_validator=lambda r: validate_report_shape(r, expected_ids),
            audit_source_reads=True,
            read_repair_rounds=0,
            retry_generation=False,
        )
        sc_res = run_batch_task(sc_task, schema_hint='{"overview":str,"modules":[...],"findings":[...],"claims":[...]}', timeout=limits["session_seconds"])
        sc_accepted = not sc_res.get("_error") and validate_report_shape(sc_res, expected_ids) is True
        sc_audits = _collect_author_audits(sc_task, repo=repo)
        if sc_audits:
            author_audits.extend(sc_audits)
        if sc_accepted:
            author_retracted_specs.extend(sc_res.get("retracted_findings") or [])
            result = dict(
                sc_res,
                findings=_merge_findings(
                    result.get("findings"),
                    sc_res.get("findings"),
                    retracted=sc_res.get("retracted_findings"),
                ),
                modules=_merge_modules(result.get("modules"), sc_res.get("modules")),
            )
            if _is_valid_author_audit(sc_task.result_read_audit, repo=repo):
                accepted_author_audits.append(sc_task.result_read_audit)
        merged_author_audit = merge_read_audits(repo, author_audits)
        actions_log.append({
            "action": "blind_self_check",
            "worker_requests": stats["requests"],
            "accepted": sc_accepted,
            "preserved_failed_author_read_audits": 0 if sc_accepted else len(sc_audits),
            "coverage_after": measure_repo_read_coverage(repo, merged_author_audit, graph, parsed=result),
        })

    # 2b. Candidate / Planner-Ablation / Prototype Method: Budget-Aware Sharded Fresh-Context Coverage Closure.
    closure_claim_conflicts: dict[str, list[dict]] = {}
    planner_policy = str(recipe.get("planner_policy") or "evidence_state")
    closure_output_mode = str(recipe.get("closure_output_mode") or "full")
    is_delta_output = (closure_output_mode == "delta")
    closure_max_ranges = int(recipe.get("closure_max_ranges") or 22)
    closure_max_lines = int(recipe.get("closure_max_lines") or 2800)
    closure_max_files = recipe.get("closure_max_files_per_batch")
    closure_max_req_per_round = recipe.get("closure_max_requests_per_round")
    closure_wrapup_reserve = int(recipe.get("closure_wrapup_reserve") or 2)
    min_closure_reserve = 24 if recipe.get("review_findings") else 16
    for c_round in range(1, recipe["coverage_closure_rounds"] + 1):
        remaining_reqs = limits["max_requests"] - stats["requests"]
        if remaining_reqs < min_closure_reserve or (time.monotonic() - worker_started) >= limits["wall_seconds"] * 0.65:
            actions_log.append({
                "action": "coverage_closure_skipped_for_verification_reserve",
                "round": c_round,
                "planner_policy": planner_policy,
                "worker_requests": stats["requests"],
                "remaining_requests": remaining_reqs,
            })
            break
        merged_author_audit = merge_read_audits(repo, author_audits)
        plan_kwargs: dict = {
            "max_ranges": closure_max_ranges,
            "max_lines": closure_max_lines,
            "planner_policy": planner_policy,
            "seed": 20261126 + c_round,
        }
        if closure_max_files is not None:
            plan_kwargs["max_files_per_batch"] = int(closure_max_files)
        plan = plan_coverage_closure(
            repo,
            merged_author_audit,
            graph,
            parsed=result,
            **plan_kwargs,
        )
        cov_before = plan["coverage_before"]
        impl_rec = cov_before.get("impl_file_touch_recall") or 0.0
        eff_impl_rec = plan.get("substantive_impl_touch_recall")
        if eff_impl_rec is None:
            eff_impl_rec = impl_rec
        fn_rec = cov_before.get("function_recall") or 0.0
        cross_unread = len(cov_before.get("unread_cross_file_callees") or [])
        if not plan["targets"] or (eff_impl_rec >= 0.95 and fn_rec >= 0.72 and cross_unread == 0):
            break
        closure_out = WORK / "author" / f"closure-{c_round}.json"
        if is_delta_output:
            closure_prompt = build_closure_delta_prompt(
                repo, family_meta, tasks, file_list, closure_out, c_round,
                max_requests_per_round=int(closure_max_req_per_round) if closure_max_req_per_round is not None else None,
            )
            closure_validator = lambda r: validate_closure_delta_shape(r, expected_ids)
            closure_schema_hint = '{"findings":[...],"new_modules":[...],"updated_claims":[...],"retracted_findings":[...]}'
            draft_payload = _compact_draft_for_delta(result)
        else:
            closure_prompt = (
                full_prompt.replace(f"BENCH_OUTPUT={out_path}", f"BENCH_OUTPUT={closure_out}")
                + f"\n【分片补盲增量产出要求（第 {c_round} 轮）】\n"
                "1) **强制并行批量读取且禁止重复重读旧文件**：请在 **1–2 轮回复内一次性并行发起下方全部目标范围的 `read_file`**"
                "（单轮可同时调用 10–20 个 `read_file` 工具，严禁逐个文件串行浪费轮次，也**不要重复读取前轮已完整读过且不在目标范围内的文件**！）。\n"
                f"2) 精读本轮新打开的 {impl_label} 实现文件，将其中发现的全部真实逻辑/内存缺陷、并发/锁隐患、未实现桩函数与反直觉内核语义契约"
                "写入 `findings`（精确 `path:start-end`，≤120 行，每条说明 40–100 字、简明扼要）；"
                "系统会自动合并保留前轮未撤回的 `findings` 与 `modules`，因此**严禁重复抄写旧 `findings`**，仅输出本轮新读文件的新发现；"
                "若本轮新读到的被调函数或头文件证明上一轮某条旧 `finding` 实为误报，可在顶层可选字段 `\"retracted_findings\": [\"path:start-end\"]` 中列出其位置予以撤回！\n"
                "3) 在 `modules` 中补充涵盖本轮新读文件（保持 `modules` 机制描述与 `claims` 判定方向一致），并输出完整 6 条 `claims`："
                "若本轮新读源码推翻了原结论，或复查已读源码确认上一版存在明确逻辑误读，可修正 `verdict` 并提供完整实读 `evidence_spans`（改判项将自动进入独立双版本对质复核）；"
                "若无明确源码反例，请保持上一版结论（可补充新读跨文件引用），切勿仅因极端措辞偏好随意翻转结论。\n"
                "4) JSON 语法规范：所有字符串字段内部如需引用代码字面量，请使用单引号或中文引号『』，严禁出现未转义的英文双引号。"
            )
            closure_validator = lambda r: validate_report_shape(r, expected_ids)
            closure_schema_hint = '{"overview":str,"modules":[...],"findings":[...],"claims":[...]}'
            draft_payload = _compact_draft(result)
        closure_task = BatchTask(
            batch_id=f"{family_id}-{method}-closure-{c_round}",
            agent_name="os-kernel-subsys",
            output_path=closure_out,
            user_request=closure_prompt,
            repo_path=repo,
            cache_dir=WORK,
            cache_key="",
            cache_enabled=False,
            cache_validator=closure_validator,
            audit_source_reads=True,
            read_repair_rounds=1,
            retry_generation=False,
        )
        closure_task.result_read_audit = merged_author_audit
        before_hash = report_hash(result)
        verify_kwargs: dict = {
            "scheduled_ranges": plan["targets"],
            "delta_mode": True,
            "schema_hint": closure_schema_hint,
        }
        if is_delta_output:
            verify_kwargs["delta_output"] = True
        stage_cap = None
        if closure_max_req_per_round is not None:
            stage_cap = {
                "label": f"closure-{c_round}",
                "max_requests": int(closure_max_req_per_round),
                "reserve_for_write": closure_wrapup_reserve,
                "used": 0,
                "wrapup_injected": 0,
                "hard_blocked": 0,
            }
            stats["stage_cap"] = stage_cap
        try:
            updated = verify_source_reads(
                closure_task, draft_payload, limits["session_seconds"],
                **verify_kwargs,
            )
        finally:
            if stage_cap is not None:
                stats.pop("stage_cap", None)
        accepted = (
            not closure_task.read_evidence.get("last_reread_failed")
            and (
                validate_closure_delta_shape(updated, expected_ids) is True
                if is_delta_output
                else validate_report_shape(updated, expected_ids) is True
            )
        )
        claim_guard_info = {
            "accepted_flips": [],
            "accepted_reinterpretations": [],
            "blocked_flips": [],
            "contested_claims": [],
            "preserved_grounding_regressions": [],
        }
        round_retracted: list[str] = []
        delta_updated_claim_ids: list[str] = []
        prev_audit = merged_author_audit
        prev_accepted_audit = merge_read_audits(repo, accepted_author_audits)
        round_audits = _collect_author_audits(closure_task, repo=repo, skip=prev_audit)
        if round_audits:
            author_audits.extend(round_audits)
        merged_author_audit = merge_read_audits(repo, author_audits)
        if accepted:
            round_audit = merge_read_audits(repo, round_audits) if round_audits else None
            if round_audits:
                accepted_author_audits.extend(round_audits)
            merged_accepted_audit = merge_read_audits(repo, accepted_author_audits)
            cand_claims = (updated.get("updated_claims") or []) if is_delta_output else updated["claims"]
            if is_delta_output:
                delta_updated_claim_ids = [c["item_id"] for c in cand_claims]
            merged_claims, claim_guard_info = _merge_closure_claims(
                repo,
                result["claims"],
                cand_claims,
                prev_accepted_audit,
                round_audit,
                merged_accepted_audit,
                round_num=c_round,
            )
            for item in claim_guard_info["contested_claims"]:
                closure_claim_conflicts.setdefault(item["item_id"], []).append(item)
            round_retracted = list(updated.get("retracted_findings") or [])
            author_retracted_specs.extend(round_retracted)
            base_report = result if is_delta_output else updated
            incoming_modules = updated.get("new_modules") if is_delta_output else updated.get("modules")
            result = dict(
                base_report,
                claims=merged_claims,
                findings=_merge_findings(
                    result.get("findings"),
                    updated.get("findings"),
                    retracted=round_retracted,
                ),
                modules=_merge_modules(result.get("modules"), incoming_modules),
            )
        closure_action = {
            "action": "coverage_closure",
            "round": c_round,
            "planner_policy": planner_policy,
            "closure_output_mode": closure_output_mode,
            "worker_requests": stats["requests"],
            "planned_ranges": len(plan["targets"]),
            "planned_lines": plan["planned_lines"],
            "gap_counts": plan["gap_counts"],
            "accepted": accepted,
            "preserved_failed_author_read_audits": 0 if accepted else len(round_audits),
            "report_changed": report_hash(result) != before_hash,
            "accepted_grounded_claim_flips": [x["item_id"] for x in claim_guard_info["accepted_flips"]],
            "accepted_claim_reinterpretations": [x["item_id"] for x in claim_guard_info["accepted_reinterpretations"]],
            "blocked_grounded_claim_flips": [x["item_id"] for x in claim_guard_info["blocked_flips"]],
            "preserved_grounding_regressions": claim_guard_info["preserved_grounding_regressions"],
            "author_retracted_findings": round_retracted,
            "coverage_after": measure_repo_read_coverage(repo, merged_author_audit, graph, parsed=result),
        }
        if plan.get("selected_files") is not None:
            closure_action["selected_files"] = list(plan["selected_files"])
        if plan.get("search_only_or_sparse_files"):
            closure_action["search_only_or_sparse_files"] = list(plan["search_only_or_sparse_files"])
        if is_delta_output:
            closure_action["delta_updated_claims"] = delta_updated_claim_ids
        if stage_cap is not None:
            closure_action["stage_request_cap"] = {
                "max_requests": stage_cap["max_requests"],
                "reserve_for_write": stage_cap["reserve_for_write"],
                "used": stage_cap["used"],
                "wrapup_injected": stage_cap["wrapup_injected"],
                "hard_blocked": stage_cap["hard_blocked"],
            }
        actions_log.append(closure_action)

    # 3. Verification & optional targeted revision (claims + high-risk findings + module-claim consistency).
    merged_author_audit = merge_read_audits(repo, author_audits)
    merged_accepted_author_audit = merge_read_audits(repo, accepted_author_audits)
    grounding = verify_claim_spans(repo, merged_accepted_author_audit, result["claims"])
    tasks_by_id = {t["id"]: t["statement"] for t in tasks}
    review_records: dict[str, dict] = {}
    finding_review_records: dict[str, dict] = {}
    pre_review_findings = copy.deepcopy(result.get("findings") or [])
    retracted_findings_by_review: list[dict] = []
    unverified_findings_demoted: list[dict] = []

    if recipe["review_mode"] == "dual_blind":
        answered = [
            {
                "item_id": c["item_id"],
                "statement": tasks_by_id[c["item_id"]],
                "author_verdict": c["verdict"],
                "author_rationale": c["rationale"],
                "author_evidence_spans": c["evidence_spans"],
                "enclosing_functions": grounding[c["item_id"]]["enclosing_functions"],
            }
            for c in result["claims"] if c["verdict"] in {"true", "false"}
        ]
        if answered:
            r1, a1 = run_review_session(repo, "check", answered, WORK / "reviews", limits["session_seconds"], f"{family_id}-{method}")
            if a1:
                reviewer_audits.append(a1)
            r2, a2 = run_review_session(repo, "counterexample", answered, WORK / "reviews", limits["session_seconds"], f"{family_id}-{method}")
            if a2:
                reviewer_audits.append(a2)
            by1 = {r["item_id"]: r for r in (r1 or {}).get("reviews", [])}
            by2 = {r["item_id"]: r for r in (r2 or {}).get("reviews", [])}
            for c in answered:
                cid = c["item_id"]
                v1 = by1.get(cid, {}).get("verdict", "insufficient")
                v2 = by2.get(cid, {}).get("verdict", "insufficient")
                if v1 == "supported" and v2 == "supported":
                    st = "supported"
                elif "contradicted" in {v1, v2}:
                    st = "contradicted" if v1 == v2 == "contradicted" else "disputed"
                else:
                    st = "insufficient"
                review_records[cid] = {
                    "status": st,
                    "reviewed_verdict": c["author_verdict"],
                    "reviews": [x for x in (by1.get(cid), by2.get(cid)) if x],
                }
            actions_log.append({"action": "dual_blind_review", "reviewed": len(answered), "statuses": {k: v["status"] for k, v in review_records.items()}})

    elif recipe["review_mode"] == "targeted_counterexample":
        pre_consistency = check_module_claim_consistency(result, tasks_by_id, grounding)
        pre_warn_by_id: dict[str, list[dict]] = {}
        for w in pre_consistency:
            pre_warn_by_id.setdefault(w["item_id"], []).append(w)

        findings_to_review: list[dict] = []
        if recipe.get("review_findings"):
            span_verified_f, unverified_findings_demoted, findings_to_review = prepare_findings_for_review(
                repo, merged_accepted_author_audit, graph, result.get("findings") or [], max_items=8,
            )
            result = dict(result, findings=span_verified_f)

        to_review = []
        for c in result["claims"]:
            cid = c["item_id"]
            if c["verdict"] in {"true", "false"} and grounding[cid]["grounded"]:
                item_payload = {
                    "item_id": cid,
                    "statement": tasks_by_id[cid],
                    "author_verdict": c["verdict"],
                    "author_rationale": c["rationale"],
                    "author_evidence_spans": c["evidence_spans"],
                    "enclosing_functions": grounding[cid]["enclosing_functions"],
                    "host_grounded": grounding[cid]["grounded"],
                }
                if cid in closure_claim_conflicts:
                    item_payload["closure_verdict_history"] = closure_claim_conflicts[cid]
                if cid in pre_warn_by_id:
                    item_payload["module_consistency_warning"] = pre_warn_by_id[cid]
                to_review.append(item_payload)
        if to_review or findings_to_review or any(
            c["verdict"] in {"true", "false"} and not grounding[c["item_id"]]["grounded"]
            for c in result["claims"]
        ):
            rev_kwargs: dict = {}
            if findings_to_review and "findings_payload" in inspect.signature(run_review_session).parameters:
                rev_kwargs["findings_payload"] = findings_to_review
            rc, ac = (None, None)
            if to_review or findings_to_review:
                rc, ac = run_review_session(
                    repo, "counterexample", to_review, WORK / "reviews",
                    limits["session_seconds"], f"{family_id}-{method}",
                    **rev_kwargs,
                )
            if ac:
                reviewer_audits.append(ac)
            by_c = {r["item_id"]: r for r in (rc or {}).get("reviews", [])}
            for item in to_review:
                cid = item["item_id"]
                row = by_c.get(cid)
                review_records[cid] = {
                    "status": row["verdict"] if row else "insufficient",
                    "reviewed_verdict": item["author_verdict"],
                    "reviews": [row] if row else [],
                }
            finding_rev_by_id = {fr["finding_id"]: fr for fr in (rc or {}).get("finding_reviews", [])}
            for fp in findings_to_review:
                frow = finding_rev_by_id.get(fp["finding_id"])
                finding_review_records[_finding_review_key(fp)] = {
                    "finding_id": fp["finding_id"],
                    "status": frow["verdict"] if frow else "insufficient",
                    "reason": frow.get("reason", "") if frow else "复核未返回有效结果",
                    "verified_spans": frow.get("verified_spans", []) if frow else [],
                    "span_errors": frow.get("span_errors", []) if frow else [],
                }
            if finding_rev_by_id and findings_to_review:
                retracted_indices: set[int] = set()
                for fp in findings_to_review:
                    frow = finding_rev_by_id.get(fp["finding_id"])
                    if frow and frow.get("verdict") == "contradicted":
                        retracted_indices.add(int(fp["_orig_index"]))
                        retracted_findings_by_review.append({
                            "finding_id": fp["finding_id"],
                            "location": fp["location"],
                            "title": fp["title"],
                            "category": fp["category"],
                            "description": fp["description"],
                            "reason": frow.get("reason", ""),
                            "verified_spans": frow.get("verified_spans", []),
                            "span_errors": frow.get("span_errors", []),
                        })
                if retracted_indices:
                    result = dict(
                        result,
                        findings=[
                            f for idx, f in enumerate(result.get("findings") or [])
                            if idx not in retracted_indices
                        ],
                    )
            mixed_claim_reviews = sum(
                1 for r in (rc or {}).get("reviews", [])
                if r.get("verdict") != "insufficient" and r.get("span_errors")
            )
            mixed_finding_reviews = sum(
                1 for fr in (rc or {}).get("finding_reviews", [])
                if fr.get("verdict") != "insufficient" and fr.get("span_errors")
            )
            actions_log.append({
                "action": "targeted_counterexample_review",
                "reviewed": len(to_review),
                "statuses": {k: v["status"] for k, v in review_records.items()},
                "findings_reviewed": len(findings_to_review) if finding_rev_by_id else 0,
                "findings_retracted_by_review": len(retracted_findings_by_review),
                "unverified_findings_demoted": len(unverified_findings_demoted),
                "mixed_evidence_claim_reviews": mixed_claim_reviews,
                "mixed_evidence_finding_reviews": mixed_finding_reviews,
            })

            flagged = [
                {
                    "item_id": c["item_id"],
                    "statement": tasks_by_id[c["item_id"]],
                    "previous_verdict": c["verdict"],
                    "issue": (
                        "evidence_spans 未通过主机读取校验"
                        if not grounding[c["item_id"]]["grounded"]
                        else review_records.get(c["item_id"], {}).get("status")
                    ),
                    "reviewer_feedback": review_records.get(c["item_id"], {}).get("reviews", []),
                    "module_consistency_warning": pre_warn_by_id.get(c["item_id"], []),
                }
                for c in result["claims"]
                if (c["verdict"] in {"true", "false"} and not grounding[c["item_id"]]["grounded"])
                or review_records.get(c["item_id"], {}).get("status") == "contradicted"
            ]
            if recipe["enable_revision"] and flagged:
                rev_out = WORK / "author" / "revision.json"
                rev_prompt = (
                    full_prompt.replace(f"BENCH_OUTPUT={out_path}", f"BENCH_OUTPUT={rev_out}")
                    + "\n\n【对抗复核反例定向修订（仅此一轮）】\n"
                    "以下命题被对抗反例复核提出反例，或其 evidence_spans 未通过主机读取核验。"
                    "请先用 `read_file` 亲自核对相关源码行，仅修正以下被点名命题的结论与 `evidence_spans`"
                    "（同时确保对应 `modules` 摘要与修订后的命题判定保持语义一致，避免正文与命题自相矛盾；"
                    "未点名且已通过复核的命题由主机自动锁定保留，严禁改动；如需撤回误报 finding 可填 `retracted_findings`）。\n"
                    "待核查项：\n" + json.dumps(flagged, ensure_ascii=False, indent=2)
                    + "\n上一版报告摘要：\n" + json.dumps(_compact_draft(result), ensure_ascii=False)
                )
                rev_task = BatchTask(
                    batch_id=f"{family_id}-{method}-revise",
                    agent_name="os-kernel-subsys",
                    output_path=rev_out,
                    user_request=rev_prompt,
                    repo_path=repo,
                    cache_dir=WORK,
                    cache_key="",
                    cache_enabled=False,
                    cache_validator=lambda r: validate_report_shape(r, expected_ids),
                    audit_source_reads=True,
                    read_repair_rounds=0,
                    retry_generation=False,
                )
                prev_claims_by_id = {c["item_id"]: copy.deepcopy(c) for c in result["claims"]}
                flagged_by_id = {f["item_id"]: f for f in flagged}
                rev_res = run_batch_task(rev_task, schema_hint='{"overview":str,"modules":[...],"findings":[...],"claims":[...]}', timeout=limits["session_seconds"])
                rev_ok = not rev_res.get("_error") and validate_report_shape(rev_res, expected_ids) is True
                rev_audits = _collect_author_audits(rev_task, repo=repo)
                if rev_audits:
                    author_audits.extend(rev_audits)
                ignored_unflagged_edits: list[str] = []
                if rev_ok:
                    if _is_valid_author_audit(rev_task.result_read_audit, repo=repo):
                        accepted_author_audits.append(rev_task.result_read_audit)
                    merged_author_audit = merge_read_audits(repo, author_audits)
                    merged_accepted_author_audit = merge_read_audits(repo, accepted_author_audits)
                    rev_claims_by_id = {c["item_id"]: c for c in rev_res["claims"]}
                    merged_claims: list[dict] = []
                    for old_c in result["claims"]:
                        cid = old_c["item_id"]
                        if cid in flagged_by_id:
                            merged_claims.append(rev_claims_by_id[cid])
                        else:
                            cand_c = rev_claims_by_id[cid]
                            if (
                                cand_c["verdict"] != old_c["verdict"]
                                or cand_c["evidence_spans"] != old_c["evidence_spans"]
                                or cand_c["rationale"] != old_c["rationale"]
                            ):
                                ignored_unflagged_edits.append(cid)
                            merged_claims.append(prev_claims_by_id[cid])
                    merged_rev_findings = _merge_findings(
                        result.get("findings"),
                        rev_res.get("findings"),
                        retracted=rev_res.get("retracted_findings"),
                    )
                    author_retracted_specs.extend(rev_res.get("retracted_findings") or [])
                    # Revision cannot silently resurrect an independently refuted finding.
                    merged_rev_findings = [
                        f for f in merged_rev_findings
                        if not any(_findings_are_duplicate(f, old) for old in retracted_findings_by_review)
                    ]
                    if recipe.get("review_findings"):
                        merged_rev_findings, extra_unv, _ = prepare_findings_for_review(
                            repo, merged_accepted_author_audit, graph, merged_rev_findings, max_items=0,
                        )
                        unverified_findings_demoted.extend(extra_unv)
                    result = dict(
                        rev_res,
                        claims=merged_claims,
                        findings=merged_rev_findings,
                        modules=_merge_modules(result.get("modules"), rev_res.get("modules")),
                    )
                    grounding = verify_claim_spans(repo, merged_accepted_author_audit, result["claims"])
                    revised_payload = []
                    for c in result["claims"]:
                        cid = c["item_id"]
                        finfo = flagged_by_id.get(cid)
                        if finfo is None:
                            continue
                        review_records[cid] = {
                            "status": "revision_not_reviewed", "reviewed_verdict": c["verdict"], "reviews": [],
                        }
                        if grounding[cid]["grounded"] and c["verdict"] in {"true", "false"}:
                            revised_payload.append({
                                "item_id": cid, "statement": tasks_by_id[cid],
                                "author_verdict": c["verdict"], "author_rationale": c["rationale"],
                                "author_evidence_spans": c["evidence_spans"],
                                "enclosing_functions": grounding[cid]["enclosing_functions"],
                            })
                    if revised_payload:
                        # A new grounded quote is not semantic approval of the revised conclusion.
                        rr, ra = run_review_session(
                            repo, "counterexample", revised_payload, WORK / "reviews" / "post-revision",
                            limits["session_seconds"], f"{family_id}-{method}-post-revision",
                        )
                        if ra:
                            reviewer_audits.append(ra)
                        checked = {r["item_id"]: r for r in (rr or {}).get("reviews", [])}
                        for item in revised_payload:
                            row = checked.get(item["item_id"])
                            review_records[item["item_id"]] = {
                                "status": row["verdict"] if row else "insufficient",
                                "reviewed_verdict": item["author_verdict"],
                                "reviews": [row] if row else [],
                            }
                        actions_log.append({"action": "post_revision_review", "reviewed": len(revised_payload)})
                actions_log.append({
                    "action": "targeted_revision",
                    "flagged_ids": [f["item_id"] for f in flagged],
                    "accepted": rev_ok,
                    "preserved_failed_author_read_audits": 0 if rev_ok else len(rev_audits),
                    "ignored_unflagged_claim_edits": ignored_unflagged_edits,
                })

    # 4. Final per-item decisions & Claim-First HTML delivery.
    merged_author_audit = merge_read_audits(repo, author_audits)
    merged_accepted_author_audit = merge_read_audits(repo, accepted_author_audits)
    merged_all_audit = merge_read_audits(repo, author_audits + reviewer_audits)
    grounding = verify_claim_spans(repo, merged_accepted_author_audit, result["claims"])
    final_cov_author = measure_repo_read_coverage(repo, merged_author_audit, graph, parsed=result)
    final_cov_all = measure_repo_read_coverage(repo, merged_all_audit, graph, parsed=result)

    final_decisions: dict[str, dict] = {}
    for c in result["claims"]:
        cid = c["item_id"]
        raw_v = c["verdict"]
        g = grounding[cid]
        rev = review_records.get(cid, {})
        rev_st = rev.get("status", "not_reviewed")
        rev_verdict_matches = (rev.get("reviewed_verdict") == raw_v)
        demotion_reason = ""
        if method in {"single_agent", "single_agent_self_check"}:
            final_v = raw_v
            status = "grounded" if g["grounded"] else ("abstained" if raw_v == "unknown" else "ungrounded_raw")
        elif method == "dual_review":
            if raw_v in {"true", "false"} and g["grounded"] and rev_st == "supported" and rev_verdict_matches:
                final_v = raw_v
                status = "supported"
            else:
                final_v = "unknown"
                if rev_st == "supported" and not rev_verdict_matches:
                    status = "verdict_changed_after_review"
                else:
                    status = rev_st if rev_st != "not_reviewed" else ("abstained" if raw_v == "unknown" else "ungrounded_demoted")
                if raw_v in {"true", "false"}:
                    demotion_reason = f"双通道源码复核未一致通过（status={status}, grounded={g['grounded']}）"
        else:  # coverage_state_driven
            if raw_v in {"true", "false"} and g["grounded"] and rev_st == "supported" and rev_verdict_matches:
                final_v = raw_v
                status = rev_st
            else:
                final_v = "unknown"
                if rev_st == "supported" and not rev_verdict_matches:
                    status = "verdict_changed_after_review"
                else:
                    status = rev_st if rev_st != "not_reviewed" else ("abstained" if raw_v == "unknown" else "ungrounded_demoted")
                if raw_v in {"true", "false"}:
                    demotion_reason = f"未通过主机读源或反例核验（status={status}, grounded={g['grounded']}）"
        rev_span_errors = [
            err
            for rrow in (rev.get("reviews") or [])
            if isinstance(rrow, dict)
            for err in (rrow.get("span_errors") or [])
        ]
        final_decisions[cid] = {
            "item_id": cid,
            "raw_verdict": raw_v,
            "final_prediction": final_v,
            "grounded": g["grounded"],
            "review_status": rev_st,
            "status": status,
            "demotion_reason": demotion_reason,
            "verified_spans": [sp["ref"] for sp in g["verified_spans"]],
            "span_errors": g["span_errors"],
            "review_span_errors": rev_span_errors,
        }

    result = dict(result, findings=[
        dict(f, verification_status=finding_review_records.get(_finding_review_key(f), {}).get("status", "not_reviewed"))
        for f in result.get("findings") or []
    ])
    final_consistency_warnings = check_module_claim_consistency(result, tasks_by_id, grounding)
    html_text = render_claim_first_html(
        family_meta, method, result, grounding, final_decisions, initial_cov, final_cov_author,
        tasks_by_id=tasks_by_id,
        consistency_warnings=final_consistency_warnings,
    )
    (WORK / "report.html").write_text(html_text, encoding="utf-8")
    write_json(WORK / "accepted-final.json", result)
    write_json(WORK / "final-delivery.json", {
        "version": 3,
        "family_id": family_id,
        "method": method,
        "planner_policy": recipe.get("planner_policy", "none"),
        "report_sha256": report_hash(result),
        "decisions": list(final_decisions.values()),
        "findings": result.get("findings") or [],
        "pre_review_findings": pre_review_findings,
        "finding_review_records": finding_review_records,
        "retracted_findings_by_review": retracted_findings_by_review,
        "author_retracted_findings": author_retracted_specs,
        "unverified_findings_demoted": unverified_findings_demoted,
        "consistency_warnings": final_consistency_warnings,
        "author_repo_coverage_initial": initial_cov,
        "author_repo_coverage_final": final_cov_author,
        "all_sessions_repo_coverage": final_cov_all,
        "merged_author_audit": merged_author_audit,
        "merged_accepted_author_audit": merged_accepted_author_audit,
        "merged_all_audit": merged_all_audit,
        "actions": actions_log,
        "modules_count": len(result.get("modules") or []),
        "module_file_paths": sorted({p for m in result.get("modules") or [] for p in m.get("file_paths") or []}),
        "html_bytes": len(html_text.encode("utf-8")),
    })


def gateway_worker(method: str, family_id: str) -> None:
    spec = parse_json(Path("/inputs/run.json").read_bytes())
    repo = WORK / "source"
    shutil.copytree(SRC, repo, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    tasks = read_json(Path("/inputs/tasks.json"))
    family_meta = read_json(Path("/inputs/family-meta.json"))
    extra = {"thinking": {"type": spec["thinking"]}} if spec.get("thinking") else None
    before_inv = object_digest(repository_inventory(repo))
    worker_stats = {"requests": 0}
    seed_dir = Path("/inputs/seed-initial") if Path("/inputs/seed-initial").is_dir() else None
    try:
        with chat_endpoint(Path("/service/model.sock"), spec["limits"]["session_seconds"],
                           extra_body=extra, stats=worker_stats) as base_url:
            run_method_worker(method, family_id, family_meta, tasks, spec["model"], base_url,
                              spec["limits"], worker_stats=worker_stats, seed_initial_dir=seed_dir)
    finally:
        write_json(WORK / "source-integrity.json", {
            "source_unchanged": object_digest(repository_inventory(repo)) == before_inv,
        })


# =============================================================================
# Local 100% Free Scripted Provider for End-to-End Rehearsal Verification
# =============================================================================

class RepoRecallScript:
    """Deterministic local loopback model exercising all 4 arms + open finding discovery."""

    def __init__(
        self,
        repo: Path,
        tasks: list[dict],
        *,
        flip_false_id: str | None = None,
        keep_true_id: str | None = None,
    ):
        self.repo = repo
        self.tasks = tasks
        self.flip_false_id = flip_false_id or tasks[0]["id"]
        self.keep_true_id = keep_true_id or (tasks[1]["id"] if len(tasks) > 1 else tasks[0]["id"])
        self.graph = build_repo_symbol_graph(repo)
        self.impl_files = sorted(rel for rel, f in self.graph["files"].items() if f["is_impl"])
        self.anchor_file, self.anchor_span, self.anchor_read_end = self._pick_anchor()
        self.calls: list[str] = []

    def _pick_anchor(self) -> tuple[str, str, int]:
        """Pick an impl file and short line span whose enclosing function fits in one <=200-line read."""
        for rel in self.impl_files:
            total = self.graph["files"][rel]["total_lines"]
            if total < 2:
                continue
            hi_cite = min(5, total)
            overlapping = [
                fn for fn in self.graph["functions"].values()
                if fn["path"] == rel and fn["start_line"] <= hi_cite and 1 <= fn["end_line"]
            ]
            read_end = max([hi_cite] + [fn["end_line"] for fn in overlapping])
            if read_end <= 200:
                return rel, f"{rel}:1-{hi_cite}", min(max(read_end, 180), total)
        rel = self.impl_files[0]
        total = self.graph["files"][rel]["total_lines"]
        return rel, f"{rel}:1-1", min(180, total)

    @staticmethod
    def _text(m: dict) -> str:
        val = m.get("content")
        if isinstance(val, str):
            return val
        return "\n".join(p["text"] for p in (val or []) if isinstance(p, dict) and isinstance(p.get("text"), str))

    def answer(self, body: dict) -> tuple[dict, str]:
        messages = body["messages"]
        users = "\n".join(self._text(m) for m in messages if m["role"] == "user")
        tools = "\n".join(self._text(m) for m in messages if m["role"] == "tool")
        names = [t["function"]["name"] for t in body.get("tools", [])]
        if any("You are a title generator." in self._text(m) for m in messages if m["role"] == "system"):
            self.calls.append("title")
            return {"content": "仓库级代码查全本地演练"}, "stop"
        if "[完成] 报告已保存到 " in tools:
            return {"content": "已完成。"}, "stop"

        is_review = "REVIEW_OUTPUT=" in users
        is_closure_delta = "【仓库级代码查全补盲：本轮为精简增量输出会话】" in users
        is_closure = is_closure_delta or ("【仓库级代码查全补盲：本轮为增量探索会话】" in users)
        is_revision = "【对抗复核反例定向修订" in users
        is_selfcheck = "【第二轮自主补读与自查】" in users

        if is_review:
            role = "counterexample" if "独立复核角色：counterexample" in users else "check"
            self.calls.append(f"review:{role}")
            first_file = self.anchor_file
            if f"## {first_file}" not in tools:
                return self._tool_call(names, "_read_file", {"path": first_file, "start_line": 1, "end_line": self.anchor_read_end})
            m_out = re.search(r"REVIEW_OUTPUT=(/[^\s]+)", users)
            start = users.index("【待核对命题与作者结论】") + len("【待核对命题与作者结论】")
            f_marker = "【待核对开放发现】"
            if f_marker in users:
                f_idx = users.index(f_marker)
                payload = json.loads(users[start:f_idx].strip())
                findings_payload = json.loads(users[f_idx + len(f_marker):].strip())
            else:
                payload = json.loads(users[start:].strip())
                findings_payload = []
            revs = []
            for item in payload:
                verdict = (
                    "contradicted"
                    if (item.get("item_id") == self.flip_false_id and role == "counterexample" and item.get("author_verdict") == "true")
                    else "supported"
                )
                revs.append({
                    "item_id": item["item_id"],
                    "verdict": verdict,
                    "reason": "演练复核发现目标假命题反例。" if verdict == "contradicted" else "演练复核支持。",
                    "evidence_spans": [self.anchor_span],
                })
            out_payload: dict = {"reviews": revs}
            if findings_payload:
                out_payload["finding_reviews"] = [
                    {
                        "finding_id": fp["finding_id"],
                        "verdict": (
                            "contradicted"
                            if (role == "counterexample" and fp.get("title") == "疑似虚假缺陷")
                            else "supported"
                        ),
                        "reason": (
                            "演练复核发现误报反例予以撤回。"
                            if (role == "counterexample" and fp.get("title") == "疑似虚假缺陷")
                            else "演练复核确认发现成立。"
                        ),
                        "evidence_spans": [self.anchor_span],
                    }
                    for fp in findings_payload
                ]
            return self._tool_call(names, "_write_report", {
                "output_path": m_out.group(1),
                "content": json.dumps(out_payload, ensure_ascii=False),
            })

        extra_findings: list[dict] = []
        if is_closure:
            self.calls.append("closure")
            m_loc = re.search(r"目标范围：\n(\[.*?\])\n上一版报告", users, re.S)
            targets = json.loads(m_loc.group(1)) if m_loc else []
            pending = [
                {"path": t["path"], "start_line": t["start_line"], "end_line": t["end_line"]}
                for t in targets[:6]
                if f"## {t['path']}  行 {t['start_line']}-" not in tools
            ]
            if pending:
                return self._multi_tool_calls(names, "_read_file", pending)
            for t in targets[:4]:
                extra_findings.append({
                    "title": f"补盲发现 {t['path']}",
                    "category": "contract",
                    "location": f"{t['path']}:{t['start_line']}-{min(t['end_line'], t['start_line'] + 10)}",
                    "description": f"演练补盲读取 {t['path']} 发现边界行为。",
                })
        elif is_selfcheck:
            self.calls.append("selfcheck")
            extra = self.impl_files[min(2, len(self.impl_files) - 1)]
            if f"## {extra}" not in tools:
                return self._tool_call(names, "_read_file", {"path": extra, "start_line": 1, "end_line": 180})
        elif is_revision:
            self.calls.append("revision")
            first_file = self.anchor_file
            if f"## {first_file}" not in tools:
                return self._tool_call(names, "_read_file", {"path": first_file, "start_line": 1, "end_line": self.anchor_read_end})
        else:
            self.calls.append("author")
            init_files = [self.anchor_file] + [f for f in self.impl_files if f != self.anchor_file][:1]
            pending_init = [
                {"path": rel, "start_line": 1, "end_line": self.anchor_read_end if rel == self.anchor_file else 180}
                for rel in init_files
                if f"## {rel}" not in tools
            ]
            if pending_init:
                return self._multi_tool_calls(names, "_read_file", pending_init)

        m_out = re.search(r"BENCH_OUTPUT=(/[^\s]+)", users)
        if is_closure_delta:
            new_paths = sorted({t["path"] for t in targets[:4]}) if targets else []
            delta_payload = {
                "findings": extra_findings,
                "new_modules": (
                    [{
                        "name": f"补盲增量模块（{new_paths[0]}）",
                        "summary": "覆盖本轮增量补盲读取的实现文件。",
                        "file_paths": new_paths,
                    }]
                    if new_paths else []
                ),
                "updated_claims": [],
                "retracted_findings": [],
            }
            return self._tool_call(names, "_write_report", {
                "output_path": m_out.group(1),
                "content": json.dumps(delta_payload, ensure_ascii=False),
            })
        claims = []
        for t in self.tasks:
            tid = t["id"]
            if tid == self.flip_false_id:
                verdict = "false" if is_revision else "true"
            elif tid == self.keep_true_id:
                verdict = "true"
            else:
                verdict = "unknown"
            claims.append({
                "item_id": tid,
                "verdict": verdict,
                "rationale": "演练修订后改为 false。" if (tid == self.flip_false_id and is_revision) else "演练脚本输出。",
                "evidence_spans": [self.anchor_span] if verdict != "unknown" else [],
            })
        findings = [
            {
                "title": "初始发现",
                "category": "contract",
                "location": self.anchor_span,
                "description": "演练初始读取发现。",
            },
            {
                "title": "疑似虚假缺陷",
                "category": "bug",
                "location": self.anchor_span,
                "description": "演练待反例复核撤回的误报缺陷。",
            },
        ] + extra_findings
        report = {
            "overview": "本地免费演练生成的仓库级架构总览，用于端到端验证多会话查全、开放发现与反例修订链路。",
            "modules": [{"name": "核心子系统演练模块", "summary": "覆盖演练读取的核心实现文件。", "file_paths": self.impl_files[:3]}],
            "findings": findings,
            "claims": claims,
        }
        return self._tool_call(names, "_write_report", {
            "output_path": m_out.group(1),
            "content": json.dumps(report, ensure_ascii=False),
        })

    @staticmethod
    def _tool_call(names: list[str], suffix: str, args: dict) -> tuple[dict, str]:
        return RepoRecallScript._multi_tool_calls(names, suffix, [args])

    @staticmethod
    def _multi_tool_calls(names: list[str], suffix: str, args_list: list[dict]) -> tuple[dict, str]:
        tool_name, = [n for n in names if n.endswith(suffix)]
        calls = [
            {
                "index": i,
                "id": f"call_{i}_{abs(hash(json.dumps(args, sort_keys=True))) % 100000}",
                "type": "function",
                "function": {"name": tool_name, "arguments": json.dumps(args, ensure_ascii=False)},
            }
            for i, args in enumerate(args_list)
        ]
        return {"content": None, "tool_calls": calls}, "tool_calls"


def start_script(script: RepoRecallScript):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            try:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                msg, reason = script.answer(body)
            except (KeyError, ValueError, TypeError) as exc:
                self.send_error(400, f"{type(exc).__name__}: {exc}")
                return
            usage = {"prompt_tokens": 120, "completion_tokens": 20, "total_tokens": 140}
            msg = dict(msg, role="assistant")
            self.send_response(200)
            if body.get("stream"):
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                for delta, end, used in ((msg, None, {}), ({}, reason, {"usage": usage})):
                    chunk = dict(id="local", object="chat.completion.chunk", created=1, model="scripted",
                                 choices=[{"index": 0, "delta": delta, "finish_reason": end}], **used)
                    self.wfile.write(("data: " + json.dumps(chunk) + "\n\n").encode())
                self.wfile.write(b"data: [DONE]\n\n")
            else:
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"choices": [{"index": 0, "message": msg, "finish_reason": reason}],
                                             "usage": usage}).encode())

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# =============================================================================
# Host Orchestration: freeze / rehearse / execute-approved / analysis
# =============================================================================

def implementation() -> dict:
    files = {}
    for folder in (PROJECT / "src", BASE, PILOT_DIR):
        files.update({str(folder.relative_to(PROJECT) / p): sha
                      for p, sha in repository_inventory(folder).items() if not p.endswith(".pyc")})
    return files


def _extract_seed_initial_bundle(
    seed_study: Path,
    family_id: str,
    source_method: str,
    dest_repo: Path,
) -> tuple[Path, Path, dict]:
    """Locate and validate a frozen initial draft + initial author read audit from an existing study."""
    seed_study = seed_study.resolve()
    slot = seed_study / "observed" / family_id / source_method
    worker = slot / "run" / "worker"
    init_report_src = worker / "accepted-initial.json"
    if not init_report_src.is_file():
        raise ValueError(f"Seed initial report missing: {init_report_src}")
    expected_batch = f"{family_id}-{source_method}"
    audit_matches: list[Path] = []
    audit_root = worker / "audit"
    if audit_root.is_dir():
        for ap in sorted(audit_root.rglob("audit.json")):
            try:
                aud = read_json(ap)
            except Exception:  # noqa: BLE001
                continue
            if (isinstance(aud, dict)
                    and aud.get("batch_id") == expected_batch
                    and _is_valid_author_audit(aud, repo=dest_repo)):
                audit_matches.append(ap)
    if len(audit_matches) != 1:
        raise ValueError(
            f"Expected exactly 1 valid initial author audit for {expected_batch} in {audit_root}, found {len(audit_matches)}"
        )
    init_audit_src = audit_matches[0]

    # Compute exact initial-stage API receipt cost from egress if present.
    init_reqs: list[dict] = []
    egress = slot / "egress"
    req_plain, req_gz = egress / "requests.jsonl", egress / "requests.jsonl.gz"
    resp_plain, resp_gz = egress / "responses.jsonl", egress / "responses.jsonl.gz"
    if (req_plain.is_file() or req_gz.is_file()) and (resp_plain.is_file() or resp_gz.is_file()):
        def _load_jsonl(p: Path, pgz: Path) -> list[dict]:
            with (p.open(encoding="utf-8") if p.is_file() else gzip.open(pgz, "rt", encoding="utf-8")) as fh:
                return [parse_json(line) for line in fh if line.strip()]
        req_rows = _load_jsonl(req_plain, req_gz)
        resp_by_seq = {r["seq"]: r for r in _load_jsonl(resp_plain, resp_gz)}
        for req in sorted(req_rows, key=lambda r: r["seq"]):
            msgs = (req.get("body") or {}).get("messages") or []
            user_txt = "\n".join(str(m.get("content") or "") for m in msgs if m.get("role") == "user")
            if ("REVIEW_OUTPUT=" in user_txt
                    or "closure-" in user_txt
                    or "【仓库级代码查全补盲" in user_txt
                    or "【对抗复核反例定向修订" in user_txt
                    or "【第二轮自主补读与自查】" in user_txt):
                continue
            if "BENCH_OUTPUT=" in user_txt:
                res = resp_by_seq.get(req["seq"]) or {}
                if res.get("forwarded") is True:
                    init_reqs.append({"usage": res.get("usage")})

    seed_prop_path = seed_study / "proposal.json"
    seed_prop_sha = digest(seed_prop_path.read_bytes()) if seed_prop_path.is_file() else ""
    meta = {
        "dev_replay_from_initial": True,
        "source_study_dir": str(seed_study),
        "source_proposal_sha256": seed_prop_sha,
        "source_family_id": family_id,
        "source_method": source_method,
        "source_initial_report_path": str(init_report_src),
        "source_initial_audit_path": str(init_audit_src),
        "source_initial_report_sha256": digest(init_report_src.read_bytes()),
        "source_initial_audit_sha256": digest(init_audit_src.read_bytes()),
        "initial_stage_cost": compute_known_usd(init_reqs) if init_reqs else None,
    }
    return init_report_src, init_audit_src, meta


def freeze(
    output: Path,
    families: list[str] | None = None,
    *,
    suite: str = "main",
    methods: list[str] | None = None,
    seed_initial_from: Path | None = None,
    seed_source_method: str = "coverage_state_driven",
) -> dict:
    bc = _load_catalog()
    suite_methods = methods_for_suite(suite)
    if methods is None:
        selected_methods = list(suite_methods)
    else:
        if not methods or len(set(methods)) != len(methods) or not set(methods) <= set(suite_methods):
            raise ValueError(f"Invalid methods {methods!r} for suite {suite!r} (allowed: {list(suite_methods)})")
        selected_methods = list(methods)
    output = output.resolve()
    if output.exists() or PROJECT in output.parents or output == PROJECT:
        raise ValueError("Study output directory must be new and outside project repo")
    selected_families = families or list(bc.FAMILIES)
    output.mkdir(parents=True, mode=0o700)

    units = []
    family_snapshots = {}
    seed_initial_manifest: dict[str, dict] = {}
    seed_root = seed_initial_from.resolve() if seed_initial_from is not None else None
    for fid in selected_families:
        spec = bc.FAMILIES[fid]
        dest_repo = output / "repos" / fid
        if seed_root is not None:
            seed_repo = seed_root / "repos" / fid
            if not seed_repo.is_dir():
                raise ValueError(f"Seed study missing frozen repo for {fid}: {seed_repo}")
            shutil.copytree(seed_repo, dest_repo)
        else:
            rels = bc.collect_family_files(fid)
            for rel in rels:
                dst = dest_repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(spec["source_root"] / rel, dst)
        repo_sha = object_digest(repository_inventory(dest_repo))
        graph = build_repo_symbol_graph(dest_repo)
        if graph.get("truncated"):
            raise ValueError(f"Symbol graph truncated on {fid}: Increase max_files before freezing")
        items = bc.BENCHMARK_ITEMS[fid]
        open_targets = bc.OPEN_DISCOVERY_TARGETS[fid]
        all_gold_targets = [t for it in items for t in it["gold_evidence"]]
        rec = measure_target_symbol_recall(dest_repo, None, graph, all_gold_targets)
        if rec["unresolved_targets"]:
            raise ValueError(f"Unresolved claim gold target symbol in {fid}: {rec['unresolved_targets']}")
        for ot in open_targets:
            if not (dest_repo / ot["path"]).is_file():
                raise ValueError(f"Missing open target file in {fid}: {ot['path']}")
        gold_claims_with_pub = [
            dict(it, public_id=f"claim-{idx:02d}")
            for idx, it in enumerate(items, start=1)
        ]
        public_tasks = [{"id": it["public_id"], "statement": it["statement"]} for it in gold_claims_with_pub]
        if seed_root is not None:
            seed_tasks_path = seed_root / "public" / fid / "tasks.json"
            if not seed_tasks_path.is_file() or read_json(seed_tasks_path) != public_tasks:
                raise ValueError(f"Seed study public tasks.json disagrees with catalog for {fid}")
            init_rep_src, init_aud_src, seed_meta = _extract_seed_initial_bundle(
                seed_root, fid, seed_source_method, dest_repo,
            )
            seed_dest = output / "seed_initial" / fid
            seed_dest.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(init_rep_src, seed_dest / "accepted-initial.json")
            shutil.copyfile(init_aud_src, seed_dest / "initial-audit.json")
            write_json(seed_dest / "seed-meta.json", seed_meta)
            seed_initial_manifest[fid] = {
                "accepted_initial_sha256": digest((seed_dest / "accepted-initial.json").read_bytes()),
                "initial_audit_sha256": digest((seed_dest / "initial-audit.json").read_bytes()),
                "seed_meta_sha256": digest((seed_dest / "seed-meta.json").read_bytes()),
                "source_proposal_sha256": seed_meta["source_proposal_sha256"],
                "source_method": seed_source_method,
                "initial_stage_cost": seed_meta["initial_stage_cost"],
            }
        family_meta = {
            "id": fid,
            "name": spec["name"],
            "domain_note": spec["domain_note"],
            "language": spec.get("language", "c"),
        }
        write_json(output / "public" / fid / "tasks.json", public_tasks)
        write_json(output / "public" / fid / "family-meta.json", family_meta)
        write_json(output / "gold" / f"{fid}.json", {"claims": gold_claims_with_pub, "open_targets": open_targets})
        tasks_sha = digest((output / "public" / fid / "tasks.json").read_bytes())
        meta_sha = digest((output / "public" / fid / "family-meta.json").read_bytes())
        gold_sha = digest((output / "gold" / f"{fid}.json").read_bytes())

        impl_files = [f for f in graph["files"].values() if f["is_impl"]]
        family_snapshots[fid] = {
            "name": spec["name"],
            "repository_sha256": repo_sha,
            "gold_sha256": gold_sha,
            "tasks_sha256": tasks_sha,
            "family_meta_sha256": meta_sha,
            "total_files": len(graph["files"]),
            "impl_files": len(impl_files),
            "impl_lines": sum(f["total_lines"] for f in impl_files),
            "functions": len(graph["functions"]),
            "symbol_graph_truncated": bool(graph.get("truncated")),
            "gold_symbol_resolvable_in_slice": True,
            "open_discovery_targets": len(open_targets),
            "claim_gold_targets": rec["total_targets"],
        }
        for it in gold_claims_with_pub:
            units.append({
                "id": it["id"],
                "task_id": f"repo-recall-{fid}",
                "family_id": fid,
                "split": "validation",
                "repository_sha256": repo_sha,
                "statement": it["statement"],
                "scope": spec["name"],
                "conditions": [f"{spec['name']} 冻结源码快照（SHA-256={repo_sha[:12]}）"],
                "oracle": {
                    "status": "verified",
                    "kind": "source_inspected_catalog",
                    "label": it["gold_label"],
                    "artifact_sha256": gold_sha,
                    "limitations": (
                        "对照冻结源码切片（含同切片头文件与被调函数）逐项核对的目录标签，公开题单使用中性编号 claim-01..06 不透露目标模块或函数；"
                        "非独立多人双盲人工裁决，且自动符号可解析检查不等价于外部调用前提的语义完备证明。"
                    ),
                },
            })

    files = implementation()
    write_json(output / "implementation-files.json", files)
    bundle_sha = object_digest(files)
    methods = [{"id": m, "implementation_sha256": object_digest({"files": bundle_sha, "recipe": r}), "recipe": r}
               for m, r in suite_methods.items()]
    comparisons = (
        [
            {"candidate": "coverage_state_driven", "reference": "sharded_sequential", "role": "primary"},
            {"candidate": "coverage_state_driven", "reference": "sharded_random_unread", "role": "exploratory"},
            {"candidate": "coverage_state_driven", "reference": "sharded_graph_hubs_only", "role": "exploratory"},
        ]
        if suite == "planner_ablation"
        else [
            {"candidate": "closure_delta_coalesced", "reference": "coverage_state_driven", "role": "primary"},
            {"candidate": "closure_delta_coalesced_capped", "reference": "coverage_state_driven", "role": "exploratory"},
            {"candidate": "closure_delta_coalesced", "reference": "sharded_sequential", "role": "exploratory"},
        ]
        if suite == "dev_closure_prototype"
        else [
            {"candidate": "coverage_state_driven", "reference": "single_agent", "role": "primary"},
            {"candidate": "coverage_state_driven", "reference": "single_agent_self_check", "role": "exploratory"},
            {"candidate": "coverage_state_driven", "reference": "dual_review", "role": "exploratory"},
        ]
    )
    study_prefix = (
        "planner-ablation-audit"
        if suite == "planner_ablation"
        else "dev-closure-prototype"
        if suite == "dev_closure_prototype"
        else "multi-family-unspoiled-audit"
    )
    for phase in ("rehearsal", "observed"):
        design = {
            "version": 2,
            "study_id": f"{study_prefix}-{phase}",
            "evaluation_split": "validation",
            "data_origin": "synthetic_fixture" if phase == "rehearsal" else "observed",
            "prediction_schema": "boolean_or_abstain",
            "methods": methods,
            "repetitions": [0],
            "units": units,
            "budget_per_run": {
                "max_model_requests": LIMITS["max_requests"],
                "max_total_tokens": LIMITS["max_total_tokens"],
                "max_wall_seconds": LIMITS["wall_seconds"],
                "max_execution_seconds": 60,
            },
            "bootstrap": {"seed": 20261123, "resamples": 2000},
            "comparisons": comparisons,
        }
        validate_protocol(design)
        write_json(output / f"{phase}-design.json", design)

    n_runs = len(selected_methods) * len(selected_families)
    max_study_reqs = n_runs * LIMITS["max_requests"]
    max_study_tokens = n_runs * LIMITS["max_total_tokens"]
    max_study_out = min(max_study_tokens, max_study_reqs * LIMITS["max_completion_tokens"])
    max_study_in_miss = max(0, max_study_tokens - max_study_out)
    peak_bound = round((max_study_out / 1e6 * 1.20 + max_study_in_miss / 1e6 * 0.30) + 0.005, 2)
    proposal = {
        "version": 6,
        "suite": suite,
        "targeted_subset": selected_methods != list(suite_methods) or selected_families != list(bc.FAMILIES),
        "dev_replay_from_initial": bool(seed_root is not None),
        "scope": (
            f"[LOCAL DEV VALIDATION — REUSED INITIAL DRAFT, NOT A FULL MAIN COMPARISON] "
            f"{len(selected_families)} families x {len(selected_methods)} arms (reused initial from {seed_source_method})"
            if seed_root is not None
            else (
                f"{len(selected_families)} OS kernel families x {len(selected_methods)} single-factor controlled planner arms "
                "(v5.4: blind claim-01..06 IDs, finding counterexample review & retraction, module-claim consistency, decomposed delivery vs budget compliance)"
                if suite == "planner_ablation"
                else f"{len(selected_families)} OS kernel families x {len(selected_methods)} local closure prototype arms "
                "(delta-only closure output + coalesced file-clustered reads, unchanged counterexample review)"
                if suite == "dev_closure_prototype"
                else f"{len(selected_families)} OS kernel families x {len(selected_methods)} matched-budget arms "
                "(v5.4: C+Rust multilingual, blind claim-01..06 IDs, finding counterexample review & retraction, decomposed delivery vs budget compliance)"
            )
        ),
        "families": selected_families,
        "family_snapshots": family_snapshots,
        "methods": selected_methods,
        "opencode_sha256": digest(NATIVE.read_bytes()),
        "implementation_sha256": bundle_sha,
        "model": "deepseek-flash",
        "thinking": "disabled",
        "upstream": "https://api.deepseek.com/v1",
        "limits": LIMITS,
        "peak_USD_per_million": {"input_miss": 0.30, "input_hit": 0.006, "output": 1.20},
        "total_runs": n_runs,
        "max_study_requests": max_study_reqs,
        "max_study_total_tokens": max_study_tokens,
        "max_study_output_tokens": max_study_out,
        "peak_token_fee_bound_USD_rounded_up": peak_bound,
        "budget_basis": "114,688 OpenCode auto-compaction context (<131,072 model limit); reserve 131,072 input + 12,288 output tokens before each dispatch",
        "frozen_files": {p.name: digest(p.read_bytes()) for p in output.iterdir() if p.is_file()},
    }
    if seed_root is not None:
        proposal["seed_initial"] = {
            "source_study_dir": str(seed_root),
            "source_method": seed_source_method,
            "families": seed_initial_manifest,
        }
    write_json(output / "proposal.json", proposal)
    return {
        "proposal_sha256": digest((output / "proposal.json").read_bytes()),
        "directory": str(output),
        "suite": suite,
        "targeted_subset": proposal["targeted_subset"],
        "dev_replay_from_initial": proposal["dev_replay_from_initial"],
        "families": selected_families,
        "methods": selected_methods,
        "total_runs": n_runs,
        "peak_bound_USD": peak_bound,
    }


def _prepare_worker_impl(impl_dir: Path) -> Path:
    """Copy minimal runtime code into the bwrap tree — NEVER copy benchmark_catalog.py or tests."""
    shutil.copytree(PROJECT / "src", impl_dir / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    base_dest = impl_dir / "experiments" / BASE.name
    base_dest.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(BASE / "study_repo_recall.py", base_dest / "study_repo_recall.py")
    pilot_dest = impl_dir / "experiments" / PILOT_DIR.name
    pilot_dest.mkdir(parents=True, exist_ok=True)
    for fname in ("gateway.py", "observed_opencode.py"):
        shutil.copyfile(PILOT_DIR / fname, pilot_dest / fname)
    observer = pilot_dest / "observed_opencode.py"
    observer.chmod(0o700)
    return observer


def launch_run(method: str, family_id: str, study: Path, output: Path, socket_path: Path, run_spec: dict) -> dict:
    output.mkdir(parents=True, mode=0o700)
    work = output / "worker"
    work.mkdir(mode=0o700)
    impl_dir = output / "implementation"
    observer = _prepare_worker_impl(impl_dir)
    frozen_impl = read_json(study / "implementation-files.json")
    copied_impl = repository_inventory(impl_dir)
    if (object_digest(frozen_impl) != run_spec["implementation_sha256"]
            or any(frozen_impl.get(rel) != sha for rel, sha in copied_impl.items())):
        raise ValueError("Worker implementation differs from frozen manifest; refusing to start")
    venv = Path(sys.prefix)
    deps = Path.home() / ".cache/oskernel-description-test-deps"
    user_packages = Path(site.getusersitepackages())
    write_json(output / "public-run.json", run_spec)
    command = [
        "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home/niu", "--clearenv",
    ]
    for p in ("/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache", "/etc/alternatives", "/etc/passwd", "/etc/group"):
        command.extend(["--ro-bind", p, p])
    # NOTE: gold/<family>.json is NEVER mounted into bwrap!
    bind_pairs = [
        (impl_dir, PROJECT),
        (venv, venv),
        (deps, deps),
        (user_packages, user_packages),
        (observer, "/opt/pilot/bin/opencode"),
        (NATIVE, "/opt/pilot/native"),
        (study / "repos" / family_id, SRC),
        (study / "public" / family_id / "tasks.json", "/inputs/tasks.json"),
        (study / "public" / family_id / "family-meta.json", "/inputs/family-meta.json"),
        (output / "public-run.json", "/inputs/run.json"),
        (socket_path, "/service/model.sock"),
    ]
    seed_dir = study / "seed_initial" / family_id
    if run_spec.get("dev_replay_from_initial") and seed_dir.is_dir():
        bind_pairs.append((seed_dir, "/inputs/seed-initial"))
    for src, dest in bind_pairs:
        command.extend(["--ro-bind", str(src), str(dest)])
    command.extend(["--bind", str(work), str(WORK), "--chdir", str(PROJECT)])
    env = {
        "PATH": "/opt/pilot/bin:/usr/bin:/bin",
        "HOME": str(Path.home()),
        "LC_ALL": "C.UTF-8",
        "PYTHONPATH": f"{PROJECT / 'src'}:{deps}:{PILOT_DIR}:{BASE}",
        "PYTHONDONTWRITEBYTECODE": "1",
        "AGENT_EXPERIMENT_OUTPUT_PATH": "1",
        "PILOT_VENV": str(venv),
        "PILOT_DEPS": str(deps),
        "PILOT_USER_SITE": str(user_packages),
        "OPENCODE_DISABLE_DEFAULT_PLUGINS": "true",
        "OPENCODE_DISABLE_PROJECT_CONFIG": "true",
        "OPENCODE_DISABLE_AUTOUPDATE": "true",
        "OPENCODE_DISABLE_LSP_DOWNLOAD": "true",
        "OPENCODE_DISABLE_MODELS_FETCH": "true",
    }
    for k, v in env.items():
        command.extend(["--setenv", k, v])
    command.extend([sys.executable, str(BASE / "study_repo_recall.py"), "--gateway-worker", method, "--family", family_id])
    started = time.monotonic()
    status = {"status": "failed", "timeout": False}
    try:
        with (output / "stdout.txt").open("xb") as out_f, (output / "stderr.txt").open("xb") as err_f:
            proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=out_f, stderr=err_f,
                                  timeout=run_spec["limits"]["wall_seconds"])
        status["returncode"] = proc.returncode
        if proc.returncode == 0 and (work / "final-delivery.json").is_file():
            if read_json(work / "source-integrity.json").get("source_unchanged") is True:
                status["status"] = "completed"
    except subprocess.TimeoutExpired:
        status["timeout"] = True
    finally:
        status["wall_seconds"] = time.monotonic() - started
        write_json(output / "result.json", status)
    return status


def _effective_downstream_limits(proposal: dict, family_id: str) -> dict:
    """Derive per-family limits, deducting reused initial requests/tokens under dev_replay_from_initial."""
    eff = dict(proposal["limits"])
    if not proposal.get("dev_replay_from_initial"):
        return eff
    fam_seed = ((proposal.get("seed_initial") or {}).get("families") or {}).get(family_id) or {}
    init_cost = fam_seed.get("initial_stage_cost")
    if isinstance(init_cost, dict):
        seed_reqs = int(init_cost.get("requests") or 0)
        seed_toks = int(init_cost.get("total_tokens") or 0)
        eff["max_requests"] = max(1, int(eff["max_requests"]) - seed_reqs)
        eff["max_total_tokens"] = max(200_000, int(eff["max_total_tokens"]) - seed_toks)
    return eff


def run_host(method: str, family_id: str, study: Path, phase: str, directory: Path, policy_sha: str, parent_pid: int) -> None:
    if ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL, 0, 0, 0) or os.getppid() != parent_pid:
        raise RuntimeError("Supervisor unavailable")
    os.setsid()
    proposal = read_json(study / "proposal.json")
    design = read_json(study / f"{phase}-design.json")
    budget = RequestBudget(directory / "budget.jsonl", policy_sha)
    model = "scripted" if phase == "rehearsal" else proposal["model"]
    eff_limits = _effective_downstream_limits(proposal, family_id)
    run_spec = {
        "data_origin": design["data_origin"],
        "model": model,
        "thinking": proposal.get("thinking"),
        "limits": eff_limits,
        "implementation_sha256": proposal["implementation_sha256"],
        "dev_replay_from_initial": bool(proposal.get("dev_replay_from_initial")),
    }
    server = None
    script = None
    if phase == "rehearsal":
        tasks = read_json(study / "public" / family_id / "tasks.json")
        # Host-only synthetic fixture picks one False and one True id to test FA/revision end-to-end.
        gold_claims = read_json(study / "gold" / f"{family_id}.json")["claims"]
        flip_false_id = next(it.get("public_id", it["id"]) for it in gold_claims if it["gold_label"] is False)
        keep_true_id = next(it.get("public_id", it["id"]) for it in gold_claims if it["gold_label"] is True)
        script = RepoRecallScript(
            study / "repos" / family_id, tasks,
            flip_false_id=flip_false_id, keep_true_id=keep_true_id,
        )
        server = start_script(script)
        upstream, credential = f"http://127.0.0.1:{server.server_port}", "fixture-placeholder"
    else:
        cfg = tomllib.loads((PROJECT / "config.toml").read_text())["api"]
        if cfg["base_url"].rstrip("/") != proposal["upstream"] or not cfg.get("key"):
            raise ValueError("Approved provider configuration unavailable")
        upstream, credential = proposal["upstream"], cfg["key"]
    egress = directory / "egress"
    try:
        with tempfile.TemporaryDirectory(prefix="repo-recall-") as sockdir:
            sock_path = Path(sockdir) / "model.sock"
            with RecordingProxy(upstream, credential, egress, timeout=LIMITS["session_seconds"],
                                budget=budget, unix_socket=sock_path) as proxy:
                proxy.label = f"{family_id}:{method}"
                launch_run(method, family_id, study, directory / "run", sock_path, run_spec)
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
            write_json(directory / "fixture-received.json", script.calls)
        compress_logs(egress)


def accounting(directory: Path, budget: RequestBudget) -> dict:
    def rows(name: str):
        f = directory / f"{name}.jsonl"
        gz = f.with_suffix(".jsonl.gz")
        if f.exists() and gz.exists():
            raise ValueError("Overlapping plain and compressed receipts")
        if not f.exists() and not gz.exists():
            return []
        with (f.open(encoding="utf-8") if f.exists() else gzip.open(gz, "rt", encoding="utf-8")) as handle:
            return [parse_json(line) for line in handle]

    requests, responses = rows("requests"), rows("responses")
    state = budget.snapshot()
    reserved = state["reservations"]
    ordered = sorted(requests, key=lambda r: r["seq"])
    by_seq = {r["seq"]: r for r in responses}
    forwarded, denied, seen = [], [], set()
    for req in ordered:
        seq = req["seq"]
        res = by_seq[seq]
        if res.get("forwarded") is False and res.get("status") == 402:
            denied.append(seq)
            continue
        key = res.get("budget_request_id")
        reservation = reserved.get(key, {})
        if (key in seen or res.get("forwarded") is not True
                or reservation.get("request_sha256") != object_digest(req["body"])
                or reservation.get("state") not in ("known", "unknown", "bound_violation")
                or res.get("budget_settlement_error")):
            raise ValueError("Forwarding and budget ledger disagree")
        usage = res.get("usage") if reservation["state"] != "unknown" else None
        seen.add(key)
        forwarded.append({
            "segment": "egress", "sequence": seq, "status": res.get("status"),
            "usage": usage, "reservation": key, "state": reservation["state"],
            "requested_model": req["body"]["model"], "returned_models": res.get("returned_models", []),
        })
    if seen != set(reserved) or len(denied) != state["denied_requests"]:
        raise ValueError("Missing reservations or denials")
    return {
        "requests": forwarded, "denied_before_forwarding": denied,
        "charged_tokens": state["charged_tokens"], "ledger_complete": True,
        "halted": state["halted"], "journal_sha256": state["journal_sha256"],
    }


def compute_known_usd(requests: list[dict]) -> dict:
    hit = miss = out = unk = peak_prompt = 0
    for r in requests:
        u = r.get("usage")
        if not isinstance(u, dict):
            unk += 1
            continue
        p = int(u.get("prompt_tokens") or 0)
        if p > peak_prompt:
            peak_prompt = p
        h = int(u.get("prompt_cache_hit_tokens") or 0)
        m = int(u.get("prompt_cache_miss_tokens") or (p - h))
        c = int(u.get("completion_tokens") or 0)
        hit += max(0, h)
        miss += max(0, m)
        out += max(0, c)
    usd = hit / 1e6 * 0.006 + miss / 1e6 * 0.30 + out / 1e6 * 1.20
    return {
        "requests": len(requests),
        "unknown_usage_requests": unk,
        "peak_prompt_tokens": peak_prompt,
        "prompt_hit": hit,
        "prompt_miss": miss,
        "completion_tokens": out,
        "total_tokens": hit + miss + out,
        "known_usd": round(usd, 5),
    }


def _tool_output_has_returned_lines(content: str) -> bool:
    """Return True iff a read tool output actually returned at least one numbered source line."""
    if not content or content.lstrip().startswith(("[错误]", "Error", "error")):
        return False
    m_tag = re.search(r"<(?:content|file)>\n?(.*?)\n?</(?:content|file)>", content, re.S)
    if m_tag is not None:
        return bool(re.search(r"^\s*[1-9]\d*(?:: |\| ?|\t)", m_tag.group(1), re.M))
    if content.startswith("## "):
        return bool(re.search(r"^\s*[1-9]\d* \| ", content, re.M))
    return bool(re.search(r"^\s*[1-9]\d*(?:\s*\| |: |\t)", content, re.M))


def extract_actual_touched_impl_files(directory: Path, impl_set: set[str]) -> list[str]:
    """Recover every implementation file (.c/.cc/.cpp/.rs) actually returned to the model via audit JSONs or egress tool logs.

    Works even for budget_exhausted / failed runs that never wrote final-delivery.json,
    preventing failed deliveries from being misreported as zero file reading.
    Requires at least one genuinely returned source line (ignores out-of-range empty reads)
    and scans nested audit JSONs recursively.
    """
    touched: set[str] = set()
    audit_dir = directory / "run/worker/audit"
    if audit_dir.is_dir():
        for ap in sorted(audit_dir.rglob("*.json")):
            try:
                data = parse_json(ap.read_bytes())
                if not isinstance(data, dict):
                    continue
                for f in data.get("files") or []:
                    if not isinstance(f, dict):
                        continue
                    rel = str(f.get("path") or "")
                    has_range = any(
                        isinstance(r, (list, tuple)) and len(r) == 2 and int(r[1]) >= int(r[0]) >= 1
                        for r in (f.get("returned_ranges") or [])
                    )
                    if rel in impl_set and (has_range or int(f.get("returned_lines") or 0) > 0):
                        touched.add(rel)
            except Exception:  # noqa: BLE001
                continue
    egress = directory / "egress"
    req_plain = egress / "requests.jsonl"
    req_gz = egress / "requests.jsonl.gz"
    handle = (
        req_plain.open(encoding="utf-8") if req_plain.is_file()
        else (gzip.open(req_gz, "rt", encoding="utf-8") if req_gz.is_file() else None)
    )
    if handle is not None:
        with handle:
            for line in handle:
                try:
                    row = parse_json(line)
                except Exception:  # noqa: BLE001
                    continue
                msgs = (row.get("body") or {}).get("messages") or []
                call_map: dict[str, tuple[str, dict]] = {}
                for msg in msgs:
                    role = msg.get("role")
                    if role == "assistant":
                        for tc in msg.get("tool_calls") or []:
                            fn = tc.get("function") or {}
                            try:
                                tc_args = json.loads(fn.get("arguments") or "{}")
                            except Exception:  # noqa: BLE001
                                tc_args = {}
                            call_map[str(tc.get("id") or "")] = (
                                str(fn.get("name") or ""),
                                tc_args if isinstance(tc_args, dict) else {},
                            )
                    elif role == "tool":
                        content = msg.get("content")
                        if not isinstance(content, str):
                            content = "\n".join(
                                p.get("text", "") for p in (content or [])
                                if isinstance(p, dict) and isinstance(p.get("text"), str)
                            )
                        if not _tool_output_has_returned_lines(content):
                            continue
                        tc_name, tc_args = call_map.get(str(msg.get("tool_call_id") or ""), ("", {}))
                        if "read" in tc_name:
                            raw_p = str(tc_args.get("path") or tc_args.get("filePath") or "").strip().lstrip("./")
                            for rel in impl_set:
                                if raw_p == rel or raw_p.endswith("/" + rel):
                                    touched.add(rel)
                                    break
                        for rel in impl_set:
                            if (f"## {rel}" in content or f"<path>{rel}</path>" in content
                                    or f"/{rel}</path>" in content):
                                touched.add(rel)
    return sorted(touched)


def summarize_run(method: str, family_id: str, study: Path, phase: str, directory: Path,
                  budget: RequestBudget, elapsed: float, host_ok: bool) -> tuple[dict, dict]:
    design = read_json(study / f"{phase}-design.json")
    method_sha = next(m["implementation_sha256"] for m in design["methods"] if m["id"] == method)
    family_units = [u for u in design["units"] if u["family_id"] == family_id]
    task_id = f"repo-recall-{family_id}"
    ident = {
        "protocol_sha256": object_digest(design),
        "task_id": task_id,
        "task_sha256": task_digest(task_id, family_units),
        "method_id": method,
        "implementation_sha256": method_sha,
        "repetition": 0,
        "receipt_id": f"{phase}:{family_id}:{method}",
    }
    state = budget.snapshot()
    problems = []
    try:
        cost = accounting(directory / "egress", budget)
    except Exception as exc:  # noqa: BLE001
        cost = {"ledger_complete": False, "charged_tokens": state["charged_tokens"], "requests": []}
        problems.append(f"usage: {type(exc).__name__}: {exc}")
    write_json(directory / "usage.json", cost)
    work = directory / "run/worker"
    repo = study / "repos" / family_id
    graph = build_repo_symbol_graph(repo)
    impl_set = {rel for rel, info in graph["files"].items() if info["is_impl"]}
    full_graph_cf_total = len({
        cid
        for caller_id, callees in graph["callees"].items()
        for cid in callees
        if graph["functions"][cid]["path"] != graph["functions"][caller_id]["path"]
    })
    cross_file_edge_total = sum(
        1
        for caller_id, callees in graph["callees"].items()
        for cid in callees
        if graph["functions"][cid]["path"] != graph["functions"][caller_id]["path"]
    )
    actual_touched = extract_actual_touched_impl_files(directory, impl_set)
    predictions = {}
    denied = state["denied_requests"]
    metrics: dict = {
        "family_id": family_id, "method": method, "status": "failed",
        "strict_status": "failed", "delivery_status": "failed",
        "valid_delivery": False,
        "budget_policy_compliant": (denied == 0 and not state["halted"]),
        "budget_denied_requests": denied,
        "cost": compute_known_usd(cost["requests"]), "wall_seconds": round(elapsed, 2),
        "total_impl_files": len(impl_set),
        "total_full_graph_cross_file_targets": full_graph_cf_total,
        "total_cross_file_edge_coread_targets": cross_file_edge_total,
        "actual_touched_impl_files": len(actual_touched),
        "actual_impl_file_touch_recall": round(len(actual_touched) / len(impl_set), 4) if impl_set else None,
        "self_check_executed": (
            any((work / "author").glob("*-selfcheck*"))
            or any((work / "audit").glob("*-selfcheck*"))
        ),
        "self_check_accepted": False,
    }
    try:
        outcome = read_json(directory / "run/result.json")
        if not host_ok or outcome.get("status") != "completed" or state["halted"] or elapsed > LIMITS["wall_seconds"]:
            problems.append("host_or_run_incomplete")
        if not (work / "report.html").is_file() or not (work / "report.html").stat().st_size:
            problems.append("missing_html_report")
        delivery = read_json(work / "final-delivery.json")
        gold_bundle = read_json(study / "gold" / f"{family_id}.json")
        gold_items = gold_bundle["claims"]
        open_targets = gold_bundle["open_targets"]
        gold_by_id = {g["id"]: g for g in gold_items}
        id_to_canonical = {
            **{g["id"]: g["id"] for g in gold_items},
            **{g["public_id"]: g["id"] for g in gold_items if g.get("public_id")},
        }
        items_by_id = {u["id"]: u for u in family_units}

        author_audit = delivery["merged_author_audit"]
        accepted_author_audit = delivery.get("merged_accepted_author_audit") or author_audit
        all_audit = delivery["merged_all_audit"]
        author_cov = measure_repo_read_coverage(repo, author_audit, graph)
        all_cov = measure_repo_read_coverage(repo, all_audit, graph)
        if author_cov["touched_impl_files"] > metrics["actual_touched_impl_files"]:
            metrics["actual_touched_impl_files"] = author_cov["touched_impl_files"]
            metrics["actual_impl_file_touch_recall"] = author_cov["impl_file_touch_recall"]
        all_gold_targets = [tuple(t) for g in gold_items for t in g["gold_evidence"]]
        gold_rec_author = measure_target_symbol_recall(repo, author_audit, graph, all_gold_targets)
        open_target_syms = [(ot["path"], ot["symbol"], ot["start_line"], ot["end_line"]) for ot in open_targets]
        open_read_rec = measure_target_symbol_recall(repo, author_audit, graph, open_target_syms)
        open_discovery = evaluate_open_discovery(repo, accepted_author_audit, delivery.get("findings") or [], open_targets)

        initial_by_id: dict[str, bool | None] = {}
        init_path = work / "accepted-initial.json"
        if init_path.is_file():
            init_report = read_json(init_path)
            for ic in init_report.get("claims") or []:
                if isinstance(ic, dict):
                    canon_init_id = id_to_canonical.get(str(ic.get("item_id") or ""))
                    if canon_init_id in gold_by_id:
                        initial_by_id[canon_init_id] = {"true": True, "false": False, "unknown": None}.get(ic.get("verdict"))

        correct = fa = fr = abstained = grounded_correct = exact_gold_cited_correct = ungrounded = 0
        pre_gate_correct = pre_gate_fa = pre_gate_fr = 0
        initial_draft_correct = initial_draft_fa = initial_draft_fr = initial_draft_abstained = 0
        item_details = []
        g_fns = list(graph["functions"].values())
        for row in delivery["decisions"]:
            raw_uid = row["item_id"]
            uid = id_to_canonical.get(raw_uid, raw_uid)
            if uid not in gold_by_id:
                raise ValueError(f"Unknown claim item_id {raw_uid!r} in final-delivery.json")
            if uid in predictions:
                raise ValueError(f"Duplicate claim item_id {raw_uid!r} in final-delivery.json")
            gold = gold_by_id[uid]["gold_label"]
            final_val = {"true": True, "false": False, "unknown": None}[row["final_prediction"]]
            pre_gate_val = {"true": True, "false": False, "unknown": None}[row["raw_verdict"]]
            init_val = initial_by_id.get(uid) if initial_by_id else pre_gate_val
            predictions[uid] = {
                "unit_sha256": object_digest(items_by_id[uid]),
                "status": "completed",
                "prediction": final_val,
            }
            item_gold_targets = [tuple(t) for t in gold_by_id[uid]["gold_evidence"]]
            item_gold_rec = measure_target_symbol_recall(repo, author_audit, graph, item_gold_targets)
            read_any_gold = item_gold_rec["returned_targets"] > 0
            # Check how many registered gold_evidence functions are directly overlapped by THIS claim's submitted spans.
            submitted_spans = [
                parsed_sp
                for ref in (row.get("verified_spans") or [])
                if (parsed_sp := _parse_location_span(ref)) is not None
            ]
            cited_gold_hits = 0
            for ev in item_gold_targets:
                epath, esym = ev[0], ev[1]
                eloc = (int(ev[2]), int(ev[3])) if len(ev) >= 4 else None
                matches = [
                    fn for fn in g_fns
                    if fn["path"] == epath and (
                        fn["symbol"] == esym or fn.get("qualified_symbol") == esym
                    ) and (eloc is None or (fn["start_line"] <= eloc[1] and eloc[0] <= fn["end_line"]))
                ]
                ranges_to_hit = [(fn["start_line"], fn["end_line"]) for fn in matches] or ([eloc] if eloc else [])
                if any(
                    sp_path == epath and sp_lo <= r_hi and r_lo <= sp_hi
                    for sp_path, sp_lo, sp_hi in submitted_spans
                    for r_lo, r_hi in ranges_to_hit
                ):
                    cited_gold_hits += 1
            cited_all_gold = bool(item_gold_targets) and cited_gold_hits == len(item_gold_targets)
            if init_val is None:
                initial_draft_abstained += 1
            elif init_val == gold:
                initial_draft_correct += 1
            elif init_val is True and gold is False:
                initial_draft_fa += 1
            else:
                initial_draft_fr += 1

            if pre_gate_val == gold:
                pre_gate_correct += 1
            elif pre_gate_val is True and gold is False:
                pre_gate_fa += 1
            elif pre_gate_val is False and gold is True:
                pre_gate_fr += 1

            if final_val is None:
                abstained += 1
            elif final_val == gold:
                correct += 1
                if row["grounded"] and read_any_gold:
                    grounded_correct += 1
                if row["grounded"] and cited_all_gold:
                    exact_gold_cited_correct += 1
            elif final_val is True and gold is False:
                fa += 1
            else:
                fr += 1
            if not row["grounded"] and row["raw_verdict"] in {"true", "false"}:
                ungrounded += 1
            item_details.append({
                "id": uid,
                "public_id": raw_uid,
                "gold": gold,
                "initial": init_val,
                "pre_gate": pre_gate_val,
                "final": final_val,
                "grounded": row["grounded"],
                "span_traceable": row["grounded"],
                "read_gold_targets": f"{item_gold_rec['returned_targets']}/{item_gold_rec['total_targets']}",
                "cited_gold_targets": f"{cited_gold_hits}/{len(item_gold_targets)}",
                "status": row["status"],
            })
        if set(predictions) != set(items_by_id):
            raise ValueError("Missing or extra benchmark unit in predictions")

        impl_set = {rel for rel, info in graph["files"].items() if info["is_impl"]}
        mod_impl_covered = len(impl_set & set(delivery.get("module_file_paths") or []))
        actions = delivery.get("actions") or []
        n = len(gold_items)
        incorrect = fa + fr
        answered = correct + incorrect
        metrics.update({
            "n_items": n,
            "correct": correct,
            "incorrect": incorrect,
            "false_acceptances": fa,
            "false_rejections": fr,
            "abstentions": abstained,
            "usable_coverage": round(answered / n, 4),
            "accuracy": round(correct / n, 4),
            "precision_on_answered": round(correct / answered, 4) if answered else None,
            "grounded_correct": grounded_correct,
            "grounded_accuracy": round(grounded_correct / n, 4),
            "span_traceable_correct": grounded_correct,
            "span_traceable_accuracy": round(grounded_correct / n, 4),
            "exact_gold_cited_correct": exact_gold_cited_correct,
            "exact_gold_cited_accuracy": round(exact_gold_cited_correct / n, 4),
            "ungrounded_claims": ungrounded,
            "initial_draft_correct": initial_draft_correct,
            "initial_draft_false_acceptances": initial_draft_fa,
            "initial_draft_false_rejections": initial_draft_fr,
            "initial_draft_abstentions": initial_draft_abstained,
            "pre_gate_correct": pre_gate_correct,
            "pre_gate_false_acceptances": pre_gate_fa,
            "pre_gate_false_rejections": pre_gate_fr,
            "self_check_executed": any(a.get("action") == "blind_self_check" for a in actions),
            "self_check_accepted": any(a.get("action") == "blind_self_check" and a.get("accepted") is True for a in actions),
            "retracted_findings_by_review_count": len(delivery.get("retracted_findings_by_review") or []),
            "author_retracted_findings_count": len(delivery.get("author_retracted_findings") or []),
            "consistency_warnings_count": len(delivery.get("consistency_warnings") or []),
            "open_discovery": open_discovery,
            "open_targets_read_recall": open_read_rec["recall"],
            "author_coverage": {k: author_cov[k] for k in (
                "touched_impl_files", "total_impl_files", "impl_file_touch_recall",
                "fully_read_impl_files", "impl_file_full_recall",
                "returned_functions", "total_functions", "function_recall",
                "impl_returned_lines", "impl_total_lines", "impl_line_recall",
                "cross_file_closure_returned", "cross_file_closure_targets", "cross_file_closure_recall",
                "full_graph_cross_file_returned", "full_graph_cross_file_targets", "full_graph_cross_file_recall",
                "cross_file_edge_coread_returned", "cross_file_edge_coread_targets", "cross_file_edge_coread_recall",
            )},
            "all_sessions_coverage": {k: all_cov[k] for k in (
                "impl_file_touch_recall", "function_recall", "impl_line_recall",
                "cross_file_closure_recall", "full_graph_cross_file_recall", "cross_file_edge_coread_recall",
            )},
            "gold_evidence_recall_author": gold_rec_author["recall"],
            "module_impl_file_coverage": round(mod_impl_covered / len(impl_set), 4) if impl_set else None,
            "modules_count": delivery["modules_count"],
            "html_bytes": delivery["html_bytes"],
            "item_details": item_details,
        })
    except Exception as exc:  # noqa: BLE001
        problems.append(f"delivery: {type(exc).__name__}: {exc}")

    valid_delivery = (not problems) and bool(predictions)
    strict_status = "budget_exhausted" if denied else "failed" if problems else "completed"
    delivery_status = "completed" if valid_delivery else strict_status
    metrics["valid_delivery"] = valid_delivery
    metrics["strict_status"] = strict_status
    metrics["delivery_status"] = delivery_status
    metrics["status"] = strict_status
    metrics["problems"] = problems
    metrics["valid_delivery_predictions"] = predictions if valid_delivery else {}
    seed_meta_path = study / "seed_initial" / family_id / "seed-meta.json"
    if seed_meta_path.is_file():
        smeta = read_json(seed_meta_path)
        init_cost = smeta.get("initial_stage_cost")
        metrics["dev_replay_from_initial"] = True
        metrics["seed_initial_provenance"] = {
            "source_study_dir": smeta.get("source_study_dir"),
            "source_proposal_sha256": smeta.get("source_proposal_sha256"),
            "source_method": smeta.get("source_method"),
            "source_initial_report_sha256": smeta.get("source_initial_report_sha256"),
            "source_initial_audit_sha256": smeta.get("source_initial_audit_sha256"),
            "initial_stage_cost": init_cost,
        }
        if isinstance(init_cost, dict):
            comb_hit = int(metrics["cost"].get("prompt_hit") or 0) + int(init_cost.get("prompt_hit") or 0)
            comb_miss = int(metrics["cost"].get("prompt_miss") or 0) + int(init_cost.get("prompt_miss") or 0)
            comb_out = int(metrics["cost"].get("completion_tokens") or 0) + int(init_cost.get("completion_tokens") or 0)
            comb_reqs = int(metrics["cost"].get("requests") or 0) + int(init_cost.get("requests") or 0)
            eff_max_reqs = max(1, int(LIMITS["max_requests"]) - int(init_cost.get("requests") or 0))
            metrics["effective_downstream_max_requests"] = eff_max_reqs
            metrics["combined_within_full_workflow_request_limit"] = (comb_reqs <= int(LIMITS["max_requests"]))
            metrics["combined_with_reused_initial_cost"] = {
                "requests": comb_reqs,
                "prompt_hit": comb_hit,
                "prompt_miss": comb_miss,
                "completion_tokens": comb_out,
                "total_tokens": comb_hit + comb_miss + comb_out,
                "known_usd": round(comb_hit / 1e6 * 0.006 + comb_miss / 1e6 * 0.30 + comb_out / 1e6 * 1.20, 5),
            }
    study_record = {
        **ident,
        "status": strict_status,
        "predictions": predictions if strict_status == "completed" else {},
        "requests": cost["requests"],
        "wall_seconds": elapsed,
        "execution_seconds": 0.0,
        "request_ledger_complete": cost["ledger_complete"],
        "problems": problems,
        "denied_before_forwarding": denied,
        "charged_including_reserved": cost["charged_tokens"],
    }
    return study_record, metrics


def aggregate_metrics(
    per_run: list[dict],
    families: list[str],
    method_ids: list[str] | None = None,
) -> dict:
    """Aggregate decomposed metrics separating budget policy compliance, valid deliveries, quality & cost/latency."""
    bc = _load_catalog()
    seen_methods = list(dict.fromkeys(r["method"] for r in per_run))
    if method_ids is not None:
        active_methods = list(method_ids)
    elif seen_methods and set(seen_methods) <= set(METHODS):
        active_methods = list(METHODS)
    elif seen_methods and set(seen_methods) <= set(PLANNER_ABLATION_METHODS):
        active_methods = list(PLANNER_ABLATION_METHODS)
    else:
        active_methods = seen_methods or list(METHODS)

    total_items = sum(len(bc.BENCHMARK_ITEMS[fid]) for fid in families)
    total_open = sum(len(bc.OPEN_DISCOVERY_TARGETS[fid]) for fid in families)

    def _is_valid_delivery(r: dict) -> bool:
        if "valid_delivery" in r:
            return bool(r["valid_delivery"])
        return r.get("status") == "completed"

    def _summarize_subset(rows: list[dict], comp: list[dict]) -> dict:
        correct = sum(r.get("correct", 0) for r in comp)
        fa = sum(r.get("false_acceptances", 0) for r in comp)
        fr = sum(r.get("false_rejections", 0) for r in comp)
        incorrect = fa + fr
        answered = correct + incorrect
        abstained = sum(r.get("abstentions", 0) for r in comp)
        grounded_correct = sum(r.get("grounded_correct", 0) for r in comp)
        exact_gold_cited_correct = sum(r.get("exact_gold_cited_correct", 0) for r in comp)
        ungrounded = sum(r.get("ungrounded_claims", 0) for r in comp)
        initial_draft_correct = sum(r.get("initial_draft_correct", 0) for r in comp)
        pre_gate_correct = sum(r.get("pre_gate_correct", 0) for r in comp)
        open_span_hits = sum((r.get("open_discovery") or {}).get("span_hits", 0) for r in comp)
        open_sem_hits = sum((r.get("open_discovery") or {}).get("semantic_hits", 0) for r in comp)
        verified_findings = sum((r.get("open_discovery") or {}).get("verified_findings_count", 0) for r in comp)
        deduped_findings = sum((r.get("open_discovery") or {}).get("deduped_findings_count", 0) for r in comp)
        unique_span_findings = sum((r.get("open_discovery") or {}).get("unique_span_findings_count", 0) for r in comp)
        ungrounded_findings = sum((r.get("open_discovery") or {}).get("ungrounded_findings_count", 0) for r in comp)
        retracted_by_review = sum(int(r.get("retracted_findings_by_review_count") or 0) for r in comp)
        consistency_warns = sum(int(r.get("consistency_warnings_count") or 0) for r in comp)

        total_impl_files = sum(
            int(r.get("total_impl_files") or (r.get("author_coverage") or {}).get("total_impl_files") or 0)
            for r in rows
        )
        actual_impl_touched = sum(
            int(r.get("actual_touched_impl_files") or (r.get("author_coverage") or {}).get("touched_impl_files") or 0)
            for r in rows
        )
        delivered_impl_touched = sum(
            int((r.get("author_coverage") or {}).get("touched_impl_files") or 0)
            for r in comp
        )

        def mean_cov(key: str) -> float | None:
            vals = [r["author_coverage"][key] for r in comp if isinstance(r.get("author_coverage", {}).get(key), (int, float))]
            return round(sum(vals) / len(vals), 4) if vals else None

        comp_ids = {id(r) for r in comp}
        fg_vals_all = [
            float(r["author_coverage"]["full_graph_cross_file_recall"])
            if (id(r) in comp_ids and isinstance(r.get("author_coverage", {}).get("full_graph_cross_file_recall"), (int, float)))
            else 0.0
            for r in rows
        ]
        fg_ret_all = sum(
            int((r.get("author_coverage") or {}).get("full_graph_cross_file_returned") or 0)
            for r in comp
        )
        fg_tot_all = sum(
            int(r.get("total_full_graph_cross_file_targets") or (r.get("author_coverage") or {}).get("full_graph_cross_file_targets") or 0)
            for r in rows
        )

        ec_vals_all = [
            float(r["author_coverage"]["cross_file_edge_coread_recall"])
            if (id(r) in comp_ids and isinstance(r.get("author_coverage", {}).get("cross_file_edge_coread_recall"), (int, float)))
            else 0.0
            for r in rows
        ]
        ec_ret_all = sum(
            int((r.get("author_coverage") or {}).get("cross_file_edge_coread_returned") or 0)
            for r in comp
        )
        ec_tot_all = sum(
            int(r.get("total_cross_file_edge_coread_targets") or (r.get("author_coverage") or {}).get("cross_file_edge_coread_targets") or 0)
            for r in rows
        )

        sc_exec = sum(1 for r in rows if r.get("self_check_executed"))
        sc_acc = sum(1 for r in comp if r.get("self_check_accepted"))
        gold_vals = [r["gold_evidence_recall_author"] for r in comp if isinstance(r.get("gold_evidence_recall_author"), (int, float))]
        open_read_vals = [r["open_targets_read_recall"] for r in comp if isinstance(r.get("open_targets_read_recall"), (int, float))]
        mod_vals = [r["module_impl_file_coverage"] for r in comp if isinstance(r.get("module_impl_file_coverage"), (int, float))]
        peak_vals = [int(r["cost"].get("peak_prompt_tokens") or 0) for r in rows if r.get("cost")]
        hit_tok = sum(int(r["cost"].get("prompt_hit") or 0) for r in rows if r.get("cost"))
        miss_tok = sum(int(r["cost"].get("prompt_miss") or 0) for r in rows if r.get("cost"))
        out_tok = sum(int(r["cost"].get("completion_tokens") or 0) for r in rows if r.get("cost"))
        cost_rows = [r["cost"] for r in rows if r.get("cost")]
        has_components = bool(cost_rows) and all(
            "prompt_hit" in c and "prompt_miss" in c and "completion_tokens" in c
            for c in cost_rows
        )
        total_known_usd = (
            round(hit_tok / 1e6 * 0.006 + miss_tok / 1e6 * 0.30 + out_tok / 1e6 * 1.20, 5)
            if has_components
            else round(sum(r["cost"]["known_usd"] for r in rows), 5)
        )
        return {
            "completed_families": f"{len(comp)}/{len(families)}",
            "self_check_executed_families": f"{sc_exec}/{len(families)}",
            "self_check_accepted_families": f"{sc_acc}/{len(families)}",
            "denominator_claims": total_items,
            "correct": correct,
            "accuracy": round(correct / total_items, 4) if total_items else None,
            "incorrect": incorrect,
            "false_acceptances": fa,
            "false_acceptance_rate": round(fa / total_items, 4) if total_items else None,
            "false_rejections": fr,
            "false_rejection_rate": round(fr / total_items, 4) if total_items else None,
            "abstentions": abstained,
            "usable_coverage": round(answered / total_items, 4) if total_items else None,
            "precision_on_answered": round(correct / answered, 4) if answered else None,
            "grounded_correct": grounded_correct,
            "grounded_accuracy": round(grounded_correct / total_items, 4) if total_items else None,
            "span_traceable_correct": grounded_correct,
            "span_traceable_accuracy": round(grounded_correct / total_items, 4) if total_items else None,
            "exact_gold_cited_correct": exact_gold_cited_correct,
            "exact_gold_cited_accuracy": round(exact_gold_cited_correct / total_items, 4) if total_items else None,
            "ungrounded_claims": ungrounded,
            "initial_draft_correct": initial_draft_correct,
            "pre_gate_correct": pre_gate_correct,
            "denominator_open_targets": total_open,
            "open_target_span_hits": open_span_hits,
            "open_target_span_recall": round(open_span_hits / total_open, 4) if total_open else None,
            "open_target_semantic_hits": open_sem_hits,
            "open_target_semantic_recall": round(open_sem_hits / total_open, 4) if total_open else None,
            "macro_open_targets_read_recall": round(sum(open_read_vals) / len(open_read_vals), 4) if open_read_vals else None,
            "verified_findings_total": verified_findings,
            "deduped_findings_total": deduped_findings,
            "unique_span_findings_total": unique_span_findings,
            "ungrounded_findings_total": ungrounded_findings,
            "retracted_findings_by_review_total": retracted_by_review,
            "consistency_warnings_total": consistency_warns,
            "total_impl_files_all_runs": total_impl_files,
            "actual_impl_files_touched_total": actual_impl_touched,
            "actual_impl_file_touch_recall": round(actual_impl_touched / total_impl_files, 4) if total_impl_files else None,
            "delivered_impl_files_touched_total": delivered_impl_touched,
            "delivered_impl_file_touch_recall": round(delivered_impl_touched / total_impl_files, 4) if total_impl_files else None,
            "macro_impl_file_touch_recall": mean_cov("impl_file_touch_recall"),
            "macro_impl_file_full_recall": mean_cov("impl_file_full_recall"),
            "macro_function_recall": mean_cov("function_recall"),
            "macro_impl_line_recall": mean_cov("impl_line_recall"),
            "macro_cross_file_closure_recall": mean_cov("cross_file_closure_recall"),
            "macro_full_graph_cross_file_recall": mean_cov("full_graph_cross_file_recall"),
            "macro_cross_file_edge_coread_recall": mean_cov("cross_file_edge_coread_recall"),
            "full_denominator_full_graph_cross_file_macro": round(sum(fg_vals_all) / len(fg_vals_all), 4) if fg_vals_all else None,
            "full_denominator_full_graph_cross_file_micro": round(fg_ret_all / fg_tot_all, 4) if fg_tot_all else None,
            "full_denominator_cross_file_edge_coread_macro": round(sum(ec_vals_all) / len(ec_vals_all), 4) if ec_vals_all else None,
            "full_denominator_cross_file_edge_coread_micro": round(ec_ret_all / ec_tot_all, 4) if ec_tot_all else None,
            "macro_claim_gold_evidence_recall": round(sum(gold_vals) / len(gold_vals), 4) if gold_vals else None,
            "macro_module_impl_coverage": round(sum(mod_vals) / len(mod_vals), 4) if mod_vals else None,
            "mean_peak_prompt_tokens": round(sum(peak_vals) / len(peak_vals), 1) if peak_vals else None,
            "max_peak_prompt_tokens": max(peak_vals) if peak_vals else 0,
            "total_requests": sum(r["cost"]["requests"] for r in rows),
            "total_prompt_hit_tokens": hit_tok,
            "total_prompt_miss_tokens": miss_tok,
            "total_completion_tokens": out_tok,
            "total_tokens": sum(r["cost"]["total_tokens"] for r in rows),
            "total_known_usd": total_known_usd,
            "total_wall_seconds": round(sum(r["wall_seconds"] for r in rows), 1),
        }

    by_method: dict[str, dict] = {}
    by_method_valid_delivery: dict[str, dict] = {}
    rows_by_key = {(r["family_id"], r["method"]): r for r in per_run}
    for m in active_methods:
        rows = [r for r in per_run if r["method"] == m]
        strict_comp = [r for r in rows if r["status"] == "completed"]
        deliv_comp = [r for r in rows if _is_valid_delivery(r)]
        denied_fams = [
            r["family_id"] for r in rows
            if int(r.get("budget_denied_requests") or (1 if r.get("status") == "budget_exhausted" else 0)) > 0
        ]
        strict_summary = _summarize_subset(rows, strict_comp)
        valid_summary = _summarize_subset(rows, deliv_comp)
        by_method_valid_delivery[m] = {
            **valid_summary,
            "valid_delivery_families": f"{len(deliv_comp)}/{len(families)}",
            "strict_zero_denial_families": f"{len(strict_comp)}/{len(families)}",
            "budget_denied_families": f"{len(denied_fams)}/{len(families)}",
            "budget_denied_family_ids": denied_fams,
        }
        by_method[m] = {
            **strict_summary,
            "strict_zero_denial_families": f"{len(strict_comp)}/{len(families)}",
            "valid_delivery_families": f"{len(deliv_comp)}/{len(families)}",
            "budget_denied_families": f"{len(denied_fams)}/{len(families)}",
            "budget_denied_family_ids": denied_fams,
            "valid_delivery_summary": valid_summary,
            "strict_zero_denial_summary": strict_summary,
        }

    # Head-to-head on common valid-delivery families (separating tokens vs USD vs wall_seconds).
    common_comparisons: dict[str, dict] = {}
    if "coverage_state_driven" in active_methods:
        for ref in active_methods:
            if ref == "coverage_state_driven":
                continue
            common_fams = [
                f for f in families
                if (f, ref) in rows_by_key
                and (f, "coverage_state_driven") in rows_by_key
                and _is_valid_delivery(rows_by_key[(f, ref)])
                and _is_valid_delivery(rows_by_key[(f, "coverage_state_driven")])
            ]
            pair_stats: dict[str, dict] = {}
            for arm in (ref, "coverage_state_driven"):
                arm_rows = [rows_by_key[(f, arm)] for f in common_fams]
                n_c = len(arm_rows)
                arm_hit = sum(int(r["cost"].get("prompt_hit") or 0) for r in arm_rows)
                arm_miss = sum(int(r["cost"].get("prompt_miss") or 0) for r in arm_rows)
                arm_out = sum(int(r["cost"].get("completion_tokens") or 0) for r in arm_rows)
                arm_has_comp = bool(arm_rows) and all(
                    "prompt_hit" in r["cost"] and "prompt_miss" in r["cost"] and "completion_tokens" in r["cost"]
                    for r in arm_rows
                )
                arm_usd = (
                    round(arm_hit / 1e6 * 0.006 + arm_miss / 1e6 * 0.30 + arm_out / 1e6 * 1.20, 5)
                    if arm_has_comp
                    else round(sum(r["cost"]["known_usd"] for r in arm_rows), 5)
                )
                pair_stats[arm] = {
                    "correct": sum(r.get("correct", 0) for r in arm_rows),
                    "span_traceable_correct": sum(r.get("grounded_correct", 0) for r in arm_rows),
                    "exact_gold_cited_correct": sum(r.get("exact_gold_cited_correct", 0) for r in arm_rows),
                    "open_target_semantic_hits": sum((r.get("open_discovery") or {}).get("semantic_hits", 0) for r in arm_rows),
                    "macro_function_recall": round(sum(r["author_coverage"]["function_recall"] for r in arm_rows if "function_recall" in r.get("author_coverage", {})) / n_c, 4) if n_c and all("function_recall" in r.get("author_coverage", {}) for r in arm_rows) else None,
                    "macro_impl_line_recall": round(sum(r["author_coverage"]["impl_line_recall"] for r in arm_rows if "impl_line_recall" in r.get("author_coverage", {})) / n_c, 4) if n_c and all("impl_line_recall" in r.get("author_coverage", {}) for r in arm_rows) else None,
                    "macro_full_graph_cross_file_recall": round(sum(r["author_coverage"]["full_graph_cross_file_recall"] for r in arm_rows if "full_graph_cross_file_recall" in r.get("author_coverage", {})) / n_c, 4) if n_c and all("full_graph_cross_file_recall" in r.get("author_coverage", {}) for r in arm_rows) else None,
                    "macro_cross_file_edge_coread_recall": round(sum(r["author_coverage"]["cross_file_edge_coread_recall"] for r in arm_rows if "cross_file_edge_coread_recall" in r.get("author_coverage", {})) / n_c, 4) if n_c and all("cross_file_edge_coread_recall" in r.get("author_coverage", {}) for r in arm_rows) else None,
                    "total_requests": sum(r["cost"]["requests"] for r in arm_rows),
                    "total_prompt_hit_tokens": arm_hit,
                    "total_prompt_miss_tokens": arm_miss,
                    "total_completion_tokens": arm_out,
                    "total_tokens": sum(r["cost"]["total_tokens"] for r in arm_rows),
                    "total_known_usd": arm_usd,
                    "total_wall_seconds": round(sum(r["wall_seconds"] for r in arm_rows), 1),
                }
            common_comparisons[ref] = {
                "common_valid_delivery_families": common_fams,
                "common_family_count": len(common_fams),
                "arms": pair_stats,
            }

    clean_per_run = [{k: v for k, v in r.items() if k != "valid_delivery_predictions"} for r in per_run]
    return {
        "by_method": by_method,
        "by_method_valid_delivery": by_method_valid_delivery,
        "common_valid_delivery_comparisons": common_comparisons,
        "per_run": clean_per_run,
    }


def verify_frozen_study(study: Path, phase: str, proposal: dict) -> dict:
    """Re-verify every frozen artifact against `proposal.json` before running any worker."""
    files = implementation()
    suite_name = str(proposal.get("suite") or "main")
    expected_methods = methods_for_suite(suite_name)
    prop_methods = proposal.get("methods")
    methods_valid = (
        isinstance(prop_methods, list)
        and bool(prop_methods)
        and len(set(prop_methods)) == len(prop_methods)
        and set(prop_methods) <= set(expected_methods)
    )
    if (proposal.get("limits") != LIMITS
            or not methods_valid
            or proposal.get("implementation_sha256") != object_digest(files)
            or digest(NATIVE.read_bytes()) != proposal.get("opencode_sha256")):
        raise ValueError("Frozen inputs or implementation changed")

    frozen_files = proposal.get("frozen_files")
    design_name = f"{phase}-design.json"
    if (not isinstance(frozen_files, dict)
            or design_name not in frozen_files
            or "implementation-files.json" not in frozen_files):
        raise ValueError("Proposal missing required frozen_files manifest")
    for fname, expected_sha in frozen_files.items():
        fpath = study / fname
        if not fpath.is_file() or digest(fpath.read_bytes()) != expected_sha:
            raise ValueError(f"Frozen study file changed or missing: {fname}")

    frozen_impl = read_json(study / "implementation-files.json")
    if object_digest(frozen_impl) != proposal["implementation_sha256"]:
        raise ValueError("Frozen implementation-files.json disagrees with proposal implementation_sha256")

    design = read_json(study / design_name)
    validate_protocol(design)
    expected_origin = "synthetic_fixture" if phase == "rehearsal" else "observed"
    if design.get("data_origin") != expected_origin:
        raise ValueError(f"Unexpected data_origin in {design_name}: {design.get('data_origin')}")

    families = proposal.get("families") or []
    snapshots = proposal.get("family_snapshots") or {}
    if not families or set(snapshots) != set(families):
        raise ValueError("Proposal families and family_snapshots mismatch")

    units_by_family: dict[str, list[dict]] = {}
    for unit in design.get("units") or []:
        units_by_family.setdefault(unit["family_id"], []).append(unit)
    if set(units_by_family) != set(families):
        raise ValueError(f"{design_name} units families mismatch proposal families")

    for fid in families:
        snap = snapshots[fid]
        repo_dir = study / "repos" / fid
        if not repo_dir.is_dir() or object_digest(repository_inventory(repo_dir)) != snap.get("repository_sha256"):
            raise ValueError(f"Frozen repository changed or missing for family: {fid}")

        gold_path = study / "gold" / f"{fid}.json"
        if not gold_path.is_file() or digest(gold_path.read_bytes()) != snap.get("gold_sha256"):
            raise ValueError(f"Frozen gold file changed or missing for family: {fid}")
        gold_bundle = read_json(gold_path)

        tasks_path = study / "public" / fid / "tasks.json"
        if not tasks_path.is_file():
            raise ValueError(f"Frozen public tasks.json missing for family: {fid}")
        if snap.get("tasks_sha256") and digest(tasks_path.read_bytes()) != snap["tasks_sha256"]:
            raise ValueError(f"Frozen public tasks.json changed for family: {fid}")
        expected_tasks = [
            {"id": it.get("public_id", it["id"]), "statement": it["statement"]}
            for it in gold_bundle["claims"]
        ]
        if read_json(tasks_path) != expected_tasks:
            raise ValueError(f"Public tasks.json disagrees with frozen gold for family: {fid}")

        meta_path = study / "public" / fid / "family-meta.json"
        if not meta_path.is_file():
            raise ValueError(f"Frozen public family-meta.json missing for family: {fid}")
        if snap.get("family_meta_sha256") and digest(meta_path.read_bytes()) != snap["family_meta_sha256"]:
            raise ValueError(f"Frozen public family-meta.json changed for family: {fid}")
        fmeta = read_json(meta_path)
        if fmeta.get("id") != fid or fmeta.get("name") != snap.get("name"):
            raise ValueError(f"Public family-meta.json disagrees with proposal snapshot for family: {fid}")

        fam_units = units_by_family[fid]
        if len(fam_units) != len(gold_bundle["claims"]):
            raise ValueError(f"{design_name} unit count disagrees with gold for family: {fid}")
        for unit, it in zip(fam_units, gold_bundle["claims"]):
            if (unit.get("id") != it["id"]
                    or unit.get("statement") != it["statement"]
                    or unit.get("repository_sha256") != snap["repository_sha256"]
                    or (unit.get("oracle") or {}).get("label") != it["gold_label"]
                    or (unit.get("oracle") or {}).get("artifact_sha256") != snap["gold_sha256"]):
                raise ValueError(f"{design_name} unit {unit.get('id')} disagrees with frozen gold/repo for {fid}")
        if proposal.get("dev_replay_from_initial"):
            seed_fams = (proposal.get("seed_initial") or {}).get("families") or {}
            s_info = seed_fams.get(fid)
            s_dir = study / "seed_initial" / fid
            if not isinstance(s_info, dict) or not s_dir.is_dir():
                raise ValueError(f"Missing frozen seed_initial bundle for family: {fid}")
            for fn_name, sha_key in (
                ("accepted-initial.json", "accepted_initial_sha256"),
                ("initial-audit.json", "initial_audit_sha256"),
                ("seed-meta.json", "seed_meta_sha256"),
            ):
                sp = s_dir / fn_name
                if not sp.is_file() or digest(sp.read_bytes()) != s_info.get(sha_key):
                    raise ValueError(f"Frozen seed_initial/{fid}/{fn_name} changed or missing")
    return design


def execute(study: Path, phase: str, approval: str | None) -> dict:
    if phase not in ("rehearsal", "observed"):
        raise ValueError("Unknown phase")
    study = study.resolve()
    payload = (study / "proposal.json").read_bytes()
    proposal = parse_json(payload)
    fingerprint = digest(payload)
    if phase == "observed":
        reh = read_json(study / "rehearsal/result.json")
        if (approval != fingerprint or reh.get("status") != "rehearsal_verified"
                or reh.get("proposal_sha256") != fingerprint or not reh.get("all_runs_completed")):
            raise ValueError("Observed run requires explicit approval and a verified rehearsal")
    design = verify_frozen_study(study, phase, proposal)

    run_dir = study / phase
    run_dir.mkdir(mode=0o700, exist_ok=False)
    write_json(run_dir / "started.json", {"phase": phase, "proposal_sha256": fingerprint, "started_unix": time.time()})
    families = proposal["families"]
    records = []
    per_run_metrics = []

    for fid in families:
        for method in proposal["methods"]:
            slot_dir = run_dir / fid / method
            slot_dir.mkdir(parents=True, mode=0o700)
            model = "scripted" if phase == "rehearsal" else proposal["model"]
            eff_limits = _effective_downstream_limits(proposal, fid)
            policy = {
                "version": 1,
                "budget_id": f"{fingerprint}:{phase}:{fid}:{method}",
                "max_requests": eff_limits["max_requests"],
                "max_total_tokens": eff_limits["max_total_tokens"],
                "expires_at": time.time() + LIMITS["wall_seconds"],
                "models": {model: {
                    "max_prompt_tokens": LIMITS["reservation_prompt_tokens"],
                    "max_completion_tokens": LIMITS["max_completion_tokens"],
                    "bound_basis": proposal["budget_basis"],
                }},
            }
            budget = RequestBudget.create(slot_dir / "budget.jsonl", policy)
            started = time.monotonic()
            proc = multiprocessing.get_context("spawn").Process(
                target=run_host, args=(method, fid, study, phase, slot_dir, budget.policy_sha256, os.getpid()),
            )
            try:
                proc.start()
                proc.join(timeout=LIMITS["wall_seconds"])
            finally:
                if proc.pid and proc.is_alive():
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        proc.kill()
                    proc.join()
            elapsed = time.monotonic() - started
            row, metrics = summarize_run(method, fid, study, phase, slot_dir, budget, elapsed, proc.exitcode == 0)
            proc.close()
            write_json(slot_dir / "study-record.json", row)
            write_json(slot_dir / "metrics.json", metrics)
            records.append(row)
            per_run_metrics.append(metrics)
            od = metrics.get("open_discovery") or {}
            print(
                f"[{phase}] {fid:10s} | {method:23s} | {metrics['status']:9s} | "
                f"claims={metrics.get('correct', 0)}/{metrics.get('n_items', 6)} "
                f"fa={metrics.get('false_acceptances', 0)} fr={metrics.get('false_rejections', 0)} "
                f"open={od.get('semantic_hits', 0)}/{od.get('total_open_targets', 4)} (span={od.get('span_hits', 0)}) "
                f"impl={metrics.get('author_coverage', {}).get('impl_file_touch_recall')} "
                f"fn={metrics.get('author_coverage', {}).get('function_recall')} "
                f"peak={metrics['cost'].get('peak_prompt_tokens', 0)} "
                f"tok={metrics['cost']['total_tokens']} ${metrics['cost']['known_usd']:.4f} ({elapsed:.1f}s)",
                file=sys.stderr, flush=True,
            )

    write_json(run_dir / "records.json", records)
    study_analysis = analyze_study(design, records)
    write_json(run_dir / "study-analysis.json", study_analysis)

    valid_delivery_records = []
    for row, met in zip(records, per_run_metrics):
        if met.get("valid_delivery") and row["status"] == "budget_exhausted":
            valid_delivery_records.append(dict(
                row,
                status="completed",
                predictions=met.get("valid_delivery_predictions") or {},
            ))
        else:
            valid_delivery_records.append(row)
    valid_delivery_analysis = analyze_study(design, valid_delivery_records)
    write_json(run_dir / "study-analysis-valid-delivery.json", valid_delivery_analysis)

    rich_summary = aggregate_metrics(per_run_metrics, families, method_ids=list(proposal["methods"]))
    write_json(run_dir / "repo-recall-summary.json", rich_summary)

    complete = all(r["status"] == "completed" for r in records)
    if phase == "rehearsal" and complete:
        bm = rich_summary["by_method"]
        if proposal.get("suite") == "dev_closure_prototype":
            if proposal.get("dev_replay_from_initial"):
                # Reused-initial dev replay rehearsal verifies closure delta execution, grounding, and delivery integrity.
                if not (all(bm[m]["ungrounded_claims"] == 0 for m in proposal["methods"])
                        and all(bm[m]["verified_findings_total"] >= len(families) for m in proposal["methods"])):
                    complete = False
            else:
                if not (all(bm[m]["false_acceptances"] == 0 for m in proposal["methods"])
                        and all(bm[m]["correct"] == 2 * len(families) for m in proposal["methods"])
                        and all(bm[m]["retracted_findings_by_review_total"] >= len(families) for m in proposal["methods"])
                        and all(bm[m]["verified_findings_total"] >= len(families) for m in proposal["methods"])):
                    complete = False
        elif proposal.get("suite") == "planner_ablation":
            if not (all(bm[m]["false_acceptances"] == 0 for m in proposal["methods"])
                    and all(bm[m]["correct"] == 2 * len(families) for m in proposal["methods"])
                    and all(bm[m]["retracted_findings_by_review_total"] >= len(families) for m in proposal["methods"])
                    and all(bm[m]["verified_findings_total"] >= len(families) for m in proposal["methods"])):
                complete = False
        else:
            checks = []
            if "single_agent" in bm:
                checks.append(bm["single_agent"]["false_acceptances"] == len(families))
                checks.append(bm["single_agent"]["correct"] == len(families))
            if "single_agent_self_check" in bm:
                checks.append(bm["single_agent_self_check"]["false_acceptances"] == len(families))
                checks.append(bm["single_agent_self_check"]["correct"] == len(families))
            if "dual_review" in bm:
                checks.append(bm["dual_review"]["false_acceptances"] == 0)
                checks.append(bm["dual_review"]["correct"] == len(families))
            if "coverage_state_driven" in bm:
                checks.append(bm["coverage_state_driven"]["retracted_findings_by_review_total"] >= len(families))
                checks.append(bm["coverage_state_driven"]["false_acceptances"] == 0)
                checks.append(bm["coverage_state_driven"]["correct"] == 2 * len(families))
            if "coverage_state_driven" in bm and "single_agent" in bm:
                checks.append(bm["coverage_state_driven"]["macro_impl_file_touch_recall"] > bm["single_agent"]["macro_impl_file_touch_recall"])
                checks.append(bm["coverage_state_driven"]["verified_findings_total"] > bm["single_agent"]["verified_findings_total"])
            if "coverage_state_driven" in bm and "dual_review" in bm:
                checks.append(bm["coverage_state_driven"]["correct"] > bm["dual_review"]["correct"])
            if not checks or not all(checks):
                complete = False

    state = {
        "status": ("rehearsal_verified" if complete else "rehearsal_failed") if phase == "rehearsal" else "closed",
        "phase": phase,
        "suite": proposal.get("suite", "main"),
        "proposal_sha256": fingerprint,
        "all_runs_completed": bool(complete),
        "requests": sum(len(r["requests"]) for r in records),
        "by_method": rich_summary["by_method"],
        "by_method_valid_delivery": rich_summary["by_method_valid_delivery"],
    }
    write_json(run_dir / "result.json", state)
    return state


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--gateway-worker", choices=list(ALL_METHODS), help=argparse.SUPPRESS)
    ap.add_argument("--family", help=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="action")
    p_freeze = sub.add_parser("freeze")
    p_freeze.add_argument("--output", type=Path, required=True)
    p_freeze.add_argument("--families", nargs="+", default=None)
    p_freeze.add_argument("--methods", nargs="+", default=None)
    p_freeze.add_argument("--suite", choices=("main", "planner_ablation", "dev_closure_prototype"), default="main")
    p_freeze.add_argument("--seed-initial-from", type=Path, default=None)
    p_freeze.add_argument("--seed-source-method", default="coverage_state_driven")
    p_reh = sub.add_parser("rehearse")
    p_reh.add_argument("--study", type=Path, required=True)
    p_obs = sub.add_parser("execute-approved")
    p_obs.add_argument("--study", type=Path, required=True)
    p_obs.add_argument("--proposal-sha256", required=True)
    args = ap.parse_args()
    if args.gateway_worker:
        gateway_worker(args.gateway_worker, args.family)
    elif args.action == "freeze":
        print(json.dumps(freeze(
            args.output,
            args.families,
            suite=args.suite,
            methods=args.methods,
            seed_initial_from=args.seed_initial_from,
            seed_source_method=args.seed_source_method,
        ), ensure_ascii=False, indent=2))
    elif args.action == "rehearse":
        st = execute(args.study, "rehearsal", None)
        print(json.dumps(st, ensure_ascii=False, indent=2))
        if st["status"] != "rehearsal_verified":
            raise SystemExit(1)
    elif args.action == "execute-approved":
        print(json.dumps(execute(args.study, "observed", args.proposal_sha256), ensure_ascii=False, indent=2))
    else:
        ap.error("Specify freeze, rehearse, or execute-approved")
