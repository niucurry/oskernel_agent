"""Budgeted validation of an accepted SUBSYS or VERDICT delivery.

One credit buys a single author reread, retention probe, reviewer session or
bounded evaluator process. HTTP requests and tokens still use the egress ledger.
"""

from __future__ import annotations

import os
import uuid
from pathlib import Path

from ..analysis.claim_review import combine_reviews, report_hash, select_claims
from ..analysis.evaluation_assertions import check_assertions
from ..analysis.read_coverage import check_requirements
from ..paths import PROJECT_ROOT
from . import recall_check
from .claim_review import _review_once, _save
from .llm_batch import _safe_path_part
from .read_repair import verify_source_reads


def _states(task, rows, candidates, reviews, executions):
    """Derive current states from this delivery. Preserve unselected/unknown rows."""
    facts = {row["claim_id"]: row for row in rows}
    requirements = {row["id"]: row["requirements"] for row in candidates}
    requirements.update({key: row["requirements"] for key, row in facts.items()})
    result = {}
    for key, ranges in requirements.items():
        checked = check_requirements(task.repo_path, task.result_read_audit, ranges)
        audit = task.result_read_audit or {}
        coverage = "unknown"
        if checked and audit.get("stream_status") == "complete" and audit.get("session_ids"):
            coverage = "returned" if all(r["status"] == "returned" for r in checked) else "incomplete"
        if "required_evidence_not_returned" in facts.get(key, {}).get("errors", []):
            coverage = "incomplete"
        dependencies = recall_check.dependencies(task.recall_evidence, ranges)
        retention = {d["status"] for d in dependencies}
        for f in task.recall_evidence.get("functions", []):
            if f.get("source_present") is False and any(
                    r["path"] == f["path"] and r["start_line"] <= f["end_line"] and f["start_line"] <= r["end_line"]
                    for r in ranges):
                retention.add("source_dropped")
        result[key] = {"reading_coverage": coverage, "context_retention": sorted(retention) or ["unknown"],
                       "review_agreement": reviews.get(key, {}).get("status", "not_reviewed"),
                       "execution_status": executions.get(key, {}).get("status", "not_run")}
    return result


def validate_report(task, parsed, *, limit=6, timeout=300):
    budget = task.validation_budget
    if type(budget) is not int or budget < 0:
        raise ValueError("Expected a nonnegative validation budget")
    root = Path(os.environ.get("AGENT_CLAIM_REVIEW_DIR") or PROJECT_ROOT / "data" / "claim_reviews")
    directory = root / _safe_path_part(task.batch_id) / uuid.uuid4().hex
    directory.mkdir(parents=True)
    initial_hash = report_hash(parsed)
    ledger, reviews, executions = [], {}, {}
    states = {}
    _save(directory / "original.json", parsed)

    def charge(action, keys):
        if len(ledger) >= budget:
            return False
        ids = list(keys)
        ledger.append({"action": action, "claim_ids": ids, "report_sha256": report_hash(parsed),
                       "before": {k: dict(states[k]) for k in ids if k in states}})
        _save(directory / "actions.json", ledger)
        return True

    if not recall_check.enabled(task):
        task.recall_evidence = {}

    def measure(keys):
        if not recall_check.enabled(task):
            return
        if charge("retention_probe", keys):
            latest = recall_check.check_latest(task, parsed, timeout)
            prior = task.recall_evidence.get("attempts", []) if isinstance(task.recall_evidence, dict) else []
            task.recall_evidence = dict(latest, attempts=prior + [latest])

    rereads = 0
    while True:
        assertions = (check_assertions(task.repo_path, task.evidence_plan, parsed, task.result_read_audit)
                      if task.evidence_plan else None)
        rows = assertions["items"] if assertions else []
        selection = select_claims(task.repo_path, parsed, limit, assertions=assertions)
        measure([r["claim_id"] for r in rows] or [c["id"] for c in selection["selected"]])
        if task.recall_evidence:
            selection = recall_check.prioritize_claims(task.recall_evidence, selection)
        candidates = selection["selected"] + selection["unreviewed"]
        states = _states(task, rows, candidates, reviews, executions)
        # Each exact statement/condition tuple can spend at most one execution credit.
        # A finite counterexample is terminal. A timeout never becomes another vote.
        for row in rows:
            if row["validation_need"] != "execution":
                continue
            key = row["claim_id"]
            if key in executions:
                continue
            if task.execution_cases is None or not task.execution_cases.available(row):
                executions[key] = {"status": "unavailable", "reason": "no_matching_case"}
            elif charge("execute", [key]):
                executions[key] = task.execution_cases.run(row)
                ledger[-1]["outcome"] = executions[key]
            states[key]["execution_status"] = executions.get(key, {}).get("status", "not_run")

        ranges = {row["id"]: row["requirements"] for row in selection["selected"]}
        ranges.update({row["claim_id"]: row["requirements"] for row in rows})
        targets = {}
        for key, reqs in ranges.items():
            state = states[key]
            if state["execution_status"] == "counterexample_observed":
                continue
            dropped = {"source_dropped", "dropped", "present_not_recalled", "unmarked_source_dropped", "control_source_dropped"}
            if state["reading_coverage"] != "returned" or dropped.intersection(state["context_retention"]):
                readable = [r for r in check_requirements(task.repo_path, task.result_read_audit, reqs)
                            if r["status"] not in {"source_changed_or_unavailable", "unresolved_reference"}]
                if readable:
                    targets[key] = readable
        if not targets or rereads >= min(2, task.read_repair_rounds) or not charge("reread", targets):
            break
        previous = parsed
        parsed = verify_source_reads(task, parsed, timeout, scheduled_ranges=[
            r for requirements in targets.values() for r in requirements])
        parsed = recall_check._keep_scores(previous, parsed)
        ledger[-1]["accepted_report_sha256"] = report_hash(parsed)
        rereads += 1

    selected = [c for c in selection["selected"] if
                executions.get(c["id"], {}).get("status") != "counterexample_observed"
                and states[c["id"]]["reading_coverage"] == "returned"]
    if selected and budget - len(ledger) >= 2:
        ids = [c["id"] for c in selected]
        context = {"input_files": task.review_input_files} if task.review_input_files else {}
        charge("independent_review", ids)
        first = _review_once(task.repo_path, selected, directory / "check", "check", timeout, **context)
        charge("counterexample_review", ids)
        second = _review_once(task.repo_path, selected, directory / "counterexample", "counterexample", timeout, **context)
        combined = combine_reviews(selected, first, second)
        disputed = [c for c in combined if c["status"] == "disputed"
                    and (c.get("assertion_context") or {}).get("validation_need") != "execution"]
        if disputed and charge("adjudicate", [c["id"] for c in disputed]):
            third = _review_once(task.repo_path, disputed, directory / "adjudicate", "adjudicate", timeout,
                                 disagreements=[{"id": c["id"], "reviews": c["reviews"]} for c in disputed], **context)
            combined = combine_reviews(selected, first, second, third)
        reviews = {c["id"]: c for c in combined}

    states = _states(task, rows, candidates, reviews, executions)
    summary = {"status": "completed", "report_sha256": report_hash(parsed), "original_report_sha256": initial_hash,
               "claims": list(reviews.values()), "initial": list(reviews.values()), "revision": {"attempted": False},
               "selection_scope": selection["scope"], "candidate_count": selection["candidate_count"],
               "selected_count": len(reviews), "unreviewed": [c for c in candidates if c["id"] not in reviews],
               "artifact": str(directory / "review.json"), "recall_check": task.recall_evidence,
               "schedule": {"limit": budget, "spent": len(ledger), "actions": ledger,
                            "states": states, "executions": executions}}
    _save(directory / "actions.json", ledger)
    _save(directory / "final.json", parsed)
    if task.evaluation_assertions_enabled and task.evidence_plan:
        summary["assertions_artifact"] = str(directory / "assertions.final.json")
        _save(directory / "assertions.final.json",
              check_assertions(task.repo_path, task.evidence_plan, parsed, task.result_read_audit, summary))
    _save(directory / "review.json", summary)
    return parsed, summary
