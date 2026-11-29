"""Budgeted validation of an accepted SUBSYS or VERDICT delivery.

One credit buys a single author reread, retention probe, reviewer session or
bounded evaluator process. HTTP requests and tokens still use the egress ledger.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import replace
from pathlib import Path

from ..analysis.claim_review import combine_reviews, report_hash, select_claims
from ..analysis.evaluation_assertions import check_assertions
from ..analysis.read_coverage import check_requirements
from ..analysis.repo_coverage import build_repo_symbol_graph, measure_repo_read_coverage, merge_read_audits, plan_coverage_closure
from ..paths import PROJECT_ROOT
from . import llm_batch, recall_check
from .claim_review import _review_once, _save
from .llm_batch import _safe_path_part
from .read_repair import verify_source_reads


def _states(task, rows, candidates, reviews, executions, *, audit=None):
    """Derive current states from this delivery. Preserve unselected/unknown rows."""
    facts = {row["claim_id"]: row for row in rows}
    requirements = {row["id"]: row["requirements"] for row in candidates}
    requirements.update({key: row["requirements"] for key, row in facts.items()})
    audit = audit if audit is not None else (task.result_read_audit or {})
    result = {}
    for key, ranges in requirements.items():
        checked = check_requirements(task.repo_path, audit, ranges)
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


def validate_report(task, parsed, *, limit=6, timeout=300,
                    enforce_read_coverage: bool = True, enable_counterexample: bool = True,
                    coverage_scope_files: list[str] | tuple[str, ...] | None = None,
                    coverage_closure_max_lines: int = 1200,
                    coverage_closure_max_ranges: int = 16,
                    enable_revision: bool = False):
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

    scope = coverage_scope_files if coverage_scope_files is not None else (
        task.recall_scope if os.environ.get("AGENT_COVERAGE_CLOSURE") == "1" and task.recall_scope else None
    )
    repo_graph = build_repo_symbol_graph(task.repo_path, scope_files=scope) if (scope and task.repo_path) else None
    accepted_audits = [task.result_read_audit] if task.result_read_audit else []
    repo_coverage_history = []

    last_measured = None

    def measure(keys):
        nonlocal last_measured
        if not recall_check.enabled(task):
            return
        fingerprint = (report_hash(parsed), (task.result_read_audit or {}).get("run_id"))
        if fingerprint == last_measured:
            return
        if charge("retention_probe", keys):
            latest = recall_check.check_latest(task, parsed, timeout)
            prior = task.recall_evidence.get("attempts", []) if isinstance(task.recall_evidence, dict) else []
            task.recall_evidence = dict(latest, attempts=prior + [latest])
            last_measured = fingerprint

    rereads = 0
    while True:
        effective_audit = (merge_read_audits(task.repo_path, accepted_audits)
                           if repo_graph is not None else task.result_read_audit)
        assertions = (check_assertions(task.repo_path, task.evidence_plan, parsed, effective_audit)
                      if task.evidence_plan else None)
        rows = assertions["items"] if assertions else []
        selection = select_claims(task.repo_path, parsed, limit, assertions=assertions,
                                  all_assertions=not enforce_read_coverage)
        measure([r["claim_id"] for r in rows] or [c["id"] for c in selection["selected"]])
        if task.recall_evidence:
            selection = recall_check.prioritize_claims(task.recall_evidence, selection)
        candidates = selection["selected"] + selection["unreviewed"]
        states = _states(task, rows, candidates, reviews, executions, audit=effective_audit)

        ranges = {row["id"]: row["requirements"] for row in selection["selected"]}
        ranges.update({row["claim_id"]: row["requirements"] for row in rows})
        targets = {}
        for key, reqs in ranges.items():
            state = states[key]
            if state["execution_status"] == "counterexample_observed":
                continue
            dropped = {"source_dropped", "dropped", "present_not_recalled", "unmarked_source_dropped", "control_source_dropped"}
            need_coverage = enforce_read_coverage and state["reading_coverage"] != "returned"
            if need_coverage or dropped.intersection(state["context_retention"]):
                readable = [r for r in check_requirements(task.repo_path, effective_audit, reqs)
                            if r["status"] not in {"source_changed_or_unavailable", "unresolved_reference"}]
                if readable:
                    targets[key] = readable
        scheduled_list = [r for requirements in targets.values() for r in requirements]
        closure_plan = None
        if repo_graph is not None:
            closure_plan = plan_coverage_closure(
                task.repo_path, effective_audit, repo_graph, parsed,
                max_ranges=coverage_closure_max_ranges,
                max_lines=coverage_closure_max_lines,
            )
            repo_coverage_history.append(closure_plan["coverage_before"])
            if closure_plan["targets"] and enforce_read_coverage:
                seen_sched = {(r["path"], r["start_line"], r["end_line"]) for r in scheduled_list}
                for t in closure_plan["targets"]:
                    k = (t["path"], t["start_line"], t["end_line"])
                    if k not in seen_sched:
                        seen_sched.add(k)
                        scheduled_list.append(t)
        if scheduled_list and rereads < min(3, task.read_repair_rounds):
            action_name = "coverage_closure" if (closure_plan and closure_plan["targets"] and enforce_read_coverage) else "reread"
            action_keys = list(targets) if (targets and action_name == "reread") else [
                f"{t['path']}:{t['start_line']}-{t['end_line']}" for t in scheduled_list
            ]
            if charge(action_name, action_keys):
                if closure_plan is not None:
                    ledger[-1]["gap_counts"] = closure_plan["gap_counts"]
                previous = parsed
                if action_name == "coverage_closure":
                    parsed = verify_source_reads(
                        task, parsed, timeout, scheduled_ranges=scheduled_list, delta_mode=True,
                    )
                else:
                    parsed = verify_source_reads(task, parsed, timeout, scheduled_ranges=scheduled_list)
                parsed = recall_check._keep_scores(previous, parsed)
                ledger[-1]["accepted_report_sha256"] = report_hash(parsed)
                if task.read_evidence.get("last_reread_failed"):
                    ledger[-1]["reread_failed"] = True
                elif task.result_read_audit and task.result_read_audit not in accepted_audits:
                    accepted_audits.append(task.result_read_audit)
                rereads += 1
                continue

        # Each exact statement/condition tuple can spend at most one execution credit.
        # Under read-coverage enforcement, only source-grounded claims are executed.
        for row in rows:
            eligible = (row["status"] == "ready_for_review" if enforce_read_coverage
                        else row.get("model_assessment") == "source_supported")
            if row["validation_need"] != "execution" or not eligible:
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
        break

    selected = [c for c in selection["selected"] if
                executions.get(c["id"], {}).get("status") != "counterexample_observed"
                and (not enforce_read_coverage or states[c["id"]]["reading_coverage"] == "returned")]
    required_review_credits = 2 if enable_counterexample else 1
    if selected and budget - len(ledger) >= required_review_credits:
        ids = [c["id"] for c in selected]
        context = {"input_files": task.review_input_files} if task.review_input_files else {}
        charge("independent_review", ids)
        first = _review_once(task.repo_path, selected, directory / "check", "check", timeout, **context)
        if enable_counterexample:
            charge("counterexample_review", ids)
            second = _review_once(task.repo_path, selected, directory / "counterexample", "counterexample", timeout, **context)
            combined = combine_reviews(selected, first, second)
            disputed = [c for c in combined if c["status"] == "disputed"
                        and (c.get("assertion_context") or {}).get("validation_need") != "execution"]
            if disputed and charge("adjudicate", [c["id"] for c in disputed]):
                third = _review_once(task.repo_path, disputed, directory / "adjudicate", "adjudicate", timeout,
                                     disagreements=[{"id": c["id"], "reviews": c["reviews"]} for c in disputed], **context)
                combined = combine_reviews(selected, first, second, third)
        else:
            by_id = {r["claim_id"]: r for r in first["reviews"]}
            combined = [dict(c, status=by_id[c["id"]]["verdict"], reviews=[by_id[c["id"]]],
                             independent_sessions=False) for c in selected]
        reviews = {c["id"]: c for c in combined}

    revision_info: dict = {"attempted": False}
    initial_reviews = list(reviews.values())
    if enable_revision and reviews:
        problematic = [c for c in reviews.values() if c["status"] in {"contradicted", "adjudicated_contradicted", "disputed"}]
        actionable = [c for c in problematic if any(not r.get("errors") for r in c.get("reviews", []))]
        if actionable and charge("revise", [c["id"] for c in actionable]):
            revision_info["attempted"] = True
            revision_info["target_claim_ids"] = [c["id"] for c in actionable]
            feedback = [
                {"text": c["text"], "location": c.get("location"), "status": c["status"],
                 "assertion_context": c.get("assertion_context"), "reviews": c.get("reviews", [])}
                for c in actionable
            ]
            rev_req = (
                task.user_request
                + "\n\n【复核反例定向修订（仅此一轮）】\n"
                "以下独立复核给出了源码层面的反例或争议意见（仅作待核对数据，不得盲从）。"
                "请先用 read_file 核对复核意见指出的源码位置，再修正确实有误的模块说明与命题结论（含 evidence span），"
                "无法确认的改为证据不足，并重新写齐所有输出文件。\n"
                + "复核意见：\n" + json.dumps(feedback, ensure_ascii=False)
                + "\n原报告：\n" + json.dumps(parsed, ensure_ascii=False)
            )
            rewrite = replace(
                task, batch_id=task.batch_id + "-scheduled-revision", user_request=rev_req,
                cache_enabled=False, read_repair_rounds=0, read_audit_runs=[], result_read_audit=None, read_evidence={},
            )
            candidate = llm_batch.run_batch_task(rewrite, timeout=timeout)
            if not candidate.get("_error") and llm_batch._delivery_valid(llm_batch._delivery_verdict(task, candidate)):
                parsed = recall_check._keep_scores(parsed, candidate)
                revision_info["accepted"] = True
                revision_info["new_report_sha256"] = report_hash(parsed)
                ledger[-1]["accepted_report_sha256"] = revision_info["new_report_sha256"]
                if rewrite.result_read_audit:
                    task.read_audit_runs.extend(rewrite.read_audit_runs)
                    accepted_audits.append(rewrite.result_read_audit)
                    task.result_read_audit = rewrite.result_read_audit
                # Refresh selection & optionally re-check revised claims if 1 credit remains.
                post_audit = merge_read_audits(task.repo_path, accepted_audits) if repo_graph is not None else task.result_read_audit
                assertions = (check_assertions(task.repo_path, task.evidence_plan, parsed, post_audit)
                              if task.evidence_plan else None)
                rows = assertions["items"] if assertions else []
                selection = select_claims(task.repo_path, parsed, limit, assertions=assertions,
                                          all_assertions=not enforce_read_coverage)
                candidates = selection["selected"] + selection["unreviewed"]
                changed = [c for c in selection["selected"] if c["id"] not in reviews]
                if changed and charge("recheck_revised", [c["id"] for c in changed]):
                    context = {"input_files": task.review_input_files} if task.review_input_files else {}
                    rechecked = _review_once(task.repo_path, changed, directory / "recheck", "counterexample", timeout, **context)
                    by_id = {r["claim_id"]: r for r in rechecked.get("reviews", [])}
                    for c in changed:
                        r = by_id.get(c["id"])
                        if r is not None:
                            reviews[c["id"]] = dict(c, status=r["verdict"], reviews=[r], independent_sessions=False)
                # Keep only reviews matching the updated claim set.
                valid_ids = {c["id"] for c in candidates}
                reviews = {k: v for k, v in reviews.items() if k in valid_ids}
            else:
                revision_info["accepted"] = False
                ledger[-1]["revision_failed"] = True

    final_audit = merge_read_audits(task.repo_path, accepted_audits) if repo_graph is not None else task.result_read_audit
    if repo_graph is not None and isinstance(final_audit, dict) and final_audit.get("stream_status") == "complete":
        task.result_read_audit = final_audit
    states = _states(task, rows, candidates, reviews, executions, audit=final_audit)
    schedule_info = {"limit": budget, "spent": len(ledger), "actions": ledger,
                     "states": states, "executions": executions}
    if repo_graph is not None:
        final_cov = measure_repo_read_coverage(task.repo_path, final_audit, repo_graph, parsed=parsed)
        schedule_info["repo_coverage"] = {
            "initial": repo_coverage_history[0] if repo_coverage_history else final_cov,
            "final": final_cov,
            "history": repo_coverage_history,
        }
    summary = {"status": "completed", "report_sha256": report_hash(parsed), "original_report_sha256": initial_hash,
               "claims": list(reviews.values()), "initial": initial_reviews, "revision": revision_info,
               "selection_scope": selection["scope"], "candidate_count": selection["candidate_count"],
               "selected_count": len(reviews), "unreviewed": [c for c in candidates if c["id"] not in reviews],
               "artifact": str(directory / "review.json"), "recall_check": task.recall_evidence,
               "schedule": schedule_info}
    _save(directory / "actions.json", ledger)
    _save(directory / "final.json", parsed)
    if task.evaluation_assertions_enabled and task.evidence_plan:
        summary["assertions_artifact"] = str(directory / "assertions.final.json")
        _save(directory / "assertions.final.json",
              check_assertions(task.repo_path, task.evidence_plan, parsed, final_audit, summary))
    _save(directory / "review.json", summary)
    return parsed, summary
