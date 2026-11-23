import json
import shutil

import pytest

from oskernel_agent.analysis.evaluation_assertions import check_assertions
from oskernel_agent.analysis.execution_evidence import digest, object_digest, repository_inventory
from oskernel_agent.engines import evidence_scheduler, llm_batch
from oskernel_agent.engines.evidence_plan import bind_evidence_plan
from oskernel_agent.reports.html_tree import render_tree_html
from test_evaluation_assertions import example, receipt


@pytest.mark.parametrize("limit,expected", [(0, "not_run"), (1, "counterexample_observed")])
def test_last_credit_buys_execution_and_demotes_body(example, tmp_path, monkeypatch, limit, expected):
    repo, plan, report = example
    row = report["evaluation_claims"][0]
    binary = tmp_path / "fixture"
    shutil.copyfile("/usr/bin/printf", binary)
    manifest = tmp_path / "cases.json"
    spec = {"binary": "fixture", "binary_sha256": digest(binary.read_bytes()),
            "source_inventory_sha256": object_digest(repository_inventory(repo)),
            "cases": [{**{k: row[k] for k in ("item_id", "statement", "conditions", "scope")},
                       "argv": ['{"calls":3}'], "checks": [{"path": ["calls"], "equals": 4}]}]}
    manifest.write_text(json.dumps(spec))
    monkeypatch.setenv("AGENT_EXECUTION_CASES", str(manifest))
    monkeypatch.setenv("AGENT_CLAIM_REVIEW_DIR", str(tmp_path / "reviews"))
    monkeypatch.setenv("AGENT_VALIDATION_BUDGET", str(limit))
    task = llm_batch.BatchTask("suite", "writer", "", tmp_path / "out", tmp_path, "", repo_path=repo)
    bind_evidence_plan(task, plan, with_assertions=True, scheduled=True)
    task.result_read_audit = receipt(repo)
    assert not task.execution_cases.available(dict(row, conditions=["其他配置"]))
    parsed, review = evidence_scheduler.validate_report(task, report)
    actual, = check_assertions(repo, plan, parsed, task.result_read_audit, review)["items"]
    assert actual["evidence_state"]["execution_status"] == expected
    assert review["schedule"]["spent"] == limit
    assert actual["score_status"] == "not_computed"
    if limit:
        assert review["schedule"]["actions"][0]["action"] == "execute"
        assert actual["execution"]["actual"] == {"calls": 3}
        tree = {"tree": {"children": [{"name": "请求", "summary": "旧摘要无条件保证四次",
                                      "evaluation_assertions": {"items": [actual]}}]}}
        page = render_tree_html(tree)
        card = page.split('<article class="core-card"', 1)[1].split("</article>", 1)[0]
        assert actual["claim_id"] in card and "原断言降级" in card and "calls" in card
        assert "每次请求均失败" in card and "旧摘要无条件保证四次" not in card
        (repo / "retry.c").write_text("changed")
        assert task.execution_cases.run(actual)["reason"] == "snapshot_mismatch"


@pytest.mark.parametrize("need,wanted", [("execution", "disputed"), ("static_review", "adjudicated_supported")])
def test_only_static_disagreement_can_buy_adjudication(example, tmp_path, monkeypatch, need, wanted):
    repo, plan, report = example
    report["evaluation_claims"][0]["validation_need"] = need
    task = llm_batch.BatchTask("suite", "writer", "", tmp_path / "out", tmp_path, "", repo_path=repo)
    bind_evidence_plan(task, plan, with_assertions=True, scheduled=True)
    task.result_read_audit = receipt(repo)
    monkeypatch.setenv("AGENT_CLAIM_REVIEW_DIR", str(tmp_path / "reviews"))

    def reviewer(repo, rows, directory, role, timeout, **kwargs):
        return {"session_ids": [role], "reviews": [
            {"claim_id": r["id"], "verdict": "contradicted" if role == "counterexample" else "supported"}
            for r in rows]}
    monkeypatch.setattr(evidence_scheduler, "_review_once", reviewer)
    parsed, review = evidence_scheduler.validate_report(task, report, limit=1)
    actual, = check_assertions(repo, plan, parsed, task.result_read_audit, review)["items"]
    assert actual["status"] == actual["evidence_state"]["review_agreement"] == wanted
    assert review["schedule"]["spent"] == (3 if need == "static_review" else 2)

def test_unplanned_report_keeps_unreviewed_claim_in_module_body(example, tmp_path, monkeypatch):
    repo, _, report = example
    task = llm_batch.BatchTask("plain", "writer", "", tmp_path / "out", tmp_path, "", repo_path=repo)
    monkeypatch.setenv("AGENT_VALIDATION_BUDGET", "0")
    monkeypatch.setenv("AGENT_CLAIM_REVIEW_DIR", str(tmp_path / "reviews"))
    bind_evidence_plan(task, None, scheduled=True)
    task.result_read_audit = receipt(repo)
    _, review = evidence_scheduler.validate_report(task, {"summary": report["summary"]})
    row, = review["unreviewed"]
    assert review["schedule"]["states"][row["id"]]["review_agreement"] == "not_reviewed"
    html = render_tree_html({"tree": {"children": [{"name": "请求", "claim_review": review}]}})
    assert f'data-claim-id="{row["id"]}"' in html and "未完成独立复核" in html


def test_isolated_timeout_stays_in_denominator(example, tmp_path, monkeypatch):
    import subprocess
    from oskernel_agent.engines import validation_execution
    repo, plan, report = example
    public = report["evaluation_claims"][0]
    binary = tmp_path / "fixture"
    binary.write_bytes(b"fixture")
    manifest = tmp_path / "cases.json"
    case = {k: public[k] for k in ("item_id", "statement", "scope", "conditions")}
    case.update(argv=[], checks=[{"path": ["calls"], "equals": 4}])
    manifest.write_text(json.dumps({"binary": binary.name, "binary_sha256": digest(binary.read_bytes()),
        "source_inventory_sha256": object_digest(repository_inventory(repo)), "cases": [case]}))
    task = llm_batch.BatchTask("bounded", "writer", "", tmp_path / "out", tmp_path, "", repo_path=repo)
    monkeypatch.setenv("AGENT_EXECUTION_CASES", str(manifest))
    monkeypatch.setenv("AGENT_CLAIM_REVIEW_DIR", str(tmp_path / "reviews"))
    monkeypatch.setenv("AGENT_VALIDATION_BUDGET", "1")
    bind_evidence_plan(task, plan, with_assertions=True, scheduled=True)
    task.result_read_audit = receipt(repo)

    def timed_out(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])
    monkeypatch.setattr(validation_execution.subprocess, "run", timed_out)
    parsed, review = evidence_scheduler.validate_report(task, report)
    row, = check_assertions(repo, plan, parsed, task.result_read_audit, review)["items"]
    assert row["execution_status"] == "execution_inconclusive" and row["execution"]["reason"] == "timed_out"
    assert row["status"] == "not_reviewed" and review["schedule"]["spent"] == 1


def test_scheduler_preserves_prior_recall_evidence_when_budget_exhausted_and_handles_long_claim(example, tmp_path, monkeypatch):
    from oskernel_agent.pipeline import tree_builder
    repo, plan, report = example
    task = llm_batch.BatchTask("cached", "os-kernel-subsys", "", tmp_path / "out", tmp_path, "", repo_path=repo)
    bind_evidence_plan(task, plan, with_assertions=True, scheduled=True)
    # Cached/resumed run without current read audit must not enter scheduler.
    _, skipped = tree_builder._review_description_result(task, report)
    assert skipped == {"status": "unknown", "reason": "no_current_run_audit"}

    # Even if first assertion statement exceeds 300 chars, _claim_body never renders an empty <ul></ul>.
    long_stmt = "验证断言：" + "锁状态必须满足前置条件" * 35
    tree = {"tree": {"children": [{"name": "请求", "evaluation_assertions": {"items": [{
        "item_id": "count", "question": "q", "claim_id": "cid1", "statement": long_stmt,
        "status": "supported", "scope": "s", "conditions": ["c"],
        "evidence": [{"evidence_id": "entry", "ref": "retry.c:2"}],
        "requirements": [{"path": "retry.c", "start_line": 1, "end_line": 3}],
        "execution_status": "not_run",
    }]}}]}}
    page = render_tree_html(tree)
    assert "<ul></ul>" not in page and 'data-claim-id="cid1"' in page
