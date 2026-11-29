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


def test_abstained_and_unread_claims_do_not_burn_execution_credits(example, tmp_path, monkeypatch):
    repo, plan, report = example
    abstained = json.loads(json.dumps(report))
    abstained["evaluation_claims"][0].update(assessment="insufficient", limitations="缺少输入配置")
    called = []

    class FakeCases:
        def available(self, row):
            return True

        def run(self, row):
            called.append(row["claim_id"])
            return {"status": "bounded_observations", "actual": {"calls": 4}}

    task = llm_batch.BatchTask("abstain", "writer", "", tmp_path / "out", tmp_path, "", repo_path=repo)
    monkeypatch.setenv("AGENT_CLAIM_REVIEW_DIR", str(tmp_path / "reviews"))
    monkeypatch.setenv("AGENT_VALIDATION_BUDGET", "1")
    bind_evidence_plan(task, plan, with_assertions=True, scheduled=True)
    task.execution_cases = FakeCases()
    task.result_read_audit = receipt(repo)
    _, review = evidence_scheduler.validate_report(task, abstained)
    assert not called and review["schedule"]["spent"] == 0

    # When reading coverage is incomplete, reread runs before execution; a failed reread
    # degrades cleanly instead of crashing the scheduler or executing an ungrounded claim.
    incomplete = {"run_id": "r0", "stream_status": "complete", "session_ids": ["s0"], "files": []}
    task2 = llm_batch.BatchTask("incomplete", "writer", "", tmp_path / "out2", tmp_path, "", repo_path=repo,
                                read_repair_rounds=1)
    monkeypatch.setenv("AGENT_VALIDATION_BUDGET", "3")
    bind_evidence_plan(task2, plan, with_assertions=True, scheduled=True)
    task2.execution_cases = FakeCases()
    task2.result_read_audit = incomplete

    def failed_reread(t, parsed, timeout, *, scheduled_ranges=None):
        t.read_evidence = {"status": "unresolved", "repair_rounds": 1, "last_reread_failed": True,
                           "failed_deliveries": [{"round": 1, "reason": "bad json"}]}
        return parsed

    monkeypatch.setattr(evidence_scheduler, "verify_source_reads", failed_reread)
    monkeypatch.setattr(evidence_scheduler, "_review_once", lambda *a, **k: pytest.fail("unread claim should not be reviewed"))
    parsed2, review2 = evidence_scheduler.validate_report(task2, report)
    assert parsed2 == report and not called
    assert [a["action"] for a in review2["schedule"]["actions"]] == ["reread"]
    assert review2["schedule"]["actions"][0].get("reread_failed") is True


def test_claim_first_html_renders_status_pills_schedule_and_evidence_state(example):
    _, _, report = example
    claim_id = "cid-drop-1"
    review = {
        "status": "completed", "selected_count": 1, "unreviewed": [],
        "claims": [{"id": claim_id, "text": "retry 总共调用 4 次", "status": "disputed",
                    "location": "retry.c:2", "requirements": [{"path": "retry.c", "start_line": 1, "end_line": 3}],
                    "reviews": [{"reason": "复核对边界有分歧", "evidence": [{"ref": "retry.c:2"}]}]}],
        "schedule": {"limit": 4, "spent": 3,
                     "actions": [{"action": "retention_probe"}, {"action": "independent_review"},
                                 {"action": "counterexample_review"}],
                     "states": {claim_id: {"reading_coverage": "incomplete",
                                           "context_retention": ["source_dropped"],
                                           "review_agreement": "disputed",
                                           "execution_status": "not_run"}},
                     "executions": {}},
    }
    page = render_tree_html({"tree": {"children": [{"name": "重试", "claim_review": review}]}})
    assert f'data-claim-id="{claim_id}"' in page
    assert 'data-claim-status="disputed"' in page and 'data-execution-status="not_run"' in page
    assert 'status-pill status-warn' in page
    assert "上下文保留异常：source_dropped" in page
    assert "核验预算已用 3/4" in page
    assert "retention_probe → independent_review → counterexample_review" in page


def test_scheduler_ablation_switches_skip_read_coverage_and_counterexample(example, tmp_path, monkeypatch):
    repo, plan, report = example
    roles = []

    def reviewer(repo, rows, directory, role, timeout, **kwargs):
        roles.append(role)
        return {"session_ids": [role], "reviews": [
            {"claim_id": r["id"], "verdict": "supported"} for r in rows]}

    monkeypatch.setenv("AGENT_CLAIM_REVIEW_DIR", str(tmp_path / "reviews"))
    monkeypatch.setenv("AGENT_VALIDATION_BUDGET", "4")
    monkeypatch.setattr(evidence_scheduler, "_review_once", reviewer)

    incomplete = {"run_id": "r0", "stream_status": "complete", "session_ids": ["s0"], "files": []}
    task = llm_batch.BatchTask("ablate", "writer", "", tmp_path / "out", tmp_path, "", repo_path=repo,
                               read_repair_rounds=2)
    bind_evidence_plan(task, plan, with_assertions=True, scheduled=True)
    task.result_read_audit = incomplete
    _, review = evidence_scheduler.validate_report(
        task, report, limit=1, enforce_read_coverage=False, enable_counterexample=False)
    assert roles == ["check"]
    assert [a["action"] for a in review["schedule"]["actions"]] == ["independent_review"]
    assert review["claims"][0]["status"] == "supported"
