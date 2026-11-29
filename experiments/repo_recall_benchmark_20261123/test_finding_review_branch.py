"""Unit tests for open-finding review branch status merging, HTML rendering, provenance & immutability."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

BASE = Path(__file__).resolve().parent
PROJECT = BASE.parents[1]
PILOT_DIR = BASE.parent / "freertos_pilot_20261117"
for _p in (str(PROJECT / "src"), str(PILOT_DIR), str(BASE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import finding_review_branch as frb
from oskernel_agent.analysis.execution_evidence import digest, object_digest
from study_repo_recall import _finding_review_key


def _make_mini_repo_and_delivery(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    src_file = repo / "src/demo.c"
    src_text = "\n".join([
        "int f1(int x) {",
        "    return x + 1;",
        "}",
        "int f2(int x) {",
        "    return x + 2;",
        "}",
        "int f3(int x) {",
        "    return x + 3;",
        "}",
        "int f4(int x) {",
        "    return x + 4;",
        "}",
    ]) + "\n"
    src_file.write_text(src_text, encoding="utf-8")
    fsha = digest(src_file.read_bytes())

    audit = {
        "batch_id": "demo-author",
        "stream_status": "complete",
        "files": [{
            "path": "src/demo.c",
            "sha256": fsha,
            "total_lines": 12,
            "returned_ranges": [[1, 12]],
        }],
    }
    findings = [
        {"title": "F1 true bug", "category": "bug", "location": "src/demo.c:1-3", "description": "d1"},
        {"title": "F2 false positive", "category": "bug", "location": "src/demo.c:4-6", "description": "d2"},
        {"title": "F3 external dep", "category": "bug", "location": "src/demo.c:7-9", "description": "d3"},
        {"title": "F4 unreviewed contract", "category": "contract", "location": "src/demo.c:10-12", "description": "d4"},
    ]
    claims = [{
        "item_id": "claim-01",
        "verdict": "true",
        "rationale": "f1 adds 1",
        "evidence_spans": ["src/demo.c:1-3"],
    }]
    decisions = [{
        "item_id": "claim-01",
        "raw_verdict": "true",
        "final_prediction": "true",
        "grounded": True,
        "review_status": "supported",
        "status": "supported",
        "demotion_reason": "",
        "verified_spans": ["src/demo.c:1-3"],
        "span_errors": [],
        "review_span_errors": [],
    }]
    cov = {
        "touched_impl_files": 1,
        "total_impl_files": 1,
        "impl_file_touch_recall": 1.0,
        "returned_functions": 4,
        "total_functions": 4,
        "function_recall": 1.0,
        "cross_file_closure_recall": 1.0,
        "full_graph_cross_file_recall": 1.0,
        "cross_file_edge_coread_recall": 1.0,
        "impl_line_recall": 1.0,
    }
    base_report = {
        "overview": "Demo overview",
        "modules": [{"name": "core", "summary": "demo", "file_paths": ["src/demo.c"]}],
        "findings": [dict(f, verification_status="supported") for f in findings[:3]] + [dict(findings[3], verification_status="not_reviewed")],
        "claims": claims,
    }
    base_delivery = {
        "version": 3,
        "family_id": "demo",
        "method": "closure_delta_coalesced_capped",
        "decisions": decisions,
        "findings": base_report["findings"],
        "pre_review_findings": findings,
        "finding_review_records": {
            _finding_review_key(findings[0]): {"finding_id": "finding-00", "status": "supported", "reason": "old"},
            _finding_review_key(findings[1]): {"finding_id": "finding-01", "status": "supported", "reason": "old"},
            _finding_review_key(findings[2]): {"finding_id": "finding-02", "status": "supported", "reason": "old"},
        },
        "retracted_findings_by_review": [],
        "author_retracted_findings": [],
        "unverified_findings_demoted": [],
        "consistency_warnings": [],
        "author_repo_coverage_initial": cov,
        "author_repo_coverage_final": cov,
        "all_sessions_repo_coverage": cov,
        "merged_author_audit": audit,
        "merged_accepted_author_audit": audit,
        "merged_all_audit": audit,
        "actions": [],
    }
    return repo, base_delivery, base_report, findings


def test_apply_finding_review_enforces_three_states_provenance_and_claim_immutability(tmp_path: Path):
    repo, base_delivery, base_report, findings = _make_mini_repo_and_delivery(tmp_path)
    reviewed_items = [
        {"finding_id": "hf-01", "finding_review_key": _finding_review_key(findings[0]), "finding": findings[0]},
        {"finding_id": "hf-02", "finding_review_key": _finding_review_key(findings[1]), "finding": findings[1]},
        {"finding_id": "hf-03", "finding_review_key": _finding_review_key(findings[2]), "finding": findings[2]},
    ]
    review_rows = [
        {
            "finding_id": "hf-01",
            "verdict": "supported",
            "raw_verdict": "supported",
            "reason": "confirmed in f1",
            "verified_spans": [{"ref": "src/demo.c:1-3", "quote": "int f1"}],
            "span_errors": [],
            "evidence_source": "host_supplied_source_slices",
            "tool_read_audit": None,
        },
        {
            "finding_id": "hf-02",
            "verdict": "contradicted",
            "raw_verdict": "contradicted",
            "reason": "refuted in f2",
            "verified_spans": [{"ref": "src/demo.c:4-6", "quote": "int f2"}],
            "span_errors": [],
            "evidence_source": "host_supplied_source_slices",
            "tool_read_audit": None,
        },
        {
            "finding_id": "hf-03",
            "verdict": "insufficient",
            "raw_verdict": "insufficient",
            "reason": "external dep absent",
            "verified_spans": [{"ref": "src/demo.c:7-9", "quote": "int f3"}],
            "span_errors": [],
            "evidence_source": "host_supplied_source_slices",
            "tool_read_audit": None,
        },
    ]

    merged = frb.apply_finding_review_to_delivery(
        base_delivery=base_delivery,
        base_report=base_report,
        repo=repo,
        family_meta={"id": "demo", "name": "DemoOS", "domain_note": "demo", "language": "c"},
        tasks_by_id={"claim-01": "f1 returns x + 1"},
        reviewed_items=reviewed_items,
        review_rows=review_rows,
        mode="replace_all_finding_reviews",
        review_cost={"requests": 1, "usd": 0.002},
    )

    s = merged["status_summary"]
    # Supported=1 (hf-01 ONLY!), insufficient=1 (hf-03, NOT counted in supported!), retracted=1 (hf-02), not_reviewed=1 (F4)
    assert s["supported_findings_count"] == 1
    assert s["insufficient_findings_count"] == 1
    assert s["contradicted_retracted_count"] == 1
    assert s["not_reviewed_findings_count"] == 1
    assert s["active_findings_count"] == 3
    assert s["claims_review_preserved_untouched"] is True
    assert s["tool_read_audit_untouched"] is True

    active_by_title = {f["title"]: f for f in merged["delivery"]["findings"]}
    assert "F2 false positive" not in active_by_title
    assert active_by_title["F1 true bug"]["verification_status"] == "supported"
    assert active_by_title["F1 true bug"]["verification_evidence_source"] == "host_supplied_source_slices"
    assert active_by_title["F3 external dep"]["verification_status"] == "insufficient"
    assert active_by_title["F3 external dep"]["verification_evidence_source"] == "host_supplied_source_slices"
    assert active_by_title["F4 unreviewed contract"]["verification_status"] == "not_reviewed"

    retracted = merged["delivery"]["retracted_findings_by_review"]
    assert len(retracted) == 1
    assert retracted[0]["title"] == "F2 false positive"
    assert retracted[0]["reason"] == "refuted in f2"
    assert retracted[0]["evidence_source"] == "host_supplied_source_slices"
    assert retracted[0]["tool_read_audit"] is None

    # HTML includes 4-way status breakdown, provenance badges, and collapsible retracted section
    html = merged["html"]
    assert "data-finding-review-branch='true'" in html
    assert "复核支持 1" in html
    assert "证据不足待核实 1" in html
    assert "反驳移出 1" in html
    assert "宿主切片复核支持（非工具读源，不等同人工确认）" in html
    assert "宿主切片复核证据不足，待核实（不计入已支持）" in html
    assert "data-retracted-section='true'" in html
    assert "F2 false positive" in html

    # Claims & tool audits untouched
    assert merged["report"]["claims"] == base_report["claims"]
    assert merged["delivery"]["decisions"] == base_delivery["decisions"]
    assert merged["delivery"]["merged_all_audit"] == base_delivery["merged_all_audit"]


def test_apply_finding_review_overlay_subset_keeps_provenance_separate(tmp_path: Path):
    repo, base_delivery, base_report, findings = _make_mini_repo_and_delivery(tmp_path)
    # Only overlay F2 with host-sliced insufficient; F1 & F3 keep archived tool_read_audit explicitly tagged!
    merged = frb.apply_finding_review_to_delivery(
        base_delivery=base_delivery,
        base_report=base_report,
        repo=repo,
        family_meta={"id": "demo", "name": "DemoOS", "domain_note": "demo", "language": "c"},
        tasks_by_id={"claim-01": "f1 returns x + 1"},
        reviewed_items=[{"finding_id": "rf-02", "finding_review_key": _finding_review_key(findings[1]), "finding": findings[1]}],
        review_rows=[{
            "finding_id": "rf-02",
            "verdict": "insufficient",
            "raw_verdict": "insufficient",
            "reason": "downgraded in replay",
            "verified_spans": [{"ref": "src/demo.c:4-6", "quote": "int f2"}],
            "span_errors": [],
            "evidence_source": "host_supplied_source_slices",
            "tool_read_audit": None,
        }],
        mode="overlay_subset",
    )
    by_src = merged["status_summary"]["by_evidence_source"]
    assert by_src["host_supplied_source_slices"]["insufficient"] == 1
    assert by_src["tool_read_audit"]["supported"] == 2
    assert merged["status_summary"]["supported_findings_count"] == 2
    assert merged["status_summary"]["insufficient_findings_count"] == 1


def test_apply_finding_review_rejects_id_mismatch_and_provenance_spoofing(tmp_path: Path):
    repo, base_delivery, base_report, findings = _make_mini_repo_and_delivery(tmp_path)
    with pytest.raises(ValueError, match="Provenance violation"):
        frb.apply_finding_review_to_delivery(
            base_delivery=base_delivery,
            base_report=base_report,
            repo=repo,
            family_meta={"id": "demo", "name": "DemoOS", "domain_note": "demo", "language": "c"},
            tasks_by_id={"claim-01": "f1 returns x + 1"},
            reviewed_items=[{"finding_id": "hf-01", "finding": findings[0]}],
            review_rows=[{
                "finding_id": "hf-01",
                "verdict": "supported",
                "reason": "spoofed tool source",
                "verified_spans": [],
                "span_errors": [],
                "evidence_source": "tool_read_audit",
                "tool_read_audit": {"files": []},
            }],
            mode="replace_all_finding_reviews",
        )

    with pytest.raises(ValueError, match="Orphan review rows"):
        frb.apply_finding_review_to_delivery(
            base_delivery=base_delivery,
            base_report=base_report,
            repo=repo,
            family_meta={"id": "demo", "name": "DemoOS", "domain_note": "demo", "language": "c"},
            tasks_by_id={"claim-01": "f1 returns x + 1"},
            reviewed_items=[{"finding_id": "hf-01", "finding": findings[0]}],
            review_rows=[
                {"finding_id": "hf-01", "verdict": "supported", "reason": "ok", "verified_spans": [], "span_errors": [], "evidence_source": "host_supplied_source_slices", "tool_read_audit": None},
                {"finding_id": "hf-99", "verdict": "supported", "reason": "orphan", "verified_spans": [], "span_errors": [], "evidence_source": "host_supplied_source_slices", "tool_read_audit": None},
            ],
            mode="replace_all_finding_reviews",
        )
