"""Unit and loopback-rehearsal tests for host-sliced batched finding review."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

BASE = Path(__file__).resolve().parent
PROJECT = BASE.parents[1]
for _p in (str(PROJECT / "src"), str(BASE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import host_sliced_review as hsr
from oskernel_agent.analysis.execution_evidence import digest, object_digest, repository_inventory
from oskernel_agent.analysis.repo_coverage import build_repo_symbol_graph


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _make_synthetic_rust_repo(root: Path) -> Path:
    repo = root / "rust_repo"
    _write(
        repo / "kernel/src/task/timer.rs",
        "\n".join([
            "use axhal::time::monotonic_time_nanos;",
            "use axtask::AxTaskRef;",
            "",
            "pub enum TimerState { None, User, Kernel }",
            "",
            "pub struct TimeManager {",
            "    utime_ns: usize,",
            "    last_wall_ns: usize,",
            "    state: TimerState,",
            "}",
            "",
            "impl TimeManager {",
            "    pub fn new() -> Self {",
            "        Self { utime_ns: 0, last_wall_ns: 0, state: TimerState::None }",
            "    }",
            "",
            "    pub fn poll(&mut self, _owner: &AxTaskRef) {",
            "        let now_ns = monotonic_time_nanos() as usize;",
            "        let delta = now_ns - self.last_wall_ns;",
            "        if matches!(self.state, TimerState::User) {",
            "            self.utime_ns += delta;",
            "        }",
            "        self.last_wall_ns = now_ns;",
            "    }",
            "",
            "    pub fn set_state(&mut self, state: TimerState) {",
            "        self.state = state;",
            "    }",
            "}",
        ]) + "\n",
    )
    _write(
        repo / "kernel/src/task/ops.rs",
        "\n".join([
            "use axtask::AxTaskRef;",
            "use super::timer::{TimeManager, TimerState};",
            "",
            "pub fn set_timer_state(tm: &mut TimeManager, task: &AxTaskRef, st: TimerState) {",
            "    tm.poll(task);",
            "    tm.set_state(st);",
            "}",
        ]) + "\n",
    )
    _write(
        repo / "kernel/src/task/user.rs",
        "\n".join([
            "use super::ops::set_timer_state;",
            "use super::timer::{TimeManager, TimerState};",
            "use axtask::AxTaskRef;",
            "",
            "pub fn run_user(tm: &mut TimeManager, task: &AxTaskRef) {",
            "    set_timer_state(tm, task, TimerState::Kernel);",
            "}",
        ]) + "\n",
    )
    return repo


def _make_synthetic_c_repo(root: Path) -> Path:
    repo = root / "c_repo"
    _write(
        repo / "include/port.h",
        "\n".join([
            "#if !defined(PORT_SETUP_CTX)",
            "#error \"PORT_SETUP_CTX missing\"",
            "#endif",
        ]) + "\n",
    )
    _write(
        repo / "src/helper.c",
        "\n".join([
            "#include \"port.h\"",
            "",
            "int init_obj(int *p) {",
            "    *p = 1;",
            "    return 0;",
            "}",
        ]) + "\n",
    )
    _write(
        repo / "src/main.c",
        "\n".join([
            "#include \"port.h\"",
            "",
            "int init_obj(int *p);",
            "",
            "int create_task(int *p) {",
            "    if (p == 0) {",
            "        return -1;",
            "    }",
            "    PORT_SETUP_CTX(p);",
            "    return init_obj(p);",
            "}",
        ]) + "\n",
    )
    return repo


def test_build_finding_source_slices_rust_collects_impl_peers_callers_and_external_crates(tmp_path: Path):
    repo = _make_synthetic_rust_repo(tmp_path)
    graph = build_repo_symbol_graph(repo)
    finding = {
        "location": "kernel/src/task/timer.rs:17-24",
        "title": "TimeManager::poll first call underflow",
        "category": "bug",
        "description": "last_wall_ns starts at 0 and monotonic_time_nanos causes delta underflow.",
    }
    bundle = hsr.build_finding_source_slices(repo, graph, finding, finding_id="rf-t1")

    # Strict provenance separation
    assert bundle["evidence_source"] == "host_supplied_source_slices"
    assert bundle["tool_read_audit"] is None
    assert bundle["total_supplied_lines"] > 0
    assert bundle["total_supplied_bytes"] > 0

    paths = {sl["path"] for sl in bundle["slices"]}
    assert "kernel/src/task/timer.rs" in paths
    # Same-impl peer (new, set_state) + caller (ops.rs) + thin-wrapper 2-hop caller (user.rs)
    rendered = hsr.render_slice_bundle_for_prompt(repo, bundle)
    assert "pub fn new()" in rendered
    assert "pub fn poll(" in rendered
    assert "pub fn set_state(" in rendered
    assert "set_timer_state" in rendered
    assert "run_user" in rendered
    # External crates axhal / axtask detected automatically
    assert any("external_crate:axhal" in m for m in bundle["missing_or_external_symbols"])
    assert any("external_crate:axtask" in m for m in bundle["missing_or_external_symbols"])


def test_build_finding_source_slices_c_collects_callee_and_missing_external_macro(tmp_path: Path):
    repo = _make_synthetic_c_repo(tmp_path)
    graph = build_repo_symbol_graph(repo)
    finding = {
        "location": "src/main.c:5-11",
        "title": "create_task calls PORT_SETUP_CTX without null check",
        "category": "bug",
        "description": "PORT_SETUP_CTX and init_obj run directly.",
    }
    bundle = hsr.build_finding_source_slices(repo, graph, finding, finding_id="rf-t2")
    assert bundle["evidence_source"] == "host_supplied_source_slices"
    assert bundle["tool_read_audit"] is None
    rendered = hsr.render_slice_bundle_for_prompt(repo, bundle)
    assert "int create_task" in rendered
    assert "int init_obj" in rendered
    assert "PORT_SETUP_CTX" in rendered
    assert any("external_macro:PORT_SETUP_CTX" in m for m in bundle["missing_or_external_symbols"])


def test_check_host_slice_span_enforces_inclusion_and_sha256_and_demotes_ungrounded(tmp_path: Path):
    repo = _make_synthetic_c_repo(tmp_path)
    graph = build_repo_symbol_graph(repo)
    finding = {
        "location": "src/main.c:5-11",
        "title": "test finding",
        "category": "bug",
        "description": "test description",
    }
    bundle = hsr.build_finding_source_slices(repo, graph, finding, finding_id="rf-t3")

    # Valid span inside supplied slices succeeds with provenance tag
    sp, err = hsr.check_host_slice_span(repo, bundle, "src/main.c:5-10")
    assert err is None and sp is not None
    assert sp["evidence_source"] == "host_supplied_source_slices"
    assert "create_task" in sp["quote"]

    # File not supplied is rejected
    sp_bad, err_bad = hsr.check_host_slice_span(repo, bundle, "src/nonexistent.c:1-3")
    assert sp_bad is None and "file_not_in_host_supplied_slices" in str(err_bad)

    # Validation demotes supported/contradicted verdict when zero cited spans pass check_host_slice_span
    batch_items = [{
        "finding_id": "rf-t3",
        "family": "c_fam",
        "language": "c",
        "finding": finding,
        "host_supplied_source_slices": bundle,
    }]
    grounded, verr = hsr.validate_and_ground_batch_response(
        {
            "finding_reviews": [{
                "finding_id": "rf-t3",
                "verdict": "contradicted",
                "reason": "cites an unsupplied file",
                "evidence_spans": ["src/nonexistent.c:1-2"],
            }]
        },
        batch_items,
        {"c_fam": repo},
    )
    assert verr is None and grounded is not None
    assert grounded[0]["raw_verdict"] == "contradicted"
    assert grounded[0]["verdict"] == "insufficient"
    assert grounded[0]["demoted_for_ungrounded_spans"] is True
    assert grounded[0]["tool_read_audit"] is None

    # Tampering source file after slice creation fails SHA-256 verification
    _write(repo / "src/main.c", "// tampered\n" * 12)
    sp_tamper, err_tamper = hsr.check_host_slice_span(repo, bundle, "src/main.c:5-10")
    assert sp_tamper is None and "file_sha256_mismatch" in str(err_tamper)


def test_evaluate_review_comparison_metrics_and_confusion_matrix():
    gold = {
        "items": [
            {"finding_id": "rf-01", "family": "f1", "language": "c", "location": "a.c:1-2", "title": "t1", "gold_label": "supported"},
            {"finding_id": "rf-02", "family": "f1", "language": "c", "location": "a.c:3-4", "title": "t2", "gold_label": "supported"},
            {"finding_id": "rf-03", "family": "f2", "language": "rust", "location": "b.rs:1-2", "title": "t3", "gold_label": "contradicted"},
            {"finding_id": "rf-04", "family": "f2", "language": "rust", "location": "b.rs:3-4", "title": "t4", "gold_label": "contradicted"},
            {"finding_id": "rf-05", "family": "f2", "language": "rust", "location": "b.rs:5-6", "title": "t5", "gold_label": "insufficient"},
        ]
    }
    ds = [
        {"finding_id": "rf-01", "original_tool_review": {"verdict": "supported"}, "host_supplied_source_slices": {"total_supplied_lines": 10, "slices": [{}]}},
        {"finding_id": "rf-02", "original_tool_review": {"verdict": "supported"}, "host_supplied_source_slices": {"total_supplied_lines": 10, "slices": [{}]}},
        {"finding_id": "rf-03", "original_tool_review": {"verdict": "supported"}, "host_supplied_source_slices": {"total_supplied_lines": 10, "slices": [{}]}},
        {"finding_id": "rf-04", "original_tool_review": {"verdict": "contradicted"}, "host_supplied_source_slices": {"total_supplied_lines": 10, "slices": [{}]}},
        {"finding_id": "rf-05", "original_tool_review": {"verdict": "supported"}, "host_supplied_source_slices": {"total_supplied_lines": 10, "slices": [{}]}},
    ]
    new_reviews = [
        {"finding_id": "rf-01", "verdict": "supported", "raw_verdict": "supported", "reason": "ok", "verified_spans": [{}], "span_errors": []},
        {"finding_id": "rf-02", "verdict": "contradicted", "raw_verdict": "contradicted", "reason": "bad", "verified_spans": [{}], "span_errors": []},
        {"finding_id": "rf-03", "verdict": "contradicted", "raw_verdict": "contradicted", "reason": "caught", "verified_spans": [{}], "span_errors": []},
        {"finding_id": "rf-04", "verdict": "insufficient", "raw_verdict": "insufficient", "reason": "unsure", "verified_spans": [], "span_errors": []},
        {"finding_id": "rf-05", "verdict": "insufficient", "raw_verdict": "insufficient", "reason": "ext", "verified_spans": [], "span_errors": []},
    ]
    ev = hsr.evaluate_review_comparison(
        gold_ledger=gold,
        dataset_items=ds,
        host_sliced_reviews=new_reviews,
        host_sliced_cost={"requests": 2, "usd": 0.005, "peak_prompt_tokens": 3000},
        original_session_costs={"s1": {"egress": {"requests": 10, "usd": 0.02, "peak_prompt_tokens": 30000}}},
        run_meta={"run_name": "test"},
    )
    old_m = ev["arms"]["original_tool_review"]["metrics"]
    new_m = ev["arms"]["host_sliced_batched_review"]["metrics"]

    assert old_m["fp_pass_through_count"] == 1 and old_m["fp_pass_through_rate"] == 0.5
    assert old_m["tp_over_retraction_count"] == 0
    assert old_m["insufficient_over_accepted_count"] == 1

    assert new_m["fp_pass_through_count"] == 0 and new_m["fp_pass_through_rate"] == 0.0
    assert new_m["tp_over_retraction_count"] == 1 and new_m["tp_over_retraction_rate"] == 0.5
    assert new_m["insufficient_correct_count"] == 1 and new_m["insufficient_recall"] == 1.0
    assert new_m["decidable_abstention_count"] == 1 and new_m["decidable_abstention_rate"] == 0.25


def test_end_to_end_local_rehearsal_with_recording_proxy_and_budget(tmp_path: Path):
    """Build a synthetic frozen benchmark dir and run full zero-cost local loopback rehearsal."""
    study = tmp_path / "frozen_study"
    rust_repo = _make_synthetic_rust_repo(tmp_path / "src_repos")
    c_repo = _make_synthetic_c_repo(tmp_path / "src_repos")
    (study / "repos").mkdir(parents=True)
    import shutil
    shutil.copytree(rust_repo, study / "repos/rust_fam")
    shutil.copytree(c_repo, study / "repos/c_fam")

    g_r = build_repo_symbol_graph(study / "repos/rust_fam")
    g_c = build_repo_symbol_graph(study / "repos/c_fam")
    r_sha = object_digest(repository_inventory(study / "repos/rust_fam"))
    c_sha = object_digest(repository_inventory(study / "repos/c_fam"))

    f1 = {"location": "kernel/src/task/timer.rs:17-24", "title": "t1", "category": "bug", "description": "d1"}
    f2 = {"location": "src/main.c:5-11", "title": "t2", "category": "bug", "description": "d2"}
    s1 = hsr.build_finding_source_slices(study / "repos/rust_fam", g_r, f1, finding_id="rf-01")
    s1["repository_sha256"] = r_sha
    s2 = hsr.build_finding_source_slices(study / "repos/c_fam", g_c, f2, finding_id="rf-02")
    s2["repository_sha256"] = c_sha

    ds = [
        {
            "finding_id": "rf-01",
            "family": "rust_fam",
            "language": "rust",
            "finding": f1,
            "original_tool_review": {"verdict": "supported", "reason": "old"},
            "host_supplied_source_slices": s1,
        },
        {
            "finding_id": "rf-02",
            "family": "c_fam",
            "language": "c",
            "finding": f2,
            "original_tool_review": {"verdict": "contradicted", "reason": "old"},
            "host_supplied_source_slices": s2,
        },
    ]
    batches = [{"batch_id": "batch-01", "finding_ids": ["rf-01", "rf-02"], "total_supplied_lines": s1["total_supplied_lines"] + s2["total_supplied_lines"], "total_supplied_bytes": s1["total_supplied_bytes"] + s2["total_supplied_bytes"]}]
    gold = {
        "schema_version": 1,
        "items": [
            {"finding_id": "rf-01", "family": "rust_fam", "language": "rust", "location": f1["location"], "title": "t1", "gold_label": "contradicted"},
            {"finding_id": "rf-02", "family": "c_fam", "language": "c", "location": f2["location"], "title": "t2", "gold_label": "insufficient"},
        ],
    }
    hsr.write_json(study / "public/findings_dataset.json", ds)
    hsr.write_json(study / "public/batches.json", batches)
    hsr.write_json(study / "gold/adjudication_ledger.json", gold)
    impl = hsr.implementation_files()
    hsr.write_json(study / "implementation-files.json", impl)
    prop = {
        "schema_version": 1,
        "experiment": "test",
        "batch_size": 2,
        "max_lines_per_finding": 320,
        "total_findings": 2,
        "gold_distribution": {"supported": 0, "contradicted": 1, "insufficient": 1},
        "families": {
            "rust_fam": {"repository_sha256": r_sha},
            "c_fam": {"repository_sha256": c_sha},
        },
        "original_review_session_costs": {
            "s1": {"egress": {"requests": 5, "usd": 0.01, "peak_prompt_tokens": 20000}},
        },
        "batches": batches,
        "public_findings_sha256": digest((study / "public/findings_dataset.json").read_bytes()),
        "public_batches_sha256": digest((study / "public/batches.json").read_bytes()),
        "gold_ledger_sha256": digest((study / "gold/adjudication_ledger.json").read_bytes()),
        "implementation_sha256": object_digest(impl),
    }
    hsr.write_json(study / "proposal.json", prop)

    receipt = hsr.rehearse(study)
    assert receipt["rehearsal_verified"] is True
    assert receipt["findings_reviewed"] == 2
    assert receipt["requests_used"] == 1
    assert (study / "rehearsal/egress/requests.jsonl").is_file()
    assert (study / "rehearsal/egress/responses.jsonl").is_file()
    assert (study / "rehearsal/budget.jsonl").is_file()
    ev = hsr.read_json(study / "rehearsal/evaluation.json")
    assert ev["arms"]["host_sliced_batched_review"]["evidence_source"] == "host_supplied_source_slices"
    assert ev["arms"]["host_sliced_batched_review"]["tool_read_audit"] is None


def test_rust_slicer_skips_unrelated_impl_type_and_resolves_common_method_callers(tmp_path: Path):
    repo = tmp_path / "multi_impl_rust"
    _write(
        repo / "src/fs.rs",
        "\n".join([
            "pub struct File { flags: u32 }",
            "pub struct Directory { flags: u32 }",
            "impl File {",
            "    pub fn read(&self) -> u32 { self.status_flags() }",
            "    pub fn status_flags(&self) -> u32 { self.flags }",
            "    pub fn set_status_flags(&mut self, v: u32) { self.flags = v & 0x1; }",
            "}",
            "impl Directory {",
            "    pub fn read(&self) -> u32 { self.status_flags() }",
            "    pub fn status_flags(&self) -> u32 { self.flags }",
            "}",
        ]) + "\n",
    )
    _write(
        repo / "src/ops.rs",
        "\n".join([
            "use super::fs::File;",
            "pub fn do_read(f: &File) -> u32 {",
            "    let r = f;",
            "    r.read()",
            "}",
        ]) + "\n",
    )
    graph = build_repo_symbol_graph(repo)
    finding = {
        "location": "src/fs.rs:4-4",
        "title": "File::read status_flags drift",
        "category": "bug",
        "description": "status_flags changes unpredictably.",
    }
    bundle = hsr.build_finding_source_slices(repo, graph, finding, finding_id="rf-mi")
    syms = [s for sl in bundle["slices"] for s in sl["symbols"]]
    assert any("File::set_status_flags" in s for s in syms)
    assert not any("Directory::" in s for s in syms)
    assert any("do_read" in s for s in syms)

