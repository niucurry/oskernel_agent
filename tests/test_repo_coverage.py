import json

from oskernel_agent.analysis.read_audit import build_read_audit
from oskernel_agent.analysis.repo_coverage import (
    build_repo_symbol_graph,
    measure_repo_read_coverage,
    merge_read_audits,
    plan_coverage_closure,
)
from oskernel_agent.analysis.source_evidence import check_source_quote, check_source_span
from oskernel_agent.engines import evidence_scheduler, llm_batch
from oskernel_agent.engines.evidence_plan import bind_evidence_plan
from oskernel_agent.reports.html_tree import render_tree_html


def _make_audit(repo, read_map: dict[str, tuple[int, int]], *, session="s1"):
    events = []
    for i, (rel, (lo, hi)) in enumerate(read_map.items()):
        lines = (repo / rel).read_text(encoding="utf-8").splitlines()
        body = "\n".join(f"{n}: {lines[n - 1]}" for n in range(lo, min(hi, len(lines)) + 1))
        output = f"<path>{repo / rel}</path>\n<content>\n{body}\n</content>"
        events.append({
            "type": "tool_use",
            "sessionID": session,
            "part": {"type": "tool", "tool": "read", "callID": f"c{i}",
                     "state": {"status": "completed", "input": {}, "output": output}},
        })
    events.append({"type": "step_finish", "sessionID": session, "part": {"reason": "stop"}})
    return build_read_audit("\n".join(json.dumps(e) for e in events), repo,
                            batch_id="cov", run_id=session, returncode=0)[0]


def test_repo_symbol_graph_coverage_and_closure_priority(tmp_path):
    repo = tmp_path / "os_repo"
    (repo / "kernel").mkdir(parents=True)
    (repo / "kernel/entry.c").write_text(
        "extern int helper_lock(int x);\n"
        "int sys_open(int fd) {\n"
        "  if (fd < 0) return -1;\n"
        "  return helper_lock(fd);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "kernel/lock.c").write_text(
        "int helper_lock(int x) {\n"
        "  if (x == 0) return -2;\n"
        "  return x + 1;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "kernel/mm.c").write_text(
        "int kalloc(int n) {\n"
        "  if (n <= 0) return 0;\n"
        "  return n;\n"
        "}\n",
        encoding="utf-8",
    )

    graph = build_repo_symbol_graph(repo)
    assert len(graph["files"]) == 3
    assert len(graph["functions"]) == 3
    entry_id = next(fid for fid in graph["functions"] if fid.endswith(":sys_open"))
    lock_id = next(fid for fid in graph["functions"] if fid.endswith(":helper_lock"))
    assert lock_id in graph["callees"][entry_id]
    assert entry_id in graph["callers"][lock_id]

    # Session 1 reads only entry.c -> 1/3 files, 1/3 functions, 0/1 cross-file callees.
    audit1 = _make_audit(repo, {"kernel/entry.c": (1, 5)}, session="s1")
    cov1 = measure_repo_read_coverage(repo, audit1, graph, parsed={"summary": "见 kernel/entry.c:2-5"})
    assert cov1["touched_impl_files"] == 1 and cov1["total_impl_files"] == 3
    assert cov1["returned_functions"] == 1 and cov1["total_functions"] == 3
    assert cov1["cross_file_closure_targets"] == 1 and cov1["cross_file_closure_returned"] == 0
    assert cov1["cross_file_closure_recall"] == 0.0

    # Closure planner prioritizes cross-file callee (lock.c:helper_lock) BEFORE unread hub (mm.c).
    plan = plan_coverage_closure(repo, audit1, graph, parsed={"summary": "见 kernel/entry.c:2-5"})
    assert [t["priority_tier"] for t in plan["targets"]] == ["cross_file_callee_gap", "uncovered_impl_hubs"]
    assert plan["targets"][0]["path"] == "kernel/lock.c" and plan["targets"][0]["symbol"] == "helper_lock"
    assert plan["targets"][1]["path"] == "kernel/mm.c"

    # Session 2 reads lock.c + mm.c -> merged audit achieves 100% file, function, and cross-file recall!
    audit2 = _make_audit(repo, {"kernel/lock.c": (1, 4), "kernel/mm.c": (1, 4)}, session="s2")
    merged = merge_read_audits(repo, [audit1, audit2])
    cov2 = measure_repo_read_coverage(repo, merged, graph, parsed={"summary": "见 kernel/entry.c:2-5"})
    assert cov2["impl_file_touch_recall"] == 1.0
    assert cov2["function_recall"] == 1.0
    assert cov2["cross_file_closure_recall"] == 1.0


def test_comment_elided_and_subspan_source_quotes_backfill_verbatim(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    src = (
        "int ring_get(int *r) {\n"
        "  if (*r > 0) {\n"
        "    /*\n"
        "     * Multi-line C block comment explaining memory ordering.\n"
        "     */\n"
        "    *r -= 1;\n"
        "    return 1;\n"
        "  }\n"
        "  return -1;\n"
        "}\n"
    )
    (repo / "ring.c").write_text(src, encoding="utf-8")
    audit = _make_audit(repo, {"ring.c": (1, 10)})

    # Omitting the C block comment while keeping exact indentation passes and backfills verbatim source.
    elided_quote = "  if (*r > 0) {\n    *r -= 1;\n    return 1;\n  }"
    checked, err = check_source_quote(repo, audit, {"ref": "ring.c:2-8", "quote": elided_quote})
    assert err is None and checked["quote_match"] == "comment_elided"
    assert "Multi-line C block comment" in checked["quote"]

    # Contiguous subspan (lines 1-3 cited as 1-10) passes and tightens verified ref to 1-3.
    sub_quote = "int ring_get(int *r) {\n  if (*r > 0) {\n    /*"
    checked2, err2 = check_source_quote(repo, audit, {"ref": "ring.c:1-10", "quote": sub_quote})
    assert err2 is None and checked2["quote_match"] == "contiguous_subspan"
    assert checked2["ref"] == "ring.c:1-3"

    # Fabricated code line STILL fails.
    _, err_fake = check_source_quote(repo, audit, {"ref": "ring.c:2-8", "quote": "  if (*r > 0) {\n    *r -= 99;\n    return 1;\n  }"})
    assert err_fake == "unverified_evidence"

    # Indentation tamper STILL fails.
    _, err_ind = check_source_quote(repo, audit, {"ref": "ring.c:2-8", "quote": "if (*r > 0) {\n    *r -= 1;\n    return 1;\n  }"})
    assert err_ind == "unverified_evidence"

    # Host span backfill works for read ranges and rejects unread ranges.
    span_ok, err_span = check_source_span(repo, audit, "ring.c:6-7")
    assert err_span is None and "*r -= 1;" in span_ok["quote"]
    _, err_unread = check_source_span(repo, _make_audit(repo, {"ring.c": (1, 3)}), "ring.c:6-7")
    assert err_unread == "unverified_evidence"


def test_scheduler_executes_coverage_closure_and_renders_repo_recall_in_html(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src/a.c").write_text("extern int b(void);\nint a(void) { return b(); }\n", encoding="utf-8")
    (repo / "src/b.c").write_text("int b(void) { return 42; }\n", encoding="utf-8")

    audit1 = _make_audit(repo, {"src/a.c": (1, 2)}, session="s1")
    audit2 = _make_audit(repo, {"src/b.c": (1, 1)}, session="s2")
    monkeypatch.setenv("AGENT_CLAIM_REVIEW_DIR", str(tmp_path / "reviews"))
    monkeypatch.setenv("AGENT_VALIDATION_BUDGET", "4")

    task = llm_batch.BatchTask("repo-cov", "os-kernel-subsys", "", tmp_path / "out.json", tmp_path, "",
                               repo_path=repo, audit_source_reads=True, read_repair_rounds=2,
                               recall_scope=("src/a.c", "src/b.c"))
    bind_evidence_plan(task, None, scheduled=True)
    task.result_read_audit = audit1

    closure_calls = []

    def fake_verify(t, parsed, timeout, *, scheduled_ranges=None, delta_mode=False):
        closure_calls.append((delta_mode, [r["path"] for r in (scheduled_ranges or [])]))
        t.result_read_audit = audit2
        return dict(parsed, summary="a 调用 b（src/a.c:2，src/b.c:1 返回 42）")

    def fake_review(r, claims, directory, role, timeout, **kwargs):
        return {"session_ids": [role], "reviews": [{"claim_id": c["id"], "verdict": "supported"} for c in claims]}

    monkeypatch.setattr(evidence_scheduler, "verify_source_reads", fake_verify)
    monkeypatch.setattr(evidence_scheduler, "_review_once", fake_review)

    _, review = evidence_scheduler.validate_report(
        task, {"summary": "a 实现入口（src/a.c:2）"}, coverage_scope_files=("src/a.c", "src/b.c"),
    )
    assert closure_calls == [(True, ["src/b.c"])]
    assert review["schedule"]["actions"][0]["action"] == "coverage_closure"
    rc = review["schedule"]["repo_coverage"]
    assert rc["initial"]["function_recall"] == 0.5 and rc["final"]["function_recall"] == 1.0
    assert rc["initial"]["cross_file_closure_recall"] == 0.0 and rc["final"]["cross_file_closure_recall"] == 1.0

    html = render_tree_html({"tree": {"children": [{"name": "核心", "claim_review": review}]}})
    assert "仓库级读取查全" in html and "100.0%" in html


def test_ellipsis_elided_and_boundary_aligned_quotes_preserve_anti_fabrication(tmp_path):
    from oskernel_agent.analysis.description_scope import description_scope
    from oskernel_agent.reports.html_tree import _render_description_scope

    repo = tmp_path / "repo"
    repo.mkdir()
    src = (
        "int\n"
        "list_length(void *p)\n"
        "{\n"
        "  int n = 0;\n"
        "#if DEBUG\n"
        "  log_debug(p);\n"
        "#endif\n"
        "  while (p) {\n"
        "    ++n;\n"
        "  }\n"
        "  return n;\n"
        "}\n"
    )
    (repo / "list.c").write_text(src, encoding="utf-8")
    audit = _make_audit(repo, {"list.c": (1, 12)})

    # Ellipsis eliding #if DEBUG block passes and host backfills verbatim source.
    ellipsis_q = "  int n = 0;\n  ...\n  while (p) {\n    ++n;\n  }"
    ok_e, err_e = check_source_quote(repo, audit, {"ref": "list.c:4-10", "quote": ellipsis_q})
    assert err_e is None and ok_e["quote_match"] == "ellipsis_elided"
    assert "#if DEBUG" in ok_e["quote"]

    # Fabricated code line after ellipsis STILL fails.
    _, err_ef = check_source_quote(repo, audit, {"ref": "list.c:4-10", "quote": "  int n = 0;\n  ...\n  while (p) {\n    n += 2;\n  }"})
    assert err_ef == "unverified_evidence"

    # Tampered indentation after ellipsis STILL fails.
    _, err_ei = check_source_quote(repo, audit, {"ref": "list.c:4-10", "quote": "  int n = 0;\n  ...\nwhile (p) {\n    ++n;\n  }"})
    assert err_ei == "unverified_evidence"

    # ±1 line ref typo on exact verbatim quote aligns cleanly and verifies real range was read.
    exact_1_12 = src.rstrip("\n")
    ok_b, err_b = check_source_quote(repo, audit, {"ref": "list.c:2-11", "quote": exact_1_12})
    assert err_b is None and ok_b["quote_match"] == "boundary_aligned" and ok_b["ref"] == "list.c:1-12"

    # Unread aligned line is STILL rejected.
    _, err_bu = check_source_quote(repo, _make_audit(repo, {"list.c": (2, 11)}), {"ref": "list.c:2-11", "quote": exact_1_12})
    assert err_bu == "unverified_evidence"

    # description_scope with measured repo_coverage renders real host metrics in HTML.
    scope = description_scope(
        [{"path": "list.c"}], [{"path": "list.c"}], [{"file_paths": ["list.c"]}],
        repo_coverage={
            "touched_impl_files": 1, "total_impl_files": 2, "impl_file_touch_recall": 0.5,
            "returned_functions": 3, "total_functions": 4, "function_recall": 0.75,
            "cross_file_closure_returned": 2, "cross_file_closure_targets": 2, "cross_file_closure_recall": 1.0,
        },
    )
    assert isinstance(scope["source_read_coverage"], dict)
    html = _render_description_scope({"tree": {"children": [{"name": "核心", "description_scope": scope}]}})
    assert "主机实测读取查全" in html and "75.0%" in html and "100.0%" in html


def test_closure_chunks_to_200_lines_and_measures_target_symbol_recall(tmp_path):
    from oskernel_agent.analysis.repo_coverage import measure_target_symbol_recall

    repo = tmp_path / "chunk_repo"
    repo.mkdir()
    body = "\n".join(f"  x += {i};" for i in range(250))
    (repo / "big.c").write_text(f"int big_fn(int x) {{\n{body}\n  return x;\n}}\n", encoding="utf-8")
    (repo / "small.c").write_text("int helper(void) { return 1; }\n", encoding="utf-8")
    graph = build_repo_symbol_graph(repo)
    audit0 = _make_audit(repo, {"small.c": (1, 1)}, session="s0")
    plan = plan_coverage_closure(repo, audit0, graph, max_ranges=10, max_lines=600)
    assert plan["targets"]
    assert all((t["end_line"] - t["start_line"] + 1) <= 200 for t in plan["targets"])

    rec0 = measure_target_symbol_recall(repo, audit0, graph, [("small.c", "helper"), ("big.c", "big_fn")])
    assert rec0["returned_targets"] == 1 and rec0["total_targets"] == 2 and rec0["recall"] == 0.5
    audit1 = merge_read_audits(repo, [audit0, _make_audit(repo, {"big.c": (1, 255)}, session="s1")])
    rec1 = measure_target_symbol_recall(repo, audit1, graph, [("small.c", "helper"), ("big.c", "big_fn")])
    assert rec1["returned_targets"] == 2 and rec1["recall"] == 1.0


def test_scheduler_targeted_revision_updates_contradicted_claim(tmp_path, monkeypatch):
    repo = tmp_path / "rev_repo"
    repo.mkdir()
    (repo / "lock.c").write_text("int holdingsleep(void) {\n  return 1;\n}\n", encoding="utf-8")
    audit1 = _make_audit(repo, {"lock.c": (1, 3)}, session="s1")
    monkeypatch.setenv("AGENT_CLAIM_REVIEW_DIR", str(tmp_path / "reviews"))
    monkeypatch.setenv("AGENT_VALIDATION_BUDGET", "6")

    task = llm_batch.BatchTask(
        "rev-test", "os-kernel-subsys", "", tmp_path / "out.json", tmp_path, "",
        repo_path=repo, audit_source_reads=True, read_repair_rounds=1, recall_scope=("lock.c",),
    )
    bind_evidence_plan(task, None, scheduled=True)
    task.result_read_audit = audit1

    review_calls = []

    def fake_review(r, claims, directory, role, timeout, **kwargs):
        review_calls.append(role)
        verdict = "contradicted" if len(review_calls) <= 2 else "supported"
        return {
            "session_ids": [f"{role}-{len(review_calls)}"],
            "reviews": [{"claim_id": c["id"], "verdict": verdict, "reason": "lock.c:2 直接返回 1", "errors": []} for c in claims],
        }

    def fake_rewrite(rewrite_task, timeout=300):
        rewrite_task.result_read_audit = _make_audit(repo, {"lock.c": (1, 3)}, session="s2")
        return {"summary": "lock.c:1-3 的 holdingsleep 直接返回 1，不校验持有者 PID"}

    monkeypatch.setattr(evidence_scheduler, "_review_once", fake_review)
    monkeypatch.setattr(llm_batch, "run_batch_task", fake_rewrite)

    final, review = evidence_scheduler.validate_report(
        task, {"summary": "lock.c:1-3 的 holdingsleep 会校验当前进程 PID"},
        coverage_scope_files=("lock.c",), enable_revision=True,
    )
    assert "直接返回 1" in final["summary"]
    assert review["revision"]["attempted"] is True and review["revision"]["accepted"] is True
    assert any(a["action"] == "revise" for a in review["schedule"]["actions"])
    assert any(a["action"] == "recheck_revised" for a in review["schedule"]["actions"])
    assert review["claims"][0]["status"] == "supported"


def test_closure_prioritizes_impl_callees_and_unread_impl_files_before_header_helpers(tmp_path):
    repo = tmp_path / "hdr_repo"
    (repo / "inc").mkdir(parents=True)
    (repo / "src").mkdir(parents=True)
    (repo / "inc/inline.h").write_text(
        "static inline int hdr_helper(int x) {\n"
        "  if (x > 0) return x;\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src/a.c").write_text(
        "extern int c_callee(int x);\n"
        "int entry(int x) {\n"
        "  return c_callee(hdr_helper(x));\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src/b.c").write_text("int c_callee(int x) { return x + 1; }\n", encoding="utf-8")
    (repo / "src/c.c").write_text("int uncovered_bug(int x) { return x - 1; }\n", encoding="utf-8")

    graph = build_repo_symbol_graph(repo)
    audit = _make_audit(repo, {"src/a.c": (1, 4)}, session="s1")
    plan = plan_coverage_closure(repo, audit, graph, max_ranges=10, max_lines=500)
    paths = [t["path"] for t in plan["targets"]]
    assert paths == ["src/b.c", "src/c.c", "inc/inline.h"]


def test_closure_opens_unread_impl_files_before_touched_utility_callees_and_span_allows_long_functions(tmp_path):
    repo = tmp_path / "blindspot_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src/entry.c").write_text(
        "extern int util_a(int x);\nextern int util_b(int x);\n"
        "int main_fn(int x) { return util_a(x) + util_b(x); }\n",
        encoding="utf-8",
    )
    (repo / "src/util.c").write_text(
        "int util_a(int x) { return x + 1; }\n"
        "int util_b(int x) { return x + 2; }\n",
        encoding="utf-8",
    )
    body = "\n".join(f"  x += {i};" for i in range(60))
    (repo / "src/socket.c").write_text(f"int sock_bind(int x) {{\n{body}\n  return x;\n}}\n", encoding="utf-8")

    graph = build_repo_symbol_graph(repo)
    # entry.c fully read, util.c already touched (util_a read, util_b unread), socket.c 100% unread.
    audit = _make_audit(repo, {"src/entry.c": (1, 3), "src/util.c": (1, 1)}, session="s1")
    plan = plan_coverage_closure(repo, audit, graph, max_ranges=10, max_lines=500)
    paths = [t["path"] for t in plan["targets"]]
    assert paths[0] == "src/socket.c"
    assert "src/util.c" in paths[1:]

    # 63-line genuine function span passes check_source_span when read, while >160 lines is rejected.
    audit_sock = _make_audit(repo, {"src/socket.c": (1, 64)}, session="s2")
    sp, err = check_source_span(repo, audit_sock, "src/socket.c:1-63")
    assert err is None and sp is not None and sp["ref"] == "src/socket.c:1-63"
    _, err_too_long = check_source_span(repo, audit_sock, "src/socket.c:1-165")
    assert err_too_long == "unverified_evidence"


def test_symbol_graph_respects_c_static_linkage_without_dropping_real_cross_file_calls(tmp_path):
    repo = tmp_path / "mem_repo"
    (repo / "mem").mkdir(parents=True)
    (repo / "inc").mkdir(parents=True)
    (repo / "inc/util.h").write_text(
        "static inline int hdr_align(int x) { return x + 1; }\n",
        encoding="utf-8",
    )
    (repo / "mem/heap_2.c").write_text(
        "static void prvHeapInit(void);\n"
        "static void prvHeapInit(void) { return; }\n"
        "void *pvPortMalloc(int n) { prvHeapInit(); return (void *)hdr_align(n); }\n"
        "void vPortFree(void *p) { (void)p; }\n",
        encoding="utf-8",
    )
    (repo / "mem/heap_4.c").write_text(
        "static void prvHeapInit(void) { return; }\n"
        "void *pvPortMalloc(int n) { prvHeapInit(); return (void *)n; }\n"
        "void vPortFree(void *p) { (void)p; }\n",
        encoding="utf-8",
    )
    # Two .c files that share a macro-guarded exported symbol `backend()` while still linking
    # together with a real unambiguous cross-file call `entry -> helper`.
    (repo / "mem/mod_a.c").write_text(
        "#ifdef MODE_A\nint backend(void) { return 1; }\n#endif\n"
        "extern int helper(void);\n"
        "int entry(void) { return helper(); }\n",
        encoding="utf-8",
    )
    (repo / "mem/mod_b.c").write_text(
        "#ifdef MODE_B\nint backend(void) { return 2; }\n#endif\n"
        "int helper(void) { return 42; }\n",
        encoding="utf-8",
    )

    graph = build_repo_symbol_graph(repo)
    assert "pvPortMalloc" in graph["ambiguous_symbols"]
    assert "backend" in graph["ambiguous_symbols"]

    h2_malloc = next(fid for fid in graph["functions"] if fid.startswith("mem/heap_2.c:") and fid.endswith(":pvPortMalloc"))
    h2_init = next(fid for fid in graph["functions"] if fid.startswith("mem/heap_2.c:") and fid.endswith(":prvHeapInit"))
    h4_init = next(fid for fid in graph["functions"] if fid.startswith("mem/heap_4.c:") and fid.endswith(":prvHeapInit"))
    hdr_align = next(fid for fid in graph["functions"] if fid.startswith("inc/util.h:") and fid.endswith(":hdr_align"))
    assert graph["functions"][h2_init]["is_static"] is True
    # heap_2.c:pvPortMalloc links to its own static prvHeapInit and header inline hdr_align,
    # NEVER to heap_4.c:prvHeapInit!
    assert h2_init in graph["callees"][h2_malloc]
    assert hdr_align in graph["callees"][h2_malloc]
    assert h4_init not in graph["callees"][h2_malloc]
    # No spurious cross-file edges between heap_2.c and heap_4.c.
    for fid, fn in graph["functions"].items():
        if fn["path"] == "mem/heap_2.c":
            assert all(graph["functions"][c]["path"] != "mem/heap_4.c" for c in graph["callees"][fid])

    # Unambiguous cross-file call entry -> helper MUST be preserved despite shared #ifdef backend()!
    entry_id = next(fid for fid in graph["functions"] if fid.startswith("mem/mod_a.c:") and fid.endswith(":entry"))
    helper_id = next(fid for fid in graph["functions"] if fid.startswith("mem/mod_b.c:") and fid.endswith(":helper"))
    assert helper_id in graph["callees"][entry_id]


def test_rust_symbol_graph_visibility_impl_reexports_and_no_false_edge_explosion(tmp_path):
    from oskernel_agent.analysis.repo_coverage import measure_target_symbol_recall

    repo = tmp_path / "rust_os"
    (repo / "src").mkdir(parents=True)
    (repo / "kernel/src/mm").mkdir(parents=True)
    (repo / "kernel/src/task").mkdir(parents=True)
    (repo / "kernel/src/file").mkdir(parents=True)

    (repo / "Cargo.toml").write_text('[package]\nname = "my-os"\nversion = "0.1.0"\n', encoding="utf-8")
    (repo / "kernel/Cargo.toml").write_text('[package]\nname = "starry-kernel"\nversion = "0.1.0"\n', encoding="utf-8")

    # Root binary crate calls into workspace kernel crate by package ident `starry_kernel`.
    (repo / "src/main.rs").write_text(
        "use starry_kernel::mm::alloc_frame;\n"
        "fn main() {\n"
        "    let _ = alloc_frame();\n"
        "    starry_kernel::task::boot_init();\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "kernel/src/lib.rs").write_text("pub mod mm;\npub mod task;\npub mod file;\n", encoding="utf-8")

    # mm/mod.rs re-exports alloc_frame from mm/frame.rs and defines private parent helper.
    (repo / "kernel/src/mm/mod.rs").write_text(
        "mod frame;\n"
        "pub use frame::alloc_frame;\n"
        "fn parent_priv_helper() -> usize { 1 }\n",
        encoding="utf-8",
    )
    (repo / "kernel/src/mm/frame.rs").write_text(
        "pub struct AddrSpace;\n"
        "impl AddrSpace {\n"
        "    pub fn new() -> Self { Self }\n"
        "    pub fn read(&self) -> usize { 7 }\n"
        "    pub fn populate_cow_page(&self) -> usize { self.read() }\n"
        "}\n"
        "impl Drop for AddrSpace {\n"
        "    fn drop(&mut self) {}\n"
        "}\n"
        "pub fn alloc_frame() -> usize { super::parent_priv_helper() }\n"
        "fn sibling_secret() -> usize { 99 }\n",
        encoding="utf-8",
    )

    # task/mod.rs calls cross-file re-exported fn, typed method, Type::new, self.method across files,
    # plus external std `drop(guard)` / `Arc::new(1)` / untyped `other.write()` that MUST NOT false-link!
    (repo / "kernel/src/task/mod.rs").write_text(
        "mod ops;\n"
        "use crate::mm::frame::AddrSpace;\n"
        "pub struct Task;\n"
        "impl Task {\n"
        "    pub fn new() -> Self { Self }\n"
        "    pub fn run(&self, space: &mut AddrSpace) {\n"
        "        let _ = space.read();\n"
        "        let _ = unknown_obj.populate_cow_page();\n"
        "        let _ = unknown_obj.write();\n"
        "        let _ = Arc::new(1);\n"
        "        drop(space);\n"
        "        self.cleanup_cross_file();\n"
        "    }\n"
        "}\n"
        "pub fn boot_init() {\n"
        "    let t = Task::new();\n"
        "    let mut s = AddrSpace::new();\n"
        "    t.run(&mut s);\n"
        "    sibling_secret();\n"
        "}\n",
        encoding="utf-8",
    )
    # Second file implementing methods on `Task` (`self.cleanup_cross_file()`).
    (repo / "kernel/src/task/ops.rs").write_text(
        "use super::Task;\n"
        "impl Task {\n"
        "    pub(super) fn cleanup_cross_file(&self) {}\n"
        "}\n",
        encoding="utf-8",
    )
    # Unrelated file defining `Drop::drop`, `File::write`, `Pipe::new` and a private `sibling_secret`.
    (repo / "kernel/src/file/pipe.rs").write_text(
        "pub struct Pipe;\n"
        "impl Pipe {\n"
        "    pub fn new() -> Self { Self }\n"
        "    pub fn write(&self) -> usize { 0 }\n"
        "}\n"
        "impl Drop for Pipe {\n"
        "    fn drop(&mut self) {}\n"
        "}\n"
        "fn sibling_secret() -> usize { 0 }\n",
        encoding="utf-8",
    )

    graph = build_repo_symbol_graph(repo)
    fids = {
        (fn["path"], fn["qualified_symbol"]): fid
        for fid, fn in graph["functions"].items()
    }

    main_id = fids[("src/main.rs", "main")]
    alloc_id = fids[("kernel/src/mm/frame.rs", "alloc_frame")]
    boot_id = fids[("kernel/src/task/mod.rs", "boot_init")]
    parent_priv = fids[("kernel/src/mm/mod.rs", "parent_priv_helper")]
    frame_secret = fids[("kernel/src/mm/frame.rs", "sibling_secret")]
    pipe_secret = fids[("kernel/src/file/pipe.rs", "sibling_secret")]
    aspace_new = fids[("kernel/src/mm/frame.rs", "AddrSpace::new")]
    aspace_read = fids[("kernel/src/mm/frame.rs", "AddrSpace::read")]
    aspace_cow = fids[("kernel/src/mm/frame.rs", "AddrSpace::populate_cow_page")]
    aspace_drop = fids[("kernel/src/mm/frame.rs", "AddrSpace::drop")]
    task_new = fids[("kernel/src/task/mod.rs", "Task::new")]
    task_run = fids[("kernel/src/task/mod.rs", "Task::run")]
    task_cleanup = fids[("kernel/src/task/ops.rs", "Task::cleanup_cross_file")]
    pipe_new = fids[("kernel/src/file/pipe.rs", "Pipe::new")]
    pipe_write = fids[("kernel/src/file/pipe.rs", "Pipe::write")]
    pipe_drop = fids[("kernel/src/file/pipe.rs", "Pipe::drop")]

    # 1. Cross-crate calls via Cargo.toml + pub use re-export resolve accurately.
    assert alloc_id in graph["callees"][main_id]
    assert boot_id in graph["callees"][main_id]

    # 2. Child module -> parent private helper via `super::` is allowed,
    #    while unrelated sibling private `sibling_secret()` MUST NOT leak!
    assert parent_priv in graph["callees"][alloc_id]
    assert frame_secret not in graph["callees"][boot_id]
    assert pipe_secret not in graph["callees"][boot_id]

    # 3. `Task::new()` / `AddrSpace::new()` resolve ONLY to their own types; `Arc::new()` links to NOTHING!
    assert task_new in graph["callees"][boot_id]
    assert aspace_new in graph["callees"][boot_id]
    assert pipe_new not in graph["callees"][boot_id]
    assert pipe_new not in graph["callees"][task_run]

    # 4. Typed receiver `space.read()` -> `AddrSpace::read`, unique domain method `populate_cow_page` -> `AddrSpace::populate_cow_page`,
    #    cross-file `self.cleanup_cross_file()` -> `task/ops.rs:Task::cleanup_cross_file`!
    assert aspace_read in graph["callees"][task_run]
    assert aspace_cow in graph["callees"][task_run]
    assert task_cleanup in graph["callees"][task_run]

    # 5. NO false edges from `drop(space)` or untyped `unknown_obj.write()`!
    assert aspace_drop not in graph["callees"][task_run]
    assert pipe_drop not in graph["callees"][task_run]
    assert pipe_write not in graph["callees"][task_run]

    # 6. `measure_target_symbol_recall` resolves Rust `Type::method` qualified names cleanly.
    audit = _make_audit(repo, {"kernel/src/task/mod.rs": (1, 25)}, session="r1")
    rec = measure_target_symbol_recall(
        repo, audit, graph,
        [("kernel/src/task/mod.rs", "Task::run"), ("kernel/src/file/pipe.rs", "Pipe::new")],
    )
    assert rec["unresolved_targets"] == []
    assert rec["returned_targets"] == 1 and rec["total_targets"] == 2

    # 7. Coverage closure plans real cross-file Rust callees (`AddrSpace::*`, `Task::cleanup_cross_file`) first.
    plan = plan_coverage_closure(repo, audit, graph, max_ranges=10, max_lines=400)
    top_symbols = [t["symbol"] for t in plan["targets"] if t["priority_tier"] == "cross_file_callee_gap"]
    assert "AddrSpace::read" in top_symbols
    assert "Task::cleanup_cross_file" in top_symbols
    assert "Pipe::drop" not in top_symbols


def test_source_evidence_handles_rust_lifetimes_and_nested_comments(tmp_path):
    repo = tmp_path / "rs_quote"
    repo.mkdir()
    src = (
        "pub fn parse<'a>(buf: &'a str) -> &'a str { // lifetime + inline comment\n"
        "    /* outer /* nested Rust block comment */\n"
        "       still comment */\n"
        "    buf\n"
        "}\n"
    )
    (repo / "lib.rs").write_text(src, encoding="utf-8")
    audit = _make_audit(repo, {"lib.rs": (1, 5)})
    elided = "pub fn parse<'a>(buf: &'a str) -> &'a str {\n    buf\n}"
    ok, err = check_source_quote(repo, audit, {"ref": "lib.rs:1-5", "quote": elided})
    assert err is None and ok["quote_match"] == "comment_elided"
    assert "nested Rust block comment" in ok["quote"]
    _, err_bad = check_source_quote(repo, audit, {"ref": "lib.rs:1-5", "quote": "pub fn parse<'a>(buf: &'a str) -> &'a str {\n    \"fake\"\n}"})
    assert err_bad == "unverified_evidence"


def test_full_graph_cross_file_recall_uses_fixed_denominator_unlike_conditional_closure(tmp_path):
    """Unexplored callers shrink conditional closure denominator, but NEVER shrink fixed full-graph recall."""
    repo = tmp_path / "fixed_denom"
    repo.mkdir()
    (repo / "a.c").write_text("int helper_a(void) { return 1; }\nint caller_a(void) { return helper_b(); }\n", encoding="utf-8")
    (repo / "b.c").write_text("int helper_b(void) { return 2; }\n", encoding="utf-8")
    (repo / "c.c").write_text("int caller_c(void) { return helper_d(); }\n", encoding="utf-8")
    (repo / "d.c").write_text("int helper_d(void) { return 4; }\n", encoding="utf-8")

    graph = build_repo_symbol_graph(repo)
    # Read only a.c + b.c (completely leaving c.c/d.c unexplored).
    audit_half = _make_audit(repo, {"a.c": (1, 2), "b.c": (1, 1)})
    cov_half = measure_repo_read_coverage(repo, audit_half, graph)
    # Conditional closure only sees helper_b (1/1 = 100%); fixed full-graph sees BOTH helper_b & helper_d (1/2 = 50%)!
    assert cov_half["cross_file_closure_targets"] == 1
    assert cov_half["cross_file_closure_returned"] == 1
    assert cov_half["cross_file_closure_recall"] == 1.0
    assert cov_half["full_graph_cross_file_targets"] == 2
    assert cov_half["full_graph_cross_file_returned"] == 1
    assert cov_half["full_graph_cross_file_recall"] == 0.5
    assert cov_half["cross_file_edge_coread_targets"] == 2
    assert cov_half["cross_file_edge_coread_returned"] == 1
    assert cov_half["cross_file_edge_coread_recall"] == 0.5


def test_cross_file_edge_coread_distinguishes_callee_only_read_from_caller_callee_pair(tmp_path):
    """Reading only callee b.c gives 100% callee node recall, while edge co-read stays 0% until caller a.c is read."""
    repo = tmp_path / "edge_coread"
    repo.mkdir()
    (repo / "a.c").write_text("extern int b(void);\nint a(void) { return b(); }\n", encoding="utf-8")
    (repo / "b.c").write_text("int b(void) { return 42; }\n", encoding="utf-8")
    graph = build_repo_symbol_graph(repo)

    audit_callee_only = _make_audit(repo, {"b.c": (1, 1)})
    cov_callee = measure_repo_read_coverage(repo, audit_callee_only, graph)
    assert cov_callee["full_graph_cross_file_recall"] == 1.0
    assert cov_callee["cross_file_edge_coread_targets"] == 1
    assert cov_callee["cross_file_edge_coread_returned"] == 0
    assert cov_callee["cross_file_edge_coread_recall"] == 0.0

    audit_both = _make_audit(repo, {"a.c": (1, 2), "b.c": (1, 1)})
    cov_both = measure_repo_read_coverage(repo, audit_both, graph)
    assert cov_both["cross_file_edge_coread_returned"] == 1
    assert cov_both["cross_file_edge_coread_recall"] == 1.0


def test_partial_long_function_advances_to_unread_chunks_and_max_files_marks_truncation(tmp_path):
    """Partially read 455-line function (lines 1-200 read) MUST schedule 201-400 under max_ranges=1, never 1-200 again."""
    repo = tmp_path / "long_fn_repo"
    repo.mkdir()
    body = "\n".join(f"  acc += {i};" for i in range(450))
    (repo / "long.c").write_text(f"int long_fn(int acc) {{\n{body}\n  return acc;\n}}\n", encoding="utf-8")
    for idx in range(5):
        (repo / f"extra_{idx}.c").write_text(f"int f_{idx}(void) {{ return {idx}; }}\n", encoding="utf-8")

    # Truncation metadata when max_files < discovered_files.
    g_trunc = build_repo_symbol_graph(repo, max_files=3)
    assert g_trunc["discovered_files"] == 6
    assert g_trunc["scanned_files"] == 3
    assert g_trunc["omitted_files"] == 3
    assert g_trunc["truncated"] is True

    graph = build_repo_symbol_graph(repo)
    assert graph["truncated"] is False and graph["omitted_files"] == 0 and graph["scanned_files"] == 6

    # Read extra_0..4 completely, and read ONLY lines 1-200 of long.c (453 lines total).
    read_map = {f"extra_{idx}.c": (1, 1) for idx in range(5)}
    read_map["long.c"] = (1, 200)
    audit1 = _make_audit(repo, read_map, session="s1")

    plan1 = plan_coverage_closure(repo, audit1, graph, max_ranges=1, max_lines=200)
    assert len(plan1["targets"]) == 1
    assert plan1["targets"][0]["path"] == "long.c"
    assert (plan1["targets"][0]["start_line"], plan1["targets"][0]["end_line"]) == (201, 400)

    # Next round after reading 201-400 advances to final tail 401-453!
    audit2 = merge_read_audits(repo, [audit1, _make_audit(repo, {"long.c": (201, 400)}, session="s2")])
    plan2 = plan_coverage_closure(repo, audit2, graph, max_ranges=1, max_lines=200)
    assert len(plan2["targets"]) == 1
    assert (plan2["targets"][0]["start_line"], plan2["targets"][0]["end_line"]) == (401, 453)

    # Even the first requested chunk must obey a budget smaller than one chunk.
    for policy in ("evidence_state", "graph_hubs_only", "sequential_chunks", "random_unread"):
        small = plan_coverage_closure(repo, audit1, graph, max_ranges=2, max_lines=17, planner_policy=policy)
        assert small["planned_lines"] == 17
        assert sum(t["end_line"] - t["start_line"] + 1 for t in small["targets"]) == 17


def test_four_planner_policies_differ_on_priority_while_obeying_chunk_and_budget_bounds(tmp_path):
    repo = tmp_path / "ablation_repo"
    repo.mkdir()
    (repo / "a_unused.c").write_text("int unused_alpha(void) { return 1; }\n", encoding="utf-8")
    (repo / "m_entry.c").write_text(
        "extern int target_callee(void);\nint entry_fn(void) { return target_callee(); }\n",
        encoding="utf-8",
    )
    (repo / "y_hub.c").write_text(
        "int shared_hub(void) { return 7; }\n"
        "int c1(void) { return shared_hub(); }\n"
        "int c2(void) { return shared_hub(); }\n"
        "int c3(void) { return shared_hub(); }\n",
        encoding="utf-8",
    )
    (repo / "z_callee.c").write_text("int target_callee(void) { return 9; }\n", encoding="utf-8")

    graph = build_repo_symbol_graph(repo)
    # Initial pass read m_entry.c (which calls z_callee.c:target_callee).
    audit = _make_audit(repo, {"m_entry.c": (1, 2)}, session="init")
    draft = {"summary": "入口位于 m_entry.c:1-2"}

    p_ev = plan_coverage_closure(repo, audit, graph, parsed=draft, max_ranges=1, max_lines=200, planner_policy="evidence_state")
    p_gh = plan_coverage_closure(repo, audit, graph, parsed=draft, max_ranges=1, max_lines=200, planner_policy="graph_hubs_only")
    p_sq = plan_coverage_closure(repo, audit, graph, parsed=draft, max_ranges=1, max_lines=200, planner_policy="sequential_chunks")
    p_rn = plan_coverage_closure(repo, audit, graph, parsed=draft, max_ranges=2, max_lines=200, planner_policy="random_unread", seed=42)

    # evidence_state prioritizes explored caller's cross-file callee (`z_callee.c`) first!
    assert p_ev["targets"][0]["path"] == "z_callee.c"
    # graph_hubs_only ignores explored anchor and picks global high-indegree hub (`y_hub.c:shared_hub`) first!
    assert p_gh["targets"][0]["path"] == "y_hub.c" and p_gh["targets"][0]["symbol"] == "shared_hub"
    # sequential_chunks picks lexicographically first unread impl file (`a_unused.c`) first!
    assert p_sq["targets"][0]["path"] == "a_unused.c"
    # random_unread is deterministic for fixed seed and never re-schedules already-read m_entry.c!
    p_rn2 = plan_coverage_closure(repo, audit, graph, parsed=draft, max_ranges=2, max_lines=200, planner_policy="random_unread", seed=42)
    assert p_rn["targets"] == p_rn2["targets"]
    assert all(t["path"] != "m_entry.c" for t in p_rn["targets"])


def test_evidence_state_coalesced_eliminates_swiss_cheese_clusters_files_and_obeys_bounds(tmp_path):
    repo = tmp_path / "coalesce_repo"
    (repo / "lib").mkdir(parents=True)
    (repo / "net").mkdir(parents=True)

    # Entry file already read; calls three functions inside a 220-line lib/list.c plus two tiny getters in lib/big.c.
    (repo / "entry.c").write_text(
        "extern void list_init(void);\nextern void list_add(void);\nextern void list_remove(void);\n"
        "extern int get_a(void);\nextern int get_b(void);\n"
        "int main_entry(void) { list_init(); list_add(); list_remove(); return get_a() + get_b(); }\n",
        encoding="utf-8",
    )
    list_lines = ["// header comment"] * 50
    list_lines += ["void list_init(void) {", "  int x = 1;", "  (void)x;", "}"]
    list_lines += ["// spacer"] * 25
    list_lines += ["void list_add(void) {", "  int y = 2;", "  (void)y;", "}"]
    list_lines += ["// spacer"] * 40
    list_lines += ["void list_remove(void) {", "  int z = 3;", "  (void)z;", "}"]
    list_lines += ["// tail"] * (220 - len(list_lines))
    (repo / "lib/list.c").write_text("\n".join(list_lines) + "\n", encoding="utf-8")

    # 500-line file with two tiny 3-line getters separated by 15 lines.
    big_lines = ["// pad"] * 249
    big_lines += ["int get_a(void) {", "  return 1;", "}"]
    big_lines += ["// mid"] * 15
    big_lines += ["int get_b(void) {", "  return 2;", "}"]
    big_lines += ["// tail"] * (500 - len(big_lines))
    (repo / "lib/big.c").write_text("\n".join(big_lines) + "\n", encoding="utf-8")

    # Additional unread sibling in lib/ and unrelated files in net/.
    (repo / "lib/ring.c").write_text("int ring_put(int v) {\n  if (v > 0) return v;\n  return 0;\n}\n", encoding="utf-8")
    for idx in range(3):
        (repo / f"net/sock_{idx}.c").write_text(f"int sock_fn_{idx}(void) {{ return {idx}; }}\n", encoding="utf-8")

    graph = build_repo_symbol_graph(repo)
    audit = _make_audit(repo, {"entry.c": (1, 6)}, session="init")

    # Compare legacy evidence_state (fragments lib/list.c) vs evidence_state_coalesced (contiguous chunks, <=3 files).
    legacy = plan_coverage_closure(repo, audit, graph, max_ranges=22, max_lines=2000, planner_policy="evidence_state")
    legacy_list_ranges = [t for t in legacy["targets"] if t["path"] == "lib/list.c"]
    assert len(legacy_list_ranges) >= 5  # legacy Swiss-cheese fragmentation

    coal = plan_coverage_closure(
        repo, audit, graph,
        max_ranges=12, max_lines=1600,
        planner_policy="evidence_state_coalesced",
        max_files_per_batch=3,
    )
    coal_files = list(dict.fromkeys(t["path"] for t in coal["targets"]))
    assert len(coal_files) == 3
    assert set(coal_files) == {"lib/list.c", "lib/big.c", "lib/ring.c"}  # call targets + same-dir sibling clustered!

    # lib/list.c (220 lines) MUST be exactly 2 contiguous chunks (1-200, 201-220), zero 1-line slivers!
    coal_list = [(t["start_line"], t["end_line"]) for t in coal["targets"] if t["path"] == "lib/list.c"]
    assert coal_list == [(1, 200), (201, 220)]

    # lib/big.c tiny getters (250-252 and 268-270) MUST be coalesced & expanded into a substantial <=200-line window!
    coal_big = [(t["start_line"], t["end_line"]) for t in coal["targets"] if t["path"] == "lib/big.c"]
    assert len(coal_big) == 1
    lo_b, hi_b = coal_big[0]
    assert lo_b <= 250 and hi_b >= 270
    assert 100 <= (hi_b - lo_b + 1) <= 200

    # Strict small-line budget enforcement.
    tiny = plan_coverage_closure(
        repo, audit, graph, max_ranges=2, max_lines=17,
        planner_policy="evidence_state_coalesced", max_files_per_batch=3,
    )
    assert tiny["planned_lines"] == 17
    assert sum(t["end_line"] - t["start_line"] + 1 for t in tiny["targets"]) == 17


def test_evidence_state_coalesced_keeps_search_only_files_as_blind_spots_without_rereading_read_regions(tmp_path):
    repo = tmp_path / "search_touch_repo"
    (repo / "sub").mkdir(parents=True)
    (repo / "entry.c").write_text(
        "extern int target_a_fn(void);\nint entry(void) { return target_a_fn(); }\n",
        encoding="utf-8",
    )
    # 210-line file hit ONLY by 2 search_code lines (140 and 209).
    ta_lines = [f"// ta line {i}" for i in range(1, 211)]
    ta_lines[139] = "int target_a_fn(void) { return 7; }"
    ta_lines[208] = "int target_a_tail(void) { return 9; }"
    (repo / "sub/target_a.c").write_text("\n".join(ta_lines) + "\n", encoding="utf-8")

    # 120-line file hit ONLY by 1 search_code line (50).
    tb_lines = [f"// tb line {i}" for i in range(1, 121)]
    tb_lines[49] = "int target_b_fn(void) { return 11; }"
    (repo / "sub/target_b.c").write_text("\n".join(tb_lines) + "\n", encoding="utf-8")

    # 250-line file substantively read on lines 1..200 via read_file.
    part_lines = ["int part_head(void) {"] + [f"  int v{i} = {i};" for i in range(1, 198)] + ["  return 0;", "}"]
    part_lines += ["int part_tail(void) {"] + [f"  int w{i} = {i};" for i in range(1, 48)] + ["  return 1;", "}"]
    (repo / "sub/partial.c").write_text("\n".join(part_lines) + "\n", encoding="utf-8")

    # 10-line file fully read via read_file (must NEVER be re-scheduled).
    (repo / "sub/done.c").write_text("\n".join(f"// d{i}" for i in range(1, 11)) + "\n", encoding="utf-8")

    graph = build_repo_symbol_graph(repo)

    def _read_out(rel: str, lo: int, hi: int) -> str:
        lines = (repo / rel).read_text(encoding="utf-8").splitlines()
        return f"## {rel}  行 {lo}-{hi}（共 {len(lines)} 行）\n\n" + "\n".join(
            f"{n:4d} | {lines[n - 1]}" for n in range(lo, hi + 1)
        )

    events = [
        {"type": "tool_use", "sessionID": "s1", "part": {
            "type": "tool", "tool": "os-kernel-tools_read_file", "callID": "r1",
            "state": {"status": "completed", "input": {"path": "entry.c"}, "output": _read_out("entry.c", 1, 2)},
        }},
        {"type": "tool_use", "sessionID": "s1", "part": {
            "type": "tool", "tool": "os-kernel-tools_read_file", "callID": "r2",
            "state": {"status": "completed", "input": {"path": "sub/partial.c"}, "output": _read_out("sub/partial.c", 1, 200)},
        }},
        {"type": "tool_use", "sessionID": "s1", "part": {
            "type": "tool", "tool": "os-kernel-tools_read_file", "callID": "r3",
            "state": {"status": "completed", "input": {"path": "sub/done.c"}, "output": _read_out("sub/done.c", 1, 10)},
        }},
        {"type": "tool_use", "sessionID": "s1", "part": {
            "type": "tool", "tool": "os-kernel-tools_search_code", "callID": "sc1",
            "state": {"status": "completed", "input": {"pattern": "target_"}, "output": (
                "sub/target_a.c:140 | int target_a_fn(void) { return 7; }\n"
                "sub/target_a.c:209 | int target_a_tail(void) { return 9; }\n"
                "sub/target_b.c:50 | int target_b_fn(void) { return 11; }\n"
            )},
        }},
        {"type": "step_finish", "sessionID": "s1", "part": {"reason": "stop"}},
    ]
    raw_audit = build_read_audit(
        "\n".join(json.dumps(e, ensure_ascii=False) for e in events),
        repo, batch_id="b1", run_id="s1", returncode=0,
    )[0]
    merged = merge_read_audits(repo, [raw_audit])

    # 1. Real search receipts and historical touch coverage MUST remain intact!
    cov = measure_repo_read_coverage(repo, merged, graph)
    assert cov["touched_impl_files"] == 5 and cov["impl_file_touch_recall"] == 1.0
    mfiles = {f["path"]: f for f in merged["files"]}
    assert mfiles["sub/target_a.c"]["returned_ranges"] == [[140, 140], [209, 209]]
    assert mfiles["sub/target_a.c"]["direct_read_ranges"] == []
    assert mfiles["sub/partial.c"]["direct_read_ranges"] == [[1, 200]]

    # 2. Planner keeps search-only files at blind-spot priority, emits clean contiguous chunks (no 1-line 210-210 sliver),
    #    NEVER re-reads partial.c:1-200 or done.c, and obeys max_files_per_batch!
    plan = plan_coverage_closure(
        repo, merged, graph,
        max_ranges=10, max_lines=1000,
        planner_policy="evidence_state_coalesced",
        max_files_per_batch=3,
    )
    assert plan["search_only_or_sparse_files"] == ["sub/target_a.c", "sub/target_b.c"]
    assert plan["substantive_impl_touch_recall"] == round(3 / 5, 4)
    assert plan["selected_files"][:2] == ["sub/target_a.c", "sub/target_b.c"]
    assert "sub/done.c" not in plan["selected_files"]
    ta_ranges = [(t["start_line"], t["end_line"]) for t in plan["targets"] if t["path"] == "sub/target_a.c"]
    assert ta_ranges == [(1, 200), (201, 210)]
    tb_ranges = [(t["start_line"], t["end_line"]) for t in plan["targets"] if t["path"] == "sub/target_b.c"]
    assert tb_ranges == [(1, 120)]
    part_ranges = [(t["start_line"], t["end_line"]) for t in plan["targets"] if t["path"] == "sub/partial.c"]
    assert part_ranges == [(201, 250)]

    # 3. Fallback WITHOUT tool-call provenance (legacy merged audit lacking calls/direct_read_ranges)
    #    STILL treats sparse 1-2 line hits as unexplored while preserving substantive 1..200 reads!
    legacy_audit = {
        "stream_status": "complete",
        "files": [{k: v for k, v in f.items() if k != "direct_read_ranges"} for f in merged["files"]],
    }
    plan_legacy = plan_coverage_closure(
        repo, legacy_audit, graph,
        max_ranges=10, max_lines=1000,
        planner_policy="evidence_state_coalesced",
        max_files_per_batch=3,
    )
    assert plan_legacy["search_only_or_sparse_files"] == ["sub/target_a.c", "sub/target_b.c"]
    assert [(t["start_line"], t["end_line"]) for t in plan_legacy["targets"] if t["path"] == "sub/target_a.c"] == [(1, 200), (201, 210)]
    assert [(t["start_line"], t["end_line"]) for t in plan_legacy["targets"] if t["path"] == "sub/partial.c"] == [(201, 250)]
