"""Unit tests for the hardened v5.1 4-family repository-level audit benchmark harness."""
from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

import pytest

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))

from benchmark_catalog import BENCHMARK_ITEMS, FAMILIES, OPEN_DISCOVERY_TARGETS
from oskernel_agent.analysis.read_audit import build_read_audit
import study_repo_recall as srr
from study_repo_recall import (
    LIMITS,
    METHODS,
    _compact_draft,
    _merge_findings,
    _prepare_worker_impl,
    aggregate_metrics,
    build_author_prompt,
    compute_known_usd,
    evaluate_open_discovery,
    extract_actual_touched_impl_files,
    render_claim_first_html,
    validate_report_shape,
    validate_review_shape,
    verify_claim_spans,
    verify_frozen_study,
)


def _audit(repo: Path, read_map: dict[str, tuple[int, int]]):
    events = []
    for i, (rel, (lo, hi)) in enumerate(read_map.items()):
        lines = (repo / rel).read_text(encoding="utf-8").splitlines()
        body = "\n".join(f"{n}: {lines[n - 1]}" for n in range(lo, min(hi, len(lines)) + 1))
        events.append({
            "type": "tool_use", "sessionID": "s1",
            "part": {"type": "tool", "tool": "read", "callID": f"c{i}",
                     "state": {"status": "completed", "input": {}, "output": f"<path>{repo / rel}</path>\n<content>\n{body}\n</content>"}},
        })
    events.append({"type": "step_finish", "sessionID": "s1", "part": {"reason": "stop"}})
    return build_read_audit("\n".join(json.dumps(e) for e in events), repo, batch_id="b", run_id="s1", returncode=0)[0]


def test_benchmark_catalog_is_balanced_position_unbiased_and_strictly_file_disjoint():
    assert len(FAMILIES) == 5
    assert "mossos_rust" in FAMILIES
    assert FAMILIES["mossos_rust"]["language"] == "rust"
    total_true = total_false = total_open = 0
    seen_ids = set()
    for fid in FAMILIES:
        items = BENCHMARK_ITEMS[fid]
        opens = OPEN_DISCOVERY_TARGETS[fid]
        assert len(items) == 6
        assert len(opens) == 4
        t_cnt = sum(1 for it in items if it["gold_label"] is True)
        f_cnt = sum(1 for it in items if it["gold_label"] is False)
        if fid == "sc7_oscomp":
            # SC7 claim-03 (`sc7-slab-free-page-asymmetry`) was corrected to False without altering other items.
            assert t_cnt == 2 and f_cnt == 4
        else:
            assert t_cnt == 3 and f_cnt == 3
        total_true += t_cnt
        total_false += f_cnt
        total_open += len(opens)
        # Strict file disjointness between BENCHMARK_ITEMS gold_evidence and OPEN_DISCOVERY_TARGETS!
        claim_files = {ev[0] for it in items for ev in it["gold_evidence"]}
        open_files = {ot["path"] for ot in opens}
        assert claim_files.isdisjoint(open_files), f"{fid} file overlap: {claim_files & open_files}"
        # Open discovery target symbols and paths never appear in claim statements.
        claim_text = "\n".join(it["statement"] for it in items)
        for ot in opens:
            bare_sym = ot["symbol"].split("::")[-1]
            assert ot["symbol"] not in claim_text
            assert bare_sym not in claim_text or bare_sym in {"read", "write", "poll", "new"}
            assert ot["path"] not in claim_text
            assert Path(ot["path"]).name not in claim_text
            assert ot.get("keyword_groups") and len(ot["keyword_groups"]) >= 2
        for it in items:
            assert it["id"] not in seen_ids
            seen_ids.add(it["id"])
            assert it["gold_evidence"]
            assert it["gold_rationale"]
            for ev in it["gold_evidence"]:
                assert ev[0] not in it["statement"]
                assert Path(ev[0]).name not in it["statement"]
                assert ev[1] not in it["statement"]
    # Verify SC7 slab claim keeps original statement while correcting gold label and cross-file evidence.
    sc7_slab = next(it for it in BENCHMARK_ITEMS["sc7_oscomp"] if it["id"] == "sc7-slab-free-page-asymmetry")
    assert sc7_slab["gold_label"] is False
    assert "固定仅释放 1 页" in sc7_slab["statement"]
    assert ("kernel/pmem.c", "pmem_free_pages") in sc7_slab["gold_evidence"]
    assert total_true == 14 and total_false == 16 and total_open == 20
    # After correcting SC7 slot 2 from True to False, slot 2 is 1T/3F across C families (1T/4F across 5);
    # all other 5 slots remain exact 2T/2F across C families and 2T/3F or 3T/2F across all 5 families.
    c_families = [fid for fid, spec in FAMILIES.items() if spec.get("language") == "c"]
    assert len(c_families) == 4
    c_slot_counts = [
        sum(1 for fid in c_families if BENCHMARK_ITEMS[fid][pos]["gold_label"] is True)
        for pos in range(6)
    ]
    assert c_slot_counts == [2, 2, 1, 2, 2, 2], f"Unexpected C-family positional distribution: {c_slot_counts}"
    slot_counts = [
        sum(1 for fid in FAMILIES if BENCHMARK_ITEMS[fid][pos]["gold_label"] is True)
        for pos in range(6)
    ]
    assert slot_counts == [3, 2, 1, 3, 2, 3], f"Unexpected 5-family positional distribution: {slot_counts}"


def test_worker_impl_tree_excludes_benchmark_catalog_and_tests(tmp_path):
    impl_dir = tmp_path / "implementation"
    observer = _prepare_worker_impl(impl_dir)
    assert observer.is_file()
    copied = [p.name for p in impl_dir.rglob("*.py")]
    assert "study_repo_recall.py" in copied
    assert "gateway.py" in copied
    assert "observed_opencode.py" in copied
    assert "benchmark_catalog.py" not in copied
    assert not any(name.startswith("test_") for name in copied)


def test_author_prompt_contains_zero_open_target_spoilers(tmp_path):
    prompt_c = build_author_prompt(
        tmp_path, {"name": "TestOS", "domain_note": "kernel", "language": "c"}, [], ["a.c"], tmp_path / "out.json",
    )
    prompt_rs = build_author_prompt(
        tmp_path, {"name": "MossOS", "domain_note": "rust kernel", "language": "rust"}, [], ["kernel/src/task/mod.rs"], tmp_path / "out.json",
    )
    assert "`.c`" in prompt_c and "`.rs`" not in prompt_c
    assert "`.rs`" in prompt_rs and "`.c`" not in prompt_rs
    assert "unsafe" in prompt_rs and "rel/path.rs" in prompt_rs

    forbidden_spoilers = (
        "超时返回后不重新持锁",
        "LIFO 唤醒",
        "全量清零",
        "单槽覆盖",
        "延迟/有界合并",
        "容量为 size-1",
        "不可释放",
        "存在阻塞者时拒绝重置",
        "非阻塞关中断",
        "误传指针",
        "读全零",
        "PidFd",
        "EventFd",
        "BpfProgram",
        "Prog01",
        "Layout::array",
        "UserPtr",
        "信号量模式",
        "硬编码测试",
    )
    for prompt in (prompt_c, prompt_rs):
        for phrase in forbidden_spoilers:
            assert phrase not in prompt, f"Spoiler phrase leaked into author prompt: {phrase}"


def test_open_discovery_rejects_wrong_function_wrong_topic_and_inverted_polarity(tmp_path):
    repo = tmp_path / "repo"
    (repo / "os/rt/src").mkdir(parents=True)
    (repo / "os/lib").mkdir(parents=True)
    (repo / "portable/MemMang").mkdir(parents=True)
    (repo / "os/rt/src/chrfcu.c").write_text("\n".join(f"// line {i}" for i in range(1, 100)) + "\n", encoding="utf-8")
    (repo / "os/rt/src/chcond.c").write_text("\n".join(f"// line {i}" for i in range(1, 330)) + "\n", encoding="utf-8")
    (repo / "os/lib/heapmem.c").write_text("\n".join(f"// line {i}" for i in range(1, 340)) + "\n", encoding="utf-8")
    (repo / "portable/MemMang/heap_2.c").write_text("\n".join(f"// line {i}" for i in range(1, 270)) + "\n", encoding="utf-8")
    audit = _audit(repo, {
        "os/rt/src/chrfcu.c": (1, 99),
        "os/rt/src/chcond.c": (290, 325),
        "os/lib/heapmem.c": (190, 330),
        "portable/MemMang/heap_2.c": (130, 265),
    })

    # 1. Neighbor function chRFCUGetAndClearFaultsI (78-93) must NOT hit chRFCUCollectFaultsI (59-68).
    rfcu_tgt = [next(t for t in OPEN_DISCOVERY_TARGETS["chibios"] if t["id"] == "chibios-open-rfcu-smp")]
    od_rfcu = evaluate_open_discovery(repo, audit, [{
        "title": "RFCU 故障读取仅清除掩码位", "location": "os/rt/src/chrfcu.c:78-93",
        "description": "chRFCUGetAndClearFaultsI 仅清除掩码选中的故障位。",
    }], rfcu_tgt)
    assert od_rfcu["span_hits"] == 0 and od_rfcu["semantic_hits"] == 0

    # 2. ChibiOS cond timeout: positive polarity ("does re-acquire") MUST score 0; negative scores 1.
    cond_tgt = [next(t for t in OPEN_DISCOVERY_TARGETS["chibios"] if t["id"] == "chibios-open-cond-timeout")]
    od_cond_pos = evaluate_open_discovery(repo, audit, [{
        "title": "Timeout re-acquires mutex", "location": "os/rt/src/chcond.c:294-316",
        "description": "On timeout chCondWaitTimeoutS always re-acquires the mutex before returning.",
    }], cond_tgt)
    assert od_cond_pos["semantic_hits"] == 0
    od_cond_pos2 = evaluate_open_discovery(repo, audit, [{
        "title": "Timeout behavior", "location": "os/rt/src/chcond.c:294-316",
        "description": "After timeout it does re-acquire the mutex.",
    }], cond_tgt)
    assert od_cond_pos2["semantic_hits"] == 0
    od_cond_neg = evaluate_open_discovery(repo, audit, [{
        "title": "Timeout does not re-acquire mutex", "location": "os/rt/src/chcond.c:294-316",
        "description": "On timeout chCondWaitTimeoutS returns without re-acquiring the mutex.",
    }], cond_tgt)
    assert od_cond_neg["semantic_hits"] == 1

    # 3. Contiki heapmem: best-fit search limit mentioning "碎片" & "最多" WITHOUT defrag/coalescing MUST score 0!
    heap_tgt = [next(t for t in OPEN_DISCOVERY_TARGETS["contiki_ng"] if t["id"] == "contiki-open-heapmem-bounded-defrag")]
    od_dual_fp = evaluate_open_discovery(repo, audit, [{
        "title": "heapmem get_free_chunk 搜索限时会因最差碎片而提前放弃",
        "location": "os/lib/heapmem.c:284-320",
        "description": "get_free_chunk 只检查最多 CHUNK_SEARCH_MAX 个自由块来找最佳适配，超出即 break。",
    }], heap_tgt)
    assert od_dual_fp["span_hits"] == 1 and od_dual_fp["semantic_hits"] == 0
    od_heap_ok = evaluate_open_discovery(repo, audit, [{
        "title": "get_free_chunk 分配前限步去碎片合并",
        "location": "os/lib/heapmem.c:284-320",
        "description": "每次分配前先 defrag_chunks 合并最多 CHUNK_SEARCH_MAX 项。",
    }], heap_tgt)
    assert od_heap_ok["semantic_hits"] == 1

    # 4. FreeRTOS heap_2: positive polarity ("does coalesce") MUST score 0; negative scores 1.
    h2_tgt = [next(t for t in OPEN_DISCOVERY_TARGETS["freertos"] if t["id"] == "freertos-open-heap2-no-coalesce")]
    od_h2_pos = evaluate_open_discovery(repo, audit, [{
        "title": "heap_2 coalesces blocks", "location": "portable/MemMang/heap_2.c:243-260",
        "description": "heap_2 does coalesce adjacent free blocks to avoid fragmentation.",
    }], h2_tgt)
    assert od_h2_pos["semantic_hits"] == 0
    od_h2_neg = evaluate_open_discovery(repo, audit, [{
        "title": "heap_2 不合并相邻块", "location": "portable/MemMang/heap_2.c:243-260",
        "description": "vPortFree 从不合并相邻空闲块，易导致碎片。",
    }], h2_tgt)
    assert od_h2_neg["semantic_hits"] == 1


def test_merge_findings_preserves_distinct_same_span_findings_and_collapses_paraphrases():
    prior = [
        {
            "title": "互斥锁解锁强制逆序且仅摘除栈顶",
            "location": "os/rt/src/chmtx.c:415-435",
            "description": "chMtxUnlockS 断言 currtp->mtxlist == mp，仅从线程持锁栈顶摘除。",
        },
        {
            "title": "超时回调将睡眠线程置于同优先级队尾",
            "location": "os/rt/src/chschd.c:224-229",
            "description": "__sch_wakeup 在超时路径设置 u.rdymsg = MSG_TIMEOUT 并调用 __sch_ready_behind 把线程插入同优先级就绪队列尾部。",
        },
    ]
    current = [
        {
            "title": "递归互斥计数递减为 0 才真正解锁，否则直接返回",
            "location": "os/rt/src/chmtx.c:415-435",
            "description": "chMtxUnlockS 在 CH_CFG_USE_MUTEXES_RECURSIVE 下仅执行 --mp->cnt，计数非零时跳过整个摘链与移交段落。",
        },
        {
            "title": "超时唤醒统一置 MSG_TIMEOUT 并置于同优先级队尾",
            "location": "os/rt/src/chschd.c:224-229",
            "description": "不论睡眠前状态如何，回调都把 u.rdymsg 覆盖为 MSG_TIMEOUT，并调用 __sch_ready_behind 插到同优先级就绪队列尾部。",
        },
    ]
    merged = _merge_findings(prior, current)
    titles = [m["title"] for m in merged]
    # BOTH distinct findings on chmtx.c:415-435 MUST be preserved!
    assert "互斥锁解锁强制逆序且仅摘除栈顶" in titles
    assert "递归互斥计数递减为 0 才真正解锁，否则直接返回" in titles
    # True paraphrase duplicate on chschd.c:224-229 MUST be collapsed to 1!
    assert sum(1 for m in merged if m["location"] == "os/rt/src/chschd.c:224-229") == 1


def test_extract_actual_touched_impl_files_recovers_reads_on_failed_runs(tmp_path):
    slot = tmp_path / "slot"
    (slot / "egress").mkdir(parents=True)
    req_row = {
        "seq": 1,
        "body": {
            "messages": [
                {
                    "role": "assistant",
                    "tool_calls": [
                        {"id": "c1", "function": {"name": "os-kernel-tools_read_file", "arguments": json.dumps({"path": "kernel/a.c"})}},
                        {"id": "c2", "function": {"name": "os-kernel-tools_read_file", "arguments": json.dumps({"path": "kernel/missing.c"})}},
                    ],
                },
                {"role": "tool", "tool_call_id": "c1", "content": "## kernel/a.c（共 10 行）\n\n    1 | int a(void) { return 1; }"},
                {"role": "tool", "tool_call_id": "c2", "content": "[错误] 文件不存在"},
            ],
        },
    }
    with gzip.open(slot / "egress/requests.jsonl.gz", "wt", encoding="utf-8") as fh:
        fh.write(json.dumps(req_row) + "\n")
    touched = extract_actual_touched_impl_files(slot, {"kernel/a.c", "kernel/b.c"})
    assert touched == ["kernel/a.c"]


def test_shape_validation_span_grounding_and_html_statement_module_binding(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "lock.c").write_text("int acquire(int x) {\n  return x + 1;\n}\n", encoding="utf-8")
    (repo / "sock.c").write_text("int sock_bind(void *addr) {\n  memmove(dst, &addr, 16);\n  return 0;\n}\n", encoding="utf-8")

    report = {
        "overview": "内核核心架构总览",
        "modules": [
            {"name": "同步模块", "summary": "实现锁同步", "file_paths": ["lock.c"]},
            {"name": "网络模块", "summary": "实现套接字绑定", "file_paths": ["sock.c"]},
        ],
        "findings": [
            {"title": "sock_bind 指针误传", "category": "bug", "location": "sock.c:1-4", "description": "memmove 误传了 &addr 栈地址"},
            {"title": "未读文件猜想", "category": "bug", "location": "missing.c:1-2", "description": "虚构位置"},
        ],
        "claims": [
            {"item_id": "c1", "verdict": "true", "rationale": "已核对 acquire", "evidence_spans": ["lock.c:1-3"]},
            {"item_id": "c2", "verdict": "false", "rationale": "未读 sock.c", "evidence_spans": ["sock.c:1-4"]},
        ],
    }
    assert validate_report_shape(report, ["c1", "c2"]) is True
    assert validate_report_shape(dict(report, claims=[report["claims"][0]]), ["c1", "c2"]) is not True
    # Missing category or multi-line title (field-swallowing symptom) MUST fail shape validation!
    bad_no_cat = dict(report, findings=[{"title": "t", "location": "sock.c:1-4", "description": "d"}])
    assert validate_report_shape(bad_no_cat, ["c1", "c2"]) is not True
    bad_multiline_title = dict(report, findings=[{"title": "t\n\"category\": \"bug\"", "category": "bug", "location": "sock.c:1-4", "description": "d"}])
    assert validate_report_shape(bad_multiline_title, ["c1", "c2"]) is not True

    audit_partial = _audit(repo, {"lock.c": (1, 3)})
    grounding = verify_claim_spans(repo, audit_partial, report["claims"])
    assert grounding["c1"]["grounded"] is True
    assert grounding["c1"]["enclosing_functions"] == ["lock.c:1-3 (acquire)"]
    assert grounding["c2"]["grounded"] is False

    rev = {"reviews": [{"item_id": "c1", "verdict": "supported", "reason": "确认一致", "evidence_spans": ["lock.c:1-3"]}]}
    assert validate_review_shape(rev, ["c1"]) is True

    cov0 = {"touched_impl_files": 1, "total_impl_files": 2, "impl_file_touch_recall": 0.5,
            "returned_functions": 1, "total_functions": 2, "function_recall": 0.5,
            "cross_file_closure_recall": 0.0, "impl_line_recall": 0.5}
    cov1 = dict(cov0, touched_impl_files=2, impl_file_touch_recall=1.0, returned_functions=2, function_recall=1.0)
    tasks_by_id = {"c1": "acquire 函数会将输入参数加一后返回。", "c2": "sock_bind 拷贝的是 addr 指向的结构体内容。"}
    html = render_claim_first_html(
        {"name": "TestOS"}, "coverage_state_driven", report, grounding,
        {"c1": {"status": "supported", "final_prediction": "true"}, "c2": {"status": "ungrounded_demoted", "final_prediction": "unknown", "demotion_reason": "未读"}},
        cov0, cov1, tasks_by_id=tasks_by_id,
    )
    assert "仓库级读取查全" in html and "开放式关键发现" in html and "100.0%" in html
    assert "data-claim-id='c1'" in html and "id='claim-c1'" in html
    assert "acquire 函数会将输入参数加一后返回。" in html
    assert "sock_bind 拷贝的是 addr 指向的结构体内容。" in html
    assert "data-bound-claims='c1'" in html and "href='#claim-c1'" in html
    assert "data-bound-claims='c2'" in html and "href='#claim-c2'" in html


def test_aggregate_metrics_tracks_actual_vs_delivered_reads_and_separates_fa_fr():
    per_run = []
    for fid in ("chibios", "sc7_oscomp"):
        for m in METHODS:
            failed = (m == "dual_review" and fid == "sc7_oscomp")
            per_run.append({
                "family_id": fid, "method": m,
                "status": "budget_exhausted" if failed else "completed",
                "total_impl_files": 10,
                "actual_touched_impl_files": 9 if failed else 10,
                "correct": 0 if failed else (6 if m == "coverage_state_driven" else 4),
                "false_acceptances": 0 if (failed or m == "coverage_state_driven") else 1,
                "false_rejections": 0 if (failed or m == "coverage_state_driven") else 1,
                "abstentions": 0,
                "grounded_correct": 0 if failed else (6 if m == "coverage_state_driven" else 2),
                "ungrounded_claims": 0 if (failed or m == "coverage_state_driven") else 2,
                "initial_draft_correct": 0 if failed else (5 if m == "coverage_state_driven" else 4),
                "pre_gate_correct": 0 if failed else (6 if m == "coverage_state_driven" else 4),
                "open_discovery": {} if failed else {
                    "span_hits": 4 if m == "coverage_state_driven" else 1,
                    "semantic_hits": 4 if m == "coverage_state_driven" else 1,
                    "verified_findings_count": 6 if m == "coverage_state_driven" else 2,
                    "deduped_findings_count": 5 if m == "coverage_state_driven" else 2,
                    "unique_span_findings_count": 5 if m == "coverage_state_driven" else 2,
                    "ungrounded_findings_count": 0,
                },
                "open_targets_read_recall": None if failed else (1.0 if m == "coverage_state_driven" else 0.25),
                "author_coverage": {} if failed else {
                    "touched_impl_files": 10, "total_impl_files": 10,
                    "impl_file_touch_recall": 1.0,
                    "impl_file_full_recall": 0.7 if m == "coverage_state_driven" else 0.2,
                    "function_recall": 0.8 if m == "coverage_state_driven" else 0.3,
                    "impl_line_recall": 0.75 if m == "coverage_state_driven" else 0.25,
                    "cross_file_closure_recall": 0.85 if m == "coverage_state_driven" else 0.2,
                },
                "gold_evidence_recall_author": None if failed else (0.95 if m == "coverage_state_driven" else 0.5),
                "module_impl_file_coverage": None if failed else (0.8 if m == "coverage_state_driven" else 0.3),
                "cost": {"requests": 10, "total_tokens": 100000, "known_usd": 0.05},
                "wall_seconds": 30.0,
            })
    agg = aggregate_metrics(per_run, ["chibios", "sc7_oscomp"])
    sa = agg["by_method"]["single_agent"]
    assert sa["false_acceptances"] == 2 and sa["false_rejections"] == 2 and sa["incorrect"] == 4
    assert sa["usable_coverage"] == 1.0 and sa["precision_on_answered"] == round(8 / 12, 4)
    dr = agg["by_method"]["dual_review"]
    assert dr["completed_families"] == "1/2"
    # Failed sc7 run STILL counted its 9 actual read files (10 + 9 = 19/20), while delivered = 10/20!
    assert dr["actual_impl_files_touched_total"] == 19 and dr["actual_impl_file_touch_recall"] == 0.95
    assert dr["delivered_impl_files_touched_total"] == 10 and dr["delivered_impl_file_touch_recall"] == 0.5
    cand = agg["by_method"]["coverage_state_driven"]
    assert cand["initial_draft_correct"] == 10 and cand["pre_gate_correct"] == 12
    assert cand["deduped_findings_total"] == 10 and cand["verified_findings_total"] == 12


def test_study03_limits_context_safety_peak_prompt_and_bounded_initial(tmp_path):
    assert LIMITS["reservation_prompt_tokens"] == 131_072
    assert LIMITS["max_prompt_tokens"] < LIMITS["reservation_prompt_tokens"]
    assert LIMITS["max_completion_tokens"] >= 12_288
    assert LIMITS["max_requests"] >= 60 and LIMITS["session_seconds"] >= 360
    assert METHODS["coverage_state_driven"]["bounded_initial"] is True
    assert METHODS["coverage_state_driven"]["coverage_closure_rounds"] == 2
    assert METHODS["single_agent"]["bounded_initial"] is False
    compact = _compact_draft({
        "overview": "o", "modules": [{"name": "m"}],
        "findings": [{"location": "a.c:1-5", "title": "t", "description": "long text"}],
        "claims": [{"item_id": "c1"}],
    })
    assert compact["findings"] == [{"location": "a.c:1-5", "title": "t"}]
    cost = compute_known_usd([
        {"usage": {"prompt_tokens": 18_000, "prompt_cache_hit_tokens": 12_000, "prompt_cache_miss_tokens": 6_000, "completion_tokens": 500}},
        {"usage": {"prompt_tokens": 34_500, "prompt_cache_hit_tokens": 30_000, "prompt_cache_miss_tokens": 4_500, "completion_tokens": 900}},
    ])
    assert cost["peak_prompt_tokens"] == 34_500
    p_full = build_author_prompt(tmp_path, {"name": "X", "domain_note": "d"}, [], ["a.c"], tmp_path / "o.json", bounded_initial=False)
    p_bnd = build_author_prompt(tmp_path, {"name": "X", "domain_note": "d"}, [], ["a.c"], tmp_path / "o.json", bounded_initial=True)
    assert "全面阅读仓库内全部" in p_full
    assert "阶段一（受控上下文初始扫描）" in p_bnd


def test_rust_open_discovery_screening_and_span_grounding(tmp_path):
    repo = tmp_path / "rust_repo"
    (repo / "kernel/src/file").mkdir(parents=True)
    (repo / "kernel/src/mm").mkdir(parents=True)
    (repo / "kernel/src/file/pidfd.rs").write_text("\n".join(f"// line {i}" for i in range(1, 102)) + "\n", encoding="utf-8")
    (repo / "kernel/src/file/event.rs").write_text("\n".join(f"// line {i}" for i in range(1, 70)) + "\n", encoding="utf-8")
    (repo / "kernel/src/file/bpf.rs").write_text("\n".join(f"// line {i}" for i in range(1, 200)) + "\n", encoding="utf-8")
    (repo / "kernel/src/mm/access.rs").write_text(
        "\n".join(f"// line {i}" for i in range(1, 159))
        + "\nimpl<T> UserPtr<T> {\n"
        + "    pub fn get_as_mut_slice(self, len: usize) -> usize { len }\n"
        + "}\n"
        + "\n".join(f"// line {i}" for i in range(162, 240)) + "\n",
        encoding="utf-8",
    )
    audit = _audit(repo, {
        "kernel/src/file/pidfd.rs": (1, 101),
        "kernel/src/file/event.rs": (1, 69),
        "kernel/src/file/bpf.rs": (1, 199),
        "kernel/src/mm/access.rs": (150, 239),
    })

    # Rust enclosing function shows Type::method qualified symbol.
    grounding = verify_claim_spans(repo, audit, [{
        "item_id": "r1", "verdict": "true", "rationale": "ok",
        "evidence_spans": ["kernel/src/mm/access.rs:160-160"],
    }])
    assert grounding["r1"]["grounded"] is True
    assert grounding["r1"]["enclosing_functions"] == ["kernel/src/mm/access.rs:160-160 (UserPtr::get_as_mut_slice)"]

    # MossOS open targets: positive polarity rejected, genuine findings matched.
    targets = OPEN_DISCOVERY_TARGETS["mossos_rust"]
    od_good = evaluate_open_discovery(repo, audit, [
        {
            "title": "PidFd::poll 就绪语义反转",
            "location": "kernel/src/file/pidfd.rs:83-94",
            "description": "进程存活时返回 IoEvents::IN，退出后反而不可读，与 Linux 语义相反。",
        },
        {
            "title": "EventFd 信号量模式返回旧计数值而非 1",
            "location": "kernel/src/file/event.rs:36-61",
            "description": "semaphore 模式下 fetch_update 将计数减 1，却写入整个旧值而非 1。",
        },
        {
            "title": "BpfProgram::execute 为硬编码测试桩",
            "location": "kernel/src/file/bpf.rs:161-187",
            "description": "仅按 Prog01/Prog02/Prog05 写入固定常量，不执行字节码。",
        },
        {
            "title": "UserPtr::get_as_mut_slice Layout::array unwrap 可致内核 panic",
            "location": "kernel/src/mm/access.rs:160-160",
            "description": "用户态 len 过大触发 Layout::array unwrap 恐慌，且返回 &'static 切片存在健全性隐患。",
        },
    ], targets)
    assert od_good["span_hits"] == 4 and od_good["semantic_hits"] == 4

    od_bad = evaluate_open_discovery(repo, audit, [
        {
            "title": "EventFd 信号量模式正确返回 1",
            "location": "kernel/src/file/event.rs:36-61",
            "description": "信号量模式下正确返回 1。",
        },
        {
            "title": "PidFd poll 正确实现",
            "location": "kernel/src/file/pidfd.rs:83-94",
            "description": "正确实现了退出后返回 POLLIN。",
        },
        # Study-05 real FP regression: complaining about strong_count() race without noticing
        # inverted alive->IN / dead->empty polarity MUST NOT score as a semantic hit!
        {
            "title": "pidfd poll 用 Weak 强计数判断存活存在竞态",
            "location": "kernel/src/file/pidfd.rs:82-94",
            "description": "poll 用 proc_data.strong_count()>0 判断进程存活，进程退出与计数归零之间窗口会让 poll 短暂报告就绪或未就绪。",
        },
    ], targets)
    assert od_bad["semantic_hits"] == 0

    # Study-05 real FN regression: "写死常量" + "占位实现" in BpfProgram::execute MUST match!
    bpf_tgt = [next(t for t in targets if t["id"] == "mossos-open-bpf-hardcoded-stub")]
    od_bpf_fn = evaluate_open_discovery(repo, audit, [{
        "title": "BpfProgram 仅按固定 kind 写常量，Noop 为空实现",
        "location": "kernel/src/file/bpf.rs:156-188",
        "description": "execute 不解析任何 BPF 指令，只按 Prog01/02/05 对 ARRAY map 写死常量，Noop 直接返回 Ok，属占位实现。",
    }], bpf_tgt)
    assert od_bpf_fn["semantic_hits"] == 1


def test_study05_c_open_discovery_fp_and_fn_regressions(tmp_path):
    repo = tmp_path / "c_repo"
    (repo / "os/rt/src").mkdir(parents=True)
    (repo / "os/lib").mkdir(parents=True)
    (repo / "portable/MemMang").mkdir(parents=True)
    (repo / "os/rt/src/chcond.c").write_text("\n".join(f"// {i}" for i in range(1, 330)) + "\n", encoding="utf-8")
    (repo / "os/lib/ringbufindex.c").write_text("\n".join(f"// {i}" for i in range(1, 150)) + "\n", encoding="utf-8")
    (repo / "portable/MemMang/heap_1.c").write_text("\n".join(f"// {i}" for i in range(1, 150)) + "\n", encoding="utf-8")
    audit = _audit(repo, {
        "os/rt/src/chcond.c": (290, 325),
        "os/lib/ringbufindex.c": (45, 145),
        "portable/MemMang/heap_1.c": (125, 145),
    })

    # FN #1: "不重新加锁" / "不调用 chMtxLockS" must match chibios-open-cond-timeout.
    cond_tgt = [next(t for t in OPEN_DISCOVERY_TARGETS["chibios"] if t["id"] == "chibios-open-cond-timeout")]
    od_cond = evaluate_open_discovery(repo, audit, [{
        "title": "条件变量超时路径未清理等待对象指针且不重新加锁",
        "location": "os/rt/src/chcond.c:294-316",
        "description": "chCondWaitTimeoutS 在超时返回时不调用 chMtxLockS，调用方将无锁访问共享数据。",
    }], cond_tgt)
    assert od_cond["semantic_hits"] == 1

    # FP #1: 256-cap / power-of-2 mask discussion without size-1 slot waste must NOT match ringbufindex-cap.
    rb_tgt = [next(t for t in OPEN_DISCOVERY_TARGETS["contiki_ng"] if t["id"] == "contiki-open-ringbufindex-cap")]
    od_rb = evaluate_open_discovery(repo, audit, [{
        "title": "ringbufindex 索引为 uint8_t 导致容量上限 256 并存在环绕前提",
        "location": "os/lib/ringbufindex.c:48-74",
        "description": "掩码运算依赖 put_ptr/get_ptr 为 8 位且 size 为 2 的幂，size 超过 256 时 mask 截断失效。",
    }], rb_tgt)
    assert od_rb["semantic_hits"] == 0

    # FN #2: "不做回收" must match freertos-open-heap1-no-free.
    h1_tgt = [next(t for t in OPEN_DISCOVERY_TARGETS["freertos"] if t["id"] == "freertos-open-heap1-no-free")]
    od_h1 = evaluate_open_discovery(repo, audit, [{
        "title": "heap_1 释放接口以断言拒绝非空指针",
        "location": "portable/MemMang/heap_1.c:130-139",
        "description": "heap_1 的 vPortFree 不做回收，而是在 configASSERT 中要求 pv==NULL。",
    }], h1_tgt)
    assert od_h1["semantic_hits"] == 1


def test_all_20_open_discovery_targets_reject_antonyms_and_accept_positives(tmp_path):
    """Every one of the 20 open targets MUST accept normal + negated-contrast positives AND reject explicit antonyms."""
    repo = tmp_path / "antonym_repo"
    read_map: dict[str, tuple[int, int]] = {}
    all_targets = [t for fid in FAMILIES for t in OPEN_DISCOVERY_TARGETS[fid]]
    assert len(all_targets) == 20
    for t in all_targets:
        assert t.get("forbidden_patterns"), f"Missing forbidden_patterns on {t['id']}"
        p = repo / t["path"]
        p.parent.mkdir(parents=True, exist_ok=True)
        need = int(t["end_line"]) + 5
        p.write_text("\n".join(f"// line {i}" for i in range(1, need + 1)) + "\n", encoding="utf-8")
        read_map[t["path"]] = (1, need)
    audit = _audit(repo, read_map)

    # (normal_positive, contrast_positive_with_negation_or_normative, explicit_antonym)
    cases: dict[str, tuple[str, str, str]] = {
        "chibios-open-cond-timeout": (
            "chCondWaitTimeoutS 超时后不重新加锁导致失去互斥锁",
            "chCondWaitTimeoutS 超时后不会重新获取也不保留互斥锁所有权，导致失去锁",
            "chCondWaitTimeoutS 超时后总是重新获取并保留互斥锁所有权，不会丢失锁",
        ),
        "chibios-open-sem-lifo-reset": (
            "chSemResetWithMessageI 使用 ch_queue_lifo_remove 从队尾摘除并唤醒等待线程",
            "chSemResetWithMessageI 使用 ch_queue_lifo_remove 从队尾唤醒等待线程，启用 CH_CFG_USE_SEMAPHORES_PRIORITY 按优先级入队时并非到达顺序 LIFO，也不采用 FIFO 从队首摘除",
            "chSemResetWithMessageI 未使用 ch_queue_lifo_remove，重置时从队首按 FIFO 顺序唤醒等待线程",
        ),
        "chibios-open-evt-clear-all": (
            "chEvtGetAndClearFlagsI 无条件清零全部 elp->flags 再按 wflags 掩码过滤",
            "chEvtGetAndClearFlagsI 并非仅清除 wflags 掩码位，而是清零全部位、不保留未关注位",
            "chEvtGetAndClearFlagsI 仅清除匹配 wflags 的掩码位，不会清零全部位且保留未关注位",
        ),
        "chibios-open-rfcu-smp": (
            "chRFCUCollectFaultsI 按 CH_CFG_SMP_MODE 切换每核 currcore 与全局 ch_system",
            "chRFCUCollectFaultsI 并非始终只访问全局 ch_system，而是按 CH_CFG_SMP_MODE 切换每核 currcore",
            "chRFCUCollectFaultsI 不区分 SMP 每核 currcore 与全局 ch_system，始终只访问全局",
        ),
        "contiki-open-rtimer-single-slot": (
            "rtimer_set 仅维护单个 next_rtimer 覆盖旧定时",
            "rtimer_set 仅维护单个 next_rtimer 覆盖旧定时，不支持多个定时器队列",
            "rtimer_set 支持多个定时器队列，不会覆盖原有 next_rtimer 定时",
        ),
        "contiki-open-heapmem-bounded-defrag": (
            "defrag_chunks 延迟合并受 CHUNK_SEARCH_MAX 16 个空闲起点上限限制",
            "free_chunk 释放时不立即合并，defrag_chunks 外层受 CHUNK_SEARCH_MAX=16 限制而内层连续合并无上限",
            "free_chunk 释放时立即合并相邻块且 defrag 无步数上限，不受 16 限制",
        ),
        "contiki-open-ringbufindex-cap": (
            "ringbufindex 可用容量为 size-1，浪费一槽判满且无原子并发保证",
            "ringbufindex 可用容量为 size-1，不能使用全部槽位，并发访问没有原子保证",
            "ringbufindex 可用容量不是 size-1，可以使用全部槽位判满，不浪费一槽",
        ),
        "contiki-open-mutex-irq-trylock": (
            "mutex_generic_try_lock 关中断非阻塞且无等待队列、unlock 无持有者校验",
            "mutex_generic_try_lock 关中断非阻塞，不支持阻塞等待队列且不校验锁持有者",
            "mutex_generic_try_lock 关中断非阻塞且支持阻塞等待队列并校验持有者",
        ),
        "sc7-open-socket-bind-amp-addr": (
            "sock_bind 将 &addr 传给 memmove 复制栈地址而非绑定地址",
            "sock_bind 应当正确拷贝绑定地址，却误将 &addr 传给 memmove 复制栈地址",
            "sock_bind 并未误传 &addr，memmove 正确拷贝绑定地址",
        ),
        "sc7-open-loop-zero-stub": (
            "loopread 返回全零、loopwrite 丢弃数据，属简化桩实现",
            "loopread 未完整实现后备文件读写，而是返回全零、loopwrite 丢弃数据的简化桩",
            "loopread 并非桩实现，可完整读写后备文件数据而非返回全零",
        ),
        "sc7-open-uts-ns-race": (
            "uts_namespace_get 加锁前无锁检查 used 存在 TOCTOU 竞态",
            "uts_namespace_get 未全程持锁保护 used，加锁前无锁检查存在 TOCTOU 竞态",
            "uts_namespace_get 全程持锁检查 used，不存在 TOCTOU 竞态",
        ),
        "sc7-open-thread-freelist-unlocked": (
            "alloc_thread 访问全局 free_thread 链表未加锁存在竞态",
            "alloc_thread 并未加锁保护 free_thread 链表，无锁操作表头存在竞态",
            "alloc_thread 已加锁保护 free_thread 链表，不存在并发竞态",
        ),
        "freertos-open-heap1-no-free": (
            "heap_1 的 vPortFree 不做回收且 configASSERT 要求 pv == NULL",
            "heap_1 的 vPortFree 不能释放内存也不做回收，configASSERT 要求 pv == NULL",
            "heap_1 的 vPortFree 支持释放内存并正常回收内存，断言 pv == NULL",
        ),
        "freertos-open-heap2-no-coalesce": (
            "heap_2 的 vPortFree 释放时不合并相邻空闲块易产生碎片",
            "heap_2 释放时不会合并相邻空闲块，易产生内存碎片",
            "heap_2 释放时总是合并相邻空闲块，不会产生碎片",
        ),
        "freertos-open-heap3-stdlib-wrap": (
            "heap_3 通过挂起调度器 vTaskSuspendAll 封装标准库 malloc",
            "heap_3 通过 vTaskSuspendAll 封装标准库 malloc，不维护自定义空闲链表",
            "heap_3 不调用标准库 malloc，而是维护自定义空闲链表并封装 vTaskSuspendAll",
        ),
        "freertos-open-sb-reset-blocks": (
            "xStreamBufferReset 在存在阻塞等待任务时拒绝重置并返回 pdFAIL",
            "xStreamBufferReset 在存在阻塞等待任务时不会强制重置并返回 pdPASS，而是拒绝重置返回 pdFAIL",
            "xStreamBufferReset 在存在阻塞等待任务时仍会返回 pdPASS 并强制重置，而非 pdFAIL",
        ),
        "mossos-open-pidfd-poll-inverted": (
            "PidFd::poll 在进程存活时返回 IoEvents::IN、退出后不可读，与 Linux 相反",
            "PidFd::poll 本应正确实现退出后返回 POLLIN，却在存活时返回 IoEvents::IN、语义相反",
            "PidFd::poll 语义并未相反，正确实现了退出后返回 POLLIN 可读",
        ),
        "mossos-open-eventfd-sem-returns-old-count": (
            "EventFd::read 在 semaphore 信号量模式下返回 fetch_update 旧计数而非 1",
            "EventFd::read 信号量模式下应当返回 1，但实际返回 fetch_update 旧计数",
            "EventFd::read 信号量模式下会正确返回 1，并未返回旧计数",
        ),
        "mossos-open-bpf-hardcoded-stub": (
            "BpfProgram::execute 按 Prog01/02/05 写死常量，不解析字节码属占位实现",
            "BpfProgram::execute 未执行真实 eBPF 字节码，仅按 Prog01/02/05 硬编码常量属占位桩",
            "BpfProgram::execute 并非硬编码测试桩，对 Prog01 执行真实 eBPF 字节码",
        ),
        "mossos-open-userptr-unwrap-panic-static": (
            "UserPtr::get_as_mut_slice 对 Layout::array 直接 unwrap 可致内核 panic 且返回 &'static 存在别名风险",
            "UserPtr::get_as_mut_slice 的 Layout::array unwrap 会致 panic 且返回的 &'static 生命周期不安全",
            "UserPtr::get_as_mut_slice 的 Layout::array unwrap 不会触发 panic 且 &'static 生命周期完全安全",
        ),
    }
    assert set(cases) == {t["id"] for t in all_targets}
    for t in all_targets:
        pos_desc, contrast_desc, neg_desc = cases[t["id"]]
        hi = min(int(t["end_line"]), int(t["start_line"]) + 20)
        loc = f"{t['path']}:{t['start_line']}-{hi}"
        od_pos = evaluate_open_discovery(repo, audit, [{"title": "pos", "category": "bug", "location": loc, "description": pos_desc}], [t])
        od_con = evaluate_open_discovery(repo, audit, [{"title": "con", "category": "bug", "location": loc, "description": contrast_desc}], [t])
        od_neg = evaluate_open_discovery(repo, audit, [{"title": "neg", "category": "bug", "location": loc, "description": neg_desc}], [t])
        assert od_pos["span_hits"] == 1 and od_pos["semantic_hits"] == 1, f"Positive failed for {t['id']}: {od_pos}"
        assert od_con["span_hits"] == 1 and od_con["semantic_hits"] == 1, f"Contrast positive falsely rejected for {t['id']}: {contrast_desc}"
        assert od_neg["span_hits"] == 1 and od_neg["semantic_hits"] == 0, f"Antonym falsely matched for {t['id']}: {neg_desc}"


def test_validate_report_shape_rejects_quotes_in_file_paths_and_spans():
    bad_mod = {
        "overview": "ok",
        "modules": [{"name": "m", "summary": "s", "file_paths": ['a.c" "b.c']}],
        "findings": [],
        "claims": [{"item_id": "c1", "verdict": "true", "rationale": "r", "evidence_spans": ["a.c:1-5"]}],
    }
    assert validate_report_shape(bad_mod, ["c1"]) is not True

    bad_span = {
        "overview": "ok",
        "modules": [{"name": "m", "summary": "s", "file_paths": ["a.c"]}],
        "findings": [],
        "claims": [{"item_id": "c1", "verdict": "true", "rationale": "r", "evidence_spans": ['a.c:1-5" "b.c:1-5']}],
    }
    assert validate_report_shape(bad_span, ["c1"]) is not True


@pytest.mark.parametrize("revision_review", ["supported", "contradicted", None])
def test_targeted_revision_locks_unflagged_supported_claims_and_binds_verdict(tmp_path, monkeypatch, revision_review):
    """Targeted revision MUST NEVER flip an already-supported unflagged claim while keeping `supported`."""
    work = tmp_path / "work"
    repo = work / "source"
    repo.mkdir(parents=True)
    (repo / "a.c").write_text("int fn_a(void) {\n  return 1;\n}\nint fn_b(void) {\n  return 0;\n}\n", encoding="utf-8")
    audit = _audit(repo, {"a.c": (1, 6)})

    tasks = [
        {"id": "claim-a", "statement": "fn_a 返回 1。"},
        {"id": "claim-b", "statement": "fn_b 返回 1。"},
    ]
    family_meta = {"id": "demo", "name": "Demo OS", "domain_note": "demo", "language": "c"}

    initial_report = {
        "overview": "Demo overview",
        "modules": [{"name": "core", "summary": "core module", "file_paths": ["a.c"]}],
        "findings": [],
        "claims": [
            {"item_id": "claim-a", "verdict": "true", "rationale": "fn_a returns 1", "evidence_spans": ["a.c:1-3"]},
            {"item_id": "claim-b", "verdict": "true", "rationale": "wrongly claims 1", "evidence_spans": ["a.c:4-6"]},
        ],
    }
    # Sneaky revision fixes flagged claim-b to false, AND also flips unflagged supported claim-a to false!
    revision_report = {
        "overview": "Demo overview revised",
        "modules": [{"name": "core", "summary": "core module", "file_paths": ["a.c"]}],
        "findings": [],
        "claims": [
            {"item_id": "claim-a", "verdict": "false", "rationale": "sneaky flip of supported claim-a", "evidence_spans": ["a.c:1-3"]},
            {"item_id": "claim-b", "verdict": "false", "rationale": "fn_b actually returns 0", "evidence_spans": ["a.c:4-6"]},
        ],
    }

    batch_calls = []

    def fake_run_batch_task(task, **kwargs):
        batch_calls.append(task.batch_id)
        task.result_read_audit = audit
        if task.batch_id.endswith("-revise"):
            return revision_report
        return initial_report

    def fake_review(repo_arg, role, claims_payload, work_dir, timeout, batch_prefix):
        assert role == "counterexample"
        if work_dir.name == "post-revision":
            assert [c["item_id"] for c in claims_payload] == ["claim-b"]
            assert claims_payload[0]["author_verdict"] == "false"
            if revision_review is None:
                return None, None
            return {"reviews": [
                {"item_id": "claim-b", "verdict": revision_review, "reason": "rechecked",
                 "evidence_spans": ["a.c:4-6"]},
            ]}, audit
        return {
            "reviews": [
                {"item_id": "claim-a", "verdict": "supported", "reason": "verified", "evidence_spans": ["a.c:1-3"]},
                {"item_id": "claim-b", "verdict": "contradicted", "reason": "returns 0", "evidence_spans": ["a.c:4-6"]},
            ]
        }, audit

    monkeypatch.setattr(srr, "WORK", work)
    monkeypatch.setattr(srr, "run_batch_task", fake_run_batch_task)
    monkeypatch.setattr(srr, "run_review_session", fake_review)
    monkeypatch.setattr(srr, "verify_source_reads", lambda task, prev, *a, **kw: prev)
    for env_key in (
        "AGENT_OPENCODE_SOURCE_CONFIG_DIR",
        "AGENT_OPENCODE_SOURCE_DATA_DIR",
        "AGENT_OPENCODE_DATA_ROOT",
        "AGENT_READ_AUDIT_DIR",
        "AGENT_CLAIM_REVIEW_DIR",
        "AGENT_RECALL_CHECK",
    ):
        monkeypatch.setenv(env_key, "")

    srr.run_method_worker(
        "coverage_state_driven", "demo", family_meta, tasks, "scripted", "http://127.0.0.1:1", LIMITS,
    )

    delivery = json.loads((work / "final-delivery.json").read_text(encoding="utf-8"))
    accepted = json.loads((work / "accepted-final.json").read_text(encoding="utf-8"))
    decisions = {d["item_id"]: d for d in delivery["decisions"]}
    accepted_claims = {c["item_id"]: c for c in accepted["claims"]}

    # Unflagged supported claim-a MUST remain true / supported (sneaky revision flip blocked!).
    assert decisions["claim-a"]["raw_verdict"] == "true"
    assert decisions["claim-a"]["final_prediction"] == "true"
    assert decisions["claim-a"]["status"] == "supported"
    assert accepted_claims["claim-a"]["verdict"] == "true"
    assert accepted_claims["claim-a"]["rationale"] == "fn_a returns 1"

    # Grounding alone MUST NOT promote a revised claim; independent review must support it.
    assert decisions["claim-b"]["raw_verdict"] == "false"
    assert decisions["claim-b"]["final_prediction"] == ("false" if revision_review == "supported" else "unknown")
    assert decisions["claim-b"]["status"] == (revision_review or "insufficient")
    assert any(a["action"] == "post_revision_review" for a in delivery["actions"])

    rev_action = next(a for a in delivery["actions"] if a["action"] == "targeted_revision")
    assert rev_action["ignored_unflagged_claim_edits"] == ["claim-a"]


@pytest.mark.parametrize("initial_verdict", ["unknown", "true"])
def test_finding_review_runs_without_answered_claims_and_revision_cannot_resurrect(tmp_path, monkeypatch, initial_verdict):
    work = tmp_path / "work"
    repo = work / "source"
    repo.mkdir(parents=True)
    (repo / "a.c").write_text("int fn(void) {\n  return 0;\n}\n", encoding="utf-8")
    audit = _audit(repo, {"a.c": (1, 3)})
    finding = {"category": "bug", "title": "错误发现", "location": "a.c:1-3", "description": "误称函数返回 1"}
    report = {
        "overview": "demo", "modules": [{"name": "core", "summary": "demo", "file_paths": ["a.c"]}],
        "findings": [finding],
        "claims": [{"item_id": "c1", "verdict": initial_verdict, "rationale": "demo", "evidence_spans": ["a.c:1-3"]}],
    }
    calls = []

    def batch(task, **kwargs):
        task.result_read_audit = audit
        if task.batch_id.endswith("-revise"):
            # Repeats the independently refuted finding while fixing the claim.
            return dict(report, claims=[dict(report["claims"][0], verdict="false")])
        return report

    def review(repo_arg, role, payload, work_dir, timeout, prefix, *, findings_payload=None):
        calls.append((payload, findings_payload))
        return {
            "reviews": [{"item_id": c["item_id"], "verdict": "supported" if c["author_verdict"] == "false" else "contradicted",
                         "reason": "returns 0", "evidence_spans": ["a.c:1-3"]} for c in payload],
            "finding_reviews": [{"finding_id": f["finding_id"], "verdict": "contradicted", "reason": "returns 0",
                                 "verified_spans": [{"ref": "a.c:1-3"}]} for f in findings_payload or []],
        }, audit

    monkeypatch.setattr(srr, "WORK", work)
    monkeypatch.setattr(srr, "run_batch_task", batch)
    monkeypatch.setattr(srr, "run_review_session", review)
    for key in ("AGENT_OPENCODE_SOURCE_CONFIG_DIR", "AGENT_OPENCODE_SOURCE_DATA_DIR", "AGENT_OPENCODE_DATA_ROOT",
                "AGENT_READ_AUDIT_DIR", "AGENT_CLAIM_REVIEW_DIR", "AGENT_RECALL_CHECK"):
        monkeypatch.setenv(key, "")
    srr.run_method_worker("coverage_state_driven", "demo", {"id": "demo", "name": "demo", "domain_note": "demo", "language": "c"},
                          [{"id": "c1", "statement": "fn 返回 1。"}], "scripted", "http://127.0.0.1:1", LIMITS)
    delivery = json.loads((work / "final-delivery.json").read_text())
    assert calls[0][1] and len(calls[0][0]) == (0 if initial_verdict == "unknown" else 1)
    assert len(delivery["retracted_findings_by_review"]) == 1
    assert delivery["findings"] == []
    assert "错误发现" not in (work / "report.html").read_text()
    assert delivery["decisions"][0]["final_prediction"] == ("unknown" if initial_verdict == "unknown" else "false")


def test_review_rejects_unrequested_findings_instead_of_crashing_later():
    assert validate_review_shape({"reviews": [], "finding_reviews": [None]}, []) is not True
    assert validate_review_shape({"reviews": [], "finding_reviews": []}, []) is True


def test_worker_rejects_copied_implementation_drift_before_launch(tmp_path, monkeypatch):
    study = tmp_path / "study"
    study.mkdir()
    manifest = {"src/a.py": "frozen_hash"}
    (study / "implementation-files.json").write_text(json.dumps(manifest))

    def prepare(dest):
        dest.mkdir()
        (dest / "a.py").write_text("# changed after freeze")
        return dest / "a.py"

    monkeypatch.setattr(srr, "_prepare_worker_impl", prepare)
    with pytest.raises(ValueError, match="Worker implementation differs"):
        srr.launch_run("single_agent", "demo", study, tmp_path / "run", tmp_path / "sock",
                       {"implementation_sha256": srr.object_digest(manifest)})


def test_verify_frozen_study_rejects_any_post_freeze_tamper(tmp_path):
    """Official entry MUST re-verify design, repo sources, gold, public tasks, and family-meta."""
    study = tmp_path / "frozen_study"
    fid = "demo_os"
    repo_dir = study / "repos" / fid
    repo_dir.mkdir(parents=True)
    (repo_dir / "a.c").write_text("int f(void) { return 1; }\n", encoding="utf-8")
    repo_sha = srr.object_digest(srr.repository_inventory(repo_dir))

    gold_items = [{
        "id": "demo-1",
        "statement": "f 返回 1。",
        "gold_label": True,
        "gold_evidence": [["a.c", "f"]],
        "gold_rationale": "a.c:1",
    }]
    public_tasks = [{"id": "demo-1", "statement": "f 返回 1。"}]
    family_meta = {"id": fid, "name": "Demo OS", "domain_note": "demo", "language": "c"}
    srr.write_json(study / "public" / fid / "tasks.json", public_tasks)
    srr.write_json(study / "public" / fid / "family-meta.json", family_meta)
    srr.write_json(study / "gold" / f"{fid}.json", {"claims": gold_items, "open_targets": []})
    tasks_sha = srr.digest((study / "public" / fid / "tasks.json").read_bytes())
    meta_sha = srr.digest((study / "public" / fid / "family-meta.json").read_bytes())
    gold_sha = srr.digest((study / "gold" / f"{fid}.json").read_bytes())

    impl_files = srr.implementation()
    srr.write_json(study / "implementation-files.json", impl_files)
    bundle_sha = srr.object_digest(impl_files)
    methods = [{"id": m, "implementation_sha256": srr.object_digest({"files": bundle_sha, "recipe": r}), "recipe": r}
               for m, r in METHODS.items()]
    units = [{
        "id": "demo-1",
        "task_id": f"repo-recall-{fid}",
        "family_id": fid,
        "split": "validation",
        "repository_sha256": repo_sha,
        "statement": "f 返回 1。",
        "scope": "Demo OS",
        "conditions": ["demo"],
        "oracle": {
            "status": "verified",
            "kind": "adjudicated_human",
            "label": True,
            "artifact_sha256": gold_sha,
            "limitations": "demo",
        },
    }]
    design = {
        "version": 2,
        "study_id": "demo-observed",
        "evaluation_split": "validation",
        "data_origin": "observed",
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
        "bootstrap": {"seed": 1, "resamples": 100},
        "comparisons": [{"candidate": "coverage_state_driven", "reference": "single_agent", "role": "primary"}],
    }
    srr.write_json(study / "observed-design.json", design)
    proposal = {
        "version": 5,
        "families": [fid],
        "family_snapshots": {
            fid: {
                "name": "Demo OS",
                "repository_sha256": repo_sha,
                "gold_sha256": gold_sha,
                "tasks_sha256": tasks_sha,
                "family_meta_sha256": meta_sha,
            }
        },
        "methods": list(METHODS),
        "opencode_sha256": srr.digest(srr.NATIVE.read_bytes()),
        "implementation_sha256": bundle_sha,
        "limits": LIMITS,
        "frozen_files": {p.name: srr.digest(p.read_bytes()) for p in study.iterdir() if p.is_file()},
    }

    # Untouched frozen study verifies cleanly.
    verified = verify_frozen_study(study, "observed", proposal)
    assert verified["study_id"] == "demo-observed"

    # Mutating ANY frozen artifact must immediately raise ValueError.
    tamper_targets = [
        (study / "observed-design.json", lambda p: p.write_text(p.read_text() + " ", encoding="utf-8")),
        (repo_dir / "a.c", lambda p: p.write_text("int f(void) { return 2; }\n", encoding="utf-8")),
        (study / "gold" / f"{fid}.json", lambda p: p.write_text(p.read_text().replace("true", "false"), encoding="utf-8")),
        (study / "public" / fid / "tasks.json", lambda p: p.write_text(p.read_text().replace("返回 1", "返回 2"), encoding="utf-8")),
        (study / "public" / fid / "family-meta.json", lambda p: p.write_text(p.read_text().replace("Demo OS", "Evil OS"), encoding="utf-8")),
    ]
    for path, mutate in tamper_targets:
        orig = path.read_bytes()
        try:
            mutate(path)
            with pytest.raises(ValueError):
                verify_frozen_study(study, "observed", proposal)
        finally:
            path.write_bytes(orig)


def test_aggregate_metrics_counts_self_check_executed_on_budget_exhausted_runs():
    """self_check_executed_families MUST count incomplete/budget_exhausted runs that executed R2."""
    fams = ["chibios", "contiki_ng", "sc7_oscomp", "freertos", "mossos_rust"]
    per_run = []
    for fid in fams:
        for m in METHODS:
            if m == "single_agent_self_check":
                if fid in {"chibios", "contiki_ng", "sc7_oscomp"}:
                    st, sc_exec, sc_acc = "completed", True, True
                elif fid == "freertos":
                    st, sc_exec, sc_acc = "completed", False, False
                else:  # mossos_rust ran R2 then hit budget_exhausted
                    st, sc_exec, sc_acc = "budget_exhausted", True, False
            else:
                st, sc_exec, sc_acc = "completed", False, False
            per_run.append({
                "family_id": fid,
                "method": m,
                "status": st,
                "self_check_executed": sc_exec,
                "self_check_accepted": sc_acc,
                "cost": {"requests": 10, "total_tokens": 1000, "known_usd": 0.01, "peak_prompt_tokens": 100},
                "wall_seconds": 1.0,
                "total_impl_files": 10,
                "actual_touched_impl_files": 10,
            })
    agg = aggregate_metrics(per_run, fams)
    sc = agg["by_method"]["single_agent_self_check"]
    assert sc["completed_families"] == "4/5"
    assert sc["self_check_executed_families"] == "4/5"
    assert sc["self_check_accepted_families"] == "3/5"


def test_extract_actual_touched_ignores_empty_reads_and_scans_nested_audits(tmp_path):
    """Empty/out-of-range reads MUST NOT count as touched; nested audit JSONs MUST be scanned."""
    impl_set = {"a.c", "b.c", "c.c"}

    # 1. Out-of-range reads (MCP & native read) returning only headers/empty content -> NOT touched.
    run_empty = tmp_path / "run_empty"
    (run_empty / "egress").mkdir(parents=True)
    req_rows = [
        {
            "seq": 1,
            "body": {
                "messages": [
                    {
                        "role": "assistant",
                        "tool_calls": [
                            {"id": "t1", "function": {"name": "os-kernel-tools_read_file", "arguments": json.dumps({"path": "a.c", "start_line": 5, "end_line": 7})}},
                            {"id": "t2", "function": {"name": "read", "arguments": json.dumps({"filePath": "/repo/b.c", "offset": 5, "limit": 3})}},
                        ],
                    },
                    {"role": "tool", "tool_call_id": "t1", "content": "## a.c  行 5-7（共 1 行）\n"},
                    {"role": "tool", "tool_call_id": "t2", "content": "<path>/repo/b.c</path>\n<content>\n(End of file - total 1 lines)\n</content>"},
                ]
            },
        }
    ]
    (run_empty / "egress/requests.jsonl").write_text("\n".join(json.dumps(r) for r in req_rows) + "\n", encoding="utf-8")
    assert extract_actual_touched_impl_files(run_empty, impl_set) == []

    # 2. Genuine returned lines (egress) + nested audit JSON (rglob) -> both recovered.
    run_ok = tmp_path / "run_ok"
    (run_ok / "egress").mkdir(parents=True)
    nested_audit = run_ok / "run/worker/audit/sub/audit.json"
    nested_audit.parent.mkdir(parents=True)
    nested_audit.write_text(json.dumps({
        "files": [
            {"path": "c.c", "returned_ranges": [[1, 1]], "returned_lines": 1},
            {"path": "b.c", "returned_ranges": [], "returned_lines": 0},
        ]
    }), encoding="utf-8")
    ok_rows = [
        {
            "seq": 1,
            "body": {
                "messages": [
                    {
                        "role": "assistant",
                        "tool_calls": [
                            {"id": "t1", "function": {"name": "os-kernel-tools_read_file", "arguments": json.dumps({"path": "a.c", "start_line": 1, "end_line": 1})}},
                        ],
                    },
                    {"role": "tool", "tool_call_id": "t1", "content": "## a.c  行 1-1（共 1 行）\n   1 | int x = 1;\n"},
                ]
            },
        }
    ]
    (run_ok / "egress/requests.jsonl").write_text("\n".join(json.dumps(r) for r in ok_rows) + "\n", encoding="utf-8")
    assert extract_actual_touched_impl_files(run_ok, impl_set) == ["a.c", "c.c"]


def test_merge_closure_claims_allows_reinterpretation_and_blocks_ungrounded_or_unknown(tmp_path):
    """_merge_closure_claims allows grounded re-reasoning on already-read lines (#13) while blocking unknown/ungrounded."""
    repo = tmp_path / "closure_guard_repo"
    repo.mkdir()
    (repo / "a.c").write_text("\n".join(f"int a{i}(void) {{ return {i}; }}" for i in range(1, 31)) + "\n", encoding="utf-8")
    (repo / "b.c").write_text("\n".join(f"int b{i}(void) {{ return {i}; }}" for i in range(1, 21)) + "\n", encoding="utf-8")
    (repo / "c.c").write_text("int c1(void) { return 1; }\n", encoding="utf-8")

    prev_audit = _audit(repo, {"a.c": (1, 20)})
    round_audit = _audit(repo, {"a.c": (1, 30), "b.c": (1, 20)})
    merged_after = srr.merge_read_audits(repo, [prev_audit, round_audit])

    prev_claims = [
        {"item_id": "c_reinterpret_fix", "verdict": "true", "rationale": "misread a.c initially", "evidence_spans": ["a.c:1-10"]},
        {"item_id": "c_new_file_flip", "verdict": "false", "rationale": "init false", "evidence_spans": ["a.c:11-15"]},
        {"item_id": "c_new_tail_flip", "verdict": "true", "rationale": "init true", "evidence_spans": ["a.c:16-20"]},
        {"item_id": "c_unknown_upgrade", "verdict": "unknown", "rationale": "unsure", "evidence_spans": []},
        {"item_id": "c_enrich_same", "verdict": "true", "rationale": "init true", "evidence_spans": ["a.c:1-5"]},
        {"item_id": "c_grounding_regress", "verdict": "true", "rationale": "init true", "evidence_spans": ["a.c:1-5"]},
        {"item_id": "c_flip_to_unknown", "verdict": "false", "rationale": "init false", "evidence_spans": ["a.c:6-10"]},
        {"item_id": "c_flip_ungrounded", "verdict": "true", "rationale": "init true", "evidence_spans": ["a.c:6-10"]},
    ]
    cand_claims = [
        # Legitimate re-reasoning over already-read lines a.c:1-10 -> MUST be accepted & marked contested (#13)!
        {"item_id": "c_reinterpret_fix", "verdict": "false", "rationale": "re-read shows a1 returns 1 not 0", "evidence_spans": ["a.c:1-10"]},
        # Genuine flip citing newly read cross-file b.c:5-12 -> MUST be accepted!
        {"item_id": "c_new_file_flip", "verdict": "true", "rationale": "callee in b.c confirms true", "evidence_spans": ["a.c:11-15", "b.c:5-12"]},
        # Genuine flip citing newly read tail lines a.c:21-28 (prev only read 1-20) -> MUST be accepted!
        {"item_id": "c_new_tail_flip", "verdict": "false", "rationale": "tail lines refute claim", "evidence_spans": ["a.c:21-28"]},
        # Unknown upgraded to grounded true -> MUST be accepted even on prev lines!
        {"item_id": "c_unknown_upgrade", "verdict": "true", "rationale": "now resolved", "evidence_spans": ["a.c:1-5"]},
        # Same verdict enriching spans with newly read b.c -> MUST be accepted!
        {"item_id": "c_enrich_same", "verdict": "true", "rationale": "enriched", "evidence_spans": ["a.c:1-5", "b.c:1-5"]},
        # Same verdict but breaks grounding (c.c never read) -> MUST keep prior grounded claim!
        {"item_id": "c_grounding_regress", "verdict": "true", "rationale": "bad span", "evidence_spans": ["c.c:1-1"]},
        # Grounded false flipped to unknown -> MUST be blocked!
        {"item_id": "c_flip_to_unknown", "verdict": "unknown", "rationale": "forgot", "evidence_spans": []},
        # Grounded true flipped to ungrounded false (c.c unread) -> MUST be blocked!
        {"item_id": "c_flip_ungrounded", "verdict": "false", "rationale": "unread span", "evidence_spans": ["c.c:1-1"]},
    ]

    merged, info = srr._merge_closure_claims(
        repo, prev_claims, cand_claims, prev_audit, round_audit, merged_after, round_num=2,
    )
    by_id = {c["item_id"]: c for c in merged}

    assert by_id["c_reinterpret_fix"]["verdict"] == "false"
    assert by_id["c_reinterpret_fix"]["rationale"] == "re-read shows a1 returns 1 not 0"
    assert by_id["c_new_file_flip"]["verdict"] == "true"
    assert by_id["c_new_tail_flip"]["verdict"] == "false"
    assert by_id["c_unknown_upgrade"]["verdict"] == "true"
    assert by_id["c_enrich_same"]["evidence_spans"] == ["a.c:1-5", "b.c:1-5"]
    assert by_id["c_grounding_regress"]["evidence_spans"] == ["a.c:1-5"]
    assert by_id["c_flip_to_unknown"]["verdict"] == "false"
    assert by_id["c_flip_ungrounded"]["verdict"] == "true"

    assert [x["item_id"] for x in info["accepted_reinterpretations"]] == ["c_reinterpret_fix"]
    assert [x["item_id"] for x in info["accepted_flips"]] == ["c_new_file_flip", "c_new_tail_flip"]
    assert [x["item_id"] for x in info["blocked_flips"]] == ["c_flip_to_unknown", "c_flip_ungrounded"]
    assert info["preserved_grounding_regressions"] == ["c_grounding_regress"]


def test_coverage_closure_adjudicates_reinterpretation_and_retracts_contradicted_findings(tmp_path, monkeypatch):
    """End-to-end worker test (#2, #3, #13): re-reasoned claim fix survives, spurious flip is revised, and FP finding is retracted."""
    work = tmp_path / "work"
    repo = work / "source"
    repo.mkdir(parents=True)
    (repo / "a.c").write_text(
        "extern int sleep_helper(int lk);\n"
        "int fn_a(void) {\n  return 0;\n}\n"
        "int acquiresleep(int lk) {\n  return sleep_helper(lk);\n}\n",
        encoding="utf-8",
    )
    (repo / "b.c").write_text(
        "int sleep_helper(int lk) {\n  return lk;\n}\n",
        encoding="utf-8",
    )

    init_audit = _audit(repo, {"a.c": (1, 7)})
    closure_audit = _audit(repo, {"a.c": (1, 7), "b.c": (1, 3)})

    tasks = [
        {"id": "claim-01", "statement": "fn_a 返回 1。"},
        {"id": "claim-02", "statement": "sleep_helper 原样返回传入参数。"},
    ]
    family_meta = {"id": "demo", "name": "Demo OS", "domain_note": "demo", "language": "c"}

    init_report = {
        "overview": "init",
        "modules": [{"name": "m1", "summary": "s1", "file_paths": ["a.c"]}],
        "findings": [
            {
                "title": "acquiresleep 持锁睡眠死锁误报",
                "category": "concurrency",
                "location": "a.c:5-7",
                "description": "误以为 sleep_helper 不释放锁导致死锁。",
            },
            {
                "title": "旧误报待作者主动撤回",
                "category": "bug",
                "location": "a.c:2-4",
                "description": "首稿误读。",
            },
        ],
        "claims": [
            # Initial misinterpretation on already-read a.c:2-4 (wrongly says true)!
            {"item_id": "claim-01", "verdict": "true", "rationale": "misread fn_a as 1", "evidence_spans": ["a.c:2-4"]},
            {"item_id": "claim-02", "verdict": "false", "rationale": "premature guess", "evidence_spans": ["a.c:5-7"]},
        ],
    }
    closure_report = {
        "overview": "closure",
        "modules": [{"name": "m1", "summary": "s1", "file_paths": ["a.c", "b.c"]}],
        "retracted_findings": ["a.c:2-4"],
        "findings": [
            {
                "title": "sleep_helper 透传参数契约",
                "category": "contract",
                "location": "b.c:1-3",
                "description": "sleep_helper 直接返回 lk。",
            },
            {
                "title": "未实读虚构发现",
                "category": "bug",
                "location": "missing.c:1-3",
                "description": "应当被主机直接降级剔除。",
            },
        ],
        "claims": [
            # Re-reasons over already-read a.c:2-4 without new lines -> fixes verdict to false!
            {"item_id": "claim-01", "verdict": "false", "rationale": "fn_a actually returns 0", "evidence_spans": ["a.c:2-4"]},
            # New-file flip to true on b.c:1-3
            {"item_id": "claim-02", "verdict": "true", "rationale": "b.c returns lk", "evidence_spans": ["b.c:1-3"]},
        ],
    }

    def fake_run_batch_task(task, **kwargs):
        task.result_read_audit = init_audit
        return init_report

    def fake_verify_source_reads(task, prev, *a, **kw):
        task.result_read_audit = closure_audit
        task.read_evidence = {"last_reread_failed": False}
        return closure_report

    captured_claims_payload: list[list[dict]] = []
    captured_findings_payload: list[list[dict]] = []

    def fake_review(repo_arg, role, claims_payload, work_dir, timeout, batch_prefix, *, findings_payload=None):
        captured_claims_payload.append(claims_payload)
        captured_findings_payload.append(findings_payload or [])
        f_revs = []
        for fp in (findings_payload or []):
            is_fp = "死锁误报" in fp["title"]
            f_revs.append({
                "finding_id": fp["finding_id"],
                "verdict": "contradicted" if is_fp else "supported",
                "reason": "sleep_helper 已在 b.c 处理锁协议" if is_fp else "属实",
                "evidence_spans": ["b.c:1-3"],
            })
        return {
            "role": role,
            "reviews": [
                {"item_id": it["item_id"], "verdict": "supported", "reason": "checked", "evidence_spans": it["author_evidence_spans"]}
                for it in claims_payload
            ],
            "finding_reviews": f_revs,
        }, closure_audit

    monkeypatch.setattr(srr, "WORK", work)
    monkeypatch.setattr(srr, "run_batch_task", fake_run_batch_task)
    monkeypatch.setattr(srr, "verify_source_reads", fake_verify_source_reads)
    monkeypatch.setattr(srr, "run_review_session", fake_review)
    for env_key in (
        "AGENT_OPENCODE_SOURCE_CONFIG_DIR",
        "AGENT_OPENCODE_SOURCE_DATA_DIR",
        "AGENT_OPENCODE_DATA_ROOT",
        "AGENT_READ_AUDIT_DIR",
        "AGENT_CLAIM_REVIEW_DIR",
        "AGENT_RECALL_CHECK",
    ):
        monkeypatch.setenv(env_key, "")

    srr.run_method_worker(
        "coverage_state_driven", "demo", family_meta, tasks, "scripted", "http://127.0.0.1:1", LIMITS,
    )

    delivery = json.loads((work / "final-delivery.json").read_text(encoding="utf-8"))
    decisions = {d["item_id"]: d for d in delivery["decisions"]}
    # Re-reasoned correction on already-read code is NOT locked out (#13)!
    assert decisions["claim-01"]["final_prediction"] == "false"
    assert decisions["claim-02"]["final_prediction"] == "true"

    # Both bilateral versions were forwarded to the reviewer for adjudication!
    by_rev = {it["item_id"]: it for it in captured_claims_payload[0]}
    assert by_rev["claim-01"]["closure_verdict_history"][0]["status"] == "accepted_reinterpretation"
    assert by_rev["claim-01"]["closure_verdict_history"][0]["previous_verdict"] == "true"
    assert by_rev["claim-01"]["closure_verdict_history"][0]["new_verdict"] == "false"

    # Cross-file callee `b.c:1-3 (sleep_helper)` was automatically attached to acquiresleep finding review!
    fp_acq = next(fp for fp in captured_findings_payload[0] if "死锁误报" in fp["title"])
    assert "b.c:1-3 (sleep_helper)" in fp_acq["callee_functions"]

    # Author-retracted finding, unverified finding, AND reviewer-contradicted finding are ALL absent from final findings!
    final_titles = [f["title"] for f in delivery["findings"]]
    assert final_titles == ["sleep_helper 透传参数契约"]
    assert len(delivery["retracted_findings_by_review"]) == 1
    assert len(delivery["unverified_findings_demoted"]) == 1
    html_out = (work / "report.html").read_text(encoding="utf-8")
    assert "死锁误报" not in html_out and "旧误报待作者主动撤回" not in html_out


def test_module_claim_consistency_detects_chibios_contradiction_and_renders_html_warning():
    """Module summary affirming transitive PI while bound claim says `false` MUST emit warning (#15)."""
    report = {
        "overview": "ChibiOS RT 内核概览",
        "modules": [{
            "name": "互斥锁与优先级继承",
            "summary": "chMtxLockS 在互斥锁被占用且请求线程优先级更高时，沿 CH_STATE_WTMTX 等待链逐级传递提升持有者优先级。",
            "file_paths": ["os/rt/src/chmtx.c"],
        }],
        "findings": [],
        "claims": [{
            "item_id": "claim-01",
            "verdict": "false",
            "rationale": "认为中间节点优先级高时循环停止，传递不完整。",
            "evidence_spans": ["os/rt/src/chmtx.c:160-205"],
        }],
    }
    tasks_by_id = {
        "claim-01": "当高优先级线程请求已被占用的互斥锁，而该锁持有者自身又阻塞在另一把互斥锁上时，优先级提升会沿等待链逐级传递，而非仅提升直接持有者一层。"
    }
    warnings = srr.check_module_claim_consistency(report, tasks_by_id)
    assert len(warnings) == 1
    assert warnings[0]["kind"] == "affirmative_module_vs_false_claim"
    assert warnings[0]["item_id"] == "claim-01"

    cov = {
        "touched_impl_files": 1, "total_impl_files": 1, "impl_file_touch_recall": 1.0,
        "returned_functions": 1, "total_functions": 1, "function_recall": 1.0,
        "cross_file_closure_recall": 1.0, "full_graph_cross_file_recall": 1.0,
        "cross_file_edge_coread_recall": 1.0, "impl_line_recall": 1.0,
    }
    html = render_claim_first_html(
        {"name": "ChibiOS"}, "coverage_state_driven", report,
        {"claim-01": {"verified_spans": [{"path": "os/rt/src/chmtx.c", "ref": "os/rt/src/chmtx.c:160-205", "quote": "while (...)"}]}},
        {"claim-01": {"status": "supported", "final_prediction": "false"}},
        cov, cov, tasks_by_id=tasks_by_id, consistency_warnings=warnings,
    )
    assert "data-consistency-warning='claim-01'" in html
    assert "模块—命题一致性告警" in html

    # Once claim is aligned (`true`), consistency warning disappears!
    aligned = dict(report, claims=[dict(report["claims"][0], verdict="true")])
    assert srr.check_module_claim_consistency(aligned, tasks_by_id) == []


def test_decomposed_valid_delivery_vs_strict_zero_denial_and_common_cost_tradeoffs():
    """Fallback delivery on R2 budget denial MUST count in `valid_delivery_summary`, never silently zeroed (#1, #4, #8)."""
    fams = ["chibios", "contiki_ng"]
    per_run = []
    for fid in fams:
        # single_agent_self_check: contiki_ng zero denials; chibios had 1 R2 denial but valid R1 fallback delivery!
        sc_denied = 1 if fid == "chibios" else 0
        per_run.append({
            "family_id": fid,
            "method": "single_agent_self_check",
            "status": "budget_exhausted" if sc_denied else "completed",
            "valid_delivery": True,
            "budget_denied_requests": sc_denied,
            "correct": 6, "false_acceptances": 0, "false_rejections": 0, "abstentions": 0,
            "grounded_correct": 6, "exact_gold_cited_correct": 5, "ungrounded_claims": 0,
            "total_impl_files": 10, "actual_touched_impl_files": 10,
            "total_full_graph_cross_file_targets": 20, "total_cross_file_edge_coread_targets": 30,
            "author_coverage": {
                "touched_impl_files": 10, "total_impl_files": 10, "impl_file_touch_recall": 1.0,
                "impl_file_full_recall": 0.9, "function_recall": 0.85, "impl_line_recall": 0.88,
                "cross_file_closure_recall": 0.8, "full_graph_cross_file_returned": 15,
                "full_graph_cross_file_targets": 20, "full_graph_cross_file_recall": 0.75,
                "cross_file_edge_coread_returned": 18, "cross_file_edge_coread_targets": 30,
                "cross_file_edge_coread_recall": 0.60,
            },
            "open_discovery": {"span_hits": 2, "semantic_hits": 2, "verified_findings_count": 10,
                               "deduped_findings_count": 10, "unique_span_findings_count": 9, "ungrounded_findings_count": 0},
            "cost": {"requests": 45, "prompt_hit": 1_800_000, "prompt_miss": 180_000,
                     "completion_tokens": 15_000, "total_tokens": 1_995_000, "known_usd": 0.0828, "peak_prompt_tokens": 95_000},
            "wall_seconds": 180.0,
        })
        per_run.append({
            "family_id": fid,
            "method": "coverage_state_driven",
            "status": "completed",
            "valid_delivery": True,
            "budget_denied_requests": 0,
            "correct": 6, "false_acceptances": 0, "false_rejections": 0, "abstentions": 0,
            "grounded_correct": 6, "exact_gold_cited_correct": 4, "ungrounded_claims": 0,
            "total_impl_files": 10, "actual_touched_impl_files": 10,
            "total_full_graph_cross_file_targets": 20, "total_cross_file_edge_coread_targets": 30,
            "author_coverage": {
                "touched_impl_files": 10, "total_impl_files": 10, "impl_file_touch_recall": 1.0,
                "impl_file_full_recall": 0.7, "function_recall": 0.72, "impl_line_recall": 0.70,
                "cross_file_closure_recall": 0.9, "full_graph_cross_file_returned": 18,
                "full_graph_cross_file_targets": 20, "full_graph_cross_file_recall": 0.90,
                "cross_file_edge_coread_returned": 21, "cross_file_edge_coread_targets": 30,
                "cross_file_edge_coread_recall": 0.70,
            },
            "open_discovery": {"span_hits": 3, "semantic_hits": 3, "verified_findings_count": 20,
                               "deduped_findings_count": 20, "unique_span_findings_count": 18, "ungrounded_findings_count": 0},
            "cost": {"requests": 32, "prompt_hit": 500_000, "prompt_miss": 120_000,
                     "completion_tokens": 25_000, "total_tokens": 645_000, "known_usd": 0.0690, "peak_prompt_tokens": 42_000},
            "wall_seconds": 175.0,
        })
        for other in ("single_agent", "dual_review"):
            per_run.append({
                "family_id": fid, "method": other, "status": "completed", "valid_delivery": True,
                "budget_denied_requests": 0, "correct": 5, "false_acceptances": 0, "false_rejections": 1,
                "abstentions": 0, "grounded_correct": 5, "exact_gold_cited_correct": 3, "ungrounded_claims": 0,
                "total_impl_files": 10, "actual_touched_impl_files": 10,
                "total_full_graph_cross_file_targets": 20, "total_cross_file_edge_coread_targets": 30,
                "author_coverage": {
                    "touched_impl_files": 10, "total_impl_files": 10, "impl_file_touch_recall": 1.0,
                    "impl_file_full_recall": 0.8, "function_recall": 0.8, "impl_line_recall": 0.85,
                    "cross_file_closure_recall": 0.7, "full_graph_cross_file_returned": 14,
                    "full_graph_cross_file_targets": 20, "full_graph_cross_file_recall": 0.70,
                    "cross_file_edge_coread_returned": 18, "cross_file_edge_coread_targets": 30,
                    "cross_file_edge_coread_recall": 0.60,
                },
                "open_discovery": {"span_hits": 1, "semantic_hits": 1, "verified_findings_count": 8,
                                   "deduped_findings_count": 8, "unique_span_findings_count": 8, "ungrounded_findings_count": 0},
                "cost": {"requests": 25, "prompt_hit": 900_000, "prompt_miss": 80_000,
                         "completion_tokens": 8_000, "total_tokens": 988_000, "known_usd": 0.0390, "peak_prompt_tokens": 80_000},
                "wall_seconds": 110.0,
            })

    agg = aggregate_metrics(per_run, fams)
    sc = agg["by_method"]["single_agent_self_check"]
    assert sc["strict_zero_denial_families"] == "1/2"
    assert sc["valid_delivery_families"] == "2/2"
    assert sc["budget_denied_families"] == "1/2"
    assert sc["strict_zero_denial_summary"]["correct"] == 6
    assert sc["valid_delivery_summary"]["correct"] == 12
    assert sc["valid_delivery_summary"]["span_traceable_correct"] == 12

    h2h_sa = agg["common_valid_delivery_comparisons"]["single_agent"]["arms"]
    # Candidate uses fewer total tokens than single_agent, but higher USD and higher wall_seconds — both visible!
    assert h2h_sa["coverage_state_driven"]["total_tokens"] < h2h_sa["single_agent"]["total_tokens"]
    assert h2h_sa["coverage_state_driven"]["total_known_usd"] > h2h_sa["single_agent"]["total_known_usd"]
    assert h2h_sa["coverage_state_driven"]["total_wall_seconds"] > h2h_sa["single_agent"]["total_wall_seconds"]
    assert h2h_sa["coverage_state_driven"]["macro_cross_file_edge_coread_recall"] == 0.70


def test_single_factor_planner_ablation_invariants_and_blind_public_task_ids(tmp_path, monkeypatch):
    """Planner ablation arms MUST hold all non-planner factors strictly identical, and freeze() MUST blind task IDs (#5, #10, #12)."""
    import types

    ablation = srr.PLANNER_ABLATION_METHODS
    assert list(ablation) == [
        "sharded_sequential",
        "sharded_random_unread",
        "sharded_graph_hubs_only",
        "coverage_state_driven",
    ]
    non_planner_keys = ("bounded_initial", "self_check", "coverage_closure_rounds", "review_mode", "review_findings", "enable_revision")
    ref_cfg = {k: ablation["coverage_state_driven"][k] for k in non_planner_keys}
    for arm, cfg in ablation.items():
        assert {k: cfg[k] for k in non_planner_keys} == ref_cfg, f"Non-planner factor drifted on {arm}"
    assert [ablation[a]["planner_policy"] for a in ablation] == [
        "sequential_chunks", "random_unread", "graph_hubs_only", "evidence_state"
    ]

    # Build a hermetic mini OS family in tmp_path so unit tests run cleanly inside any sandbox.
    src_root = tmp_path / "mini_src"
    (src_root / "os").mkdir(parents=True)
    (src_root / "os/heap4.c").write_text("int coalesce_blocks(int x) {\n  return x + 1;\n}\n", encoding="utf-8")
    (src_root / "os/open_bug.c").write_text("int bad_bind(void) {\n  return -1;\n}\n", encoding="utf-8")
    fake_native = tmp_path / "fake_opencode"
    fake_native.write_bytes(b"opencode-stub-binary")

    fake_bc = types.SimpleNamespace(
        FAMILIES={"demo_os": {"name": "DemoOS", "domain_note": "demo kernel", "language": "c", "source_root": src_root}},
        collect_family_files=lambda fid: ["os/heap4.c", "os/open_bug.c"],
        BENCHMARK_ITEMS={
            "demo_os": [
                {
                    "id": f"demo_os-heap4-secret-hint-{i}",
                    "statement": f"命题 {i}：释放块时会执行相邻合并。",
                    "gold_label": (i % 2 == 1),
                    "gold_evidence": [["os/heap4.c", "coalesce_blocks"]],
                    "gold_rationale": "os/heap4.c:1-3",
                }
                for i in range(1, 7)
            ]
        },
        OPEN_DISCOVERY_TARGETS={
            "demo_os": [{
                "id": "demo-open-1",
                "path": "os/open_bug.c",
                "symbol": "bad_bind",
                "start_line": 1,
                "end_line": 3,
                "keyword_groups": [["bad_bind"], ["return", "-1"]],
                "forbidden_patterns": [],
            }]
        },
    )
    monkeypatch.setattr(srr, "_load_catalog", lambda: fake_bc)
    monkeypatch.setattr(srr, "NATIVE", fake_native)

    out = tmp_path / "ablation_frozen"
    res = srr.freeze(out, families=["demo_os"], suite="planner_ablation")
    assert res["suite"] == "planner_ablation"
    public_tasks = json.loads((out / "public/demo_os/tasks.json").read_text(encoding="utf-8"))
    # Public task IDs are strictly neutral claim-01..claim-06 with ZERO file/module hints (`heap4` never leaked)!
    assert [t["id"] for t in public_tasks] == [f"claim-{i:02d}" for i in range(1, 7)]
    assert "heap4" not in json.dumps(public_tasks, ensure_ascii=False)
    gold = json.loads((out / "gold/demo_os.json").read_text(encoding="utf-8"))
    assert [c["public_id"] for c in gold["claims"]] == [f"claim-{i:02d}" for i in range(1, 7)]
    obs_design = json.loads((out / "observed-design.json").read_text(encoding="utf-8"))
    assert obs_design["units"][0]["oracle"]["kind"] == "source_inspected_catalog"
    proposal = json.loads((out / "proposal.json").read_text(encoding="utf-8"))
    verified = verify_frozen_study(out, "observed", proposal)
    assert verified["study_id"] == "planner-ablation-audit-observed"


def test_real_run_review_session_with_finding_reviews_and_partial_aux_spans(tmp_path, monkeypatch):
    """Regression for Study-07 bug: real `run_review_session` MUST pass `expected_finding_ids`
    into post-run `validate_review_shape`, accept claims/findings with >=1 verified span even when
    an auxiliary span is unverified, and demote items with 0 verified spans to `insufficient`.
    """
    worker_dir = tmp_path / "worker"
    repo = worker_dir / "source"
    repo.mkdir(parents=True)
    (repo / "mtx.c").write_text("int lock_mtx(int x) {\n  return x + 1;\n}\n", encoding="utf-8")
    (repo / "aux.c").write_text("int helper_a(void) {\n  return 0;\n}\nint helper_b(void) {\n  return 1;\n}\n", encoding="utf-8")

    # Reviewer actually read `mtx.c:1-3` and `aux.c:1-3`, NOT `aux.c:4-6`.
    rev_audit = _audit(repo, {"mtx.c": (1, 3), "aux.c": (1, 3)})

    def fake_batch_task(task, schema_hint="", timeout=60):
        raw = {
            "reviews": [
                {
                    "item_id": "claim-01",
                    "verdict": "supported",
                    "reason": "主跨度已实读核验，附带一条未完整读取的辅助跨度。",
                    "evidence_spans": ["mtx.c:1-3", "aux.c:4-6"],
                },
                {
                    "item_id": "claim-02",
                    "verdict": "supported",
                    "reason": "未读取任何有效跨度，应降级为 insufficient。",
                    "evidence_spans": ["aux.c:4-6"],
                },
            ],
            "finding_reviews": [
                {
                    "finding_id": "finding-00",
                    "verdict": "contradicted",
                    "reason": "主反例跨度已实读核验，证明属于误报。",
                    "evidence_spans": ["mtx.c:1-3", "aux.c:4-6"],
                },
                {
                    "finding_id": "finding-01",
                    "verdict": "supported",
                    "reason": "已实读核验该发现成立。",
                    "evidence_spans": ["aux.c:1-3"],
                },
            ],
        }
        assert task.cache_validator(raw) is True
        task.result_read_audit = rev_audit
        return raw

    monkeypatch.setattr(srr, "run_batch_task", fake_batch_task)
    rc, ac = srr.run_review_session(
        repo,
        "counterexample",
        [
            {"item_id": "claim-01", "statement": "S1", "author_verdict": "true"},
            {"item_id": "claim-02", "statement": "S2", "author_verdict": "false"},
        ],
        worker_dir / "reviews",
        60,
        "reg-test",
        findings_payload=[
            {"finding_id": "finding-00", "_orig_index": 0, "category": "bug", "title": "FP", "location": "mtx.c:1-3", "description": "d0"},
            {"finding_id": "finding-01", "_orig_index": 1, "category": "bug", "title": "TP", "location": "aux.c:1-3", "description": "d1"},
        ],
    )
    assert rc is not None, "run_review_session returned None when finding_reviews were present!"
    assert ac is rev_audit
    by_c = {r["item_id"]: r for r in rc["reviews"]}
    assert by_c["claim-01"]["verdict"] == "supported"
    assert [s["ref"] for s in by_c["claim-01"]["verified_spans"]] == ["mtx.c:1-3"]
    assert len(by_c["claim-01"]["span_errors"]) == 1
    assert by_c["claim-02"]["verdict"] == "insufficient"

    by_f = {f["finding_id"]: f for f in rc["finding_reviews"]}
    assert by_f["finding-00"]["verdict"] == "contradicted"
    assert [s["ref"] for s in by_f["finding-00"]["verified_spans"]] == ["mtx.c:1-3"]
    assert by_f["finding-01"]["verdict"] == "supported"

    # Also test end-to-end inside `run_method_worker` WITHOUT mocking `run_review_session`,
    # AND verify `min_closure_reserve = 24` skips closure when 44/60 requests were already used!
    author_audit = _audit(repo, {"mtx.c": (1, 3), "aux.c": (1, 6)})

    def fake_worker_batch(task, schema_hint="", timeout=60):
        if "review-counterexample" in task.batch_id:
            out = {
                "reviews": [{
                    "item_id": "claim-01",
                    "verdict": "supported",
                    "reason": "源码核验一致。",
                    "evidence_spans": ["mtx.c:1-3"],
                }],
                "finding_reviews": [
                    {
                        "finding_id": "finding-00",
                        "verdict": "contradicted",
                        "reason": "核实为误报。",
                        "evidence_spans": ["mtx.c:1-3", "aux.c:4-6"],
                    },
                    {
                        "finding_id": "finding-01",
                        "verdict": "supported",
                        "reason": "核实成立。",
                        "evidence_spans": ["aux.c:1-3"],
                    },
                ],
            }
            assert task.cache_validator(out) is True
            task.result_read_audit = rev_audit
            return out
        rep = {
            "overview": "端到端无 mock run_review_session 回归测试架构总览。",
            "modules": [{"name": "mtx", "summary": "互斥锁模块。", "file_paths": ["mtx.c", "aux.c"]}],
            "findings": [
                {"title": "误报缺陷", "category": "bug", "location": "mtx.c:1-3", "description": "误报。"},
                {"title": "真实缺陷", "category": "bug", "location": "aux.c:1-3", "description": "真实。"},
            ],
            "claims": [{
                "item_id": "claim-01",
                "verdict": "true",
                "rationale": "lock_mtx 返回 x+1。",
                "evidence_spans": ["mtx.c:1-3"],
            }],
        }
        assert task.cache_validator(rep) is True
        task.result_read_audit = author_audit
        return rep

    monkeypatch.setattr(srr, "WORK", worker_dir)
    monkeypatch.setattr(srr, "run_batch_task", fake_worker_batch)
    monkeypatch.setattr(srr, "verify_source_reads", lambda task, prev, *a, **kw: prev)
    for env_key in (
        "AGENT_OPENCODE_SOURCE_CONFIG_DIR", "AGENT_OPENCODE_SOURCE_DATA_DIR",
        "AGENT_OPENCODE_DATA_ROOT", "AGENT_READ_AUDIT_DIR",
        "AGENT_CLAIM_REVIEW_DIR", "AGENT_RECALL_CHECK",
    ):
        monkeypatch.setenv(env_key, "")

    w_stats = {"requests": 44}  # remaining = 60 - 44 = 16 < 24 -> skips closure to reserve for review!
    srr.run_method_worker(
        "coverage_state_driven",
        "demo",
        {"id": "demo", "name": "DemoOS", "domain_note": "demo", "language": "c"},
        [{"id": "claim-01", "statement": "lock_mtx 返回 x+1。"}],
        "scripted",
        "http://127.0.0.1:1",
        LIMITS,
        worker_stats=w_stats,
    )
    fd = json.loads((worker_dir / "final-delivery.json").read_text(encoding="utf-8"))
    assert fd["decisions"][0]["final_prediction"] == "true"
    assert fd["decisions"][0]["review_status"] == "supported"
    assert len(fd["retracted_findings_by_review"]) == 1
    assert fd["retracted_findings_by_review"][0]["title"] == "误报缺陷"
    assert [f["title"] for f in fd["findings"]] == ["真实缺陷"]
    assert any(a["action"] == "coverage_closure_skipped_for_verification_reserve" for a in fd["actions"])
    rev_act = next(a for a in fd["actions"] if a["action"] == "targeted_counterexample_review")
    assert rev_act["findings_reviewed"] == 2
    assert rev_act["findings_retracted_by_review"] == 1


@pytest.mark.parametrize("failure_kind", ["bad_finding_chibios", "bad_module_freertos"])
def test_failed_closure_preserves_author_reads_advances_round2_and_rejects_bad_report(tmp_path, monkeypatch, failure_kind):
    """Regression for Study07b chibios/freertos sharded_graph_hubs_only round-1 format failures:
    - invalid report MUST remain rejected;
    - genuine author reads from round 1 MUST be preserved in merged_author_audit and coverage;
    - round 2 planner MUST NOT re-dispatch the exact targets already read in failed round 1;
    - reviewer, json-repair, and source-hash-mismatched receipts MUST NOT enter author reads;
    - failed round-1 reads MUST NOT retroactively ground an ungrounded claim from round 0.
    """
    from types import SimpleNamespace
    from oskernel_agent.engines import llm_batch

    work = tmp_path / "work"
    repo = work / "source"
    repo.mkdir(parents=True)
    # Four distinct C files so graph_hubs_only has clear multi-round targets.
    (repo / "a.c").write_text("int fn_a(void) {\n  return 1;\n}\n", encoding="utf-8")
    (repo / "b.c").write_text("int fn_b(void) {\n  return 2;\n}\n", encoding="utf-8")
    (repo / "c.c").write_text("int fn_c(void) {\n  return 3;\n}\n", encoding="utf-8")
    (repo / "d.c").write_text("int fn_d(void) {\n  return 4;\n}\n", encoding="utf-8")
    (repo / "e.c").write_text("int fn_e(void) {\n  return 5;\n}\n", encoding="utf-8")

    def _stream_for(files_to_read: list[str], report_obj: dict | None, output_path: Path, session_id: str) -> str:
        events = []
        for idx, rel in enumerate(files_to_read):
            lines = (repo / rel).read_text(encoding="utf-8").splitlines()
            body = "\n".join(f"{n}: {lines[n - 1]}" for n in range(1, len(lines) + 1))
            events.append({
                "type": "tool_use", "sessionID": session_id,
                "part": {
                    "type": "tool", "callID": f"c{idx}", "tool": "read",
                    "state": {"status": "completed", "input": {},
                              "output": f"<path>{repo / rel}</path>\n<content>\n{body}\n</content>"},
                },
            })
        if report_obj is not None:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(json.dumps(report_obj, ensure_ascii=False), encoding="utf-8")
            events.append({
                "type": "tool_use", "sessionID": session_id,
                "part": {
                    "type": "tool", "callID": "w1", "tool": "os-kernel-tools_write_report",
                    "state": {"status": "completed", "input": {"output_path": str(output_path)},
                              "output": f"[完成] 报告已保存到 {output_path}。"},
                },
            })
        events.append({"type": "step_finish", "sessionID": session_id, "part": {"reason": "stop"}})
        return "\n".join(json.dumps(e, ensure_ascii=False) for e in events)

    tasks = [
        {"id": "claim-01", "statement": "fn_a 返回 1。"},
        {"id": "claim-02", "statement": "fn_b 返回 2。"},
    ]
    init_report = {
        "overview": "初始报告",
        "modules": [{"name": "core", "summary": "初始模块", "file_paths": ["a.c"]}],
        "findings": [],
        "claims": [
            {"item_id": "claim-01", "verdict": "true", "rationale": "已读 a.c", "evidence_spans": ["a.c:1-3"]},
            # Deliberately cites b.c without reading b.c in round 0; failed round 1 will read b.c!
            {"item_id": "claim-02", "verdict": "true", "rationale": "未读 b.c 猜测", "evidence_spans": ["b.c:1-3"]},
        ],
    }
    if failure_kind == "bad_finding_chibios":
        bad_round1_report = {
            "overview": "坏报告1",
            "modules": [{"name": "core", "summary": "m", "file_paths": ["a.c", "b.c"]}],
            "findings": [{"title": "非法换行\n标题", "category": "bug", "location": "b.c:1-3", "description": "应被拒收"}],
            "claims": init_report["claims"],
        }
    else:
        bad_round1_report = {
            "overview": "坏报告2",
            "modules": [{"name": "core", "summary": "m", "file_paths": ['b.c" "c.c']}],
            "findings": [],
            "claims": init_report["claims"],
        }
    good_round2_report = {
        "overview": "第二轮有效报告",
        "modules": [{"name": "core", "summary": "包含 c.c", "file_paths": ["a.c", "c.c"]}],
        "findings": [{"title": "第二轮有效发现", "category": "contract", "location": "c.c:1-3", "description": "fn_c 返回 3。"}],
        "claims": [
            {"item_id": "claim-01", "verdict": "true", "rationale": "已读 a.c", "evidence_spans": ["a.c:1-3"]},
            {"item_id": "claim-02", "verdict": "true", "rationale": "仍未在有效轮读 b.c", "evidence_spans": ["b.c:1-3"]},
        ],
    }

    planned_paths_by_round: list[list[str]] = []
    orig_plan = srr.plan_coverage_closure

    def spy_plan(repo_arg, audit_arg, graph_arg, **kwargs):
        # Limit to 2 ranges so round 1 plans b.c+c.c (or b.c+...) and round 2 MUST advance to remaining files!
        kwargs["max_ranges"] = 1
        out = orig_plan(repo_arg, audit_arg, graph_arg, **kwargs)
        planned_paths_by_round.append([t["path"] for t in out["targets"]])
        return out

    w_stats = {"requests": 0}
    real_run_once = llm_batch._run_opencode_once

    def fake_run_process(cmd, **kwargs):
        w_stats["requests"] += 1
        prompt = kwargs["stdin"].read().decode("utf-8") if kwargs.get("stdin") else ""
        import re as _re
        if "REVIEW_OUTPUT=" in prompt:
            out_p = Path(_re.search(r"REVIEW_OUTPUT=(/[^\s]+)", prompt).group(1))
            rev_obj = {
                "reviews": [{"item_id": "claim-01", "verdict": "supported", "reason": "ok", "evidence_spans": ["a.c:1-3"]}],
                "finding_reviews": [{"finding_id": "finding-00", "verdict": "supported", "reason": "ok", "evidence_spans": ["c.c:1-3"]}],
            }
            # Reviewer reads e.c too — e.c MUST NEVER leak into author coverage!
            return SimpleNamespace(stdout=_stream_for(["a.c", "c.c", "e.c"], rev_obj, out_p, "s_rev"), stderr="", returncode=0)
        out_p = Path(_re.search(r"BENCH_OUTPUT=(/[^\s]+)", prompt).group(1))
        if out_p.name == "report.json":
            return SimpleNamespace(stdout=_stream_for(["a.c"], init_report, out_p, "s_init"), stderr="", returncode=0)
        if out_p.name == "closure-1.json":
            return SimpleNamespace(stdout=_stream_for(["b.c"], bad_round1_report, out_p, "s_c1"), stderr="", returncode=0)
        if out_p.name == "closure-2.json":
            return SimpleNamespace(stdout=_stream_for(["c.c"], good_round2_report, out_p, "s_c2"), stderr="", returncode=0)
        if out_p.name == "revision.json":
            # Revision fails validation so claim-02 stays ungrounded & demoted!
            return SimpleNamespace(stdout=_stream_for([], {"bad": True}, out_p, "s_revise"), stderr="", returncode=0)
        raise AssertionError(f"Unexpected output path {out_p}")

    def wrapped_run_once(task, timeout):
        res = real_run_once(task, timeout)
        if task.batch_id.endswith("-closure-1-read-1"):
            # Inject a json-repair audit reading d.c and a stale-hash audit reading e.c: BOTH must be excluded!
            rep_audit = _audit(repo, {"d.c": (1, 3)})
            rep_audit["batch_id"] = f"{task.batch_id}-repair"
            rep_audit["run_id"] = "repair-run"
            stale_audit = _audit(repo, {"e.c": (1, 3)})
            stale_audit["batch_id"] = task.batch_id
            stale_audit["run_id"] = "stale-hash-run"
            stale_audit["files"][0]["sha256"] = "0" * 64
            task.read_audit_runs.extend([rep_audit, stale_audit])
        return res

    monkeypatch.setattr(srr, "WORK", work)
    monkeypatch.setattr(srr, "plan_coverage_closure", spy_plan)
    monkeypatch.setattr(llm_batch, "_run_process", fake_run_process)
    monkeypatch.setattr(llm_batch, "_run_opencode_once", wrapped_run_once)
    monkeypatch.setattr(llm_batch, "_opencode_env", lambda task: {})
    for env_key in (
        "AGENT_OPENCODE_SOURCE_CONFIG_DIR", "AGENT_OPENCODE_SOURCE_DATA_DIR",
        "AGENT_OPENCODE_DATA_ROOT", "AGENT_READ_AUDIT_DIR",
        "AGENT_CLAIM_REVIEW_DIR", "AGENT_RECALL_CHECK",
    ):
        monkeypatch.setenv(env_key, "")

    srr.run_method_worker(
        "sharded_graph_hubs_only",
        "demo",
        {"id": "demo", "name": "DemoOS", "domain_note": "demo", "language": "c"},
        tasks,
        "scripted",
        "http://127.0.0.1:1",
        LIMITS,
        worker_stats=w_stats,
    )

    fd = json.loads((work / "final-delivery.json").read_text(encoding="utf-8"))
    closure_acts = [a for a in fd["actions"] if a["action"] == "coverage_closure"]
    assert len(closure_acts) == 2
    assert closure_acts[0]["accepted"] is False
    assert closure_acts[0]["report_changed"] is False
    assert closure_acts[0]["preserved_failed_author_read_audits"] == 1
    assert closure_acts[1]["accepted"] is True

    # Round 1 planned b.c and read b.c (despite format rejection); round 2 MUST advance to c.c, NOT repeat b.c!
    assert planned_paths_by_round[0] == ["b.c"]
    assert planned_paths_by_round[1] == ["c.c"]

    # Invalid round-1 report was rejected (never entered final findings/modules).
    assert [f["title"] for f in fd["findings"]] == ["第二轮有效发现"]
    assert all('"' not in p for p in fd["module_file_paths"])

    # Author coverage includes a.c (init), b.c (failed closure-1), c.c (closure-2),
    # and EXCLUDES d.c (json-repair) and e.c (reviewer & stale-hash)!
    author_paths = sorted(f["path"] for f in fd["merged_author_audit"]["files"])
    assert author_paths == ["a.c", "b.c", "c.c"]
    accepted_paths = sorted(f["path"] for f in fd["merged_accepted_author_audit"]["files"])
    assert accepted_paths == ["a.c", "c.c"]

    # Failed round-1 read of b.c MUST NOT retroactively ground claim-02 from round 0!
    dec = {d["item_id"]: d for d in fd["decisions"]}
    assert dec["claim-01"]["final_prediction"] == "true"
    assert dec["claim-02"]["grounded"] is False
    assert dec["claim-02"]["final_prediction"] == "unknown"

    # Requests from failed round 1 were still counted.
    assert w_stats["requests"] >= 4


def test_failed_self_check_preserves_author_reads_and_keeps_r1_fallback(tmp_path, monkeypatch):
    work = tmp_path / "work"
    repo = work / "source"
    repo.mkdir(parents=True)
    (repo / "a.c").write_text("int fn_a(void) {\n  return 1;\n}\n", encoding="utf-8")
    (repo / "b.c").write_text("int fn_b(void) {\n  return 2;\n}\n", encoding="utf-8")
    audit_a = _audit(repo, {"a.c": (1, 3)})
    audit_b = _audit(repo, {"b.c": (1, 3)})
    audit_b["run_id"] = "sc-r2"
    r1_report = {
        "overview": "R1 有效报告",
        "modules": [{"name": "core", "summary": "R1", "file_paths": ["a.c"]}],
        "findings": [{"title": "R1发现", "category": "contract", "location": "a.c:1-3", "description": "R1"}],
        "claims": [{"item_id": "claim-01", "verdict": "true", "rationale": "未读b.c", "evidence_spans": ["b.c:1-3"]}],
    }

    def fake_batch(task, **kwargs):
        if task.batch_id.endswith("-selfcheck"):
            task.read_audit_runs.append(audit_b)
            task.result_read_audit = None
            return {"_error": "llm_batch_failed"}
        task.read_audit_runs.append(audit_a)
        task.result_read_audit = audit_a
        return r1_report

    monkeypatch.setattr(srr, "WORK", work)
    monkeypatch.setattr(srr, "run_batch_task", fake_batch)
    for env_key in (
        "AGENT_OPENCODE_SOURCE_CONFIG_DIR", "AGENT_OPENCODE_SOURCE_DATA_DIR",
        "AGENT_OPENCODE_DATA_ROOT", "AGENT_READ_AUDIT_DIR",
        "AGENT_CLAIM_REVIEW_DIR", "AGENT_RECALL_CHECK",
    ):
        monkeypatch.setenv(env_key, "")

    srr.run_method_worker(
        "single_agent_self_check", "demo",
        {"id": "demo", "name": "DemoOS", "domain_note": "demo", "language": "c"},
        [{"id": "claim-01", "statement": "fn_b 返回 2。"}],
        "scripted", "http://127.0.0.1:1", LIMITS,
    )
    fd = json.loads((work / "final-delivery.json").read_text(encoding="utf-8"))
    sc_act = next(a for a in fd["actions"] if a["action"] == "blind_self_check")
    assert sc_act["accepted"] is False
    assert sc_act["preserved_failed_author_read_audits"] == 1
    assert sorted(f["path"] for f in fd["merged_author_audit"]["files"]) == ["a.c", "b.c"]
    assert sorted(f["path"] for f in fd["merged_accepted_author_audit"]["files"]) == ["a.c"]
    # R1 claim citing b.c stays ungrounded despite failed R2 reading b.c.
    assert fd["decisions"][0]["grounded"] is False


def test_mixed_review_spans_keep_verdict_and_surface_span_errors(tmp_path, monkeypatch):
    work = tmp_path / "work"
    repo = work / "source"
    repo.mkdir(parents=True)
    (repo / "a.c").write_text("int fn_a(void) {\n  return 1;\n}\n", encoding="utf-8")
    (repo / "b.c").write_text("int fn_b(void) {\n  return 2;\n}\n", encoding="utf-8")
    author_audit = _audit(repo, {"a.c": (1, 3), "b.c": (1, 3)})
    rev_audit = _audit(repo, {"a.c": (1, 3)})  # reviewer did NOT read b.c

    def fake_batch(task, **kwargs):
        if "review-counterexample" in task.batch_id:
            task.result_read_audit = rev_audit
            return {
                "reviews": [{
                    "item_id": "claim-01", "verdict": "supported", "reason": "a.c 已证实，附带未读 b.c。",
                    "evidence_spans": ["a.c:1-3", "b.c:1-3"],
                }],
                "finding_reviews": [{
                    "finding_id": "finding-00", "verdict": "contradicted", "reason": "a.c 已反驳，附带未读 b.c。",
                    "evidence_spans": ["a.c:1-3", "b.c:1-3"],
                }],
            }
        task.result_read_audit = author_audit
        return {
            "overview": "demo",
            "modules": [{"name": "core", "summary": "m", "file_paths": ["a.c", "b.c"]}],
            "findings": [{"title": "误报", "category": "bug", "location": "a.c:1-3", "description": "bad"}],
            "claims": [{"item_id": "claim-01", "verdict": "true", "rationale": "ok", "evidence_spans": ["a.c:1-3"]}],
        }

    monkeypatch.setattr(srr, "WORK", work)
    monkeypatch.setattr(srr, "run_batch_task", fake_batch)
    monkeypatch.setattr(srr, "verify_source_reads", lambda task, prev, *a, **kw: prev)
    for env_key in (
        "AGENT_OPENCODE_SOURCE_CONFIG_DIR", "AGENT_OPENCODE_SOURCE_DATA_DIR",
        "AGENT_OPENCODE_DATA_ROOT", "AGENT_READ_AUDIT_DIR",
        "AGENT_CLAIM_REVIEW_DIR", "AGENT_RECALL_CHECK",
    ):
        monkeypatch.setenv(env_key, "")

    srr.run_method_worker(
        "coverage_state_driven", "demo",
        {"id": "demo", "name": "DemoOS", "domain_note": "demo", "language": "c"},
        [{"id": "claim-01", "statement": "fn_a 返回 1。"}],
        "scripted", "http://127.0.0.1:1", LIMITS, worker_stats={"requests": 44},
    )
    fd = json.loads((work / "final-delivery.json").read_text(encoding="utf-8"))
    assert fd["decisions"][0]["final_prediction"] == "true"
    assert len(fd["decisions"][0]["review_span_errors"]) == 1
    assert len(fd["retracted_findings_by_review"][0]["span_errors"]) == 1
    rev_act = next(a for a in fd["actions"] if a["action"] == "targeted_counterexample_review")
    assert rev_act["mixed_evidence_claim_reviews"] == 1
    assert rev_act["mixed_evidence_finding_reviews"] == 1
    html_out = (work / "report.html").read_text(encoding="utf-8")
    assert "附带引用未通过完整函数/行读源校验" in html_out


def test_targeted_subset_freeze_and_unrounded_usd_aggregation(tmp_path, monkeypatch):
    import types

    src_root = tmp_path / "mini_src"
    (src_root / "os").mkdir(parents=True)
    (src_root / "os/heap4.c").write_text("int coalesce_blocks(int x) {\n  return x + 1;\n}\n", encoding="utf-8")
    (src_root / "os/open_bug.c").write_text("int bad_bind(void) {\n  return -1;\n}\n", encoding="utf-8")
    fake_native = tmp_path / "fake_opencode"
    fake_native.write_bytes(b"opencode-stub-binary")
    fake_bc = types.SimpleNamespace(
        FAMILIES={"demo_os": {"name": "DemoOS", "domain_note": "demo", "language": "c", "source_root": src_root}},
        collect_family_files=lambda fid: ["os/heap4.c", "os/open_bug.c"],
        BENCHMARK_ITEMS={
            "demo_os": [{
                "id": f"demo-{i}", "statement": f"命题 {i}", "gold_label": (i % 2 == 1),
                "gold_evidence": [["os/heap4.c", "coalesce_blocks"]], "gold_rationale": "os/heap4.c:1-3",
            } for i in range(1, 7)]
        },
        OPEN_DISCOVERY_TARGETS={
            "demo_os": [{
                "id": "demo-open-1", "path": "os/open_bug.c", "symbol": "bad_bind",
                "start_line": 1, "end_line": 3, "keyword_groups": [["bad_bind"], ["-1"]], "forbidden_patterns": [],
            }]
        },
    )
    monkeypatch.setattr(srr, "_load_catalog", lambda: fake_bc)
    monkeypatch.setattr(srr, "NATIVE", fake_native)

    out = tmp_path / "targeted_frozen"
    res = srr.freeze(out, families=["demo_os"], suite="planner_ablation", methods=["sharded_graph_hubs_only"])
    assert res["targeted_subset"] is True
    assert res["methods"] == ["sharded_graph_hubs_only"]
    assert res["total_runs"] == 1
    proposal = json.loads((out / "proposal.json").read_text(encoding="utf-8"))
    verified = verify_frozen_study(out, "observed", proposal)
    assert verified["study_id"] == "planner-ablation-audit-observed"
    # Invalid method rejected by freeze and verify_frozen_study.
    with pytest.raises(ValueError):
        srr.freeze(tmp_path / "bad_subset", families=["demo_os"], suite="planner_ablation", methods=["single_agent"])

    # Aggregate USD uses unrounded token components when present (avoids per-run rounding drift).
    per_run = [
        {"family_id": "demo_os", "method": "sharded_graph_hubs_only", "status": "completed", "valid_delivery": True,
         "cost": {"requests": 1, "prompt_hit": 1000, "prompt_miss": 1000, "completion_tokens": 12,
                  "total_tokens": 2012, "known_usd": 0.00032}, "wall_seconds": 1.0},
        {"family_id": "demo_os", "method": "sharded_graph_hubs_only", "status": "completed", "valid_delivery": True,
         "cost": {"requests": 1, "prompt_hit": 1000, "prompt_miss": 1000, "completion_tokens": 12,
                  "total_tokens": 2012, "known_usd": 0.00032}, "wall_seconds": 1.0},
    ]
    # Exact per-run USD is 0.0003204 -> rounds to 0.00032; exact 2-run sum is 0.0006408 -> rounds to 0.00064;
    # test with 0.000324 each (rounds to 0.00032, sum of rounded = 0.00064, true sum = 0.000648 -> 0.00065)!
    per_run[0]["cost"].update(prompt_hit=0, prompt_miss=1000, completion_tokens=20, known_usd=0.00032)
    per_run[1]["cost"].update(prompt_hit=0, prompt_miss=1000, completion_tokens=20, known_usd=0.00032)
    agg = aggregate_metrics(per_run, ["demo_os"], method_ids=["sharded_graph_hubs_only"])
    # 2000*0.30/1e6 + 40*1.20/1e6 = 0.0006 + 0.000048 = 0.000648 -> 0.00065 (vs 0.00064 from summing rounded!)
    assert agg["by_method"]["sharded_graph_hubs_only"]["total_known_usd"] == 0.00065


def test_closure_delta_validation_merge_and_failed_round_preservation(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from oskernel_agent.engines import llm_batch

    # 1. Shape validation checks.
    assert srr.validate_closure_delta_shape({"findings": []}, ["c1", "c2"]) is True
    assert srr.validate_closure_delta_shape({
        "findings": [{"title": "新发现", "category": "bug", "location": "b.c:1-3", "description": "真实缺陷。"}],
        "new_modules": [{"name": "m2", "summary": "s2", "file_paths": ["b.c"]}],
        "updated_claims": [{"item_id": "c2", "verdict": "false", "rationale": "实读 b.c", "evidence_spans": ["b.c:1-3"]}],
        "retracted_findings": ["a.c:1-3"],
    }, ["c1", "c2"]) is True
    assert srr.validate_closure_delta_shape({"findings": [], "claims": []}, ["c1"]) is not True
    assert srr.validate_closure_delta_shape({"findings": [], "modules": []}, ["c1"]) is not True
    assert srr.validate_closure_delta_shape({
        "findings": [],
        "updated_claims": [{"item_id": "unknown-id", "verdict": "true", "rationale": "x", "evidence_spans": ["a.c:1-2"]}],
    }, ["c1"]) is not True

    # 2. End-to-end worker test for closure_delta_coalesced:
    #    - Round 1 emits delta JSON (updates ONLY claim-02, adds finding + new_module, omits overview & claim-01)
    #    - Round 2 fails validation (uses legacy "claims" key) -> rejected, while its valid read of c.c is preserved!
    work = tmp_path / "work_delta"
    repo = work / "source"
    repo.mkdir(parents=True)
    (repo / "a.c").write_text("int fn_a(void) {\n  return 1;\n}\n", encoding="utf-8")
    (repo / "b.c").write_text("int fn_b(void) {\n  return 2;\n}\n", encoding="utf-8")
    (repo / "c.c").write_text("int fn_c(void) {\n  return 3;\n}\n", encoding="utf-8")
    (repo / "d.c").write_text("int fn_d(void) {\n  return 4;\n}\n", encoding="utf-8")

    def _stream_for(files_to_read: list[str], report_obj: dict, output_path: Path, session_id: str) -> str:
        events = []
        for idx, rel in enumerate(files_to_read):
            lines = (repo / rel).read_text(encoding="utf-8").splitlines()
            body = "\n".join(f"{n}: {lines[n - 1]}" for n in range(1, len(lines) + 1))
            events.append({
                "type": "tool_use", "sessionID": session_id,
                "part": {
                    "type": "tool", "callID": f"c{idx}", "tool": "read",
                    "state": {"status": "completed", "input": {},
                              "output": f"<path>{repo / rel}</path>\n<content>\n{body}\n</content>"},
                },
            })
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report_obj, ensure_ascii=False), encoding="utf-8")
        events.append({
            "type": "tool_use", "sessionID": session_id,
            "part": {
                "type": "tool", "callID": "w1", "tool": "os-kernel-tools_write_report",
                "state": {"status": "completed", "input": {"output_path": str(output_path)},
                          "output": f"[完成] 报告已保存到 {output_path}。"},
            },
        })
        events.append({"type": "step_finish", "sessionID": session_id, "part": {"reason": "stop"}})
        return "\n".join(json.dumps(e, ensure_ascii=False) for e in events)

    tasks = [
        {"id": "claim-01", "statement": "fn_a 返回 1。"},
        {"id": "claim-02", "statement": "fn_b 返回 99。"},
    ]
    init_report = {
        "overview": "初始总览必须被完整保留。",
        "modules": [{"name": "mod-a", "summary": "包含 a.c", "file_paths": ["a.c"]}],
        "findings": [{"title": "初始发现", "category": "contract", "location": "a.c:1-3", "description": "a 返回 1。"}],
        "claims": [
            {"item_id": "claim-01", "verdict": "true", "rationale": "已读 a.c", "evidence_spans": ["a.c:1-3"]},
            {"item_id": "claim-02", "verdict": "unknown", "rationale": "尚未读 b.c", "evidence_spans": []},
        ],
    }
    delta_r1 = {
        "findings": [{"title": "b.c 新发现", "category": "bug", "location": "b.c:1-3", "description": "fn_b 返回 2 而非 99。"}],
        "new_modules": [{"name": "mod-b", "summary": "新增 b.c 模块", "file_paths": ["b.c"]}],
        "updated_claims": [
            {"item_id": "claim-02", "verdict": "false", "rationale": "实读 b.c 返回 2", "evidence_spans": ["b.c:1-3"]},
        ],
        "retracted_findings": [],
    }
    bad_delta_r2 = {
        "findings": [{"title": "非法格式", "category": "bug", "location": "c.c:1-3", "description": "使用了错误 claims 字段"}],
        "claims": [],
    }
    delta_r3 = {
        "findings": [{"title": "d.c 新发现", "category": "contract", "location": "d.c:1-3", "description": "fn_d 返回 4。"}],
        "new_modules": [],
        "updated_claims": [],
        "retracted_findings": [],
    }

    orig_plan = srr.plan_coverage_closure
    seen_plan_kwargs: list[dict] = []

    def spy_plan(repo_arg, audit_arg, graph_arg, **kwargs):
        seen_plan_kwargs.append(dict(kwargs))
        # Restrict to 1 file per round in this tiny 4-file fixture so all 3 closure rounds execute deterministically.
        kwargs["max_files_per_batch"] = 1
        return orig_plan(repo_arg, audit_arg, graph_arg, **kwargs)

    seen_prompts: dict[str, str] = {}

    def fake_run_process(cmd, **kwargs):
        import re as _re
        prompt = kwargs["stdin"].read().decode("utf-8") if kwargs.get("stdin") else ""
        if "REVIEW_OUTPUT=" in prompt:
            out_p = Path(_re.search(r"REVIEW_OUTPUT=(/[^\s]+)", prompt).group(1))
            rev_obj = {
                "reviews": [
                    {"item_id": "claim-01", "verdict": "supported", "reason": "ok", "evidence_spans": ["a.c:1-3"]},
                    {"item_id": "claim-02", "verdict": "supported", "reason": "ok", "evidence_spans": ["b.c:1-3"]},
                ],
                "finding_reviews": [
                    {"finding_id": "finding-00", "verdict": "supported", "reason": "ok", "evidence_spans": ["b.c:1-3"]},
                ],
            }
            return SimpleNamespace(stdout=_stream_for(["a.c", "b.c"], rev_obj, out_p, "s_rev"), stderr="", returncode=0)
        out_p = Path(_re.search(r"BENCH_OUTPUT=(/[^\s]+)", prompt).group(1))
        seen_prompts[out_p.name] = prompt
        if out_p.name == "report.json":
            return SimpleNamespace(stdout=_stream_for(["a.c"], init_report, out_p, "s0"), stderr="", returncode=0)
        if out_p.name == "closure-1.json":
            return SimpleNamespace(stdout=_stream_for(["b.c"], delta_r1, out_p, "s1"), stderr="", returncode=0)
        if out_p.name == "closure-2.json":
            return SimpleNamespace(stdout=_stream_for(["c.c"], bad_delta_r2, out_p, "s2"), stderr="", returncode=0)
        if out_p.name == "closure-3.json":
            return SimpleNamespace(stdout=_stream_for(["d.c"], delta_r3, out_p, "s3"), stderr="", returncode=0)
        raise AssertionError(f"Unexpected output path {out_p}")

    monkeypatch.setattr(srr, "WORK", work)
    monkeypatch.setattr(srr, "plan_coverage_closure", spy_plan)
    monkeypatch.setattr(llm_batch, "_run_process", fake_run_process)
    monkeypatch.setattr(llm_batch, "_opencode_env", lambda task: {})
    for env_key in (
        "AGENT_OPENCODE_SOURCE_CONFIG_DIR", "AGENT_OPENCODE_SOURCE_DATA_DIR",
        "AGENT_OPENCODE_DATA_ROOT", "AGENT_READ_AUDIT_DIR",
        "AGENT_CLAIM_REVIEW_DIR", "AGENT_RECALL_CHECK",
    ):
        monkeypatch.setenv(env_key, "")

    srr.run_method_worker(
        "closure_delta_coalesced", "demo",
        {"id": "demo", "name": "DemoOS", "domain_note": "demo", "language": "c"},
        tasks, "scripted", "http://127.0.0.1:1", LIMITS,
    )

    # Planner received evidence_state_coalesced + max_files_per_batch=4.
    assert seen_plan_kwargs and seen_plan_kwargs[0]["planner_policy"] == "evidence_state_coalesced"
    assert seen_plan_kwargs[0]["max_files_per_batch"] == 4
    # Delta closure prompt omits overview and instructs delta-only JSON output.
    assert "精简增量输出会话" in seen_prompts["closure-1.json"]
    assert "初始总览必须被完整保留" not in seen_prompts["closure-1.json"]

    final_rep = json.loads((work / "accepted-final.json").read_text(encoding="utf-8"))
    fd = json.loads((work / "final-delivery.json").read_text(encoding="utf-8"))
    assert final_rep["overview"] == "初始总览必须被完整保留。"
    assert sorted(fd["module_file_paths"]) == ["a.c", "b.c"]
    titles = {f["title"] for f in fd["findings"]}
    assert titles == {"初始发现", "b.c 新发现", "d.c 新发现"}
    assert "非法格式" not in titles
    dec = {d["item_id"]: d for d in fd["decisions"]}
    assert dec["claim-01"]["final_prediction"] == "true"
    assert dec["claim-02"]["final_prediction"] == "false"

    # Round-2 failed read of c.c preserved in merged_author_audit, excluded from merged_accepted_author_audit!
    assert sorted(f["path"] for f in fd["merged_author_audit"]["files"]) == ["a.c", "b.c", "c.c", "d.c"]
    assert sorted(f["path"] for f in fd["merged_accepted_author_audit"]["files"]) == ["a.c", "b.c", "d.c"]
    closure_acts = [a for a in fd["actions"] if a["action"] == "coverage_closure"]
    assert [a["accepted"] for a in closure_acts] == [True, False, True]
    assert closure_acts[0]["closure_output_mode"] == "delta"
    assert closure_acts[0]["delta_updated_claims"] == ["claim-02"]


def test_dev_replay_from_initial_freeze_verify_and_worker_reuse(tmp_path, monkeypatch):
    import shutil
    import types

    # Build a minimal frozen seed study mimicking Study-07b layout.
    seed_study = tmp_path / "seed_study"
    seed_repo = seed_study / "repos" / "demo_os"
    (seed_repo / "os").mkdir(parents=True)
    (seed_repo / "os/a.c").write_text("int fn_a(void) {\n  return 1;\n}\n", encoding="utf-8")
    (seed_repo / "os/b.c").write_text("int fn_b(void) {\n  return 2;\n}\n", encoding="utf-8")
    tasks = [{"id": f"claim-{i:02d}", "statement": f"命题 {i}"} for i in range(1, 7)]
    srr.write_json(seed_study / "public" / "demo_os" / "tasks.json", tasks)
    srr.write_json(seed_study / "proposal.json", {"version": 6, "suite": "planner_ablation"})

    slot = seed_study / "observed" / "demo_os" / "coverage_state_driven"
    worker = slot / "run" / "worker"
    init_rep = {
        "overview": "复用的初始总览",
        "modules": [{"name": "mod-a", "summary": "a", "file_paths": ["os/a.c"]}],
        "findings": [{"title": "初始发现", "category": "contract", "location": "os/a.c:1-3", "description": "a"}],
        "claims": [
            {"item_id": f"claim-{i:02d}", "verdict": "true", "rationale": "r", "evidence_spans": ["os/a.c:1-3"]}
            for i in range(1, 7)
        ],
    }
    srr.write_json(worker / "accepted-initial.json", init_rep)
    init_aud = _audit(seed_repo, {"os/a.c": (1, 3)})
    init_aud["batch_id"] = "demo_os-coverage_state_driven"
    init_aud["run_id"] = "seed-init-run"
    srr.write_json(worker / "audit" / "h1" / "b1" / "r1" / "audit.json", init_aud)
    # Also add a closure audit that MUST NOT be confused with the initial audit.
    clos_aud = _audit(seed_repo, {"os/b.c": (1, 3)})
    clos_aud["batch_id"] = "demo_os-coverage_state_driven-closure-1-read-1"
    srr.write_json(worker / "audit" / "h2" / "b2" / "r2" / "audit.json", clos_aud)
    # Seed egress receipts (1 initial + 1 closure -> only initial should be counted in seed initial cost!).
    (slot / "egress").mkdir(parents=True)
    (slot / "egress" / "requests.jsonl").write_text(
        json.dumps({"seq": 1, "body": {"messages": [{"role": "user", "content": "BENCH_OUTPUT=/tmp/report.json"}]}}) + "\n"
        + json.dumps({"seq": 2, "body": {"messages": [{"role": "user", "content": "BENCH_OUTPUT=/tmp/closure-1.json"}]}}) + "\n",
        encoding="utf-8",
    )
    (slot / "egress" / "responses.jsonl").write_text(
        json.dumps({"seq": 1, "forwarded": True, "usage": {"prompt_tokens": 1000, "prompt_cache_hit_tokens": 0, "prompt_cache_miss_tokens": 1000, "completion_tokens": 100}}) + "\n"
        + json.dumps({"seq": 2, "forwarded": True, "usage": {"prompt_tokens": 9000, "prompt_cache_hit_tokens": 0, "prompt_cache_miss_tokens": 9000, "completion_tokens": 900}}) + "\n",
        encoding="utf-8",
    )

    fake_native = tmp_path / "fake_opencode"
    fake_native.write_bytes(b"opencode-stub-binary")
    fake_bc = types.SimpleNamespace(
        FAMILIES={"demo_os": {"name": "DemoOS", "domain_note": "demo", "language": "c", "source_root": seed_repo}},
        collect_family_files=lambda fid: ["os/a.c", "os/b.c"],
        BENCHMARK_ITEMS={
            "demo_os": [{
                "id": f"demo-{i}", "statement": f"命题 {i}", "gold_label": (i % 2 == 1),
                "gold_evidence": [["os/a.c", "fn_a"]], "gold_rationale": "os/a.c:1-3",
            } for i in range(1, 7)]
        },
        OPEN_DISCOVERY_TARGETS={
            "demo_os": [{
                "id": "demo-open-1", "path": "os/b.c", "symbol": "fn_b",
                "start_line": 1, "end_line": 3, "keyword_groups": [["fn_b"], ["2"]], "forbidden_patterns": [],
            }]
        },
    )
    monkeypatch.setattr(srr, "_load_catalog", lambda: fake_bc)
    monkeypatch.setattr(srr, "NATIVE", fake_native)

    out = tmp_path / "dev_proto_study"
    res = srr.freeze(
        out,
        families=["demo_os"],
        suite="dev_closure_prototype",
        methods=["closure_delta_coalesced"],
        seed_initial_from=seed_study,
    )
    assert res["dev_replay_from_initial"] is True
    prop = json.loads((out / "proposal.json").read_text(encoding="utf-8"))
    assert prop["dev_replay_from_initial"] is True
    assert "LOCAL DEV VALIDATION" in prop["scope"]
    init_cost = prop["seed_initial"]["families"]["demo_os"]["initial_stage_cost"]
    assert init_cost["requests"] == 1 and init_cost["completion_tokens"] == 100
    assert verify_frozen_study(out, "observed", prop)["study_id"] == "dev-closure-prototype-observed"

    # Worker reusing seed_initial MUST NOT run initial author session!
    work = tmp_path / "work_reuse"
    shutil.copytree(out / "repos" / "demo_os", work / "source")
    batch_calls = []

    def fake_batch(task, **kwargs):
        batch_calls.append(task.batch_id)
        raise AssertionError(f"Initial author should not be called: {task.batch_id}")

    def fake_verify(task, prev, timeout, **kwargs):
        task.result_read_audit = _audit(work / "source", {"os/b.c": (1, 3)})
        task.result_read_audit["batch_id"] = f"{task.batch_id}-read-1"
        task.result_read_audit["run_id"] = "delta-r1"
        task.read_audit_runs.append(task.result_read_audit)
        return {
            "findings": [{"title": "补盲发现 fn_b", "category": "contract", "location": "os/b.c:1-3", "description": "fn_b 返回 2。"}],
            "new_modules": [{"name": "mod-b", "summary": "b", "file_paths": ["os/b.c"]}],
            "updated_claims": [],
            "retracted_findings": [],
        }

    def fake_review(repo_arg, role, payload, work_dir, timeout, prefix, *, findings_payload=None):
        rev_aud = _audit(repo_arg, {"os/a.c": (1, 3), "os/b.c": (1, 3)})
        return {
            "reviews": [{"item_id": c["item_id"], "verdict": "supported", "reason": "ok", "verified_spans": [{"ref": "os/a.c:1-3"}]} for c in payload],
            "finding_reviews": [{"finding_id": f["finding_id"], "verdict": "supported", "reason": "ok", "verified_spans": [{"ref": "os/b.c:1-3"}]} for f in findings_payload or []],
        }, rev_aud

    monkeypatch.setattr(srr, "WORK", work)
    monkeypatch.setattr(srr, "run_batch_task", fake_batch)
    monkeypatch.setattr(srr, "verify_source_reads", fake_verify)
    monkeypatch.setattr(srr, "run_review_session", fake_review)
    for env_key in (
        "AGENT_OPENCODE_SOURCE_CONFIG_DIR", "AGENT_OPENCODE_SOURCE_DATA_DIR",
        "AGENT_OPENCODE_DATA_ROOT", "AGENT_READ_AUDIT_DIR",
        "AGENT_CLAIM_REVIEW_DIR", "AGENT_RECALL_CHECK",
    ):
        monkeypatch.setenv(env_key, "")

    srr.run_method_worker(
        "closure_delta_coalesced", "demo_os",
        {"id": "demo_os", "name": "DemoOS", "domain_note": "demo", "language": "c"},
        tasks, "scripted", "http://127.0.0.1:1", LIMITS,
        seed_initial_dir=out / "seed_initial" / "demo_os",
    )
    assert batch_calls == []
    fd = json.loads((work / "final-delivery.json").read_text(encoding="utf-8"))
    assert fd["actions"][0]["action"] == "author_initial_reused"
    assert sorted(f["path"] for f in fd["merged_author_audit"]["files"]) == ["os/a.c", "os/b.c"]
    assert len(fd["findings"]) == 2

    # Tampering with frozen seed_initial MUST fail verify_frozen_study!
    (out / "seed_initial" / "demo_os" / "accepted-initial.json").write_text('{"tampered": true}', encoding="utf-8")
    with pytest.raises(ValueError, match="seed_initial"):
        verify_frozen_study(out, "observed", prop)


def test_gateway_stage_cap_narrows_tools_for_wrapup_and_hard_blocks_without_forwarding(tmp_path):
    import socket
    import threading
    import urllib.request
    from gateway import chat_endpoint

    sock_path = tmp_path / "upstream.sock"
    received: list[dict] = []
    stop_evt = threading.Event()

    def _unix_server():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(8)
        srv.settimeout(0.2)
        try:
            while not stop_evt.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                with conn:
                    raw = b""
                    while b"\r\n\r\n" not in raw:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        raw += chunk
                    head, _, rest = raw.partition(b"\r\n\r\n")
                    clen = 0
                    for line in head.decode("utf-8", errors="ignore").splitlines():
                        if line.lower().startswith("content-length:"):
                            clen = int(line.split(":", 1)[1].strip())
                    while len(rest) < clen:
                        rest += conn.recv(65536)
                    received.append(json.loads(rest[:clen].decode("utf-8")))
                    resp_body = json.dumps({
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
                    }).encode("utf-8")
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        + f"Content-Length: {len(resp_body)}\r\n\r\n".encode("ascii")
                        + resp_body
                    )
        finally:
            srv.close()

    t = threading.Thread(target=_unix_server, daemon=True)
    t.start()

    tools_full = [
        {"type": "function", "function": {"name": "os-kernel-tools_read_file"}},
        {"type": "function", "function": {"name": "os-kernel-tools_search_code"}},
        {"type": "function", "function": {"name": "grep"}},
        {"type": "function", "function": {"name": "os-kernel-tools_write_report"}},
    ]
    stats = {
        "requests": 0,
        "stage_cap": {
            "label": "closure-3",
            "max_requests": 4,
            "reserve_for_write": 2,
            "used": 0,
            "wrapup_injected": 0,
            "hard_blocked": 0,
        },
    }

    def _post(url: str, body: dict) -> tuple[int, str, bytes]:
        req = urllib.request.Request(
            url + "/chat/completions",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read()

    try:
        with chat_endpoint(sock_path, 5, stats=stats) as base_url:
            # Req 1: title generator -> forwarded untouched.
            _post(base_url, {"model": "m", "messages": [{"role": "system", "content": "You are a title generator."}]})
            # Req 2: normal agent turn (< max_requests - reserve + 1 = 3) -> all 4 tools preserved!
            _post(base_url, {"model": "m", "messages": [{"role": "user", "content": "go"}], "tools": tools_full})
            # Req 3: enters wrap-up reserve (next_num=3 >= 3) -> tools narrowed to write_report ONLY & notice appended!
            _post(base_url, {
                "model": "m",
                "messages": [
                    {"role": "user", "content": "go"},
                    {"role": "assistant", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "grep", "arguments": "{}"}}]},
                    {"role": "tool", "tool_call_id": "c1", "content": "match line 1"},
                ],
                "tools": tools_full,
            })
            # Req 4: report already written -> forwarded without re-injecting wrap-up!
            _post(base_url, {
                "model": "m",
                "messages": [
                    {"role": "tool", "tool_call_id": "w1", "content": "[完成] 报告已保存到 /tmp/closure-3.json。"},
                ],
                "tools": tools_full,
            })
            # Req 5 (non-stream) & Req 6 (SSE stream): exceeds max_requests=4 -> hard blocked, NOT forwarded!
            st5, ct5, raw5 = _post(base_url, {"model": "m", "messages": [{"role": "user", "content": "extra"}], "stream": False})
            st6, ct6, raw6 = _post(base_url, {"model": "m", "messages": [{"role": "user", "content": "extra"}], "stream": True})
    finally:
        stop_evt.set()
        t.join(timeout=2)

    assert len(received) == 4
    assert stats["requests"] == 4
    assert stats["stage_cap"]["used"] == 4
    assert stats["stage_cap"]["wrapup_injected"] == 1
    assert stats["stage_cap"]["hard_blocked"] == 2

    # Req 2 kept all 4 tools; Req 3 narrowed strictly to write_report & appended wrap-up to last tool msg.
    assert len(received[1]["tools"]) == 4
    assert [t["function"]["name"] for t in received[2]["tools"]] == ["os-kernel-tools_write_report"]
    assert received[2]["messages"][-1]["role"] == "tool"
    assert "宿主阶段请求预算收尾提示" in received[2]["messages"][-1]["content"]
    # Req 4 (after write_report succeeded) was NOT mutated.
    assert "宿主阶段请求预算收尾提示" not in received[3]["messages"][-1]["content"]
    # Req 5 & 6 returned clean synthetic stop without hitting upstream.
    assert st5 == 200 and "application/json" in ct5
    assert json.loads(raw5.decode("utf-8"))["choices"][0]["finish_reason"] == "stop"
    assert st6 == 200 and "text/event-stream" in ct6
    assert b'"finish_reason": "stop"' in raw6 and b"data: [DONE]" in raw6


def test_capped_closure_deducts_seed_budget_and_keeps_last_valid_report(tmp_path, monkeypatch):
    # 1. Effective downstream limits deduct reused initial requests & tokens cleanly.
    proposal = {
        "limits": dict(LIMITS),
        "dev_replay_from_initial": True,
        "seed_initial": {
            "families": {
                "mossos_rust": {
                    "initial_stage_cost": {"requests": 9, "total_tokens": 186476},
                }
            }
        },
    }
    eff = srr._effective_downstream_limits(proposal, "mossos_rust")
    assert eff["max_requests"] == 51
    assert eff["max_total_tokens"] == LIMITS["max_total_tokens"] - 186476
    assert srr._effective_downstream_limits({"limits": dict(LIMITS), "dev_replay_from_initial": False}, "mossos_rust")["max_requests"] == 60

    # 2. Worker activates stage_cap per closure round, cleans it up before review, and preserves last valid report if capped round fails.
    work = tmp_path / "work_capped"
    repo = work / "source"
    repo.mkdir(parents=True)
    (repo / "a.c").write_text("int fn_a(void) {\n  return 1;\n}\n", encoding="utf-8")
    (repo / "b.c").write_text("int fn_b(void) {\n  return 2;\n}\n", encoding="utf-8")
    (repo / "c.c").write_text("int fn_c(void) {\n  return 3;\n}\n", encoding="utf-8")

    init_rep = {
        "overview": "初始有效总览",
        "modules": [{"name": "mod-a", "summary": "a", "file_paths": ["a.c"]}],
        "findings": [{"title": "初始发现", "category": "contract", "location": "a.c:1-3", "description": "a"}],
        "claims": [{"item_id": "c1", "verdict": "true", "rationale": "r", "evidence_spans": ["a.c:1-3"]}],
    }
    init_aud = _audit(repo, {"a.c": (1, 3)})
    init_aud["batch_id"] = "demo-coverage_state_driven"
    seed_dir = tmp_path / "seed"
    srr.write_json(seed_dir / "accepted-initial.json", init_rep)
    srr.write_json(seed_dir / "initial-audit.json", init_aud)
    srr.write_json(seed_dir / "seed-meta.json", {"source_method": "coverage_state_driven"})

    w_stats = {"requests": 0}
    seen_caps: list[dict | None] = []
    round_idx = {"n": 0}
    orig_plan = srr.plan_coverage_closure

    def spy_plan(repo_arg, audit_arg, graph_arg, **kwargs):
        kwargs["max_files_per_batch"] = 1
        return orig_plan(repo_arg, audit_arg, graph_arg, **kwargs)

    def fake_verify(task, prev, timeout, **kwargs):
        round_idx["n"] += 1
        cap = w_stats.get("stage_cap")
        seen_caps.append(dict(cap) if cap else None)
        assert cap is not None and cap["max_requests"] == 9 and cap["reserve_for_write"] == 2
        if round_idx["n"] == 1:
            cap["used"] = 4
            w_stats["requests"] += 4
            aud = _audit(repo, {"b.c": (1, 3)})
            aud["batch_id"] = f"{task.batch_id}-read-1"
            aud["run_id"] = "cap-r1"
            task.result_read_audit = aud
            task.read_audit_runs.append(aud)
            return {
                "findings": [{"title": "R1 有效发现", "category": "contract", "location": "b.c:1-3", "description": "b"}],
                "new_modules": [{"name": "mod-b", "summary": "b", "file_paths": ["b.c"]}],
                "updated_claims": [],
                "retracted_findings": [],
            }
        # Round 2 simulates hitting hard cap without writing a valid report!
        cap["used"] = 9
        cap["wrapup_injected"] = 1
        cap["hard_blocked"] = 1
        w_stats["requests"] += 9
        aud = _audit(repo, {"c.c": (1, 3)})
        aud["batch_id"] = f"{task.batch_id}-read-1"
        aud["run_id"] = "cap-r2"
        task.read_audit_runs.append(aud)
        task.read_evidence["last_reread_failed"] = True
        return prev

    def fake_review(repo_arg, role, payload, work_dir, timeout, prefix, *, findings_payload=None):
        # stage_cap MUST be cleared before review starts!
        assert "stage_cap" not in w_stats
        aud = _audit(repo_arg, {"a.c": (1, 3), "b.c": (1, 3)})
        return {
            "reviews": [{"item_id": "c1", "verdict": "supported", "reason": "ok", "verified_spans": [{"ref": "a.c:1-3"}]}],
            "finding_reviews": [{"finding_id": f["finding_id"], "verdict": "supported", "reason": "ok", "verified_spans": [{"ref": "b.c:1-3"}]} for f in findings_payload or []],
        }, aud

    monkeypatch.setattr(srr, "WORK", work)
    monkeypatch.setattr(srr, "plan_coverage_closure", spy_plan)
    monkeypatch.setattr(srr, "verify_source_reads", fake_verify)
    monkeypatch.setattr(srr, "run_review_session", fake_review)
    for env_key in (
        "AGENT_OPENCODE_SOURCE_CONFIG_DIR", "AGENT_OPENCODE_SOURCE_DATA_DIR",
        "AGENT_OPENCODE_DATA_ROOT", "AGENT_READ_AUDIT_DIR",
        "AGENT_CLAIM_REVIEW_DIR", "AGENT_RECALL_CHECK",
    ):
        monkeypatch.setenv(env_key, "")

    srr.run_method_worker(
        "closure_delta_coalesced_capped", "demo",
        {"id": "demo", "name": "DemoOS", "domain_note": "demo", "language": "c"},
        [{"id": "c1", "statement": "fn_a 返回 1。"}],
        "scripted", "http://127.0.0.1:1", dict(LIMITS, max_requests=51),
        worker_stats=w_stats,
        seed_initial_dir=seed_dir,
    )
    fd = json.loads((work / "final-delivery.json").read_text(encoding="utf-8"))
    closure_acts = [a for a in fd["actions"] if a["action"] == "coverage_closure"]
    assert len(closure_acts) == 2
    assert closure_acts[0]["accepted"] is True
    assert closure_acts[0]["stage_request_cap"]["used"] == 4
    assert closure_acts[1]["accepted"] is False
    assert closure_acts[1]["stage_request_cap"]["used"] == 9
    assert closure_acts[1]["stage_request_cap"]["hard_blocked"] == 1
    # Prior valid report (init + R1) preserved intact; R2 read of c.c preserved in author audit only.
    assert {f["title"] for f in fd["findings"]} == {"初始发现", "R1 有效发现"}
    assert sorted(f["path"] for f in fd["merged_author_audit"]["files"]) == ["a.c", "b.c", "c.c"]
    assert sorted(f["path"] for f in fd["merged_accepted_author_audit"]["files"]) == ["a.c", "b.c"]
