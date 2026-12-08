"""Pure-stdlib unit and scripted-server tests for the S1/M1 Self-Consistent Audit subsystem."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = PROJECT_ROOT.parent
for _p in (str(PROJECT_ROOT / "src"), str(PROJECT_ROOT / "experiments/s1_m1_stability_20261129")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from oskernel_agent.audit import (
    BuiltInS2S3StaticPlugin,
    HardcodeIntegrityPlugin,
    PluginRegistry,
    SarifExternalPlugin,
    StaticS1StubPlugin,
    aggregate_self_consistency_votes,
    build_audit_symbol_graph,
    build_coverage_shards,
    build_delivery_report,
    build_reserved_quota_slices,
    canonical_merge_candidates,
    check_slice_span,
    compute_fixed_pool_verdict_stability,
    compute_pairwise_jaccard,
    evaluate_fixed_pool_adjudication,
    filter_stage1_consensus,
    guides_manifest,
    load_guides,
    render_judge_html,
    run_two_stage_audit,
)
from oskernel_agent.audit.adjudicator import (
    build_stage2_batch_prompt,
    build_stage2_system_prompt,
    validate_and_ground_vote,
)
from run_experiments import _ScriptedModelServer


class TestGuidesAndAntiContamination(unittest.TestCase):
    def test_guides_load_hash_and_have_no_repo_spoilers(self) -> None:
        guides = load_guides()
        manifest = guides_manifest(guides)
        self.assertEqual(set(manifest.keys()), {"baseline", "false_positive", "taxonomy"})
        for key, digest_hex in manifest.items():
            self.assertEqual(len(digest_hex), 64, msg=f"bad sha256 for {key}")
        # Strict anti-contamination: guides must stay generic OS domain knowledge (no repo/team spoilers!).
        forbidden_spoilers = (
            "mossos", "sc7", "chibios", "contiki", "freertos", "threadx",
            "prog01", "prog02", "prog05", "open12_child", "lmbench_all",
            "xqueuecrreceive", "tx_byte_pool", "swap_stub.rs", "watchdog.rs",
        )
        for key, info in guides.items():
            low = info["text"].casefold()
            for tok in forbidden_spoilers:
                self.assertNotIn(tok, low, msg=f"Guide {key} contains benchmark spoiler {tok!r}")


class TestSymbolFallbackAndSharding(unittest.TestCase):
    def test_c_struct_pointer_return_and_rust_impl_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "a.c").write_text(
                "static int helper(int x) { return x + 1; }\n"
                "struct kmem_cache *kmem_cache_create(int sz)\n{\n    return 0;\n}\n"
                "int caller(void) { return helper(1); }\n",
                encoding="utf-8",
            )
            (repo / "b.rs").write_text(
                "pub struct Foo;\n"
                "impl Foo {\n"
                "    pub fn execute(&self) -> i32 {\n"
                "        self.inner_helper()\n"
                "    }\n"
                "    fn inner_helper(&self) -> i32 { 42 }\n"
                "}\n",
                encoding="utf-8",
            )
            graph = build_audit_symbol_graph(repo)
            syms = {fn["qualified_symbol"] for fn in graph["functions"].values()}
            self.assertIn("kmem_cache_create", syms)
            self.assertIn("helper", syms)
            self.assertIn("caller", syms)
            self.assertIn("Foo::execute", syms)
            self.assertIn("Foo::inner_helper", syms)

            # 100% deterministic coverage sharding
            sh = build_coverage_shards(repo, max_lines_per_shard=20)
            self.assertEqual(sh["exposure_audit"]["impl_file_exposure_recall"], 1.0)
            self.assertEqual(sh["exposure_audit"]["impl_line_exposure_recall"], 1.0)


class TestPluginsAndSarif(unittest.TestCase):
    def test_builtin_and_sarif_plugins(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "demo.c").write_text(
                "#include <string.h>\n"
                "struct kmem_cache *kmem_cache_create(int sz) {\n    return 0;\n}\n"
                "int do_exec(const char *p) {\n"
                "    if (strstr(p, \"ltp\")) return 0;\n"
                "    return 1;\n"
                "}\n"
                "void bad_bind(void *dst, struct addr *addr) {\n"
                "    memmove(dst, &addr, 16);\n"
                "}\n",
                encoding="utf-8",
            )
            sarif_p = repo / "ext.sarif.json"
            sarif_p.write_text(json.dumps({
                "version": "2.1.0",
                "runs": [{
                    "tool": {"driver": {"name": "cppcheck"}},
                    "results": [{
                        "ruleId": "pointerSize",
                        "message": {"text": "Taking address of pointer argument in memmove"},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": "demo.c"},
                            "region": {"startLine": 9, "endLine": 11},
                        }}],
                    }],
                }],
            }), encoding="utf-8")

            graph = build_audit_symbol_graph(repo, scope_files=["demo.c"])
            reg = PluginRegistry()
            reg.register(HardcodeIntegrityPlugin())
            reg.register(StaticS1StubPlugin())
            reg.register(BuiltInS2S3StaticPlugin())
            reg.register(SarifExternalPlugin(sarif_p, tool_label="cppcheck"))
            cands, counts = reg.run_all(repo, graph, scope_files=["demo.c"])

            self.assertEqual(counts["hardcode_integrity_s1a"], 1)
            self.assertEqual(counts["static_s1_stub_and_simplification"], 1)
            self.assertEqual(counts["builtin_s2_s3_static"], 1)
            self.assertEqual(counts["cppcheck"], 1)
            merged = canonical_merge_candidates(cands, graph=graph)
            # S2 memmove hits from builtin + cppcheck should merge cleanly into 1 canonical S2 candidate!
            s2_items = [c for c in merged if c["taxonomy_class"] == "S2"]
            self.assertEqual(len(s2_items), 1)
            self.assertEqual(len(s2_items[0]["provenance_sources"]), 2)


class TestReservedQuotaSlicerRegression(unittest.TestCase):
    def test_freertos_queue_crowding_and_mixed_case_macro_fix(self) -> None:
        hold = WORKSPACE_ROOT / "benchmarks/fixtures/dev-proto-branch-holdout-freertos-20261127"
        if not (hold / "repos/freertos").is_dir():
            self.skipTest("FreeRTOS archive not present")
        repo = hold / "repos/freertos"
        graph = build_audit_symbol_graph(repo)
        ds = json.loads((hold / "public/findings_dataset.json").read_text(encoding="utf-8"))
        by_id = {it["finding_id"]: it for it in ds}

        # hf-01 MUST include include/projdefs.h (errQUEUE_EMPTY & errQUEUE_FULL) + croutine.c callees!
        sl1 = build_reserved_quota_slices(repo, graph, by_id["hf-01"]["finding"], item_id="hf-01")
        paths1 = {s["path"] for s in sl1["slices"]}
        self.assertIn("include/projdefs.h", paths1)
        self.assertIn("croutine.c", paths1)
        # Ensure unrelated queue.c:303-561 creation functions did NOT crowd out macros/callees!
        self.assertFalse(any(s["path"] == "queue.c" and s["start_line"] == 303 for s in sl1["slices"]))

        # hf-05 (pcQueueGetName) MUST include adjacent registry peers vQueueAddToRegistry / vQueueUnregisterQueue!
        sl5 = build_reserved_quota_slices(repo, graph, by_id["hf-05"]["finding"], item_id="hf-05")
        syms5 = {sym for s in sl5["slices"] for sym in s["symbols"]}
        self.assertIn("vQueueAddToRegistry", syms5)
        self.assertIn("vQueueUnregisterQueue", syms5)

    def test_rust_local_submodule_and_cfg_wiring_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src/watchdog").mkdir(parents=True)
            (repo / "src/lib.rs").write_text(
                "#[cfg(feature = \"hw\")]\nmod swap;\n"
                "#[cfg(not(feature = \"hw\"))]\n#[path = \"swap_stub.rs\"]\nmod swap;\n"
                "mod watchdog;\n",
                encoding="utf-8",
            )
            (repo / "src/swap_stub.rs").write_text(
                "pub fn enabled() -> bool { false }\n",
                encoding="utf-8",
            )
            (repo / "src/watchdog.rs").write_text(
                "mod policy;\nuse policy::Lease;\n"
                "pub fn monitor() -> bool {\n    Lease::check()\n}\n",
                encoding="utf-8",
            )
            (repo / "src/watchdog/policy.rs").write_text(
                "pub struct Lease;\nimpl Lease {\n    pub fn check() -> bool { true }\n}\n",
                encoding="utf-8",
            )
            graph = build_audit_symbol_graph(repo)
            sl_wd = build_reserved_quota_slices(
                repo,
                graph,
                {"location": "src/watchdog.rs:3-5", "title": "Watchdog Lease", "description": "Calls Lease::check"},
                item_id="wd-01",
            )
            # Local `mod policy;` MUST NOT be flagged as an external crate!
            self.assertFalse(any("policy" in x for x in sl_wd["missing_or_external_symbols"]))
            self.assertIn("src/watchdog/policy.rs", {s["path"] for s in sl_wd["slices"]})

            # `swap_stub.rs` MUST pull parent `lib.rs` `#[cfg]` wiring into slices!
            sl_sw = build_reserved_quota_slices(
                repo,
                graph,
                {"location": "src/swap_stub.rs:1-1", "title": "swap stub", "description": "returns false"},
                item_id="sw-01",
            )
            self.assertIn("src/lib.rs", {s["path"] for s in sl_sw["slices"]})


class TestDualSCStage1ConsensusAndNoGuidePrompt(unittest.TestCase):
    def test_medoid_phrasing_and_consensus_gating(self) -> None:
        cands = [
            # Core S1 discovered in 3/3 passes; only pass 2 has a spurious doubt_note
            {"taxonomy_class": "S1", "subtype": "S1-B", "location": "a.c:10-20", "title": "loopread 恒返回全零数据", "description": "loopread 忽略后备文件直接 memset 0 返回", "doubt_note": "", "stage1_pass_index": 1, "source_kind": "llm_stage1"},
            {"taxonomy_class": "S1", "subtype": "S1-B", "location": "a.c:10-22", "title": "loopread 未读取后备文件", "description": "疑似需要检查头文件", "doubt_note": "单次偶发疑问", "stage1_pass_index": 2, "source_kind": "llm_stage1"},
            {"taxonomy_class": "S1", "subtype": "S1-B", "location": "a.c:10-21", "title": "loopread 伪实现恒返回全零", "description": "loopread 忽略后备文件直接清零缓冲返回", "doubt_note": "", "stage1_pass_index": 3, "source_kind": "llm_stage1"},
            # 1-off noisy M1 discovered in only 1/3 passes -> should be dropped!
            {"taxonomy_class": "M1", "subtype": "M1-A", "location": "b.c:1-10", "title": "偶发边缘优点", "description": "只出现一次的噪声条目", "stage1_pass_index": 2, "source_kind": "llm_stage1"},
            # Plugin-only deterministic S1 -> always retained even with 0 LLM passes!
            {"taxonomy_class": "S1", "subtype": "S1-A", "location": "c.c:5-9", "title": "静态硬编码命中", "description": "检测到 /tmp/hello 特判", "source_kind": "plugin_hardcode"},
        ]
        merged = canonical_merge_candidates(cands, graph=None)
        self.assertEqual(len(merged), 3)
        s1_core = next(c for c in merged if c["location"].startswith("a.c:"))
        self.assertEqual(s1_core["stage1_pass_hits"], 3)
        # Single-pass spurious doubt_note (< 2/3) must be suppressed!
        self.assertEqual(s1_core["doubt_note"], "")

        kept, dropped = filter_stage1_consensus(merged, total_passes=3, min_s1_hits=2, min_m1_hits=2)
        self.assertEqual(len(kept), 2)
        self.assertEqual(len(dropped), 1)
        self.assertEqual(dropped[0]["location"], "b.c:1-10")

    def test_strict_noguide_prompt_has_no_guide_leakage(self) -> None:
        p = build_stage2_system_prompt(include_guides=False, strict_noguide_prompt=True)
        self.assertNotIn("Tier-0", p)
        self.assertNotIn("baseline_knowledge", p)
        self.assertNotIn("编译期条件隔离", p)


class TestFirewallCodeProofAndSelfConsistency(unittest.TestCase):
    def test_information_firewall_and_symmetrical_code_proof(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "m.c").write_text("int f(void) {\n    return 0;\n}\n", encoding="utf-8")
            graph = build_audit_symbol_graph(repo)
            cand = {
                "taxonomy_class": "S1",
                "subtype": "S1-B",
                "location": "m.c:1-3",
                "title": "f 为空桩",
                "description": "直接 return 0。",
                "doubt_note": "核实是否为空桩。",
                "harvester_confidence": "uncertain",
                "source_kind": "plugin_static_s1",
            }
            sbundle = build_reserved_quota_slices(repo, graph, cand, item_id="cand-001")
            item = {"item_id": "cand-001", "family": "demo", "language": "c", "track": "Track A", "candidate": cand, "host_supplied_source_slices": sbundle}

            # Firewall check: harvester_confidence & source_kind MUST NOT appear in Stage-2 prompt!
            prompt = build_stage2_batch_prompt([item], {"demo": repo})
            self.assertNotIn("uncertain", prompt)
            self.assertNotIn("plugin_static_s1", prompt)
            self.assertIn("核实是否为空桩", prompt)

            # Symmetrical Code-Proof Gate: ungrounded `supported` AND ungrounded `contradicted` BOTH demoted!
            rows_sup, err = validate_and_ground_vote(
                {"reviews": [{"item_id": "cand-001", "verdict": "supported", "reason": "ok", "evidence_spans": ["m.c:99-100"], "counterevidence_spans": []}]},
                [item],
                {"demo": repo},
            )
            self.assertIsNone(err)
            self.assertEqual(rows_sup[0]["verdict"], "insufficient")
            self.assertTrue(rows_sup[0]["demoted_for_ungrounded_spans"])

            rows_con, err = validate_and_ground_vote(
                {"reviews": [{"item_id": "cand-001", "verdict": "contradicted", "reason": "no", "evidence_spans": [], "counterevidence_spans": []}]},
                [item],
                {"demo": repo},
            )
            self.assertIsNone(err)
            self.assertEqual(rows_con[0]["verdict"], "insufficient")
            self.assertTrue(rows_con[0]["demoted_for_ungrounded_spans"])

            # Grounded supported passes cleanly
            sp, serr = check_slice_span(repo, sbundle, "m.c:1-3")
            self.assertIsNotNone(sp)
            self.assertIsNone(serr)

    def test_self_consistency_policies_and_metrics(self) -> None:
        v_sup = {"verdict": "supported", "reason": "yes", "verified_spans": [{"ref": "a.c:1-2", "quote": "x"}], "verified_counterevidence_spans": []}
        v_con = {"verdict": "contradicted", "reason": "no", "verified_spans": [], "verified_counterevidence_spans": [{"ref": "a.c:1-2", "quote": "x"}]}

        # 2-1 split: majority -> confirmed, strict_consensus -> needs_human_review!
        split_votes = [v_sup, v_con, v_sup]
        self.assertEqual(aggregate_self_consistency_votes(split_votes, policy="majority")["final_decision"], "confirmed")
        self.assertEqual(aggregate_self_consistency_votes(split_votes, policy="strict_consensus")["final_decision"], "needs_human_review")
        self.assertEqual(aggregate_self_consistency_votes(split_votes, policy="adaptive_k2_early_stop")["effective_k"], 3)

        # Early-stop when votes 1 & 2 agree!
        agree_votes = [v_sup, v_sup, v_con]
        adap = aggregate_self_consistency_votes(agree_votes, policy="adaptive_k2_early_stop", expected_k=3)
        self.assertEqual(adap["effective_k"], 2)
        self.assertEqual(adap["final_decision"], "confirmed")

        # Partial execution guard: 1 surviving vote out of scheduled K=3 MUST NOT confirm under SC3!
        v_sup_idx2 = {**v_sup, "vote_index": 2}
        part_maj = aggregate_self_consistency_votes([v_sup_idx2], policy="majority", expected_k=3)
        self.assertEqual(part_maj["final_decision"], "needs_human_review")
        self.assertTrue(part_maj["execution_incomplete"])
        part_k1 = aggregate_self_consistency_votes([v_sup_idx2], policy="k1_first", expected_k=3)
        self.assertEqual(part_k1["final_decision"], "needs_human_review")
        self.assertTrue(part_k1["execution_incomplete"])

        # Degenerate zero-variance Fleiss' kappa must return None (undefined), not 1.0!
        degen = compute_fixed_pool_verdict_stability([{"i1": "supported"}, {"i1": "supported"}])
        self.assertIsNone(degen["fleiss_kappa"])

        # Pairwise Jaccard separates empty-empty pairs!
        j = compute_pairwise_jaccard([[], [], [{"taxonomy_class": "S1", "location": "a.c:1-5", "title": "stub"}]], taxonomy_class="S1")
        self.assertEqual(j["empty_empty_pairs"], 1)
        self.assertEqual(j["non_empty_pairs"], 2)
        self.assertEqual(j["mean_jaccard_non_empty"], 0.0)

        # Fixed-pool stability metrics
        stab = compute_fixed_pool_verdict_stability([
            {"i1": "supported", "i2": "contradicted"},
            {"i1": "supported", "i2": "contradicted"},
            {"i1": "supported", "i2": "insufficient"},
        ])
        self.assertEqual(stab["unanimous_item_rate"], 0.5)
        self.assertEqual(stab["flip_rate"], 0.5)


class TestEndToEndScriptedPipeline(unittest.TestCase):
    def test_two_stage_pipeline_and_html_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            (repo / "loop.c").write_text(
                "int loopread(char *dst, int n) {\n    // 简化实现：返回零数据\n    return 0;\n}\n",
                encoding="utf-8",
            )
            with _ScriptedModelServer() as srv:
                res = run_two_stage_audit(
                    repo,
                    kernel_name="DemoKernel",
                    family_id="demo",
                    track="Track A",
                    domain_note="Demo test kernel.",
                    out_dir=root / "out",
                    upstream=srv.url,
                    api_key="mock",
                    model="mock-model",
                    k_votes=3,
                    aggregation_policy="strict_consensus",
                )
            self.assertEqual(res["exposure_audit"]["impl_file_exposure_recall"], 1.0)
            self.assertTrue((root / "out/report.html").is_file())
            html = (root / "out/report.html").read_text(encoding="utf-8")
            self.assertIn("DemoKernel", html)
            self.assertIn("复核 3支持", html)
            self.assertIn("发现 3/3", html)


class TestPhase3GapVerifyAndDollarBudget(unittest.TestCase):
    def test_frozen_repo_index_gapverify_cross_scope_and_m1_escape(self) -> None:
        from oskernel_agent.audit.repo_index import (
            FrozenRepoIndex,
            build_generic_whole_repo_slice,
            build_obligation_gap_slice,
            extract_subsystem_baseline_anchor,
        )

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "in_scope.c").write_text(
                "int helper_op(int x) {\n    /* does not check x */\n    return x + 1;\n}\n"
                "void link_item(Node *p) {\n    p -> custom_owned_next = p;\n}\n",
                encoding="utf-8",
            )
            (repo / "out_of_scope_caller.c").write_text(
                "int sys_entry(int val) {\n    if (val < 0) return -1;\n    return helper_op(val);\n}\n"
                "void unlink_item(Node *q) {\n    Node *n = q -> custom_owned_next;\n    (void)n;\n}\n",
                encoding="utf-8",
            )
            scope_graph = build_audit_symbol_graph(repo, scope_files=["in_scope.c"])
            idx = FrozenRepoIndex(repo)
            self.assertIn("out_of_scope_caller.c", idx.files)
            self.assertIn("custom_owned_next", idx.field_refs)

            # S1 caller-precondition gap resolves out_of_scope_caller.c with valid SHA-256 check!
            s1_cand = {
                "taxonomy_class": "S1",
                "subtype": "S1-D",
                "location": "in_scope.c:1-4",
                "title": "helper_op 未校验输入参数",
                "description": "helper_op 忽略负数检查",
                "candidate_id": "t-s1",
            }
            gap_s1 = build_obligation_gap_slice(
                repo, s1_cand, scope_graph=scope_graph, repo_index=idx, base_max_lines=60, extra_budget_lines=80
            )
            self.assertIn("out_of_scope_caller.c", gap_s1["rendered_text"])
            self.assertIn("sys_entry", gap_s1["rendered_text"])
            for sp in gap_s1["obligation_trace"]["acquired_cross_scope_spans"]:
                verified, err = check_slice_span(repo, gap_s1, sp)
                self.assertIsNotNone(verified, err)

            # M1 cross-file field consumer resolves C whitespace `ptr -> custom_owned_next`!
            m1_cand = {
                "taxonomy_class": "M1",
                "subtype": "M1-A",
                "location": "in_scope.c:5-7",
                "title": "维护自定义持有链表",
                "description": "通过 custom_owned_next 链接节点",
                "candidate_id": "t-m1",
            }
            gap_m1 = build_obligation_gap_slice(
                repo, m1_cand, scope_graph=scope_graph, repo_index=idx,
                baseline_guide_text="", track="Track B", base_max_lines=60, extra_budget_lines=80,
            )
            self.assertIn("out_of_scope_caller.c", gap_m1["rendered_text"])
            self.assertEqual(gap_m1["m1_baseline_anchor"]["anchor_status"], "no_applicable_baseline_in_guide")

            # Generic whole-repo competitor builds cleanly under identical budget
            gen_s1 = build_generic_whole_repo_slice(
                repo, s1_cand, scope_graph=scope_graph, repo_index=idx, base_max_lines=60, extra_budget_lines=80
            )
            self.assertEqual(gen_s1["retrieval_mode"], "generic_whole_repo_search")

            # Explicit no_applicable_baseline_in_guide escape hatch for unknown subsystem
            anc = extract_subsystem_baseline_anchor(
                {"taxonomy_class": "M1", "location": "foo.c:1-5", "title": "quantum_foo"},
                "Track A",
                "- spinlock baseline only",
            )
            self.assertEqual(anc["anchor_status"], "no_applicable_baseline_in_guide")

    def test_dollar_budget_and_adaptive_k2_insufficient_early_stop(self) -> None:
        from oskernel_agent.audit.free_agent import DollarBudget

        db = DollarBudget(max_usd=0.010, model="deepseek-flash", safety_buffer_usd=0.001)
        r1 = db.reserve(prompt_chars=4400, max_completion_tokens=1000, tag="t1")
        self.assertIsNotNone(r1)
        db.settle(r1, actual_usd=0.008, tag="t1")
        # Next request worst-case exceeds remaining $0.002 -> refused atomically!
        r2 = db.reserve(prompt_chars=8800, max_completion_tokens=2000, tag="t2")
        self.assertIsNone(r2)
        self.assertIn("dollar_cap_reached", db.stop_reason)

        # Adaptive-K2 early stops on 2/2 grounded `insufficient` agreement too!
        v_ins1 = {"vote_index": 1, "verdict": "insufficient", "reason": "missing", "verified_spans": [], "verified_counterevidence_spans": []}
        v_ins2 = {"vote_index": 2, "verdict": "insufficient", "reason": "missing", "verified_spans": [], "verified_counterevidence_spans": []}
        agg = aggregate_self_consistency_votes([v_ins1, v_ins2], policy="adaptive_k2_early_stop", expected_k=3)
        self.assertEqual(agg["effective_k"], 2)
        self.assertEqual(agg["effective_verdict"], "insufficient")


class TestPhase4MultiViewCartographerAndTwoHopGapVerify(unittest.TestCase):
    def test_host_cartographer_100pct_coverage_and_codelivery(self) -> None:
        from oskernel_agent.audit.cartographer import HostCartographer
        from oskernel_agent.audit.harvester import build_stage1_user_prompt
        from oskernel_agent.audit.repo_index import FrozenRepoIndex

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "syscall.rs").write_text(
                "pub fn sys_ioctl(fd: usize, cmd: u32) -> isize {\n"
                "    if cmd == 0 { return -22; }\n"
                "    vfs_ioctl(fd, cmd)\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "vfs.rs").write_text(
                "pub fn vfs_ioctl(fd: usize, cmd: u32) -> isize {\n"
                "    tty_ioctl(fd, cmd)\n"
                "}\n"
                "impl DevOps for PipeDev {\n"
                "    pub fn ioctl(&self, cmd: u32) -> isize {\n"
                "        if cmd > 100 { return -1; }\n"
                "        0\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "tty.rs").write_text(
                "pub fn tty_ioctl(fd: usize, cmd: u32) -> isize {\n"
                "    let _ = (fd, cmd);\n"
                "    0\n"
                "}\n"
                "impl DevOps for TtyDev {\n"
                "    pub fn ioctl(&self, _cmd: u32) -> isize {\n"
                "        todo!()\n"
                "    }\n"
                "}\n"
                "pub struct PtsLease {\n"
                "    pub slot_table: usize,\n"
                "}\n"
                "impl PtsLease {\n"
                "    pub fn alloc_pts() -> Self {\n"
                "        PtsLease { slot_table: 1 }\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "pts_drop.rs").write_text(
                "impl Drop for PtsLease {\n"
                "    fn drop(&mut self) {\n"
                "        let _ = self.slot_table;\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            manifest = ["syscall.rs", "vfs.rs", "tty.rs", "pts_drop.rs"]
            idx = FrozenRepoIndex(repo)
            cart = HostCartographer(idx, manifest)
            mv = cart.build_multi_view_units(max_lines_per_unit=200)

            self.assertEqual(mv["line_coverage_ratio"], 1.0)
            self.assertEqual(mv["missing_lines"], {})
            self.assertGreaterEqual(len(cart.vertical_chains), 1)
            self.assertEqual(mv["relation_codelivery"]["vertical_codelivery_rate"], 1.0)
            self.assertEqual(mv["relation_codelivery"]["lifecycle_codelivery_rate"], 1.0)

            q = cart.query_relations("ioctl", kind="all")
            self.assertGreaterEqual(q["total_hits"], 1)

            u0 = dict(mv["shards"][0], _repo_index=idx)
            up = build_stage1_user_prompt(
                repo, u0, kernel_name="Demo", track="Track A", domain_note="Demo",
                mode="recall_first_doubt_store", include_s2s3=True,
            )
            self.assertIn("S1|S2|S3|M1", up)

    def test_gapverify_v2_two_hop_paired_callee_and_m1_reachability(self) -> None:
        from oskernel_agent.audit.repo_index import FrozenRepoIndex, build_obligation_gap_slice

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            # 2-hop paired lifecycle: slab_alloc -> sibling slab_free -> cross-file pmem_free_pages
            (repo / "slab.c").write_text(
                "void *slab_alloc(int sz) {\n"
                "    return pmem_alloc_pages(4);\n"
                "}\n"
                "void slab_free(void *p) {\n"
                "    pmem_free_pages(p, 1);\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "pmem.c").write_text(
                "void *pmem_alloc_pages(int order) { return (void *)0; }\n"
                "void pmem_free_pages(void *p, int ignored_order) {\n"
                "    int actual_order = 4;\n"
                "    (void)p; (void)ignored_order; (void)actual_order;\n"
                "}\n",
                encoding="utf-8",
            )
            # 2-hop M1 reachability: TimerFd -> sys_timerfd_create -> valid_timerfd_clock
            (repo / "timerfd.rs").write_text(
                "pub struct TimerFd { pub clk: i32 }\n"
                "impl TimerFd {\n"
                "    pub fn new(clk: i32) -> Self { Self { clk } }\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "sys_time.rs").write_text(
                "fn valid_timerfd_clock(clk: i32) -> bool {\n"
                "    clk == 0 || clk == 1\n"
                "}\n"
                "pub fn sys_timerfd_create(clk: i32) -> isize {\n"
                "    if !valid_timerfd_clock(clk) { return -22; }\n"
                "    let _t = TimerFd::new(clk);\n"
                "    0\n"
                "}\n",
                encoding="utf-8",
            )

            idx = FrozenRepoIndex(repo)
            slab_graph = build_audit_symbol_graph(repo, scope_files=["slab.c"])
            c_s1 = {
                "taxonomy_class": "S1",
                "subtype": "S1-C",
                "location": "slab.c:1-3",
                "title": "slab_alloc 分配多页而 slab_free 固定传 1 页泄漏",
                "description": "slab_alloc 分配 4 页但 slab_free 调用 pmem_free_pages(p, 1)",
                "candidate_id": "t-2hop-s1",
            }
            sl_s1 = build_obligation_gap_slice(
                repo, c_s1, scope_graph=slab_graph, repo_index=idx, base_max_lines=60, extra_budget_lines=120
            )
            self.assertIn("pmem.c", sl_s1["rendered_text"])
            self.assertIn("actual_order", sl_s1["rendered_text"])

            tfd_graph = build_audit_symbol_graph(repo, scope_files=["timerfd.rs"])
            c_m1 = {
                "taxonomy_class": "M1",
                "subtype": "M1-A",
                "location": "timerfd.rs:1-4",
                "title": "TimerFd 支持 CLOCK_TAI 多时钟源创建",
                "description": "TimerFd 对外暴露 CLOCK_TAI 定时器创建能力",
                "capability": "对外支持 CLOCK_TAI",
                "baseline_exceeded": "单时钟源",
                "candidate_id": "t-2hop-m1",
            }
            sl_m1 = build_obligation_gap_slice(
                repo, c_m1, scope_graph=tfd_graph, repo_index=idx,
                baseline_guide_text="", track="Track A", base_max_lines=60, extra_budget_lines=120,
            )
            self.assertIn("sys_time.rs", sl_m1["rendered_text"])
            self.assertIn("valid_timerfd_clock", sl_m1["rendered_text"])


class TestPhase5CensusPatchedCratesAndSelectiveK2(unittest.TestCase):
    def test_patched_vendor_crate_census_enclosing_impl_and_selective_k2(self) -> None:
        from oskernel_agent.audit.repo_index import (
            FrozenRepoIndex,
            augment_slice_for_missing_symbol,
            build_obligation_gap_slice,
        )

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["kernel"]\n[patch.crates-io]\nvfs_core = { path = "vendor/vfs_core" }\n',
                encoding="utf-8",
            )
            (repo / "vendor/vfs_core/src").mkdir(parents=True)
            (repo / "vendor/vfs_core/Cargo.toml").write_text('[package]\nname = "vfs_core"\n', encoding="utf-8")
            (repo / "vendor/vfs_core/src/lib.rs").write_text(
                "pub fn update_meta_perm(mode: u32) -> u32 {\n    mode & 0o7777\n}\n",
                encoding="utf-8",
            )
            (repo / "vendor/unpatched_huge/src").mkdir(parents=True)
            (repo / "vendor/unpatched_huge/src/lib.rs").write_text("pub fn ignored_fn() {}\n", encoding="utf-8")
            (repo / "kernel").mkdir()
            (repo / "kernel/mod.rs").write_text(
                "static SLOT_TABLE: usize = 0;\n"
                "pub struct OrphanSlot { pub id: usize }\n"
                "impl OrphanSlot {\n"
                + ("    pub fn pad() {}\n" * 20)
                + "    pub fn add_slot() -> usize {\n"
                "        let _ = SLOT_TABLE;\n"
                "        1\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            idx = FrozenRepoIndex(repo)
            self.assertIn("vendor/vfs_core/src/lib.rs", idx.files)
            self.assertNotIn("vendor/unpatched_huge/src/lib.rs", idx.files)

            gr = build_audit_symbol_graph(repo, scope_files=["kernel/mod.rs"])
            cand = {
                "taxonomy_class": "S3",
                "subtype": "S3-Leak",
                "location": "kernel/mod.rs:24-27",
                "title": "SLOT_TABLE 与 OrphanSlot 无释放且缺失 SIGTTIN",
                "description": "SLOT_TABLE 仅分配无释放，OrphanSlot 无 Drop，且未发 SIGTTIN",
                "candidate_id": "t-census",
            }
            sl = build_obligation_gap_slice(
                repo, cand, scope_graph=gr, repo_index=idx, base_max_lines=60, extra_budget_lines=100
            )
            self.assertIn("宿主已索引源码静态普查记录", sl["rendered_text"])
            self.assertIn("SIGTTIN", sl["rendered_text"])
            self.assertIn("enclosing=`impl OrphanSlot`", sl["rendered_text"])

            aug, added = augment_slice_for_missing_symbol(repo, sl, idx, "update_meta_perm")
            self.assertEqual(len(added), 1)
            self.assertIn("vendor/vfs_core/src/lib.rs", aug["rendered_text"])

            # Selective-K2: 1-vote contradicted stops cleanly; 1-vote supported stays incomplete!
            v_con = {"vote_index": 1, "verdict": "contradicted", "reason": "no", "verified_spans": [], "verified_counterevidence_spans": [{"ref": "a.c:1-2", "quote": "x"}]}
            v_sup = {"vote_index": 1, "verdict": "supported", "reason": "yes", "verified_spans": [{"ref": "a.c:1-2", "quote": "x"}], "verified_counterevidence_spans": []}
            agg_con = aggregate_self_consistency_votes([v_con], policy="selective_k2", expected_k=3)
            self.assertEqual(agg_con["effective_verdict"], "contradicted")
            self.assertFalse(agg_con["execution_incomplete"])
            agg_sup1 = aggregate_self_consistency_votes([v_sup], policy="selective_k2", expected_k=3)
            self.assertNotEqual(agg_sup1["effective_verdict"], "supported")
            self.assertTrue(agg_sup1["execution_incomplete"])

    def test_v34_distinct_bugs_in_monolithic_dispatcher_not_collapsed(self) -> None:
        # Two distinct S3 bugs in the same large C dispatcher (`fileread`) and one S3 bug 280 lines away
        # sharing C identifiers (`f_lock`, `fiforead`) MUST NOT be collapsed into a single candidate!
        cands = [
            {
                "taxonomy_class": "S3", "subtype": "S3", "location": "kernel/fs/file.c:340-353",
                "enclosing_symbol": "fileread",
                "title": "fileread管道分支锁释放与重获取冗余",
                "description": "FD_PIPE 分支释放 f_lock 后调用 piperead 再重新获取 f_lock",
            },
            {
                "taxonomy_class": "S3", "subtype": "S3", "location": "kernel/fs/file.c:354-368",
                "enclosing_symbol": "fileread",
                "title": "fileread在持有自旋锁f_lock期间调用可能睡眠的fiforead导致死锁",
                "description": "FD_FIFO 分支未释放自旋锁 f_lock 即直接调用 fiforead 进入 sleep",
            },
            {
                "taxonomy_class": "S3", "subtype": "S3", "location": "kernel/fs/file.c:631-641",
                "enclosing_symbol": "filewrite",
                "title": "filewrite在持有自旋锁f_lock期间调用fifowrite睡眠死锁",
                "description": "filewrite 的 FD_FIFO 分支未释放 f_lock 即调用 fifowrite",
            },
        ]
        merged = canonical_merge_candidates(cands, graph=None)
        self.assertEqual(len(merged), 3)


if __name__ == "__main__":
    unittest.main()
