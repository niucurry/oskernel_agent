"""Comprehensive Pure-Stdlib Regression & Mathematical Invariant Tests for v4.0 Algorithms.

Covers every top-journal algorithmic pillar and every release blocker identified during
collaboration with Codex (`gpt-6.2-astra`):
  1. Stage-1 full-containment provenance validator (`_location_in_shard` rejects 160-line partial overlap).
  2. Medoid swap witness-span preservation (`stage1_evidence_spans` union never dropped).
  3. Stage-2 Information Firewall invariance (byte-identical prompt under varying host priors
     and neutralized slice role labels).
  4. Submodular complete-witness bundle cover (`solve_submodular_multiview_cover` vs exact
     Branch-and-Bound `solve_exact_bundle_cover`) + `chunks`-aware exact co-delivery scorer.
  5. Conditioned, length-normalized, leave-one-out Laplace-smoothed peer deviance with
     minimum-support guard (`compute_peer_deviance_profile`).
  6. Permutation-invariant Constrained Signed-Graph Correlation Clustering across 50 random
     shuffles (plus exact 3-item chain counterexample & monolithic dispatcher non-collapse).
  7. Exact Kuhn-Munkres (Hungarian) maximum-weight bipartite matching strict optimality over
     greedy matching while preserving exact maximum cardinality.
  8. Active Cargo manifest/lockfile dependency resolution, struct-field typed receiver
     delegation across S1/S2/S3, honest truncation metadata & protected-line centering,
     scoped Def-Use Read/Write/Remove/RMW typestate census, and scoped reachability census.
  9. Three-hypothesis Wald/Dragalin MSPRT stopping boundaries & high-prior Vote #1 rescue.
 10. Finite-sample Conformal Risk Control (item FCR + monotone report FDP upper envelope)
     and Learn-then-Test finite-grid FDR control.
 11. Unified `AuditPipelineConfig` / `build_discovery_bundle` parity.
 12. Whole-system `comparison/` threshold-first monotonic segment alignment DP, structural
     collinearity (LIS + Kendall-tau), BM25+ positive IDF, and SimHash backend mismatch guard.
"""
from __future__ import annotations

import json
import random
import tempfile
import unittest
from pathlib import Path

from oskernel_agent.audit import (
    AuditPipelineConfig,
    FrozenRepoIndex,
    HostCartographer,
    aggregate_msprt_votes,
    aggregate_self_consistency_votes,
    build_coverage_shards,
    build_discovery_bundle,
    build_obligation_gap_slice,
    calibrate_conformal_risk_control,
    calibrate_learn_then_test_fdr,
    calibrate_report_fdp_envelope_crc,
    canonical_merge_candidates,
    compute_host_corroboration_prior,
    compute_peer_deviance_profile,
    correlation_cluster_candidates,
    hungarian_max_weight_matching,
    msprt_should_stop,
    render_slice_bundle,
    solve_exact_bundle_cover,
    solve_submodular_multiview_cover,
)
from oskernel_agent.audit.adjudicator import build_stage2_batch_prompt
from oskernel_agent.audit.harvester import _location_in_shard, build_stage1_user_prompt
from oskernel_agent.audit.metrics import evaluate_fixed_pool_adjudication, match_item_lists_one_to_one
from oskernel_agent.audit.repo_index import discover_active_local_cargo_crates
from oskernel_agent.comparison.segment.alignment import (
    compute_segment_collinearity,
    thresholded_monotonic_segment_alignment,
)
from oskernel_agent.comparison.simhash.build import SimHashQuery, _idf_digest, compute_bm25_idf, compute_idf
from oskernel_agent.comparison.simhash.index import SegmentedIndex
from oskernel_agent.comparison.simhash.simhash import SimHasher, get_hash_backend, token_hash


class TestV4ProvenanceAndFirewallBlockers(unittest.TestCase):
    def test_stage1_location_requires_full_containment_in_delivered_chunks(self) -> None:
        shard = {
            "shard_id": "unit-01",
            "chunks": [
                {"path": "kernel/a.rs", "start_line": 10, "end_line": 20},
                {"path": "kernel/a.rs", "start_line": 21, "end_line": 30},
            ],
        }
        # Reject partial 1-line overlap on a 160-line span!
        self.assertFalse(_location_in_shard("kernel/a.rs:10-165", shard))
        self.assertFalse(_location_in_shard("kernel/a.rs:15-35", shard))
        # Accept contiguous union across adjacent delivered chunks [10..20] U [21..30] = [10..30].
        self.assertTrue(_location_in_shard("kernel/a.rs:12-28", shard))

    def test_medoid_merge_preserves_union_of_all_occurrence_witness_spans(self) -> None:
        cands = [
            {
                "taxonomy_class": "S1", "subtype": "S1-B", "location": "kernel/fs.rs:10-20",
                "title": "fs stub write", "description": "fs write ignores flags and drops payload",
                "stage1_pass_index": 1, "view_kind": "clean_base",
                "stage1_evidence_spans": ["kernel/fs.rs:10-20", "kernel/ctl.rs:50-55"],
            },
            {
                "taxonomy_class": "S1", "subtype": "S1-B", "location": "kernel/fs.rs:10-21",
                "title": "fs stub write ignores flags", "description": "fs write ignores flags and drops payload cleanly",
                "stage1_pass_index": 2, "view_kind": "vertical_contract",
                "stage1_evidence_spans": ["kernel/fs.rs:10-21", "kernel/vfs.rs:80-90"],
            },
            {
                "taxonomy_class": "S1", "subtype": "S1-B", "location": "kernel/fs.rs:10-21",
                "title": "fs stub write ignores flags", "description": "fs write ignores flags and drops payload cleanly",
                "stage1_pass_index": 3, "view_kind": "peer_matrix",
                "stage1_evidence_spans": ["kernel/fs.rs:10-21", "kernel/dev.rs:12-18"],
            },
        ]
        merged = canonical_merge_candidates(cands, total_stage1_passes=3, clustering_mode="correlation")
        self.assertEqual(len(merged), 1)
        m0 = merged[0]
        # Witness union must contain ALL occurrences' spans, never dropped when medoid swaps!
        spans = set(m0["stage1_evidence_spans"])
        self.assertIn("kernel/ctl.rs:50-55", spans)
        self.assertIn("kernel/vfs.rs:80-90", spans)
        self.assertIn("kernel/dev.rs:12-18", spans)
        self.assertEqual(m0["stage1_distinct_views_count"], 3)

    def test_stage2_firewall_byte_identical_under_host_prior_shift_and_neutral_roles(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            src = repo / "a.rs"
            src.write_text("fn foo() {\n    let x = 1;\n}\n", encoding="utf-8")
            sha = FrozenRepoIndex(repo).file_sha256["a.rs"]
            sbundle = {
                "evidence_source": "host_supplied_source_slices",
                "slices": [{
                    "path": "a.rs", "file_sha256": sha, "start_line": 1, "end_line": 3,
                    "roles": ["obligation_stage1_corroborating"], "symbols": ["stage1_evidence_span"],
                    "truncated": False, "line_count": 3, "byte_count": 20, "slice_sha256": sha,
                }],
            }
            rendered = render_slice_bundle(repo, sbundle)
            self.assertNotIn("obligation_stage1_corroborating", rendered)
            self.assertNotIn("stage1_evidence_span", rendered)
            self.assertIn("cross_file_context", rendered)

            c_low = {
                "candidate_id": "c1", "taxonomy_class": "S1", "subtype": "S1-B",
                "location": "a.rs:1-3", "title": "t", "description": "d",
                "stage1_pass_hits": 1, "stage1_distinct_views_count": 1,
                "has_plugin_corroboration": False, "harvester_confidence": "uncertain",
            }
            c_high = {
                **c_low,
                "stage1_pass_hits": 3, "stage1_distinct_views_count": 3,
                "has_plugin_corroboration": True, "harvester_confidence": "confident",
            }
            self.assertGreater(compute_host_corroboration_prior(c_high), compute_host_corroboration_prior(c_low))
            p1 = build_stage2_batch_prompt(
                [{"item_id": "c1", "family": "k", "language": "rust", "track": "T", "candidate": c_low, "host_supplied_source_slices": sbundle}],
                {"k": repo},
            )
            p2 = build_stage2_batch_prompt(
                [{"item_id": "c1", "family": "k", "language": "rust", "track": "T", "candidate": c_high, "host_supplied_source_slices": sbundle}],
                {"k": repo},
            )
            self.assertEqual(p1, p2)


class TestV4SubmodularAndPeerDeviance(unittest.TestCase):
    def test_submodular_kmn_matches_exact_branch_and_bound_and_handles_singleton_trap(self) -> None:
        # Classic KMN singleton trap: bundle A has cost 2, weight 2.0 (density 1.0);
        # bundle B has cost 10, weight 9.5 (density 0.95). With budget=10, density greedy picks A (2.0),
        # while KMN best-singleton check picks B (9.5 == OPT)!
        bundles = [
            {"bundle_id": "b1", "rendered_cost": 2, "witnessed_relations": {"r1"}},
            {"bundle_id": "b2", "rendered_cost": 10, "witnessed_relations": {"r2", "r3", "r4"}},
        ]
        weights = {"r1": 2.0, "r2": 3.5, "r3": 3.0, "r4": 3.0}
        sel, diag = solve_submodular_multiview_cover(bundles, weights, budget=10)
        _, opt = solve_exact_bundle_cover(bundles, weights, budget=10)
        self.assertEqual(diag["winner"], "best_singleton")
        self.assertEqual([b["bundle_id"] for b in sel], ["b2"])
        self.assertAlmostEqual(diag["achieved_weight"], opt, places=6)
        self.assertAlmostEqual(diag["optimality_ratio"], 1.0, places=6)

    def test_peer_deviance_loo_minimum_support_and_outlier_ranking(self) -> None:
        # 4 peers: 3 check permissions + locks + guards; 1 omits perm & lock!
        members = [
            {"file": "a.rs", "impl_type": "A", "name": "write", "lines": 20, "guards": 4, "guards_per_10loc": 2.0, "locks": 1, "errors": ["EPERM"], "perm_checks": 1, "user_ptr_checks": 1, "noop_or_stub_like": False},
            {"file": "b.rs", "impl_type": "B", "name": "write", "lines": 20, "guards": 4, "guards_per_10loc": 2.0, "locks": 1, "errors": ["EPERM"], "perm_checks": 1, "user_ptr_checks": 1, "noop_or_stub_like": False},
            {"file": "c.rs", "impl_type": "C", "name": "write", "lines": 20, "guards": 4, "guards_per_10loc": 2.0, "locks": 1, "errors": ["EPERM"], "perm_checks": 1, "user_ptr_checks": 1, "noop_or_stub_like": False},
            {"file": "d.rs", "impl_type": "D", "name": "write", "lines": 20, "guards": 0, "guards_per_10loc": 0.0, "locks": 0, "errors": [], "perm_checks": 0, "user_ptr_checks": 0, "noop_or_stub_like": False},
        ]
        prof = compute_peer_deviance_profile(members)
        self.assertTrue(prof["has_divergence"])
        self.assertEqual(prof["deviant_members"][0]["impl_type"], "D")
        self.assertIn("has_perm_or_mode_check", prof["deviant_members"][0]["missing_majority_checks"])
        self.assertIn("has_lock", prof["deviant_members"][0]["missing_majority_checks"])
        self.assertEqual(members[0]["missing_majority_checks"], [])

        # Tiny group (n=2): minimum-support guard suppresses unstable missing-majority flags!
        tiny = [dict(members[0]), dict(members[3])]
        prof_tiny = compute_peer_deviance_profile(tiny)
        self.assertEqual(tiny[1]["missing_majority_checks"], [])

    def test_chunks_aware_codelivery_scorer_does_not_overcredit_whole_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            # File A has ep at lines 1-5 and filler lines 6-50; File B has callee at lines 1-5.
            (repo / "a.c").write_text(
                "int sys_ep(void) {\n    return callee();\n}\n" + "\n".join(f"// pad {i}" for i in range(40)) + "\n",
                encoding="utf-8",
            )
            (repo / "b.c").write_text("int callee(void) {\n    return 0;\n}\n", encoding="utf-8")
            idx = FrozenRepoIndex(repo)
            cart = HostCartographer(idx, ["a.c", "b.c"])
            # Shard has chunks of a.c lines 20-40 (NOT containing sys_ep at lines 1-3!) + b.c lines 1-3.
            fake_shard = {
                "shard_id": "shard-01",
                "files": ["a.c", "b.c"],
                "chunks": [
                    {"path": "a.c", "start_line": 20, "end_line": 40},
                    {"path": "b.c", "start_line": 1, "end_line": 3},
                ],
            }
            codeliv = cart.evaluate_relation_codelivery([fake_shard])
            self.assertEqual(codeliv["vertical_chains_total"], 1)
            self.assertEqual(codeliv["vertical_chains_codelivered"], 0)


class TestV4CorrelationClusteringAndHungarian(unittest.TestCase):
    def test_correlation_clustering_is_permutation_invariant_across_50_shuffles(self) -> None:
        # Includes Codex's 3-item chain counterexample (lines 1, 13, 25) + distinct dispatcher bugs!
        base = [
            {"taxonomy_class": "S1", "subtype": "S1-B", "location": "a.c:1-2", "title": "stub handler", "description": "returns zero stub handler", "stage1_pass_index": 1},
            {"taxonomy_class": "S1", "subtype": "S1-B", "location": "a.c:13-14", "title": "stub handler", "description": "returns zero stub handler", "stage1_pass_index": 1},
            {"taxonomy_class": "S1", "subtype": "S1-B", "location": "a.c:25-26", "title": "stub handler", "description": "returns zero stub handler", "stage1_pass_index": 1},
            {"taxonomy_class": "S2", "subtype": "S2", "location": "file.c:60-68", "title": "FD_FIFO spinlock deadlock", "description": "holds spinlock across fiforead sleep", "stage1_pass_index": 1},
            {"taxonomy_class": "S2", "subtype": "S2", "location": "file.c:140-148", "title": "FD_SOCKET panic on write", "description": "calls panic in filewrite for socket", "stage1_pass_index": 1},
            {"taxonomy_class": "S2", "subtype": "S2", "location": "file.c:61-67", "title": "FD_FIFO holds spinlock in fiforead", "description": "holds spinlock across fiforead sleep path", "stage1_pass_index": 2},
        ]
        rng = random.Random(42)
        sigs: set[str] = set()
        for _ in range(50):
            shuf = list(base)
            rng.shuffle(shuf)
            res = canonical_merge_candidates(shuf, clustering_mode="correlation")
            sig = json.dumps([(r["taxonomy_class"], r["location"], r["title"], r["stage1_pass_hits"]) for r in res], sort_keys=False)
            sigs.add(sig)
            # Distinct dispatcher bugs at file.c:60-68 and file.c:140-148 must NEVER collapse!
            s2_locs = [r["location"] for r in res if r["taxonomy_class"] == "S2"]
            self.assertEqual(len(s2_locs), 2)
        self.assertEqual(len(sigs), 1)

    def test_hungarian_strictly_beats_greedy_and_preserves_max_cardinality(self) -> None:
        weights = [
            [10.90, 10.85],
            [10.85, 10.10],
        ]
        pairs = hungarian_max_weight_matching(weights)
        self.assertEqual(set(pairs), {(0, 1), (1, 0)})
        self.assertAlmostEqual(sum(weights[r][c] for r, c in pairs), 21.70, places=6)

        # Verify rectangular matrix (3 x 2) with forbidden zero edges
        rect = [
            [0.0, 5.8],
            [5.9, 5.7],
            [5.6, 0.0],
        ]
        rpairs = hungarian_max_weight_matching(rect)
        self.assertEqual(len(rpairs), 2)
        self.assertAlmostEqual(sum(rect[r][c] for r, c in rpairs), 5.8 + 5.9, places=6)


class TestV4GapVerifyTypestateReachabilityAndDelegation(unittest.TestCase):
    def test_def_use_typestate_dead_code_reachability_and_typed_delegation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "fs.rs").write_text(
                "static SPECIAL_TABLE: Mutex<BTreeMap<String, u32>> = Mutex::new(BTreeMap::new());\n"
                "pub struct MyFile {\n"
                "    inner: BackendFile,\n"
                "    status_flags: u32,\n"
                "}\n"
                "impl MyFile {\n"
                "    pub fn write(&self, buf: &[u8]) -> usize {\n"
                "        self.inner.write(buf)\n"
                "    }\n"
                "    pub fn set_status_flags(&mut self, f: u32) {\n"
                "        self.status_flags = f;\n"
                "    }\n"
                "}\n"
                "pub fn register_entry(k: String, v: u32) {\n"
                "    SPECIAL_TABLE.lock().insert(k, v);\n"
                "}\n"
                "pub fn lookup_entry(k: &str) -> Option<u32> {\n"
                "    SPECIAL_TABLE.lock().get(k).copied()\n"
                "}\n"
                "fn orphaned_dead_helper(x: usize) -> usize {\n"
                "    x + 1\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "backend.rs").write_text(
                "pub struct BackendFile;\n"
                "impl BackendFile {\n"
                "    pub fn write(&self, buf: &[u8]) -> usize {\n"
                "        buf.len()\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            idx = FrozenRepoIndex(repo)
            sh = build_coverage_shards(repo, scope_files=["fs.rs"])

            # 1. Typed field receiver `self.inner.write` resolves across files + sibling `set_status_flags`!
            sb_write = build_obligation_gap_slice(
                repo,
                {"candidate_id": "c1", "taxonomy_class": "S1", "subtype": "S1-D", "location": "fs.rs:7-9", "title": "MyFile::write 未同步 status_flags", "description": "self.inner.write 透传但 set_status_flags 未更新"},
                scope_graph=sh["graph"], repo_index=idx,
            )
            slice_paths = [s["path"] for s in sb_write["slices"]]
            self.assertIn("backend.rs", slice_paths)

            # 2. Def-use census accurately reports write=1, read=1, remove=0 for SPECIAL_TABLE!
            sb_tbl = build_obligation_gap_slice(
                repo,
                {"candidate_id": "c2", "taxonomy_class": "S3", "subtype": "S3", "location": "fs.rs:14-16", "title": "SPECIAL_TABLE 泄漏", "description": "SPECIAL_TABLE 写入无移除"},
                scope_graph=sh["graph"], repo_index=idx,
            )
            cert_txt = "\n".join(sb_tbl["whole_repo_census_certificate"])
            self.assertIn("写入/插入=1处", cert_txt)
            self.assertIn("读取/查询=1处", cert_txt)
            self.assertIn("移除/释放=0处", cert_txt)

            # 3. Unreachable dead helper emits `no_observed_reference_in_indexed_sources`!
            sb_dead = build_obligation_gap_slice(
                repo,
                {"candidate_id": "c3", "taxonomy_class": "S2", "subtype": "S2", "location": "fs.rs:20-22", "title": "orphaned_dead_helper 溢出", "description": "运行时溢出"},
                scope_graph=sh["graph"], repo_index=idx,
            )
            self.assertEqual(sb_dead["enclosing_reachability_census"]["status"], "no_observed_reference_in_indexed_sources")


class TestV4MSPRTAndConformalRiskControl(unittest.TestCase):
    def _mk_vote(self, idx: int, verdict: str, cross_file: bool = False) -> dict:
        spans = [{"ref": "a.rs:1-5", "path": "a.rs"}]
        if cross_file:
            spans.append({"ref": "b.rs:10-20", "path": "b.rs"})
        return {
            "vote_index": idx,
            "verdict": verdict,
            "reason": "grounded reason",
            "verified_spans": spans if verdict == "supported" else [],
            "verified_counterevidence_spans": spans if verdict == "contradicted" else [],
            "demoted_for_ungrounded_spans": False,
        }

    def test_msprt_never_confirms_on_single_vote_and_rescues_high_prior_vote1_dissent(self) -> None:
        # 1 supported vote -> must NOT stop/confirm yet!
        stop1, st1 = msprt_should_stop([self._mk_vote(1, "supported", cross_file=True)], scheduled_k=3)
        self.assertFalse(stop1)
        self.assertEqual(st1["final_decision"], "needs_human_review")

        # 2 grounded supported votes -> early-stops and confirms at K=2!
        stop2, st2 = msprt_should_stop(
            [self._mk_vote(1, "supported", True), self._mk_vote(2, "supported", True)], scheduled_k=3
        )
        self.assertTrue(stop2)
        self.assertEqual(st2["final_decision"], "confirmed")
        self.assertEqual(st2["effective_k"], 2)

        # Single-view low-prior grounded refutation -> early-stops at K=1!
        low_cand = {"stage1_distinct_views_count": 1, "stage1_pass_hits": 1, "has_plugin_corroboration": False}
        stop_low, st_low = msprt_should_stop([self._mk_vote(1, "contradicted", True)], candidate=low_cand, scheduled_k=3)
        self.assertTrue(stop_low)
        self.assertEqual(st_low["final_decision"], "refuted")
        self.assertEqual(st_low["effective_k"], 1)

        # Multi-view high-prior candidate getting 1 contradicted vote -> does NOT prematurely stop at K=1!
        high_cand = {"stage1_distinct_views_count": 2, "stage1_pass_hits": 1, "has_plugin_corroboration": False}
        stop_hi, _ = msprt_should_stop([self._mk_vote(1, "contradicted", False)], candidate=high_cand, scheduled_k=3)
        self.assertFalse(stop_hi)
        # If Votes 2 & 3 both support it -> rescued and confirmed!
        rescued = aggregate_self_consistency_votes(
            [self._mk_vote(1, "contradicted", False), self._mk_vote(2, "supported", True), self._mk_vote(3, "supported", True)],
            policy="msprt", expected_k=3, candidate=high_cand,
        )
        self.assertEqual(rescued["final_decision"], "confirmed")

    def test_conformal_risk_control_report_envelope_and_ltt(self) -> None:
        # 25 calibration items: 20 valid (high score >= 0.8), 5 invalid (low score <= 0.4)
        cal = [(0.92, False)] * 20 + [(0.30, True)] * 5
        crc = calibrate_conformal_risk_control(cal, alpha=0.10)
        self.assertTrue(crc["feasible"])
        self.assertLessEqual(crc["crc_upper_bound"], 0.10 + 1e-9)
        self.assertGreater(crc["threshold"], 0.30)
        self.assertLessEqual(crc["threshold"], 0.92)

        # Small-sample infeasibility check: at alpha=0.05, n=10 < ceil(1/0.05 - 1)=19 must abstain_all!
        crc_small = calibrate_conformal_risk_control([(0.95, False)] * 10, alpha=0.05)
        self.assertFalse(crc_small["feasible"])
        self.assertTrue(crc_small["abstain_all"])

        # Report-level FDP upper envelope CRC over 20 exchangeable reports (alpha=0.10 -> feasible!).
        reports = [[(0.95, False), (0.90, False), (0.20, True)] for _ in range(20)]
        rep_crc = calibrate_report_fdp_envelope_crc(reports, alpha=0.10)
        self.assertTrue(rep_crc["feasible"])
        self.assertLessEqual(rep_crc["crc_upper_bound"], 0.10 + 1e-9)

        # Learn-then-Test finite-grid FDR control
        ltt = calibrate_learn_then_test_fdr([(0.95, False)] * 30 + [(0.25, True)] * 10, alpha=0.10, delta=0.10)
        self.assertTrue(ltt["feasible"])
        self.assertGreater(ltt["threshold"], 0.25)


class TestV4WholeSystemComparisonAndPipeline(unittest.TestCase):
    def test_threshold_first_monotonic_alignment_dp_and_collinearity(self) -> None:
        # Below-threshold edge (0,0)=0.84 must NOT steal (0,1)=0.91!
        sim = [
            [0.84, 0.91, 0.10],
            [0.10, 0.84, 0.90],
        ]
        res = thresholded_monotonic_segment_alignment(sim, [(1, 10), (11, 20)], [(1, 10), (11, 20), (21, 30)], 0.85)
        self.assertEqual(res["hits"], 2)
        self.assertAlmostEqual(res["total_weight"], 1.81, places=4)
        col = compute_segment_collinearity(res["matched_segment_pairs"])
        self.assertEqual(col["lis_ratio"], 1.0)
        self.assertEqual(col["kendall_tau"], 1.0)

        # Completely reversed pairs -> lis_ratio=0.25, kendall_tau=-1.0!
        rev = [
            {"q_lines": [1, 5], "c_lines": [40, 45]},
            {"q_lines": [10, 15], "c_lines": [30, 35]},
            {"q_lines": [20, 25], "c_lines": [20, 25]},
            {"q_lines": [30, 35], "c_lines": [10, 15]},
        ]
        col_rev = compute_segment_collinearity(rev)
        self.assertEqual(col_rev["lis_ratio"], 0.25)
        self.assertEqual(col_rev["kendall_tau"], -1.0)

    def test_bm25_idf_positive_and_simhash_backend_mismatch_guard(self) -> None:
        raw_idf, _ = compute_idf([{"u", "a"}, {"u", "b"}])
        bm25_idf, def_w = compute_bm25_idf([{"u", "a"}, {"u", "b"}])
        self.assertEqual(raw_idf["u"], 0.0)
        self.assertGreater(bm25_idf["u"], 0.0)
        self.assertGreater(def_w, bm25_idf["a"])
        # Empty corpus safe
        self.assertEqual(compute_bm25_idf([]), ({}, 1.0))

        # SimHash backend mismatch must raise ValueError instead of silently querying wrong hashes!
        with tempfile.TemporaryDirectory() as td:
            idf_p = Path(td) / "idf.json"
            idx_p = Path(td) / "idx.pkl"
            wrong_backend = "xxh64" if get_hash_backend() != "xxh64" else "blake2b_64"
            idf_p.write_text(json.dumps({"idf": {"a": 1.0}, "default_weight": 1.0, "hash_backend": wrong_backend}), encoding="utf-8")
            idx = SegmentedIndex()
            idx.add(1, token_hash("a"))
            idx.metadata = {"kind": "feature_simhash", "version": 2, "hash_backend": wrong_backend}
            idx.save(idx_p)
            with self.assertRaises(ValueError):
                SimHashQuery(idf_p, idx_p)

    def test_unified_pipeline_config_discovery_bundle_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "a.c").write_text("int sys_read(void) { return vfs_read(); }\n", encoding="utf-8")
            (repo / "b.c").write_text("int vfs_read(void) { return 0; }\n", encoding="utf-8")
            cfg = AuditPipelineConfig.v4_default()
            b1, idx1, _ = build_discovery_bundle(repo, scope_files=["a.c", "b.c"], config=cfg)
            b2, _, _ = build_discovery_bundle(repo, scope_files=["a.c", "b.c"], config=cfg, repo_index=idx1)
            self.assertEqual([u["shard_id"] for u in b1["shards"]], [u["shard_id"] for u in b2["shards"]])
            self.assertEqual(b1["multiview_meta"]["line_coverage_ratio"], 1.0)


class TestV4Round2AdversarialGuards(unittest.TestCase):
    """Regression suite covering every Round-2 Codex (`gpt-6.2-astra`) release blocker."""

    def test_msprt_rejects_duplicate_vote_index_and_never_confirms_at_expected_k1(self) -> None:
        v1 = {
            "vote_index": 1,
            "verdict": "supported",
            "reason": "grounded",
            "verified_spans": [{"ref": "a.rs:1-5", "path": "a.rs"}],
            "verified_counterevidence_spans": [],
        }
        # Single supported vote at expected_k=1 MUST abstain, never confirm!
        res_k1 = aggregate_msprt_votes([v1], expected_k=1)
        self.assertEqual(res_k1["final_decision"], "needs_human_review")
        self.assertEqual(res_k1["decision_rule_kind"], "prior_weighted_sequential_lr")

        # Duplicate vote_index=1 MUST raise ValueError instead of double-counting!
        with self.assertRaises(ValueError):
            aggregate_msprt_votes([v1, dict(v1)], expected_k=3)

        # Invalid parameters must raise ValueError!
        with self.assertRaises(ValueError):
            aggregate_msprt_votes([v1], alpha_fp=0.6, beta_fn=0.5)

    def test_ltt_fixed_sequence_halts_at_first_non_rejection_without_skipping(self) -> None:
        # Score 0.90 has 2 invalid out of 3 (fails alpha=0.10); score 0.50 has 2 invalid out of 80 (would pass!).
        # Strict fixed-sequence testing starting at 0.90 MUST halt at 0.90 and NOT skip past failure to 0.50!
        cal = [(0.92, True), (0.91, True), (0.90, False)] + [(0.55, False)] * 77
        ltt_fs = calibrate_learn_then_test_fdr(
            cal, alpha=0.10, delta=0.10, score_grid=[0.90, 0.50], correction="fixed_sequence", start_threshold=0.90
        )
        self.assertFalse(ltt_fs["feasible"])
        self.assertTrue(ltt_fs["abstain_all"])
        self.assertEqual(ltt_fs["halted_at_threshold"], 0.90)
        # Whereas Bonferroni tests the prespecified grid independently and validly finds 0.50!
        ltt_bonf = calibrate_learn_then_test_fdr(
            cal, alpha=0.10, delta=0.10, score_grid=[0.90, 0.50], correction="bonferroni"
        )
        self.assertTrue(ltt_bonf["feasible"])
        self.assertEqual(ltt_bonf["threshold"], 0.50)

    def test_cartographer_manifest_order_invariance_and_callsite_witness_requirement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            # Two identically named methods in same file (different impl blocks) + entry with late call site!
            (repo / "entry.rs").write_text(
                "pub fn sys_do() {\n"
                + "".join(f"    let _x{i} = {i};\n" for i in range(25))
                + "    backend_op();\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "back.rs").write_text(
                "pub fn backend_op() -> usize {\n    42\n}\n",
                encoding="utf-8",
            )
            idx = FrozenRepoIndex(repo)
            c_fwd = HostCartographer(idx, ["entry.rs", "back.rs"])
            c_rev = HostCartographer(idx, ["back.rs", "entry.rs"])
            self.assertEqual(
                [vc["chain_id"] for vc in c_fwd.vertical_chains],
                [vc["chain_id"] for vc in c_rev.vertical_chains],
            )
            # Shard covering entry lines 1-10 (MISSING call-site line 27!) + back.rs lines 1-3 must NOT get witness credit!
            missing_callsite_unit = {
                "shard_id": "u-miss",
                "file_ranges": [
                    {"path": "entry.rs", "start_line": 1, "end_line": 10},
                    {"path": "back.rs", "start_line": 1, "end_line": 3},
                ],
            }
            ev_miss = c_fwd.evaluate_relation_codelivery([missing_callsite_unit])
            self.assertEqual(ev_miss["vertical_chains_codelivered"], 0)
            # Including line 27 grants witness credit!
            with_callsite_unit = {
                "shard_id": "u-hit",
                "file_ranges": [
                    {"path": "entry.rs", "start_line": 1, "end_line": 28},
                    {"path": "back.rs", "start_line": 1, "end_line": 3},
                ],
            }
            ev_hit = c_fwd.evaluate_relation_codelivery([with_callsite_unit])
            self.assertEqual(ev_hit["vertical_chains_codelivered"], 1)
            self.assertEqual(ev_hit["vertical_full_witness_codelivered"], 1)

    def test_cargo_version_mismatch_extern_trait_unfolding_container_rmw_and_observed_ref(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / ".cargo").mkdir()
            (repo / ".cargo/config.toml").write_text(
                '[source.crates-io]\nreplace-with = "vendored-sources"\n[source.vendored-sources]\ndirectory = "vendor"\n',
                encoding="utf-8",
            )
            (repo / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\n[dependencies]\nmy_proxy = "0.2.0"\nwrong_ver = "1.0.0"\n',
                encoding="utf-8",
            )
            (repo / "Cargo.lock").write_text(
                '[[package]]\nname = "my_proxy"\nversion = "0.2.0"\n\n[[package]]\nname = "wrong_ver"\nversion = "1.0.0"\n',
                encoding="utf-8",
            )
            # Correct version vendor crate with `#[extern_trait(CustomProxy)]` + thin wrapper!
            (repo / "vendor/my_proxy/src").mkdir(parents=True)
            (repo / "vendor/my_proxy/Cargo.toml").write_text('[package]\nname = "my_proxy"\nversion = "0.2.0"\n', encoding="utf-8")
            (repo / "vendor/my_proxy/src/lib.rs").write_text(
                "#[extern_trait(CustomProxy)]\n"
                "pub unsafe trait CustomIo {\n"
                "    fn new() -> Self;\n"
                "    fn xfer(&mut self, v: usize);\n"
                "}\n"
                "pub fn proxy_xfer_slice(v: usize) {\n"
                "    CustomProxy::new().xfer(v);\n"
                "}\n"
                "pub fn proxy_xfer(v: usize) {\n"
                "    proxy_xfer_slice(v);\n"
                "}\n",
                encoding="utf-8",
            )
            # Mismatched version vendor crate (`2.0.0` vs lock `1.0.0`) MUST be rejected!
            (repo / "vendor/wrong_ver/src").mkdir(parents=True)
            (repo / "vendor/wrong_ver/Cargo.toml").write_text('[package]\nname = "wrong_ver"\nversion = "2.0.0"\n', encoding="utf-8")
            (repo / "vendor/wrong_ver/src/lib.rs").write_text("pub fn bad() {}\n", encoding="utf-8")

            # Kernel caller + concrete `impl CustomIo` + two distinct containers on adjacent lines!
            (repo / "kernel/src").mkdir(parents=True)
            (repo / "kernel/src/io_impl.rs").write_text(
                "struct KernIo;\n"
                "#[extern_trait]\n"
                "unsafe impl CustomIo for KernIo {\n"
                "    fn new() -> Self { Self }\n"
                "    fn xfer(&mut self, v: usize) { let _ = v; }\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "kernel/src/drv.rs").write_text(
                "static DEV_NODES: Mutex<BTreeMap<u32, u32>> = Mutex::new(BTreeMap::new());\n"
                "static OTHER_CACHE: Mutex<BTreeMap<u32, u32>> = Mutex::new(BTreeMap::new());\n"
                "pub fn drv_op(x: usize) {\n"
                "    let _ = OTHER_CACHE.lock().get(&1);\n"
                "    DEV_NODES.lock().insert(1, 2);\n"
                "    proxy_xfer(x);\n"
                "}\n"
                "pub fn sys_entry() { drv_op(7); }\n",
                encoding="utf-8",
            )

            allowed, ledger = discover_active_local_cargo_crates(repo)
            self.assertIn("vendor/my_proxy", allowed)
            self.assertNotIn("vendor/wrong_ver", allowed)
            self.assertTrue(ledger["vendor/my_proxy"]["version_verified"])

            idx = FrozenRepoIndex(repo)
            self.assertEqual(idx.extern_trait_aliases.get("CustomProxy"), "CustomIo")
            sh = build_coverage_shards(repo, scope_files=["kernel/src/drv.rs"])
            sb = build_obligation_gap_slice(
                repo,
                {
                    "candidate_id": "t-gen",
                    "taxonomy_class": "S2",
                    "subtype": "S2",
                    "location": "kernel/src/drv.rs:3-7",
                    "title": "drv_op 通过 proxy_xfer 访问并写入 DEV_NODES",
                    "description": "DEV_NODES 仅写入未移除，且 proxy_xfer 委托给后端",
                },
                scope_graph=sh["graph"],
                repo_index=idx,
            )
            # General 2-hop thin-wrapper + extern_trait unfolding MUST pull kernel/src/io_impl.rs!
            self.assertIn("kernel/src/io_impl.rs", [s["path"] for s in sb["slices"]])
            # Adjacent OTHER_CACHE.get MUST NOT cause false read/rmw on DEV_NODES!
            cert = "\n".join(sb["whole_repo_census_certificate"])
            self.assertIn("DEV_NODES", cert)
            self.assertIn("写入/插入=1处", cert)
            self.assertIn("读取/查询=0处", cert)
            # Called function must report honest `observed_reference` (not `witnessed_reachable`)!
            self.assertEqual(sb["enclosing_reachability_census"]["status"], "observed_reference")
            # Rendered census header must NOT overclaim "100% 仓库源码静态精确统计"!
            self.assertNotIn("100% 仓库源码静态精确统计", sb["rendered_text"])

    def test_strict_full_json_permutation_invariance_on_tied_view_kind_and_primary_location(self) -> None:
        occ_a = {
            "taxonomy_class": "S1",
            "subtype": "S1-B",
            "location": "kernel/fs.rs:10-20",
            "enclosing_symbol": "File::write",
            "title": "identical title",
            "description": "identical description text",
            "view_kind": "clean_base",
            "shard_id": "sh-01",
            "stage1_pass_index": 1,
        }
        occ_b = {
            **occ_a,
            "location": "kernel/fs.rs:12-24",
            "view_kind": "vertical_contract",
            "shard_id": "unit-01-vert",
            "stage1_pass_index": 2,
        }
        m_ab = canonical_merge_candidates([occ_a, occ_b], total_stage1_passes=2, clustering_mode="correlation")
        m_ba = canonical_merge_candidates([occ_b, occ_a], total_stage1_passes=2, clustering_mode="correlation")
        # Full serialized JSON (including view_kind, provenance_sources order, location, cluster_span_union) MUST match!
        self.assertEqual(
            json.dumps(m_ab, ensure_ascii=False, sort_keys=True),
            json.dumps(m_ba, ensure_ascii=False, sort_keys=True),
        )
        # Primary location stays on medoid occurrence while cluster_span_union holds the union!
        self.assertEqual(m_ab[0]["cluster_span_union"], "kernel/fs.rs:10-24")
        self.assertIn(m_ab[0]["location"], ("kernel/fs.rs:10-20", "kernel/fs.rs:12-24"))

    def test_simhash_rejects_legacy_missing_backend_and_tampered_idf_payload(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            idf_p = Path(td) / "idf.json"
            idx_p = Path(td) / "idx.pkl"
            # Case 1: Legacy artifact with NO `hash_backend` field must be treated as `xxhash`
            # and rejected whenever current runtime backend is `blake2b_64`!
            if get_hash_backend() != "xxhash":
                idf_p.write_text(json.dumps({"idf": {"a": 1.0}, "default_weight": 1.0}), encoding="utf-8")
                idx = SegmentedIndex()
                idx.add(1, token_hash("a"))
                idx.metadata = {"kind": "feature_simhash", "version": 1}
                idx.save(idx_p)
                with self.assertRaises(ValueError):
                    SimHashQuery(idf_p, idx_p)

            # Case 2: Matching `idf_sha256` header strings, but IDF weights payload was tampered!
            cur_be = get_hash_backend()
            orig_sha = _idf_digest({"a": 1.0}, 1.0, "raw_log")
            idf_p.write_text(
                json.dumps({
                    "idf": {"a": 99.0},  # tampered weight!
                    "default_weight": 1.0,
                    "idf_formula": "raw_log",
                    "idf_sha256": orig_sha,
                    "hash_backend": cur_be,
                }),
                encoding="utf-8",
            )
            idx2 = SegmentedIndex()
            idx2.add(1, token_hash("a"))
            idx2.metadata = {
                "kind": "feature_simhash",
                "version": 2,
                "hash_backend": cur_be,
                "idf_formula": "raw_log",
                "idf_sha256": orig_sha,
            }
            idx2.save(idx_p)
            with self.assertRaises(ValueError):
                SimHashQuery(idf_p, idx_p)

    def test_pipeline_single_repo_index_build_and_stage1_prompt_hash_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "a.c").write_text("int sys_read(void) { return vfs_read(); }\n", encoding="utf-8")
            (repo / "b.c").write_text("int vfs_read(void) { return 0; }\n", encoding="utf-8")
            cfg = AuditPipelineConfig.v4_default()
            init_calls = 0
            orig_init = FrozenRepoIndex.__init__

            def _counting_init(self_idx, r):
                nonlocal init_calls
                init_calls += 1
                return orig_init(self_idx, r)

            FrozenRepoIndex.__init__ = _counting_init  # type: ignore[method-assign]
            try:
                bundle, idx, _ = build_discovery_bundle(repo, scope_files=["a.c", "b.c"], config=cfg)
                prompts = [
                    build_stage1_user_prompt(
                        repo, sh, kernel_name="demo", track="T", domain_note="d", repo_index=idx
                    )
                    for sh in bundle["shards"]
                ]
            finally:
                FrozenRepoIndex.__init__ = orig_init  # type: ignore[method-assign]
            self.assertEqual(init_calls, 1)
            self.assertGreaterEqual(len(prompts), 1)


class TestV4Round3CounterexampleGuards(unittest.TestCase):
    """Targeted regression tests for every adversarial counterexample raised in Round-3 Codex audit."""

    def test_msprt_schedule_bounds_and_unavailable_comparator_metrics_consumer(self) -> None:
        v4 = {"vote_index": 4, "verdict": "supported", "reason": "ok", "verified_spans": [{"ref": "a.rs:1-2", "path": "a.rs"}], "verified_counterevidence_spans": []}
        v5 = {**v4, "vote_index": 5}
        # Out-of-schedule vote indices [4, 5] under expected_k=3 MUST raise ValueError!
        with self.assertRaises(ValueError):
            aggregate_msprt_votes([v4, v5], expected_k=3)

        # evaluate_fixed_pool_adjudication MUST count unavailable_early_stopped separately (never KeyError(None)!)
        items = [
            {
                "item_id": "it-1",
                "effective_verdict": "contradicted",
                "votes": [{"vote_index": 1, "verdict": "contradicted"}],
                "policy_aggregations": {
                    "majority": {"policy": "majority", "status": "unavailable_early_stopped", "effective_verdict": None, "final_decision": None, "effective_k": 1}
                },
            }
        ]
        ev = evaluate_fixed_pool_adjudication(items, {"it-1": "contradicted"}, policy="majority")
        self.assertEqual(ev["unavailable_early_stopped_count"], 1)
        self.assertEqual(ev["unavailable_early_stopped_ids"], ["it-1"])
        self.assertEqual(ev["total"], 0)

    def test_cartographer_excludes_declaration_names_and_unrounded_submodular_density(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            # Two files both defining `fn write(...)`, where neither calls the other!
            (repo / "a.rs").write_text("pub fn sys_write() -> usize { 1 }\npub fn write() -> usize { 0 }\n", encoding="utf-8")
            (repo / "b.rs").write_text("pub fn write() -> usize { 2 }\n", encoding="utf-8")
            idx = FrozenRepoIndex(repo)
            cart = HostCartographer(idx, ["a.rs", "b.rs"])
            # Declaration name `write` MUST NOT create a fake cross-file call from a.rs::write -> b.rs::write!
            calls_a = cart._extract_calls_with_lines_in_span("a.rs", 2, 2, self_fn_name="write")
            self.assertNotIn("write", calls_a)

        # Tiny-weight submodular instance that previously broke due to round(density, 8)!
        # Bundle 0 has slightly higher true density (2e-10 / 1) than bundle 1 (1e-10 / 1);
        # rounding to 8 decimals collapsed both to 0.0 and broke greedy selection!
        bundles = [
            {"bundle_id": "b_z_best", "rendered_cost": 1, "witnessed_relations": {"r_hi"}},
            {"bundle_id": "b_a_worse", "rendered_cost": 1, "witnessed_relations": {"r_lo"}},
        ]
        weights = {"r_hi": 2e-10, "r_lo": 1e-10}
        sel, diag = solve_submodular_multiview_cover(bundles, weights, budget=1)
        self.assertEqual([b["bundle_id"] for b in sel], ["b_z_best"])
        self.assertAlmostEqual(diag["optimality_ratio"], 1.0, places=6)

        # Codex Round-4 rescaling counterexample: budget=100, (1, 1e-11) vs (100, 5e-10).
        # Absolute 1e-9 tolerances previously broke both best-singleton comparison and B&B oracle!
        scaled_bundles = [
            {"bundle_id": "b_tiny", "rendered_cost": 1, "witnessed_relations": {"r_small"}},
            {"bundle_id": "b_big", "rendered_cost": 100, "witnessed_relations": {"r_big"}},
        ]
        scaled_weights = {"r_small": 1e-11, "r_big": 5e-10}
        sel_s, diag_s = solve_submodular_multiview_cover(scaled_bundles, scaled_weights, budget=100)
        chosen_opt, opt_w = solve_exact_bundle_cover(scaled_bundles, scaled_weights, budget=100)
        self.assertEqual([b["bundle_id"] for b in sel_s], ["b_big"])
        self.assertEqual(diag_s["winner"], "best_singleton")
        self.assertEqual(chosen_opt, [1])
        self.assertAlmostEqual(opt_w, 5e-10, places=18)
        self.assertAlmostEqual(diag_s["optimality_ratio"], 1.0, places=6)

    def test_medoid_empty_enclosing_symbol_never_inherits_seed_and_nested_key_invariant(self) -> None:
        o1 = {
            "taxonomy_class": "S1", "subtype": "S1-B", "location": "x.c:1-4",
            "enclosing_symbol": "prev_fn", "title": "same title", "description": "same desc",
            "stage1_pass_index": 1, "extra_meta": {"nested": [1, 2]},
        }
        o2 = {
            "taxonomy_class": "S1", "subtype": "S1-B", "location": "x.c:2-5",
            "enclosing_symbol": "", "title": "same title", "description": "same desc",
            "stage1_pass_index": 2, "extra_meta": {"nested": [3, 4]},
        }
        # Force o2 to be medoid by adding o3 matching o2's exact text/span
        o3 = {**o2, "stage1_pass_index": 3, "description": "same desc extra"}
        o2_exact = {**o2, "description": "same desc extra"}
        m_123 = canonical_merge_candidates([o1, o2_exact, o3], total_stage1_passes=3, clustering_mode="correlation")
        m_321 = canonical_merge_candidates([o3, o2_exact, o1], total_stage1_passes=3, clustering_mode="correlation")
        self.assertEqual(len(m_123), 1)
        # Medoid is at x.c:2-5 with empty enclosing_symbol -> MUST stay "", NOT inherit "prev_fn"!
        self.assertEqual(m_123[0]["location"], "x.c:2-5")
        self.assertEqual(m_123[0]["enclosing_symbol"], "")
        self.assertEqual(
            json.dumps(m_123, ensure_ascii=False, sort_keys=True),
            json.dumps(m_321, ensure_ascii=False, sort_keys=True),
        )

    def test_simhash_legacy_index_without_metadata_rejected_even_with_blake2b_idf(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            idf_p = Path(td) / "idf.json"
            idx_p = Path(td) / "idx.pkl"
            cur_be = get_hash_backend()
            if cur_be != "xxh64":
                # Metadata-free legacy xxHash index paired with a blake2b_64-tagged IDF MUST be rejected!
                sha = _idf_digest({"a": 1.0}, 1.0, "raw_log")
                idf_p.write_text(
                    json.dumps({
                        "idf": {"a": 1.0}, "default_weight": 1.0, "idf_formula": "raw_log",
                        "idf_sha256": sha, "hash_backend": cur_be,
                    }),
                    encoding="utf-8",
                )
                idx = SegmentedIndex()
                idx.add(1, token_hash("a"))
                idx.metadata = {"kind": "feature_simhash", "version": 1}  # NO hash_backend!
                idx.save(idx_p)
                with self.assertRaises(ValueError):
                    SimHashQuery(idf_p, idx_p)

    def test_simhash_pythonhashseed_determinism_and_code_index_backend_guard(self) -> None:
        import os
        import subprocess
        import sys
        from oskernel_agent.comparison.simhash.code_index import CodeSimHashQuery

        agent_root = Path(__file__).resolve().parents[1]
        # 1. Weighted SimHash fingerprint MUST be identical across PYTHONHASHSEED values!
        probe = (
            "from oskernel_agent.comparison.simhash.simhash import SimHasher; "
            "toks = [f'tok_{i}' for i in range(40)]; "
            "w = {t: (0.1 + 0.037 * i) for i, t in enumerate(toks)}; "
            "print(SimHasher(w, 1.0).compute(toks)[0])"
        )
        fps = set()
        for seed in ("1", "2", "42", "1337"):
            env = dict(os.environ, PYTHONHASHSEED=seed, PYTHONPATH=str(agent_root / "src"))
            out = subprocess.check_output([sys.executable, "-c", probe], env=env, text=True).strip()
            fps.add(out)
        self.assertEqual(len(fps), 1, f"Weighted SimHash drifted across PYTHONHASHSEED: {fps}")

        # 2. CodeSimHashQuery rejects missing legacy metadata under non-xxh64 backend!
        with tempfile.TemporaryDirectory() as td:
            idx_p = Path(td) / "code_idx.pkl"
            idx = SegmentedIndex()
            idx.add(1, token_hash("a"))
            idx.metadata = {"kind": "normalized_code_simhash", "version": 1, "token_counts": {1: 20}}
            idx.save(idx_p)
            if get_hash_backend() != "xxh64":
                with self.assertRaises(ValueError):
                    CodeSimHashQuery(idx_p)

    def test_delivery_report_unavailable_comparator_and_zero_vote_msprt_score(self) -> None:
        from oskernel_agent.audit.report import build_delivery_report

        # Zero-vote MSPRT MUST NOT emit a prior-only score > 0 above CRC/LTT thresholds!
        empty_m = aggregate_msprt_votes([], expected_k=3, candidate={"stage1_distinct_views_count": 2})
        self.assertEqual(empty_m["posterior_p_valid"], 0.0)
        self.assertFalse(empty_m["score_eligible"])
        self.assertGreater(empty_m["prior_p_valid"], 0.0)

        # `unavailable_early_stopped` comparator MUST NOT fall into `refuted`!
        cand = {
            "candidate_id": "cand-001", "taxonomy_class": "S1", "subtype": "S1-B",
            "location": "a.c:1-5", "title": "t", "description": "d",
        }
        stage2_fake = {
            "items": [{
                "item_id": "cand-001",
                "candidate": cand,
                "votes": [{"verdict": "contradicted", "vote_index": 1}],
                "scheduled_k": 3,
                "completed_k": 1,
                "effective_k": 1,
                "early_stopped_k2": True,
                "execution_incomplete": False,
                "score_eligible": True,
                "posterior_p_valid": 0.02,
                "decision": "refuted",
                "effective_verdict": "contradicted",
                "vote_counts": {"supported": 0, "contradicted": 1, "insufficient": 0},
                "unanimous": False,
                "reason": "early stopped",
                "verified_spans": [],
                "verified_counterevidence_spans": [],
                "policy_aggregations": {
                    "majority": {
                        "policy": "majority",
                        "status": "unavailable_early_stopped",
                        "final_decision": None,
                        "effective_verdict": None,
                        "majority_lean": None,
                        "vote_counts": {"supported": 0, "contradicted": 1, "insufficient": 0},
                        "scheduled_k": 3,
                        "completed_k": 1,
                        "effective_k": 1,
                        "execution_incomplete": True,
                        "unanimous": False,
                        "reason": "unavailable due to early stop",
                        "verified_spans": [],
                        "verified_counterevidence_spans": [],
                    }
                },
            }]
        }
        deliv = build_delivery_report(
            kernel_name="Demo", family_id="demo", track="Track A", guides_sha={},
            exposure_audit={"exposed_impl_files": 1, "target_impl_files": 1, "impl_file_exposure_recall": 1.0,
                            "exposed_impl_lines": 10, "target_impl_lines": 10, "impl_line_exposure_recall": 1.0, "shard_count": 1},
            plugin_counts={}, merged_candidates=[cand], stage2_result=stage2_fake, policy="majority",
        )
        self.assertEqual(deliv["summary_counts"]["refuted"], 0)
        self.assertEqual(deliv["summary_counts"]["unavailable_early_stopped"], 1)
        self.assertEqual(len(deliv["eligible_scored_pool"]), 1)

    def test_msprt_k5_requires_scheduled_majority_and_ltt_custom_grid_start(self) -> None:
        v_sup1 = {"verdict": "supported", "vote_index": 1, "verified_spans": [{"ref": "a.c:1-3", "path": "a.c"}], "reason": "ok"}
        v_sup2 = {"verdict": "supported", "vote_index": 2, "verified_spans": [{"ref": "a.c:1-3", "path": "a.c"}], "reason": "ok"}
        v_sup3 = {"verdict": "supported", "vote_index": 3, "verified_spans": [{"ref": "a.c:1-3", "path": "a.c"}], "reason": "ok"}
        # For scheduled K=5 (majority=3), 2 supports MUST NOT early-stop as confirmed!
        res_2of5 = aggregate_msprt_votes([v_sup1, v_sup2], expected_k=5, candidate={"stage1_distinct_views_count": 2})
        self.assertNotEqual(res_2of5["final_decision"], "confirmed")
        self.assertEqual(res_2of5["stop_hypothesis"], "none")
        res_3of5 = aggregate_msprt_votes([v_sup1, v_sup2, v_sup3], expected_k=5, candidate={"stage1_distinct_views_count": 2})
        self.assertEqual(res_3of5["final_decision"], "confirmed")
        self.assertEqual(res_3of5["stop_hypothesis"], "H_pos")

        # LTT with explicit custom score_grid & omitted start_threshold must align reported start_threshold to tested grid!
        rows = [(0.95, False)] * 30
        r_omit = calibrate_learn_then_test_fdr(rows, alpha=0.15, delta=0.10, correction="fixed_sequence", score_grid=[0.9, 1.0])
        self.assertEqual(r_omit["start_threshold"], 1.0)
        self.assertEqual(r_omit["halted_at_threshold"], 1.0)
        self.assertTrue(r_omit["abstain_all"])
        r_expl = calibrate_learn_then_test_fdr(rows, alpha=0.15, delta=0.10, correction="fixed_sequence", score_grid=[0.9, 1.0], start_threshold=0.90)
        self.assertEqual(r_expl["start_threshold"], 0.90)
        self.assertEqual(r_expl["threshold"], 0.90)
        self.assertFalse(r_expl["abstain_all"])

    def test_stage1_bare_empty_array_and_release_gate_rehearsal(self) -> None:
        import sys
        from oskernel_agent.audit.harvester import extract_stage1_payload
        agent_root = Path(__file__).resolve().parents[1]
        exp_dir = str(agent_root / "experiments/s1_m1_stability_20261129")
        if exp_dir not in sys.path:
            sys.path.insert(0, exp_dir)
        from run_phase5_v3_experiments import run_release_gate_rehearsal

        self.assertEqual(extract_stage1_payload("[]"), {"candidates": []})
        self.assertEqual(extract_stage1_payload("```json\n[]\n```"), {"candidates": []})
        self.assertIsNone(extract_stage1_payload('[{"x": 1}]'))

        with tempfile.TemporaryDirectory() as td:
            res = run_release_gate_rehearsal(Path(td) / "rg")
            self.assertTrue(res["release_gate_all_passed"], f"Release gate rehearsal failed: {res}")
            self.assertTrue(res["scenario_7_round6_counterexamples_blocked"])

    def test_bailian_cached_tokens_and_non_deepseek_balance_guard(self) -> None:
        import sys
        from oskernel_agent.audit.free_agent import DollarBudget, MODEL_PEAK_PRICING_USD_PER_M, _extract_cache_hit_tokens
        agent_root = Path(__file__).resolve().parents[1]
        exp_dir = str(agent_root / "experiments/s1_m1_stability_20261129")
        if exp_dir not in sys.path:
            sys.path.insert(0, exp_dir)
        from run_phase5_v3_experiments import _query_cny_balance

        self.assertIn("deepseek-v4.1-flash", MODEL_PEAK_PRICING_USD_PER_M)
        bailian_usage = {
            "prompt_tokens": 10_000,
            "completion_tokens": 500,
            "prompt_tokens_details": {"cached_tokens": 8_000, "text_tokens": 10_000},
        }
        self.assertEqual(_extract_cache_hit_tokens(bailian_usage), 8_000)
        b = DollarBudget(max_usd=1.0, model="deepseek-v4.1-flash")
        wc = b.reserve(1000, 500, tag="bailian")
        self.assertIsNotNone(wc)
        b.settle(wc, actual_usd=None, usage=bailian_usage, tag="bailian")
        # 2000 miss * 0.30/1M + 8000 hit * 0.30*0.15/1M + 500 out * 1.20/1M = 0.0006 + 0.00036 + 0.0006 = 0.00156
        self.assertAlmostEqual(b.settled_usd, 0.00156, places=6)
        # Non-DeepSeek base_url must immediately return None without making any network call
        self.assertIsNone(_query_cny_balance("https://dashscope.aliyuncs.com/compatible-mode/v1", "sk-test-non-ds"))

    def test_thin_wrapper_3hop_unfolding_preserves_doc_and_stops_at_depth3(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["kernel"]\n[patch.crates-io]\ndemo-vm = { path = "vendor/demo-vm" }\n',
                encoding="utf-8",
            )
            (repo / "vendor/demo-vm").mkdir(parents=True)
            (repo / "vendor/demo-vm/Cargo.toml").write_text(
                '[package]\nname = "demo-vm"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (repo / "vendor/demo-vm/src").mkdir(parents=True)
            (repo / "vendor/demo-vm/src/lib.rs").write_text(
                "#[extern_trait(VmProxy)]\npub trait VmOps { fn write(&mut self, dst: usize); }\n"
                "pub fn vm_write_slice(dst: usize) {\n"
                "    VmProxy::new().write(dst);\n"
                "}\n"
                "pub fn vm_write(dst: usize) {\n"
                "    vm_write_slice(dst);\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "kernel/src").mkdir(parents=True)
            (repo / "kernel/src/hop4.rs").write_text(
                "pub fn hop4_should_not_unfold() {\n"
                "    let _x = 42;\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "kernel/src/access.rs").write_text(
                "/// Enables scoped user access allowing page faults in kernel.\n"
                "pub fn scoped_user_access<R>(f: impl FnOnce() -> R) -> R {\n"
                "    hop4_should_not_unfold();\n"
                "    f()\n"
                "}\n\n"
                "struct Vm;\n"
                "#[extern_trait]\n"
                "unsafe impl VmOps for Vm {\n"
                "    fn write(&mut self, dst: usize) {\n"
                "        scoped_user_access(|| { let _ = dst; });\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "kernel/src/tty.rs").write_text(
                "pub fn tty_ioctl(ptr: usize) {\n"
                "    let _g = lock();\n"
                "    vm_write(ptr);\n"
                "}\n",
                encoding="utf-8",
            )
            idx = FrozenRepoIndex(repo)
            sh = build_coverage_shards(repo, scope_files=["kernel/src/tty.rs"])
            cand = {
                "candidate_id": "c-3hop",
                "taxonomy_class": "S2",
                "subtype": "S2",
                "location": "kernel/src/tty.rs:1-4",
                "title": "tty_ioctl holds spinlock across vm_write",
                "description": "vm_write may trigger page fault while holding lock",
            }
            sb = build_obligation_gap_slice(repo, cand, scope_graph=sh["graph"], repo_index=idx)
            txt = sb["rendered_text"]
            self.assertIn("allowing page faults in kernel", txt)
            self.assertIn("pub fn scoped_user_access", txt)
            self.assertNotIn("pub fn hop4_should_not_unfold", txt)


class TestMCPPathContainmentAndNavigationAllowlist(unittest.TestCase):
    def test_resolve_inside_repo_blocks_traversal_and_symlinks(self) -> None:
        from oskernel_agent.tools.tool_handlers import (
            NAVIGATION_ONLY_ALLOWLIST,
            _resolve_inside_repo,
            filter_navigation_tool_names,
            read_file,
            search_code,
        )

        with tempfile.TemporaryDirectory() as td:
            outer = Path(td)
            secret = outer / "outside_secret.txt"
            secret.write_text("TOP_SECRET_OUTSIDE\n", encoding="utf-8")
            repo = outer / "sandbox_repo"
            (repo / "src").mkdir(parents=True)
            inside = repo / "src" / "ok.c"
            inside.write_text("int ok_fn(void) { return 1; }\n", encoding="utf-8")
            escape_link = repo / "src" / "leak.txt"
            escape_link.symlink_to(secret)

            # Valid in-repo reads succeed
            self.assertEqual(_resolve_inside_repo(str(repo), "src/ok.c"), inside.resolve())
            out_ok = read_file(str(repo), "src/ok.c")
            self.assertIn("ok_fn", out_ok)

            # Parent traversal and escaping symlinks are blocked
            self.assertIsNone(_resolve_inside_repo(str(repo), "../outside_secret.txt"))
            self.assertIsNone(_resolve_inside_repo(str(repo), "src/../../outside_secret.txt"))
            self.assertIsNone(_resolve_inside_repo(str(repo), "src/leak.txt"))
            self.assertIn("路径越界", read_file(str(repo), "../outside_secret.txt"))
            self.assertIn("路径越界", read_file(str(repo), "src/leak.txt"))
            self.assertIn("路径越界", search_code(str(repo), "TOP_SECRET", file_glob="../*.txt"))
            # Regex search must also skip escaping symlink inside repo
            res_search = search_code(str(repo), "TOP_SECRET_OUTSIDE")
            self.assertNotIn("TOP_SECRET_OUTSIDE", res_search.split("\n", 1)[-1] if "\n" in res_search else "")

            # ToolDispatcher secondary read path must also enforce repo containment (when optional yaml dep available)
            try:
                from oskernel_agent.tools.tool_dispatcher import ToolDispatcher
            except ModuleNotFoundError:
                ToolDispatcher = None  # type: ignore[assignment]
            if ToolDispatcher is not None:
                td_stub = object.__new__(ToolDispatcher)
                td_stub.repo_path = str(repo)
                self.assertIn("路径越界", td_stub._read_lines_around("../outside_secret.txt", 1))
                self.assertIn("路径越界", td_stub._read_lines_around("src/leak.txt", 1))
                self.assertIn("ok_fn", td_stub._read_lines_around("src/ok.c", 1))

            # Navigation-only 8-tool allowlist excludes competition/write tools
            all_names = [
                "initialize_analysis", "read_file", "search_code", "find_symbol_definition",
                "find_symbol_references", "list_implemented_syscalls", "get_subsystem_call_chain",
                "find_entry_symbol", "expand_callees", "get_index_status", "analyze_subtree",
                "compare_with_reference_os", "validate_refs", "write_report", "write_to_file",
            ]
            filtered = filter_navigation_tool_names(all_names, navigation_only=True)
            self.assertEqual(len(filtered), 8)
            self.assertEqual(set(filtered), NAVIGATION_ONLY_ALLOWLIST)
            self.assertNotIn("compare_with_reference_os", filtered)
            self.assertNotIn("list_implemented_syscalls", filtered)
            self.assertNotIn("get_index_status", filtered)
            self.assertNotIn("write_report", filtered)


class TestV41MacroUnfoldingWaitHelperAndContainerClustering(unittest.TestCase):
    def test_c_macro_unfolding_sibling_guard_and_callback_alias(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "net").mkdir(parents=True)
            (repo / "net/stack.h").write_text(
                "#define proto_input() proto_process(1)\n"
                "#define STACK_UDP_CB stack_uipcall\n",
                encoding="utf-8",
            )
            filler = "\n".join(f"  int pad_{i} = {i};" for i in range(90))
            (repo / "net/core.c").write_text(
                "void proto_process(int flag) {\n"
                + filler
                + "\n  if (pkt_len < 40) {\n"
                "    return;\n"
                "  }\n"
                "  if (udp_conn_lport != 0) {\n"
                "    STACK_UDP_CB();\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "net/driver.c").write_text(
                "void drv_rx(void) {\n"
                "  stack_input();\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "net/tcpip.c").write_text(
                "static void check_syn(void) {\n"
                "  if (pkt_flags & 2) { }\n"
                "}\n"
                "static void pkt_input(void) {\n"
                "  if (pkt_len > 0) {\n"
                "    check_syn();\n"
                "    proto_input();\n"
                "  }\n"
                "}\n"
                "void stack_input(void) { pkt_input(); }\n"
                "void stack_uipcall(void) { }\n"
                "void on_exit(void) { udp_conn_lport = 0; }\n",
                encoding="utf-8",
            )
            idx = FrozenRepoIndex(repo)
            self.assertIn("proto_process", idx.macro_fn_targets["proto_input"])
            self.assertIn("stack_uipcall", idx.macro_fn_targets["STACK_UDP_CB"])
            self.assertTrue(any(c["file"] == "net/core.c" for c in idx.callers["stack_uipcall"]))

            sh = build_coverage_shards(repo, scope_files=["net/tcpip.c"])
            sb1 = build_obligation_gap_slice(
                repo,
                {
                    "candidate_id": "c-syn",
                    "taxonomy_class": "S3",
                    "subtype": "S3",
                    "location": "net/tcpip.c:1-3",
                    "title": "check_syn 未校验 pkt_len 长度",
                    "description": "check_syn 直接读取 pkt_flags，未校验 pkt_len",
                },
                scope_graph=sh["graph"],
                repo_index=idx,
            )
            # Must unfold macro proto_input()->proto_process() centered on `if (pkt_len < 40)` and 2-hop driver caller!
            self.assertIn("if (pkt_len < 40)", sb1["rendered_text"])
            self.assertIn("drv_rx", sb1["rendered_text"])

            sb2 = build_obligation_gap_slice(
                repo,
                {
                    "candidate_id": "c-udp",
                    "taxonomy_class": "S3",
                    "subtype": "S3",
                    "location": "net/tcpip.c:12-12",
                    "title": "on_exit 清理不完整导致 stack_uipcall 误触发",
                    "description": "on_exit 仅清 udp_conn_lport，后续 stack_uipcall 可能触发",
                },
                scope_graph=sh["graph"],
                repo_index=idx,
            )
            self.assertIn("if (udp_conn_lport != 0)", sb2["rendered_text"])

    def test_impl_sibling_wait_helper_and_shared_container_clustering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "vendor/rt/src").mkdir(parents=True)
            (repo / "vendor/rt/Cargo.toml").write_text('[package]\nname = "rt"\nversion = "0.1.0"\n', encoding="utf-8")
            (repo / "Cargo.toml").write_text('[package]\nname = "k"\nversion = "0.1.0"\n[patch.crates-io]\nrt = { path = "vendor/rt" }\n', encoding="utf-8")
            (repo / "vendor/rt/src/lib.rs").write_text(
                "pub fn poll_io_wait() -> usize {\n"
                "    // does not call pollable.poll()\n"
                "    0\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "src").mkdir(parents=True)
            (repo / "src/pipe.rs").write_text(
                "pub struct Pipe;\n"
                "impl Pipe {\n"
                "    pub fn write(&self) -> usize { poll_io_wait() }\n"
                "    pub fn poll(&self) -> bool { false }\n"
                "}\n",
                encoding="utf-8",
            )
            idx = FrozenRepoIndex(repo)
            sh = build_coverage_shards(repo, scope_files=["src/pipe.rs"])
            sb = build_obligation_gap_slice(
                repo,
                {
                    "candidate_id": "c-poll",
                    "taxonomy_class": "S3",
                    "subtype": "S3",
                    "location": "src/pipe.rs:4-4",
                    "title": "poll 导致阻塞写者永久挂起",
                    "description": "poll 条件过严导致阻塞写者挂起",
                },
                scope_graph=sh["graph"],
                repo_index=idx,
            )
            self.assertIn("does not call pollable.poll()", sb["rendered_text"])

        # Shared container lifecycle pair consolidation in correlation clustering
        c_drop = {
            "taxonomy_class": "S3", "subtype": "S3",
            "location": "kernel/src/file/pipe.rs:61-77",
            "title": "Drop 未清理 FIFO_PIPES 对应表项",
            "description": "Pipe::drop 未从 FIFO_PIPES 移除失效 Weak",
        }
        c_ins = {
            "taxonomy_class": "S3", "subtype": "S3",
            "location": "kernel/src/file/pipe.rs:105-137",
            "title": "FIFO_PIPES 全局表仅插入不清理导致泄漏",
            "description": "new_fifo 插入 FIFO_PIPES 但无 remove 导致永久泄漏",
        }
        c_other = {
            "taxonomy_class": "S3", "subtype": "S3",
            "location": "kernel/src/file/pipe.rs:163-178",
            "title": "resize 未唤醒写者",
            "description": "resize 修改容量后未调用 poll_tx.wake",
        }
        merged = canonical_merge_candidates([c_drop, c_ins, c_other], clustering_mode="correlation")
        self.assertEqual(len(merged), 2)
        fifo_cluster = next(m for m in merged if "FIFO_PIPES" in m["title"])
        self.assertIn("kernel/src/file/pipe.rs:61-77", fifo_cluster["stage1_evidence_spans"])
        self.assertIn("kernel/src/file/pipe.rs:105-137", fifo_cluster["stage1_evidence_spans"])


class TestV42KnapsackGroupsBraceBoundsPredicateAndUninitCensus(unittest.TestCase):
    def test_v42_knapsack_preserves_caller_sibling_guard_under_callback_competition(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "net").mkdir(parents=True)
            (repo / "net/uip.h").write_text(
                "#define uip_input() uip_process(1)\n"
                "#define UIP_APPCALL tcpip_uipcall\n"
                "#define UIP_UDP_APPCALL tcpip_uipcall\n",
                encoding="utf-8",
            )
            pad_top = "\n".join(f"  int pad_top_{i} = {i};" for i in range(165))
            pad_bot = "\n".join(f"  int pad_bot_{i} = {i};" for i in range(1060))
            (repo / "net/uip6.c").write_text(
                "void uip_process(int flag) {\n"
                + pad_top
                + "\n  if(uip_len < UIP_IPH_LEN) {\n"
                "    goto drop;\n"
                "  }\n"
                "  if (flag == 1) {\n"
                "    UIP_APPCALL();\n"
                "  }\n"
                "  if (flag == 2) {\n"
                "    UIP_UDP_APPCALL();\n"
                "  }\n"
                + pad_bot
                + "\n  drop:\n"
                "  return;\n"
                "}\n",
                encoding="utf-8",
            )
            # Short non-guard sibling that used to beat uip_process on utility density inside shared caller_precond!
            pad_attr = "\n".join(f"  int a_{i} = {i};" for i in range(20))
            (repo / "net/uipbuf.c").write_text(
                "void uipbuf_set_attr(int k, int v) {\n"
                + pad_attr
                + "\n  (void)k; (void)v;\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "net/sicslowpan.c").write_text(
                "void rx_entry(void) {\n"
                "  tcpip_input();\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "net/tcpip.c").write_text(
                "static void check_for_tcp_syn(void) {\n"
                "  if (UIP_IP_BUF->proto == 6 && (UIP_TCP_BUF->flags & 2)) {\n"
                "    uip_buf_flag = 1;\n"
                "  }\n"
                "}\n"
                "static void packet_input(void) {\n"
                "  if(uip_len > 0) {\n"
                "    uipbuf_set_attr(1, 0);\n"
                "    check_for_tcp_syn();\n"
                "    uip_input();\n"
                "  }\n"
                "}\n"
                "void tcpip_input(void) { packet_input(); }\n"
                "void tcpip_uipcall(void) { }\n",
                encoding="utf-8",
            )
            idx = FrozenRepoIndex(repo)
            uip_fn = next(d for d in idx.definitions["uip_process"] if d["kind"] == "fn")
            self.assertTrue(uip_fn["brace_closed"])
            self.assertGreater(uip_fn["end_line"], 1200)

            sh = build_coverage_shards(repo, scope_files=["net/tcpip.c"])
            cand = {
                "candidate_id": "cand-001",
                "taxonomy_class": "S1",
                "subtype": "S1-C",
                "location": "net/tcpip.c:1-5",
                "title": "check_for_tcp_syn 未校验 uip_len 即访问 TCP 头导致越界读",
                "description": "packet_input 在 uip_len > 0 时调用 check_for_tcp_syn 与 tcpip_uipcall，未检查 uip_len >= UIP_IPTCPH_LEN",
            }
            sb = build_obligation_gap_slice(repo, cand, scope_graph=sh["graph"], repo_index=idx)
            self.assertIn("if(uip_len < UIP_IPH_LEN)", sb["rendered_text"])

    def test_v42_guard_scan_never_leaks_past_closed_short_function_into_next_fn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "net").mkdir(parents=True)
            pad_short = "\n".join(f"  int s_{i} = {i};" for i in range(10))
            pad_next = "\n".join(f"  int z_{i} = {i};" for i in range(55))
            (repo / "net/helpers.c").write_text(
                "void short_helper(void) {\n"
                + pad_short
                + "\n}\n"
                "void unrelated_next_fn(int pkt_len) {\n"
                + pad_next
                + "\n  if (pkt_len < 40) {\n"
                "    return;\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "net/main.c").write_text(
                "static void parse_hdr(void) {\n"
                "  hdr_val = buf[10];\n"
                "}\n"
                "static void dispatch(int pkt_len) {\n"
                "  if (pkt_len > 0) {\n"
                "    short_helper();\n"
                "    parse_hdr();\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            idx = FrozenRepoIndex(repo)
            short_fn = next(d for d in idx.definitions["short_helper"] if d["kind"] == "fn")
            self.assertTrue(short_fn["brace_closed"])
            self.assertLessEqual(short_fn["end_line"] - short_fn["start_line"] + 1, 16)

            sh = build_coverage_shards(repo, scope_files=["net/main.c"])
            sb = build_obligation_gap_slice(
                repo,
                {
                    "candidate_id": "c-noleak",
                    "taxonomy_class": "S1",
                    "subtype": "S1-C",
                    "location": "net/main.c:1-3",
                    "title": "parse_hdr 未校验 pkt_len 即访问 buf[10]",
                    "description": "dispatch 仅校验 pkt_len > 0，未验证 pkt_len >= 40",
                },
                scope_graph=sh["graph"],
                repo_index=idx,
            )
            # Must NOT borrow `if (pkt_len < 40)` from unrelated_next_fn!
            self.assertNotIn("if (pkt_len < 40)", sb["rendered_text"])

    def test_v42_callsite_predicate_var_propagates_short_identifier_n(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "net").mkdir(parents=True)
            pad_sib = "\n".join(f"  int p_{i} = {i};" for i in range(88))
            (repo / "net/check.c").write_text(
                "void sibling_check(int n) {\n"
                + pad_sib
                + "\n  if (n < 40) {\n"
                "    goto drop;\n"
                "  }\n"
                "  drop:\n"
                "  return;\n"
                "}\n",
                encoding="utf-8",
            )
            (repo / "net/rx.c").write_text(
                "static void parse_syn_hdr(unsigned char *buf) {\n"
                "  unsigned char flags = buf[33];\n"
                "  (void)flags;\n"
                "}\n"
                "static void rx_dispatch(unsigned char *buf, int n) {\n"
                "  if (n > 0) {\n"
                "    sibling_check(n);\n"
                "    parse_syn_hdr(buf);\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            idx = FrozenRepoIndex(repo)
            sh = build_coverage_shards(repo, scope_files=["net/rx.c"])
            # Claim intentionally does NOT mention `n`!
            sb = build_obligation_gap_slice(
                repo,
                {
                    "candidate_id": "c-pred-n",
                    "taxonomy_class": "S1",
                    "subtype": "S1-C",
                    "location": "net/rx.c:1-4",
                    "title": "parse_syn_hdr 越界读取 buf[33]",
                    "description": "parse_syn_hdr 直接索引固定偏移未做边界检查",
                },
                scope_graph=sh["graph"],
                repo_index=idx,
            )
            self.assertIn("if (n < 40)", sb["rendered_text"])

    def test_v42_uninitialized_local_assignment_census_lists_all_branches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "net").mkdir(parents=True)
            (repo / "net/route.c").write_text(
                "static const ip_t *get_nexthop(void *r) {\n"
                "  const ip_t *nh;\n"
                "  if (r == NULL) {\n"
                "    nh = choose_def();\n"
                "    if (!nh) {\n"
                "      fallback();\n"
                "    }\n"
                "  } else {\n"
                "    nh = route_nh(r);\n"
                "  }\n"
                "  return nh;\n"
                "}\n",
                encoding="utf-8",
            )
            idx = FrozenRepoIndex(repo)
            sh = build_coverage_shards(repo, scope_files=["net/route.c"])
            sb = build_obligation_gap_slice(
                repo,
                {
                    "candidate_id": "c-uninit",
                    "taxonomy_class": "S1",
                    "subtype": "S1-D",
                    "location": "net/route.c:3-7",
                    "title": "get_nexthop 返回未初始化局部变量 nh",
                    "description": "未初始化局部变量 nh 在 fallback 后被直接返回",
                },
                scope_graph=sh["graph"],
                repo_index=idx,
            )
            census_blob = "\n".join(sb.get("whole_repo_census_certificate") or [])
            self.assertIn("`get_nexthop` -> `nh`", census_blob)
            self.assertIn("声明于 L2", census_blob)
            self.assertIn("直接赋值共 2 处", census_blob)
            self.assertIn("L4:", census_blob)
            self.assertIn("L9:", census_blob)
            self.assertIn("L11", census_blob)

    def test_v42_closed_earlier_branch_does_not_pollute_callsite_predicate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "dispatch.c").write_text(
                "static void record_sample(void) {\n"
                "  observe();\n"
                "}\n"
                "void dispatcher(int n, int mode) {\n"
                "  if (mode > 1) {\n"
                "    trace_event();\n"
                "  }\n"
                "  if (n > 0) {\n"
                "    validate_sample(n, mode);\n"
                "    record_sample();\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            pad = "\n".join("  /* padding */" for _ in range(63))
            (repo / "helper.c").write_text(
                "void validate_sample(int n, int mode) {\n"
                + pad
                + "\n  if (mode < 3) { record_mode(); }\n"
                + pad
                + "\n  if (n < 40) { record_size(); }\n"
                "}\n",
                encoding="utf-8",
            )
            idx = FrozenRepoIndex(repo)
            sh = build_coverage_shards(repo, scope_files=["dispatch.c"])
            sb = build_obligation_gap_slice(
                repo,
                {
                    "candidate_id": "c-closed-branch",
                    "taxonomy_class": "S1",
                    "subtype": "S1-C",
                    "location": "dispatch.c:1-3",
                    "title": "record_sample caller check",
                    "description": "check the caller",
                },
                scope_graph=sh["graph"],
                repo_index=idx,
            )
            self.assertIn("if (n < 40) { record_size(); }", sb["rendered_text"])
            self.assertNotIn("if (mode < 3) { record_mode(); }", sb["rendered_text"])

        # Surviving early-exit guard (`if (hdr_len == 0) { return; }`) MUST still propagate!
        with tempfile.TemporaryDirectory() as td2:
            repo2 = Path(td2)
            (repo2 / "dispatch.c").write_text(
                "static void record_sample(void) {\n"
                "  observe();\n"
                "}\n"
                "void dispatcher(int hdr_len, int mode) {\n"
                "  if (mode > 1) {\n"
                "    trace_event();\n"
                "  }\n"
                "  if (hdr_len == 0) {\n"
                "    return; }\n"
                "  validate_sample(hdr_len, mode);\n"
                "  record_sample();\n"
                "}\n",
                encoding="utf-8",
            )
            pad = "\n".join("  /* padding */" for _ in range(63))
            (repo2 / "helper.c").write_text(
                "void validate_sample(int hdr_len, int mode) {\n"
                + pad
                + "\n  if (mode < 3) { record_mode(); }\n"
                + pad
                + "\n  if (hdr_len < 40) { record_size(); }\n"
                "}\n",
                encoding="utf-8",
            )
            idx2 = FrozenRepoIndex(repo2)
            sh2 = build_coverage_shards(repo2, scope_files=["dispatch.c"])
            sb2 = build_obligation_gap_slice(
                repo2,
                {
                    "candidate_id": "c-early-exit-guard",
                    "taxonomy_class": "S1",
                    "subtype": "S1-C",
                    "location": "dispatch.c:1-3",
                    "title": "record_sample caller check",
                    "description": "check the caller",
                },
                scope_graph=sh2["graph"],
                repo_index=idx2,
            )
            self.assertIn("if (hdr_len < 40) { record_size(); }", sb2["rendered_text"])
            self.assertNotIn("if (mode < 3) { record_mode(); }", sb2["rendered_text"])

    def test_v42_idiomatic_rust_unparenthesized_if_predicate_and_guard_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "dispatch.rs").write_text(
                "fn record_sample() {\n"
                "    observe();\n"
                "}\n"
                "fn dispatcher(n: i32, mode: i32) {\n"
                "    if mode > 1 {\n"
                "        trace_event();\n"
                "    }\n"
                "    if n > 0 {\n"
                "        validate_sample(n, mode);\n"
                "        record_sample();\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            pad = "\n".join("    // padding" for _ in range(63))
            (repo / "helper.rs").write_text(
                "fn validate_sample(n: i32, mode: i32) {\n"
                + pad
                + "\n    if mode < 3 { record_mode(); }\n"
                + pad
                + "\n    if n < 40 { record_size(); }\n"
                "}\n",
                encoding="utf-8",
            )
            idx = FrozenRepoIndex(repo)
            sh = build_coverage_shards(repo, scope_files=["dispatch.rs"])
            sb = build_obligation_gap_slice(
                repo,
                {
                    "candidate_id": "c-rust-if",
                    "taxonomy_class": "S1",
                    "subtype": "S1-C",
                    "location": "dispatch.rs:1-3",
                    "title": "record_sample caller check",
                    "description": "check the caller",
                },
                scope_graph=sh["graph"],
                repo_index=idx,
            )
            self.assertIn("if n < 40 { record_size(); }", sb["rendered_text"])
            self.assertNotIn("if mode < 3 { record_mode(); }", sb["rendered_text"])

        # Rust while-enclosing / while-sibling guard AND caller-predicate equality beating generic inequality
        with tempfile.TemporaryDirectory() as td_w:
            repo_w = Path(td_w)
            (repo_w / "dispatch.rs").write_text(
                "fn record_sample() {\n"
                "    observe();\n"
                "}\n"
                "fn dispatcher(n: i32, packet_count: i32) {\n"
                "    while n > 0 {\n"
                "        validate_sample(n, packet_count);\n"
                "        record_sample();\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            pad = "\n".join("    // padding" for _ in range(63))
            (repo_w / "helper.rs").write_text(
                "fn validate_sample(n: i32, packet_count: i32) {\n"
                + pad
                + "\n    if packet_count < 3 { record_mode(); }\n"
                + pad
                + "\n    while n == 40 { record_size(); }\n"
                "}\n",
                encoding="utf-8",
            )
            idx_w = FrozenRepoIndex(repo_w)
            sh_w = build_coverage_shards(repo_w, scope_files=["dispatch.rs"])
            sb_w = build_obligation_gap_slice(
                repo_w,
                {
                    "candidate_id": "c-rust-while-priority",
                    "taxonomy_class": "S1",
                    "subtype": "S1-C",
                    "location": "dispatch.rs:1-3",
                    "title": "record_sample caller check",
                    "description": "check the caller packet_count",
                },
                scope_graph=sh_w["graph"],
                repo_index=idx_w,
            )
            self.assertIn("while n == 40 { record_size(); }", sb_w["rendered_text"])
            self.assertNotIn("if packet_count < 3 { record_mode(); }", sb_w["rendered_text"])

    def test_v42_near_function_end_guard_excerpt_clamped_to_closing_brace(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "caller.c").write_text(
                "static void record_sample(void) {\n"
                "  observe();\n"
                "}\n"
                "void dispatch(int n) {\n"
                "  if (n > 0) {\n"
                "    verify_size(n);\n"
                "    record_sample();\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            pad = "\n".join("  /* harmless padding */" for _ in range(58))
            (repo / "helper.c").write_text(
                "void verify_size(int n) {\n"
                + pad
                + "\n  if (n < 40) { observe(); }\n"
                "}\n"
                "void unrelated_operation(void) {\n"
                "  if (n < 99) { unrelated_log(); }\n"
                "}\n",
                encoding="utf-8",
            )
            idx = FrozenRepoIndex(repo)
            verify_fn = next(d for d in idx.definitions["verify_size"] if d["kind"] == "fn")
            self.assertTrue(verify_fn["brace_closed"])
            self.assertEqual(verify_fn["end_line"], 61)
            sh = build_coverage_shards(repo, scope_files=["caller.c"])
            sb = build_obligation_gap_slice(
                repo,
                {
                    "candidate_id": "c-clamp-end",
                    "taxonomy_class": "S1",
                    "subtype": "S1-C",
                    "location": "caller.c:1-3",
                    "title": "caller check",
                    "description": "check the caller",
                },
                scope_graph=sh["graph"],
                repo_index=idx,
            )
            self.assertIn("if (n < 40) { observe(); }", sb["rendered_text"])
            self.assertNotIn("unrelated_log()", sb["rendered_text"])


if __name__ == "__main__":
    unittest.main()
