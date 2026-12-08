"""Zero-API-Cost Reproducible Evaluation of v4.0 Top-Journal Algorithmic Upgrades.

Evaluates all five v4.0 algorithmic pillars on the frozen C/Rust kernels (`MossOS` 5,792 LOC,
`SC7` 7,487 LOC) and complete unstopped multi-vote historical traces (`Exp 4 P0` 14 blocks /
353 pinned P0 occurrences / 1,059 votes with independent `gpt-6.2-astra` labels; `Large-Scale
L-1` 245 raw & `L-2` 298 raw Stage-1 candidate pools) WITHOUT mutating any frozen archive:
  - V4-1: Submodular Complete-Witness Bundle Max-Coverage vs. Greedy v3.4 & Exact Branch-and-Bound
          under a frozen manifest-order-invariant relation universe, call-site+endpoint rendered
          witness verification, binding-budget scarcity sweep (25%–100%), rendered Stage-1 prompt
          SHA-256 parity + single `FrozenRepoIndex` build count, and LOO peer deviance.
  - V4-2: Permutation-Invariant Constrained Correlation Clustering vs. Legacy Greedy Merge
          across 50 random input permutations (hashing full serialized canonical JSON output +
          tied-key `view_kind` reversal check) + Kuhn-Munkres max-weight bipartite matching.
  - V4-3: GapVerify v4 Active Cargo Dependency Resolution (with lockfile version verification) +
          General Thin-Wrapper & `#[extern_trait]` Delegation + Scoped Def-Use Typestate &
          Reachability Census evaluated on the 4 ORIGINAL verbatim archived candidates (`rc-07`
          `cand-038`, `rc-11` `cand-046`, `rc-19` `cand-027`, `l2b-029` `cand-213`) checking exact
          required line spans in final rendered bundles + Stage-2 Firewall byte-identity check.
  - V4-4: Prior-Weighted Sequential Decision Rule + Conformal Risk Control (Item FCR within-corpus
          sensitivity, 14-fold Leave-One-Block-Out held-out Report FDP Envelope CRC on a frozen
          prespecified grid, and prespecified-grid Learn-then-Test conditional invalid rate) on the
          EXACT 353 pinned Exp 4 P0 occurrences (explicitly accounting for the 64 excluded single-pass
          LLM-only S1 items out of 417 3-vote items).
  - V4-5: Whole-System `comparison/` Threshold-First Monotonic Segment Alignment DP, Collinearity,
          BM25+ Positive IDF, and SimHash Legacy Backend / Tampered-IDF Payload Isolation checks.
"""
from __future__ import annotations

import hashlib
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
AGENT_DIR = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = AGENT_DIR.parent
KERNELS_ROOT = WORKSPACE_ROOT / "benchmarks" / "kernels"
RESULTS_ROOT = WORKSPACE_ROOT / "benchmarks" / "results" / "s1-m1-stability-20261129"
OUT_SUMMARY = SCRIPT_DIR / "results_summary" / "v4_algorithmic_eval_20261208.json"

sys.path.insert(0, str(AGENT_DIR / "src"))

from oskernel_agent.audit.adjudicator import (
    aggregate_msprt_votes,
    aggregate_self_consistency_votes,
    build_stage2_batch_prompt,
    compute_host_corroboration_prior,
)
from oskernel_agent.audit.cartographer import HostCartographer
from oskernel_agent.audit.harvester import build_stage1_user_prompt
from oskernel_agent.audit.metrics import (
    _prespecified_probability_grid,
    calibrate_conformal_risk_control,
    calibrate_learn_then_test_fdr,
    calibrate_report_fdp_envelope_crc,
    hungarian_max_weight_matching,
)
from oskernel_agent.audit.pipeline import AuditPipelineConfig, build_discovery_bundle
from oskernel_agent.audit.repo_index import FrozenRepoIndex, build_obligation_gap_slice
from oskernel_agent.audit.schema import (
    canonical_merge_candidates,
    correlation_cluster_candidates,
    items_match_canonically,
    parse_span,
)
from oskernel_agent.audit.sharding import build_coverage_shards
from oskernel_agent.comparison.segment.alignment import (
    compute_segment_collinearity,
    thresholded_monotonic_segment_alignment,
)
from oskernel_agent.comparison.simhash.build import compute_bm25_idf, compute_idf


def _mossos_18_manifest(ms_repo: Path) -> list[str]:
    base = [
        "kernel/src/syscall/mod.rs",
        "kernel/src/syscall/fs/ctl.rs",
        "kernel/src/file/mod.rs",
        "kernel/src/file/fs.rs",
        "kernel/src/pseudofs/mod.rs",
        "kernel/src/pseudofs/device.rs",
        "kernel/src/pseudofs/dir.rs",
        "kernel/src/pseudofs/fs.rs",
        "kernel/src/pseudofs/dev/mod.rs",
    ]
    tty = sorted(str(p.relative_to(ms_repo)) for p in (ms_repo / "kernel/src/pseudofs/dev/tty").rglob("*.rs"))
    return sorted(base + tty)


def _sc7_14_manifest() -> list[str]:
    return sorted([
        "kernel/fs/file.c", "kernel/fs/fs.c", "kernel/fs/inode.c", "kernel/fs/vfs_ext4.c",
        "kernel/fs/vfs_vfat.c", "kernel/fs/fifo.c", "kernel/fs/pipe.c", "kernel/fs/bio.c",
        "kernel/fs/blockdev.c", "kernel/procfs.c", "kernel/signal.c", "kernel/namespace.c",
        "kernel/thread.c", "kernel/console.c",
    ])


def _rendered_file_lines_from_prompt(prompt_text: str) -> dict[str, set[int]]:
    """Parse actual delivered `rel/path` -> set of 1-based line numbers from rendered Stage-1 prompt text.

    Handles BOTH multi-view slice headers (`--- FILE: path:lo-hi`) and clean-base shard headers
    (`=== FILE: path:lo-hi`).
    """
    out: dict[str, set[int]] = defaultdict(set)
    cur_file: str | None = None
    hdr_re = re.compile(r"^(?:---|===)\s+(?:FILE:\s+)?([^\s:\[]+):(\d+)-(\d+)")
    ln_re = re.compile(r"^\s*(\d+):\s")
    for line in prompt_text.splitlines():
        hm = hdr_re.match(line)
        if hm:
            cur_file = hm.group(1)
            continue
        if cur_file:
            lm = ln_re.match(line)
            if lm:
                out[cur_file].add(int(lm.group(1)))
    return out


def _verify_rendered_vertical_witnesses(
    cart: HostCartographer,
    repo: Path,
    idx: FrozenRepoIndex,
    units: list[dict[str, Any]],
) -> dict[str, Any]:
    """Score vertical chain call-site + endpoint delivery directly on ACTUAL rendered Stage-1 prompt text."""
    per_unit_lines: list[dict[str, set[int]]] = []
    for u in units:
        ptxt = build_stage1_user_prompt(
            repo, u, kernel_name="eval", track="T", domain_note="d", repo_index=idx
        )
        per_unit_lines.append(_rendered_file_lines_from_prompt(ptxt))

    def _cov_fn(umap: dict[str, set[int]], fpath: str, lo: int, hi: int, min_req: int) -> bool:
        present = umap.get(fpath)
        if not present:
            return False
        req = min(min_req, max(1, hi - lo + 1))
        return sum(1 for ln in range(lo, hi + 1) if ln in present) >= req

    def _cov_any(umap: dict[str, set[int]], fpath: str, lines_req: list[int]) -> bool:
        if not lines_req:
            return True
        present = umap.get(fpath)
        return bool(present and any(ln in present for ln in lines_req))

    codeliv = 0
    full_w = 0
    for vc in cart.vertical_chains:
        ep = vc["entry"]
        h1_c = [t for t in vc["hop1_forwarders"] if t["file"] != ep["file"]]
        h2_c = [t for t in vc["hop2_backends"] if t["file"] != ep["file"]]

        def _w1(um: dict[str, set[int]], h1: dict[str, Any]) -> bool:
            return (
                _cov_fn(um, ep["file"], ep["start_line"], ep["end_line"], 6)
                and _cov_any(um, ep["file"], list(h1.get("entry_callsite_lines") or []))
                and _cov_fn(um, h1["file"], h1["start_line"], h1["end_line"], 8)
            )

        def _w2(um: dict[str, set[int]], h2: dict[str, Any]) -> bool:
            via = h2.get("via_hop1")
            via_ok = via is None or (
                _cov_fn(um, via["file"], via["start_line"], via["end_line"], 6)
                and _cov_any(um, via["file"], list(h2.get("hop1_callsite_lines") or []))
            )
            return (
                _cov_fn(um, ep["file"], ep["start_line"], ep["end_line"], 6)
                and _cov_any(um, ep["file"], list(h2.get("entry_callsite_lines") or []))
                and via_ok
                and _cov_fn(um, h2["file"], h2["start_line"], h2["end_line"], 8)
            )

        if any(any(_w1(um, h1) for h1 in h1_c) or any(_w2(um, h2) for h2 in h2_c) for um in per_unit_lines):
            codeliv += 1
        if (h1_c or h2_c) and any(
            all(_w1(um, h1) for h1 in h1_c) and all(_w2(um, h2) for h2 in h2_c) for um in per_unit_lines
        ):
            full_w += 1

    tot = len(cart.vertical_chains)
    return {
        "vertical_chains_total": tot,
        "rendered_vertical_codelivered": codeliv,
        "rendered_vertical_codelivery_rate": round(codeliv / max(1, tot), 4) if tot else None,
        "rendered_vertical_full_witness": full_w,
        "rendered_vertical_full_witness_rate": round(full_w / max(1, tot), 4) if tot else None,
    }


def eval_v4_1_submodular_and_deviance() -> dict[str, Any]:
    out: dict[str, Any] = {}
    configs = [
        ("mossos_18files", KERNELS_ROOT / "mossos", _mossos_18_manifest(KERNELS_ROOT / "mossos")),
        ("sc7_14files", KERNELS_ROOT / "sc7", _sc7_14_manifest()),
    ]
    for name, repo, manifest in configs:
        # Verify single FrozenRepoIndex construction across pipeline discovery + all Stage-1 prompt renders!
        init_count = 0
        orig_init = FrozenRepoIndex.__init__

        def _counting_init(self_idx, r):
            nonlocal init_count
            init_count += 1
            return orig_init(self_idx, r)

        FrozenRepoIndex.__init__ = _counting_init  # type: ignore[method-assign]
        try:
            cfg_v4 = AuditPipelineConfig.v4_default()
            pipe_bundle, idx, cart = build_discovery_bundle(repo, scope_files=manifest, config=cfg_v4)
            assert idx is not None and cart is not None
            pipe_prompt_hashes = [
                hashlib.sha256(
                    build_stage1_user_prompt(
                        repo, sh, kernel_name=name, track="T", domain_note="d", repo_index=idx
                    ).encode("utf-8")
                ).hexdigest()
                for sh in pipe_bundle["shards"]
            ]
        finally:
            FrozenRepoIndex.__init__ = orig_init  # type: ignore[method-assign]

        # Check manifest-order invariance on reversed manifest (BOTH chain IDs AND full serialized units)!
        cart_rev = HostCartographer(idx, list(reversed(manifest)))
        fwd_ids = [vc["chain_id"] for vc in cart.vertical_chains]
        rev_ids = [vc["chain_id"] for vc in cart_rev.vertical_chains]
        manifest_chain_id_order_invariant = (fwd_ids == rev_ids) and (len(fwd_ids) == len(set(fwd_ids)))

        base = build_coverage_shards(repo, scope_files=manifest, max_lines_per_shard=560)
        base_rev = build_coverage_shards(repo, scope_files=list(reversed(manifest)), max_lines_per_shard=560)
        v3 = cart.build_multi_view_units(
            max_lines_per_unit=560, max_vertical_units=6, max_peer_units=4, max_lifecycle_units=3,
            clean_base_shards=base["shards"], packing_strategy="greedy_v3",
        )
        v4 = cart.build_multi_view_units(
            max_lines_per_unit=560, max_vertical_units=6, max_peer_units=4, max_lifecycle_units=3,
            clean_base_shards=base["shards"], packing_strategy="submodular",
        )
        v4_rev = cart_rev.build_multi_view_units(
            max_lines_per_unit=560, max_vertical_units=6, max_peer_units=4, max_lifecycle_units=3,
            clean_base_shards=base_rev["shards"], packing_strategy="submodular",
        )
        manifest_full_units_order_invariant = (
            json.dumps(v4, sort_keys=True, ensure_ascii=False)
            == json.dumps(v4_rev, sort_keys=True, ensure_ascii=False)
        )
        manifest_order_invariant = manifest_chain_id_order_invariant and manifest_full_units_order_invariant
        v4_prompt_hashes = [
            hashlib.sha256(
                build_stage1_user_prompt(
                    repo, sh, kernel_name=name, track="T", domain_note="d", repo_index=idx
                ).encode("utf-8")
            ).hexdigest()
            for sh in v4["shards"]
        ]

        # Binding-budget scarcity sweep on ONE frozen relation universe & candidate bundle pool!
        full_cand_cost = int((v4["submodular_diagnostics"] or {}).get("total_candidate_cost_lines") or 1)
        scarcity_sweep: list[dict[str, Any]] = []
        for frac in (0.25, 0.40, 0.55, 0.70, 1.00):
            b_lines = max(600, int(round(full_cand_cost * frac)))
            v4_b = cart.build_multi_view_units(
                max_lines_per_unit=560,
                clean_base_shards=base["shards"],
                packing_strategy="submodular",
                total_budget_lines=b_lines,
            )
            # Match greedy_v3 to an equal unit-cap proxy at the same line budget (greedy overlay units whose cumulative lines <= b_lines)
            v3_overlay = [u for u in v3["shards"] if u.get("view_kind") not in (None, "clean_base", "residual_coverage")]
            v3_base = [u for u in v3["shards"] if u.get("view_kind") in (None, "clean_base", "residual_coverage")]
            acc_v3: list[dict[str, Any]] = []
            acc_cost = 0
            for u in v3_overlay:
                u_cost = int(u["total_lines"]) + max(2, len(str(u.get("code_notes") or "").splitlines()))
                if acc_cost + u_cost <= b_lines:
                    acc_v3.append(u)
                    acc_cost += u_cost
            v3_eq_codeliv = cart.evaluate_relation_codelivery(acc_v3 + v3_base)
            sdiag = v4_b["submodular_diagnostics"] or {}
            scarcity_sweep.append({
                "budget_fraction": frac,
                "budget_lines": b_lines,
                "budget_binding": bool(sdiag.get("budget_binding")),
                "submodular_selected_bundles": sdiag.get("selected_bundles"),
                "submodular_feasible_bundles": sdiag.get("feasible_bundles"),
                "submodular_used_cost_lines": sdiag.get("used_cost_lines"),
                "submodular_achieved_weight": sdiag.get("achieved_weight"),
                "exact_bnb_opt_weight": sdiag.get("exact_opt_weight"),
                "submodular_vs_exact_opt_ratio": sdiag.get("optimality_ratio"),
                "submodular_vertical_codelivery": v4_b["relation_codelivery"]["vertical_codelivery_rate"],
                "submodular_vertical_full_witness": v4_b["relation_codelivery"]["vertical_full_witness_rate"],
                "greedy_v3_equal_budget_used_lines": acc_cost,
                "greedy_v3_equal_budget_vertical_codelivery": v3_eq_codeliv["vertical_codelivery_rate"],
                "greedy_v3_equal_budget_vertical_full_witness": v3_eq_codeliv["vertical_full_witness_rate"],
            })

        top_deviant_groups = sorted(
            [
                {
                    "group_id": pg["group_id"],
                    "kind": pg["kind"],
                    "member_count": pg["member_count"],
                    "max_deviance_score": pg.get("max_deviance_score", 0.0),
                    "top_outliers": pg.get("deviant_members", [])[:2],
                }
                for pg in cart.peer_groups
                if pg.get("max_deviance_score", 0.0) > 0.0
            ],
            key=lambda x: (-x["max_deviance_score"], x["group_id"]),
        )[:5]

        out[name] = {
            "manifest_files": len(manifest),
            "manifest_lines": v4["manifest_total_lines"],
            "indexed_local_crates": len(idx.crate_resolution_ledger),
            "unique_vertical_chains": len(fwd_ids),
            "manifest_order_invariant": manifest_order_invariant,
            "manifest_chain_id_order_invariant": manifest_chain_id_order_invariant,
            "manifest_full_units_order_invariant": manifest_full_units_order_invariant,
            "pipeline_repo_index_build_count": init_count,
            "pipeline_rendered_prompt_sha256_parity_exact": (pipe_prompt_hashes == v4_prompt_hashes),
            "pipeline_rendered_prompt_hash_hex_len": len(pipe_prompt_hashes[0]) if pipe_prompt_hashes else 0,
            "greedy_v3_corrected": {
                "total_units": v3["total_units"],
                "redundancy_factor": v3["redundancy_factor"],
                "line_coverage_ratio": v3["line_coverage_ratio"],
                "relation_codelivery": v3["relation_codelivery"],
                "rendered_prompt_witness_verification": _verify_rendered_vertical_witnesses(cart, repo, idx, v3["shards"]),
            },
            "submodular_v4_default": {
                "total_units": v4["total_units"],
                "redundancy_factor": v4["redundancy_factor"],
                "line_coverage_ratio": v4["line_coverage_ratio"],
                "relation_codelivery": v4["relation_codelivery"],
                "rendered_prompt_witness_verification": _verify_rendered_vertical_witnesses(cart, repo, idx, v4["shards"]),
                "submodular_diagnostics": v4["submodular_diagnostics"],
            },
            "binding_budget_scarcity_sweep": scarcity_sweep,
            "top_deviant_peer_groups": top_deviant_groups,
        }
    return out


def eval_v4_2_clustering_and_hungarian() -> dict[str, Any]:
    pools = [
        ("l1_mossos_s1_raw", RESULTS_ROOT / "phase5_v3_validation/large_l1_mossos_18files/pair1_v34/multiview_v34/stage1/stage1_result.json"),
        ("l2_sc7_s1_raw", RESULTS_ROOT / "phase5_v3_validation/large_l2_sc7_14files/pair1_v34/multiview_v34/stage1/stage1_result.json"),
    ]
    rng = random.Random(20261208)
    perm_results: dict[str, Any] = {}
    for name, p in pools:
        raw_cands = json.loads(p.read_text(encoding="utf-8")).get("candidates", [])
        greedy_full_sigs: set[str] = set()
        greedy_counts: list[int] = []
        corr_full_sigs: set[str] = set()
        corr_counts: list[int] = []
        n_trials = 50
        for _ in range(n_trials):
            shuffled = list(raw_cands)
            rng.shuffle(shuffled)
            mg = canonical_merge_candidates(shuffled, total_stage1_passes=1, clustering_mode="greedy_legacy")
            mc = canonical_merge_candidates(shuffled, total_stage1_passes=1, clustering_mode="correlation")
            # Hash the ENTIRE serialized canonical JSON output (including all provenance_sources, spans, view_kind)!
            sig_g = hashlib.sha256(
                json.dumps(mg, ensure_ascii=False, sort_keys=True).encode("utf-8")
            ).hexdigest()[:16]
            sig_c = hashlib.sha256(
                json.dumps(mc, ensure_ascii=False, sort_keys=True).encode("utf-8")
            ).hexdigest()[:16]
            greedy_full_sigs.add(sig_g)
            greedy_counts.append(len(mg))
            corr_full_sigs.add(sig_c)
            corr_counts.append(len(mc))
        _, cdiag = correlation_cluster_candidates(raw_cands)
        perm_results[name] = {
            "raw_occurrences": len(raw_cands),
            "shuffles": n_trials,
            "greedy_legacy_unique_full_outputs": len(greedy_full_sigs),
            "greedy_legacy_cluster_count_range": [min(greedy_counts), max(greedy_counts)],
            "correlation_v4_unique_full_outputs": len(corr_full_sigs),
            "correlation_v4_cluster_count_range": [min(corr_counts), max(corr_counts)],
            "correlation_v4_strict_full_json_permutation_invariant": len(corr_full_sigs) == 1,
            "correlation_objective_diag": cdiag,
        }

    # Tied-key different-view_kind reversal test (exact Codex Round-2 counterexample!)
    tied_a = {
        "taxonomy_class": "S1", "subtype": "S1-B", "location": "kernel/fs.rs:10-20",
        "title": "stub", "description": "stub handler", "view_kind": "clean_base", "stage1_pass_index": 1,
    }
    tied_b = {**tied_a, "view_kind": "vertical_contract", "stage1_pass_index": 2}
    m_ab = canonical_merge_candidates([tied_a, tied_b], total_stage1_passes=2, clustering_mode="correlation")
    m_ba = canonical_merge_candidates([tied_b, tied_a], total_stage1_passes=2, clustering_mode="correlation")
    tied_view_invariant = json.dumps(m_ab, ensure_ascii=False, sort_keys=True) == json.dumps(m_ba, ensure_ascii=False, sort_keys=True)

    chain = [
        {"taxonomy_class": "S1", "subtype": "S1-B", "location": "a.c:1-2", "title": "stub handler", "description": "returns zero stub handler"},
        {"taxonomy_class": "S1", "subtype": "S1-B", "location": "a.c:13-14", "title": "stub handler", "description": "returns zero stub handler"},
        {"taxonomy_class": "S1", "subtype": "S1-B", "location": "a.c:25-26", "title": "stub handler", "description": "returns zero stub handler"},
    ]
    g_chain_counts = {
        len(canonical_merge_candidates(perm, clustering_mode="greedy_legacy"))
        for perm in ([chain[0], chain[1], chain[2]], [chain[1], chain[0], chain[2]], [chain[2], chain[1], chain[0]])
    }
    c_chain_counts = {
        len(canonical_merge_candidates(perm, clustering_mode="correlation"))
        for perm in ([chain[0], chain[1], chain[2]], [chain[1], chain[0], chain[2]], [chain[2], chain[1], chain[0]])
    }

    adv_w = [[10.90, 10.85], [10.85, 10.10]]
    h_pairs = hungarian_max_weight_matching(adv_w)
    h_sum = round(sum(adv_w[r][c] for r, c in h_pairs), 4)
    return {
        "real_pools_50_permutations_full_json_hash": perm_results,
        "tied_key_different_view_kind_full_json_invariant": tied_view_invariant,
        "chain_order_dependence_repro": {
            "greedy_legacy_cluster_counts_across_orders": sorted(g_chain_counts),
            "correlation_v4_cluster_counts_across_orders": sorted(c_chain_counts),
        },
        "hungarian_adversarial_check": {
            "greedy_sum": 21.0,
            "hungarian_pairs": h_pairs,
            "hungarian_sum": h_sum,
            "strictly_optimal": h_sum > 21.0,
        },
    }


def _rendered_file_line_texts(rtxt: str) -> dict[str, dict[int, str]]:
    """Parse exact file-scoped `{rel_path: {line_no: line_text}}` from rendered Stage-2 slice bundle text."""
    out: dict[str, dict[int, str]] = defaultdict(dict)
    cur_file: str | None = None
    hdr_re = re.compile(r"^(?:---|===)\s+(?:FILE:\s+)?([^\s:\[]+):(\d+)-(\d+)")
    ln_re = re.compile(r"^\s*(\d+):\s(.*)$")
    for line in rtxt.splitlines():
        hm = hdr_re.match(line)
        if hm:
            cur_file = hm.group(1)
            continue
        if line.startswith("【"):
            cur_file = None
            continue
        if cur_file:
            lm = ln_re.match(line)
            if lm:
                out[cur_file][int(lm.group(1))] = lm.group(2)
    return out


def _rendered_contains_span(sbundle: dict[str, Any], rel_path: str, required_line: int, substr: str = "") -> bool:
    """Strictly verify `rel_path` line `required_line` (and `substr` on THAT exact line) survives in `rendered_text`."""
    in_slices = any(
        s.get("path") == rel_path and int(s["start_line"]) <= required_line <= int(s["end_line"])
        for s in (sbundle.get("slices") or [])
    )
    if not in_slices:
        return False
    line_map = _rendered_file_line_texts(str(sbundle.get("rendered_text") or ""))
    line_txt = line_map.get(rel_path, {}).get(required_line)
    if line_txt is None:
        return False
    if substr and substr not in line_txt:
        return False
    return True


def eval_v4_3_gapverify_and_firewall() -> dict[str, Any]:
    """Evaluate GapVerify v4 on 5 ORIGINAL verbatim archived candidates from L-1 & L-2!"""
    ms = KERNELS_ROOT / "mossos"
    sc7 = KERNELS_ROOT / "sc7"
    idx_ms = FrozenRepoIndex(ms)
    idx_sc7 = FrozenRepoIndex(sc7)
    sh_ms = build_coverage_shards(ms, scope_files=_mossos_18_manifest(ms))
    sh_sc7 = build_coverage_shards(sc7, scope_files=_sc7_14_manifest())

    l1_s2_path = RESULTS_ROOT / "phase5_v3_validation/large_l1_mossos_18files/pair1_v34/multiview_v34/stage2/stage2_result.json"
    l2_s2_path = RESULTS_ROOT / "phase5_v3_validation/large_l2_sc7_14files/pair1_v34/multiview_v34/stage2/stage2_result.json"
    l1_by_id = {it["item_id"]: it["candidate"] for it in json.loads(l1_s2_path.read_text(encoding="utf-8"))["items"]}
    l2_by_id = {it["item_id"]: it["candidate"] for it in json.loads(l2_s2_path.read_text(encoding="utf-8"))["items"]}

    cand_rc07_orig = dict(l1_by_id["cand-019"])  # Original rc-07: mknodat SPECIAL_NODES bypass
    cand_rc07b_tbl = dict(l1_by_id["cand-038"])  # Separate table-cleanup case: SPECIAL_NODES/INODE_FLAGS
    cand_rc11 = dict(l1_by_id["cand-046"])       # File::write O_APPEND -> inner.write
    cand_rc19 = dict(l1_by_id["cand-027"])       # Tty::ioctl spinlock vm_write/vm_read
    cand_l2b029 = dict(l2_by_id["cand-213"])     # setup_signal_frame dead code

    sb07 = build_obligation_gap_slice(ms, cand_rc07_orig, scope_graph=sh_ms["graph"], repo_index=idx_ms, base_max_lines=340, extra_budget_lines=180)
    sb07b = build_obligation_gap_slice(ms, cand_rc07b_tbl, scope_graph=sh_ms["graph"], repo_index=idx_ms, base_max_lines=340, extra_budget_lines=180)
    sb11 = build_obligation_gap_slice(ms, cand_rc11, scope_graph=sh_ms["graph"], repo_index=idx_ms, base_max_lines=340, extra_budget_lines=180)
    sb19 = build_obligation_gap_slice(ms, cand_rc19, scope_graph=sh_ms["graph"], repo_index=idx_ms, base_max_lines=340, extra_budget_lines=180)
    sb29 = build_obligation_gap_slice(sc7, cand_l2b029, scope_graph=sh_sc7["graph"], repo_index=idx_sc7, base_max_lines=340, extra_budget_lines=180)

    # Live control in SC7 kernel/signal.c (`check_pending_signals` lines 305-330)
    sb_live = build_obligation_gap_slice(
        sc7,
        {"candidate_id": "ctrl-live", "taxonomy_class": "S2", "subtype": "S2", "location": "kernel/signal.c:305-330", "title": "signal 掩码检查", "description": "check_pending_signals 掩码逻辑"},
        scope_graph=sh_sc7["graph"], repo_index=idx_sc7,
    )

    # Firewall parity check: varying host-only Stage-1 corroboration metadata MUST yield byte-identical Stage-2 prompt!
    cand_low_prior = {
        **cand_rc11,
        "stage1_pass_hits": 1, "stage1_distinct_views_count": 1, "has_plugin_corroboration": False,
        "harvester_confidence": "uncertain", "source_kind": "llm_stage1",
    }
    cand_high_prior = {
        **cand_rc11,
        "stage1_pass_hits": 3, "stage1_distinct_views_count": 3, "has_plugin_corroboration": True,
        "harvester_confidence": "confident", "source_kind": "hybrid_plugin_and_llm",
    }
    p_low = build_stage2_batch_prompt(
        [{"item_id": "fw-1", "family": "mossos", "language": "rust", "track": "Track A", "candidate": cand_low_prior, "host_supplied_source_slices": sb11}],
        {"mossos": ms},
    )
    p_high = build_stage2_batch_prompt(
        [{"item_id": "fw-1", "family": "mossos", "language": "rust", "track": "Track A", "candidate": cand_high_prior, "host_supplied_source_slices": sb11}],
        {"mossos": ms},
    )

    c07_txt = "\n".join(sb07.get("whole_repo_census_certificate") or [])
    c07b_txt = "\n".join(sb07b.get("whole_repo_census_certificate") or [])
    r29 = sb29.get("enclosing_reachability_census") or {}
    rlive = sb_live.get("enclosing_reachability_census") or {}

    rc07_census_ok = ("SPECIAL_NODES" in c07_txt and "写入/插入=1处" in c07_txt and "读取/查询=1处" in c07_txt and "移除/释放=0处" in c07_txt)
    rc07_stat_read_ok = _rendered_contains_span(sb07, "kernel/src/file/fs.rs", 137, "SPECIAL_NODES.read().get")
    rc07b_census_ok = ("SPECIAL_NODES" in c07b_txt and "写入/插入=1处" in c07b_txt and "读取/查询=1处" in c07b_txt and "移除/释放=0处" in c07b_txt)

    rc11_axfs_append_ok = _rendered_contains_span(sb11, "vendor/axfs/src/highlevel/file.rs", 3443, "FileFlags::APPEND")
    rc11_axfs_write_ok = _rendered_contains_span(sb11, "vendor/axfs/src/highlevel/file.rs", 3449, "FileFlags::WRITE")
    rc11_setter_ok = _rendered_contains_span(sb11, "kernel/src/file/fs.rs", 395, "set_status_flags") and _rendered_contains_span(sb11, "kernel/src/file/fs.rs", 397, "O_APPEND")

    rc19_thin_ok = (
        _rendered_contains_span(sb19, "vendor/starry-vm/src/thin.rs", 71, "vm_write")
        and _rendered_contains_span(sb19, "vendor/starry-vm/src/lib.rs", 73, "vm_write_slice")
    )
    rc19_vmio_ok = _rendered_contains_span(sb19, "kernel/src/mm/access.rs", 323, "check_access")

    verified_crates = sum(1 for v in idx_ms.crate_resolution_ledger.values() if v.get("version_verified") is True)
    mismatched_crates = sum(1 for v in idx_ms.crate_resolution_ledger.values() if v.get("version_verified") is False)

    return {
        "mossos_active_cargo_crates": len(idx_ms.crate_resolution_ledger),
        "mossos_lockfile_version_verified_crates": verified_crates,
        "mossos_lockfile_version_mismatches": mismatched_crates,
        "mossos_starry_vm_indexed": "vendor/starry-vm" in idx_ms.crate_resolution_ledger,
        "mossos_extern_trait_aliases": dict(idx_ms.extern_trait_aliases),
        "archived_candidates_used": {
            "rc07_original": {"source": "L-1/multiview_v34/cand-019", "location": cand_rc07_orig["location"], "title": cand_rc07_orig["title"]},
            "rc07b_table_cleanup": {"source": "L-1/multiview_v34/cand-038", "location": cand_rc07b_tbl["location"], "title": cand_rc07b_tbl["title"]},
            "rc11": {"source": "L-1/multiview_v34/cand-046", "location": cand_rc11["location"], "title": cand_rc11["title"]},
            "rc19": {"source": "L-1/multiview_v34/cand-027", "location": cand_rc19["location"], "title": cand_rc19["title"]},
            "l2b029": {"source": "L-2/multiview_v34/cand-213", "location": cand_l2b029["location"], "title": cand_l2b029["title"]},
        },
        "rc07_original_mknodat_archived": {
            "resolved": rc07_census_ok and rc07_stat_read_ok,
            "special_nodes_census_present": rc07_census_ok,
            "delivered_stat_read_line137_exact": rc07_stat_read_ok,
            "honest_census_header": ("100% 仓库源码静态精确统计" not in sb07["rendered_text"]) and ("宿主已索引源码静态普查记录" in sb07["rendered_text"]),
            "census": sb07.get("whole_repo_census_certificate"),
            "witness_spans_survival": sb07["obligation_trace"]["witness_spans_survival"],
        },
        "rc07b_special_nodes_table_cleanup_archived": {
            "resolved": rc07b_census_ok,
            "honest_census_header": ("100% 仓库源码静态精确统计" not in sb07b["rendered_text"]) and ("宿主已索引源码静态普查记录" in sb07b["rendered_text"]),
            "census": sb07b.get("whole_repo_census_certificate"),
            "witness_spans_survival": sb07b["obligation_trace"]["witness_spans_survival"],
        },
        "rc11_append_delegation_archived": {
            "resolved": rc11_axfs_append_ok and rc11_axfs_write_ok and rc11_setter_ok,
            "delivered_axfs_line3443_append_exact": rc11_axfs_append_ok,
            "delivered_axfs_line3449_write_exact": rc11_axfs_write_ok,
            "delivered_kernel_set_status_flags_395_397_exact": rc11_setter_ok,
            "acquired_cross_scope": sb11["obligation_trace"]["acquired_cross_scope_spans"],
            "witness_spans_survival": sb11["obligation_trace"]["witness_spans_survival"],
        },
        "rc19_vm_write_delegation_archived": {
            "resolved": rc19_thin_ok and rc19_vmio_ok,
            "delivered_starry_vm_thin71_and_lib73_exact": rc19_thin_ok,
            "delivered_kernel_mm_access_line323_exact": rc19_vmio_ok,
            "acquired_cross_scope": sb19["obligation_trace"]["acquired_cross_scope_spans"],
            "witness_spans_survival": sb19["obligation_trace"]["witness_spans_survival"],
        },
        "l2b029_dead_code_reachability_archived": {
            "resolved": r29.get("status") == "no_observed_reference_in_indexed_sources",
            "census_record": r29,
            "live_control_status": rlive.get("status"),
            "live_control_not_false_flagged": rlive.get("status") == "observed_reference",
            "live_control_record": rlive,
        },
        "firewall_byte_identical_under_prior_shift": (p_low == p_high) and ("obligation_stage1_corroborating" not in p_low),
        "prior_low_vs_high": [compute_host_corroboration_prior(cand_low_prior), compute_host_corroboration_prior(cand_high_prior)],
    }


def eval_v4_4_sequential_and_calibration() -> dict[str, Any]:
    """Replay the EXACT 353 pinned Exp 4 P0 occurrences (14 blocks, 1,059 unstopped votes)."""
    p0_dir = RESULTS_ROOT / "p0_blind_audit"
    exp4_dir = RESULTS_ROOT / "exp4_paired_live"
    key = json.loads((p0_dir / "blind_answer_key_PRIVATE.json").read_text(encoding="utf-8"))
    labels = json.loads((p0_dir / "blind_labels_gpt62astra.json").read_text(encoding="utf-8"))["labels"]
    packet_a = json.loads((p0_dir / "blind_packet_a.json").read_text(encoding="utf-8"))["items"]
    by_aid_packet = {it["audit_id"]: it for it in packet_a}

    def _truth(lb: dict[str, Any]) -> str:
        if lb.get("criteria_validity") == "valid" and lb.get("factual_code_accuracy") == "accurate":
            return "valid"
        if lb.get("criteria_validity") == "invalid_fp_or_inflation" or lb.get("factual_code_accuracy") == "inaccurate":
            return "invalid"
        return "borderline"

    fam_clusters: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for aid, rec in key["audit_id_to_record"].items():
        pkt = by_aid_packet[aid]
        repr_c = {
            "taxonomy_class": rec["taxonomy_class"],
            "subtype": rec["subtype"],
            "location": rec["primary_location"],
            "title": rec["title"],
            "description": pkt["description"],
            "capability": pkt["capability"],
            "baseline_exceeded": pkt["baseline_exceeded"],
        }
        variants = [repr_c] + [
            {
                "taxonomy_class": rec["taxonomy_class"],
                "subtype": v.get("subtype", ""),
                "location": v.get("location", ""),
                "title": v.get("title", ""),
                "description": v.get("description", ""),
                "capability": v.get("capability", ""),
                "baseline_exceeded": v.get("baseline_exceeded", ""),
            }
            for v in (pkt.get("alternate_phrasings") or [])
        ]
        fam_clusters[rec["family"]].append({
            "audit_id": aid,
            "local_cluster_id": rec["local_cluster_id"],
            "repr": repr_c,
            "variants": variants,
            "truth": _truth(labels[aid]),
        })
    for fam in fam_clusters:
        fam_clusters[fam].sort(key=lambda x: x["local_cluster_id"])

    def _assign_p0_cluster(fam: str, cand: dict[str, Any]) -> dict[str, Any]:
        best, best_sc = None, -1.0
        for cl in fam_clusters[fam]:
            for vr in cl["variants"]:
                ok, sc = items_match_canonically(cand, vr)
                if ok and sc > best_sc:
                    best_sc, best = sc, cl
        if best is not None:
            return best
        cp = parse_span(str(cand.get("location") or ""))
        if cp:
            best_ov = -15
            for cl in fam_clusters[fam]:
                if cl["repr"]["taxonomy_class"] != cand.get("taxonomy_class"):
                    continue
                for vr in cl["variants"]:
                    vp = parse_span(str(vr.get("location") or ""))
                    if vp and vp[0] == cp[0]:
                        ov = min(cp[2], vp[2]) - max(cp[1], vp[1]) + 1
                        if ov > best_ov:
                            best_ov, best = ov, cl
        if best is None:
            raise RuntimeError(f"Unmatched pinned P0 occurrence in {fam}: {cand.get('location')}")
        return best

    all_records: list[dict[str, Any]] = []
    by_block: dict[str, list[dict[str, Any]]] = {}
    total_3vote_items = 0
    excluded_single_pass_llm_s1 = 0
    candidates_with_multiview_fields = 0

    for fam in ("mossos", "sc7", "threadx"):
        fam_dir = exp4_dir / fam
        if not fam_dir.is_dir():
            continue
        for rep_dir in sorted(fam_dir.glob("rep*")):
            meta_p = rep_dir / "block_meta.json"
            if not meta_p.is_file() or not json.loads(meta_p.read_text(encoding="utf-8")).get("block_complete"):
                continue
            s2_p = rep_dir / "dual_stage2_isolated" / "stage2_result.json"
            if not s2_p.is_file():
                continue
            s2_data = json.loads(s2_p.read_text(encoding="utf-8"))
            blk_key = f"{fam}:{rep_dir.name}"
            by_block[blk_key] = []
            for idx_it, it in enumerate(s2_data.get("items") or []):
                votes = it.get("votes") or []
                if len(votes) != 3 or [int(v.get("vote_index", -1)) for v in votes] != [1, 2, 3]:
                    continue
                total_3vote_items += 1
                cand = it.get("candidate") or {}
                src = str(cand.get("source_kind") or "")
                hits = int(cand.get("stage1_pass_hits") or 0)
                # EXACT P0 gate from `p0_exact_occurrence_audit.py`: retain non-LLM plugins OR hits >= 2!
                if src == "llm_stage1" and hits < 2:
                    excluded_single_pass_llm_s1 += 1
                    continue
                if "stage1_distinct_views_count" in cand or "stage1_view_kinds_seen" in cand:
                    candidates_with_multiview_fields += 1
                cl = _assign_p0_cluster(fam, cand)
                rec = {
                    "occ_id": f"{fam}:{rep_dir.name}:dual:{idx_it}",
                    "block": blk_key,
                    "family": fam,
                    "item_id": it["item_id"],
                    "audit_id": cl["audit_id"],
                    "truth": cl["truth"],
                    "candidate": cand,
                    "votes": votes,
                }
                all_records.append(rec)
                by_block[blk_key].append(rec)

    truth_counts = Counter(r["truth"] for r in all_records)
    assert len(all_records) == 353, f"Expected exact 353 pinned P0 occurrences, got {len(all_records)}"
    assert truth_counts["valid"] == 180 and truth_counts["borderline"] == 77 and truth_counts["invalid"] == 96

    policies = ("majority", "strict_consensus", "adaptive_k2_early_stop", "selective_k2", "msprt")
    policy_stats: dict[str, dict[str, Any]] = {}
    seq_scores_and_invalid: list[tuple[float, bool]] = []
    block_keys_sorted = sorted(by_block.keys())
    report_blocks: list[list[tuple[float, bool, str]]] = []

    for pol in policies:
        tp_conf = bd_conf = fp_conf = tp_killed = abst = total_votes = 0
        for rec in all_records:
            agg = aggregate_self_consistency_votes(
                rec["votes"], policy=pol, expected_k=3, candidate=rec["candidate"]
            )
            dec = agg["final_decision"]
            eff_k = int(agg["effective_k"])
            if pol == "selective_k2" and rec["votes"][0]["verdict"] in ("contradicted", "insufficient"):
                eff_k = 1
                dec = "refuted" if rec["votes"][0]["verdict"] == "contradicted" else "needs_human_review"
            total_votes += eff_k
            t = rec["truth"]
            if dec == "confirmed":
                if t == "valid":
                    tp_conf += 1
                elif t == "borderline":
                    bd_conf += 1
                else:
                    fp_conf += 1
            elif dec == "refuted":
                if t == "valid":
                    tp_killed += 1
            else:
                abst += 1
        conf_tot = tp_conf + bd_conf + fp_conf
        policy_stats[pol] = {
            "total_p0_occurrences": len(all_records),
            "confirmed_total": conf_tot,
            "valid_confirmed": tp_conf,
            "borderline_confirmed": bd_conf,
            "invalid_false_confirmations": fp_conf,
            "valid_explicitly_refuted": tp_killed,
            "abstained_human_review": abst,
            "invalid_fdr_among_confirmed": round(fp_conf / conf_tot, 4) if conf_tot else 0.0,
            "strict_precision": round(tp_conf / conf_tot, 4) if conf_tot else 0.0,
            "standard_precision": round((tp_conf + bd_conf) / conf_tot, 4) if conf_tot else 0.0,
            "replayed_votes_used": total_votes,
            "mean_replayed_votes_per_item": round(total_votes / len(all_records), 3),
            "replayed_vote_savings_vs_k3": round(1.0 - total_votes / (3 * len(all_records)), 4),
        }

    for rec in all_records:
        m = aggregate_msprt_votes(rec["votes"], candidate=rec["candidate"], expected_k=3)
        seq_scores_and_invalid.append((float(m["posterior_p_valid"]), rec["truth"] == "invalid"))
    for blk_key in block_keys_sorted:
        rep_rows = []
        for rec in by_block[blk_key]:
            m = aggregate_msprt_votes(rec["votes"], candidate=rec["candidate"], expected_k=3)
            rep_rows.append((float(m["posterior_p_valid"]), rec["truth"] == "invalid", rec["truth"]))
        report_blocks.append(rep_rows)

    # 1. 14-Fold Leave-One-Block-Out (LOBO) Held-Out Report FDP Envelope CRC on frozen prespecified 0.01 grid!
    frozen_grid = _prespecified_probability_grid(0.01)
    lobo_summary: dict[str, Any] = {}
    for alpha in (0.10, 0.15, 0.20):
        fold_fdps: list[float] = []
        empty_reports = 0
        feasible_folds = 0
        tot_conf = tot_val = tot_bd = tot_inv = 0
        chosen_thresholds: list[float | None] = []
        for hold_idx in range(len(report_blocks)):
            train_reps = [
                [(sc, inv) for sc, inv, _ in rep]
                for i, rep in enumerate(report_blocks)
                if i != hold_idx
            ]
            test_rep = report_blocks[hold_idx]
            cal = calibrate_report_fdp_envelope_crc(train_reps, alpha=alpha, score_grid=frozen_grid)
            chosen_thresholds.append(cal["threshold"])
            if cal["abstain_all"] or cal["threshold"] is None:
                empty_reports += 1
                fold_fdps.append(0.0)
            else:
                feasible_folds += 1
                lam = float(cal["threshold"])
                sel = [row for row in test_rep if row[0] >= lam]
                if not sel:
                    empty_reports += 1
                    fold_fdps.append(0.0)
                else:
                    inv_c = sum(1 for _, inv, _ in sel if inv)
                    val_c = sum(1 for _, _, tr in sel if tr == "valid")
                    bd_c = sum(1 for _, _, tr in sel if tr == "borderline")
                    tot_conf += len(sel)
                    tot_val += val_c
                    tot_bd += bd_c
                    tot_inv += inv_c
                    fold_fdps.append(inv_c / len(sel))
        mean_fdp = sum(fold_fdps) / len(fold_fdps)
        lobo_summary[f"alpha={alpha}"] = {
            "target_alpha": alpha,
            "n_folds": len(report_blocks),
            "train_reports_per_fold": len(report_blocks) - 1,
            "feasible_folds": feasible_folds,
            "mean_heldout_report_fdp": round(mean_fdp, 4),
            "pooled_heldout_fdp": round(tot_inv / tot_conf, 4) if tot_conf > 0 else 0.0,
            "heldout_confirmed_total": tot_conf,
            "heldout_valid_confirmed": tot_val,
            "heldout_borderline_confirmed": tot_bd,
            "heldout_invalid_confirmed": tot_inv,
            "heldout_empty_reports": empty_reports,
            "heldout_nonempty_report_coverage": round((len(report_blocks) - empty_reports) / len(report_blocks), 4),
            "heldout_valid_recall_of_180": round(tot_val / 180.0, 4),
            "distinct_fold_thresholds": sorted({t for t in chosen_thresholds if t is not None}),
        }

    # 2. Within-corpus 200-split sensitivity check for marginal Item FCR CRC (explicitly noting cross-kernel non-exchangeability!)
    rng = random.Random(20261208)
    crc_split_summary: dict[str, Any] = {}
    for alpha in (0.05, 0.08, 0.10):
        test_losses: list[float] = []
        test_conf_rates: list[float] = []
        abstain_splits = 0
        for _ in range(200):
            perm = list(seq_scores_and_invalid)
            rng.shuffle(perm)
            mid = len(perm) // 2
            cal_set, test_set = perm[:mid], perm[mid:]
            res = calibrate_conformal_risk_control(cal_set, alpha=alpha, score_grid=frozen_grid)
            if res["abstain_all"] or res["threshold"] is None:
                abstain_splits += 1
                test_losses.append(0.0)
                test_conf_rates.append(0.0)
            else:
                lam = float(res["threshold"])
                t_loss = sum(1 for sc, inv in test_set if sc >= lam and inv) / max(1, len(test_set))
                t_conf = sum(1 for sc, _ in test_set if sc >= lam) / max(1, len(test_set))
                test_losses.append(t_loss)
                test_conf_rates.append(t_conf)
        mean_loss = sum(test_losses) / len(test_losses)
        crc_split_summary[f"alpha={alpha}"] = {
            "target_alpha": alpha,
            "risk_target": "marginal_item_false_confirmation_rate",
            "denominator": "all_heldout_items",
            "mean_heldout_item_fcr_loss": round(mean_loss, 4),
            "within_target_bound": mean_loss <= alpha + 1e-6,
            "mean_heldout_confirmed_rate": round(sum(test_conf_rates) / len(test_conf_rates), 4),
            "abstain_all_splits": abstain_splits,
        }

    # 3. Prespecified-grid Learn-then-Test conditional invalid rate calibration (both Bonferroni & strict Fixed-Sequence)
    ltt_bonf_10 = calibrate_learn_then_test_fdr(
        seq_scores_and_invalid, alpha=0.10, delta=0.10, score_grid=frozen_grid, correction="bonferroni"
    )
    ltt_fs_10 = calibrate_learn_then_test_fdr(
        seq_scores_and_invalid, alpha=0.10, delta=0.10, score_grid=frozen_grid, correction="fixed_sequence", start_threshold=0.90
    )
    ltt_bonf_15 = calibrate_learn_then_test_fdr(
        seq_scores_and_invalid, alpha=0.15, delta=0.10, score_grid=frozen_grid, correction="bonferroni"
    )
    ltt_fs_15 = calibrate_learn_then_test_fdr(
        seq_scores_and_invalid, alpha=0.15, delta=0.10, score_grid=frozen_grid, correction="fixed_sequence", start_threshold=0.90
    )

    # Quantify repeat-block dependence across the 14 LOBO folds (distinct blind audit IDs & cross-block sharing).
    distinct_audit_ids = sorted({r["audit_id"] for r in all_records})
    shared_audit_id_heldout = 0
    unseen_audit_id_heldout = 0
    for blk_key in block_keys_sorted:
        other_aids = {r["audit_id"] for k_o, recs_o in by_block.items() if k_o != blk_key for r in recs_o}
        for r in by_block[blk_key]:
            if r["audit_id"] in other_aids:
                shared_audit_id_heldout += 1
            else:
                unseen_audit_id_heldout += 1

    return {
        "population_accounting": {
            "complete_blocks": len(report_blocks),
            "total_3vote_items_in_stage2_json": total_3vote_items,
            "excluded_single_pass_llm_only_s1": excluded_single_pass_llm_s1,
            "pinned_p0_occurrences": len(all_records),
            "distinct_blind_audit_ids_total": len(distinct_audit_ids),
            "heldout_occurrences_sharing_calibration_audit_id": shared_audit_id_heldout,
            "heldout_occurrences_unseen_audit_id": unseen_audit_id_heldout,
            "truth_distribution": dict(truth_counts),
            "archived_candidates_with_v4_multiview_fields": candidates_with_multiview_fields,
            "precision_metric_definitions": {
                "standard_precision": "(valid_confirmed + borderline_confirmed) / confirmed_total (counts borderline as acceptable)",
                "strict_precision": "valid_confirmed / confirmed_total (strict valid-only precision)",
            },
            "replay_scope_note": (
                "Replayed vote counts over frozen unstopped 3-vote traces (does not measure live rescue calls, "
                "tokens, or dollars); sequential rule is a prior-weighted sequential LR rule without claimed "
                "formal finite-horizon Wald error bounds."
            ),
        },
        "policy_comparison_pinned_353": policy_stats,
        "lobo_14fold_report_fdp_envelope_crc_frozen_grid": {
            "grid_spec": "prespecified_uniform_0.00_to_1.00_step_0.01",
            "scope_note": (
                "Repeat-block sensitivity across 14 blocks spanning 3 kernel families using inherited blind labels "
                "(339/353 held-out occurrences share an underlying blind audit ID with another calibration block); "
                "unseen-root-cause or unseen-kernel generalization requires holdout at that level."
            ),
            "results": lobo_summary,
        },
        "within_corpus_item_fcr_sensitivity_200_splits": {
            "exchangeability_caveat": (
                "Random 50/50 splits pool occurrences across 3 kernel families and repeated runs, violating strict "
                "i.i.d. exchangeability; reported as within-corpus empirical sensitivity."
            ),
            "results": crc_split_summary,
        },
        "learn_then_test_prespecified_grid": {
            "alpha=0.10_delta=0.10": {
                "bonferroni": ltt_bonf_10,
                "fixed_sequence_start_0_90": ltt_fs_10,
            },
            "alpha=0.15_delta=0.10": {
                "bonferroni": ltt_bonf_15,
                "fixed_sequence_start_0_90": ltt_fs_15,
            },
        },
    }


def eval_v4_5_comparison_algorithms() -> dict[str, Any]:
    sim = [
        [0.84, 0.91, 0.20],
        [0.10, 0.84, 0.90],
        [0.92, 0.10, 0.10],
    ]
    q_sp = [(1, 10), (11, 20), (21, 30)]
    c_sp = [(1, 10), (11, 20), (21, 30)]
    mono = thresholded_monotonic_segment_alignment(sim, q_sp, c_sp, threshold=0.85)
    scrambled = [
        {"q_lines": [1, 10], "c_lines": [31, 40], "sim": 0.92},
        {"q_lines": [11, 20], "c_lines": [21, 30], "sim": 0.91},
        {"q_lines": [21, 30], "c_lines": [11, 20], "sim": 0.90},
        {"q_lines": [31, 40], "c_lines": [1, 10], "sim": 0.89},
    ]
    col_scrambled = compute_segment_collinearity(scrambled)
    col_mono = compute_segment_collinearity(mono["matched_segment_pairs"])

    corpus = [{"common", "a"}, {"common", "b"}, {"common", "c"}]
    raw_idf, _ = compute_idf(corpus)
    bm25_idf, bm25_def = compute_bm25_idf(corpus)
    return {
        "monotonic_alignment_dp": mono,
        "collinearity_monotonic": col_mono,
        "collinearity_scrambled_boilerplate": col_scrambled,
        "verify_segments_default_scoring_note": (
            "Default verify_segments(order_preserving=False) scores via thresholded Hungarian while emitting "
            "monotonic DP & collinearity as structural diagnostics; order_preserving=True switches scoring to monotonic DP."
        ),
        "idf_collapse_fix": {
            "raw_idf_ubiquitous_token": round(raw_idf["common"], 6),
            "bm25_idf_ubiquitous_token": round(bm25_idf["common"], 6),
            "bm25_unseen_default_weight": round(bm25_def, 6),
        },
    }


def main() -> int:
    report = {
        "evaluation": "v4.0_top_journal_algorithmic_suite_r2_hardened",
        "date": "2026-12-08",
        "api_cost_usd": 0.0,
        "v4_1_submodular_and_peer_deviance": eval_v4_1_submodular_and_deviance(),
        "v4_2_correlation_clustering_and_hungarian": eval_v4_2_clustering_and_hungarian(),
        "v4_3_gapverify_typestate_reachability_and_firewall": eval_v4_3_gapverify_and_firewall(),
        "v4_4_sequential_and_calibration": eval_v4_4_sequential_and_calibration(),
        "v4_5_whole_system_comparison_algorithms": eval_v4_5_comparison_algorithms(),
    }
    OUT_SUMMARY.parent.mkdir(parents=True, exist_ok=True)
    OUT_SUMMARY.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
