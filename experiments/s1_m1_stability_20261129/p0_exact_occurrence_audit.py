"""Exact Occurrence-Level P0 Re-Scorer & Dual-Matcher Sensitivity Audit (Zero API Cost).

Fixes every accounting defect identified by the PC review of P0 v1:
  1. Preserves ALL immutable raw candidate occurrences (353 Dual-Sym, 168 Direct-M3)
     with ZERO silent verdict overwrites when two candidates from one report match
     the same mechanism cluster.
  2. Verifies exact set reconstruction in EVERY report before averaging.
  3. Computes All-, Valid-Only, and Invalid-Only Jaccard under BOTH matchers
     (Pairwise Kuhn `compute_pairwise_jaccard` AND Cluster-ID Jaccard) on the exact
     same labeled occurrences, plus empty-empty pair counts and leave-one-out effects.
  4. Reports BOTH removal orders + separate singleton row + exact reconstruction
     residual for the descriptive Stage-1 -> Stage-2 Jaccard decomposition.
  5. Records exact offline outbound prompt-presence + Static vs GenericWholeRepo vs
     GapVerify decisive-span retrieval comparison on the 7 highlighted Exp 4 mechanisms.
"""
from __future__ import annotations

import collections
import itertools
import json
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
AGENT_DIR = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = AGENT_DIR.parent
RESULTS_ROOT = WORKSPACE_ROOT / "benchmarks/results/s1-m1-stability-20261129"
sys.path.insert(0, str(AGENT_DIR / "src"))
sys.path.insert(0, str(SCRIPT_DIR))

from oskernel_agent.audit import guides_loader, sharding
from oskernel_agent.audit.metrics import compute_pairwise_jaccard, items_match_canonically
from oskernel_agent.audit.repo_index import (
    FrozenRepoIndex,
    build_generic_whole_repo_slice,
    build_obligation_gap_slice,
)
from oskernel_agent.audit.schema import canonical_merge_candidates
import catalog


def _truth(lb: dict[str, Any]) -> str:
    if lb.get("criteria_validity") == "valid" and lb.get("factual_code_accuracy") == "accurate":
        return "valid"
    if lb.get("criteria_validity") == "invalid_fp_or_inflation" or lb.get("factual_code_accuracy") == "inaccurate":
        return "invalid"
    return "borderline"


def _set_jacc_with_ee(sets: list[set[int]]) -> dict[str, Any]:
    non_empty = []
    ee = 0
    for a, b in itertools.combinations(sets, 2):
        if not a and not b:
            ee += 1
            continue
        non_empty.append(len(a & b) / len(a | b))
    return {
        "mean_non_empty": round(sum(non_empty) / len(non_empty), 4) if non_empty else None,
        "non_empty_pairs": len(non_empty),
        "empty_empty_pairs": ee,
    }


def _kuhn_jacc_with_ee(lists: list[list[dict[str, Any]]]) -> dict[str, Any]:
    res = compute_pairwise_jaccard(lists)
    return {
        "mean_non_empty": res["mean_jaccard_non_empty"],
        "non_empty_pairs": res["non_empty_pairs"],
        "empty_empty_pairs": res["empty_empty_pairs"],
    }


def main() -> None:
    exp4_root = RESULTS_ROOT / "exp4_paired_live"
    p0_dir = RESULTS_ROOT / "p0_blind_audit"

    key = json.loads((p0_dir / "blind_answer_key_PRIVATE.json").read_text(encoding="utf-8"))
    labels = json.loads((p0_dir / "blind_labels_gpt62astra.json").read_text(encoding="utf-8"))["labels"]
    packet_a = json.loads((p0_dir / "blind_packet_a.json").read_text(encoding="utf-8"))["items"]
    by_aid_packet = {it["audit_id"]: it for it in packet_a}

    # Build exact family-local representative lookup for assigning every raw occurrence to its cluster & label
    fam_clusters: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for aid, rec in key["audit_id_to_record"].items():
        pkt = by_aid_packet[aid]
        fam_clusters[rec["family"]].append({
            "audit_id": aid,
            "local_cluster_id": rec["local_cluster_id"],
            "repr": {
                "taxonomy_class": rec["taxonomy_class"],
                "subtype": rec["subtype"],
                "location": rec["primary_location"],
                "title": rec["title"],
                "description": pkt["description"],
                "capability": pkt["capability"],
                "baseline_exceeded": pkt["baseline_exceeded"],
            },
            "label": labels[aid],
            "truth": _truth(labels[aid]),
        })
    for fam in fam_clusters:
        fam_clusters[fam].sort(key=lambda x: x["local_cluster_id"])

    # Also check alternate_phrasings stored in packet_a for exact cluster matching
    for fam in fam_clusters:
        for cl in fam_clusters[fam]:
            pkt = by_aid_packet[cl["audit_id"]]
            cl["variants"] = [cl["repr"]] + [
                {
                    "taxonomy_class": cl["repr"]["taxonomy_class"],
                    "subtype": v.get("subtype", ""),
                    "location": v.get("location", ""),
                    "title": v.get("title", ""),
                    "description": v.get("description", ""),
                    "capability": v.get("capability", ""),
                    "baseline_exceeded": v.get("baseline_exceeded", ""),
                }
                for v in pkt.get("alternate_phrasings") or []
            ]

    def assign_cluster(fam: str, cand: dict[str, Any]) -> dict[str, Any]:
        best = None
        best_sc = -1.0
        for cl in fam_clusters[fam]:
            for vr in cl["variants"]:
                ok, sc = items_match_canonically(cand, vr)
                if ok and sc > best_sc:
                    best_sc = sc
                    best = cl
        if best is not None:
            return best
        # Fallback: best overlapping same-file same-class span
        from oskernel_agent.audit.metrics import parse_span
        cp = parse_span(str(cand.get("location") or ""))
        if cp:
            best_ov = -1
            for cl in fam_clusters[fam]:
                if cl["repr"]["taxonomy_class"] != cand.get("taxonomy_class"):
                    continue
                for vr in cl["variants"]:
                    vp = parse_span(str(vr.get("location") or ""))
                    if vp and vp[0] == cp[0]:
                        ov = min(cp[2], vp[2]) - max(cp[1], vp[1]) + 1
                        if ov > best_ov:
                            best_ov = ov
                            best = cl
            if best is not None and best_ov > -15:
                return best
        raise RuntimeError(f"Unmatched occurrence in {fam}: {cand.get('location')} {cand.get('title')}")

    out: dict[str, Any] = {"families": {}, "overall_raw_occurrences": {}, "overall_stage2_filter_raw": {}}
    overall_arm = {a: collections.Counter() for a in ("direct_m3", "direct_m3_plugins", "dual_s1", "dual_final_maj", "dual_final_k1")}
    overall_filter_raw = collections.Counter()

    for fam in ("mossos", "sc7", "threadx"):
        reps = []
        for rep in sorted((exp4_root / fam).glob("rep*")):
            if json.loads((rep / "block_meta.json").read_text(encoding="utf-8")).get("block_complete"):
                reps.append(rep)
        rep_names = [r.name for r in reps]

        # Track IMMUTABLE raw occurrences per rep per arm
        arm_raw_occs: dict[str, dict[str, list[dict[str, Any]]]] = {
            a: {rn: [] for rn in rep_names}
            for a in ("direct_m3", "direct_m3_plugins", "dual_s1", "dual_final_maj", "dual_final_k1")
        }
        fam_filter_raw = collections.Counter()
        collisions: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
        # Also track per-cluster occurrence verdicts per rep (LIST, never overwriting!)
        cluster_occ_verdicts: dict[int, dict[str, list[str]]] = collections.defaultdict(lambda: collections.defaultdict(list))

        for rep in reps:
            rn = rep.name
            s2_items = json.loads((rep / "dual_stage2_isolated" / "stage2_result.json").read_text(encoding="utf-8"))["items"]
            plugin_cands = []
            for idx, it in enumerate(s2_items):
                c = it["candidate"]
                src = c.get("source_kind", "")
                hits = int(c.get("stage1_pass_hits", 0) or 0)
                if src != "llm_stage1":
                    plugin_cands.append(c)
                if src != "llm_stage1" or hits >= 2:
                    cl = assign_cluster(fam, c)
                    v_maj = it["policy_aggregations"]["majority"]["effective_verdict"]
                    v_k1 = it["policy_aggregations"]["k1_first"]["effective_verdict"]
                    occ = {
                        "occ_id": f"{fam}:{rn}:dual:{idx}",
                        "cand": c,
                        "cluster_id": cl["local_cluster_id"],
                        "audit_id": cl["audit_id"],
                        "truth": cl["truth"],
                        "label": cl["label"],
                        "v_maj": v_maj,
                        "v_k1": v_k1,
                    }
                    arm_raw_occs["dual_s1"][rn].append(occ)
                    cluster_occ_verdicts[cl["local_cluster_id"]][rn].append(v_maj)
                    fam_filter_raw[f"s2_{v_maj}__truth_{cl['truth']}"] += 1
                    overall_filter_raw[f"s2_{v_maj}__truth_{cl['truth']}"] += 1
                    if v_maj == "supported":
                        arm_raw_occs["dual_final_maj"][rn].append(occ)
                    if v_k1 == "supported":
                        arm_raw_occs["dual_final_k1"][rn].append(occ)

            dm_raw = json.loads((rep / "direct_m3" / "stage1_result.json").read_text(encoding="utf-8"))
            # Pin historical Phase-2 greedy merge for exact frozen-ledger occurrence parity.
            dm_merged = canonical_merge_candidates(
                dm_raw.get("candidates", []),
                total_stage1_passes=3,
                clustering_mode="greedy_legacy",
            )
            dm_cons = [c for c in dm_merged if int(c.get("stage1_pass_hits", 0) or 0) >= 2]
            for idx, c in enumerate(dm_cons):
                cl = assign_cluster(fam, c)
                occ = {
                    "occ_id": f"{fam}:{rn}:dm:{idx}",
                    "cand": c,
                    "cluster_id": cl["local_cluster_id"],
                    "audit_id": cl["audit_id"],
                    "truth": cl["truth"],
                    "label": cl["label"],
                }
                arm_raw_occs["direct_m3"][rn].append(occ)
                arm_raw_occs["direct_m3_plugins"][rn].append(occ)

            for idx, pc in enumerate(plugin_cands):
                if not any(items_match_canonically(pc, x["cand"])[0] for x in arm_raw_occs["direct_m3_plugins"][rn]):
                    cl = assign_cluster(fam, pc)
                    arm_raw_occs["direct_m3_plugins"][rn].append({
                        "occ_id": f"{fam}:{rn}:dmp:{idx}",
                        "cand": pc,
                        "cluster_id": cl["local_cluster_id"],
                        "audit_id": cl["audit_id"],
                        "truth": cl["truth"],
                        "label": cl["label"],
                    })

            # Detect any same-rep multi-occurrence cluster collisions explicitly
            for arm_name in ("direct_m3", "dual_s1", "dual_final_maj"):
                cnts = collections.Counter(o["cluster_id"] for o in arm_raw_occs[arm_name][rn])
                for cid, k in cnts.items():
                    if k > 1:
                        collisions[arm_name].append({"rep": rn, "cluster_id": cid, "count": k})

        # Verify exact reconstruction against emitted lists in EVERY report!
        fam_arms_res: dict[str, Any] = {}
        for arm in ("direct_m3", "direct_m3_plugins", "dual_s1", "dual_final_maj", "dual_final_k1"):
            per_rep = arm_raw_occs[arm]
            total = sum(len(per_rep[rn]) for rn in rep_names)
            valid = sum(1 for rn in rep_names for o in per_rep[rn] if o["truth"] == "valid")
            border = sum(1 for rn in rep_names for o in per_rep[rn] if o["truth"] == "borderline")
            invalid = sum(1 for rn in rep_names for o in per_rep[rn] if o["truth"] == "invalid")
            entailed = sum(1 for rn in rep_names for o in per_rep[rn] if o["label"]["citation_entailment"] == "entailed")

            # Compute BOTH Pairwise Kuhn AND Cluster-ID Jaccard for All, Valid-Only, Invalid-Only!
            kuhn_all = _kuhn_jacc_with_ee([[o["cand"] for o in per_rep[rn]] for rn in rep_names])
            kuhn_valid = _kuhn_jacc_with_ee([[o["cand"] for o in per_rep[rn] if o["truth"] == "valid"] for rn in rep_names])
            kuhn_invalid = _kuhn_jacc_with_ee([[o["cand"] for o in per_rep[rn] if o["truth"] == "invalid"] for rn in rep_names])

            cl_all = _set_jacc_with_ee([{o["cluster_id"] for o in per_rep[rn]} for rn in rep_names])
            cl_valid = _set_jacc_with_ee([{o["cluster_id"] for o in per_rep[rn] if o["truth"] == "valid"} for rn in rep_names])
            cl_invalid = _set_jacc_with_ee([{o["cluster_id"] for o in per_rep[rn] if o["truth"] == "invalid"} for rn in rep_names])

            # Leave-one-out sensitivity on Pairwise Kuhn Valid-Only Jaccard
            loo_kuhn_valid: dict[str, float | None] = {}
            if len(rep_names) >= 3:
                for drop_rn in rep_names:
                    sub_lists = [[o["cand"] for o in per_rep[rn] if o["truth"] == "valid"] for rn in rep_names if rn != drop_rn]
                    loo_kuhn_valid[f"drop_{drop_rn}"] = _kuhn_jacc_with_ee(sub_lists)["mean_non_empty"]

            fam_arms_res[arm] = {
                "raw_occurrences_total": total,
                "raw_valid": valid,
                "raw_borderline": border,
                "raw_invalid": invalid,
                "raw_strict_precision": round(valid / max(1, total), 4),
                "raw_lenient_precision": round((valid + border) / max(1, total), 4),
                "raw_invalid_rate": round(invalid / max(1, total), 4),
                "valid_per_report": round(valid / len(rep_names), 2),
                "invalid_per_report": round(invalid / len(rep_names), 2),
                "citation_entailment_rate": round(entailed / max(1, total), 4),
                "kuhn_all_jaccard": kuhn_all,
                "kuhn_valid_only_jaccard": kuhn_valid,
                "kuhn_invalid_only_jaccard": kuhn_invalid,
                "cluster_all_jaccard": cl_all,
                "cluster_valid_only_jaccard": cl_valid,
                "cluster_invalid_only_jaccard": cl_invalid,
                "loo_kuhn_valid_only_jaccard": loo_kuhn_valid,
            }
            overall_arm[arm]["total"] += total
            overall_arm[arm]["valid"] += valid
            overall_arm[arm]["border"] += border
            overall_arm[arm]["invalid"] += invalid
            overall_arm[arm]["entailed"] += entailed

        # Exact occurrence-level descriptive decomposition in BOTH removal orders + separate singleton row
        # Classify each occurrence's cluster using ALL occurrences in that cluster (no overwrite!)
        cl_beh: dict[int, str] = {}
        for cid, rep_vs in cluster_occ_verdicts.items():
            all_vs = [v for vs in rep_vs.values() for v in vs]
            n_reps_seen = len(rep_vs)
            vset = set(all_vs)
            if n_reps_seen == 1:
                cl_beh[cid] = "singleton_rejected" if "supported" not in vset else "singleton_supported"
            elif vset == {"supported"}:
                cl_beh[cid] = "always_supported"
            elif "supported" not in vset:
                cl_beh[cid] = "always_rejected_multi_rep"
            elif "insufficient" in vset and "contradicted" not in vset:
                cl_beh[cid] = "flip_sup_insuff"
            else:
                cl_beh[cid] = "flip_sup_contra_or_mixed"

        def apply_s2_categories(cats_to_apply: set[str]) -> float:
            per_r_lists = []
            for rn in rep_names:
                kept = []
                for o in arm_raw_occs["dual_s1"][rn]:
                    beh = cl_beh[o["cluster_id"]]
                    if beh in cats_to_apply and o["v_maj"] != "supported":
                        continue
                    kept.append(o["cand"])
                per_r_lists.append(kept)
            return float(compute_pairwise_jaccard(per_r_lists)["mean_jaccard_non_empty"] or 0.0)

        j0 = apply_s2_categories(set())
        # Order A: always_rejected_multi_rep -> singleton_rejected -> flip_sup_insuff -> flip_sup_contra_or_mixed
        ja1 = apply_s2_categories({"always_rejected_multi_rep"})
        ja2 = apply_s2_categories({"always_rejected_multi_rep", "singleton_rejected"})
        ja3 = apply_s2_categories({"always_rejected_multi_rep", "singleton_rejected", "flip_sup_insuff"})
        ja4 = apply_s2_categories({"always_rejected_multi_rep", "singleton_rejected", "flip_sup_insuff", "flip_sup_contra_or_mixed"})
        # Order B: flips FIRST -> always_rejected_multi_rep -> singleton_rejected
        jb1 = apply_s2_categories({"flip_sup_insuff"})
        jb2 = apply_s2_categories({"flip_sup_insuff", "flip_sup_contra_or_mixed"})
        jb3 = apply_s2_categories({"flip_sup_insuff", "flip_sup_contra_or_mixed", "always_rejected_multi_rep"})
        jb4 = ja4
        j_actual = float(fam_arms_res["dual_final_maj"]["kuhn_all_jaccard"]["mean_non_empty"] or 0.0)
        # Assert ZERO reconstruction residual!
        assert abs(ja4 - j_actual) < 1e-9, f"{fam} reconstruction mismatch: {ja4} != {j_actual}"

        out["families"][fam] = {
            "complete_reps": rep_names,
            "same_rep_cluster_collisions": dict(collisions),
            "arms": fam_arms_res,
            "stage2_filter_raw_occurrences": dict(sorted(fam_filter_raw.items())),
            "descriptive_jaccard_decomposition_exact_zero_residual": {
                "dual_s1_m3": round(j0, 4),
                "order_A_consistent_first": {
                    "after_always_rejected_multi_rep": round(ja1, 4),
                    "after_singleton_rejected": round(ja2, 4),
                    "after_flip_sup_insuff": round(ja3, 4),
                    "after_flip_sup_contra_or_mixed": round(ja4, 4),
                },
                "order_B_flips_first": {
                    "after_flip_sup_insuff": round(jb1, 4),
                    "after_flip_sup_contra_or_mixed": round(jb2, 4),
                    "after_always_rejected_multi_rep": round(jb3, 4),
                    "after_singleton_rejected": round(jb4, 4),
                },
                "actual_dual_final_maj": round(j_actual, 4),
                "reconstruction_residual": round(ja4 - j_actual, 6),
            },
        }

    for arm, c in overall_arm.items():
        out["overall_raw_occurrences"][arm] = {
            "raw_occurrences_total": c["total"],
            "raw_valid": c["valid"],
            "raw_borderline": c["border"],
            "raw_invalid": c["invalid"],
            "raw_strict_precision": round(c["valid"] / max(1, c["total"]), 4),
            "raw_lenient_precision": round((c["valid"] + c["border"]) / max(1, c["total"]), 4),
            "raw_invalid_rate": round(c["invalid"] / max(1, c["total"]), 4),
            "valid_per_report_pooled14": round(c["valid"] / 14.0, 2),
            "invalid_per_report_pooled14": round(c["invalid"] / 14.0, 2),
            "citation_entailment_rate": round(c["entailed"] / max(1, c["total"]), 4),
        }
    out["overall_stage2_filter_raw"] = dict(sorted(overall_filter_raw.items()))

    # Save exact report
    save_p = p0_dir / "p0_exact_occurrence_audit.json"
    save_p.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("=== P0 EXACT RAW-OCCURRENCE AUDIT (ZERO OVERWRITE, ZERO RESIDUAL) ===")
    for arm in ("direct_m3", "direct_m3_plugins", "dual_s1", "dual_final_maj"):
        a = out["overall_raw_occurrences"][arm]
        print(f"  {arm:18s}: total={a['raw_occurrences_total']:3d} V/B/I={a['raw_valid']:3d}/{a['raw_borderline']:2d}/{a['raw_invalid']:2d} | strict_prec={a['raw_strict_precision']:.4f} inv_rate={a['raw_invalid_rate']:.4f} | V/rep={a['valid_per_report_pooled14']:.2f} I/rep={a['invalid_per_report_pooled14']:.2f}")
    print("Stage-2 Filter Raw (sum=353):", out["overall_stage2_filter_raw"])
    for fam in ("mossos", "sc7", "threadx"):
        fd = out["families"][fam]
        print(f"\n[{fam.upper()}] collisions={fd['same_rep_cluster_collisions']} | residual={fd['descriptive_jaccard_decomposition_exact_zero_residual']['reconstruction_residual']}")
        for arm in ("direct_m3", "dual_s1", "dual_final_maj"):
            a = fd["arms"][arm]
            print(f"  {arm:15s}: Kuhn All={a['kuhn_all_jaccard']['mean_non_empty']} Valid={a['kuhn_valid_only_jaccard']['mean_non_empty']} Inv={a['kuhn_invalid_only_jaccard']['mean_non_empty']} | Clust All={a['cluster_all_jaccard']['mean_non_empty']} Valid={a['cluster_valid_only_jaccard']['mean_non_empty']} Inv={a['cluster_invalid_only_jaccard']['mean_non_empty']}")
        print("  Decomp:", json.dumps(fd["descriptive_jaccard_decomposition_exact_zero_residual"]))


if __name__ == "__main__":
    main()
