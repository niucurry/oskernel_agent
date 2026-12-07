"""P0 Zero-Cost Full-Output Blind Evaluation Pack & Jaccard-Drop Counterfactual Attribution.

Generates:
  1. Packet A (blind_packet_a.json / .csv / .html):
     All unique mechanisms across Exp 4 complete blocks (emitted by Direct-M3,
     emitted by Dual-SC Symmetric, OR rejected/routed by Dual Stage-2), anonymized
     with randomized opaque IDs (`audit-001..N`) and source-code excerpts, with arm,
     vote counts, and Stage-2 verdicts strictly hidden (stored separately in
     `blind_answer_key_PRIVATE.json`).
  2. Packet B (jaccard_drop_attribution.json):
     Exact counterfactual decomposition of `Dual Stage-1 -> Dual-SC Final` Jaccard
     change into:
       - deterministic filtering (always_contradicted / always_insufficient)
       - cross-run `supported <-> insufficient` flips
       - cross-run `supported <-> contradicted` flips
       - singleton S1 noise
     Plus exact offline Adaptive-K2 savings across all 14 complete blocks and
     borderline canonical-matcher audit pairs.
  3. `score` subcommand:
     Unblinds an independent label file (`audit_id -> {factual, validity, m1_baseline,
     citation_entailment, notes}`) against `blind_answer_key_PRIVATE.json` and computes
     full-output unique precision, report-weighted precision, error-per-report, M1
     baseline-inflation rate, Stage-2 filter TP/FN breakdown, and Valid-Only Jaccard.
"""
from __future__ import annotations

import argparse
import collections
import csv
import html
import itertools
import json
import random
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
AGENT_DIR = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = AGENT_DIR.parent
RESULTS_ROOT = WORKSPACE_ROOT / "benchmarks/results/s1-m1-stability-20261129"
sys.path.insert(0, str(AGENT_DIR / "src"))
sys.path.insert(0, str(SCRIPT_DIR))

from oskernel_agent.audit.metrics import (
    compute_pairwise_jaccard,
    items_match_canonically,
    parse_span,
)
from oskernel_agent.audit.schema import canonical_merge_candidates
import catalog


def _read_snippet(repo_root: Path, location: str, pad: int = 8, max_lines: int = 70) -> dict[str, Any]:
    path_s, start, end = parse_span(location)
    if not path_s:
        return {"file": "", "start_line": 0, "end_line": 0, "snippet": "", "exists": False}
    fpath = repo_root / path_s
    if not fpath.exists():
        return {"file": path_s, "start_line": start, "end_line": end, "snippet": "<FILE NOT FOUND>", "exists": False}
    lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
    total = len(lines)
    s0 = max(1, (start or 1) - pad)
    e0 = min(total, (end or start or 1) + pad)
    if e0 - s0 + 1 > max_lines:
        e0 = s0 + max_lines - 1
    body = "\n".join(f"{ln:4d} | {lines[ln - 1]}" for ln in range(s0, e0 + 1))
    return {
        "file": path_s,
        "start_line": start,
        "end_line": end,
        "total_file_lines": total,
        "excerpt_range": f"{s0}-{e0}",
        "span_in_bounds": (1 <= start <= total and 1 <= end <= total) if start and end else False,
        "snippet": body,
        "exists": True,
    }


def _collect_exp4_complete_blocks(exp4_root: Path) -> dict[str, list[Path]]:
    out: dict[str, list[Path]] = {}
    for fam in ("mossos", "sc7", "threadx"):
        reps: list[Path] = []
        for rep in sorted((exp4_root / fam).glob("rep*")):
            meta_p = rep / "block_meta.json"
            if meta_p.exists() and json.loads(meta_p.read_text(encoding="utf-8")).get("block_complete"):
                reps.append(rep)
        out[fam] = reps
    return out


def _build_clusters_for_family(fam: str, reps: list[Path]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    clusters: list[dict[str, Any]] = []
    # Also retain per-rep raw lists for exact counterfactual Jaccard computation
    rep_dual_s1: dict[str, list[dict[str, Any]]] = {}
    rep_dual_final_maj: dict[str, list[dict[str, Any]]] = {}
    rep_dual_final_k1: dict[str, list[dict[str, Any]]] = {}
    rep_dual_final_strict: dict[str, list[dict[str, Any]]] = {}
    rep_direct_m3: dict[str, list[dict[str, Any]]] = {}
    rep_direct_m3_plugins: dict[str, list[dict[str, Any]]] = {}

    adaptive_k2_stats = {
        "total_symmetric_items": 0,
        "scheduled_k3_votes": 0,
        "early_stop_k2_items": 0,
        "saved_votes": 0,
        "majority_equivalent_items": 0,
        "demoted_for_ungrounded_votes": 0,
    }

    def match_or_create(cand: dict[str, Any]) -> int:
        best_idx = -1
        best_score = -1.0
        for idx, cl in enumerate(clusters):
            ok, sc = items_match_canonically(cand, cl["repr"])
            if ok and sc > best_score:
                best_score = sc
                best_idx = idx
        if best_idx >= 0:
            return best_idx
        clusters.append({
            "family": fam,
            "repr": cand,
            "direct_m3": {},        # rep -> cand
            "direct_m3_plugins": {},# rep -> cand
            "dual_s1_sym": {},      # rep -> cand
            "dual_s2_maj": {},      # rep -> verdict
            "dual_s2_k1": {},       # rep -> verdict
            "dual_s2_strict": {},   # rep -> verdict
            "dual_s2_votes": {},    # rep -> vote_counts
            "dual_s2_reasons": {},  # rep -> reason
            "dual_s2_verified_spans": {}, # rep -> verified_spans
            "all_mentions": [],     # list of {source_arm, rep, location, title, description, capability, baseline_exceeded}
        })
        return len(clusters) - 1

    for rep in reps:
        rname = rep.name
        s2_data = json.loads((rep / "dual_stage2_isolated" / "stage2_result.json").read_text(encoding="utf-8"))
        s2_items = s2_data.get("items", [])

        s1_sym_list: list[dict[str, Any]] = []
        s2_maj_sup: list[dict[str, Any]] = []
        s2_k1_sup: list[dict[str, Any]] = []
        s2_strict_sup: list[dict[str, Any]] = []
        plugin_cands: list[dict[str, Any]] = []

        for it in s2_items:
            c = it["candidate"]
            src = c.get("source_kind", "")
            hits = int(c.get("stage1_pass_hits", 0) or 0)
            if src != "llm_stage1":
                plugin_cands.append(c)
            if src != "llm_stage1" or hits >= 2:
                adaptive_k2_stats["total_symmetric_items"] += 1
                votes = it.get("votes", [])
                sched_k = int(it.get("scheduled_k", 3) or 3)
                adaptive_k2_stats["scheduled_k3_votes"] += sched_k
                for vt in votes:
                    if vt.get("demoted_for_ungrounded_spans"):
                        adaptive_k2_stats["demoted_for_ungrounded_votes"] += 1
                v_maj = it["policy_aggregations"]["majority"]["effective_verdict"]
                v_k1 = it["policy_aggregations"]["k1_first"]["effective_verdict"]
                v_strict = it["policy_aggregations"]["strict_consensus"]["effective_verdict"]
                if len(votes) >= 2:
                    v1 = votes[0].get("effective_verdict") or votes[0].get("verdict")
                    v2 = votes[1].get("effective_verdict") or votes[1].get("verdict")
                    if v1 == v2:
                        adaptive_k2_stats["early_stop_k2_items"] += 1
                        adaptive_k2_stats["saved_votes"] += max(0, sched_k - 2)
                        k2_verdict = v1
                    else:
                        k2_verdict = v_maj
                    if k2_verdict == v_maj:
                        adaptive_k2_stats["majority_equivalent_items"] += 1

                cid = match_or_create(c)
                c_tagged = dict(c)
                c_tagged["_cluster_id"] = cid
                s1_sym_list.append(c_tagged)
                cl = clusters[cid]
                cl["dual_s1_sym"][rname] = c
                cl["dual_s2_maj"][rname] = v_maj
                cl["dual_s2_k1"][rname] = v_k1
                cl["dual_s2_strict"][rname] = v_strict
                cl["dual_s2_votes"][rname] = it.get("vote_counts", {})
                cl["dual_s2_reasons"][rname] = it.get("reason", "")
                cl["dual_s2_verified_spans"][rname] = it.get("verified_spans", [])
                cl["all_mentions"].append({
                    "arm": "dual_sym",
                    "rep": rname,
                    "verdict": v_maj,
                    "location": c.get("location", ""),
                    "subtype": c.get("subtype", ""),
                    "title": c.get("title", ""),
                    "description": c.get("description", ""),
                    "capability": c.get("capability", ""),
                    "baseline_exceeded": c.get("baseline_exceeded", ""),
                    "stage1_evidence_spans": c.get("stage1_evidence_spans", []),
                })
                if v_maj == "supported":
                    s2_maj_sup.append(c_tagged)
                if v_k1 == "supported":
                    s2_k1_sup.append(c_tagged)
                if v_strict == "supported":
                    s2_strict_sup.append(c_tagged)

        dm_raw = json.loads((rep / "direct_m3" / "stage1_result.json").read_text(encoding="utf-8"))
        dm_merged = canonical_merge_candidates(dm_raw.get("candidates", []), total_stage1_passes=3)
        dm_cons = [c for c in dm_merged if int(c.get("stage1_pass_hits", 0) or 0) >= 2]
        dm_tagged_list: list[dict[str, Any]] = []
        for c in dm_cons:
            cid = match_or_create(c)
            c_tagged = dict(c)
            c_tagged["_cluster_id"] = cid
            dm_tagged_list.append(c_tagged)
            cl = clusters[cid]
            cl["direct_m3"][rname] = c
            cl["direct_m3_plugins"][rname] = c
            cl["all_mentions"].append({
                "arm": "direct_m3",
                "rep": rname,
                "verdict": "emitted",
                "location": c.get("location", ""),
                "subtype": c.get("subtype", ""),
                "title": c.get("title", ""),
                "description": c.get("description", ""),
                "capability": c.get("capability", ""),
                "baseline_exceeded": c.get("baseline_exceeded", ""),
                "stage1_evidence_spans": c.get("stage1_evidence_spans", []),
            })

        # Direct-M3 + Plugins (matching run_phase2_experiments.py logic: merge static plugins into direct_m3)
        dm_plus_list = list(dm_tagged_list)
        for pc in plugin_cands:
            if not any(items_match_canonically(pc, x)[0] for x in dm_plus_list):
                cid = match_or_create(pc)
                pc_t = dict(pc)
                pc_t["_cluster_id"] = cid
                dm_plus_list.append(pc_t)
                clusters[cid]["direct_m3_plugins"][rname] = pc

        rep_dual_s1[rname] = s1_sym_list
        rep_dual_final_maj[rname] = s2_maj_sup
        rep_dual_final_k1[rname] = s2_k1_sup
        rep_dual_final_strict[rname] = s2_strict_sup
        rep_direct_m3[rname] = dm_tagged_list
        rep_direct_m3_plugins[rname] = dm_plus_list

    # Classify every cluster's Stage-1 -> Stage-2 transition behavior
    cl_behavior: dict[int, str] = {}
    for idx, cl in enumerate(clusters):
        s1_n = len(cl["dual_s1_sym"])
        vs = list(cl["dual_s2_maj"].values())
        vset = set(vs)
        if s1_n == 0:
            cl_behavior[idx] = "direct_only"
        elif s1_n == 1:
            cl_behavior[idx] = f"singleton_s1_{vs[0]}"
        elif vset == {"supported"}:
            cl_behavior[idx] = "always_supported"
        elif vset == {"contradicted"}:
            cl_behavior[idx] = "always_contradicted"
        elif vset == {"insufficient"}:
            cl_behavior[idx] = "always_insufficient"
        elif "supported" in vset and "insufficient" in vset and "contradicted" not in vset:
            cl_behavior[idx] = "flip_sup_insuff"
        elif "supported" in vset and "contradicted" in vset:
            cl_behavior[idx] = "flip_sup_contra"
        else:
            cl_behavior[idx] = "flip_contra_insuff"
        cl["stage1_to_stage2_behavior"] = cl_behavior[idx]

    # Exact counterfactual Jaccard decomposition on Dual Stage-1 -> Dual-SC Final
    rep_names = [r.name for r in reps]

    def avg_jacc(per_rep_lists: dict[str, list[dict[str, Any]]]) -> float:
        ordered = [per_rep_lists[rn] for rn in rep_names]
        res = compute_pairwise_jaccard(ordered)
        return round(float(res["mean_jaccard_non_empty"] or 0.0), 4)

    # Step 0: Dual Stage-1 Sym M=3
    j_s1 = avg_jacc(rep_dual_s1)

    # Step 1: Remove ONLY always_contradicted & always_insufficient & flip_contra_insuff (100% never-supported)
    def filter_reps(drop_behaviors: set[str], apply_actual_s2_for: set[str]) -> dict[str, list[dict[str, Any]]]:
        out_r: dict[str, list[dict[str, Any]]] = {}
        for rn in rep_names:
            kept: list[dict[str, Any]] = []
            for item in rep_dual_s1[rn]:
                cid = item["_cluster_id"]
                beh = cl_behavior[cid]
                if beh in drop_behaviors:
                    continue
                if beh in apply_actual_s2_for:
                    if clusters[cid]["dual_s2_maj"].get(rn) != "supported":
                        continue
                kept.append(item)
            out_r[rn] = kept
        return out_r

    always_rejected = {"always_contradicted", "always_insufficient", "flip_contra_insuff", "singleton_s1_contradicted", "singleton_s1_insufficient"}
    j_after_det_filter = avg_jacc(filter_reps(always_rejected, set()))
    j_after_sup_insuff_flips = avg_jacc(filter_reps(always_rejected, {"flip_sup_insuff"}))
    j_after_all_flips = avg_jacc(filter_reps(always_rejected, {"flip_sup_insuff", "flip_sup_contra"}))
    j_actual_final = avg_jacc(rep_dual_final_maj)
    j_direct = avg_jacc(rep_direct_m3)

    # Audit borderline canonical-matcher pairs (same file, same class, NOT matched)
    borderline_unmatched: list[dict[str, Any]] = []
    for i in range(len(clusters)):
        for j in range(i + 1, len(clusters)):
            ci, cj = clusters[i]["repr"], clusters[j]["repr"]
            if ci.get("taxonomy_class") != cj.get("taxonomy_class"):
                continue
            fi, si, ei = parse_span(ci.get("location", ""))
            fj, sj, ej = parse_span(cj.get("location", ""))
            if fi == fj and fi:
                ok, sc = items_match_canonically(ci, cj)
                if not ok and abs(si - sj) <= 35:
                    borderline_unmatched.append({
                        "file": fi,
                        "class": ci.get("taxonomy_class"),
                        "span_a": f"{si}-{ei}",
                        "title_a": ci.get("title", ""),
                        "span_b": f"{sj}-{ej}",
                        "title_b": cj.get("title", ""),
                        "match_score": round(sc, 3),
                    })

    summary = {
        "family": fam,
        "complete_reps": rep_names,
        "n_unique_clusters": len(clusters),
        "behavior_counts": dict(collections.Counter(cl_behavior.values())),
        "jaccard_decomposition": {
            "direct_m3_jaccard": j_direct,
            "dual_stage1_m3_jaccard": j_s1,
            "cf1_after_consistent_reject_removal": j_after_det_filter,
            "delta_cf1_consistent_reject_pp": round((j_after_det_filter - j_s1) * 100, 2),
            "cf2_after_sup_vs_insuff_flips": j_after_sup_insuff_flips,
            "delta_cf2_sup_insuff_flips_pp": round((j_after_sup_insuff_flips - j_after_det_filter) * 100, 2),
            "cf3_after_sup_vs_contra_flips": j_after_all_flips,
            "delta_cf3_sup_contra_flips_pp": round((j_after_all_flips - j_after_sup_insuff_flips) * 100, 2),
            "actual_dual_final_majority_jaccard": j_actual_final,
            "total_stage1_to_stage2_delta_pp": round((j_actual_final - j_s1) * 100, 2),
        },
        "adaptive_k2_offline_audit": adaptive_k2_stats,
        "borderline_unmatched_same_file_pairs": borderline_unmatched[:20],
        "_per_rep_cache": {
            "rep_names": rep_names,
            "direct_m3": rep_direct_m3,
            "direct_m3_plugins": rep_direct_m3_plugins,
            "dual_s1": rep_dual_s1,
            "dual_final_maj": rep_dual_final_maj,
            "dual_final_k1": rep_dual_final_k1,
            "dual_final_strict": rep_dual_final_strict,
        },
    }
    return clusters, summary


def cmd_generate(args: argparse.Namespace) -> None:
    exp4_root = Path(args.exp4_dir)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    complete_map = _collect_exp4_complete_blocks(exp4_root)
    all_clusters: list[dict[str, Any]] = []
    family_summaries: dict[str, Any] = {}
    per_family_rep_maps: dict[str, Any] = {}

    for fam in ("mossos", "sc7", "threadx"):
        clusters, fsum = _build_clusters_for_family(fam, complete_map[fam])
        # Assign local cluster indices and keep per-rep cluster-id lists for scoring
        per_family_rep_maps[fam] = {
            "rep_names": fsum["_per_rep_cache"]["rep_names"],
            "arm_rep_cluster_ids": {
                arm: {
                    rn: [it["_cluster_id"] for it in items]
                    for rn, items in fsum["_per_rep_cache"][arm].items()
                }
                for arm in ("direct_m3", "direct_m3_plugins", "dual_s1", "dual_final_maj", "dual_final_k1", "dual_final_strict")
            },
        }
        del fsum["_per_rep_cache"]
        family_summaries[fam] = fsum
        for local_idx, cl in enumerate(clusters):
            cl["_local_cluster_id"] = local_idx
            all_clusters.append(cl)

    # Randomize opaque IDs deterministically (seed 20261129) so arm/family order cannot leak
    rng = random.Random(20261129)
    order = list(range(len(all_clusters)))
    rng.shuffle(order)

    blind_items: list[dict[str, Any]] = []
    private_key: dict[str, Any] = {
        "seed": 20261129,
        "total_unique_clusters": len(all_clusters),
        "families": per_family_rep_maps,
        "audit_id_to_record": {},
    }

    for seq, orig_idx in enumerate(order, start=1):
        audit_id = f"audit-{seq:03d}"
        cl = all_clusters[orig_idx]
        fam = cl["family"]
        rep_cand = cl["repr"]
        repo_root = catalog.REPOS[fam]
        # Pick representative verbatim statements (deduped by title, up to 3 variants, stripped of arm/rep/verdict)
        seen_titles: set[str] = set()
        variants: list[dict[str, Any]] = []
        for m in cl["all_mentions"]:
            t = (m.get("title") or "").strip()
            if t and t not in seen_titles:
                seen_titles.add(t)
                variants.append({
                    "location": m.get("location", ""),
                    "subtype": m.get("subtype", ""),
                    "title": t,
                    "description": m.get("description", ""),
                    "capability": m.get("capability", ""),
                    "baseline_exceeded": m.get("baseline_exceeded", ""),
                })
            if len(variants) >= 3:
                break

        snippet_info = _read_snippet(repo_root, rep_cand.get("location", ""))
        blind_item = {
            "audit_id": audit_id,
            "family": fam,
            "repo_path": str(repo_root),
            "language": catalog.FAMILY_META[fam]["language"],
            "track": catalog.FAMILY_META[fam]["track"],
            "taxonomy_class": rep_cand.get("taxonomy_class", ""),
            "subtype": rep_cand.get("subtype", ""),
            "primary_location": rep_cand.get("location", ""),
            "title": rep_cand.get("title", ""),
            "description": rep_cand.get("description", ""),
            "capability": rep_cand.get("capability", ""),
            "baseline_exceeded": rep_cand.get("baseline_exceeded", ""),
            "alternate_phrasings": variants[1:],
            "source_excerpt": snippet_info,
        }
        blind_items.append(blind_item)

        private_key["audit_id_to_record"][audit_id] = {
            "family": fam,
            "local_cluster_id": cl["_local_cluster_id"],
            "taxonomy_class": rep_cand.get("taxonomy_class", ""),
            "subtype": rep_cand.get("subtype", ""),
            "primary_location": rep_cand.get("location", ""),
            "title": rep_cand.get("title", ""),
            "direct_m3_reps": sorted(cl["direct_m3"].keys()),
            "direct_m3_plugins_reps": sorted(cl["direct_m3_plugins"].keys()),
            "dual_s1_sym_reps": sorted(cl["dual_s1_sym"].keys()),
            "dual_s2_maj_verdicts": cl["dual_s2_maj"],
            "dual_s2_k1_verdicts": cl["dual_s2_k1"],
            "dual_s2_strict_verdicts": cl["dual_s2_strict"],
            "dual_s2_votes": cl["dual_s2_votes"],
            "stage1_to_stage2_behavior": cl["stage1_to_stage2_behavior"],
            "span_in_bounds": snippet_info["span_in_bounds"],
        }

    # Aggregate Adaptive-K2 totals
    ak2_total = collections.Counter()
    for fsum in family_summaries.values():
        for k, v in fsum["adaptive_k2_offline_audit"].items():
            ak2_total[k] += v

    packet_b = {
        "generated_from": str(exp4_root),
        "total_unique_clusters": len(all_clusters),
        "adaptive_k2_overall": dict(ak2_total),
        "adaptive_k2_vote_savings_pct": round(
            100.0 * ak2_total["saved_votes"] / max(1, ak2_total["scheduled_k3_votes"]), 2
        ),
        "families": family_summaries,
    }

    (out_dir / "blind_packet_a.json").write_text(
        json.dumps({"rubric": {
            "factual_code_accuracy": "accurate | partially_accurate | inaccurate",
            "criteria_validity": "valid | borderline | invalid_fp_or_inflation",
            "m1_baseline_proper": "proper | strawman_or_tier0 | na",
            "citation_entailment": "entailed | partial_missing_context | not_entailed",
        }, "items": blind_items}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (out_dir / "blind_answer_key_PRIVATE.json").write_text(
        json.dumps(private_key, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (out_dir / "jaccard_drop_attribution.json").write_text(
        json.dumps(packet_b, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # Human blind-review CSV template
    csv_path = out_dir / "blind_packet_a_human.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow([
            "audit_id", "family", "track", "taxonomy_class", "subtype",
            "primary_location", "title", "description", "capability", "baseline_exceeded",
            "factual_code_accuracy", "criteria_validity", "m1_baseline_proper",
            "citation_entailment", "reviewer_minutes", "reviewer_notes",
        ])
        for it in blind_items:
            w.writerow([
                it["audit_id"], it["family"], it["track"], it["taxonomy_class"], it["subtype"],
                it["primary_location"], it["title"], it["description"],
                it["capability"], it["baseline_exceeded"],
                "", "", "", "", "", "",
            ])

    # Human blind-review HTML packet
    cards: list[str] = []
    for it in blind_items:
        cards.append(
            f"<section class='card'><h3>{html.escape(it['audit_id'])} "
            f"<span class='tag'>{html.escape(it['taxonomy_class'])}/{html.escape(it['subtype'])}</span> "
            f"<span class='fam'>{html.escape(it['family'])}</span></h3>"
            f"<p><b>Location:</b> <code>{html.escape(it['primary_location'])}</code></p>"
            f"<p><b>Title:</b> {html.escape(it['title'])}</p>"
            f"<p><b>Description:</b> {html.escape(it['description'])}</p>"
            + (f"<p><b>Capability / Baseline Exceeded:</b> {html.escape(it['capability'])} | {html.escape(it['baseline_exceeded'])}</p>" if it["taxonomy_class"] == "M1" else "")
            + f"<pre>{html.escape(it['source_excerpt']['snippet'])}</pre></section>"
        )
    html_doc = (
        "<!doctype html><meta charset='utf-8'><title>Exp 4 Blind Evaluation Packet</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:1100px;margin:20px auto;background:#f8fafc;color:#0f172a}"
        ".card{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:16px;margin:14px 0}"
        ".tag{background:#e2e8f0;padding:2px 8px;border-radius:4px;font-size:0.85em}"
        ".fam{background:#dbeafe;padding:2px 8px;border-radius:4px;font-size:0.85em}"
        "pre{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow-x:auto;font-size:12px}</style>"
        f"<h1>Exp 4 Full-Output Blind Evaluation Packet ({len(blind_items)} Unique Mechanisms)</h1>"
        "<p>Method names, pass counts, vote counts, and Stage-2 verdicts are strictly hidden. "
        "Please fill corresponding rows in <code>blind_packet_a_human.csv</code>.</p>"
        + "\n".join(cards)
    )
    (out_dir / "blind_packet_a_human.html").write_text(html_doc, encoding="utf-8")

    print(json.dumps({
        "out_dir": str(out_dir),
        "total_unique_clusters": len(all_clusters),
        "adaptive_k2_overall": dict(ak2_total),
        "adaptive_k2_vote_savings_pct": packet_b["adaptive_k2_vote_savings_pct"],
        "jaccard_decompositions": {fam: family_summaries[fam]["jaccard_decomposition"] for fam in ("mossos", "sc7", "threadx")},
        "behavior_counts": {fam: family_summaries[fam]["behavior_counts"] for fam in ("mossos", "sc7", "threadx")},
    }, ensure_ascii=False, indent=2))


def cmd_score(args: argparse.Namespace) -> None:
    out_dir = Path(args.out_dir)
    key = json.loads((out_dir / "blind_answer_key_PRIVATE.json").read_text(encoding="utf-8"))
    labels_raw = json.loads(Path(args.labels).read_text(encoding="utf-8"))
    labels: dict[str, dict[str, Any]] = labels_raw.get("labels", labels_raw)

    # Map (family, local_cluster_id) -> (audit_id, label_dict, key_rec)
    fam_cluster_info: dict[tuple[str, int], dict[str, Any]] = {}
    missing_labels = 0
    for aid, rec in key["audit_id_to_record"].items():
        lb = labels.get(aid)
        if lb is None:
            missing_labels += 1
            continue
        fam_cluster_info[(rec["family"], rec["local_cluster_id"])] = {
            "audit_id": aid,
            "rec": rec,
            "label": lb,
        }

    def is_valid(lb: dict[str, Any]) -> bool:
        return lb.get("criteria_validity") == "valid" and lb.get("factual_code_accuracy") == "accurate"

    def is_invalid(lb: dict[str, Any]) -> bool:
        return lb.get("criteria_validity") == "invalid_fp_or_inflation" or lb.get("factual_code_accuracy") == "inaccurate"

    def is_borderline(lb: dict[str, Any]) -> bool:
        return not is_valid(lb) and not is_invalid(lb)

    arms = ("direct_m3", "direct_m3_plugins", "dual_s1", "dual_final_maj", "dual_final_k1", "dual_final_strict")
    report: dict[str, Any] = {
        "labels_source": str(args.labels),
        "labeled_count": len(fam_cluster_info),
        "missing_labels": missing_labels,
        "families": {},
        "overall": {},
    }

    overall_arm = {a: collections.Counter() for a in arms}
    overall_filter = collections.Counter()

    for fam in ("mossos", "sc7", "threadx"):
        fmeta = key["families"][fam]
        rep_names = fmeta["rep_names"]
        n_reps = len(rep_names)
        arm_rep_cids = fmeta["arm_rep_cluster_ids"]
        fam_res: dict[str, Any] = {"n_complete_reps": n_reps, "arms": {}, "stage2_filter_audit": {}}

        for arm in arms:
            rep_map = arm_rep_cids[arm]
            uniq_cids: set[int] = set()
            rw_total = 0
            rw_valid = 0
            rw_invalid = 0
            rw_border = 0
            rw_entailed = 0
            rw_m1_total = 0
            rw_m1_inflation = 0

            # Also compute Valid-Only Jaccard (on cluster IDs across reps)
            valid_sets: list[set[int]] = []
            invalid_sets: list[set[int]] = []
            all_sets: list[set[int]] = []

            for rn in rep_names:
                cids = set(rep_map.get(rn, []))
                all_sets.append(cids)
                vset: set[int] = set()
                iset: set[int] = set()
                for cid in cids:
                    uniq_cids.add(cid)
                    info = fam_cluster_info[(fam, cid)]
                    lb = info["label"]
                    rec = info["rec"]
                    rw_total += 1
                    if is_valid(lb):
                        rw_valid += 1
                        vset.add(cid)
                    elif is_invalid(lb):
                        rw_invalid += 1
                        iset.add(cid)
                    else:
                        rw_border += 1
                    if lb.get("citation_entailment") == "entailed":
                        rw_entailed += 1
                    if rec["taxonomy_class"] == "M1":
                        rw_m1_total += 1
                        if lb.get("m1_baseline_proper") == "strawman_or_tier0":
                            rw_m1_inflation += 1
                valid_sets.append(vset)
                invalid_sets.append(iset)

            u_valid = sum(1 for cid in uniq_cids if is_valid(fam_cluster_info[(fam, cid)]["label"]))
            u_invalid = sum(1 for cid in uniq_cids if is_invalid(fam_cluster_info[(fam, cid)]["label"]))
            u_border = len(uniq_cids) - u_valid - u_invalid

            def set_jacc(sets: list[set[int]]) -> float | None:
                vals = []
                for a, b in itertools.combinations(sets, 2):
                    if not a and not b:
                        continue
                    vals.append(len(a & b) / len(a | b))
                return round(sum(vals) / len(vals), 4) if vals else None

            fam_res["arms"][arm] = {
                "unique_emitted": len(uniq_cids),
                "unique_valid": u_valid,
                "unique_borderline": u_border,
                "unique_invalid": u_invalid,
                "unique_strict_precision": round(u_valid / max(1, len(uniq_cids)), 4),
                "unique_lenient_precision": round((u_valid + u_border) / max(1, len(uniq_cids)), 4),
                "unique_invalid_rate": round(u_invalid / max(1, len(uniq_cids)), 4),
                "report_weighted_total": rw_total,
                "report_weighted_valid": rw_valid,
                "report_weighted_borderline": rw_border,
                "report_weighted_invalid": rw_invalid,
                "report_weighted_strict_precision": round(rw_valid / max(1, rw_total), 4),
                "report_weighted_lenient_precision": round((rw_valid + rw_border) / max(1, rw_total), 4),
                "report_weighted_invalid_rate": round(rw_invalid / max(1, rw_total), 4),
                "valid_per_report": round(rw_valid / n_reps, 2),
                "invalid_per_report": round(rw_invalid / n_reps, 2),
                "citation_entailment_rate": round(rw_entailed / max(1, rw_total), 4),
                "m1_emitted_runs": rw_m1_total,
                "m1_baseline_inflation_runs": rw_m1_inflation,
                "m1_baseline_inflation_rate": round(rw_m1_inflation / max(1, rw_m1_total), 4) if rw_m1_total else 0.0,
                "cluster_all_jaccard": set_jacc(all_sets),
                "cluster_valid_only_jaccard": set_jacc(valid_sets),
                "cluster_invalid_only_jaccard": set_jacc(invalid_sets),
            }

            overall_arm[arm]["rw_total"] += rw_total
            overall_arm[arm]["rw_valid"] += rw_valid
            overall_arm[arm]["rw_border"] += rw_border
            overall_arm[arm]["rw_invalid"] += rw_invalid
            overall_arm[arm]["rw_entailed"] += rw_entailed
            overall_arm[arm]["rw_m1_total"] += rw_m1_total
            overall_arm[arm]["rw_m1_inflation"] += rw_m1_inflation
            overall_arm[arm]["u_total"] += len(uniq_cids)
            overall_arm[arm]["u_valid"] += u_valid
            overall_arm[arm]["u_border"] += u_border
            overall_arm[arm]["u_invalid"] += u_invalid

        # Stage-2 Filter Audit (across all Dual-Sym candidate-runs)
        filt = collections.Counter()
        for (f, cid), info in fam_cluster_info.items():
            if f != fam:
                continue
            lb = info["label"]
            rec = info["rec"]
            truth = "valid" if is_valid(lb) else ("invalid" if is_invalid(lb) else "borderline")
            for rn, v in rec["dual_s2_maj_verdicts"].items():
                filt[f"s2_{v}__truth_{truth}"] += 1
                overall_filter[f"s2_{v}__truth_{truth}"] += 1
        fam_res["stage2_filter_audit"] = dict(sorted(filt.items()))
        report["families"][fam] = fam_res

    for arm in arms:
        c = overall_arm[arm]
        report["overall"][arm] = {
            "unique_emitted": c["u_total"],
            "unique_valid": c["u_valid"],
            "unique_borderline": c["u_border"],
            "unique_invalid": c["u_invalid"],
            "unique_strict_precision": round(c["u_valid"] / max(1, c["u_total"]), 4),
            "unique_invalid_rate": round(c["u_invalid"] / max(1, c["u_total"]), 4),
            "report_weighted_total": c["rw_total"],
            "report_weighted_valid": c["rw_valid"],
            "report_weighted_borderline": c["rw_border"],
            "report_weighted_invalid": c["rw_invalid"],
            "report_weighted_strict_precision": round(c["rw_valid"] / max(1, c["rw_total"]), 4),
            "report_weighted_lenient_precision": round((c["rw_valid"] + c["rw_border"]) / max(1, c["rw_total"]), 4),
            "report_weighted_invalid_rate": round(c["rw_invalid"] / max(1, c["rw_total"]), 4),
            "citation_entailment_rate": round(c["rw_entailed"] / max(1, c["rw_total"]), 4),
            "m1_baseline_inflation_runs": c["rw_m1_inflation"],
            "m1_emitted_runs": c["rw_m1_total"],
            "m1_baseline_inflation_rate": round(c["rw_m1_inflation"] / max(1, c["rw_m1_total"]), 4),
        }
    report["overall_stage2_filter_audit"] = dict(sorted(overall_filter.items()))

    out_p = Path(args.save_report) if args.save_report else (out_dir / "p0_unblinded_score_report.json")
    out_p.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report["overall"], ensure_ascii=False, indent=2))
    print("\nOverall Stage-2 Filter Audit:", json.dumps(report["overall_stage2_filter_audit"], ensure_ascii=False, indent=2))


def main() -> None:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--exp4-dir", default=str(RESULTS_ROOT / "exp4_paired_live"))
    g.add_argument("--out-dir", default=str(RESULTS_ROOT / "p0_blind_audit"))

    s = sub.add_parser("score")
    s.add_argument("--out-dir", default=str(RESULTS_ROOT / "p0_blind_audit"))
    s.add_argument("--labels", required=True)
    s.add_argument("--save-report", default="")

    args = p.parse_args()
    if args.cmd == "generate":
        cmd_generate(args)
    else:
        cmd_score(args)


if __name__ == "__main__":
    main()
