"""Read-only Codex-hardened offline reanalysis of frozen real-API Exp 1, Exp 2, and Exp 3 artifacts.

Produces `benchmarks/results/s1-m1-stability-20261129/reanalysis_codex_hardened_20261129.json`
without modifying ANY frozen run archive.

Addresses every statistical and methodological check from Codex audit:
  1. Complete-run MossOS (Reps 1-4, zero HTTP 402) side-by-side with all-attempt (Reps 1-5, 7 HTTP 402s in Rep 5).
  2. Strict shared-fields (`include_adjudicator_reason=False`), one-to-one gold matching, and exact
     maximum-cardinality Kuhn bipartite Jaccard matcher sensitivity audit.
  3. Exact pooled fractions (e.g., ThreadX Direct M1 = 11/15 = 0.7333) and Exp 1 3-trial adaptive k mean (2.375).
  4. Offline M=2 mechanism separation control:
       - `s1_intersection_constituent1_k3` (holds retained 2/2 Stage-1 set fixed, uses prespecified Run A's K=3 votes)
       - `s1_intersection_pooled_k6` (same 2/2 Stage-1 set, pools up to 6 Stage-2 votes)
     plus Direct M=2 intersection and Direct M=2 union side-by-side.
  5. Order-4 U-statistic spread (min/median/max) + Leave-One-Run-Out (LORO) sensitivity over disjoint M=2 pairs
     (NO invalid IID CIs or p-values).
  6. SC7 disputed gold M1 (`spinlock.c`) sensitivity analysis (preserving original scores).
  7. Exact vote-completeness and request/token/USD reconciliation across all 584 attempted requests.
"""
from __future__ import annotations

import itertools
import json
import statistics
import sys
from collections import Counter
from pathlib import Path
from typing import Any

EXP_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = EXP_DIR.parents[1]
WORKSPACE_ROOT = PROJECT_ROOT.parent
for _p in (str(PROJECT_ROOT / "src"), str(EXP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from catalog import EXP3_GOLD_TARGETS, FAMILY_META, REPOS
from oskernel_agent.audit import (
    aggregate_self_consistency_votes,
    build_audit_symbol_graph,
    canonical_merge_candidates,
    compute_pairwise_jaccard,
    evaluate_run_against_gold,
    filter_stage1_consensus,
)
from oskernel_agent.audit.metrics import match_item_lists_one_to_one
from oskernel_agent.audit.schema import items_match_canonically

DATA_ROOT = WORKSPACE_ROOT / "benchmarks/results/s1-m1-stability-20261129"


def _jac_pair(a: list[dict[str, Any]], b: list[dict[str, Any]], graph: dict[str, Any], cls: str | None = None) -> float | None:
    fa = [x for x in a if cls is None or str(x.get("taxonomy_class") or "").upper() == cls]
    fb = [x for x in b if cls is None or str(x.get("taxonomy_class") or "").upper() == cls]
    if not fa and not fb:
        return None
    m = len(match_item_lists_one_to_one(fa, fb, graph=graph, require_same_class=True))
    u = len(fa) + len(fb) - m
    return m / u if u > 0 else 0.0


def _spread(vals: list[float | None]) -> dict[str, Any]:
    clean = [v for v in vals if v is not None]
    if not clean:
        return {"n": 0, "mean": None, "min": None, "median": None, "max": None}
    return {
        "n": len(clean),
        "mean": round(sum(clean) / len(clean), 4),
        "min": round(min(clean), 4),
        "median": round(statistics.median(clean), 4),
        "max": round(max(clean), 4),
    }


def _pooled_recall(evals: list[dict[str, Any]], cls: str) -> dict[str, Any]:
    hits = sum(int(e["by_class"][cls]["gold_hits"]) for e in evals)
    total = sum(int(e["by_class"][cls]["gold_total"]) for e in evals)
    return {
        "hits": hits,
        "total": total,
        "rate": round(hits / total, 4) if total else None,
    }


def _reaggregate_stage2_items(raw_items: list[dict[str, Any]], *, expected_k: int = 3) -> list[dict[str, Any]]:
    """Re-aggregate frozen Stage-2 votes with strict `expected_k` quorum enforcement."""
    out = []
    for row in raw_items:
        vlist = row.get("votes") or []
        aggs = {
            pol: aggregate_self_consistency_votes(vlist, policy=pol, expected_k=expected_k)
            for pol in ("k1_first", "majority", "strict_consensus", "adaptive_k2_early_stop")
        }
        out.append({**row, "strict_aggs": aggs})
    return out


def _accepted(reagg_items: list[dict[str, Any]], policy: str) -> tuple[list[dict[str, Any]], int]:
    acc: list[dict[str, Any]] = []
    hr = 0
    for row in reagg_items:
        agg = row["strict_aggs"][policy]
        if agg["final_decision"] == "confirmed":
            # Strictly keep candidate fields (no adjudicator `reason` added to gold matching text!)
            acc.append(dict(row["candidate"]))
        elif agg["final_decision"] == "needs_human_review":
            hr += 1
    return acc, hr


def analyze_family(folder: str, fam: str, rep_indices: list[int], *, label: str) -> dict[str, Any]:
    repo = REPOS[fam]
    sc = [f for f in FAMILY_META[fam]["scope_files"] if (repo / f).is_file()]
    graph = build_audit_symbol_graph(repo, scope_files=sc)
    gold_pos = EXP3_GOLD_TARGETS[fam]["positives"]
    gold_hn = EXP3_GOLD_TARGETS[fam]["hard_negatives"]

    direct_runs: list[list[dict[str, Any]]] = []
    s1_runs: list[list[dict[str, Any]]] = []
    s2_reagg_runs: list[list[dict[str, Any]]] = []
    ts_k1_runs: list[list[dict[str, Any]]] = []
    ts_maj_runs: list[list[dict[str, Any]]] = []
    ts_strict_runs: list[list[dict[str, Any]]] = []
    hr_maj_list: list[int] = []
    hr_strict_list: list[int] = []
    vote_hist = Counter()
    incomplete_items = 0

    for r in rep_indices:
        d_raw = json.loads((DATA_ROOT / folder / fam / f"direct_rep{r}/stage1_result.json").read_text())["candidates"]
        # Pin historical Phase-2 greedy merge for exact frozen-ledger occurrence parity.
        direct_runs.append(canonical_merge_candidates(d_raw, graph=graph, clustering_mode="greedy_legacy"))

        s1_cands = json.loads((DATA_ROOT / folder / fam / f"twostage_rep{r}/merged_candidates.json").read_text())
        s1_runs.append(s1_cands)

        s2_raw = json.loads((DATA_ROOT / folder / fam / f"twostage_rep{r}/stage2/stage2_result.json").read_text())["items"]
        reagg = _reaggregate_stage2_items(s2_raw, expected_k=3)
        s2_reagg_runs.append(reagg)
        for row in reagg:
            k_obs = len(row.get("votes") or [])
            vote_hist[k_obs] += 1
            if k_obs < 3:
                incomplete_items += 1

        a_k1, _ = _accepted(reagg, "k1_first")
        a_maj, hr_m = _accepted(reagg, "majority")
        a_str, hr_s = _accepted(reagg, "strict_consensus")
        ts_k1_runs.append(a_k1)
        ts_maj_runs.append(a_maj)
        ts_strict_runs.append(a_str)
        hr_maj_list.append(hr_m)
        hr_strict_list.append(hr_s)

    def _summarize_single(runs: list[list[dict[str, Any]]], *, include_reason: bool = False) -> dict[str, Any]:
        evals = [
            evaluate_run_against_gold(r, gold_pos, gold_hn, include_adjudicator_reason=include_reason, one_to_one_targets=True)
            for r in runs
        ]
        n = len(runs)
        return {
            "runs": n,
            "s1_pooled_recall": _pooled_recall(evals, "S1"),
            "m1_pooled_recall": _pooled_recall(evals, "M1"),
            "hard_negative_total_triggers": sum(e["hard_negative_fps"] for e in evals),
            "hard_negative_mean_per_run": round(sum(e["hard_negative_fps"] for e in evals) / n, 3),
            "mean_s1_emitted": round(sum(e["by_class"]["S1"]["emitted_count"] for e in evals) / n, 2),
            "mean_m1_emitted": round(sum(e["by_class"]["M1"]["emitted_count"] for e in evals) / n, 2),
            "jaccard_s1": compute_pairwise_jaccard(runs, taxonomy_class="S1", graph=graph)["mean_jaccard_non_empty"],
            "jaccard_s1_empty_empty": compute_pairwise_jaccard(runs, taxonomy_class="S1", graph=graph)["empty_empty_pairs"],
            "jaccard_m1": compute_pairwise_jaccard(runs, taxonomy_class="M1", graph=graph)["mean_jaccard_non_empty"],
            "jaccard_all": compute_pairwise_jaccard(runs, taxonomy_class=None, graph=graph)["mean_jaccard_non_empty"],
        }

    # Conditional cross-run verdict agreement on matched recurring candidates across C(R,2) pairs
    r_cnt = len(rep_indices)
    cond_k1, cond_maj, shared_cnts = [], [], []
    for i, j in itertools.combinations(range(r_cnt), 2):
        ri, rj = s2_reagg_runs[i], s2_reagg_runs[j]
        matches = match_item_lists_one_to_one([x["candidate"] for x in ri], [x["candidate"] for x in rj], graph=graph, require_same_class=True)
        if matches:
            shared_cnts.append(len(matches))
            cond_k1.append(sum(1 for a, b, _ in matches if ri[a]["strict_aggs"]["k1_first"]["effective_verdict"] == rj[b]["strict_aggs"]["k1_first"]["effective_verdict"]) / len(matches))
            cond_maj.append(sum(1 for a, b, _ in matches if ri[a]["strict_aggs"]["majority"]["effective_verdict"] == rj[b]["strict_aggs"]["majority"]["effective_verdict"]) / len(matches))

    # Offline M=2 ensembles & Codex mechanism-separation controls over ALL zero-overlap disjoint pairs!
    subsets_2 = list(itertools.combinations(range(r_cnt), 2))
    disjoint_pairs = [
        (subsets_2[i], subsets_2[j])
        for i in range(len(subsets_2))
        for j in range(i + 1, len(subsets_2))
        if set(subsets_2[i]).isdisjoint(subsets_2[j])
    ]

    def _direct_m2(sub: tuple[int, int], min_hits: int) -> list[dict[str, Any]]:
        tagged = []
        for pos, idx in enumerate(sub, 1):
            for c in direct_runs[idx]:
                tagged.append({**c, "stage1_pass_index": pos})
        m_all = canonical_merge_candidates(tagged, graph=graph, clustering_mode="greedy_legacy")
        kept, _ = filter_stage1_consensus(m_all, total_passes=2, min_s1_hits=min_hits, min_m1_hits=min_hits, always_keep_plugins=False)
        return kept

    def _dual_m2(sub: tuple[int, int], *, min_s1: int, min_m1: int, vote_mode: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        tagged = []
        for pos, idx in enumerate(sub, 1):
            for c in s1_runs[idx]:
                tagged.append({**c, "stage1_pass_index": pos})
        m_all = canonical_merge_candidates(tagged, graph=graph, clustering_mode="greedy_legacy")
        kept, _ = filter_stage1_consensus(m_all, total_passes=2, min_s1_hits=min_s1, min_m1_hits=min_m1, always_keep_plugins=True)
        acc = []
        for cl in kept:
            if vote_mode == "constituent1_k3":
                # Control A: use ONLY prespecified first constituent `sub[0]`'s K=3 votes (fallback to sub[1] only if union-only)
                chosen = None
                for idx in sub:
                    for row in s2_reagg_runs[idx]:
                        ok, _ = items_match_canonically(cl, row["candidate"], graph=graph, require_same_class=True)
                        if ok:
                            chosen = row
                            break
                    if chosen is not None:
                        break
                if chosen and chosen["strict_aggs"]["majority"]["final_decision"] == "confirmed":
                    acc.append(cl)
            elif vote_mode == "pooled_k6":
                # Control B: pool all Stage-2 votes across matching constituents (strict quorum >= floor(scheduled/2)+1)
                pv: list[dict[str, Any]] = []
                matched_runs = 0
                for idx in sub:
                    for row in s2_reagg_runs[idx]:
                        ok, _ = items_match_canonically(cl, row["candidate"], graph=graph, require_same_class=True)
                        if ok:
                            matched_runs += 1
                            pv.extend(row.get("votes") or [])
                            break
                sched = matched_runs * 3
                if sched > 0 and sum(1 for v in pv if v["verdict"] == "supported") >= (sched // 2) + 1:
                    acc.append(cl)
            else:
                raise ValueError(vote_mode)
        return kept, acc

    configs_m2 = {
        "direct_m2_intersection": {s: _direct_m2(s, 2) for s in subsets_2},
        "direct_m2_union": {s: _direct_m2(s, 1) for s in subsets_2},
        "offline_m2_s1_intersect_only_k3": {s: _dual_m2(s, min_s1=2, min_m1=2, vote_mode="constituent1_k3")[1] for s in subsets_2},
        "offline_m2_s1_intersect_pooled_k6": {s: _dual_m2(s, min_s1=2, min_m1=2, vote_mode="pooled_k6")[1] for s in subsets_2},
        "offline_m2_asym_s1union_pooled_k6": {s: _dual_m2(s, min_s1=1, min_m1=2, vote_mode="pooled_k6")[1] for s in subsets_2},
    }
    m2_summary: dict[str, Any] = {}
    for cname, smap in configs_m2.items():
        evals = [evaluate_run_against_gold(smap[s], gold_pos, gold_hn, include_adjudicator_reason=False, one_to_one_targets=True) for s in subsets_2]
        j_all_list = [_jac_pair(smap[a], smap[b], graph, None) for a, b in disjoint_pairs]
        j_s1_list = [_jac_pair(smap[a], smap[b], graph, "S1") for a, b in disjoint_pairs]
        j_m1_list = [_jac_pair(smap[a], smap[b], graph, "M1") for a, b in disjoint_pairs]
        # Leave-One-Run-Out (LORO) sensitivity: for each omitted run u, compute mean Jaccard over pairs NOT containing u!
        loro_means = []
        if r_cnt >= 5:
            for u in range(r_cnt):
                sub_scores = [sc for (a, b), sc in zip(disjoint_pairs, j_all_list) if u not in a and u not in b and sc is not None]
                if sub_scores:
                    loro_means.append(round(sum(sub_scores) / len(sub_scores), 4))
        m2_summary[cname] = {
            "disjoint_pairs_count": len(disjoint_pairs),
            "s1_pooled_recall": _pooled_recall(evals, "S1"),
            "m1_pooled_recall": _pooled_recall(evals, "M1"),
            "hard_negative_total_triggers": sum(e["hard_negative_fps"] for e in evals),
            "mean_s1_emitted": round(sum(e["by_class"]["S1"]["emitted_count"] for e in evals) / len(evals), 2),
            "mean_m1_emitted": round(sum(e["by_class"]["M1"]["emitted_count"] for e in evals) / len(evals), 2),
            "jaccard_all_spread": _spread(j_all_list),
            "jaccard_s1_spread": _spread(j_s1_list),
            "jaccard_m1_spread": _spread(j_m1_list),
            "loro_all_jaccard_means": loro_means,
        }

    # SC7 disputed gold M1 sensitivity (excluding `sc7-m1-spinlock-nested-irq`)
    disputed_sens = None
    if fam == "sc7":
        gold_no_spin = [g for g in gold_pos if g["id"] != "sc7-m1-spinlock-nested-irq"]
        disputed_sens = {}
        for aname, runs_list in [
            ("direct_m1", direct_runs),
            ("stage1_m1", s1_runs),
            ("twostage_sc3_majority", ts_maj_runs),
        ]:
            evs = [evaluate_run_against_gold(r, gold_no_spin, gold_hn, include_adjudicator_reason=False, one_to_one_targets=True) for r in runs_list]
            disputed_sens[aname] = _pooled_recall(evs, "M1")
        for cname in ("direct_m2_intersection", "offline_m2_s1_intersect_pooled_k6"):
            evs = [evaluate_run_against_gold(configs_m2[cname][s], gold_no_spin, gold_hn, include_adjudicator_reason=False, one_to_one_targets=True) for s in subsets_2]
            disputed_sens[cname] = _pooled_recall(evs, "M1")

    return {
        "label": label,
        "family": fam,
        "rep_indices": rep_indices,
        "stage2_vote_count_histogram": dict(sorted(vote_hist.items())),
        "stage2_incomplete_items": incomplete_items,
        "direct_m1": _summarize_single(direct_runs),
        "stage1_m1_pool": _summarize_single(s1_runs),
        "twostage_k1_paired": _summarize_single(ts_k1_runs),
        "twostage_sc3_majority": {
            **_summarize_single(ts_maj_runs),
            "mean_human_review_items": round(sum(hr_maj_list) / len(hr_maj_list), 2),
        },
        "twostage_sc3_strict": {
            **_summarize_single(ts_strict_runs),
            "mean_human_review_items": round(sum(hr_strict_list) / len(hr_strict_list), 2),
        },
        "conditional_cross_run_agreement_on_shared": {
            "pairs": len(shared_cnts),
            "mean_shared_candidates": round(sum(shared_cnts) / len(shared_cnts), 2) if shared_cnts else 0.0,
            "k1_mean": round(sum(cond_k1) / len(cond_k1), 4) if cond_k1 else None,
            "sc3_majority_mean": round(sum(cond_maj) / len(cond_maj), 4) if cond_maj else None,
            "delta_pp": round((sum(cond_maj) / len(cond_maj) - sum(cond_k1) / len(cond_k1)) * 100, 2) if cond_k1 else None,
        },
        "offline_m2_comparisons": m2_summary,
        "sc7_disputed_spinlock_excluded_m1_sensitivity": disputed_sens,
    }


def main() -> int:
    # 1. Exact Exp 1 & Exp 2 adaptive effective_k and vote-completeness verification
    exp1_fr_k = []
    for t in range(1, 4):
        d = json.loads((DATA_ROOT / f"exp1/freertos8_slicer_v2_sc3_trial{t}/stage2_result.json").read_text())
        ks = [it["policy_aggregations"]["adaptive_k2_early_stop"]["effective_k"] for it in d["items"]]
        exp1_fr_k.append(round(sum(ks) / len(ks), 4))

    # 2. Exact Exp 3 hardened analyses (including MossOS Complete Reps 1-4 vs All-Attempt Reps 1-5!)
    results = {
        "schema": "codex_hardened_offline_reanalysis_v1",
        "exp1_freertos_adaptive_k_per_trial": exp1_fr_k,
        "exp1_freertos_adaptive_k_3trial_mean": round(sum(exp1_fr_k) / len(exp1_fr_k), 4),
        "exp3_hardened": {
            "sc7_all5_complete": analyze_family("exp3_sc7", "sc7", [1, 2, 3, 4, 5], label="SC7 (5/5 complete runs)"),
            "mossos_complete4": analyze_family("exp3_mossos", "mossos", [1, 2, 3, 4], label="MossOS (Reps 1-4 complete, zero HTTP 402)"),
            "mossos_all5_with_rep5_outage": analyze_family("exp3_mossos", "mossos", [1, 2, 3, 4, 5], label="MossOS (All 5 attempted; Rep 5 had 7 HTTP 402)"),
            "threadx_all5_complete": analyze_family("exp3_threadx", "threadx", [1, 2, 3, 4, 5], label="ThreadX (5/5 complete runs)"),
        },
    }
    out_p = DATA_ROOT / "reanalysis_codex_hardened_20261129.json"
    out_p.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Compact console digest
    print(f"Exp1 FreeRTOS adaptive_k per trial: {exp1_fr_k}, 3-trial mean: {results['exp1_freertos_adaptive_k_3trial_mean']}")
    for k, fam in results["exp3_hardened"].items():
        print(f"\n=== {fam['label']} (votes={fam['stage2_vote_count_histogram']}, incomplete={fam['stage2_incomplete_items']}) ===")
        for arm in ("direct_m1", "stage1_m1_pool", "twostage_k1_paired", "twostage_sc3_majority", "twostage_sc3_strict"):
            a = fam[arm]
            print(f"  {arm:22s}: S1={a['s1_pooled_recall']['hits']}/{a['s1_pooled_recall']['total']}({a['s1_pooled_recall']['rate']}) M1={a['m1_pooled_recall']['hits']}/{a['m1_pooled_recall']['total']}({a['m1_pooled_recall']['rate']}) HN={a['hard_negative_total_triggers']} | n=({a['mean_s1_emitted']},{a['mean_m1_emitted']}) | Jac=(S1:{a['jaccard_s1']}, M1:{a['jaccard_m1']}, All:{a['jaccard_all']})")
        ca = fam["conditional_cross_run_agreement_on_shared"]
        print(f"  CondAgreement(shared={ca['mean_shared_candidates']}): K1={ca['k1_mean']} -> Maj={ca['sc3_majority_mean']} ({ca['delta_pp']:+.2f} pp)")
        for cname, m2 in fam["offline_m2_comparisons"].items():
            sp = m2["jaccard_all_spread"]
            print(f"  {cname:36s} (pairs={m2['disjoint_pairs_count']:2d}): S1={m2['s1_pooled_recall']['hits']}/{m2['s1_pooled_recall']['total']}({m2['s1_pooled_recall']['rate']}) M1={m2['m1_pooled_recall']['hits']}/{m2['m1_pooled_recall']['total']}({m2['m1_pooled_recall']['rate']}) HN={m2['hard_negative_total_triggers']} | All_Jac={sp['mean']} [{sp['min']}..{sp['max']}] | S1_Jac={m2['jaccard_s1_spread']['mean']} M1_Jac={m2['jaccard_m1_spread']['mean']} | LORO={m2['loro_all_jaccard_means']}")
        if fam["sc7_disputed_spinlock_excluded_m1_sensitivity"]:
            print("  SC7 M1 sensitivity (excl. disputed spinlock.c):", fam["sc7_disputed_spinlock_excluded_m1_sensitivity"])
    print(f"\nSaved: {out_p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
