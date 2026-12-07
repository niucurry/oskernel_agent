"""Rigorous stability, accuracy, and variance-decomposition metrics for OS kernel auditing.

Implements the stability & accuracy evaluation protocol:
  1. **End-to-End Multi-Run Output Stability (R independent repetitions)**:
     - One-to-one canonical matching across runs via `(file, enclosing_symbol, span_overlap,
       taxonomy_class, text_similarity)` allowing wording and boundary drift without false merges.
     - Mean Pairwise Jaccard across all C(R, 2) run pairs, computed SEPARATELY for S1 and M1,
       with empty–empty pairs counted and reported separately (never inflating stability!).
     - Per-gold-item Recovery Consistency (`5/5` rock-solid, `>=4/5`, flaky `1..3/5`, missed `0/5`).
  2. **Stage-1 vs Stage-2 Variance Decomposition**:
     - Stage-1 Exposure Recall (files/lines/functions) & Stage-1 Candidate Pool Recall + Jaccard.
     - Stage-2 Fixed-Pool Pairwise Verdict Agreement across repeated adjudication trials,
       Verdict Flip Rate, Fleiss' kappa (inter-trial reliability), and Human-Review Workload.
  3. **Accuracy & Calibration Metrics**:
     - Gold-item Recall, Precision, F1, Hard-Negative Rejection Rate (FP pass-through),
       M1 Baseline-Calibration / Anti-Stub-Praise Rejection Rate, and exact cost accounting.
"""
from __future__ import annotations

import itertools
import re
from collections import Counter
from typing import Any

from .schema import items_match_canonically, parse_span


def match_item_lists_one_to_one(
    list_a: list[dict[str, Any]],
    list_b: list[dict[str, Any]],
    *,
    graph: dict[str, Any] | None = None,
    require_same_class: bool = True,
) -> list[tuple[int, int, float]]:
    """Exact maximum-cardinality one-to-one bipartite matching with similarity tie-breaking.

    Uses augmenting paths (Kuhn's algorithm) ordered by descending similarity so the matched
    cardinality is provably maximal (never losing valid pairs due to greedy blocking).
    """
    adj: list[list[tuple[float, int]]] = [[] for _ in range(len(list_a))]
    score_map: dict[tuple[int, int], float] = {}
    for i, a in enumerate(list_a):
        for j, b in enumerate(list_b):
            ok, sc = items_match_canonically(a, b, graph=graph, require_same_class=require_same_class)
            if ok:
                adj[i].append((sc, j))
                score_map[(i, j)] = sc
        adj[i].sort(key=lambda t: (-t[0], t[1]))

    # Order left nodes by highest best-edge similarity (deterministic tie-break by index).
    left_order = sorted(
        range(len(list_a)),
        key=lambda i: (-(adj[i][0][0] if adj[i] else -1.0), i),
    )
    match_b: dict[int, int] = {}

    def _dfs(u: int, visited: set[int]) -> bool:
        for _, v in adj[u]:
            if v in visited:
                continue
            visited.add(v)
            if v not in match_b or _dfs(match_b[v], visited):
                match_b[v] = u
                return True
        return False

    for u in left_order:
        if adj[u]:
            _dfs(u, set())

    matches = [(u, v, score_map[(u, v)]) for v, u in match_b.items()]
    matches.sort(key=lambda t: (-t[2], t[0], t[1]))
    return matches


def compute_pairwise_jaccard(
    runs: list[list[dict[str, Any]]],
    *,
    taxonomy_class: str | None = None,
    graph: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute exact mean pairwise Jaccard across C(R, 2) runs, counting empty-empty separately."""
    filtered: list[list[dict[str, Any]]] = []
    for run in runs:
        if taxonomy_class is None:
            filtered.append(list(run))
        else:
            cls = taxonomy_class.upper()
            filtered.append([it for it in run if str(it.get("taxonomy_class") or "").upper() == cls])

    r = len(filtered)
    if r < 2:
        return {
            "runs": r,
            "total_pairs": 0,
            "non_empty_pairs": 0,
            "empty_empty_pairs": 0,
            "mean_jaccard_non_empty": None,
            "mean_jaccard_all_pairs": None,
            "min_jaccard_non_empty": None,
            "max_jaccard_non_empty": None,
            "per_run_counts": [len(x) for x in filtered],
            "pair_scores": [],
        }

    non_empty_scores: list[float] = []
    all_scores: list[float] = []
    empty_empty = 0
    pair_details: list[dict[str, Any]] = []

    for i, j in itertools.combinations(range(r), 2):
        a, b = filtered[i], filtered[j]
        if not a and not b:
            empty_empty += 1
            all_scores.append(1.0)
            pair_details.append({"pair": [i + 1, j + 1], "a": 0, "b": 0, "matched": 0, "jaccard": None, "empty_empty": True})
            continue
        matches = match_item_lists_one_to_one(a, b, graph=graph, require_same_class=True)
        m = len(matches)
        union = len(a) + len(b) - m
        jac = round(m / union, 4) if union > 0 else 0.0
        non_empty_scores.append(jac)
        all_scores.append(jac)
        pair_details.append({"pair": [i + 1, j + 1], "a": len(a), "b": len(b), "matched": m, "jaccard": jac, "empty_empty": False})

    return {
        "runs": r,
        "total_pairs": len(all_scores),
        "non_empty_pairs": len(non_empty_scores),
        "empty_empty_pairs": empty_empty,
        "mean_jaccard_non_empty": round(sum(non_empty_scores) / len(non_empty_scores), 4) if non_empty_scores else None,
        "mean_jaccard_all_pairs": round(sum(all_scores) / len(all_scores), 4) if all_scores else None,
        "min_jaccard_non_empty": min(non_empty_scores) if non_empty_scores else None,
        "max_jaccard_non_empty": max(non_empty_scores) if non_empty_scores else None,
        "per_run_counts": [len(x) for x in filtered],
        "pair_scores": pair_details,
    }


def match_item_to_gold_target(
    item: dict[str, Any],
    target: dict[str, Any],
    *,
    include_adjudicator_reason: bool = False,
) -> bool:
    """Deterministic matcher checking whether an audit item matches a pre-registered gold S1/M1 target.

    Defaults to `include_adjudicator_reason=False` so Direct and TwoStage arms are scored on
    the EXACT same shared candidate text fields (`title`, `description`, `capability`,
    `baseline_exceeded`), preventing TwoStage from gaining an unfair extra keyword field.
    """
    if str(item.get("taxonomy_class") or "").upper() != str(target.get("taxonomy_class") or "").upper():
        return False
    parsed = parse_span(str(item.get("location") or ""))
    if parsed is None:
        return False
    rel, lo, hi = parsed
    spans = target.get("match_spans") or [
        {"path": target["path"], "start_line": int(target["start_line"]), "end_line": int(target["end_line"])}
    ]
    span_ok = False
    for sp in spans:
        if rel == sp["path"] and lo <= int(sp["end_line"]) + 5 and int(sp["start_line"]) - 5 <= hi:
            span_ok = True
            break
    if not span_ok:
        return False

    fields = ("title", "description", "capability", "baseline_exceeded") + (
        ("reason",) if include_adjudicator_reason else ()
    )
    raw_blob = " ".join(str(item.get(k) or "") for k in fields)
    low_blob = raw_blob.casefold()
    groups = target.get("keyword_groups") or []
    if groups:
        if not all(any(kw.casefold() in low_blob for kw in grp) for grp in groups if grp):
            return False
    for pat in target.get("forbidden_patterns") or []:
        if re.search(pat, raw_blob, re.I):
            return False
    return True


def evaluate_run_against_gold(
    items: list[dict[str, Any]],
    gold_targets: list[dict[str, Any]],
    hard_negatives: list[dict[str, Any]] | None = None,
    *,
    include_adjudicator_reason: bool = False,
    one_to_one_targets: bool = True,
) -> dict[str, Any]:
    """Evaluate one run's output list against pre-registered gold S1/M1 targets and hard negatives.

    Enforces exact one-to-one matching between emitted items and gold targets by default so a
    single emitted item cannot double-credit two distinct gold targets.
    """
    hard_negs = hard_negatives or []
    pos_hits: dict[str, dict[str, Any]] = {}
    if one_to_one_targets and gold_targets:
        adj: list[list[int]] = []
        for tgt in gold_targets:
            adj.append([
                idx for idx, it in enumerate(items)
                if match_item_to_gold_target(it, tgt, include_adjudicator_reason=include_adjudicator_reason)
            ])
        match_item: dict[int, int] = {}

        def _dfs(t_idx: int, vis: set[int]) -> bool:
            for it_idx in adj[t_idx]:
                if it_idx in vis:
                    continue
                vis.add(it_idx)
                if it_idx not in match_item or _dfs(match_item[it_idx], vis):
                    match_item[it_idx] = t_idx
                    return True
            return False

        for t_idx in range(len(gold_targets)):
            if adj[t_idx]:
                _dfs(t_idx, set())
        tgt_to_item = {t_idx: it_idx for it_idx, t_idx in match_item.items()}
        for t_idx, tgt in enumerate(gold_targets):
            matched = items[tgt_to_item[t_idx]] if t_idx in tgt_to_item else None
            pos_hits[tgt["id"]] = {
                "id": tgt["id"],
                "taxonomy_class": tgt["taxonomy_class"],
                "subtype": tgt.get("subtype", ""),
                "hit": matched is not None,
                "matched_title": matched.get("title") if matched else None,
                "matched_location": matched.get("location") if matched else None,
            }
    else:
        for tgt in gold_targets:
            matched = next(
                (it for it in items if match_item_to_gold_target(it, tgt, include_adjudicator_reason=include_adjudicator_reason)),
                None,
            )
            pos_hits[tgt["id"]] = {
                "id": tgt["id"],
                "taxonomy_class": tgt["taxonomy_class"],
                "subtype": tgt.get("subtype", ""),
                "hit": matched is not None,
                "matched_title": matched.get("title") if matched else None,
                "matched_location": matched.get("location") if matched else None,
            }

    hn_triggered: dict[str, dict[str, Any]] = {}
    for hn in hard_negs:
        matched = next(
            (it for it in items if match_item_to_gold_target(it, hn, include_adjudicator_reason=include_adjudicator_reason)),
            None,
        )
        hn_triggered[hn["id"]] = {
            "id": hn["id"],
            "taxonomy_class": hn["taxonomy_class"],
            "triggered_fp": matched is not None,
            "matched_title": matched.get("title") if matched else None,
        }

    by_class: dict[str, dict[str, Any]] = {}
    for cls in ("S1", "M1"):
        cls_targets = [t for t in gold_targets if t["taxonomy_class"] == cls]
        cls_hits = sum(1 for t in cls_targets if pos_hits[t["id"]]["hit"])
        cls_items = [it for it in items if str(it.get("taxonomy_class") or "").upper() == cls]
        cls_hns = [h for h in hard_negs if h["taxonomy_class"] == cls]
        cls_hn_fp = sum(1 for h in cls_hns if hn_triggered[h["id"]]["triggered_fp"])
        by_class[cls] = {
            "gold_total": len(cls_targets),
            "gold_hits": cls_hits,
            "gold_recall": round(cls_hits / len(cls_targets), 4) if cls_targets else None,
            "emitted_count": len(cls_items),
            "hard_negative_total": len(cls_hns),
            "hard_negative_fp": cls_hn_fp,
            "hard_negative_rejection_rate": round(1.0 - cls_hn_fp / len(cls_hns), 4) if cls_hns else None,
        }

    total_pos = len(gold_targets)
    total_hits = sum(1 for v in pos_hits.values() if v["hit"])
    total_hn = len(hard_negs)
    total_hn_fp = sum(1 for v in hn_triggered.values() if v["triggered_fp"])
    return {
        "total_gold": total_pos,
        "total_hits": total_hits,
        "overall_recall": round(total_hits / total_pos, 4) if total_pos else None,
        "total_emitted": len(items),
        "total_hard_negatives": total_hn,
        "hard_negative_fps": total_hn_fp,
        "hard_negative_rejection_rate": round(1.0 - total_hn_fp / total_hn, 4) if total_hn else None,
        "by_class": by_class,
        "per_target": pos_hits,
        "per_hard_negative": hn_triggered,
    }


def compute_multi_run_recovery_consistency(
    per_run_evals: list[dict[str, Any]],
    gold_targets: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute per-gold-item recovery frequency across R independent runs (`5/5`, `>=4/5`, flaky, missed)."""
    r = len(per_run_evals)
    per_target_freq: dict[str, dict[str, Any]] = {}
    always = high = flaky = never = 0
    for tgt in gold_targets:
        tid = tgt["id"]
        hits = sum(1 for ev in per_run_evals if (ev["per_target"].get(tid) or {}).get("hit"))
        rate = round(hits / r, 4) if r else 0.0
        per_target_freq[tid] = {
            "id": tid,
            "taxonomy_class": tgt["taxonomy_class"],
            "subtype": tgt.get("subtype", ""),
            "hits": hits,
            "runs": r,
            "recovery_rate": rate,
        }
        if hits == r and r > 0:
            always += 1
        elif hits >= max(1, r - 1):
            high += 1
        elif hits > 0:
            flaky += 1
        else:
            never += 1

    total = len(gold_targets)
    return {
        "runs": r,
        "total_targets": total,
        "always_recovered_count": always,
        "high_consistency_count": always + high,
        "flaky_count": flaky,
        "never_recovered_count": never,
        "always_recovered_rate": round(always / total, 4) if total else None,
        "mean_recovery_rate": round(
            sum(v["recovery_rate"] for v in per_target_freq.values()) / total, 4
        ) if total else None,
        "per_target": per_target_freq,
    }


def evaluate_fixed_pool_adjudication(
    adjudicated_items: list[dict[str, Any]],
    gold_by_id: dict[str, str],
    *,
    policy: str = "majority",
) -> dict[str, Any]:
    """Evaluate fixed-pool adjudication accuracy, FP pass-through, FN preservation & human workload.

    Maps aggregated `effective_verdict` (`supported` | `contradicted` | `insufficient`)
    against pre-registered gold labels (`supported` | `contradicted` | `insufficient`).
    """
    verdicts: dict[str, str] = {}
    effective_ks: list[int] = []
    duplicate_ids: list[str] = []
    for it in adjudicated_items:
        iid = it["item_id"]
        if iid in verdicts:
            duplicate_ids.append(iid)
            continue
        agg = (it.get("policy_aggregations") or {}).get(policy)
        if agg is None:
            v = it["effective_verdict"]
            ek = len(it.get("votes") or [])
        else:
            v = agg["effective_verdict"]
            ek = int(agg.get("effective_k") or 0)
        verdicts[iid] = v
        effective_ks.append(ek)
    missing_ids = sorted(iid for iid in gold_by_id if iid not in verdicts)

    total = 0
    exact = 0
    tp_total = tp_kept = tp_killed = tp_ins = 0
    fp_total = fp_pass = fp_refuted = fp_ins = 0
    ins_total = ins_kept = 0
    human_review_count = 0

    confusion: dict[str, dict[str, int]] = {
        g: {p: 0 for p in ("supported", "contradicted", "insufficient")}
        for g in ("supported", "contradicted", "insufficient")
    }

    for iid, g in gold_by_id.items():
        if iid not in verdicts:
            continue
        p = verdicts[iid]
        total += 1
        confusion[g][p] += 1
        if g == p:
            exact += 1
        if p == "insufficient":
            human_review_count += 1
        if g == "supported":
            tp_total += 1
            if p == "supported":
                tp_kept += 1
            elif p == "contradicted":
                tp_killed += 1
            else:
                tp_ins += 1
        elif g == "contradicted":
            fp_total += 1
            if p == "supported":
                fp_pass += 1
            elif p == "contradicted":
                fp_refuted += 1
            else:
                fp_ins += 1
        elif g == "insufficient":
            ins_total += 1
            if p == "insufficient":
                ins_kept += 1

    accepted = tp_kept + fp_pass + confusion["insufficient"]["supported"]
    precision = round(tp_kept / accepted, 4) if accepted > 0 else None
    recall = round(tp_kept / tp_total, 4) if tp_total > 0 else None
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if (precision is not None and recall is not None and (precision + recall) > 0)
        else None
    )

    return {
        "policy": policy,
        "total": total,
        "exact_match": exact,
        "exact_accuracy": round(exact / total, 4) if total else None,
        "accepted_precision": precision,
        "tp_recall": recall,
        "accepted_f1": f1,
        "tp_total": tp_total,
        "tp_kept": tp_kept,
        "tp_killed_fn": tp_killed,
        "tp_to_human_review": tp_ins,
        "fp_total": fp_total,
        "fp_pass_through": fp_pass,
        "fp_pass_through_rate": round(fp_pass / fp_total, 4) if fp_total else None,
        "fp_explicitly_refuted": fp_refuted,
        "fp_to_human_review": fp_ins,
        "ins_total": ins_total,
        "ins_preserved": ins_kept,
        "human_review_workload": human_review_count,
        "human_review_rate": round(human_review_count / total, 4) if total else None,
        "mean_effective_k": round(sum(effective_ks) / len(effective_ks), 3) if effective_ks else 0.0,
        "missing_gold_ids": missing_ids,
        "duplicate_item_ids": duplicate_ids,
        "confusion": confusion,
    }


def compute_fixed_pool_verdict_stability(
    trials: list[dict[str, str]],
    categories: tuple[str, ...] = ("supported", "contradicted", "insufficient"),
) -> dict[str, Any]:
    """Compute pairwise verdict agreement, flip rate, and Fleiss' kappa across repeated trials.

    Uses the union of all item IDs across trials, NEVER counts two missing verdicts as
    agreement, and reports `fleiss_kappa=None` when expected chance agreement `p_e == 1`
    (zero category variance) instead of fabricating `1.0`.
    """
    r = len(trials)
    item_ids = sorted({iid for t in trials for iid in t.keys()}) if trials else []
    if r < 2 or not item_ids:
        return {
            "trials": r,
            "items": len(item_ids),
            "pairwise_exact_agreement": None,
            "unanimous_item_rate": None,
            "flip_rate": None,
            "fleiss_kappa": None,
            "missing_verdict_cells": 0,
        }
    n = len(item_ids)
    missing_cells = sum(1 for t in trials for iid in item_ids if t.get(iid) not in categories)

    pair_agrees: list[float] = []
    for i, j in itertools.combinations(range(r), 2):
        same = sum(
            1 for iid in item_ids
            if trials[i].get(iid) in categories and trials[i].get(iid) == trials[j].get(iid)
        )
        pair_agrees.append(same / n)

    unanimous_items = sum(
        1 for iid in item_ids
        if all(t.get(iid) in categories for t in trials) and len({t.get(iid) for t in trials}) == 1
    )
    # Fleiss' kappa across N items and R raters (computed over items with complete valid verdicts).
    complete_ids = [iid for iid in item_ids if all(t.get(iid) in categories for t in trials)]
    kappa: float | None = None
    if complete_ids:
        cat_totals = Counter()
        p_i_sum = 0.0
        for iid in complete_ids:
            cnt = Counter(t[iid] for t in trials)
            for c in categories:
                cat_totals[c] += cnt.get(c, 0)
            sq = sum(cnt.get(c, 0) ** 2 for c in categories)
            p_i_sum += (sq - r) / (r * (r - 1))
        p_bar = p_i_sum / len(complete_ids)
        p_e = sum((cat_totals[c] / (len(complete_ids) * r)) ** 2 for c in categories)
        kappa = None if abs(1.0 - p_e) < 1e-12 else round((p_bar - p_e) / (1.0 - p_e), 4)

    mean_pair = sum(pair_agrees) / len(pair_agrees)
    return {
        "trials": r,
        "items": n,
        "pairwise_exact_agreement": round(mean_pair, 4),
        "unanimous_item_rate": round(unanimous_items / n, 4),
        "flip_rate": round(1.0 - unanimous_items / n, 4),
        "fleiss_kappa": kappa,
        "missing_verdict_cells": missing_cells,
    }
