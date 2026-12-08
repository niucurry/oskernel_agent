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
import math
import re
from collections import Counter
from typing import Any

from .schema import items_match_canonically, parse_span


def hungarian_max_weight_matching(weight_matrix: list[list[float]]) -> list[tuple[int, int]]:
    """Pure-Python O(n^3) Primal-Dual Kuhn-Munkres (Hungarian) maximum-weight matching.

    Accepts an arbitrary rectangular matrix `weight_matrix` of non-negative weights (shape R x C)
    where `0.0` denotes a zero-weight dummy/inadmissible edge. Returns matched `(row, col)` pairs
    whose weight is strictly positive, maximizing total matched weight (exact up to standard
    floating-point slack tolerance 1e-12 on bounded audit similarity weights).
    """
    n_rows = len(weight_matrix)
    if n_rows == 0:
        return []
    n_cols = len(weight_matrix[0])
    if n_cols == 0:
        return []

    transposed = False
    if n_rows > n_cols:
        transposed = True
        mat = [[weight_matrix[r][c] for r in range(n_rows)] for c in range(n_cols)]
        n, m = n_cols, n_rows
    else:
        mat = [list(row) for row in weight_matrix]
        n, m = n_rows, n_cols

    # Convert maximization to minimization: cost[i][j] = max_val - mat[i][j] >= 0.
    max_val = max((v for row in mat for v in row), default=0.0)
    if max_val <= 0.0:
        return []

    # Standard 1-indexed Hungarian (Jonker-Volgenant potentials) over n <= m.
    u = [0.0] * (n + 1)
    v = [0.0] * (m + 1)
    p = [0] * (m + 1)
    way = [0] * (m + 1)
    inf = float("inf")

    for i in range(1, n + 1):
        p[0] = i
        j0 = 0
        minv = [inf] * (m + 1)
        used = [False] * (m + 1)
        row_i = mat[i - 1]
        while True:
            used[j0] = True
            i0 = p[j0]
            delta = inf
            j1 = 0
            r_i0 = mat[i0 - 1]
            for j in range(1, m + 1):
                if not used[j]:
                    cur = (max_val - r_i0[j - 1]) - u[i0] - v[j]
                    if cur < minv[j] - 1e-12:
                        minv[j] = cur
                        way[j] = j0
                    if minv[j] < delta - 1e-12:
                        delta = minv[j]
                        j1 = j
            for j in range(m + 1):
                if used[j]:
                    u[p[j]] += delta
                    v[j] -= delta
                else:
                    minv[j] -= delta
            j0 = j1
            if p[j0] == 0:
                break
        while True:
            j1 = way[j0]
            p[j0] = p[j1]
            j0 = j1
            if j0 == 0:
                break

    pairs: list[tuple[int, int]] = []
    for j in range(1, m + 1):
        if p[j] > 0:
            r_idx, c_idx = p[j] - 1, j - 1
            if mat[r_idx][c_idx] > 0.0:
                pairs.append((c_idx, r_idx) if transposed else (r_idx, c_idx))
    pairs.sort()
    return pairs


def match_item_lists_one_to_one(
    list_a: list[dict[str, Any]],
    list_b: list[dict[str, Any]],
    *,
    graph: dict[str, Any] | None = None,
    require_same_class: bool = True,
) -> list[tuple[int, int, float]]:
    """Exact maximum-cardinality, maximum-weight one-to-one bipartite matching (Kuhn-Munkres).

    Uses composite edge weights `W[i][j] = M + s_ij` with `M = min(|A|, |B|) + 1.0` for
    admissible canonical matches (`0.0` for inadmissible edges / dummy matches). Because
    `s_ij in [0, 1]`, any matching of strictly larger cardinality beats any smaller matching,
    and among all maximum-cardinality matchings the returned matching provably maximizes
    total canonical similarity `sum s_ij`.
    """
    na, nb = len(list_a), len(list_b)
    if na == 0 or nb == 0:
        return []
    big_m = float(min(na, nb) + 1)
    weights = [[0.0] * nb for _ in range(na)]
    score_map: dict[tuple[int, int], float] = {}
    has_edge = False
    for i, a in enumerate(list_a):
        for j, b in enumerate(list_b):
            ok, sc = items_match_canonically(a, b, graph=graph, require_same_class=require_same_class)
            if ok:
                s_clamped = max(0.0, min(1.0, float(sc)))
                weights[i][j] = big_m + s_clamped
                score_map[(i, j)] = float(sc)
                has_edge = True
    if not has_edge:
        return []
    matched_pairs = hungarian_max_weight_matching(weights)
    matches = [
        (u, v, score_map[(u, v)])
        for u, v in matched_pairs
        if (u, v) in score_map
    ]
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
    unavailable_ids: list[str] = []
    for it in adjudicated_items:
        iid = it["item_id"]
        if iid in verdicts or iid in unavailable_ids:
            duplicate_ids.append(iid)
            continue
        agg = (it.get("policy_aggregations") or {}).get(policy)
        if agg is None:
            v = it.get("effective_verdict")
            ek = len(it.get("votes") or [])
        else:
            if agg.get("status") == "unavailable_early_stopped" or agg.get("effective_verdict") is None:
                unavailable_ids.append(iid)
                continue
            v = agg["effective_verdict"]
            ek = int(agg.get("effective_k") or 0)
        if v not in ("supported", "contradicted", "insufficient"):
            unavailable_ids.append(iid)
            continue
        verdicts[iid] = v
        effective_ks.append(ek)
    unavailable_set = set(unavailable_ids)
    missing_ids = sorted(iid for iid in gold_by_id if iid not in verdicts and iid not in unavailable_set)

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
        "unavailable_early_stopped_ids": sorted(unavailable_ids),
        "unavailable_early_stopped_count": len(unavailable_ids),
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


def _prespecified_probability_grid(step: float = 0.01) -> list[float]:
    """Data-independent prespecified probability threshold grid in [0.0, 1.0]."""
    n_steps = max(1, int(round(1.0 / step)))
    return [round(i / n_steps, 6) for i in range(n_steps + 1)]


def _default_threshold_grid(scores: list[float], steps: int = 41) -> list[float]:
    """Deterministic candidate threshold grid combining uniform points and observed scores (item CRC only)."""
    pts = {round(i / max(1, steps - 1), 6) for i in range(steps)}
    for s in scores:
        pts.add(float(s))
    return sorted(pts)


def _binomial_lower_tail_pvalue(k: int, m: int, alpha: float) -> float:
    """Exact finite-sample P(Bin(m, alpha) <= k) computed stably in log-space via lgamma."""
    if m <= 0:
        return 1.0
    if alpha <= 0.0:
        return 1.0 if k >= 0 else 0.0
    if alpha >= 1.0:
        return 1.0 if k >= m else 0.0
    if k >= m:
        return 1.0
    if k < 0:
        return 0.0
    log_a = math.log(alpha)
    log_1ma = math.log(1.0 - alpha)
    lg_m1 = math.lgamma(m + 1)
    log_terms: list[float] = []
    for j in range(k + 1):
        lt = lg_m1 - math.lgamma(j + 1) - math.lgamma(m - j + 1) + j * log_a + (m - j) * log_1ma
        log_terms.append(lt)
    mx = max(log_terms)
    return min(1.0, math.exp(mx) * sum(math.exp(t - mx) for t in log_terms))


def calibrate_conformal_risk_control(
    cal_items: list[tuple[float, bool]],
    *,
    alpha: float = 0.10,
    score_grid: list[float] | None = None,
) -> dict[str, Any]:
    """Angelopoulos et al. (ICLR 2024) Finite-Sample Conformal Risk Control (CRC) for item false confirmation.

    Each calibration pair is `(score_i, is_invalid_i)`. Confirming an item iff `score_i >= lam`
    induces the monotone non-increasing bounded loss:
        L_i(lam) = 1[score_i >= lam and is_invalid_i] in {0, 1}.
    Selecting:
        lam_hat = inf { lam in grid : (sum_i L_i(lam) + 1) / (n + 1) <= alpha }
    guarantees distribution-free finite-sample E[L_{n+1}(lam_hat)] <= alpha under exchangeability,
    with conservative abstain-all fallback (`lam_hat = inf`) when no finite threshold qualifies.
    """
    n = len(cal_items)
    if not (0.0 < alpha < 1.0):
        raise ValueError(f"alpha must lie in (0, 1), got {alpha!r}")
    min_n = max(1, math.ceil(1.0 / alpha - 1.0 - 1e-12))
    grid = sorted(set(score_grid)) if score_grid is not None else _default_threshold_grid([s for s, _ in cal_items])
    if n == 0:
        return {
            "method": "conformal_risk_control_item_fcr",
            "risk_target": "marginal_item_false_confirmation_rate",
            "denominator": "all_items_n",
            "alpha": alpha,
            "n_cal": 0,
            "min_samples_for_zero_loss": min_n,
            "feasible": False,
            "abstain_all": True,
            "threshold": None,
            "empirical_loss": None,
            "crc_upper_bound": 1.0,
            "cal_confirmed_rate": 0.0,
        }

    chosen: dict[str, Any] | None = None
    for lam in grid:
        loss_sum = sum(1 for sc, is_inv in cal_items if sc >= lam and is_inv)
        crc_bound = (loss_sum + 1.0) / (n + 1.0)
        if crc_bound <= alpha + 1e-12:
            confirmed = sum(1 for sc, _ in cal_items if sc >= lam)
            valid_conf = sum(1 for sc, is_inv in cal_items if sc >= lam and not is_inv)
            chosen = {
                "method": "conformal_risk_control_item_fcr",
                "risk_target": "marginal_item_false_confirmation_rate",
                "denominator": "all_items_n",
                "alpha": alpha,
                "n_cal": n,
                "min_samples_for_zero_loss": min_n,
                "feasible": True,
                "abstain_all": False,
                "threshold": float(lam),
                "empirical_loss": round(loss_sum / n, 6),
                "crc_upper_bound": round(crc_bound, 6),
                "cal_confirmed_count": confirmed,
                "cal_confirmed_rate": round(confirmed / n, 4),
                "cal_empirical_fdp": round(loss_sum / confirmed, 4) if confirmed > 0 else 0.0,
                "cal_valid_retained_count": valid_conf,
            }
            break

    if chosen is not None:
        return chosen
    return {
        "method": "conformal_risk_control_item_fcr",
        "risk_target": "marginal_item_false_confirmation_rate",
        "denominator": "all_items_n",
        "alpha": alpha,
        "n_cal": n,
        "min_samples_for_zero_loss": min_n,
        "feasible": False,
        "abstain_all": True,
        "threshold": None,
        "empirical_loss": 0.0,
        "crc_upper_bound": round(1.0 / (n + 1.0), 6),
        "cal_confirmed_count": 0,
        "cal_confirmed_rate": 0.0,
        "cal_empirical_fdp": 0.0,
        "cal_valid_retained_count": 0,
    }


def calibrate_report_fdp_envelope_crc(
    cal_reports: list[list[tuple[float, bool]]],
    *,
    alpha: float = 0.10,
    score_grid: list[float] | None = None,
) -> dict[str, Any]:
    """Report-level Conformal Risk Control via the monotone FDP upper envelope.

    Raw report FDP can be non-monotone in threshold `t` (dropping a TP while keeping an FP
    raises FDP from 1/2 to 1). Defining the monotone envelope over a prespecified,
    data-independent grid `Lambda`:
        L_r^{env}(t) = sup_{s in Lambda, s >= t} FDP_r(s),   with FDP_r(empty) = 0,
    restores monotonicity in `t` and yields finite-sample CRC guarantee
        E[FDP_{n+1}(t_hat)] <= E[L_{n+1}^{env}(t_hat)] <= alpha
    over exchangeable calibration reports (requiring n >= ceil(1/alpha - 1) reports).
    """
    n = len(cal_reports)
    if not (0.0 < alpha < 1.0):
        raise ValueError(f"alpha must lie in (0, 1), got {alpha!r}")
    min_reports = max(1, math.ceil(1.0 / alpha - 1.0 - 1e-12))
    grid = sorted({float(x) for x in score_grid}) if score_grid is not None else _prespecified_probability_grid(0.01)
    if n == 0:
        return {
            "method": "conformal_risk_control_report_fdp_envelope",
            "risk_target": "expected_report_fdp_upper_envelope",
            "denominator": "reports_n_with_empty_report_fdp_zero",
            "alpha": alpha,
            "n_reports": 0,
            "min_reports_for_zero_loss": min_reports,
            "feasible": False,
            "abstain_all": True,
            "threshold": None,
            "crc_upper_bound": 1.0,
        }

    # Precompute monotone upper envelope L_r^{env}(t) via backward suffix-max per report.
    g = len(grid)
    env_per_report: list[list[float]] = []
    raw_per_report: list[list[float]] = []
    for rep in cal_reports:
        raw_fdps: list[float] = []
        for lam in grid:
            conf = [is_inv for sc, is_inv in rep if sc >= lam]
            raw_fdps.append((sum(1 for x in conf if x) / len(conf)) if conf else 0.0)
        env = [0.0] * g
        running = 0.0
        for idx in range(g - 1, -1, -1):
            if raw_fdps[idx] > running:
                running = raw_fdps[idx]
            env[idx] = running
        raw_per_report.append(raw_fdps)
        env_per_report.append(env)

    for idx, lam in enumerate(grid):
        env_sum = sum(env_per_report[r][idx] for r in range(n))
        crc_bound = (env_sum + 1.0) / (n + 1.0)
        if crc_bound <= alpha + 1e-12:
            raw_mean = sum(raw_per_report[r][idx] for r in range(n)) / n
            return {
                "method": "conformal_risk_control_report_fdp_envelope",
                "risk_target": "expected_report_fdp_upper_envelope",
                "denominator": "reports_n_with_empty_report_fdp_zero",
                "alpha": alpha,
                "n_reports": n,
                "min_reports_for_zero_loss": min_reports,
                "grid_size": g,
                "feasible": True,
                "abstain_all": False,
                "threshold": float(lam),
                "mean_envelope_loss": round(env_sum / n, 6),
                "mean_raw_report_fdp": round(raw_mean, 6),
                "crc_upper_bound": round(crc_bound, 6),
            }

    return {
        "method": "conformal_risk_control_report_fdp_envelope",
        "risk_target": "expected_report_fdp_upper_envelope",
        "denominator": "reports_n_with_empty_report_fdp_zero",
        "alpha": alpha,
        "n_reports": n,
        "min_reports_for_zero_loss": min_reports,
        "grid_size": g,
        "feasible": False,
        "abstain_all": True,
        "threshold": None,
        "mean_envelope_loss": 0.0,
        "mean_raw_report_fdp": 0.0,
        "crc_upper_bound": round(1.0 / (n + 1.0), 6),
    }


def calibrate_learn_then_test_fdr(
    cal_items: list[tuple[float, bool]],
    *,
    alpha: float = 0.10,
    delta: float = 0.10,
    score_grid: list[float] | None = None,
    correction: str = "fixed_sequence",
    start_threshold: float | None = None,
) -> dict[str, Any]:
    """Learn-then-Test (Angelopoulos et al. 2021) finite-grid calibration for conditional invalid rate.

    Tests H_0(lam): P(invalid | score >= lam) > alpha on a prespecified, data-independent
    finite threshold grid using exact finite-sample Binomial lower-tail p-values with FWER
    control at level `delta`:
      - `fixed_sequence`: tests strictly in descending order starting at prespecified
        `start_threshold` (default 0.90) and HALTS IMMEDIATELY at the very first non-rejection
        (including empty selection m == 0, where p = 1.0), never skipping past failures.
      - `bonferroni`: tests all grid points against `delta / |grid|` (valid for any order).
    """
    if not (0.0 < alpha < 1.0) or not (0.0 < delta < 1.0):
        raise ValueError(f"alpha and delta must lie in (0, 1), got alpha={alpha!r}, delta={delta!r}")
    if correction not in ("fixed_sequence", "bonferroni"):
        raise ValueError(f"Unsupported correction {correction!r}; expected 'fixed_sequence' or 'bonferroni'")

    if score_grid is not None:
        raw_grid = sorted({float(x) for x in score_grid}, reverse=True)
        eff_start = float(start_threshold) if start_threshold is not None else (raw_grid[0] if raw_grid else 0.90)
        grid_desc = [x for x in raw_grid if x <= eff_start + 1e-12]
    else:
        eff_start = float(start_threshold) if start_threshold is not None else (0.90 if correction == "fixed_sequence" else 1.00)
        grid_desc = [x for x in sorted(_prespecified_probability_grid(0.01), reverse=True) if x <= eff_start + 1e-12]

    if not cal_items or not grid_desc:
        return {
            "method": "learn_then_test_fdr",
            "risk_target": "conditional_invalid_rate_given_selected",
            "denominator": "selected_items_m",
            "correction": correction,
            "start_threshold": eff_start,
            "alpha": alpha,
            "delta": delta,
            "grid_size": len(grid_desc),
            "feasible": False,
            "abstain_all": True,
            "threshold": None,
            "valid_thresholds": [],
        }

    g = len(grid_desc)
    thresh_p = delta if correction == "fixed_sequence" else (delta / g)
    valid_rows: list[dict[str, Any]] = []
    halted_at_threshold: float | None = None

    for lam in grid_desc:
        conf = [is_inv for sc, is_inv in cal_items if sc >= lam]
        m = len(conf)
        k = sum(1 for x in conf if x)
        pval = _binomial_lower_tail_pvalue(k, m, alpha) if m > 0 else 1.0
        if m > 0 and pval <= thresh_p:
            valid_rows.append({
                "threshold": float(lam),
                "confirmed": m,
                "invalid": k,
                "empirical_fdr": round(k / m, 6),
                "pvalue": round(pval, 6),
            })
        elif correction == "fixed_sequence":
            # Fixed-sequence FWER control strictly halts at the VERY FIRST non-rejection!
            halted_at_threshold = float(lam)
            break

    if not valid_rows:
        return {
            "method": "learn_then_test_fdr",
            "risk_target": "conditional_invalid_rate_given_selected",
            "denominator": "selected_items_m",
            "correction": correction,
            "start_threshold": eff_start,
            "alpha": alpha,
            "delta": delta,
            "grid_size": g,
            "halted_at_threshold": halted_at_threshold,
            "feasible": False,
            "abstain_all": True,
            "threshold": None,
            "valid_thresholds": [],
        }
    best = min(valid_rows, key=lambda r: r["threshold"])
    return {
        "method": "learn_then_test_fdr",
        "risk_target": "conditional_invalid_rate_given_selected",
        "denominator": "selected_items_m",
        "correction": correction,
        "start_threshold": eff_start,
        "alpha": alpha,
        "delta": delta,
        "grid_size": g,
        "halted_at_threshold": halted_at_threshold,
        "feasible": True,
        "abstain_all": False,
        "threshold": best["threshold"],
        "selected_stats": best,
        "valid_thresholds_count": len(valid_rows),
    }
