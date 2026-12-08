"""Pure-stdlib Threshold-First Weighted Monotonic Segment Alignment & Collinearity Metrics.

Provides mathematically principled order-preserving code-clone segment verification:
  1. Thresholds admissible segment pairs `(i, j)` with `sim[i][j] > threshold` BEFORE
     matching so below-threshold edges can never steal admissible matches.
  2. Computes exact O(n_q * n_c) globally optimal Weighted Monotonic Sequence Alignment
     with skips (non-crossing, strictly increasing `(q_idx, c_idx)` mapping maximizing
     `(total_similarity, match_count)`).
  3. Computes normalized LIS structural collinearity & Kendall-tau rank concordance over
     arbitrary matched segment pair lists.
"""
from __future__ import annotations

from bisect import bisect_left
from typing import Sequence


def thresholded_monotonic_segment_alignment(
    sim_matrix: Sequence[Sequence[float]],
    q_spans: Sequence[tuple[int, int]],
    c_spans: Sequence[tuple[int, int]],
    threshold: float,
) -> dict:
    """Exact O(nq * nc) threshold-first weighted order-preserving segment alignment DP.

    Only edges with `sim_matrix[i][j] > threshold` are admissible. Maximizes composite
    objective `(total_weight, hit_count)` over strictly increasing index sequences
    `i_1 < i_2 < ... < i_k` and `j_1 < j_2 < ... < j_k`.
    """
    nq = len(q_spans)
    nc = len(c_spans)
    if nq == 0 or nc == 0:
        return {
            "hits": 0,
            "total_weight": 0.0,
            "q_total": nq,
            "c_total": nc,
            "matched_segment_pairs": [],
        }

    # dp[i][j] = (total_weight, hit_count) for prefix q[:i], c[:j]
    dp: list[list[tuple[float, int]]] = [[(0.0, 0)] * (nc + 1) for _ in range(nq + 1)]
    choice: list[list[int]] = [[0] * (nc + 1) for _ in range(nq + 1)]  # 1=up, 2=left, 3=diag

    for i in range(1, nq + 1):
        row_sim = sim_matrix[i - 1]
        for j in range(1, nc + 1):
            best_val = dp[i - 1][j]
            best_ch = 1
            left_val = dp[i][j - 1]
            if left_val > best_val:
                best_val = left_val
                best_ch = 2
            s = float(row_sim[j - 1])
            if s > threshold:
                prev_w, prev_k = dp[i - 1][j - 1]
                diag_val = (prev_w + s, prev_k + 1)
                if diag_val > best_val:
                    best_val = diag_val
                    best_ch = 3
            dp[i][j] = best_val
            choice[i][j] = best_ch

    # Backtrack optimal strictly increasing alignment.
    aligned: list[dict] = []
    i, j = nq, nc
    while i > 0 and j > 0:
        ch = choice[i][j]
        if ch == 3:
            s = float(sim_matrix[i - 1][j - 1])
            aligned.append({
                "q_index": i - 1,
                "c_index": j - 1,
                "q_lines": [int(q_spans[i - 1][0]), int(q_spans[i - 1][1])],
                "c_lines": [int(c_spans[j - 1][0]), int(c_spans[j - 1][1])],
                "sim": round(s, 4),
            })
            i -= 1
            j -= 1
        elif ch == 1:
            i -= 1
        else:
            j -= 1
    aligned.reverse()

    return {
        "hits": len(aligned),
        "total_weight": round(dp[nq][nc][0], 4),
        "q_total": nq,
        "c_total": nc,
        "matched_segment_pairs": aligned,
    }


def compute_segment_collinearity(matched_pairs: Sequence[dict]) -> dict[str, float]:
    """Compute structural order-preservation metrics (LIS ratio & Kendall-tau) on matched segments.

    Sorts matched pairs by query start line and evaluates how monotonically candidate start
    lines increase:
      - `lis_ratio` in [0, 1]: `LIS_len / m` (1.0 when completely order-preserving; drops
        sharply on scrambled boilerplate blocks).
      - `kendall_tau` in [-1, 1]: exact `(concordant - discordant) / C(m, 2)`.
    """
    m = len(matched_pairs)
    if m == 0:
        return {"lis_len": 0, "lis_ratio": 0.0, "kendall_tau": 0.0}
    if m == 1:
        return {"lis_len": 1, "lis_ratio": 1.0, "kendall_tau": 1.0}

    ordered = sorted(
        matched_pairs,
        key=lambda p: (int(p["q_lines"][0]), int(p["q_lines"][1]), int(p["c_lines"][0])),
    )
    c_seq = [int(p["c_lines"][0]) for p in ordered]

    # O(m log m) Longest Strictly Increasing Subsequence (patience sorting).
    tails: list[int] = []
    for val in c_seq:
        pos = bisect_left(tails, val)
        if pos == len(tails):
            tails.append(val)
        else:
            tails[pos] = val
    lis_len = len(tails)

    concordant = 0
    discordant = 0
    for i in range(m):
        for j in range(i + 1, m):
            if c_seq[j] > c_seq[i]:
                concordant += 1
            elif c_seq[j] < c_seq[i]:
                discordant += 1
    denom = m * (m - 1) // 2
    tau = (concordant - discordant) / denom if denom > 0 else 1.0
    return {
        "lis_len": lis_len,
        "lis_ratio": round(lis_len / m, 4),
        "kendall_tau": round(tau, 4),
    }
