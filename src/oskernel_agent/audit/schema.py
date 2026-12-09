"""Canonical data schema, taxonomy normalization, and cross-run matching helpers."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from oskernel_agent.analysis.source_evidence import EVIDENCE_REF

VALID_TAXONOMY_CLASSES = ("S1", "M1", "S2", "S3")
VALID_SUBTYPES = (
    "S1-A", "S1-B", "S1-C", "S1-D",
    "M1-A", "M1-B", "M1-C", "M1-D",
    "S2", "S3",
)
VALID_VERDICTS = ("supported", "contradicted", "insufficient")
VALID_FINAL_DECISIONS = ("confirmed", "refuted", "needs_human_review")
VALID_HARVESTER_CONFIDENCE = ("confident", "uncertain")


def parse_span(raw: str) -> tuple[str, int, int] | None:
    """Parse `rel/path:start-end` (or `rel/path:line`) into `(rel, lo, hi)`."""
    m = EVIDENCE_REF.match(str(raw or "").strip())
    if not m:
        return None
    rel = m.group(1).strip().replace("\\", "/").lstrip("./")
    lo = int(m.group(2))
    hi = int(m.group(3) or lo)
    if not rel or lo < 1 or hi < lo:
        return None
    return rel, lo, hi


def normalize_taxonomy(raw_class: Any, raw_subtype: Any = "") -> tuple[str, str]:
    """Normalize arbitrary class/subtype labels into canonical `(taxonomy_class, subtype)`."""
    sub = str(raw_subtype or "").strip().upper()
    cls = str(raw_class or "").strip().upper()
    if sub in VALID_SUBTYPES:
        derived_cls = sub.split("-", 1)[0]
        return derived_cls, sub
    if cls in VALID_SUBTYPES:
        return cls.split("-", 1)[0], cls
    if cls in VALID_TAXONOMY_CLASSES:
        default_sub = {"S1": "S1-C", "M1": "M1-A", "S2": "S2", "S3": "S3"}[cls]
        return cls, default_sub
    # Map legacy category names if present.
    legacy = str(raw_class or "").strip().lower()
    if legacy in {"hardcode", "shortcut", "cheat"}:
        return "S1", "S1-A"
    if legacy in {"stub", "fake", "noop"}:
        return "S1", "S1-B"
    if legacy in {"simplified", "simplification", "incomplete"}:
        return "S1", "S1-C"
    if legacy in {"merit", "highlight", "strength"}:
        return "M1", "M1-A"
    if legacy in {"concurrency", "security", "cve", "memory"}:
        return "S2", "S2"
    if legacy in {"bug", "contract", "logic"}:
        return "S3", "S3"
    return "S1", "S1-C"


def candidate_digest(item: dict[str, Any]) -> str:
    """Deterministic content hash for a candidate (independent of run-local IDs)."""
    canonical = {
        "taxonomy_class": str(item.get("taxonomy_class") or ""),
        "subtype": str(item.get("subtype") or ""),
        "location": str(item.get("location") or ""),
        "title": str(item.get("title") or ""),
        "description": str(item.get("description") or ""),
        "capability": str(item.get("capability") or ""),
        "baseline_exceeded": str(item.get("baseline_exceeded") or ""),
    }
    raw = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def resolve_enclosing_symbol(location: str, graph: dict[str, Any] | None) -> str:
    """Return the primary enclosing function qualified_symbol for `location`, or ''."""
    if not graph:
        return ""
    parsed = parse_span(location)
    if parsed is None:
        return ""
    rel, lo, hi = parsed
    best: tuple[int, str] | None = None
    for fn in (graph.get("functions") or {}).values():
        if fn.get("path") != rel:
            continue
        f_lo, f_hi = int(fn["start_line"]), int(fn["end_line"])
        if f_lo <= hi and lo <= f_hi:
            overlap = min(hi, f_hi) - max(lo, f_lo) + 1
            sym = str(fn.get("qualified_symbol") or fn.get("symbol") or "")
            cand = (overlap, sym)
            if best is None or cand[0] > best[0]:
                best = cand
    return best[1] if best else ""


def _char_bigrams(text: str) -> set[str]:
    norm = re.sub(r"[\s`\"'()\[\]{},.;:!?，。；：！？、\-_/\\]+", "", str(text or "").casefold())
    if len(norm) < 2:
        return {norm} if norm else set()
    return {norm[i:i + 2] for i in range(len(norm) - 1)}


def _ident_tokens(text: str) -> set[str]:
    return {t.casefold() for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", str(text or ""))}


def text_similarity(a: str, b: str) -> float:
    """Symmetric bigram + identifier Jaccard similarity in [0, 1]."""
    ba, bb = _char_bigrams(a), _char_bigrams(b)
    bg_sim = (len(ba & bb) / len(ba | bb)) if (ba and bb) else 0.0
    ia, ib = _ident_tokens(a), _ident_tokens(b)
    id_sim = (len(ia & ib) / len(ia | ib)) if (ia and ib) else 0.0
    return max(bg_sim, 0.7 * id_sim + 0.3 * bg_sim)


def span_overlap_ratio(loc_a: str, loc_b: str) -> float:
    """Line-interval Jaccard overlap on same file, or 0.0 if different files."""
    pa, pb = parse_span(loc_a), parse_span(loc_b)
    if pa is None or pb is None or pa[0] != pb[0]:
        return 0.0
    inter = max(0, min(pa[2], pb[2]) - max(pa[1], pb[1]) + 1)
    if inter == 0:
        return 0.0
    union = (pa[2] - pa[1] + 1) + (pb[2] - pb[1] + 1) - inter
    return inter / union if union > 0 else 0.0


def items_match_canonically(
    a: dict[str, Any],
    b: dict[str, Any],
    *,
    graph: dict[str, Any] | None = None,
    require_same_class: bool = True,
) -> tuple[bool, float]:
    """Determine whether two audit items describe the same canonical finding/merit.

    Allows wording and exact line-span boundary drift while preventing false merges
    of genuinely distinct findings in the same file.
    Returns `(matched, match_score)`.
    """
    cls_a = str(a.get("taxonomy_class") or "").upper()
    cls_b = str(b.get("taxonomy_class") or "").upper()
    if require_same_class and cls_a != cls_b:
        return False, 0.0

    loc_a = str(a.get("location") or "")
    loc_b = str(b.get("location") or "")
    pa, pb = parse_span(loc_a), parse_span(loc_b)
    if pa is None or pb is None or pa[0] != pb[0]:
        return False, 0.0

    sym_a = str(a.get("enclosing_symbol") or "") or resolve_enclosing_symbol(loc_a, graph)
    sym_b = str(b.get("enclosing_symbol") or "") or resolve_enclosing_symbol(loc_b, graph)
    same_sym = bool(sym_a and sym_b and sym_a == sym_b)

    ov = span_overlap_ratio(loc_a, loc_b)
    gap = max(0, max(pa[1], pb[1]) - min(pa[2], pb[2]) - 1)
    blob_a = f"{a.get('title', '')} {a.get('capability', '')} {a.get('description', '')}"
    blob_b = f"{b.get('title', '')} {b.get('capability', '')} {b.get('description', '')}"
    title_sim = text_similarity(str(a.get("title") or ""), str(b.get("title") or ""))
    full_sim = text_similarity(blob_a, blob_b)

    # Case 1: Same enclosing function + overlapping/near spans + compatible claim.
    # Require real span overlap (or high semantic similarity on tightly adjacent lines)
    # so distinct bugs inside a large dispatcher function (e.g., `fileread`, `handle_syscall`)
    # are never collapsed together, while allowing cross-lingual SARIF merges on narrow spans.
    shared_idents = _ident_tokens(blob_a) & _ident_tokens(blob_b)
    narrow_pair = (pa[2] - pa[1] <= 5) and (pb[2] - pb[1] <= 5)
    if same_sym and (ov > 0.0 or gap <= 12):
        if (
            (ov >= 0.35 and (full_sim >= 0.14 or title_sim >= 0.16))
            or (ov >= 0.30 and bool(shared_idents) and (full_sim >= 0.12 or len(shared_idents) >= 2 or narrow_pair))
            or (ov > 0.0 and (full_sim >= 0.30 or title_sim >= 0.35))
            or (ov == 0.0 and gap <= 10 and (title_sim >= 0.44 or full_sim >= 0.38))
        ):
            score = 0.45 * max(ov, 0.35) + 0.35 * full_sim + 0.20 * title_sim + 0.15
            return True, round(min(1.0, score), 4)

    # Case 2: Strong span overlap even if symbol parser missed macro/top-level span.
    if ov >= 0.45 and (full_sim >= 0.18 or title_sim >= 0.22):
        score = 0.50 * ov + 0.30 * full_sim + 0.20 * title_sim
        return True, round(min(1.0, score), 4)

    # Case 3: Same file, nearby lines (<= 12 lines apart), very high textual similarity.
    if gap <= 12 and (title_sim >= 0.46 or full_sim >= 0.40):
        score = 0.25 * (1.0 - gap / 25.0) + 0.45 * full_sim + 0.30 * title_sim
        return True, round(min(1.0, score), 4)

    # Case 4: File-level M1 merit with identical subtype and strong text overlap (never across distant defects!).
    sub_a = str(a.get("subtype") or "")
    sub_b = str(b.get("subtype") or "")
    if cls_a == "M1" and sub_a and sub_a == sub_b and full_sim >= 0.40:
        return True, round(min(1.0, 0.7 * full_sim + 0.3 * title_sim), 4)

    return False, 0.0


def _canonicalize_json_value(val: Any) -> Any:
    """Recursively canonicalize nested dicts/lists/primitives for deterministic occurrence hashing."""
    if val is None or isinstance(val, (bool, int, float, str)):
        return val
    if isinstance(val, dict):
        return {str(k): _canonicalize_json_value(val[k]) for k in sorted(val.keys(), key=lambda x: str(x))}
    if isinstance(val, (list, tuple)):
        return [_canonicalize_json_value(x) for x in val]
    if isinstance(val, set):
        items = [_canonicalize_json_value(x) for x in val]
        return sorted(items, key=lambda x: json.dumps(x, ensure_ascii=False, sort_keys=True))
    return str(val)


def _canonical_occurrence_key(item: dict[str, Any]) -> tuple:
    """Strict, input-order-independent canonical total-order sort key for a raw occurrence."""
    p = parse_span(str(item.get("location") or "")) or ("", 0, 0)
    cls = str(item.get("taxonomy_class") or "")
    sub = str(item.get("subtype") or "")
    pass_idx = item.get("stage1_pass_index")
    pass_k = int(pass_idx) if pass_idx is not None else -1
    ev_tuple = tuple(sorted(str(s).strip() for s in (item.get("stage1_evidence_spans") or []) if isinstance(s, str)))
    raw_full_payload = _canonicalize_json_value(item)
    raw_sha = hashlib.sha256(
        json.dumps(raw_full_payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return (
        cls,
        p[0],
        p[1],
        p[2],
        sub,
        candidate_digest(item),
        str(item.get("source_kind") or "llm_stage1"),
        str(item.get("source_name") or ""),
        str(item.get("view_kind") or "clean_base"),
        str(item.get("shard_id") or ""),
        pass_k,
        str(item.get("harvester_confidence") or "confident"),
        str(item.get("enclosing_symbol") or ""),
        str(item.get("doubt_note") or ""),
        ev_tuple,
        raw_sha,
    )


_LIFECYCLE_LEAK_CUES = (
    "泄漏", "未清理", "不清理", "无移除", "未移除", "未释放", "未回收", "孤儿", "残留",
    "leak", "reclaim", "cleanup", "unremoved", "never removed", "never reclaimed",
)
_GENERIC_UPPER_CONST_PREFIXES = (
    "PAGE_SIZE", "PIPE_MAX", "RING_BUFFER", "O_", "F_", "S_I", "MAP_", "PROT_",
    "EINVAL", "EPERM", "EBADF", "ENOENT", "ENOSYS", "EAGAIN", "EPIPE", "CLOCK_",
    "SIG", "IO_", "POLL", "EPOLL",
)


def _extract_lifecycle_containers(item: dict[str, Any]) -> set[str]:
    blob = f"{item.get('title', '')} {item.get('description', '')}"
    low = blob.lower()
    if not any(cue in low for cue in _LIFECYCLE_LEAK_CUES):
        return set()
    out: set[str] = set()
    for m in re.finditer(r"\b([A-Z][A-Z0-9_]{4,})\b", blob):
        tok = m.group(1)
        if "_" not in tok:
            continue
        if tok.startswith(_GENERIC_UPPER_CONST_PREFIXES):
            continue
        out.add(tok)
    return out


def _shared_lifecycle_container_pair(ci: dict[str, Any], cj: dict[str, Any]) -> set[str]:
    if ci.get("taxonomy_class") != cj.get("taxonomy_class") or ci.get("taxonomy_class") == "M1":
        return set()
    return _extract_lifecycle_containers(ci) & _extract_lifecycle_containers(cj)


def correlation_cluster_candidates(
    candidates: list[dict[str, Any]],
    *,
    graph: dict[str, Any] | None = None,
    max_cluster_span: int = 55,
    soft_negative_penalty: float = 0.35,
) -> tuple[list[list[dict[str, Any]]], dict[str, Any]]:
    """Permutation-invariant Constrained Signed-Graph Correlation Clustering.

    Freezes pairwise similarity scores on raw occurrences (never mutating spans mid-loop),
    defines the signed-edge disagreement objective:
        Phi(P) = sum_{(i,j) in E+, c(i)!=c(j)} w_ij^+  +  sum_{(i,j) in E-, c(i)==c(j)} w_ij^-
    with hard cannot-link constraints E^-_hard (cross-class, cross-file, or distant
    non-overlapping branches inside a dispatcher function) and bounded cluster span diameter,
    and performs deterministic agglomerative objective descent with canonical key tie-breaking.
    """
    n = len(candidates)
    if n == 0:
        return [], {"clustering_mode": "correlation", "input_count": 0, "cluster_count": 0, "disagreement_objective": 0.0}

    # Normalize & canonically order all occurrences so output is provably permutation-invariant.
    items: list[dict[str, Any]] = []
    for raw in candidates:
        it = dict(raw)
        cls, sub = normalize_taxonomy(it.get("taxonomy_class"), it.get("subtype"))
        it["taxonomy_class"] = cls
        it["subtype"] = sub
        if not it.get("enclosing_symbol"):
            it["enclosing_symbol"] = resolve_enclosing_symbol(str(it.get("location") or ""), graph)
        items.append(it)

    order = sorted(range(n), key=lambda idx: _canonical_occurrence_key(items[idx]))
    ordered = [items[idx] for idx in order]

    # Exact block decomposition by `(taxonomy_class, file)`: hard cannot-link edges separate
    # distinct classes and files, so solving per-block is 100% mathematically identical while
    # cutting O(N^3) agglomeration to O(sum_g n_g^3) (>100x faster on large repos).
    blocks: dict[tuple[str, str], list[int]] = {}
    for pos, it in enumerate(ordered):
        sp = parse_span(str(it.get("location") or ""))
        bkey = (it["taxonomy_class"], sp[0] if sp is not None else f"__invalid__:{pos}")
        blocks.setdefault(bkey, []).append(pos)

    grouped_items: list[list[dict[str, Any]]] = []
    pos_edge_total = 0.0
    disagreement = 0.0

    for bkey in sorted(blocks.keys()):
        b_indices = blocks[bkey]
        bn = len(b_indices)
        if bn == 1:
            grouped_items.append([ordered[b_indices[0]]])
            continue
        b_items = [ordered[k] for k in b_indices]
        b_keys = [_canonical_occurrence_key(it) for it in b_items]
        b_spans = [parse_span(str(it.get("location") or "")) for it in b_items]

        weights: list[list[float]] = [[0.0] * bn for _ in range(bn)]
        cannot_link: list[list[bool]] = [[False] * bn for _ in range(bn)]
        for i in range(bn):
            for j in range(i + 1, bn):
                ci, cj = b_items[i], b_items[j]
                pi, pj = b_spans[i], b_spans[j]
                cls_i = ci["taxonomy_class"]
                if pi is None or pj is None or pi[0] != pj[0]:
                    cannot_link[i][j] = cannot_link[j][i] = True
                    continue
                ok, sc = items_match_canonically(ci, cj, graph=graph, require_same_class=True)
                diam = max(pi[2], pj[2]) - min(pi[1], pj[1]) + 1
                shared_lc = _shared_lifecycle_container_pair(ci, cj)
                if ok and sc > 0.0:
                    weights[i][j] = weights[j][i] = float(sc)
                    pos_edge_total += float(sc)
                elif shared_lc and diam <= 160:
                    weights[i][j] = weights[j][i] = 0.78
                    pos_edge_total += 0.78
                else:
                    ov = span_overlap_ratio(str(ci.get("location") or ""), str(cj.get("location") or ""))
                    gap = max(0, max(pi[1], pj[1]) - min(pi[2], pj[2]) - 1)
                    if cls_i != "M1" and ((ov == 0.0 and gap > 12) or (diam > max_cluster_span and ov < 0.35)):
                        cannot_link[i][j] = cannot_link[j][i] = True
                    else:
                        weights[i][j] = weights[j][i] = -float(soft_negative_penalty)

        clusters: list[list[int]] = [[i] for i in range(bn)]

        def _cluster_span_ok(cl_a: list[int], cl_b: list[int]) -> bool:
            combined = cl_a + cl_b
            los = [b_spans[k][1] for k in combined if b_spans[k] is not None]
            his = [b_spans[k][2] for k in combined if b_spans[k] is not None]
            if not los:
                return True
            span_diam = max(his) - min(los) + 1
            if b_items[cl_a[0]]["taxonomy_class"] == "M1":
                syms = {str(b_items[k].get("enclosing_symbol") or "") for k in combined}
                if len(syms) == 1 and next(iter(syms)):
                    return True
                return span_diam <= 220
            # Allow lifecycle-paired acquire/drop spans sharing the exact same global container static (<=160 lines).
            if span_diam <= 160:
                csets = [_extract_lifecycle_containers(b_items[k]) for k in combined]
                if csets and set.intersection(*csets):
                    return True
            # Strictly enforce bounded span diameter for non-M1 clusters (no unbounded overlap chaining).
            return span_diam <= max_cluster_span

        while len(clusters) > 1:
            best_merge: tuple[float, float, tuple, tuple, int, int] | None = None
            m = len(clusters)
            for a_idx in range(m):
                cl_a = clusters[a_idx]
                for b_idx in range(a_idx + 1, m):
                    cl_b = clusters[b_idx]
                    blocked = False
                    pair_sum = 0.0
                    pos_pairs = 0
                    total_pairs = len(cl_a) * len(cl_b)
                    for i in cl_a:
                        for j in cl_b:
                            if cannot_link[i][j]:
                                blocked = True
                                break
                            w_ij = weights[i][j]
                            pair_sum += w_ij
                            if w_ij > 0.0:
                                pos_pairs += 1
                        if blocked:
                            break
                    if blocked or pair_sum <= 0.0 or (pos_pairs * 2 < total_pairs):
                        continue
                    if not _cluster_span_ok(cl_a, cl_b):
                        continue
                    avg_gain = pair_sum / total_pairs
                    key_a = min(b_keys[i] for i in cl_a)
                    key_b = min(b_keys[j] for j in cl_b)
                    cand_rank = (round(avg_gain, 6), round(pair_sum, 6), key_a, key_b)
                    if best_merge is None:
                        best_merge = (cand_rank[0], cand_rank[1], cand_rank[2], cand_rank[3], a_idx, b_idx)
                    else:
                        cur_best = (best_merge[0], best_merge[1], best_merge[2], best_merge[3])
                        if (cand_rank[0], cand_rank[1]) > (cur_best[0], cur_best[1]) or (
                            (cand_rank[0], cand_rank[1]) == (cur_best[0], cur_best[1])
                            and (cand_rank[2], cand_rank[3]) < (cur_best[2], cur_best[3])
                        ):
                            best_merge = (cand_rank[0], cand_rank[1], cand_rank[2], cand_rank[3], a_idx, b_idx)
            if best_merge is None:
                break
            _, _, _, _, a_i, b_i = best_merge
            clusters[a_i] = sorted(clusters[a_i] + clusters[b_i])
            clusters.pop(b_i)

        cl_id = [0] * bn
        for cid, cl in enumerate(clusters):
            for i in cl:
                cl_id[i] = cid
        for i in range(bn):
            for j in range(i + 1, bn):
                w_ij = weights[i][j]
                if w_ij > 0.0 and cl_id[i] != cl_id[j]:
                    disagreement += w_ij
                elif w_ij < 0.0 and cl_id[i] == cl_id[j]:
                    disagreement += abs(w_ij)
        for cl in clusters:
            grouped_items.append([b_items[i] for i in cl])

    return grouped_items, {
        "clustering_mode": "correlation",
        "input_count": n,
        "cluster_count": len(grouped_items),
        "positive_edge_weight_total": round(pos_edge_total, 4),
        "disagreement_objective": round(disagreement, 4),
    }


def _collect_cluster_witness_spans(members: list[dict[str, Any]]) -> list[str]:
    """Preserve the deduplicated union of Stage-1 witness spans across all cluster occurrences."""
    seen: set[str] = set()
    ordered_spans: list[str] = []
    for m in members:
        raw_list = list(m.get("stage1_evidence_spans") or [])
        loc = str(m.get("location") or "").strip()
        if loc and loc not in raw_list:
            raw_list.append(loc)
        for sp in raw_list:
            s = str(sp or "").strip()
            if s and parse_span(s) is not None and s not in seen:
                seen.add(s)
                ordered_spans.append(s)
    ordered_spans.sort(key=lambda s: parse_span(s) or ("", 0, 0))
    return ordered_spans


def canonical_merge_candidates(
    candidates: list[dict[str, Any]],
    *,
    graph: dict[str, Any] | None = None,
    total_stage1_passes: int | None = None,
    clustering_mode: str = "correlation",
) -> list[dict[str, Any]]:
    """Deduplicate & merge overlapping candidates across shards, Stage-1 passes, and plugins.

    Supports:
      - `clustering_mode="correlation"` (v4 default): Permutation-invariant constrained
        signed-graph correlation clustering with bounded span diameter & full witness-span
        preservation across all merged occurrences.
      - `clustering_mode="greedy_legacy"`: Legacy v3.4 sequential greedy merge for exact
        historical ledger replay parity.
    """
    merged: list[dict[str, Any]] = []
    llm_obs_by_idx: list[list[dict[str, Any]]] = []
    all_members_by_idx: list[list[dict[str, Any]]] = []

    if clustering_mode == "correlation":
        clusters, _diag = correlation_cluster_candidates(candidates, graph=graph)
        for cl_members in clusters:
            # Canonically order cluster members for strict full-output permutation invariance.
            cl_members = sorted(cl_members, key=_canonical_occurrence_key)
            llm_members = [m for m in cl_members if str(m.get("source_kind") or "llm_stage1") == "llm_stage1"]
            plugin_members = [m for m in cl_members if str(m.get("source_kind") or "").startswith("plugin_")]
            seed = dict(llm_members[0] if llm_members else cl_members[0])

            prov_list: list[dict[str, Any]] = []
            doubt_notes: list[str] = []
            has_confident = False
            for m in cl_members:
                pass_idx = m.get("stage1_pass_index")
                src_kind = str(m.get("source_kind") or "llm_stage1")
                prov_list.append({
                    "source_kind": src_kind,
                    "source_name": str(m.get("source_name") or "stage1"),
                    "stage1_pass_index": int(pass_idx) if pass_idx is not None else None,
                    "view_kind": str(m.get("view_kind") or ("plugin" if src_kind.startswith("plugin_") else "clean_base")),
                    "shard_id": str(m.get("shard_id") or ""),
                    "harvester_confidence": str(m.get("harvester_confidence") or "confident"),
                    "location": str(m.get("location") or ""),
                    "title": str(m.get("title") or ""),
                })
                dn = str(m.get("doubt_note") or "").strip()
                if dn and dn not in doubt_notes:
                    doubt_notes.append(dn)
                if str(m.get("harvester_confidence") or "confident") == "confident":
                    has_confident = True

            prov_list.sort(
                key=lambda s: (
                    s["source_kind"],
                    s["source_name"],
                    -1 if s["stage1_pass_index"] is None else s["stage1_pass_index"],
                    s["view_kind"],
                    s["shard_id"],
                    s["location"],
                    s["title"],
                    s["harvester_confidence"],
                )
            )
            doubt_notes.sort()

            if llm_members and plugin_members:
                seed["source_kind"] = "hybrid_plugin_and_llm"
            seed["provenance_sources"] = prov_list
            seed["doubt_notes"] = doubt_notes
            seed["harvester_confidence"] = "confident" if has_confident else "uncertain"

            # Keep representative `location` and `enclosing_symbol` paired; store span union separately!
            parsed_spans = [parse_span(str(m.get("location") or "")) for m in cl_members]
            valid_spans = [p for p in parsed_spans if p is not None]
            if valid_spans and len({p[0] for p in valid_spans}) == 1:
                lo_u = min(p[1] for p in valid_spans)
                hi_u = max(p[2] for p in valid_spans)
                seed["cluster_span_union"] = f"{valid_spans[0][0]}:{lo_u}-{hi_u}"
            else:
                seed["cluster_span_union"] = str(seed.get("location") or "")

            merged.append(seed)
            llm_obs_by_idx.append([dict(m) for m in llm_members])
            all_members_by_idx.append(cl_members)
    elif clustering_mode == "greedy_legacy":
        for raw in candidates:
            item = dict(raw)
            cls, sub = normalize_taxonomy(item.get("taxonomy_class"), item.get("subtype"))
            item["taxonomy_class"] = cls
            item["subtype"] = sub
            if not item.get("enclosing_symbol"):
                item["enclosing_symbol"] = resolve_enclosing_symbol(str(item.get("location") or ""), graph)
            pass_idx = item.get("stage1_pass_index")
            src_kind = str(item.get("source_kind") or "llm_stage1")
            src_entry = {
                "source_kind": src_kind,
                "source_name": str(item.get("source_name") or "stage1"),
                "stage1_pass_index": int(pass_idx) if pass_idx is not None else None,
                "view_kind": str(item.get("view_kind") or ("plugin" if src_kind.startswith("plugin_") else "clean_base")),
                "shard_id": str(item.get("shard_id") or ""),
                "harvester_confidence": str(item.get("harvester_confidence") or "confident"),
                "location": str(item.get("location") or ""),
                "title": str(item.get("title") or ""),
            }
            matched_idx: int | None = None
            best_score = 0.0
            for idx, existing in enumerate(merged):
                ok, sc = items_match_canonically(existing, item, graph=graph, require_same_class=True)
                if ok and sc > best_score:
                    best_score = sc
                    matched_idx = idx

            if matched_idx is None:
                item["provenance_sources"] = [src_entry]
                item["doubt_notes"] = [str(item["doubt_note"]).strip()] if str(item.get("doubt_note") or "").strip() else []
                merged.append(item)
                llm_obs_by_idx.append([dict(item)] if src_kind == "llm_stage1" else [])
                all_members_by_idx.append([dict(item)])
            else:
                ex = merged[matched_idx]
                ex.setdefault("provenance_sources", []).append(src_entry)
                dn = str(item.get("doubt_note") or "").strip()
                if dn and dn not in ex.setdefault("doubt_notes", []):
                    ex["doubt_notes"].append(dn)
                if src_kind == "llm_stage1":
                    llm_obs_by_idx[matched_idx].append(dict(item))
                all_members_by_idx[matched_idx].append(dict(item))
                if ex.get("source_kind", "").startswith("plugin_") and src_kind == "llm_stage1":
                    ex["title"] = item.get("title") or ex["title"]
                    ex["description"] = item.get("description") or ex["description"]
                    ex["subtype"] = item.get("subtype") or ex["subtype"]
                    if item.get("capability"):
                        ex["capability"] = item["capability"]
                    if item.get("baseline_exceeded"):
                        ex["baseline_exceeded"] = item["baseline_exceeded"]
                    ex["source_kind"] = "hybrid_plugin_and_llm"
                elif ex.get("source_kind") == "llm_stage1" and src_kind.startswith("plugin_"):
                    ex["source_kind"] = "hybrid_plugin_and_llm"
                pa, pb = parse_span(str(ex.get("location") or "")), parse_span(str(item.get("location") or ""))
                if pa and pb and pa[0] == pb[0] and span_overlap_ratio(ex.get("location", ""), item.get("location", "")) >= 0.25:
                    lo = min(pa[1], pb[1])
                    hi = max(pa[2], pb[2])
                    if hi - lo + 1 <= 45:
                        ex["location"] = f"{pa[0]}:{lo}-{hi}"
                if ex.get("harvester_confidence") == "uncertain" and item.get("harvester_confidence") == "confident":
                    ex["harvester_confidence"] = "confident"
    else:
        raise ValueError(f"Unknown clustering_mode: {clustering_mode!r}")

    # Finalize multi-pass frequency metadata, witness-span union & medoid canonical phrasing per cluster.
    for idx, it in enumerate(merged):
        prov = it.get("provenance_sources") or []
        passes_seen = sorted({
            int(s["stage1_pass_index"])
            for s in prov
            if s.get("stage1_pass_index") is not None
        })
        views_seen = sorted({
            str(s.get("view_kind") or "clean_base")
            for s in prov
            if s.get("view_kind")
        })
        has_plugin = any(str(s.get("source_kind") or "").startswith("plugin_") for s in prov)
        it["stage1_passes_seen"] = passes_seen
        it["stage1_pass_hits"] = len(passes_seen)
        it["stage1_view_kinds_seen"] = views_seen
        it["stage1_distinct_views_count"] = len(views_seen)
        it["has_plugin_corroboration"] = has_plugin
        # Preserve EVERY occurrence's witness set through merge (never lose spans on medoid swap!).
        it["stage1_evidence_spans"] = _collect_cluster_witness_spans(all_members_by_idx[idx])

        llm_obs_raw = llm_obs_by_idx[idx]
        # Collapse to at most ONE representative per distinct `stage1_pass_index` when multi-pass
        # (`len(passes_seen) >= 2` or `total_stage1_passes >= 2`), while keeping distinct shard/view
        # observations when running single-pass multi-view discovery (`M == 1`).
        is_multipass = (len(passes_seen) >= 2) or bool(total_stage1_passes and total_stage1_passes >= 2)
        per_pass_obs: list[dict[str, Any]] = []
        seen_pass_keys: set[Any] = set()
        for o in llm_obs_raw:
            pk = o.get("stage1_pass_index")
            if pk is not None and (is_multipass or clustering_mode == "greedy_legacy"):
                if pk in seen_pass_keys:
                    continue
                seen_pass_keys.add(pk)
            per_pass_obs.append(o)

        if len(per_pass_obs) >= 2:
            # Pick exact Fréchet medoid LLM observation (strict total-order deterministic tie-break).
            blobs = [
                f"{o.get('title', '')} {o.get('capability', '')} {o.get('description', '')}"
                for o in per_pass_obs
            ]
            best_pos = 0
            best_key: tuple | None = None
            for i in range(len(per_pass_obs)):
                sim_sum = sum(text_similarity(blobs[i], blobs[j]) for j in range(len(per_pass_obs)) if j != i)
                if clustering_mode == "greedy_legacy":
                    key: tuple = (round(sim_sum, 6), candidate_digest(per_pass_obs[i]))
                else:
                    key = (round(sim_sum, 6), candidate_digest(per_pass_obs[i]), _canonical_occurrence_key(per_pass_obs[i]))
                if best_key is None or key > best_key:
                    best_key = key
                    best_pos = i
            med = per_pass_obs[best_pos]
            it["merged_span"] = it.get("cluster_span_union") or it["location"]
            it["medoid_pass_index"] = med.get("stage1_pass_index")
            it["location"] = med.get("location") or it["location"]
            if clustering_mode != "greedy_legacy":
                # Keep `location` and `enclosing_symbol` strictly paired from the chosen medoid
                # (never falling back to a different seed occurrence's symbol when medoid has `""`!).
                if "enclosing_symbol" in med and med["enclosing_symbol"] is not None:
                    it["enclosing_symbol"] = str(med["enclosing_symbol"])
                else:
                    it["enclosing_symbol"] = resolve_enclosing_symbol(str(it.get("location") or ""), graph)
                it["view_kind"] = str(med.get("view_kind") or it.get("view_kind") or "clean_base")
            it["title"] = med.get("title") or it["title"]
            it["description"] = med.get("description") or it["description"]
            it["subtype"] = med.get("subtype") or it["subtype"]
            # Explicitly adopt medoid capability/baseline_exceeded (never leak stale fields from another pass!)
            it["capability"] = str(med.get("capability") or "")
            it["baseline_exceeded"] = str(med.get("baseline_exceeded") or "")

            # Strict doubt-presence threshold across distinct scheduled passes:
            # require >= ceil(sched_passes / 2) AND >= 2 passes when multi-pass (`sched_m >= 2`).
            pass_has_doubt: dict[Any, str] = {}
            for o in llm_obs_raw:
                pkey = o.get("stage1_pass_index") if (o.get("stage1_pass_index") is not None and is_multipass) else id(o)
                dn_o = str(o.get("doubt_note") or "").strip()
                if dn_o and pkey not in pass_has_doubt:
                    pass_has_doubt[pkey] = dn_o
            sched_m = max(int(total_stage1_passes or 0), len(passes_seen), len(per_pass_obs))
            doubt_req = max(2, (sched_m + 1) // 2) if (is_multipass or sched_m >= 2) else 1
            it["doubt_note_pass_count"] = len(pass_has_doubt)
            if len(pass_has_doubt) >= doubt_req:
                med_doubt = str(med.get("doubt_note") or "").strip()
                it["doubt_note"] = med_doubt or sorted(pass_has_doubt.values())[0]
            else:
                it["doubt_note"] = ""
        else:
            it["merged_span"] = it.get("cluster_span_union") or it["location"]
            it["medoid_pass_index"] = per_pass_obs[0].get("stage1_pass_index") if per_pass_obs else None
            if per_pass_obs:
                it["view_kind"] = str(per_pass_obs[0].get("view_kind") or it.get("view_kind") or "clean_base")
            # For a singleton in multi-pass mode (`total_stage1_passes >= 2`), suppress lone doubt unless M==1.
            if total_stage1_passes and total_stage1_passes >= 2 and not has_plugin:
                it["doubt_note_pass_count"] = 1 if (it.get("doubt_notes") or []) else 0
                it["doubt_note"] = ""
            else:
                it["doubt_note_pass_count"] = 1 if (it.get("doubt_notes") or []) else 0
                it["doubt_note"] = "；".join(it.get("doubt_notes") or [])

    # Assign deterministic canonical IDs ordered by (taxonomy_class, file, start_line, title).
    def _sort_key(it: dict[str, Any]) -> tuple:
        p = parse_span(str(it.get("location") or "")) or ("", 0, 0)
        cls_order = {"S1": 0, "M1": 1, "S2": 2, "S3": 3}.get(it["taxonomy_class"], 9)
        return (cls_order, p[0], p[1], p[2], str(it.get("title") or ""), candidate_digest(it))

    merged.sort(key=_sort_key)
    for idx, it in enumerate(merged, 1):
        it["candidate_id"] = f"cand-{idx:03d}"
        it["content_sha256"] = candidate_digest(it)
    return merged


def filter_stage1_consensus(
    merged: list[dict[str, Any]],
    *,
    total_passes: int = 1,
    min_s1_hits: int = 2,
    min_m1_hits: int = 2,
    always_keep_plugins: bool = True,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Filter multi-pass Stage-1 canonical clusters by consensus discovery frequency.

    When `total_passes <= 1`, returns `(merged, [])` unchanged.
    When `total_passes >= 2` (Dual-SC), retains candidates meeting class-specific pass
    consensus (`stage1_pass_hits >= min_{s1,m1}_hits`) OR corroborated by a deterministic
    static plugin, returning `(kept, dropped_low_freq)` with full audit transparency.
    """
    if total_passes <= 1:
        return list(merged), []

    kept: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    for it in merged:
        cls = str(it.get("taxonomy_class") or "S1").upper()
        hits = int(it.get("stage1_pass_hits") or 0)
        has_plugin = bool(it.get("has_plugin_corroboration"))
        thresh = min_m1_hits if cls == "M1" else min_s1_hits
        eff_thresh = min(thresh, total_passes)
        entry = dict(it)
        entry["stage1_total_passes"] = total_passes
        if (always_keep_plugins and has_plugin) or hits >= eff_thresh:
            kept.append(entry)
        else:
            dropped.append(entry)

    for idx, it in enumerate(kept, 1):
        it["candidate_id"] = f"cand-{idx:03d}"
    return kept, dropped
