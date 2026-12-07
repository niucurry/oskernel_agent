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


def canonical_merge_candidates(
    candidates: list[dict[str, Any]],
    *,
    graph: dict[str, Any] | None = None,
    total_stage1_passes: int | None = None,
) -> list[dict[str, Any]]:
    """Deduplicate & merge overlapping candidates across shards, Stage-1 passes, and plugins.

    Tracks Stage-1 multi-pass discovery frequency (`stage1_passes_seen`, `stage1_pass_hits`)
    and selects the **medoid** (centroid) LLM candidate phrasing when multiple Stage-1 passes
    discover the same canonical issue/merit, suppressing single-pass idiosyncratic wording or
    spurious `doubt_note` drift.
    """
    merged: list[dict[str, Any]] = []
    llm_obs_by_idx: list[list[dict[str, Any]]] = []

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
        else:
            ex = merged[matched_idx]
            ex.setdefault("provenance_sources", []).append(src_entry)
            dn = str(item.get("doubt_note") or "").strip()
            if dn and dn not in ex.setdefault("doubt_notes", []):
                ex["doubt_notes"].append(dn)
            if src_kind == "llm_stage1":
                llm_obs_by_idx[matched_idx].append(dict(item))
            # Prefer LLM-written rich description over terse static-scanner stub while preserving plugin provenance!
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
            # Expand merged span slightly only when spans genuinely overlap and stay localized.
            pa, pb = parse_span(str(ex.get("location") or "")), parse_span(str(item.get("location") or ""))
            if pa and pb and pa[0] == pb[0] and span_overlap_ratio(ex.get("location", ""), item.get("location", "")) >= 0.25:
                lo = min(pa[1], pb[1])
                hi = max(pa[2], pb[2])
                if hi - lo + 1 <= 45:
                    ex["location"] = f"{pa[0]}:{lo}-{hi}"
            if ex.get("harvester_confidence") == "uncertain" and item.get("harvester_confidence") == "confident":
                ex["harvester_confidence"] = "confident"

    # Finalize multi-pass frequency metadata & medoid canonical phrasing per cluster.
    for idx, it in enumerate(merged):
        prov = it.get("provenance_sources") or []
        passes_seen = sorted({
            int(s["stage1_pass_index"])
            for s in prov
            if s.get("stage1_pass_index") is not None
        })
        has_plugin = any(str(s.get("source_kind") or "").startswith("plugin_") for s in prov)
        it["stage1_passes_seen"] = passes_seen
        it["stage1_pass_hits"] = len(passes_seen)
        it["has_plugin_corroboration"] = has_plugin

        llm_obs_raw = llm_obs_by_idx[idx]
        # Collapse to at most ONE representative per distinct `stage1_pass_index` so a single pass
        # emitting multiple fragments cannot double-weight the medoid!
        per_pass_obs: list[dict[str, Any]] = []
        seen_pass_keys: set[Any] = set()
        for o in llm_obs_raw:
            pk = o.get("stage1_pass_index")
            if pk is not None:
                if pk in seen_pass_keys:
                    continue
                seen_pass_keys.add(pk)
            per_pass_obs.append(o)

        if len(per_pass_obs) >= 2:
            # Pick medoid LLM observation across distinct passes (deterministic tie-break via digest).
            blobs = [
                f"{o.get('title', '')} {o.get('capability', '')} {o.get('description', '')}"
                for o in per_pass_obs
            ]
            best_pos = 0
            best_key = (-1.0, "")
            for i in range(len(per_pass_obs)):
                sim_sum = sum(text_similarity(blobs[i], blobs[j]) for j in range(len(per_pass_obs)) if j != i)
                key = (round(sim_sum, 6), candidate_digest(per_pass_obs[i]))
                if key > best_key:
                    best_key = key
                    best_pos = i
            med = per_pass_obs[best_pos]
            it["merged_span"] = it["location"]
            it["medoid_pass_index"] = med.get("stage1_pass_index")
            it["location"] = med.get("location") or it["location"]
            it["title"] = med.get("title") or it["title"]
            it["description"] = med.get("description") or it["description"]
            it["subtype"] = med.get("subtype") or it["subtype"]
            # Explicitly adopt medoid capability/baseline_exceeded (never leak stale fields from another pass!)
            it["capability"] = str(med.get("capability") or "")
            it["baseline_exceeded"] = str(med.get("baseline_exceeded") or "")

            # Strict doubt-presence threshold across distinct scheduled passes:
            # require >= ceil(sched_passes / 2) AND >= 2 passes when multi-pass (`M >= 2`).
            pass_has_doubt: dict[Any, str] = {}
            for o in llm_obs_raw:
                pkey = o.get("stage1_pass_index") if o.get("stage1_pass_index") is not None else id(o)
                dn_o = str(o.get("doubt_note") or "").strip()
                if dn_o and pkey not in pass_has_doubt:
                    pass_has_doubt[pkey] = dn_o
            sched_m = max(int(total_stage1_passes or 0), len(passes_seen), len(per_pass_obs))
            doubt_req = max(2, (sched_m + 1) // 2) if sched_m >= 2 else 1
            it["doubt_note_pass_count"] = len(pass_has_doubt)
            if len(pass_has_doubt) >= doubt_req:
                med_doubt = str(med.get("doubt_note") or "").strip()
                it["doubt_note"] = med_doubt or next(iter(pass_has_doubt.values()))
            else:
                it["doubt_note"] = ""
        else:
            it["merged_span"] = it["location"]
            it["medoid_pass_index"] = per_pass_obs[0].get("stage1_pass_index") if per_pass_obs else None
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
        return (cls_order, p[0], p[1], p[2], str(it.get("title") or ""))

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
