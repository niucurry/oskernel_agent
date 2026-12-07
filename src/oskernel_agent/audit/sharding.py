"""Deterministic coverage-complete repository sharding over `repo_coverage` symbol graph.

Guarantees 100% implementation-file & function exposure across bounded, cohesive
shards — eliminating exploration-trajectory variance across repeated runs while
preserving exact host provenance (`file_sha256`, exact 1-based line ranges).
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from .symbol_fallback import build_audit_symbol_graph


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_lines_and_sha(repo: Path, rel: str) -> tuple[list[str], str]:
    p = (repo / rel).resolve()
    p.relative_to(repo.resolve())
    raw = p.read_bytes()
    return raw.decode("utf-8", errors="replace").splitlines(), _sha256_bytes(raw)


def _split_file_into_function_aligned_chunks(
    rel: str,
    total_lines: int,
    file_functions: list[dict[str, Any]],
    *,
    max_lines_per_chunk: int = 380,
) -> list[tuple[int, int, list[str]]]:
    """Split a file into contiguous, non-overlapping 1-based line chunks covering 1..total_lines.

    Prefers splitting cleanly between function boundaries so no function is arbitrarily
    bisected unless a single function exceeds `max_lines_per_chunk`.
    """
    if total_lines <= 0:
        return []
    fns = sorted(file_functions, key=lambda f: (int(f["start_line"]), int(f["end_line"])))
    if total_lines <= max_lines_per_chunk:
        syms = [str(f.get("qualified_symbol") or f["symbol"]) for f in fns]
        return [(1, total_lines, syms)]

    chunks: list[tuple[int, int, list[str]]] = []
    cur_start = 1
    while cur_start <= total_lines:
        ideal_end = min(total_lines, cur_start + max_lines_per_chunk - 1)
        if ideal_end == total_lines:
            cut_end = total_lines
        else:
            # Find the latest function boundary <= ideal_end and >= cur_start + max_lines_per_chunk // 3
            min_end = cur_start + max(40, max_lines_per_chunk // 3)
            cut_end = ideal_end
            for f in fns:
                f_lo, f_hi = int(f["start_line"]), int(f["end_line"])
                if f_lo <= ideal_end < f_hi:
                    # Splitting at ideal_end would bisect `f`; try cutting right before `f`.
                    if f_lo - 1 >= min_end:
                        cut_end = f_lo - 1
                    break
        covered_syms = [
            str(f.get("qualified_symbol") or f["symbol"])
            for f in fns
            if int(f["start_line"]) <= cut_end and cur_start <= int(f["end_line"])
        ]
        chunks.append((cur_start, cut_end, covered_syms))
        cur_start = cut_end + 1
    return chunks


def build_coverage_shards(
    repo: Path,
    *,
    scope_files: list[str] | tuple[str, ...] | None = None,
    graph: dict[str, Any] | None = None,
    max_lines_per_shard: int = 520,
    max_files_per_shard: int = 4,
    include_headers_with_functions: bool = False,
) -> dict[str, Any]:
    """Partition 100% of in-scope implementation files into deterministic, cohesive shards.

    Uses `repo_coverage` cross-file call adjacency + directory locality to pack closely
    related files into the same shard while enforcing strict per-shard line bounds.
    """
    root = repo.resolve()
    sym_graph = graph if graph is not None else build_audit_symbol_graph(root, scope_files=scope_files)
    files_meta: dict[str, dict[str, Any]] = sym_graph.get("files") or {}
    functions: dict[str, dict[str, Any]] = sym_graph.get("functions") or {}
    callees_map: dict[str, list[str]] = sym_graph.get("callees") or {}

    # Identify all target files to cover 100%.
    target_files: list[str] = []
    for rel, info in sorted(files_meta.items()):
        if int(info.get("total_lines") or 0) <= 0:
            continue
        if info.get("is_impl") or (include_headers_with_functions and int(info.get("function_count") or 0) > 0):
            target_files.append(rel)

    fns_by_file: dict[str, list[dict[str, Any]]] = {}
    for fn in functions.values():
        fns_by_file.setdefault(fn["path"], []).append(fn)

    # Undirected cross-file call adjacency for deterministic cohesive ordering.
    neighbors: dict[str, set[str]] = {rel: set() for rel in target_files}
    target_set = set(target_files)
    for caller_id, cids in callees_map.items():
        cp = functions[caller_id]["path"]
        if cp not in target_set:
            continue
        for cid in cids:
            tp = functions[cid]["path"]
            if tp in target_set and tp != cp:
                neighbors[cp].add(tp)
                neighbors[tp].add(cp)

    # Deterministically order files by cohesive clusters (directory + cross-file call neighbors).
    remaining = set(target_files)
    ordered_files: list[str] = []
    while remaining:
        if not ordered_files:
            nxt = sorted(remaining)[0]
        else:
            last = ordered_files[-1]
            last_dir = str(Path(last).parent)
            nbrs = neighbors.get(last, set()) & remaining
            if nbrs:
                nxt = sorted(nbrs, key=lambda r: (0 if str(Path(r).parent) == last_dir else 1, r))[0]
            else:
                same_dir = [r for r in remaining if str(Path(r).parent) == last_dir]
                nxt = sorted(same_dir)[0] if same_dir else sorted(remaining)[0]
        ordered_files.append(nxt)
        remaining.remove(nxt)

    # Split each file into function-aligned chunks <= max_lines_per_shard.
    units: list[dict[str, Any]] = []
    for rel in ordered_files:
        flines, fsha = _read_lines_and_sha(root, rel)
        total_l = len(flines)
        fchunks = _split_file_into_function_aligned_chunks(
            rel,
            total_l,
            fns_by_file.get(rel) or [],
            max_lines_per_chunk=min(max_lines_per_shard, 420),
        )
        for lo, hi, syms in fchunks:
            cross_nbrs = sorted(neighbors.get(rel, set()))[:6]
            units.append({
                "path": rel,
                "file_sha256": fsha,
                "start_line": lo,
                "end_line": hi,
                "line_count": hi - lo + 1,
                "symbols": syms,
                "cross_file_neighbors": cross_nbrs,
            })

    # Pack contiguous units greedily into bounded shards.
    shards: list[dict[str, Any]] = []
    cur_units: list[dict[str, Any]] = []
    cur_lines = 0
    cur_files: set[str] = set()

    def _flush() -> None:
        nonlocal cur_units, cur_lines, cur_files
        if not cur_units:
            return
        sid = f"shard-{len(shards) + 1:02d}"
        shard_paths = list(dict.fromkeys(u["path"] for u in cur_units))
        cross_summary: list[str] = []
        seen_cs: set[str] = set()
        for u in cur_units:
            for nb in u["cross_file_neighbors"]:
                if nb not in shard_paths and nb not in seen_cs:
                    seen_cs.add(nb)
                    cross_summary.append(nb)
        shards.append({
            "shard_id": sid,
            "files": shard_paths,
            "chunks": cur_units,
            "total_lines": cur_lines,
            "external_repo_neighbors": cross_summary[:8],
        })
        cur_units = []
        cur_lines = 0
        cur_files = set()

    for u in units:
        would_exceed_lines = cur_units and (cur_lines + u["line_count"] > max_lines_per_shard)
        would_exceed_files = cur_units and (u["path"] not in cur_files and len(cur_files) >= max_files_per_shard)
        if would_exceed_lines or would_exceed_files:
            _flush()
        cur_units.append(u)
        cur_lines += u["line_count"]
        cur_files.add(u["path"])
    _flush()

    # Build exact host exposure audit (100% deterministic coverage proof).
    exposed_files: dict[str, dict[str, Any]] = {}
    for sh in shards:
        for ch in sh["chunks"]:
            entry = exposed_files.setdefault(
                ch["path"],
                {"path": ch["path"], "sha256": ch["file_sha256"], "ranges": [], "lines": 0},
            )
            entry["ranges"].append([ch["start_line"], ch["end_line"]])
            entry["lines"] += ch["line_count"]

    total_impl_lines = sum(int(files_meta[r]["total_lines"]) for r in target_files)
    exposed_impl_lines = sum(e["lines"] for e in exposed_files.values())
    total_impl_fns = sum(len(fns_by_file.get(r) or []) for r in target_files)

    exposure_audit = {
        "evidence_source": "host_deterministic_coverage_shards",
        "target_impl_files": len(target_files),
        "exposed_impl_files": len(exposed_files),
        "impl_file_exposure_recall": round(len(exposed_files) / len(target_files), 4) if target_files else 1.0,
        "target_impl_lines": total_impl_lines,
        "exposed_impl_lines": exposed_impl_lines,
        "impl_line_exposure_recall": round(exposed_impl_lines / total_impl_lines, 4) if total_impl_lines else 1.0,
        "target_impl_functions": total_impl_fns,
        "shard_count": len(shards),
        "max_shard_lines": max((s["total_lines"] for s in shards), default=0),
        "files": [exposed_files[k] for k in sorted(exposed_files)],
    }

    return {
        "repo_path": str(root),
        "graph": sym_graph,
        "shards": shards,
        "exposure_audit": exposure_audit,
        "manifest_files": target_files,
    }


def render_shard_for_prompt(repo: Path, shard: dict[str, Any]) -> str:
    """Render one deterministic shard with exact 1-based line numbers and SHA check."""
    root = repo.resolve()
    blocks: list[str] = []
    for ch in shard.get("chunks") or []:
        rel = ch["path"]
        lo, hi = int(ch["start_line"]), int(ch["end_line"])
        flines, fsha = _read_lines_and_sha(root, rel)
        if fsha != ch["file_sha256"]:
            raise ValueError(f"Frozen source drift on {rel}: {fsha} != {ch['file_sha256']}")
        syms = ", ".join((ch.get("symbols") or [])[:12])
        hdr = f"=== {rel}:{lo}-{hi} (lines={hi - lo + 1}; symbols=[{syms}]) ==="
        body = "\n".join(f"{ln:4d}: {flines[ln - 1]}" for ln in range(lo, hi + 1))
        blocks.append(hdr + "\n" + body)
    nbrs = shard.get("external_repo_neighbors") or []
    if nbrs:
        blocks.append(
            "【跨分片同仓关联文件提示（如需核实其内部实现，请写入 doubt_note 交由第二阶段跨文件切片核验）】\n"
            + ", ".join(nbrs)
        )
    return "\n\n".join(blocks)
