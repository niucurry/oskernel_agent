"""Deterministic coverage-complete repository sharding over `repo_coverage` symbol graph.

Guarantees 100% implementation-file & executable/scoped-header exposure across bounded,
cohesive shards — eliminating exploration-trajectory variance across repeated runs while
preserving exact host provenance (`file_sha256`, exact 1-based line ranges) and attaching
bounded read-only local header macro/constant/struct appendices to C shards.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .symbol_fallback import build_audit_symbol_graph

_LOCAL_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+\.h(?:pp)?)[>"]')
_HEADER_MACRO_DECL_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]{2,})\b")
_HEADER_TYPE_START_RE = re.compile(
    r"^\s*(?:typedef\s+(?:struct|enum|union)\b|(?:struct|enum|union)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{|typedef\s+.+\s+([A-Za-z_][A-Za-z0-9_]*)\s*;)"
)
_IDENT_TOK_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\b")
_SKIP_APPENDIX_DIRS = frozenset({
    ".git", "node_modules", "__pycache__", "target", "build", "dist",
    "vendor", "third_party", "test", "tests", "examples", "doc", "docs",
})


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
            min_end = cur_start + max(40, max_lines_per_chunk // 3)
            cut_end = ideal_end
            for f in fns:
                f_lo, f_hi = int(f["start_line"]), int(f["end_line"])
                if f_lo <= ideal_end < f_hi:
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


def extract_local_header_appendix_for_c_chunks(
    repo: Path,
    chunks: list[dict[str, Any]],
    *,
    manifest_set: set[str],
    max_appendix_lines: int = 60,
) -> list[dict[str, Any]]:
    """Build a compact read-only local header macro/constant/struct appendix (`<= 60` lines) for `.c` chunks.

    Only collects declarations from `.h`/`.hpp` files outside the current shard's delivered files
    whose macro/type/field identifiers are directly referenced in the shard's C code.
    """
    if max_appendix_lines <= 0:
        return []
    root = repo.resolve()
    c_chunks = [ch for ch in chunks if str(ch.get("path") or "").endswith((".c", ".cc", ".cpp"))]
    if not c_chunks:
        return []

    shard_files = {str(ch["path"]) for ch in chunks if ch.get("path")}
    referenced_idents: set[str] = set()
    include_basenames: list[str] = []
    c_dirs: list[Path] = []

    for ch in c_chunks:
        rel = str(ch["path"])
        c_dir = Path(rel).parent
        if c_dir not in c_dirs:
            c_dirs.append(c_dir)
        try:
            flines, _ = _read_lines_and_sha(root, rel)
        except (OSError, ValueError):
            continue
        for hdr_ln in flines[:90]:
            im = _LOCAL_INCLUDE_RE.match(hdr_ln)
            if im:
                inc_norm = im.group(1).strip().replace("\\", "/")
                if inc_norm not in include_basenames:
                    include_basenames.append(inc_norm)
        lo = max(1, int(ch["start_line"]))
        hi = min(len(flines), int(ch["end_line"]))
        for ln_txt in flines[lo - 1 : hi]:
            for tm in _IDENT_TOK_RE.finditer(ln_txt):
                referenced_idents.add(tm.group(1))

    if not referenced_idents:
        return []

    # Discover candidate local headers (prioritize explicitly `#include`d & same/parent directory headers).
    all_repo_headers: list[str] = []
    for hp in sorted(root.rglob("*.h*")):
        if not hp.is_file() or hp.is_symlink() or hp.suffix.lower() not in {".h", ".hpp"}:
            continue
        rel_h = hp.relative_to(root)
        if any(p.casefold() in _SKIP_APPENDIX_DIRS for p in rel_h.parts[:-1]):
            continue
        rel_s = rel_h.as_posix()
        if rel_s not in shard_files:
            all_repo_headers.append(rel_s)

    if not all_repo_headers:
        return []

    def _hdr_priority(h_rel: str) -> tuple[int, int, str]:
        hp = Path(h_rel)
        inc_hit = any(h_rel.endswith(inc) or hp.name == Path(inc).name for inc in include_basenames)
        near_dir = any(
            hp.parent == cd or hp.parent.parent == cd.parent
            for cd in c_dirs
        )
        return (0 if inc_hit else 1, 0 if near_dir else 1, h_rel)

    cand_headers = sorted(all_repo_headers, key=_hdr_priority)[:18]
    appendix_entries: list[dict[str, Any]] = []
    rem = int(max_appendix_lines)

    for h_rel in cand_headers:
        if rem <= 2:
            break
        try:
            hlines, hsha = _read_lines_and_sha(root, h_rel)
        except (OSError, ValueError):
            continue
        n = len(hlines)
        idx = 0
        while idx < n and rem > 0:
            line = hlines[idx]
            mm = _HEADER_MACRO_DECL_RE.match(line)
            if mm:
                mname = mm.group(1)
                end_idx = idx
                while end_idx + 1 < n and hlines[end_idx].rstrip().endswith("\\") and (end_idx - idx) < 25:
                    end_idx += 1
                span_len = end_idx - idx + 1
                if mname in referenced_idents and span_len <= min(12, rem):
                    appendix_entries.append({
                        "path": h_rel,
                        "file_sha256": hsha,
                        "start_line": idx + 1,
                        "end_line": end_idx + 1,
                        "symbol": mname,
                        "kind": "macro_or_const",
                        "in_manifest": h_rel in manifest_set,
                    })
                    rem -= span_len
                idx = end_idx + 1
                continue

            tm = _HEADER_TYPE_START_RE.match(line)
            if tm:
                end_idx = idx
                depth = 0
                seen_brace = False
                while end_idx < min(n, idx + 24):
                    cur = re.sub(r"//.*$", "", hlines[end_idx])
                    depth += cur.count("{") - cur.count("}")
                    if "{" in cur:
                        seen_brace = True
                    if (seen_brace and depth <= 0 and ";" in cur) or (not seen_brace and ";" in cur):
                        break
                    end_idx += 1
                end_idx = min(n - 1, end_idx)
                block_txt = "\n".join(hlines[idx : end_idx + 1])
                block_idents = {m.group(1) for m in _IDENT_TOK_RE.finditer(block_txt)}
                span_len = end_idx - idx + 1
                if (block_idents & referenced_idents) and span_len <= min(18, rem):
                    sym_lbl = tm.group(1) or tm.group(2) or "type_decl"
                    appendix_entries.append({
                        "path": h_rel,
                        "file_sha256": hsha,
                        "start_line": idx + 1,
                        "end_line": end_idx + 1,
                        "symbol": sym_lbl,
                        "kind": "type_decl",
                        "in_manifest": h_rel in manifest_set,
                    })
                    rem -= span_len
                idx = max(idx + 1, end_idx + 1)
                continue
            idx += 1

    return appendix_entries


def render_readonly_header_appendix(repo: Path, appendix: list[dict[str, Any]]) -> str:
    """Render bounded read-only local header macro/constant/struct declarations (`<= 60` lines)."""
    if not appendix:
        return ""
    root = repo.resolve()
    lines_out = [
        "=== [READ-ONLY LOCAL HEADER APPENDIX — constants/macros/types for reference only; primary location must remain in manifest] ==="
    ]
    for ent in appendix:
        rel = ent["path"]
        lo, hi = int(ent["start_line"]), int(ent["end_line"])
        flines, fsha = _read_lines_and_sha(root, rel)
        if fsha != ent["file_sha256"]:
            raise ValueError(f"Frozen header drift on {rel}: {fsha} != {ent['file_sha256']}")
        lines_out.append(f"--- [READ-ONLY HEADER] {rel}:{lo}-{hi} ({ent.get('kind', 'decl')}:{ent.get('symbol', '')}) ---")
        for ln in range(lo, hi + 1):
            lines_out.append(f"{ln:4d}: {flines[ln - 1]}")
    return "\n".join(lines_out)


def build_coverage_shards(
    repo: Path,
    *,
    scope_files: list[str] | tuple[str, ...] | None = None,
    graph: dict[str, Any] | None = None,
    max_lines_per_shard: int = 520,
    max_files_per_shard: int = 4,
    include_headers_with_functions: bool = False,
    enable_header_sharding: bool = False,
    attach_local_header_appendix: bool = False,
    max_header_appendix_lines: int = 60,
) -> dict[str, Any]:
    """Partition 100% of in-scope implementation (and eligible header) files into deterministic shards.

    When `enable_header_sharding=True` (v5.0 Pillar A / U1):
      - Any `.h`/`.hpp` file explicitly listed in `scope_files`, OR containing executable logic
        (`inline` functions or function-like `#define` macros with control flow, boolean
        short-circuiting, comparisons, or pointer arithmetic), becomes a first-class shard target
        legally anchorable in `_location_in_shard`.
      - Exposure telemetry is versioned (`host_deterministic_coverage_shards_v5`) with explicit
        `empty_scope` reporting and separated implementation vs executable-header counts.
    """
    root = repo.resolve()
    sym_graph = graph if graph is not None else build_audit_symbol_graph(root, scope_files=scope_files)
    files_meta: dict[str, dict[str, Any]] = sym_graph.get("files") or {}
    functions: dict[str, dict[str, Any]] = sym_graph.get("functions") or {}
    callees_map: dict[str, list[str]] = sym_graph.get("callees") or {}

    explicit_scope_set: set[str] = set()
    if scope_files is not None:
        for raw in scope_files:
            norm = str(raw).replace("\\", "/").lstrip("./")
            if norm:
                explicit_scope_set.add(norm)

    # Identify all target files to cover 100%.
    target_files: list[str] = []
    target_impl_only: list[str] = []
    target_header_only: list[str] = []
    for rel, info in sorted(files_meta.items()):
        if int(info.get("total_lines") or 0) <= 0:
            continue
        is_impl = bool(info.get("is_impl"))
        is_hdr = bool(info.get("is_header")) or Path(rel).suffix.lower() in {".h", ".hpp"}
        hdr_eligible = False
        if is_hdr:
            if include_headers_with_functions and int(info.get("function_count") or 0) > 0:
                hdr_eligible = True
            elif enable_header_sharding and (
                rel in explicit_scope_set
                or bool(info.get("has_executable_header_logic"))
                or int(info.get("function_count") or 0) > 0
            ):
                hdr_eligible = True
        if is_impl or hdr_eligible:
            target_files.append(rel)
            if is_impl:
                target_impl_only.append(rel)
            else:
                target_header_only.append(rel)

    fns_by_file: dict[str, list[dict[str, Any]]] = {}
    for fn in functions.values():
        fns_by_file.setdefault(fn["path"], []).append(fn)

    # Undirected cross-file call & local-header adjacency for deterministic cohesive ordering.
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

    if enable_header_sharding and target_header_only:
        hdr_by_name = {Path(h).name: h for h in target_header_only}
        for rel in target_impl_only:
            try:
                flines, _ = _read_lines_and_sha(root, rel)
            except (OSError, ValueError):
                continue
            for ln_txt in flines[:90]:
                im = _LOCAL_INCLUDE_RE.match(ln_txt)
                if im:
                    hname = Path(im.group(1)).name
                    if hname in hdr_by_name and hdr_by_name[hname] != rel:
                        th = hdr_by_name[hname]
                        neighbors[rel].add(th)
                        neighbors[th].add(rel)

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
        appendix = (
            extract_local_header_appendix_for_c_chunks(
                root,
                cur_units,
                manifest_set=target_set,
                max_appendix_lines=max_header_appendix_lines,
            )
            if attach_local_header_appendix
            else []
        )
        shards.append({
            "shard_id": sid,
            "files": shard_paths,
            "chunks": cur_units,
            "total_lines": cur_lines,
            "external_repo_neighbors": cross_summary[:8],
            "readonly_header_appendix": appendix,
            "readonly_header_appendix_lines": sum(
                int(a["end_line"]) - int(a["start_line"]) + 1 for a in appendix
            ),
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

    total_target_lines = sum(int(files_meta[r]["total_lines"]) for r in target_files)
    exposed_target_lines = sum(e["lines"] for e in exposed_files.values())
    total_target_fns = sum(len(fns_by_file.get(r) or []) for r in target_files)
    empty_scope = len(target_files) == 0

    if enable_header_sharding or attach_local_header_appendix:
        file_recall: float | None = None if empty_scope else round(len(exposed_files) / len(target_files), 4)
        line_recall: float | None = None if total_target_lines == 0 else round(exposed_target_lines / total_target_lines, 4)
        ev_src = "host_deterministic_coverage_shards_v5"
    else:
        file_recall = round(len(exposed_files) / len(target_files), 4) if target_files else 1.0
        line_recall = round(exposed_target_lines / total_target_lines, 4) if total_target_lines else 1.0
        ev_src = "host_deterministic_coverage_shards"

    exposure_audit = {
        "evidence_source": ev_src,
        "empty_scope": empty_scope,
        "target_impl_files": len(target_files),
        "target_impl_only_files": len(target_impl_only),
        "target_executable_or_scoped_header_files": len(target_header_only),
        "exposed_impl_files": len(exposed_files),
        "impl_file_exposure_recall": file_recall,
        "target_impl_lines": total_target_lines,
        "exposed_impl_lines": exposed_target_lines,
        "impl_line_exposure_recall": line_recall,
        "target_impl_functions": total_target_fns,
        "shard_count": len(shards),
        "max_shard_lines": max((s["total_lines"] for s in shards), default=0),
        "readonly_header_appendix_total_lines": sum(
            int(s.get("readonly_header_appendix_lines") or 0) for s in shards
        ),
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
    """Render one deterministic shard with exact 1-based line numbers, SHA check, and optional read-only header appendix."""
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
    appendix = shard.get("readonly_header_appendix") or []
    if appendix:
        blocks.append(render_readonly_header_appendix(root, appendix))
    nbrs = shard.get("external_repo_neighbors") or []
    if nbrs:
        blocks.append(
            "【跨分片同仓关联文件提示（如需核实其内部实现，请写入 doubt_note 交由第二阶段跨文件切片核验）】\n"
            + ", ".join(nbrs)
        )
    return "\n\n".join(blocks)
