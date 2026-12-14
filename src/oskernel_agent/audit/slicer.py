"""Reserved-Quota Host Source Slicer (v2) with Mixed-Case Macro & IDF Peer Resolution.

Fixes the two root-cause slicing regressions diagnosed on FreeRTOS `queue.c`
(`dev-proto-branch-holdout-freertos-20261127`):
  1. **Mixed-case macro/constant blind spot**: v1 only matched ALL_CAPS tokens
     (`[A-Z][A-Z0-9_]{3,}`), missing Hungarian-notation C macros such as
     `errQUEUE_FULL`, `errQUEUE_EMPTY`, `pdFAIL`, `queueINT8_MAX`, `portMAX_DELAY`.
     v2 resolves both ALL_CAPS and mixed-case prefix macros (`#define`, `const`, `enum`)
     across headers & the target file with a dedicated reserved line quota.
  2. **Same-file generic peer crowding**: v1 sorted all priority-2 slices by
     `start_line` ascending, allowing unrelated top-of-file functions in giant files
     (e.g. `queue.c:303-637`) to consume the entire 360-line budget and evict cross-file
     callees, callers, header macros, and nearby same-file registry/helper peers.
     v2 allocates explicit role-reserved quotas (Enclosing -> Imports+Macros ->
     Cross-File/Named Callees -> Callers -> Relevance/IDF-ranked Same-File Peers)
     and ranks peers by descending relevance score instead of `start_line`.
"""
from __future__ import annotations

import hashlib
import math
import re
import tomllib
from pathlib import Path
from typing import Any

from .schema import parse_span

_IDENT_STOPWORDS = frozenset({
    "if", "else", "for", "while", "do", "switch", "case", "default", "break",
    "continue", "return", "goto", "struct", "union", "enum", "typedef", "static",
    "inline", "extern", "const", "volatile", "void", "char", "short", "int",
    "long", "signed", "unsigned", "float", "double", "sizeof", "bool", "true",
    "false", "NULL", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t",
    "int16_t", "int32_t", "int64_t", "size_t", "ssize_t", "uintptr_t",
    "BaseType_t", "UBaseType_t", "TickType_t", "StackType_t",
    "fn", "let", "mut", "pub", "use", "mod", "impl", "trait", "in",
    "match", "loop", "where", "type", "self", "Self", "super", "crate", "ref",
    "move", "async", "await", "unsafe", "as", "Some", "None", "Ok", "Err",
    "Result", "Option", "Vec", "Arc", "Box", "Cow", "String", "usize", "isize",
    "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "str",
    "bug", "stub", "concurrency", "contract", "finding", "supported", "contradicted",
})

_STD_RUST_CRATES = frozenset({"core", "alloc", "std"})

# Matches ALL_CAPS macros (e.g., PORT_SETUP_CONTEXT, MUTABLE_STATUS_BITS) AND
# Hungarian/mixed-case C macros (e.g., errQUEUE_FULL, pdFAIL, queueINT8_MAX, configASSERT).
_MACRO_TOKEN_RE = re.compile(
    r"\b(?:[A-Z][A-Z0-9_]{3,}|[a-z]{1,8}[A-Z][A-Z0-9_]{2,}[A-Za-z0-9_]*)\b"
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_file_lines(repo: Path, rel: str) -> tuple[list[str], str]:
    p = (repo / rel).resolve()
    p.relative_to(repo.resolve())
    raw = p.read_bytes()
    return raw.decode("utf-8", errors="replace").splitlines(), _sha256_bytes(raw)


def _extract_identifiers(text: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for tok in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b", text or ""):
        if tok in _IDENT_STOPWORDS or tok in seen:
            continue
        seen.add(tok)
        out.append(tok)
    return out


def _expand_doc_comment_above(lines: list[str], start_line: int, max_above: int = 12) -> int:
    cur = start_line
    steps = 0
    in_block = False
    while cur > 1 and steps < max_above:
        prev = lines[cur - 2].strip()
        if not prev:
            break
        if prev.startswith(("//", "///", "//!", "/*", "*", "*/", "#[")):
            if prev.endswith("*/") and not prev.startswith("/*"):
                in_block = True
            elif prev.startswith("/*"):
                in_block = False
            cur -= 1
            steps += 1
        elif in_block:
            cur -= 1
            steps += 1
        else:
            break
    return cur


def _extract_top_imports_range(lines: list[str], is_rust: bool) -> tuple[int, int] | None:
    first_imp = None
    last_imp = None
    in_use_brace = False
    for idx in range(1, min(len(lines), 80) + 1):
        s = lines[idx - 1].strip()
        if is_rust:
            if in_use_brace:
                last_imp = idx
                if "}" in s and ";" in s:
                    in_use_brace = False
                continue
            if s.startswith(("use ", "pub use ", "extern crate ")):
                first_imp = first_imp or idx
                last_imp = idx
                if "{" in s and ";" not in s:
                    in_use_brace = True
            elif first_imp is not None and s and not s.startswith(("//", "#[", "/*")):
                break
        else:
            if s.startswith("#include"):
                first_imp = first_imp or idx
                last_imp = idx
            elif first_imp is not None and s and not s.startswith(("//", "/*", "*", "*/", "#if", "#el", "#en", "#def")):
                break
    if first_imp is None or last_imp is None:
        return None
    return first_imp, min(last_imp, first_imp + 24)


_CARGO_NAME_CACHE: dict[str, set[str]] = {}


def _get_cached_cargo_crate_names(repo: Path) -> set[str]:
    key = str(repo.resolve())
    if key in _CARGO_NAME_CACHE:
        return _CARGO_NAME_CACHE[key]
    names: set[str] = set()
    for cargo in repo.rglob("Cargo.toml"):
        # Only consider Cargo.toml outside unmodified vendor/ unless referenced in root Cargo.toml
        rel_parts = cargo.relative_to(repo).parts
        if any(p in {".git", "target", "build", "node_modules"} for p in rel_parts):
            continue
        try:
            data = tomllib.loads(cargo.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        # If root Cargo.toml has [patch.crates-io] or [dependencies] with path = "...", record those names
        if len(rel_parts) <= 2:
            for sec in ("dependencies", "workspace", "patch"):
                sub = data.get(sec)
                if isinstance(sub, dict):
                    stack = [sub]
                    while stack:
                        cur = stack.pop()
                        for k, v in cur.items():
                            if isinstance(v, dict):
                                if isinstance(v.get("path"), str):
                                    names.add(str(k).strip().replace("-", "_"))
                                else:
                                    stack.append(v)
        if "vendor" not in rel_parts and "third_party" not in rel_parts:
            name = (data.get("lib") or {}).get("name") or (data.get("package") or {}).get("name")
            if isinstance(name, str) and name.strip():
                names.add(name.strip().replace("-", "_"))
    # Include active patched / vendored direct-dependency OS crates resolved by FrozenRepoIndex!
    try:
        from .repo_index import discover_active_local_cargo_crates
        _, ledger = discover_active_local_cargo_crates(repo)
        for info in ledger.values():
            lib_n = str(info.get("lib_name") or "").strip()
            pkg_n = str(info.get("package") or "").strip().replace("-", "_")
            if lib_n:
                names.add(lib_n)
            if pkg_n:
                names.add(pkg_n)
    except Exception:
        pass
    _CARGO_NAME_CACHE[key] = names
    return names


def _collect_external_rust_crates(
    repo: Path,
    target_rel: str,
    lines: list[str],
    graph: dict[str, Any],
) -> tuple[list[str], list[str]]:
    """Classify Rust `use <head>::` imports into external crates vs local submodules."""
    local_crates: set[str] = {"crate", "self", "super"} | _get_cached_cargo_crate_names(repo)
    for fn in (graph.get("functions") or {}).values():
        croot = str(fn.get("crate_root") or "")
        if croot:
            local_crates.add(Path(croot).name.replace("-", "_"))

    target_path = Path(target_rel)
    target_dir = target_path.parent
    target_stem = target_path.stem
    mod_rx = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*[;{]")
    local_submod_paths: list[str] = []
    seen_sub_paths: set[str] = set()

    def _register_local_mod(mod_name: str) -> None:
        local_crates.add(mod_name)
        cand_rels = [
            (target_dir / target_stem / f"{mod_name}.rs").as_posix(),
            (target_dir / target_stem / mod_name / "mod.rs").as_posix(),
            (target_dir / f"{mod_name}.rs").as_posix(),
            (target_dir / mod_name / "mod.rs").as_posix(),
        ]
        for crel in cand_rels:
            crel_norm = crel.lstrip("./")
            if crel_norm != target_rel and crel_norm not in seen_sub_paths and (repo / crel_norm).is_file():
                seen_sub_paths.add(crel_norm)
                local_submod_paths.append(crel_norm)
                break

    for line in lines:
        mm = mod_rx.match(line)
        if mm:
            _register_local_mod(mm.group(1))

    # Also treat existing sibling submodule files under `<target_dir>/<target_stem>/` or `<target_dir>/` as local!
    for rel in (graph.get("files") or {}):
        rp = Path(rel)
        if rp.suffix == ".rs" and (rp.parent == target_dir or rp.parent == target_dir / target_stem):
            local_crates.add(rp.stem)

    ext: list[str] = []
    seen: set[str] = set()
    for line in lines[:120]:
        m = re.match(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([A-Za-z_][A-Za-z0-9_]*)\s*::", line)
        if not m:
            continue
        head = m.group(1)
        if head in local_crates or head in _STD_RUST_CRATES or head in seen:
            continue
        # Double-check filesystem in case submodule wasn't in scoped graph yet.
        if any(
            (repo / p).is_file()
            for p in (
                target_dir / target_stem / f"{head}.rs",
                target_dir / f"{head}.rs",
                target_dir / head / "mod.rs",
            )
        ):
            _register_local_mod(head)
            continue
        seen.add(head)
        ext.append(head)
    return ext, local_submod_paths


def _resolve_c_macros_and_consts(
    repo: Path,
    query_text: str,
    enclosing_text: str,
    graph: dict[str, Any],
    file_cache: dict[str, tuple[list[str], str]],
) -> list[dict[str, Any]]:
    """Resolve both ALL_CAPS and mixed-case C macros (`#define`) across headers & impl files."""
    q_tokens = []
    e_tokens = []
    seen: set[str] = set()
    for tok in _MACRO_TOKEN_RE.findall(query_text or ""):
        if tok not in _IDENT_STOPWORDS and tok not in seen:
            seen.add(tok)
            q_tokens.append(tok)
    for tok in _MACRO_TOKEN_RE.findall(enclosing_text or ""):
        if tok not in _IDENT_STOPWORDS and tok not in seen:
            seen.add(tok)
            e_tokens.append(tok)

    tokens = q_tokens + e_tokens
    if not tokens:
        return []
    q_set = set(q_tokens)
    tok_set = set(tokens)

    defined_at: dict[str, list[tuple[str, int, int]]] = {}
    error_at: dict[str, list[tuple[str, int, int]]] = {}
    all_files = sorted((graph.get("files") or {}).keys())
    # Also scan local .h/.hpp headers in repo when graph was built on explicit C-only scope_files
    if len(all_files) < 25:
        seen_af = set(all_files)
        for hp in sorted(repo.rglob("*.h*")):
            if not hp.is_file() or hp.is_symlink() or hp.suffix.lower() not in {".h", ".hpp"}:
                continue
            rel_hp = hp.relative_to(repo).as_posix()
            if any(p in {".git", "target", "build", "vendor", "third_party", "tests", "examples"} for p in Path(rel_hp).parts[:-1]):
                continue
            if rel_hp not in seen_af:
                seen_af.add(rel_hp)
                all_files.append(rel_hp)
                if len(all_files) >= 120:
                    break
    def_rx = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]{2,})\b")
    notdef_rx = re.compile(r"#\s*(?:if\s+!defined\s*\(\s*|ifndef\s+)([A-Za-z_][A-Za-z0-9_]{2,})")

    for rel in all_files:
        if rel not in file_cache:
            try:
                file_cache[rel] = _read_file_lines(repo, rel)
            except OSError:
                continue
        flines, _ = file_cache[rel]
        for idx, line in enumerate(flines, 1):
            dm = def_rx.match(line)
            if dm and dm.group(1) in tok_set:
                end = idx
                # Inclusive 200-line bound (`end - idx + 1 <= 200`).
                while end < len(flines) and flines[end - 1].rstrip().endswith("\\") and end - idx < 199:
                    end += 1
                defined_at.setdefault(dm.group(1), []).append((rel, idx, end))
            nm = notdef_rx.search(line)
            if nm and nm.group(1) in tok_set:
                window = "\n".join(flines[idx - 1:min(len(flines), idx + 3)])
                if "#error" in window:
                    error_at.setdefault(nm.group(1), []).append((rel, idx, min(len(flines), idx + 2)))

    out: list[dict[str, Any]] = []
    for tok in tokens:
        in_query = tok in q_set
        if tok in defined_at:
            # Prefer header definitions first (or same-file #define if header absent).
            locs = sorted(defined_at[tok], key=lambda t: (0 if t[0].endswith(".h") else 1, t[0], t[1]))
            out.append({
                "symbol": tok,
                "status": "defined_in_repo",
                "in_query": in_query,
                "locations": locs[:2],
            })
        elif tok in error_at:
            out.append({
                "symbol": tok,
                "status": "external_macro_required_by_error",
                "in_query": in_query,
                "locations": error_at[tok][:2],
            })
    # Sort query-mentioned macros first, then external-#error macros, then enclosing-body macros.
    out.sort(key=lambda m: (
        0 if m["status"] == "external_macro_required_by_error" else 1,
        0 if m["in_query"] else 1,
        m["symbol"],
    ))
    return out


def _resolve_rust_consts_and_types(
    repo: Path,
    target_rel: str,
    query_idents: set[str],
    enclosing_idents: set[str],
    graph: dict[str, Any],
    file_cache: dict[str, tuple[list[str], str]],
) -> list[tuple[str, int, int, str, int]]:
    """Find `const`/`static`/`enum`/`struct` declarations for referenced Rust symbols."""
    hits: list[tuple[str, int, int, str, int]] = []
    target_syms = query_idents | {t for t in enclosing_idents if t.isupper() and len(t) >= 4}
    if not target_syms:
        return hits
    decl_rx = re.compile(
        r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const|static|enum|struct)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
    )
    # Search target file first, then same-directory files.
    target_dir = str(Path(target_rel).parent)
    cand_files = [target_rel] + sorted(
        f for f in (graph.get("files") or {})
        if f != target_rel and f.endswith(".rs") and str(Path(f).parent) == target_dir
    )
    seen_sym: set[str] = set()
    for rel in cand_files:
        if rel not in file_cache:
            try:
                file_cache[rel] = _read_file_lines(repo, rel)
            except OSError:
                continue
        flines, _ = file_cache[rel]
        for idx, line in enumerate(flines, 1):
            m = decl_rx.match(line)
            if not m:
                continue
            sym = m.group(1)
            if sym not in target_syms or sym in seen_sym:
                continue
            seen_sym.add(sym)
            end = idx
            if "{" in line and "}" not in line:
                depth = line.count("{") - line.count("}")
                while end < len(flines) and depth > 0 and end - idx < 22:
                    end += 1
                    depth += flines[end - 1].count("{") - flines[end - 1].count("}")
            elif ";" not in line:
                while end < len(flines) and ";" not in flines[end - 1] and end - idx < 6:
                    end += 1
            score = 10 if sym in query_idents else 5
            hits.append((rel, idx, end, sym, score))
    hits.sort(key=lambda h: (-h[4], 0 if h[0] == target_rel else 1, h[1]))
    return hits[:5]


def build_reserved_quota_slices(
    repo: Path,
    graph: dict[str, Any],
    item: dict[str, Any],
    *,
    item_id: str,
    max_lines_per_item: int = 420,
    max_enclosing_lines: int = 160,
    macro_quota: int = 65,
    callee_quota: int = 95,
    caller_quota: int = 75,
    max_callees: int = 4,
    max_callers: int = 4,
    max_same_file_peers: int = 5,
    enable_dual_window_slicing: bool = False,
) -> dict[str, Any]:
    """Deterministically gather provenance-verified host slices with role-reserved quotas.

    Role-reserved allocation prevents generic same-file peers in large files from
    crowding out referenced macros, cross-file callees, or callers.
    """
    root = repo.resolve()
    parsed = parse_span(str(item.get("location") or ""))
    if parsed is None:
        raise ValueError(f"Invalid item location: {item.get('location')!r}")
    target_rel, target_lo, target_hi = parsed
    target_lines, target_sha = _read_file_lines(root, target_rel)
    is_rust = target_rel.endswith(".rs")

    functions: dict[str, dict[str, Any]] = graph.get("functions") or {}
    callees_map: dict[str, list[str]] = graph.get("callees") or {}
    callers_map: dict[str, list[str]] = graph.get("callers") or {}
    files_meta: dict[str, dict[str, Any]] = graph.get("files") or {}

    file_cache: dict[str, tuple[list[str], str]] = {target_rel: (target_lines, target_sha)}

    def get_file(rel: str) -> tuple[list[str], str]:
        if rel not in file_cache:
            file_cache[rel] = _read_file_lines(root, rel)
        return file_cache[rel]

    buckets: dict[str, list[dict[str, Any]]] = {
        "enclosing": [],
        "imports_macros": [],
        "callees": [],
        "callers": [],
        "peers": [],
        "extras": [],
    }
    truncation_notes: list[str] = []
    missing_or_external: list[str] = []

    def add_req(
        bucket: str,
        rel: str,
        lo: int,
        hi: int,
        *,
        role: str,
        symbol: str,
        score: float = 0.0,
        truncated: bool = False,
        preserve_disjoint: bool = False,
        window_part: str | None = None,
        requested_span: str | None = None,
        dual_group_id: str | None = None,
    ) -> None:
        flines, _ = get_file(rel)
        if not flines:
            return
        lo_c = max(1, min(lo, len(flines)))
        hi_c = max(lo_c, min(hi, len(flines)))
        buckets[bucket].append({
            "path": rel,
            "start_line": lo_c,
            "end_line": hi_c,
            "role": role,
            "symbol": symbol,
            "score": float(score),
            "truncated": truncated,
            "preserve_disjoint": bool(preserve_disjoint),
            "window_part": window_part,
            "requested_span": requested_span,
            "dual_group_id": dual_group_id,
        })

    # 1. Enclosing function(s) overlapping target location (always guaranteed).
    enclosing_ids: list[str] = []
    for fn_id, fn in sorted(functions.items(), key=lambda kv: (kv[1]["start_line"], kv[0])):
        if fn["path"] == target_rel and fn["start_line"] <= target_hi and target_lo <= fn["end_line"]:
            enclosing_ids.append(fn_id)

    enclosing_text_parts: list[str] = []
    if enclosing_ids:
        for fn_id in enclosing_ids:
            fn = functions[fn_id]
            s_lo = _expand_doc_comment_above(target_lines, int(fn["start_line"]), max_above=12)
            s_hi = int(fn["end_line"])
            sym_name = fn.get("qualified_symbol") or fn["symbol"]
            if s_hi - s_lo + 1 > max_enclosing_lines:
                hdr_hi = min(s_hi, s_lo + 25)
                add_req("enclosing", target_rel, s_lo, hdr_hi, role="enclosing_header", symbol=sym_name, score=100, truncated=True)
                rem = max(30, max_enclosing_lines - (hdr_hi - s_lo + 1))
                mid = (target_lo + target_hi) // 2
                w_lo = max(hdr_hi + 1, min(target_lo - 10, mid - rem // 2))
                w_hi = min(s_hi, w_lo + rem - 1)
                if w_hi < target_hi:
                    w_hi = min(s_hi, target_hi + 10)
                    w_lo = max(hdr_hi + 1, w_hi - rem + 1)
                add_req("enclosing", target_rel, w_lo, w_hi, role="enclosing", symbol=sym_name, score=100, truncated=True)
                truncation_notes.append(
                    f"Enclosing function {sym_name} ({fn['start_line']}-{fn['end_line']}) exceeded {max_enclosing_lines} lines; "
                    f"supplied header ({s_lo}-{hdr_hi}) + target window ({w_lo}-{w_hi})."
                )
                enclosing_text_parts.append("\n".join(target_lines[s_lo - 1:hdr_hi]))
                enclosing_text_parts.append("\n".join(target_lines[w_lo - 1:w_hi]))
            else:
                add_req("enclosing", target_rel, s_lo, s_hi, role="enclosing", symbol=sym_name, score=100)
                enclosing_text_parts.append("\n".join(target_lines[s_lo - 1:s_hi]))
    else:
        lo_f = max(1, target_lo - 15)
        hi_f = min(len(target_lines), target_hi + 25)
        add_req("enclosing", target_rel, lo_f, hi_f, role="enclosing", symbol="<top-level>", score=100)
        enclosing_text_parts.append("\n".join(target_lines[lo_f - 1:hi_f]))

    # 2. Top-of-file imports / includes + referenced C macros / Rust consts (reserved quota!).
    imp_rng = _extract_top_imports_range(target_lines, is_rust)
    if imp_rng is not None:
        add_req("imports_macros", target_rel, imp_rng[0], imp_rng[1], role="imports", symbol="<imports>", score=50)

    item_blob = "\n".join(
        str(item.get(k) or "")
        for k in ("title", "description", "capability", "baseline_exceeded", "doubt_note")
    )
    enclosing_blob = "\n".join(enclosing_text_parts)
    query_idents = set(_extract_identifiers(item_blob))
    body_idents = set(_extract_identifiers(enclosing_blob))
    all_idents = query_idents | body_idents

    if is_rust:
        ext_crates, local_submods = _collect_external_rust_crates(root, target_rel, target_lines, graph)
        top_text = "\n".join(target_lines[:120])
        for cr in ext_crates:
            pat = re.compile(rf"\buse\s+{re.escape(cr)}\b[^;]*;", re.S)
            for m in pat.finditer(top_text):
                stmt = " ".join(m.group(0).split())
                stmt_idents = set(_extract_identifiers(stmt))
                if cr in all_idents or (stmt_idents & all_idents):
                    note = f"external_crate:{cr} ({stmt[:140]}) — not present in frozen repository"
                    if note not in missing_or_external:
                        missing_or_external.append(note)
        # Pull referenced local Rust submodule functions/code (e.g. `mod policy;` -> `watchdog/policy.rs`)!
        for sub_rel in local_submods[:2]:
            try:
                slines, _ = get_file(sub_rel)
            except OSError:
                continue
            sub_fns = [
                fn for fn in functions.values()
                if fn["path"] == sub_rel
            ]
            sub_hits: list[tuple[int, dict[str, Any]]] = []
            for sfn in sub_fns:
                sym_base = sfn["symbol"]
                sym_impl = sfn.get("impl_type") or ""
                hit_sc = 0
                if sym_base in query_idents or sym_impl in query_idents:
                    hit_sc += 3
                if sym_base in body_idents or sym_impl in body_idents:
                    hit_sc += 2
                if hit_sc > 0:
                    sub_hits.append((hit_sc, sfn))
            sub_hits.sort(key=lambda t: (-t[0], t[1]["start_line"]))
            if sub_hits:
                for sc_h, sfn in sub_hits[:2]:
                    lo_s, hi_s = int(sfn["start_line"]), min(int(sfn["end_line"]), int(sfn["start_line"]) + 64)
                    add_req(
                        "callees",
                        sub_rel,
                        lo_s,
                        hi_s,
                        role="local_submodule",
                        symbol=sfn.get("qualified_symbol") or sfn["symbol"],
                        score=75 + sc_h * 4,
                        truncated=hi_s < int(sfn["end_line"]),
                    )
            elif len(slines) <= 80:
                add_req("callees", sub_rel, 1, len(slines), role="local_submodule", symbol=Path(sub_rel).stem, score=72)
        # Pull parent `lib.rs` / `mod.rs` conditional compilation wiring (`#[cfg]` / `#[path = "..."]`) for target module!
        target_fname = Path(target_rel).name
        target_stem = Path(target_rel).stem
        parent_dir = Path(target_rel).parent
        for mod_root_name in ("lib.rs", "mod.rs"):
            mod_root_rel = (parent_dir / mod_root_name).as_posix().lstrip("./")
            if mod_root_rel == target_rel or not (root / mod_root_rel).is_file():
                continue
            try:
                mlines, _ = get_file(mod_root_rel)
            except OSError:
                continue
            for ln_idx, mline in enumerate(mlines, 1):
                if target_fname in mline or re.search(rf"\bmod\s+{re.escape(target_stem)}\b", mline):
                    add_req(
                        "extras",
                        mod_root_rel,
                        max(1, ln_idx - 5),
                        min(len(mlines), ln_idx + 6),
                        role="module_cfg_wiring",
                        symbol=f"{mod_root_name}:{target_stem}",
                        score=80,
                    )
                    break
        for rel_d, lo_d, hi_d, sym_d, sc_d in _resolve_rust_consts_and_types(
            root, target_rel, query_idents, body_idents, graph, file_cache
        ):
            add_req("imports_macros", rel_d, max(1, lo_d - 1), hi_d + 1, role="const_def", symbol=sym_d, score=40 + sc_d)
    else:
        macro_info = _resolve_c_macros_and_consts(root, item_blob, enclosing_blob, graph, file_cache)
        macros_added = 0
        for mi in macro_info:
            if mi["status"] == "external_macro_required_by_error":
                rel_e, lo_e, hi_e = mi["locations"][0]
                missing_or_external.append(
                    f"external_macro:{mi['symbol']} (checked by #error at {rel_e}:{lo_e}-{hi_e}; "
                    f"no definition present in frozen repository)"
                )
                if macros_added < 6:
                    add_req("imports_macros", rel_e, max(1, lo_e - 2), hi_e + 2, role="header_def", symbol=mi["symbol"], score=90)
                    macros_added += 1
            elif mi["status"] == "defined_in_repo" and macros_added < 6:
                # Include ALL macros explicitly mentioned in item_blob OR defined in target_rel / header and used in body!
                rel_d, lo_d, hi_d = mi["locations"][0]
                if mi["in_query"] or rel_d == target_rel or rel_d.endswith(".h"):
                    sc = 80 if mi["in_query"] else (45 if rel_d == target_rel else 35)
                    add_req("imports_macros", rel_d, max(1, lo_d - 2), hi_d + 2, role="header_def", symbol=mi["symbol"], score=sc)
                    macros_added += 1

    # 3. Direct callees (reserved quota — cross-file & query-mentioned ranked highest).
    enclosing_set = set(enclosing_ids)
    callee_ids: list[str] = []
    for eid in enclosing_ids:
        for cid in callees_map.get(eid, []):
            if cid not in enclosing_set and cid not in callee_ids:
                callee_ids.append(cid)
    callee_ids.sort(key=lambda cid: (
        0 if functions[cid]["symbol"] in query_idents else 1,
        0 if functions[cid]["path"] != target_rel else 1,
        functions[cid]["end_line"] - functions[cid]["start_line"],
        cid,
    ))
    for rank, cid in enumerate(callee_ids[:max_callees]):
        cfn = functions[cid]
        c_lo, c_hi = int(cfn["start_line"]), int(cfn["end_line"])
        sc = (80 if cfn["symbol"] in query_idents else 50) + (20 if cfn["path"] != target_rel else 0) - rank
        sym_lbl = cfn.get("qualified_symbol") or cfn["symbol"]
        if c_hi - c_lo + 1 > 65:
            if enable_dual_window_slicing:
                head_len = 39  # 60% of 65
                tail_len = 26  # 40% of 65
                h_hi = c_lo + head_len - 1
                t_lo = max(h_hi + 1, c_hi - tail_len + 1)
                req_span = f"{cfn['path']}:{c_lo}-{c_hi}"
                d_gid = f"callee:{cfn['path']}:{c_lo}-{c_hi}:{sym_lbl}"
                add_req(
                    "callees", cfn["path"], c_lo, h_hi,
                    role="callee", symbol=f"{sym_lbl}:head", score=sc, truncated=True,
                    preserve_disjoint=True, window_part="head_60pct", requested_span=req_span, dual_group_id=d_gid,
                )
                add_req(
                    "callees", cfn["path"], t_lo, c_hi,
                    role="callee", symbol=f"{sym_lbl}:tail", score=sc - 0.1, truncated=True,
                    preserve_disjoint=True, window_part="tail_40pct", requested_span=req_span, dual_group_id=d_gid,
                )
            else:
                add_req("callees", cfn["path"], c_lo, c_lo + 64, role="callee", symbol=sym_lbl, score=sc, truncated=True)
        else:
            add_req("callees", cfn["path"], c_lo, c_hi, role="callee", symbol=sym_lbl, score=sc, truncated=False)

    # 4. Direct callers (reserved quota — including same-file callers for static helpers like `prvUnlockQueue`!).
    enclosing_impl_types = {
        functions[fid].get("impl_type")
        for fid in enclosing_ids
        if functions[fid].get("impl_type")
    }
    caller_ids: list[str] = []
    for eid in enclosing_ids:
        for pid in callers_map.get(eid, []):
            if pid not in enclosing_set and pid not in caller_ids:
                caller_ids.append(pid)
    # Rust method-call fallback for common names skipped by conservative graph linking.
    if is_rust and enclosing_impl_types and not caller_ids:
        target_mod_stem = Path(target_rel).stem
        enclosing_method_names = {functions[eid]["symbol"] for eid in enclosing_ids}
        target_types = set(enclosing_impl_types) | {
            m.group(1)
            for m in re.finditer(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)", "\n".join(target_lines), re.M)
        }
        method_call_rxs = [re.compile(rf"\.\s*{re.escape(sym)}\s*\(") for sym in enclosing_method_names]
        for fn_id, fn in functions.items():
            if fn["path"] == target_rel or fn_id in enclosing_set or not fn["path"].endswith(".rs"):
                continue
            flines, _ = get_file(fn["path"])
            file_head = "\n".join(flines[:80])
            fn_body = "\n".join(flines[fn["start_line"] - 1:fn["end_line"]])
            if any(rx.search(fn_body) for rx in method_call_rxs):
                if target_mod_stem in file_head or any(t in file_head or t in fn_body for t in target_types):
                    if fn_id not in caller_ids:
                        caller_ids.append(fn_id)

    enclosing_syms = {functions[eid]["symbol"] for eid in enclosing_ids}
    caller_ids.sort(key=lambda pid: (
        0 if functions[pid]["symbol"] in query_idents else 1,
        0 if functions[pid]["path"] != target_rel else 1,
        functions[pid]["end_line"] - functions[pid]["start_line"],
        pid,
    ))
    added_callers: list[str] = []
    for rank, pid in enumerate(caller_ids[:max_callers]):
        pfn = functions[pid]
        p_lo, p_hi = int(pfn["start_line"]), int(pfn["end_line"])
        trunc = False
        if p_hi - p_lo + 1 > 55:
            # Focus a window around the actual call site to an enclosing symbol!
            plines, _ = get_file(pfn["path"])
            call_ln = None
            for ln in range(p_lo, p_hi + 1):
                if any(sym in plines[ln - 1] for sym in enclosing_syms):
                    call_ln = ln
                    break
            if call_ln is not None:
                p_lo = max(p_lo, call_ln - 18)
                p_hi = min(p_hi, p_lo + 54)
            else:
                p_hi = p_lo + 54
            trunc = True
        sc = (70 if pfn["symbol"] in query_idents else 50) + (15 if pfn["path"] != target_rel else 5) - rank
        add_req(
            "callers",
            pfn["path"], p_lo, p_hi,
            role="caller",
            symbol=pfn.get("qualified_symbol") or pfn["symbol"],
            score=sc,
            truncated=trunc,
        )
        added_callers.append(pid)

    # 2-hop callers for thin wrapper callers (<= 30 lines), placed in `extras`.
    two_hop = 0
    for pid in added_callers:
        pfn = functions[pid]
        if pfn["end_line"] - pfn["start_line"] + 1 > 30:
            continue
        for gpid in callers_map.get(pid, []):
            if two_hop >= 2 or gpid in enclosing_set or gpid in caller_ids:
                continue
            gpfn = functions[gpid]
            glines, _ = get_file(gpfn["path"])
            g_lo, g_hi = int(gpfn["start_line"]), int(gpfn["end_line"])
            trunc = False
            if g_hi - g_lo + 1 > 50:
                call_ln = next((ln for ln in range(g_lo, g_hi + 1) if pfn["symbol"] in glines[ln - 1]), None)
                if call_ln is not None:
                    g_lo = max(g_lo, call_ln - 15)
                    g_hi = min(g_hi, g_lo + 49)
                else:
                    g_hi = g_lo + 49
                trunc = True
            add_req("extras", gpfn["path"], g_lo, g_hi, role="caller_2hop", symbol=gpfn.get("qualified_symbol") or gpfn["symbol"], score=40, truncated=trunc)
            two_hop += 1

    # Explicitly mentioned sibling files (e.g. `heap_5` mentioned alongside `heap_2`).
    mentioned_stems = {tok.casefold() for tok in query_idents}
    sibling_added = 0
    for rel in sorted(files_meta.keys()):
        if rel == target_rel or sibling_added >= 2:
            continue
        stem = Path(rel).stem.casefold()
        if stem in mentioned_stems and len(stem) >= 4:
            for fn_id, fn in functions.items():
                if fn["path"] == rel and fn["symbol"] in enclosing_syms:
                    s_lo, s_hi = int(fn["start_line"]), int(fn["end_line"])
                    trunc = False
                    if s_hi - s_lo + 1 > 65:
                        flines, _ = get_file(rel)
                        focus_idents = set(_extract_identifiers("\n".join(target_lines[max(0, target_lo - 1):target_hi]))) | query_idents
                        hit_ln = max(
                            range(s_lo, s_hi + 1),
                            key=lambda ln: sum(1 for tok in focus_idents if tok in flines[ln - 1]),
                            default=s_lo,
                        )
                        s_lo = max(s_lo, hit_ln - 15)
                        s_hi = min(s_hi, s_lo + 64)
                        trunc = True
                    add_req("extras", rel, s_lo, s_hi, role="mentioned_file_peer", symbol=fn.get("qualified_symbol") or fn["symbol"], score=65, truncated=trunc)
                    sibling_added += 1
                    break

    # 5. IDF-weighted & proximity-aware Same-File Peers (NEVER sorted blindly by `start_line`!).
    same_file_fns = [
        (fn_id, fn) for fn_id, fn in functions.items()
        if fn["path"] == target_rel
    ]
    # Compute document frequency of identifiers across all functions in target file so ubiquitous
    # boilerplate identifiers (e.g., `pxQueue`, `uxMessagesWaiting`) receive near-zero weight while
    # subsystem-specific identifiers (e.g., `xQueueRegistry`, `pcQueueName`, `cTxLock`) score high!
    fn_ident_sets: dict[str, set[str]] = {}
    df: dict[str, int] = {}
    for fn_id, fn in same_file_fns:
        fbody = "\n".join(target_lines[fn["start_line"] - 1:fn["end_line"]])
        idset = set(_extract_identifiers(fbody))
        fn_ident_sets[fn_id] = idset
        for tok in idset:
            df[tok] = df.get(tok, 0) + 1
    n_docs = max(1, len(same_file_fns))
    idf = {tok: math.log((n_docs + 1.0) / (cnt + 1.0)) + 0.1 for tok, cnt in df.items()}

    enclosing_mid = (target_lo + target_hi) / 2.0
    peer_cands: list[tuple[float, str, dict[str, Any]]] = []
    for fn_id, fn in same_file_fns:
        if fn_id in enclosing_set:
            continue
        sym = fn["symbol"]
        fn_impl = fn.get("impl_type")
        if is_rust and enclosing_impl_types and fn_impl and fn_impl not in enclosing_impl_types:
            if fn_impl not in all_idents:
                continue
        same_impl = bool(fn_impl and fn_impl in enclosing_impl_types)
        score = 0.0
        if sym in query_idents and (not is_rust or not enclosing_impl_types or same_impl or not fn_impl):
            score += 30.0
        if sym in body_idents and (not is_rust or not enclosing_impl_types or same_impl or not fn_impl):
            score += 22.0
        if same_impl:
            score += 12.0
            if sym in {"new", "default", "init"} or sym.startswith(("new_", "set_", "get_")):
                score += 10.0

        # IDF-weighted shared rare identifiers (catches paired registry/alloc/free helpers!).
        peer_ids = fn_ident_sets.get(fn_id) or set()
        shared_rare = (peer_ids & (body_idents | query_idents))
        idf_sum = sum(idf.get(tok, 0.0) for tok in shared_rare if idf.get(tok, 0.0) >= 1.0)
        if idf_sum > 0:
            score += min(25.0, idf_sum * 2.5)

        # Physical proximity bonus within the same file (e.g. `vQueueAddToRegistry` right next to `pcQueueGetName`).
        peer_mid = (fn["start_line"] + fn["end_line"]) / 2.0
        dist = abs(peer_mid - enclosing_mid)
        if dist <= 120 and (shared_rare or same_impl):
            score += 10.0 * (1.0 - dist / 120.0)

        if score >= 6.0:
            peer_cands.append((score, fn_id, fn))

    peer_cands.sort(key=lambda t: (-t[0], abs((t[2]["start_line"] + t[2]["end_line"]) / 2.0 - enclosing_mid), t[1]))
    for score, fn_id, fn in peer_cands[:max_same_file_peers]:
        f_lo, f_hi = int(fn["start_line"]), int(fn["end_line"])
        trunc = False
        if f_hi - f_lo + 1 > 95:
            f_hi = f_lo + 94
            trunc = True
        add_req(
            "peers",
            target_rel, f_lo, f_hi,
            role="same_file_peer",
            symbol=fn.get("qualified_symbol") or fn["symbol"],
            score=score,
            truncated=trunc,
        )

    # 6. Two-phase Reserved-Quota Selection (Phase A: role quotas; Phase B: spillover by score!).
    covered_lines: dict[str, set[int]] = {}
    selected: list[dict[str, Any]] = []
    selected_ids: set[int] = set()
    used_lines = 0

    def _try_select(req: dict[str, Any], *, bucket_rem: int | None, force: bool = False) -> int:
        nonlocal used_lines
        rid = id(req)
        if rid in selected_ids:
            return 0
        rel = req["path"]
        rng_set = set(range(req["start_line"], req["end_line"] + 1))
        already = covered_lines.setdefault(rel, set())
        new_lines = rng_set - already
        if not new_lines:
            selected_ids.add(rid)
            return 0
        need = len(new_lines)
        if not force:
            if used_lines + need > max_lines_per_item:
                return -1
            if bucket_rem is not None and need > bucket_rem:
                return -1
        already.update(rng_set)
        used_lines += need
        selected_ids.add(rid)
        selected.append(req)
        return need

    # Sort each bucket by descending relevance score!
    for bname in buckets:
        buckets[bname].sort(key=lambda r: (-r["score"], 0 if r["path"] == target_rel else 1, r["path"], r["start_line"]))

    # Phase A: Enclosing (forced), then Reserved Quotas for Macros, Callees, Callers, Extras.
    for req in buckets["enclosing"]:
        _try_select(req, bucket_rem=None, force=True)

    phase_a_plan = (
        ("imports_macros", macro_quota),
        ("callees", callee_quota),
        ("callers", caller_quota),
        ("extras", 70),
    )
    deferred: list[dict[str, Any]] = []
    for bname, quota in phase_a_plan:
        b_used = 0
        for req in buckets[bname]:
            added = _try_select(req, bucket_rem=max(0, quota - b_used))
            if added >= 0:
                b_used += added
            else:
                deferred.append(req)

    # Phase B: Fill remaining total line budget with highest-scoring Same-File Peers + deferred items.
    spillover = sorted(
        buckets["peers"] + deferred,
        key=lambda r: (-r["score"], 0 if r["path"] == target_rel else 1, r["path"], r["start_line"]),
    )
    for req in spillover:
        if id(req) in selected_ids:
            continue
        added = _try_select(req, bucket_rem=None)
        if added < 0:
            truncation_notes.append(
                f"Omitted {req['role']} {req['path']}:{req['start_line']}-{req['end_line']} ({req['symbol']}) "
                f"due to per-item line cap ({max_lines_per_item})."
            )

    # Coalesce adjacent/overlapping selected ranges per file cleanly while strictly
    # preserving deliberate disjoint dual-window boundaries (`preserve_disjoint`, G2-02).
    by_file: dict[str, list[dict[str, Any]]] = {}
    for req in selected:
        by_file.setdefault(req["path"], []).append(req)

    final_slices: list[dict[str, Any]] = []
    ordered_paths = [target_rel] + sorted(p for p in by_file if p != target_rel)
    total_lines = 0
    total_bytes = 0
    dual_groups_selected: dict[str, dict[str, Any]] = {}
    for rel in ordered_paths:
        reqs = sorted(by_file.get(rel) or [], key=lambda r: (r["start_line"], r["end_line"]))
        if not reqs:
            continue
        flines, fsha = get_file(rel)
        merged_groups: list[dict[str, Any]] = []
        for req in reqs:
            has_disjoint = bool(req.get("preserve_disjoint") or (merged_groups and merged_groups[-1].get("preserve_disjoint")))
            can_merge = False
            if merged_groups:
                if has_disjoint:
                    # Never bridge omitted middle lines across a deliberate dual-window boundary!
                    can_merge = req["start_line"] <= merged_groups[-1]["end_line"]
                else:
                    can_merge = req["start_line"] <= merged_groups[-1]["end_line"] + 3
            if can_merge:
                grp = merged_groups[-1]
                grp["end_line"] = max(grp["end_line"], req["end_line"])
                if req["role"] not in grp["roles"]:
                    grp["roles"].append(req["role"])
                if req["symbol"] not in grp["symbols"]:
                    grp["symbols"].append(req["symbol"])
                grp["truncated"] = grp["truncated"] or req["truncated"]
                grp["preserve_disjoint"] = grp["preserve_disjoint"] or bool(req.get("preserve_disjoint"))
            else:
                merged_groups.append({
                    "start_line": req["start_line"],
                    "end_line": req["end_line"],
                    "roles": [req["role"]],
                    "symbols": [req["symbol"]],
                    "truncated": req["truncated"],
                    "preserve_disjoint": bool(req.get("preserve_disjoint")),
                    "window_part": req.get("window_part"),
                    "requested_span": req.get("requested_span"),
                    "dual_group_id": req.get("dual_group_id"),
                })
        for grp in merged_groups:
            lo_g, hi_g = grp["start_line"], grp["end_line"]
            snippet = "\n".join(flines[lo_g - 1:hi_g])
            snippet_bytes = snippet.encode("utf-8")
            total_lines += hi_g - lo_g + 1
            total_bytes += len(snippet_bytes)
            sl_ent: dict[str, Any] = {
                "path": rel,
                "file_sha256": fsha,
                "start_line": lo_g,
                "end_line": hi_g,
                "roles": grp["roles"],
                "symbols": grp["symbols"],
                "truncated": grp["truncated"],
                "line_count": hi_g - lo_g + 1,
                "byte_count": len(snippet_bytes),
                "slice_sha256": _sha256_bytes(snippet_bytes),
            }
            if grp.get("window_part"):
                sl_ent["window_part"] = grp["window_part"]
            if grp.get("requested_span"):
                sl_ent["requested_span"] = grp["requested_span"]
            final_slices.append(sl_ent)
            dgid = grp.get("dual_group_id")
            if dgid and grp.get("window_part") in ("head_60pct", "tail_40pct"):
                dg = dual_groups_selected.setdefault(dgid, {"path": rel, "requested_span": grp.get("requested_span")})
                dg[grp["window_part"]] = (lo_g, hi_g)

    dual_window_truncations: list[dict[str, Any]] = []
    for dgid, dg in sorted(dual_groups_selected.items()):
        if "head_60pct" in dg and "tail_40pct" in dg:
            h_lo, h_hi = dg["head_60pct"]
            t_lo, t_hi = dg["tail_40pct"]
            if t_lo > h_hi:
                rel_d = dg["path"]
                dual_window_truncations.append({
                    "path": rel_d,
                    "requested_span": dg["requested_span"],
                    "head_span": f"{rel_d}:{h_lo}-{h_hi}",
                    "tail_span": f"{rel_d}:{t_lo}-{t_hi}",
                    "omitted_middle_span": f"{rel_d}:{h_hi + 1}-{t_lo - 1}",
                })
                truncation_notes.append(
                    f"Callee ({dg['requested_span']}) sliced via disjoint dual-window Head 60% ({h_lo}-{h_hi}) + Effect-Tail 40% ({t_lo}-{t_hi}); middle {h_hi + 1}-{t_lo - 1} omitted."
                )

    return {
        "slicer_version": "reserved_quota_v2",
        "evidence_source": "host_supplied_source_slices",
        "tool_read_audit": None,
        "item_id": item_id,
        "target_location": item.get("location", ""),
        "total_supplied_lines": total_lines,
        "total_supplied_bytes": total_bytes,
        "slices": final_slices,
        "dual_window_truncations": dual_window_truncations,
        "missing_or_external_symbols": missing_or_external,
        "context_truncation_notes": truncation_notes,
    }


def _find_enclosing_impl_header(flines: list[str], target_lo: int) -> str:
    """If `target_lo` lies inside a Rust `impl ... { ... }` block whose header precedes `target_lo`, return it."""
    depth = 0
    active_hdr = ""
    impl_rx = re.compile(r"^\s*(?:unsafe\s+)?impl(?:<[^>]*>)?\s+([^{]+)\{")
    for idx in range(min(len(flines), target_lo) - 1):
        ln = flines[idx]
        s = ln.strip()
        if s.startswith(("//", "/*", "*")):
            continue
        m = impl_rx.match(ln)
        if m and depth == 0:
            active_hdr = "impl " + " ".join(m.group(1).split())
        depth += ln.count("{") - ln.count("}")
        if depth <= 0:
            depth = 0
            active_hdr = ""
    return active_hdr


_NEUTRAL_SLICE_ROLE_MAP: dict[str, str] = {
    "obligation_stage1_corroborating": "cross_file_context",
    "obligation_caller_precondition": "caller_context",
    "obligation_sibling_impl": "sibling_context",
    "obligation_trait_contract": "interface_context",
    "obligation_callee_def": "callee_context",
    "obligation_paired_fn": "paired_context",
    "obligation_2hop_callee_def": "callee_context",
    "obligation_global_state_consumer": "state_reference_context",
    "obligation_trait_dispatch_caller": "caller_context",
    "obligation_m1_entrypoint": "caller_context",
    "obligation_m1_entry_validator": "validator_context",
    "obligation_m1_realization": "callee_context",
    "obligation_field_consumer": "field_reference_context",
    "obligation_cfg_wiring": "module_wiring_context",
    "obligation_type_registration_or_consumer": "type_reference_context",
    "obligation_drop_impl": "lifecycle_context",
    "obligation_typed_receiver_delegation": "callee_context",
    "obligation_sibling_state_mutator": "sibling_context",
    "rescue_missing_symbol_def": "symbol_context",
    "rescue_missing_symbol_ref": "symbol_context",
    "generic_whole_repo_lexical": "cross_file_context",
}


def _neutralize_slice_roles(roles: list[str] | None) -> str:
    """Render firewall-safe neutral slice role labels without leaking Stage-1 provenance."""
    seen: list[str] = []
    for raw in roles or []:
        mapped = _NEUTRAL_SLICE_ROLE_MAP.get(str(raw), str(raw))
        if mapped and mapped not in seen:
            seen.append(mapped)
    return ",".join(seen)


def _neutralize_slice_symbols(symbols: list[str] | None) -> str:
    """Render firewall-safe symbol labels without exposing Stage-1 view/corroboration tags."""
    out: list[str] = []
    for raw in symbols or []:
        s = str(raw or "").strip()
        if not s:
            continue
        if s == "stage1_evidence_span":
            s = "related_span"
        if s not in out:
            out.append(s)
    return ",".join(out)


def render_slice_bundle(repo: Path, slice_bundle: dict[str, Any]) -> str:
    """Render host-supplied slices with exact 1-based line numbers and SHA-256 verification."""
    root = repo.resolve()
    parts: list[str] = []
    for sl in slice_bundle.get("slices") or []:
        rel = sl["path"]
        lo, hi = int(sl["start_line"]), int(sl["end_line"])
        flines, fsha = _read_file_lines(root, rel)
        if fsha != sl["file_sha256"]:
            raise ValueError(f"Frozen source drift on {rel}: expected {sl['file_sha256']}, got {fsha}")
        roles = _neutralize_slice_roles(sl.get("roles"))
        syms = _neutralize_slice_symbols(sl.get("symbols"))
        enc_hdr = _find_enclosing_impl_header(flines, lo) if rel.endswith(".rs") else ""
        enc_note = f"; enclosing=`{enc_hdr}`" if enc_hdr else ""
        trunc_note = "; truncated=true" if sl.get("truncated") else ""
        header = f"--- {rel}:{lo}-{hi} [roles={roles}; symbols={syms}{enc_note}{trunc_note}] ---"
        numbered = "\n".join(f"{ln:4d}: {flines[ln - 1]}" for ln in range(lo, hi + 1))
        parts.append(header + "\n" + numbered)
    census = slice_bundle.get("whole_repo_census_certificate") or []
    if census:
        parts.append(
            "【宿主已索引源码静态普查记录（范围=当前冻结索引内 C/Rust 源码；不含宏展开、内联汇编、链接脚本与未挂载外部 crate 的动态完备性证明）】\n"
            + "\n".join(f"- {c}" for c in census)
        )
    ext = slice_bundle.get("missing_or_external_symbols") or []
    if ext:
        parts.append("【宿主静态扫描提示：以下被引用的外部依赖/宏不在冻结仓库快照中】\n" + "\n".join(f"- {x}" for x in ext))
    trunc = slice_bundle.get("context_truncation_notes") or []
    if trunc:
        parts.append("【切片裁剪说明】\n" + "\n".join(f"- {x}" for x in trunc))
    return "\n\n".join(parts)


def check_slice_span(
    repo: Path,
    slice_bundle: dict[str, Any],
    raw_ref: str,
    *,
    max_span_lines: int = 120,
) -> tuple[dict[str, Any] | None, str | None]:
    """Strictly verify that `raw_ref` lies 100% inside `slice_bundle` with matching `file_sha256`."""
    if slice_bundle.get("evidence_source") != "host_supplied_source_slices":
        return None, "invalid_slice_bundle_evidence_source"
    parsed = parse_span(raw_ref)
    if parsed is None:
        return None, "invalid_span_format"
    rel, lo, hi = parsed
    if hi - lo + 1 > max_span_lines:
        return None, f"span_too_long({hi - lo + 1}>{max_span_lines})"
    matching = [sl for sl in (slice_bundle.get("slices") or []) if sl.get("path") == rel]
    if not matching:
        return None, f"file_not_in_host_supplied_slices({rel})"
    covered: set[int] = set()
    expected_sha = matching[0].get("file_sha256")
    for sl in matching:
        if sl.get("file_sha256") != expected_sha:
            return None, "inconsistent_slice_file_sha256"
        covered.update(range(int(sl["start_line"]), int(sl["end_line"]) + 1))
    missing = [ln for ln in range(lo, hi + 1) if ln not in covered]
    if missing:
        return None, f"lines_outside_host_supplied_slices({rel}:{missing[0]}..{missing[-1]})"
    try:
        flines, cur_sha = _read_file_lines(repo, rel)
    except (OSError, ValueError):
        return None, f"file_unreadable({rel})"
    if cur_sha != expected_sha:
        return None, f"file_sha256_mismatch({rel})"
    if hi > len(flines):
        return None, f"line_out_of_range({rel}:{hi}>{len(flines)})"
    quote = "\n".join(flines[lo - 1:hi])
    return {
        "ref": f"{rel}:{lo}-{hi}",
        "path": rel,
        "start_line": lo,
        "end_line": hi,
        "file_sha256": cur_sha,
        "evidence_source": "host_supplied_source_slices",
        "quote": quote,
    }, None
