"""Pure-Python C/C++/Rust function & call-graph fallback when `tree-sitter` is absent.

Produces the exact same graph dict shape as `repo_coverage.build_repo_symbol_graph()`
(`files`, `functions`, `symbol_index`, `callees`, `callers`), seamlessly delegating to
`repo_coverage.build_repo_symbol_graph()` first whenever `tree-sitter` is available.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from oskernel_agent.analysis.repo_coverage import (
    _CODE_SUFFIXES,
    _HEADER_SUFFIXES,
    _IMPL_SUFFIXES,
    _RUST_COMMON_METHODS,
    build_repo_symbol_graph,
    header_has_executable_logic,
)

_C_CONTROL_WORDS = frozenset({
    "if", "else", "for", "while", "do", "switch", "case", "return", "sizeof",
    "typeof", "alignof", "defined", "struct", "union", "enum", "typedef",
    "__attribute__", "asm", "__asm__", "static_assert", "_Static_assert",
})

_RUST_FN_RE = re.compile(
    r"(?:^|[;\n])\s*(?:(?:#\[[^\]]*\]\s*)*)"
    r"(?P<vis>pub(?:\([^)]*\))?\s+)?"
    r"(?:default\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?"
    r"(?:extern\s+(?:\"[^\"]*\"\s+)?)?"
    r"fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*"
)

_RUST_IMPL_RE = re.compile(
    r"^\s*(?:unsafe\s+)?impl(?:\s*<[^>]*>)?\s+"
    r"(?:(?P<trait>[A-Za-z_][A-Za-z0-9_:<>]*)\s+for\s+)?"
    r"(?P<ty>[A-Za-z_][A-Za-z0-9_:]*)"
)

_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(")


def _strip_comments_and_strings_preserve_lines(text: str) -> str:
    """Replace comments and string/char literals with spaces while preserving every newline."""
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        # Line comment //
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Block comment /* ... */
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        # Double-quoted string
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append(" " if text[i + 1] != "\n" else " \n")
                    i += 2
                    continue
                if c == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue
        # Single-quoted char literal (careful with Rust lifetimes like `'a`, `'static`!)
        if ch == "'":
            # Char literal if `'x'` or `'\x'` or `'\u{...}'`
            if i + 2 < n and text[i + 1] != "\\" and text[i + 2] == "'":
                out.append("   ")
                i += 3
                continue
            if i + 3 < n and text[i + 1] == "\\":
                j = i + 2
                while j < n and j - i <= 10 and text[j] not in {"'", "\n"}:
                    j += 1
                if j < n and text[j] == "'":
                    out.append(" " * (j - i + 1))
                    i = j + 1
                    continue
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_matching_brace(clean: str, open_idx: int) -> int | None:
    depth = 0
    n = len(clean)
    for i in range(open_idx, n):
        c = clean[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
    return None


def _line_of(clean: str, idx: int) -> int:
    return clean.count("\n", 0, idx) + 1


def _extract_calls(body_clean: str, self_name: str) -> list[str]:
    calls: list[str] = []
    seen: set[str] = set()
    for m in _CALL_RE.finditer(body_clean):
        tok = m.group(1)
        if tok == self_name or tok in _C_CONTROL_WORDS or tok in seen:
            continue
        seen.add(tok)
        calls.append(tok)
    return calls


def _parse_c_functions(clean: str) -> list[dict[str, Any]]:
    """Brace-depth-aware C/C++ top-level function definition extractor."""
    n = len(clean)
    depth = 0
    funcs: list[dict[str, Any]] = []
    i = 0
    while i < n:
        c = clean[i]
        if c == "{":
            if depth == 0:
                # Look backwards for function header `... name(params) {`
                prev_end = i - 1
                while prev_end >= 0 and clean[prev_end].isspace():
                    prev_end -= 1
                if prev_end >= 0 and clean[prev_end] == ")":
                    # Walk back to matching '('
                    pdepth = 0
                    pstart = prev_end
                    while pstart >= 0:
                        if clean[pstart] == ")":
                            pdepth += 1
                        elif clean[pstart] == "(":
                            pdepth -= 1
                            if pdepth == 0:
                                break
                        pstart -= 1
                    if pstart > 0:
                        # Extract identifier immediately before '('
                        j = pstart - 1
                        while j >= 0 and clean[j].isspace():
                            j -= 1
                        name_end = j + 1
                        while j >= 0 and (clean[j].isalnum() or clean[j] == "_"):
                            j -= 1
                        name = clean[j + 1:name_end]
                        # Find start of signature statement
                        sig_start = max(
                            clean.rfind(";", 0, j + 1) + 1,
                            clean.rfind("}", 0, j + 1) + 1,
                        )
                        # Skip preprocessor lines immediately preceding signature
                        sig_chunk = clean[sig_start:pstart]
                        # Trim leading blank lines / #directives
                        sig_lines = sig_chunk.splitlines()
                        first_non_pre = 0
                        for idx_l, sl in enumerate(sig_lines):
                            st = sl.strip()
                            if not st or st.startswith("#"):
                                first_non_pre = idx_l + 1
                            else:
                                break
                        offset_trim = sum(len(l) + 1 for l in sig_lines[:first_non_pre])
                        real_sig_start = min(pstart, sig_start + offset_trim)
                        sig_prefix = clean[real_sig_start:pstart].strip()
                        if (
                            name
                            and name not in _C_CONTROL_WORDS
                            and not sig_prefix.startswith("#")
                            and "=" not in sig_prefix
                            and not re.match(r"^\s*typedef\b", sig_prefix)
                        ):
                            close_idx = _find_matching_brace(clean, i)
                            if close_idx is not None:
                                lo = _line_of(clean, real_sig_start)
                                hi = _line_of(clean, close_idx)
                                body = clean[i:close_idx + 1]
                                is_static = bool(re.search(r"\bstatic\b", sig_prefix))
                                branch_pts = len(re.findall(r"\b(?:if|else|for|while|switch|case)\b|\?", body))
                                funcs.append({
                                    "symbol": name,
                                    "qualified_symbol": name,
                                    "start_line": lo,
                                    "end_line": hi,
                                    "is_static": is_static,
                                    "calls": _extract_calls(body, name),
                                    "branch_points": branch_pts,
                                    "impl_type": None,
                                    "visibility": "private" if is_static else "pub",
                                })
                                i = close_idx + 1
                                continue
            depth += 1
        elif c == "}":
            depth = max(0, depth - 1)
        i += 1
    return funcs


def _parse_rust_functions(clean: str) -> list[dict[str, Any]]:
    """Brace-depth-aware Rust `fn` + `impl Type` extractor."""
    # First find all `impl ... { ... }` block spans.
    impl_spans: list[tuple[int, int, str, str | None]] = []
    for m in re.finditer(r"(?:^|\n)([ \t]*(?:unsafe\s+)?impl\b[^{;]*)\{", clean):
        hdr = m.group(1)
        im = _RUST_IMPL_RE.match(hdr)
        if not im:
            continue
        open_idx = m.end() - 1
        close_idx = _find_matching_brace(clean, open_idx)
        if close_idx is None:
            continue
        ty = im.group("ty").split("::")[-1]
        tr = im.group("trait").split("::")[-1] if im.group("trait") else None
        impl_spans.append((open_idx, close_idx, ty, tr))

    def _enclosing_impl(pos: int) -> tuple[str | None, str | None]:
        best = None
        for lo_i, hi_i, ty, tr in impl_spans:
            if lo_i < pos < hi_i:
                if best is None or (hi_i - lo_i) < (best[1] - best[0]):
                    best = (lo_i, hi_i, ty, tr)
        return (best[2], best[3]) if best else (None, None)

    funcs: list[dict[str, Any]] = []
    n = len(clean)
    for m in _RUST_FN_RE.finditer(clean):
        name = m.group("name")
        vis_raw = (m.group("vis") or "").strip()
        # Scan forward from match end to find `{` (or `;` for trait declarations).
        pos = m.end()
        # Skip optional generic `<...>` and `(...)` and return type / where clause
        pdepth = 0
        adepth = 0
        body_open = None
        while pos < n:
            ch = clean[pos]
            if ch == "(":
                pdepth += 1
            elif ch == ")":
                pdepth = max(0, pdepth - 1)
            elif ch == "<" and pdepth == 0:
                adepth += 1
            elif ch == ">" and pdepth == 0 and adepth > 0:
                adepth -= 1
            elif ch == ";" and pdepth == 0:
                break
            elif ch == "{" and pdepth == 0:
                body_open = pos
                break
            pos += 1
        if body_open is None:
            continue
        body_close = _find_matching_brace(clean, body_open)
        if body_close is None:
            continue
        fn_kw_pos = m.start("name")
        lo = _line_of(clean, fn_kw_pos)
        hi = _line_of(clean, body_close)
        impl_ty, impl_tr = _enclosing_impl(fn_kw_pos)
        qsym = f"{impl_ty}::{name}" if impl_ty else name
        body = clean[body_open:body_close + 1]
        branch_pts = len(re.findall(r"\b(?:if|else|match|for|while|loop)\b|\?", body))
        if impl_tr:
            vis = "trait_impl"
        elif vis_raw == "pub":
            vis = "pub"
        elif vis_raw.startswith("pub(crate)"):
            vis = "pub(crate)"
        elif vis_raw.startswith("pub(super)"):
            vis = "pub(super)"
        else:
            vis = "private"
        funcs.append({
            "symbol": name,
            "qualified_symbol": qsym,
            "start_line": lo,
            "end_line": hi,
            "is_static": vis == "private",
            "calls": _extract_calls(body, name),
            "branch_points": branch_pts,
            "impl_type": impl_ty,
            "impl_trait": impl_tr,
            "visibility": vis,
        })
    # Drop nested inner helper fns that sit completely inside an outer fn's span so top-level/impl methods stay clean.
    funcs.sort(key=lambda f: (f["start_line"], -(f["end_line"] - f["start_line"])))
    filtered: list[dict[str, Any]] = []
    for f in funcs:
        if any(o["start_line"] < f["start_line"] and f["end_line"] < o["end_line"] for o in filtered):
            continue
        filtered.append(f)
    return filtered


def build_audit_symbol_graph(
    repo: Path,
    *,
    scope_files: list[str] | tuple[str, ...] | None = None,
    max_files: int = 2000,
) -> dict[str, Any]:
    """Build symbol graph using `repo_coverage` (tree-sitter), falling back cleanly to pure Python."""
    base = build_repo_symbol_graph(repo, scope_files=scope_files, max_files=max_files)
    # If tree-sitter parsed functions normally, return directly!
    if base.get("functions") or not any(
        f.get("status") == "parser_unavailable" for f in (base.get("files") or {}).values()
    ):
        return base

    root = repo.resolve()
    files: dict[str, dict[str, Any]] = {}
    functions: dict[str, dict[str, Any]] = {}
    symbol_index: dict[str, list[str]] = {}

    for rel, finfo in sorted((base.get("files") or {}).items()):
        p = (root / rel).resolve()
        try:
            raw = p.read_bytes()
        except OSError:
            continue
        text = raw.decode("utf-8", errors="replace")
        sha = hashlib.sha256(raw).hexdigest()
        total_lines = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
        if text == "":
            total_lines = 0
        suffix = Path(rel).suffix.lower()
        is_rust = suffix == ".rs"
        clean = _strip_comments_and_strings_preserve_lines(text)
        parsed_fns = _parse_rust_functions(clean) if is_rust else _parse_c_functions(clean)

        is_header = suffix in _HEADER_SUFFIXES
        files[rel] = {
            **finfo,
            "sha256": sha,
            "total_lines": total_lines,
            "status": "python_fallback_parsed",
            "function_count": len(parsed_fns),
            "is_impl": suffix in _IMPL_SUFFIXES,
            "is_header": is_header,
            "has_executable_header_logic": is_header and header_has_executable_logic(text, len(parsed_fns)),
            "language": "rust" if is_rust else "c_family",
        }
        for f in parsed_fns:
            fn_id = f"{rel}:{f['start_line']}:{f['symbol']}"
            entry = {
                "id": fn_id,
                "path": rel,
                "sha256": sha,
                "symbol": f["symbol"],
                "qualified_symbol": f["qualified_symbol"],
                "start_line": f["start_line"],
                "end_line": f["end_line"],
                "lines": max(1, f["end_line"] - f["start_line"] + 1),
                "is_static": bool(f["is_static"]),
                "calls": list(f["calls"]),
                "branch_points": int(f["branch_points"]),
                "language": "rust" if is_rust else "c_family",
                "impl_type": f.get("impl_type"),
                "impl_trait": f.get("impl_trait"),
                "visibility": f.get("visibility", "pub"),
                "scope": "function",
            }
            functions[fn_id] = entry
            symbol_index.setdefault(f["symbol"], []).append(fn_id)

    # Link callees & callers while respecting C `static` internal linkage and Rust common-method guard.
    callees: dict[str, list[str]] = {}
    callers: dict[str, list[str]] = {fn_id: [] for fn_id in functions}
    for fn_id, fn in functions.items():
        caller_path = fn["path"]
        targets: list[str] = []
        seen_t: set[str] = set()
        for sym in fn["calls"]:
            cands = symbol_index.get(sym) or []
            if not cands:
                continue
            local_cands = [tid for tid in cands if functions[tid]["path"] == caller_path]
            pool = local_cands if local_cands else cands
            for tid in pool:
                if tid == fn_id or tid in seen_t:
                    continue
                tfn = functions[tid]
                if tfn["path"] != caller_path:
                    if tfn["language"] == "rust":
                        if sym in _RUST_COMMON_METHODS:
                            continue
                        if tfn.get("visibility") == "private":
                            continue
                    elif tfn["is_static"] and files[tfn["path"]]["is_impl"]:
                        continue
                seen_t.add(tid)
                targets.append(tid)
                callers[tid].append(fn_id)
        callees[fn_id] = sorted(targets)
    for fn_id in callers:
        callers[fn_id].sort()

    return {
        **base,
        "files": files,
        "functions": functions,
        "symbol_index": symbol_index,
        "callees": callees,
        "callers": callers,
        "parser_backend": "python_fallback",
    }
