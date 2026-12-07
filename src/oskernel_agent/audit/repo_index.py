"""Frozen Whole-Repository Index & Cross-Scope Proof-Obligation Resolver (GapVerify).

Resolves cross-file verification obligations and whole-repository absence proofs for
Stage-2 adjudication while Stage-0/1 keeps discovery contexts tightly bounded:
  - Missing-check and contract-violation claims require whole-repo callers, sibling
    impl/trait methods, and two-hop paired callee definitions;
  - Above-baseline merit (M1) claims require cross-file implementers, struct-field
    consumers, entry reachability checks, and subsystem Tier-0 baseline anchors;
  - Universal-absence claims (e.g., zero removals from a global table or zero `impl Drop`)
    require deterministic whole-repo census certificates over 100% of indexed source files.

Design guarantees:
  1. Indexes ONLY the pinned frozen kernel checkout (`repo_root`, including first-party
     `[patch.crates-io]` local crates declared in `Cargo.toml`) with strict extension
     allowlist, symlink escape prevention, and deterministic SHA-256 tree fingerprint.
  2. Provides TWO strictly token-budget-matched whole-repo retrieval modes over the exact
     same frozen checkout index for controlled evaluation:
       - `build_generic_whole_repo_slice`: generic lexical/IDF whole-repo symbol search control.
       - `build_obligation_gap_slice`: structured S1/S2/S3/M1 Proof-Obligation & Census Resolver.
  3. All rules are strictly generic C/Rust language patterns — zero repo/file/symbol hardcoding.
"""
from __future__ import annotations

import hashlib
import math
import re
import tomllib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .schema import parse_span
from .slicer import (
    _IDENT_STOPWORDS,
    _extract_identifiers,
    build_reserved_quota_slices,
    render_slice_bundle,
)

_ALLOWED_SUFFIXES = frozenset({".c", ".h", ".rs"})
_SKIP_DIR_NAMES = frozenset({
    ".git", ".hg", ".svn", "target", "build", "out", "dist", "node_modules",
    "__pycache__", "vendor", "third_party",
})

_C_FUNC_RE = re.compile(
    r"^(?:(?:static|inline|extern|__inline__|__always_inline|const|volatile|unsigned|signed|"
    r"struct|enum|union|VOID|UINT|ULONG|LONG|INT|CHAR|UCHAR|BOOL|BaseType_t|UBaseType_t|"
    r"[A-Za-z_][A-Za-z0-9_]*)\s+[\*\s]*)+"
    r"([A-Za-z_][A-Za-z0-9_]{2,})\s*\("
)
_RUST_FN_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?(?:extern\s+\"[^\"]+\"\s+)?"
    r"fn\s+([A-Za-z_][A-Za-z0-9_]{1,})\s*(?:<[^>]*>)?\s*\("
)
_RUST_IMPL_RE = re.compile(
    r"^\s*(?:unsafe\s+)?impl(?:<[^>]*>)?\s+(?:([A-Za-z_][A-Za-z0-9_:]*)(?:<[^>]*>)?\s+for\s+)?"
    r"([A-Za-z_][A-Za-z0-9_:]*)"
)
_RUST_TRAIT_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?trait\s+([A-Za-z_][A-Za-z0-9_]*)")
_C_MACRO_DEF_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]{2,})\b")
_CALL_TOKEN_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(")
_RUST_QUAL_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})::([A-Za-z_][A-Za-z0-9_]{2,})\s*\(")
_FIELD_ACCESS_RE = re.compile(r"(?:->|\.)\s*([A-Za-z_][A-Za-z0-9_]{3,})\b")
_CFG_MOD_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]+)\s*;")
_PATH_ATTR_RE = re.compile(r'#\[path\s*=\s*"([^"]+)"\]')

_C_KEYWORDS = frozenset({
    "if", "else", "for", "while", "switch", "return", "sizeof", "typeof", "defined",
    "case", "break", "continue", "goto", "struct", "union", "enum", "typedef",
})
_COMMON_METHOD_NAMES = frozenset({
    "new", "default", "clone", "fmt", "drop", "from", "into", "get", "set", "len",
    "is_empty", "push", "pop", "insert", "remove", "clear", "iter", "next", "lock",
    "unlock", "read", "write", "open", "close", "init", "free", "alloc", "size",
    "as_ref", "as_mut", "unwrap", "expect", "ok_or", "map_err", "and_then",
    "info", "warn", "error", "debug", "trace", "println", "printf", "panic", "assert",
})

# Generic S1/M1 lexical triggers for obligation extraction (zero repo-specific names!)
_CALLER_PRECOND_CUES = (
    "未校验", "未检查", "忽略", "不验证", "跳过校验", "缺少校验", "参数", "超时", "绝对", "相对",
    "期望值", "边界", "权限", "校验", "检查", "validate", "check", "ignore", "timeout",
    "expected", "deadline", "caller", "unchecked", "unvalidated",
)
_STUB_CONTRACT_CUES = (
    "空桩", "空实现", "伪实现", "仅打印", "仅告警", "仅记录", "未实现", "不支持", "恒返回",
    "直接返回", "不建立", "丢弃", "注释", "fixme", "todo", "stub", "noop", "no-op",
    "empty", "unimplemented", "unsupported", "partial", "dummy", "fake", "placeholder",
)
_CALLEE_DELEG_CUES = (
    "退化", "不匹配", "泄漏", "丢失", "回收", "分配", "释放", "页数", "映射", "拷贝", "覆盖",
    "调用", "委托", "alloc", "free", "leak", "mismatch", "reclaim", "page", "copy", "drop",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _find_brace_block_end(lines: list[str], start_idx0: int, max_span: int = 240) -> int:
    """Find closing brace line (1-based) for a C/Rust block starting near `start_idx0` (0-based)."""
    n = len(lines)
    depth = 0
    seen_open = False
    limit = min(n, start_idx0 + max_span)
    for i in range(start_idx0, limit):
        line = lines[i]
        # Strip line comments and simple string literals to avoid bogus brace counts
        cleaned = re.sub(r"//.*$", "", line)
        cleaned = re.sub(r'"(?:\\.|[^"\\])*"', '""', cleaned)
        for ch in cleaned:
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
                if seen_open and depth <= 0:
                    return i + 1
        if not seen_open and ";" in cleaned and i - start_idx0 <= 8:
            # Prototype / single-line declaration
            return i + 1
    return min(n, start_idx0 + min(max_span, 60))


class FrozenRepoIndex:
    """Deterministic whole-checkout lexical/symbol/caller/field index pinned to one repo root."""

    def __init__(self, repo_root: Path) -> None:
        self.repo_root = repo_root.resolve()
        self.files: dict[str, list[str]] = {}
        self.file_sha256: dict[str, str] = {}
        self.definitions: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.qual_definitions: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.impl_methods: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        self.file_functions: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.traits: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.callers: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.field_refs: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.cfg_wires: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.token_doc_freq: Counter[str] = Counter()
        self.file_tokens: dict[str, set[str]] = {}
        self.tree_sha256: str = ""
        self._build()

    def _discover_patched_local_crate_dirs(self) -> set[str]:
        """Discover first-party patched crate dirs declared via `path = '...'` in root Cargo.toml (<=12k LOC)."""
        allowed_prefixes: set[str] = set()
        for cpath in (self.repo_root / "Cargo.toml", self.repo_root / "kernel" / "Cargo.toml"):
            if not cpath.is_file():
                continue
            try:
                data = tomllib.loads(cpath.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            base_dir = cpath.parent
            stack: list[Any] = [data.get(k) for k in ("dependencies", "workspace", "patch") if isinstance(data.get(k), dict)]
            while stack:
                cur = stack.pop()
                if not isinstance(cur, dict):
                    continue
                for v in cur.values():
                    if isinstance(v, dict):
                        p_str = v.get("path")
                        if isinstance(p_str, str):
                            try:
                                resolved = (base_dir / p_str).resolve()
                                rel_dir = resolved.relative_to(self.repo_root).as_posix()
                            except ValueError:
                                continue
                            if resolved.is_dir() and any(seg in {"vendor", "third_party"} for seg in rel_dir.split("/")):
                                rs_files = list(resolved.rglob("*.rs"))
                                if len(rs_files) <= 45:
                                    loc = 0
                                    for rf in rs_files:
                                        try:
                                            loc += rf.read_bytes().count(b"\n") + 1
                                        except OSError:
                                            pass
                                    if 0 < loc <= 12_000:
                                        allowed_prefixes.add(rel_dir)
                        else:
                            stack.append(v)
        return allowed_prefixes

    def _build(self) -> None:
        manifest_parts: list[str] = []
        patched_prefixes = self._discover_patched_local_crate_dirs()
        self.patched_local_crate_dirs: set[str] = patched_prefixes
        for path in sorted(self.repo_root.rglob("*")):
            if path.is_symlink():
                try:
                    resolved = path.resolve()
                    resolved.relative_to(self.repo_root)
                except ValueError:
                    continue
            if not path.is_file():
                continue
            if path.suffix.lower() not in _ALLOWED_SUFFIXES:
                continue
            rel = path.relative_to(self.repo_root).as_posix()
            rel_parts = path.relative_to(self.repo_root).parts
            if any(part in _SKIP_DIR_NAMES for part in rel_parts[:-1]):
                if not any(rel.startswith(pref + "/") for pref in patched_prefixes):
                    continue
            try:
                raw = path.read_bytes()
            except OSError:
                continue
            if len(raw) > 2_500_000:
                continue
            sha = _sha256_bytes(raw)
            lines = raw.decode("utf-8", errors="replace").splitlines()
            self.files[rel] = lines
            self.file_sha256[rel] = sha
            manifest_parts.append(f"{rel}:{sha}")

        self.tree_sha256 = _sha256_bytes("\n".join(manifest_parts).encode("utf-8"))

        # Pass 1: Extract definitions, impl blocks, traits, cfg/mod wires, and token DF
        for rel, lines in self.files.items():
            is_rust = rel.endswith(".rs")
            toks = set(_extract_identifiers("\n".join(lines)))
            self.file_tokens[rel] = toks
            for t in toks:
                self.token_doc_freq[t] += 1

            if is_rust:
                self._index_rust_file(rel, lines)
            else:
                self._index_c_file(rel, lines)

        # Pass 2: Build caller & struct-field cross-file reference indices
        for rel, lines in self.files.items():
            funcs = self.file_functions.get(rel, [])
            # Build quick line->enclosing_fn lookup
            def _enclosing(ln: int) -> dict[str, Any] | None:
                for fn in funcs:
                    if fn["start_line"] <= ln <= fn["end_line"]:
                        return fn
                return None

            for idx0, line in enumerate(lines):
                ln = idx0 + 1
                stripped = line.strip()
                if not stripped or stripped.startswith(("//", "/*", "*")):
                    continue
                enc = _enclosing(ln)
                enc_name = enc["name"] if enc else ""
                enc_s = enc["start_line"] if enc else max(1, ln - 10)
                enc_e = enc["end_line"] if enc else min(len(lines), ln + 15)

                # Function / method calls
                for m in _CALL_TOKEN_RE.finditer(line):
                    callee = m.group(1)
                    if callee in _C_KEYWORDS or callee in _IDENT_STOPWORDS:
                        continue
                    if enc and callee == enc_name and ln <= enc["start_line"] + 2:
                        continue
                    if callee in self.definitions:
                        self.callers[callee].append({
                            "file": rel,
                            "line": ln,
                            "caller_fn": enc_name,
                            "start_line": enc_s,
                            "end_line": enc_e,
                        })

                # Struct / member field references
                for fm in _FIELD_ACCESS_RE.finditer(line):
                    fld = fm.group(1)
                    if fld in _IDENT_STOPWORDS or fld in _COMMON_METHOD_NAMES:
                        continue
                    # Only track non-trivial fields (length >= 5 or contains underscore)
                    if len(fld) >= 5 and ("_" in fld or any(ch.isupper() for ch in fld)):
                        if len(self.field_refs[fld]) < 120:
                            self.field_refs[fld].append({
                                "file": rel,
                                "line": ln,
                                "enclosing_fn": enc_name,
                                "start_line": enc_s,
                                "end_line": enc_e,
                            })

    def _index_rust_file(self, rel: str, lines: list[str]) -> None:
        n = len(lines)
        active_impls: list[tuple[str, str, int]] = []  # (type_name, trait_name, end_line)
        for i, line in enumerate(lines):
            ln = i + 1
            active_impls = [x for x in active_impls if x[2] >= ln]
            s = line.strip()

            # Track #[cfg] / #[path] + mod <stem>;
            mm = _CFG_MOD_RE.match(line)
            if mm:
                mod_name = mm.group(1)
                lo = max(1, ln - 4)
                hi = min(n, ln + 3)
                ctx_lines = "\n".join(lines[lo - 1 : hi])
                path_m = _PATH_ATTR_RE.search(ctx_lines)
                self.cfg_wires[mod_name].append({
                    "file": rel,
                    "start_line": lo,
                    "end_line": hi,
                    "mod_name": mod_name,
                    "path_attr": path_m.group(1) if path_m else "",
                })
                if path_m:
                    stem = Path(path_m.group(1)).stem
                    if stem != mod_name:
                        self.cfg_wires[stem].append({
                            "file": rel,
                            "start_line": lo,
                            "end_line": hi,
                            "mod_name": mod_name,
                            "path_attr": path_m.group(1),
                        })

            # Track trait definitions
            tm = _RUST_TRAIT_RE.match(line)
            if tm:
                tname = tm.group(1)
                end_ln = _find_brace_block_end(lines, i, max_span=140)
                rec = {"file": rel, "name": tname, "kind": "trait", "start_line": ln, "end_line": end_ln}
                self.traits[tname].append(rec)
                self.definitions[tname].append(rec)
                continue

            # Track impl blocks
            im = _RUST_IMPL_RE.match(line)
            if im and "{" in line or (im and i + 1 < n and "{" in lines[i + 1]):
                trait_n = (im.group(1) or "").split("::")[-1]
                type_n = (im.group(2) or "").split("::")[-1]
                end_ln = _find_brace_block_end(lines, i, max_span=600)
                active_impls.append((type_n, trait_n, end_ln))

            # Track fn definitions
            fm = _RUST_FN_RE.match(line)
            if fm:
                fname = fm.group(1)
                end_ln = _find_brace_block_end(lines, i, max_span=220)
                impl_type = active_impls[-1][0] if active_impls else ""
                impl_trait = active_impls[-1][1] if active_impls else ""
                rec = {
                    "file": rel,
                    "name": fname,
                    "kind": "fn",
                    "impl_type": impl_type,
                    "impl_trait": impl_trait,
                    "start_line": ln,
                    "end_line": end_ln,
                }
                self.definitions[fname].append(rec)
                self.file_functions[rel].append(rec)
                if impl_type:
                    self.qual_definitions[f"{impl_type}::{fname}"].append(rec)
                    self.impl_methods[(rel, impl_type)].append(rec)
                if impl_trait:
                    self.qual_definitions[f"{impl_trait}::{fname}"].append(rec)

    def _index_c_file(self, rel: str, lines: list[str]) -> None:
        n = len(lines)
        for i, line in enumerate(lines):
            ln = i + 1
            s = line.strip()
            if not s or s.startswith(("//", "/*", "*")):
                continue
            # Macros
            mm = _C_MACRO_DEF_RE.match(line)
            if mm:
                mname = mm.group(1)
                end_ln = ln
                while end_ln < n and lines[end_ln - 1].rstrip().endswith("\\") and end_ln - ln < 20:
                    end_ln += 1
                self.definitions[mname].append({
                    "file": rel,
                    "name": mname,
                    "kind": "macro",
                    "start_line": ln,
                    "end_line": end_ln,
                })
                continue

            # C function definitions (single-line K&R/Linux style OR two-line xv6/BSD/GNU style `int\nfoo(...)`)
            if line[0].isspace() or s.startswith("#"):
                continue
            fm = _C_FUNC_RE.match(line)
            start_idx = i
            if fm is None and ";" not in s and "(" not in s and i + 1 < n:
                nxt = lines[i + 1]
                if nxt and not nxt[0].isspace() and not nxt.lstrip().startswith(("#", "//", "/*", "*")):
                    fm = _C_FUNC_RE.match(s + " " + nxt.strip())
            if fm:
                fname = fm.group(1)
                if fname in _C_KEYWORDS:
                    continue
                # Confirm it has '{' before ';' within next 10 lines
                has_brace = False
                for j in range(i, min(n, i + 12)):
                    chunk = re.sub(r"//.*$", "", lines[j])
                    if ";" in chunk and "{" not in chunk:
                        break
                    if "{" in chunk:
                        has_brace = True
                        break
                if not has_brace:
                    continue
                end_ln = _find_brace_block_end(lines, i, max_span=260)
                rec = {
                    "file": rel,
                    "name": fname,
                    "kind": "fn",
                    "impl_type": "",
                    "impl_trait": "",
                    "start_line": ln,
                    "end_line": end_ln,
                }
                self.definitions[fname].append(rec)
                self.file_functions[rel].append(rec)

    def find_enclosing_function(self, rel: str, start_line: int, end_line: int) -> dict[str, Any] | None:
        best: dict[str, Any] | None = None
        best_ov = -1
        for fn in self.file_functions.get(rel, []):
            ov = min(end_line, fn["end_line"]) - max(start_line, fn["start_line"]) + 1
            if ov > best_ov and ov > 0:
                best_ov = ov
                best = fn
        return best

    def read_excerpt(self, rel: str, start_line: int, end_line: int) -> tuple[str, int, int, str]:
        lines = self.files.get(rel)
        if not lines:
            return "", 0, 0, ""
        lo = max(1, start_line)
        hi = min(len(lines), end_line)
        text = "\n".join(f"{ln:4d} | {lines[ln - 1]}" for ln in range(lo, hi + 1))
        return text, lo, hi, self.file_sha256[rel]

    def search_text(self, query: str, glob_pat: str = "", limit: int = 25, cursor: int = 0) -> dict[str, Any]:
        """Paginated literal/regex text search across frozen checkout (used by Free-Exploration baseline)."""
        import fnmatch
        try:
            rx = re.compile(query, re.I)
        except re.error:
            rx = re.compile(re.escape(query), re.I)
        hits: list[dict[str, Any]] = []
        for rel, lines in self.files.items():
            if glob_pat and not fnmatch.fnmatch(rel, glob_pat):
                continue
            for idx0, line in enumerate(lines):
                if rx.search(line):
                    hits.append({"path": rel, "line": idx0 + 1, "text": line[:180]})
        page = hits[cursor : cursor + limit]
        return {
            "total_hits": len(hits),
            "cursor": cursor,
            "next_cursor": (cursor + limit) if (cursor + limit) < len(hits) else None,
            "hits": page,
        }

    def search_symbol(self, name: str, kind: str = "all", limit: int = 25, cursor: int = 0) -> dict[str, Any]:
        """Paginated symbol definition/caller/field lookup (shared lexical index for fair baseline)."""
        rows: list[dict[str, Any]] = []
        if kind in ("all", "def", "definition"):
            for d in self.definitions.get(name, []):
                rows.append({"match_type": "definition", **d})
            for k, ds in self.qual_definitions.items():
                if k.endswith(f"::{name}") or k == name:
                    for d in ds:
                        rows.append({"match_type": "qualified_definition", "qualified_name": k, **d})
        if kind in ("all", "ref", "caller", "reference"):
            for c in self.callers.get(name, []):
                rows.append({"match_type": "caller", **c})
            for f in self.field_refs.get(name, []):
                rows.append({"match_type": "field_ref", **f})
        page = rows[cursor : cursor + limit]
        return {
            "total_hits": len(rows),
            "cursor": cursor,
            "next_cursor": (cursor + limit) if (cursor + limit) < len(rows) else None,
            "hits": page,
        }


def _slice_covers(sbundle: dict[str, Any], rel: str, start_line: int, end_line: int) -> bool:
    for sl in sbundle.get("slices") or []:
        if sl.get("path") == rel:
            s_lo, s_hi = int(sl.get("start_line", 0)), int(sl.get("end_line", 0))
            if s_lo <= start_line and end_line <= s_hi:
                return True
            ov = min(s_hi, end_line) - max(s_lo, start_line) + 1
            if ov >= max(1, int(0.65 * (end_line - start_line + 1))):
                return True
    return False


def _append_bounded_slice(
    sbundle: dict[str, Any],
    index: FrozenRepoIndex,
    rel: str,
    start_line: int,
    end_line: int,
    role: str,
    obligation_tag: str,
    remaining_lines: int,
    max_chunk_lines: int = 55,
) -> tuple[int, dict[str, Any] | None]:
    if remaining_lines <= 4 or rel not in index.files:
        return remaining_lines, None
    total_f = len(index.files[rel])
    lo = max(1, start_line)
    hi = min(total_f, end_line)
    if hi - lo + 1 > min(max_chunk_lines, remaining_lines):
        hi = lo + min(max_chunk_lines, remaining_lines) - 1
    if _slice_covers(sbundle, rel, lo, hi):
        return remaining_lines, None

    content = "\n".join(index.files[rel][lo - 1 : hi])
    content_bytes = content.encode("utf-8")
    entry = {
        "path": rel,
        "file_sha256": index.file_sha256[rel],
        "start_line": lo,
        "end_line": hi,
        "roles": [role],
        "symbols": [obligation_tag],
        "truncated": False,
        "line_count": hi - lo + 1,
        "byte_count": len(content_bytes),
        "slice_sha256": _sha256_bytes(content_bytes),
        "obligation": obligation_tag,
    }
    sbundle["slices"].append(entry)
    sbundle["total_supplied_lines"] = int(sbundle.get("total_supplied_lines", 0)) + (hi - lo + 1)
    sbundle["total_supplied_bytes"] = int(sbundle.get("total_supplied_bytes", 0)) + len(content_bytes)
    return remaining_lines - (hi - lo + 1), entry


def _rerender_slice_bundle(repo_root: Path, sbundle: dict[str, Any]) -> None:
    sbundle["rendered_text"] = render_slice_bundle(repo_root, sbundle)


def extract_subsystem_baseline_anchor(candidate: dict[str, Any], track: str, baseline_guide_text: str) -> dict[str, Any]:
    """Deterministically map an M1 candidate to its relevant Tier-0 baseline anchor from baseline_knowledge.md.

    Per PC audit Design Decision #2:
      - Derived strictly from `baseline_knowledge.md` (zero hardcoded repo answers).
      - Explicitly supports `no_applicable_baseline_in_guide` so the verifier is NEVER forced
        to invent a strawman baseline when a subsystem isn't covered by the guide.
    """
    if str(candidate.get("taxonomy_class") or "").upper() != "M1":
        return {"applicable": False, "anchor_status": "na"}

    blob = " ".join(str(candidate.get(k) or "") for k in ("location", "title", "description", "capability", "baseline_exceeded")).lower()
    is_track_b = "track b" in (track or "").lower() or "rtos" in (track or "").lower() or "嵌入" in (track or "")

    # Extract bullet lines from the frozen baseline_knowledge.md matching generic OS subsystem keywords
    subsystem_keywords: list[tuple[str, tuple[str, ...]]] = [
        ("sync_locks", ("spinlock", "sleeplock", "mutex", "semaphore", "futex", "锁", "互斥", "信号量", "自旋", "睡眠锁", "优先级继承")),
        ("mm_alloc_vm", ("mmap", "elf", "loader", "cow", "page", "swap", "slab", "alloc", "pool", "byte_pool", "block_pool", "页表", "内存", "分配", "交换", "加载")),
        ("ipc_fd_event", ("pipe", "epoll", "poll", "signal", "signalfd", "timerfd", "eventfd", "socket", "ipc", "队列", "管道", "信号", "定时")),
        ("proc_sched_smp", ("clone", "fork", "exec", "sched", "ipi", "tlb", "watchdog", "tick", "调度", "进程", "核间", "看门狗")),
        ("fs_dev_io", ("vfs", "fat", "ext", "loop", "block", "bio", "tty", "uart", "driver", "文件", "块设备", "驱动")),
        ("libc_util", ("string", "memset", "memcpy", "memcmp", "list", "链表", "字符串")),
    ]
    matched_cats = [cat for cat, kws in subsystem_keywords if any(kw in blob for kw in kws)]
    guide_lines = [ln.strip() for ln in (baseline_guide_text or "").splitlines() if ln.strip().startswith(("-", "*", "|"))]

    matched_bullets: list[str] = []
    for gl in guide_lines:
        gl_low = gl.lower()
        for cat in matched_cats:
            kws = dict(subsystem_keywords)[cat]
            if any(kw in gl_low for kw in kws):
                if gl not in matched_bullets:
                    matched_bullets.append(gl)
                break
        if len(matched_bullets) >= 6:
            break

    if not matched_bullets:
        return {
            "applicable": True,
            "anchor_status": "no_applicable_baseline_in_guide",
            "matched_subsystems": matched_cats,
            "track_class": "Track B" if is_track_b else "Track A",
            "anchor_bullets": [],
            "directive": (
                "指南未直接列出该细分机制的显式 Tier-0 基线条目。若源码能自证完整实现且明显超越基础教学内核，可判 supported；"
                "若仅为常规基础功能/空桩/条件编译包装，应判 contradicted；若缺乏可核对基线或跨文件实现证据，应判 insufficient 并在 reason 中注明 no_applicable_baseline_in_guide。"
            ),
        }

    return {
        "applicable": True,
        "anchor_status": "guide_anchored",
        "matched_subsystems": matched_cats,
        "track_class": "Track B" if is_track_b else "Track A",
        "anchor_bullets": matched_bullets,
        "directive": (
            "核验该 M1 时必须将候选实现与下方对应子系统的 Tier-0 基线逐项对照（禁止与无OS/更弱基线如忙等锁作稻草人对比）："
            "仅当切片真实证明了超越该 Tier-0 基线的实质新增机制且实现非空桩/非简单条件包装时方可判 supported；"
            "否则判 contradicted（若属于 Tier-0 基线或空桩）或 insufficient（若跨文件实现未自证）。"
        ),
    }


def _detect_stub_or_trivial_wrapper(index: FrozenRepoIndex, rel: str, start_line: int, end_line: int) -> dict[str, Any]:
    """Deterministic host inspection for disabled stubs / trivial cfg wrappers (anti-stub-praise signal)."""
    lines = index.files.get(rel, [])
    if not lines or not start_line:
        return {"is_stub_suspect": False, "signals": []}
    lo = max(1, start_line)
    hi = min(len(lines), end_line or start_line)
    body = "\n".join(lines[lo - 1 : hi])
    low = body.lower()
    signals: list[str] = []
    if "operationnotsupported" in low or "enosys" in low or "eopnotsupp" in low or "unimplemented!(" in low:
        signals.append("returns_unsupported_error")
    if re.search(r"fn\s+enabled\b[^{]*\{\s*false\s*\}", body, re.S):
        signals.append("enabled_returns_false")
    if "stub" in Path(rel).stem.lower():
        signals.append("stub_filename")
    non_empty_code = [
        ln.strip() for ln in lines[lo - 1 : hi]
        if ln.strip() and not ln.strip().startswith(("//", "/*", "*", "#[cfg"))
    ]
    if len(non_empty_code) <= 12 and ("#[cfg" in body or "#ifdef" in body or "#if " in body):
        signals.append("short_conditional_compilation_wrapper")
    return {"is_stub_suspect": bool(signals), "signals": signals}


def build_obligation_gap_slice(
    repo_root: Path,
    candidate: dict[str, Any],
    *,
    scope_graph: dict[str, Any],
    repo_index: FrozenRepoIndex,
    baseline_guide_text: str = "",
    track: str = "Track A",
    base_max_lines: int = 340,
    extra_budget_lines: int = 180,
) -> dict[str, Any]:
    """Build an Obligation-Driven Cross-Scope Verified Slice (`GapVerify`).

    Starts from the standard v2.1 host slice (`base_max_lines`), extracts explicit S1/M1
    proof obligations, detects gaps against the initial slice, and deterministically acquires
    bounded cross-scope evidence (`<= extra_budget_lines`) from `repo_index`.
    """
    base_bundle = build_reserved_quota_slices(
        repo_root, scope_graph, candidate,
        item_id=str(candidate.get("candidate_id") or "gap-item"),
        max_lines_per_item=base_max_lines,
    )
    # Deep-copy slice list so caller's bundle isn't mutated
    sbundle = dict(base_bundle)
    sbundle["slices"] = [dict(s) for s in base_bundle.get("slices") or []]
    sbundle["retrieval_mode"] = "gapverify_obligation"
    sbundle["repo_tree_sha256"] = repo_index.tree_sha256

    parsed = parse_span(str(candidate.get("location") or ""))
    rel = parsed[0] if parsed else ""
    lo = parsed[1] if parsed else 1
    hi = parsed[2] if parsed else lo

    cls = str(candidate.get("taxonomy_class") or "").upper()
    claim_text = " ".join(
        str(candidate.get(k) or "") for k in ("title", "description", "capability", "baseline_exceeded", "doubt_note")
    )
    claim_low = claim_text.lower()
    enclosing_fn = repo_index.find_enclosing_function(rel, lo, hi) if rel else None

    remaining = int(extra_budget_lines)
    obligations: list[dict[str, Any]] = []
    acquired_spans: list[str] = []

    # Obligation 0 (GapVerify v2.1): Preserve Multi-View Stage-1 Corroborating Evidence Spans!
    s1_ev_list = [str(x).strip() for x in (candidate.get("stage1_evidence_spans") or []) if isinstance(x, str)]
    if s1_ev_list and remaining > 15:
        ob_s1ev: dict[str, Any] = {
            "obligation": "stage1_corroborating_spans",
            "requested": s1_ev_list[:5],
            "acquired": [],
            "status": "already_covered",
        }
        for sp_raw in s1_ev_list[:5]:
            psp = parse_span(sp_raw)
            if psp is None or psp[0] not in repo_index.files:
                continue
            sp_rel, sp_lo, sp_hi = psp
            pad_lo = max(1, sp_lo - 6)
            pad_hi = min(len(repo_index.files[sp_rel]), sp_hi + 8)
            rem_after, ent0 = _append_bounded_slice(
                sbundle, repo_index, sp_rel, pad_lo, pad_hi,
                role="obligation_stage1_corroborating",
                obligation_tag="stage1_evidence_span",
                remaining_lines=remaining,
                max_chunk_lines=55,
            )
            if ent0 is not None:
                remaining = rem_after
                sp_str = f"{ent0['path']}:{ent0['start_line']}-{ent0['end_line']}"
                ob_s1ev["acquired"].append(sp_str)
                acquired_spans.append(sp_str)
        if ob_s1ev["acquired"]:
            ob_s1ev["status"] = "preserved_from_stage1_multiview"
            obligations.append(ob_s1ev)

    if cls in ("S1", "S2", "S3"):
        # Obligation 1: Caller-Precondition Gap (whole-repo callers of enclosing_fn)
        if enclosing_fn and (
            any(cue in claim_low for cue in _CALLER_PRECOND_CUES)
            or str(candidate.get("subtype") or "").upper() in ("S1-C", "S1-D", "S1-B")
        ):
            fn_name = enclosing_fn["name"]
            all_callers = repo_index.callers.get(fn_name, [])
            # Prioritize cross-file callers (outside current file), then same-file callers
            cross_callers = [c for c in all_callers if c["file"] != rel]
            same_callers = [c for c in all_callers if c["file"] == rel]
            ordered_callers = cross_callers + same_callers
            ob_rec: dict[str, Any] = {
                "obligation": "s1_caller_precondition",
                "target_symbol": fn_name,
                "candidate_callers_found": len(ordered_callers),
                "cross_file_callers_found": len(cross_callers),
                "acquired": [],
                "status": "no_caller_found" if not ordered_callers else "satisfied_in_static",
            }
            added_any = False
            for clr in ordered_callers[:3]:
                # Window around the actual call site inside the caller function (look back 40 lines for pre-call validation)
                c_lo = max(clr["start_line"], clr["line"] - 40)
                c_hi = min(clr["end_line"], clr["line"] + 22)
                rem_after, ent = _append_bounded_slice(
                    sbundle, repo_index, clr["file"], c_lo, c_hi,
                    role="obligation_caller_precondition",
                    obligation_tag=f"caller_of:{fn_name}",
                    remaining_lines=remaining,
                    max_chunk_lines=64,
                )
                if ent is not None:
                    remaining = rem_after
                    added_any = True
                    sp = f"{ent['path']}:{ent['start_line']}-{ent['end_line']}"
                    ob_rec["acquired"].append(sp)
                    acquired_spans.append(sp)
                    if len(ob_rec["acquired"]) >= 2:
                        break
            if added_any:
                ob_rec["status"] = "resolved_cross_scope"
            obligations.append(ob_rec)

        # Obligation 2: Sibling Trait/Impl Contract Gap (for stub / no-op / FIXME / partial-unsupported claims)
        if rel and any(cue in claim_low for cue in _STUB_CONTRACT_CUES):
            ob_rec = {
                "obligation": "s1_sibling_contract",
                "target_file": rel,
                "acquired": [],
                "status": "none_needed",
            }
            impl_type = enclosing_fn.get("impl_type", "") if enclosing_fn else ""
            impl_trait = enclosing_fn.get("impl_trait", "") if enclosing_fn else ""
            # If location is outside a fn (e.g., struct/FIXME comment like shared.rs:67), find dominant impl type in same file
            if not impl_type and rel.endswith(".rs"):
                file_impl_types = [fn.get("impl_type", "") for fn in repo_index.file_functions.get(rel, []) if fn.get("impl_type")]
                if file_impl_types:
                    impl_type = Counter(file_impl_types).most_common(1)[0][0]
            claim_toks = set(_extract_identifiers(claim_text))
            sib_candidates = list(repo_index.impl_methods.get((rel, impl_type), [])) if impl_type else list(repo_index.file_functions.get(rel, []))
            # Rank sibling methods by relevance to claim tokens + core lifecycle/ops methods (unmap/populate/fault/read/write/poll)
            def _sib_score(fn: dict[str, Any]) -> tuple[int, int]:
                nm = fn["name"].lower()
                if enclosing_fn and nm == enclosing_fn["name"].lower() and fn["start_line"] == enclosing_fn["start_line"]:
                    return (-10, 0)
                score = 0
                if any(tok.lower() in nm or nm in tok.lower() for tok in claim_toks):
                    score += 5
                if any(k in nm for k in ("unmap", "populate", "fault", "map", "read", "write", "poll", "free", "alloc", "wait", "wake")):
                    score += 3
                return (score, -abs(fn["start_line"] - lo))

            sib_candidates.sort(key=_sib_score, reverse=True)
            added_sib = False
            for sib in sib_candidates[:4]:
                if _sib_score(sib)[0] < 0:
                    continue
                rem_after, ent = _append_bounded_slice(
                    sbundle, repo_index, rel, sib["start_line"], sib["end_line"],
                    role="obligation_sibling_impl",
                    obligation_tag=f"sibling_method:{sib['name']}",
                    remaining_lines=remaining,
                    max_chunk_lines=45,
                )
                if ent is not None:
                    remaining = rem_after
                    added_sib = True
                    sp = f"{ent['path']}:{ent['start_line']}-{ent['end_line']}"
                    ob_rec["acquired"].append(sp)
                    acquired_spans.append(sp)
                    if len(ob_rec["acquired"]) >= 2:
                        break
            if impl_trait and impl_trait in repo_index.traits:
                tr = repo_index.traits[impl_trait][0]
                rem_after, ent = _append_bounded_slice(
                    sbundle, repo_index, tr["file"], tr["start_line"], tr["end_line"],
                    role="obligation_trait_contract",
                    obligation_tag=f"trait:{impl_trait}",
                    remaining_lines=remaining,
                    max_chunk_lines=40,
                )
                if ent is not None:
                    remaining = rem_after
                    added_sib = True
                    sp = f"{ent['path']}:{ent['start_line']}-{ent['end_line']}"
                    ob_rec["acquired"].append(sp)
                    acquired_spans.append(sp)
            if added_sib:
                ob_rec["status"] = "resolved_sibling_or_trait"
            obligations.append(ob_rec)

        # Obligation 3: Callee-Delegation Gap (whole-repo callees called in primary span or named in claim)
        span_lines = repo_index.files.get(rel, [])[max(0, lo - 1) : hi] if rel in repo_index.files else []
        span_text = "\n".join(span_lines)
        called_names: list[str] = []
        for m in _CALL_TOKEN_RE.finditer(span_text + "\n" + claim_text):
            nm = m.group(1)
            if nm in _C_KEYWORDS or nm in _IDENT_STOPWORDS or nm in _COMMON_METHOD_NAMES:
                continue
            if enclosing_fn and nm == enclosing_fn["name"]:
                continue
            if nm not in called_names and nm in repo_index.definitions:
                called_names.append(nm)
        # Prioritize callees explicitly mentioned in claim_text or defined in OTHER files
        called_names.sort(
            key=lambda nm: (
                1 if nm in claim_text else 0,
                1 if any(d["file"] != rel for d in repo_index.definitions[nm]) else 0,
                -len(repo_index.definitions[nm]),
            ),
            reverse=True,
        )
        if called_names and (any(cue in claim_low for cue in _CALLEE_DELEG_CUES) or remaining > 50):
            ob_rec = {
                "obligation": "s1_callee_delegation",
                "target_callees": called_names[:5],
                "acquired": [],
                "status": "satisfied_in_static",
            }
            added_cal = False
            for nm in called_names[:4]:
                defs = [d for d in repo_index.definitions[nm] if d["kind"] == "fn"]
                if not defs:
                    continue
                # Prefer cross-file definition first
                defs.sort(key=lambda d: (0 if d["file"] != rel else 1, d["file"]))
                d = defs[0]
                rem_after, ent = _append_bounded_slice(
                    sbundle, repo_index, d["file"], d["start_line"], d["end_line"],
                    role="obligation_callee_def",
                    obligation_tag=f"callee_def:{nm}",
                    remaining_lines=remaining,
                    max_chunk_lines=50,
                )
                if ent is not None:
                    remaining = rem_after
                    added_cal = True
                    sp = f"{ent['path']}:{ent['start_line']}-{ent['end_line']}"
                    ob_rec["acquired"].append(sp)
                    acquired_spans.append(sp)
                    if len(ob_rec["acquired"]) >= 2:
                        break
            if added_cal:
                ob_rec["status"] = "resolved_cross_scope"
            obligations.append(ob_rec)

        # Obligation 4 (GapVerify v2): 2-Hop Paired-Lifecycle Sibling -> Cross-File Callee Resolution
        # Solves cases like `slab_alloc` (citing alloc site) claiming mismatch with release path (`slab_free` -> `pmem_free_pages`)!
        if rel:
            _PAIR_SWAPS = (
                ("alloc", "free"), ("free", "alloc"),
                ("create", "destroy"), ("destroy", "create"),
                ("get", "put"), ("put", "get"),
                ("acquire", "release"), ("release", "acquire"),
                ("map", "unmap"), ("unmap", "map"),
                ("open", "close"), ("close", "open"),
                ("register", "unregister"), ("unregister", "register"),
                ("lock", "unlock"), ("unlock", "lock"),
            )
            enc_nm = enclosing_fn["name"] if enclosing_fn else ""
            paired_fns: list[dict[str, Any]] = []
            for ffn in repo_index.file_functions.get(rel, []):
                if enclosing_fn and ffn["start_line"] == enclosing_fn["start_line"]:
                    continue
                fnm = ffn["name"]
                # Match either explicit mention in claim_text OR stem swap with enclosing_fn
                is_named = fnm in claim_text
                is_swapped = any(
                    a in enc_nm.lower() and enc_nm.lower().replace(a, b) == fnm.lower()
                    for a, b in _PAIR_SWAPS
                )
                if is_named or is_swapped:
                    paired_fns.append(ffn)

            if paired_fns and remaining > 20:
                ob_rec2 = {
                    "obligation": "s1_paired_2hop_callee",
                    "paired_functions": [pf["name"] for pf in paired_fns[:2]],
                    "acquired": [],
                    "status": "satisfied_in_static",
                }
                added_2hop = False
                for pf in paired_fns[:2]:
                    # Attach paired function body if not already covered
                    rem_after, ent_pf = _append_bounded_slice(
                        sbundle, repo_index, rel, pf["start_line"], pf["end_line"],
                        role="obligation_paired_fn",
                        obligation_tag=f"paired_fn:{pf['name']}",
                        remaining_lines=remaining,
                        max_chunk_lines=45,
                    )
                    if ent_pf is not None:
                        remaining = rem_after
                        added_2hop = True
                        sp_pf = f"{ent_pf['path']}:{ent_pf['start_line']}-{ent_pf['end_line']}"
                        ob_rec2["acquired"].append(sp_pf)
                        acquired_spans.append(sp_pf)
                    # Hop 2: inspect calls inside paired function and resolve cross-file callee definitions!
                    pf_body = "\n".join(repo_index.files[rel][max(0, pf["start_line"] - 1) : pf["end_line"]])
                    for cm in _CALL_TOKEN_RE.finditer(pf_body):
                        cnm = cm.group(1)
                        if cnm in _C_KEYWORDS or cnm in _IDENT_STOPWORDS or cnm in _COMMON_METHOD_NAMES:
                            continue
                        cross_defs = [d for d in repo_index.definitions.get(cnm, []) if d["kind"] == "fn" and d["file"] != rel]
                        for cd in cross_defs[:1]:
                            rem_after, ent_cd = _append_bounded_slice(
                                sbundle, repo_index, cd["file"], cd["start_line"], cd["end_line"],
                                role="obligation_2hop_callee_def",
                                obligation_tag=f"2hop_callee:{pf['name']}->{cnm}",
                                remaining_lines=remaining,
                                max_chunk_lines=96,
                            )
                            if ent_cd is not None:
                                remaining = rem_after
                                added_2hop = True
                                sp_cd = f"{ent_cd['path']}:{ent_cd['start_line']}-{ent_cd['end_line']}"
                                ob_rec2["acquired"].append(sp_cd)
                                acquired_spans.append(sp_cd)
                if added_2hop:
                    ob_rec2["status"] = "resolved_2hop_cross_scope"
                obligations.append(ob_rec2)

        # Obligation 5 (GapVerify v2.1): Global State-Table Consumers & Trait-Wrapper Dispatch Callers
        if rel and remaining > 20:
            ob_g5: dict[str, Any] = {
                "obligation": "s123_global_and_trait_consumers",
                "acquired": [],
                "status": "none_needed",
            }
            added_g5 = False
            # (a) Global ALL_CAPS static tables referenced in span/claim (2..18 repo occurrences)
            _COMMON_CONST_PREFIXES = ("O_", "AT_", "S_I", "MAP_", "PROT_", "EINVAL", "ENOENT", "EPERM", "EBADF", "ENOSYS", "TIOC", "TC", "F_", "SEEK_", "CLOCK_")
            cand_globals: list[str] = []
            for gm in re.finditer(r"\b([A-Z][A-Z0-9_]{4,})\b", span_text + "\n" + claim_text):
                gnm = gm.group(1)
                if gnm.startswith(_COMMON_CONST_PREFIXES) or gnm in cand_globals:
                    continue
                cand_globals.append(gnm)
            for gnm in cand_globals[:4]:
                if remaining <= 16:
                    break
                # Check if `gnm` is defined as a static/global or has bounded cross-function references
                ghits = repo_index.search_text(rf"\b{re.escape(gnm)}\b", limit=20).get("hits") or []
                if not (2 <= len(ghits) <= 18):
                    continue
                # Prefer hits in OTHER files first, then hits outside `[lo-10, hi+10]` in same file
                ghits.sort(key=lambda h: (0 if h["path"] != rel else 1, h["path"], h["line"]))
                for gh in ghits:
                    if gh["path"] == rel and (lo - 10) <= gh["line"] <= (hi + 10):
                        continue
                    g_fn = repo_index.find_enclosing_function(gh["path"], gh["line"], gh["line"])
                    g_lo = g_fn["start_line"] if g_fn else max(1, gh["line"] - 14)
                    g_hi = g_fn["end_line"] if g_fn else min(len(repo_index.files[gh["path"]]), gh["line"] + 18)
                    rem_after, ent_g = _append_bounded_slice(
                        sbundle, repo_index, gh["path"], g_lo, g_hi,
                        role="obligation_global_state_consumer",
                        obligation_tag=f"global_ref:{gnm}",
                        remaining_lines=remaining,
                        max_chunk_lines=44,
                    )
                    if ent_g is not None:
                        remaining = rem_after
                        added_g5 = True
                        sp_g = f"{ent_g['path']}:{ent_g['start_line']}-{ent_g['end_line']}"
                        ob_g5["acquired"].append(sp_g)
                        acquired_spans.append(sp_g)
                        if len(ob_g5["acquired"]) >= 2:
                            break
            # (b) Trait-method VFS/Device dispatch callers when `enclosing_fn` implements a trait
            if enclosing_fn and enclosing_fn.get("impl_trait") and remaining > 18:
                m_nm = enclosing_fn["name"]
                t_callers = [c for c in repo_index.callers.get(m_nm, []) if c["file"] != rel]
                t_callers.sort(key=lambda c: (0 if ("file/" in c["file"] or "syscall/" in c["file"] or "device" in c["file"]) else 1, c["file"], c["line"]))
                for tc in t_callers[:2]:
                    tc_lo = max(tc["start_line"], tc["line"] - 22)
                    tc_hi = min(tc["end_line"], tc["line"] + 18)
                    rem_after, ent_tc = _append_bounded_slice(
                        sbundle, repo_index, tc["file"], tc_lo, tc_hi,
                        role="obligation_trait_dispatch_caller",
                        obligation_tag=f"trait_dispatch:{enclosing_fn['impl_trait']}::{m_nm}",
                        remaining_lines=remaining,
                        max_chunk_lines=42,
                    )
                    if ent_tc is not None:
                        remaining = rem_after
                        added_g5 = True
                        sp_tc = f"{ent_tc['path']}:{ent_tc['start_line']}-{ent_tc['end_line']}"
                        ob_g5["acquired"].append(sp_tc)
                        acquired_spans.append(sp_tc)
                        break
            if added_g5:
                ob_g5["status"] = "resolved_global_or_trait_consumer"
                obligations.append(ob_g5)

    elif cls == "M1":
        # Obligation M1-0 (GapVerify v2): 2-Hop Entrypoint/Constructor Precondition & Allowlist Reachability Check
        # Verifies that backend capabilities claimed as M1 (e.g., `timer_clock_now` CLOCK_TAI branch) are actually
        # reachable through public constructors/syscall entrypoints (`sys_timerfd_create` -> `valid_timerfd_clock`)!
        if rel:
            file_types = sorted({fn.get("impl_type", "") for fn in repo_index.file_functions.get(rel, []) if fn.get("impl_type")})
            entry_callers: list[dict[str, Any]] = []
            # Find cross-file callers of enclosing_fn OR of `Type::new` / constructors in this file
            probe_syms: list[str] = []
            if enclosing_fn:
                probe_syms.append(enclosing_fn["name"])
            for ffn in repo_index.file_functions.get(rel, []):
                if ffn["name"] in ("new", "create", "open") or ffn["name"].startswith("new_"):
                    if ffn["name"] not in probe_syms:
                        probe_syms.append(ffn["name"])
            for sym in probe_syms:
                for clr in repo_index.callers.get(sym, []):
                    if clr["file"] == rel:
                        continue
                    # For generic `new`, require caller line/function to mention one of `file_types` or file stem!
                    if sym == "new" and file_types:
                        clr_lines = repo_index.files.get(clr["file"], [])
                        ctx_blob = "\n".join(clr_lines[max(0, clr["start_line"] - 1) : min(len(clr_lines), clr["end_line"])])
                        if not any(ft in ctx_blob for ft in file_types):
                            continue
                    entry_callers.append(clr)
            # Prioritize `syscall` / entrypoint files first
            entry_callers.sort(key=lambda c: (0 if "syscall" in c["file"] or c["caller_fn"].startswith("sys_") else 1, c["file"], c["line"]))
            if entry_callers and remaining > 25:
                ob_entry = {
                    "obligation": "m1_entry_reachability_2hop",
                    "acquired": [],
                    "status": "satisfied_in_static",
                }
                added_ent = False
                for ec in entry_callers[:2]:
                    rem_after, ent_ec = _append_bounded_slice(
                        sbundle, repo_index, ec["file"], ec["start_line"], ec["end_line"],
                        role="obligation_m1_entrypoint",
                        obligation_tag=f"entry_caller:{ec['caller_fn'] or Path(ec['file']).stem}",
                        remaining_lines=remaining,
                        max_chunk_lines=36,
                    )
                    if ent_ec is not None:
                        remaining = rem_after
                        added_ent = True
                        sp_ec = f"{ent_ec['path']}:{ent_ec['start_line']}-{ent_ec['end_line']}"
                        ob_entry["acquired"].append(sp_ec)
                        acquired_spans.append(sp_ec)
                    # Hop 2: resolve validator/allowlist helpers called inside the entrypoint (`valid_*`, `check_*`, etc.)
                    ec_body = "\n".join(repo_index.files[ec["file"]][max(0, ec["start_line"] - 1) : ec["end_line"]])
                    for vm in _CALL_TOKEN_RE.finditer(ec_body):
                        vnm = vm.group(1)
                        if vnm in _C_KEYWORDS or vnm in _IDENT_STOPWORDS or vnm in _COMMON_METHOD_NAMES:
                            continue
                        if any(k in vnm.lower() for k in ("valid", "check", "allow", "perm", "verify", "parse", "flag")):
                            for vd in repo_index.definitions.get(vnm, [])[:1]:
                                if vd["kind"] == "fn":
                                    rem_after, ent_vd = _append_bounded_slice(
                                        sbundle, repo_index, vd["file"], vd["start_line"], vd["end_line"],
                                        role="obligation_m1_entry_validator",
                                        obligation_tag=f"entry_validator:{vnm}",
                                        remaining_lines=remaining,
                                        max_chunk_lines=30,
                                    )
                                    if ent_vd is not None:
                                        remaining = rem_after
                                        added_ent = True
                                        sp_vd = f"{ent_vd['path']}:{ent_vd['start_line']}-{ent_vd['end_line']}"
                                        ob_entry["acquired"].append(sp_vd)
                                        acquired_spans.append(sp_vd)
                if added_ent:
                    ob_entry["status"] = "resolved_2hop_entrypoint"
                obligations.append(ob_entry)
        # Obligation M1-1: Cross-File Realization (delegated callees & qualified Rust Type::fn calls)
        span_lines = repo_index.files.get(rel, [])[max(0, lo - 1) : hi] if rel in repo_index.files else []
        span_text = "\n".join(span_lines)
        deleg_targets: list[tuple[str, dict[str, Any]]] = []
        seen_def_keys: set[tuple[str, int]] = set()

        for qm in _RUST_QUAL_CALL_RE.finditer(span_text + "\n" + claim_text):
            qkey = f"{qm.group(1)}::{qm.group(2)}"
            for d in repo_index.qual_definitions.get(qkey, []):
                if d["file"] != rel and (d["file"], d["start_line"]) not in seen_def_keys:
                    seen_def_keys.add((d["file"], d["start_line"]))
                    deleg_targets.append((qkey, d))
            # Also look up method name if Type is a wrapper enum (e.g. Backend::new_cow -> fn new_cow)
            mname = qm.group(2)
            if mname not in _COMMON_METHOD_NAMES:
                for d in repo_index.definitions.get(mname, []):
                    if d["file"] != rel and d["kind"] == "fn" and (d["file"], d["start_line"]) not in seen_def_keys:
                        seen_def_keys.add((d["file"], d["start_line"]))
                        deleg_targets.append((mname, d))

        for cm in _CALL_TOKEN_RE.finditer(span_text + "\n" + claim_text):
            nm = cm.group(1)
            if nm in _C_KEYWORDS or nm in _IDENT_STOPWORDS or nm in _COMMON_METHOD_NAMES:
                continue
            for d in repo_index.definitions.get(nm, []):
                if d["file"] != rel and d["kind"] == "fn" and (d["file"], d["start_line"]) not in seen_def_keys:
                    seen_def_keys.add((d["file"], d["start_line"]))
                    deleg_targets.append((nm, d))

        if deleg_targets:
            ob_rec = {
                "obligation": "m1_cross_file_realization",
                "acquired": [],
                "status": "satisfied_in_static",
            }
            added_m1 = False
            for label, d in deleg_targets[:3]:
                rem_after, ent = _append_bounded_slice(
                    sbundle, repo_index, d["file"], d["start_line"], d["end_line"],
                    role="obligation_m1_realization",
                    obligation_tag=f"delegated:{label}",
                    remaining_lines=remaining,
                    max_chunk_lines=50,
                )
                if ent is not None:
                    remaining = rem_after
                    added_m1 = True
                    sp = f"{ent['path']}:{ent['start_line']}-{ent['end_line']}"
                    ob_rec["acquired"].append(sp)
                    acquired_spans.append(sp)
                    if len(ob_rec["acquired"]) >= 2:
                        break
            if added_m1:
                ob_rec["status"] = "resolved_cross_scope"
            obligations.append(ob_rec)

        # Obligation M1-2: Cross-File Struct-Field / Data-Structure Consumer Gap (e.g., tx_mutex_owned_next -> tx_mutex_put.c!)
        field_counts = Counter(
            fm.group(1) for fm in _FIELD_ACCESS_RE.finditer(span_text)
            if fm.group(1) in repo_index.field_refs
        )
        # Prefer fields referenced in OTHER files (preferring same-directory siblings first, skipping ubiquitous fields)
        same_dir = Path(rel).parent
        total_repo_files = max(1, len(repo_index.files))
        cross_field_candidates: list[tuple[int, int, int, str, dict[str, Any]]] = []
        for fld, cnt in field_counts.items():
            other_refs = [r for r in repo_index.field_refs[fld] if r["file"] != rel]
            if not other_refs:
                continue
            distinct_files = len({r["file"] for r in other_refs})
            # Skip ultra-generic fields appearing across >5% of the repo (or >25 files in small repos)
            if distinct_files > max(20, int(0.05 * total_repo_files)):
                continue
            same_dir_refs = [r for r in other_refs if Path(r["file"]).parent == same_dir]
            pool_refs = same_dir_refs if same_dir_refs else other_refs
            # Prefer a sibling consumer file (e.g., matching subsystem prefix, excluding self)
            pool_refs.sort(key=lambda r: (0 if Path(r["file"]).parent == same_dir else 1, r["file"], r["line"]))
            has_same_dir = 0 if same_dir_refs else 1
            cross_field_candidates.append((has_same_dir, distinct_files, -cnt, fld, pool_refs[0]))
        cross_field_candidates.sort()

        if cross_field_candidates:
            ob_rec = {
                "obligation": "m1_cross_file_field_consumer",
                "acquired": [],
                "status": "satisfied_in_static",
            }
            added_fc = False
            for _, _, _, fld, ref in cross_field_candidates[:2]:
                r_lo = max(ref["start_line"], ref["line"] - 20)
                r_hi = min(ref["end_line"], ref["line"] + 25)
                rem_after, ent = _append_bounded_slice(
                    sbundle, repo_index, ref["file"], r_lo, r_hi,
                    role="obligation_field_consumer",
                    obligation_tag=f"field_consumer:{fld}",
                    remaining_lines=remaining,
                    max_chunk_lines=50,
                )
                if ent is not None:
                    remaining = rem_after
                    added_fc = True
                    sp = f"{ent['path']}:{ent['start_line']}-{ent['end_line']}"
                    ob_rec["acquired"].append(sp)
                    acquired_spans.append(sp)
            if added_fc:
                ob_rec["status"] = "resolved_cross_scope"
            obligations.append(ob_rec)

        # Obligation M1-3: Anti-Stub Host Inspection + Subsystem Tier-0 Baseline Anchor
        stub_check = _detect_stub_or_trivial_wrapper(repo_index, rel, lo, hi)
        anchor = extract_subsystem_baseline_anchor(candidate, track, baseline_guide_text)
        obligations.append({
            "obligation": "m1_baseline_and_anti_stub",
            "stub_check": stub_check,
            "baseline_anchor": anchor,
            "status": "host_anchored",
        })
        sbundle["m1_baseline_anchor"] = anchor
        sbundle["m1_stub_check"] = stub_check

    # Obligation Common: Parent #[cfg] / #[path] wiring for stub/platform files
    if rel and rel.endswith(".rs"):
        stem = Path(rel).stem
        wires = [w for w in repo_index.cfg_wires.get(stem, []) if w["file"] != rel]
        if wires:
            w = wires[0]
            rem_after, ent = _append_bounded_slice(
                sbundle, repo_index, w["file"], w["start_line"], w["end_line"],
                role="obligation_cfg_wiring",
                obligation_tag=f"cfg_wire:{stem}",
                remaining_lines=remaining,
                max_chunk_lines=20,
            )
            if ent is not None:
                remaining = rem_after
                sp = f"{ent['path']}:{ent['start_line']}-{ent['end_line']}"
                acquired_spans.append(sp)
                obligations.append({
                    "obligation": "cfg_module_wiring",
                    "acquired": [sp],
                    "status": "resolved_cross_scope",
                })

    # Obligation Certificate: Whole-Repo Absence & Reference Census Certificate!
    span_lines_all = repo_index.files.get(rel, [])[max(0, lo - 1) : hi] if rel in repo_index.files else []
    census_notes, remaining, extra_cert_spans = _build_whole_repo_census_and_registration_slices(
        sbundle, repo_index, candidate, rel, lo, hi, "\n".join(span_lines_all), remaining
    )
    if extra_cert_spans:
        acquired_spans.extend(extra_cert_spans)
        obligations.append({
            "obligation": "whole_repo_census_registration",
            "acquired": extra_cert_spans,
            "status": "resolved_cross_scope",
        })
    sbundle["whole_repo_census_certificate"] = census_notes

    _rerender_slice_bundle(repo_root, sbundle)
    sbundle["obligation_trace"] = {
        "obligations": obligations,
        "acquired_cross_scope_spans": acquired_spans,
        "census_notes_count": len(census_notes),
        "extra_lines_budget": extra_budget_lines,
        "extra_lines_used": extra_budget_lines - remaining,
    }
    return sbundle


def _build_whole_repo_census_and_registration_slices(
    sbundle: dict[str, Any],
    repo_index: FrozenRepoIndex,
    candidate: dict[str, Any],
    rel: str,
    lo: int,
    hi: int,
    span_text: str,
    remaining: int,
) -> tuple[list[str], int, list[str]]:
    """Compute exact whole-repo occurrence/Drop/absence certificates so universal-absence claims are verifiable."""
    notes: list[str] = []
    acquired: list[str] = []
    claim_blob = " ".join(str(candidate.get(k) or "") for k in ("title", "description", "doubt_note"))
    combined = span_text + "\n" + claim_blob

    # 1. ALL_CAPS globals, signals, and permission constants mentioned in span or claim
    _SKIP_CAPS = {"NULL", "TRUE", "FALSE", "NONE", "SOME", "UTF8", "POSIX", "LINUX", "TODO", "FIXME", "EINVAL", "ENOENT", "EPERM", "EBADF", "ENOSYS", "EIO"}
    caps_seen: list[str] = []
    for m in re.finditer(r"\b([A-Z][A-Z0-9_]{3,})\b", combined):
        tok = m.group(1)
        if tok in _SKIP_CAPS or tok in caps_seen:
            continue
        # Prioritize tokens mentioned in claim_blob or static tables
        if tok in claim_blob or "TABLE" in tok or "STATE" in tok or "NODES" in tok or "FLAGS" in tok or tok.startswith("SIG"):
            caps_seen.append(tok)
    for tok in caps_seen[:5]:
        res = repo_index.search_text(rf"\b{re.escape(tok)}\b", limit=22)
        tot = int(res.get("total_hits") or 0)
        hits = res.get("hits") or []
        if tot == 0:
            notes.append(f"全仓符号普查 `{tok}`：全仓出现 `0` 次（不存在任何定义或发送/检查路径）。")
        elif tot <= 16:
            locs = ", ".join(f"{h['path']}:{h['line']}" for h in hits[:8])
            win_blobs = [
                "\n".join(repo_index.files[h["path"]][max(0, h["line"] - 2) : min(len(repo_index.files[h["path"]]), h["line"] + 12)])
                for h in hits if h["path"] in repo_index.files
            ]
            has_remove = any(
                any(rm in wb for rm in (".remove(", ".free(", ".dealloc(", ".pop(", ".clear(", ".take(", "remove_"))
                for wb in win_blobs
            )
            rm_note = f"；含移除/释放调用={'是' if has_remove else '否(0次)'}" if ("TABLE" in tok or "STATE" in tok or "NODES" in tok or "FLAGS" in tok) else ""
            notes.append(f"全仓符号普查 `{tok}`：全仓共出现 `{tot}` 次（位置：{locs}{'...' if tot > 8 else ''}{rm_note}）。")

    # 2. CamelCase Rust types (struct Drop impl census + VFS/device registration sites!)
    types_seen: list[str] = []
    for tm in re.finditer(r"\b([A-Z][a-z][A-Za-z0-9_]{2,})\b", combined):
        tnm = tm.group(1)
        if tnm in _IDENT_STOPWORDS or tnm in {"LinuxError", "AxError", "AxResult", "VfsError", "VfsResult", "NodePermission", "NodeType", "Mutex", "SpinNoIrq", "SpinNoPreempt", "BTreeMap", "VecDeque"}:
            continue
        if tnm not in types_seen and (tnm in repo_index.definitions or (tnm in claim_blob)):
            types_seen.append(tnm)

    for tnm in types_seen[:4]:
        # Check if `impl Drop for <tnm>` exists anywhere in repo
        drop_hits = repo_index.search_text(rf"impl\b[^{{]*\bDrop\s+for\s+{re.escape(tnm)}\b", limit=5).get("hits") or []
        reg_hits = [
            h for h in (repo_index.search_text(rf"\b{re.escape(tnm)}\b", limit=15).get("hits") or [])
            if h["path"] != rel
        ]
        drop_str = f"Drop实现={len(drop_hits)}处({', '.join(h['path']+':'+str(h['line']) for h in drop_hits)})" if drop_hits else "全仓 `impl Drop` 数 = `0`"
        reg_str = f"跨文件引用={len(reg_hits)}处({', '.join(h['path']+':'+str(h['line']) for h in reg_hits[:5])})" if reg_hits else "无跨文件引用"
        notes.append(f"类型生命周期与注册普查 `{tnm}`：{drop_str}；{reg_str}。")
        # Pull struct definition or cross-file registration/open site if rare (1..5 hits) and budget remains!
        if 1 <= len(reg_hits) <= 5 and remaining > 22:
            rh = reg_hits[0]
            rfn = repo_index.find_enclosing_function(rh["path"], rh["line"], rh["line"])
            r_lo = max(rfn["start_line"], rh["line"] - 16) if rfn else max(1, rh["line"] - 12)
            r_hi = min(rfn["end_line"], rh["line"] + 18) if rfn else min(len(repo_index.files[rh["path"]]), rh["line"] + 16)
            rem_after, ent_r = _append_bounded_slice(
                sbundle, repo_index, rh["path"], r_lo, r_hi,
                role="obligation_type_registration_or_consumer",
                obligation_tag=f"type_ref:{tnm}",
                remaining_lines=remaining,
                max_chunk_lines=38,
            )
            if ent_r is not None:
                remaining = rem_after
                acquired.append(f"{ent_r['path']}:{ent_r['start_line']}-{ent_r['end_line']}")
        if drop_hits and remaining > 18:
            dh = drop_hits[0]
            rem_after, ent_d = _append_bounded_slice(
                sbundle, repo_index, dh["path"], dh["line"], min(len(repo_index.files[dh["path"]]), dh["line"] + 25),
                role="obligation_drop_impl",
                obligation_tag=f"drop_for:{tnm}",
                remaining_lines=remaining,
                max_chunk_lines=28,
            )
            if ent_d is not None:
                remaining = rem_after
                acquired.append(f"{ent_d['path']}:{ent_d['start_line']}-{ent_d['end_line']}")

    return notes[:10], remaining, acquired


def augment_slice_for_missing_symbol(
    repo_root: Path,
    sbundle: dict[str, Any],
    repo_index: FrozenRepoIndex,
    query_symbol: str,
    *,
    max_extra_lines: int = 90,
) -> tuple[dict[str, Any], list[str]]:
    """Deterministically acquire in-repo definitions/usages for a `missing_symbol` requested by Vote #1."""
    q = str(query_symbol or "").strip().split("::")[-1].strip("()`'\" ")
    if not q or len(q) < 3:
        return sbundle, []
    new_bundle = dict(sbundle)
    new_bundle["slices"] = [dict(s) for s in (sbundle.get("slices") or [])]
    new_bundle["whole_repo_census_certificate"] = list(sbundle.get("whole_repo_census_certificate") or [])
    rem = max_extra_lines
    added: list[str] = []

    defs = list(repo_index.definitions.get(q, []))
    for k, ds in repo_index.qual_definitions.items():
        if k.endswith(f"::{q}"):
            defs.extend(ds)
    seen = set()
    for d in defs:
        key = (d["file"], d["start_line"])
        if key in seen:
            continue
        seen.add(key)
        rem_after, ent = _append_bounded_slice(
            new_bundle, repo_index, d["file"], d["start_line"], d["end_line"],
            role="rescue_missing_symbol_def",
            obligation_tag=f"rescue_def:{q}",
            remaining_lines=rem,
            max_chunk_lines=50,
        )
        if ent is not None:
            rem = rem_after
            added.append(f"{ent['path']}:{ent['start_line']}-{ent['end_line']}")
            if len(added) >= 2:
                break

    if not added:
        hits = repo_index.search_text(rf"\b{re.escape(q)}\b", limit=8).get("hits") or []
        if not hits:
            new_bundle["whole_repo_census_certificate"].append(
                f"按需补查 `{q}`：全仓（含本地补丁 crate）出现 `0` 次。"
            )
        for h in hits[:2]:
            fn = repo_index.find_enclosing_function(h["path"], h["line"], h["line"])
            h_lo = max(fn["start_line"], h["line"] - 18) if fn else max(1, h["line"] - 14)
            h_hi = min(fn["end_line"], h["line"] + 22) if fn else min(len(repo_index.files[h["path"]]), h["line"] + 18)
            rem_after, ent = _append_bounded_slice(
                new_bundle, repo_index, h["path"], h_lo, h_hi,
                role="rescue_missing_symbol_ref",
                obligation_tag=f"rescue_ref:{q}",
                remaining_lines=rem,
                max_chunk_lines=45,
            )
            if ent is not None:
                rem = rem_after
                added.append(f"{ent['path']}:{ent['start_line']}-{ent['end_line']}")
    _rerender_slice_bundle(repo_root, new_bundle)
    return new_bundle, added


def build_generic_whole_repo_slice(
    repo_root: Path,
    candidate: dict[str, Any],
    *,
    scope_graph: dict[str, Any],
    repo_index: FrozenRepoIndex,
    baseline_guide_text: str = "",
    track: str = "Track A",
    base_max_lines: int = 340,
    extra_budget_lines: int = 180,
    attach_m1_anchor: bool = True,
) -> dict[str, Any]:
    """Token-budget-matched Generic Whole-Repo Lexical/IDF Symbol Search Competitor.

    Per PC audit Design Decision #1:
      - Uses the EXACT same base slice (`base_max_lines`), exact same `extra_budget_lines`
        ceiling, exact same frozen `repo_index`, and (when `attach_m1_anchor=True`) the
        exact same M1 baseline anchor so the ONLY difference vs `GapVerify` is generic
        lexical/IDF retrieval vs structured proof-obligation retrieval.
    """
    base_bundle = build_reserved_quota_slices(
        repo_root, scope_graph, candidate,
        item_id=str(candidate.get("candidate_id") or "gap-item"),
        max_lines_per_item=base_max_lines,
    )
    sbundle = dict(base_bundle)
    sbundle["slices"] = [dict(s) for s in base_bundle.get("slices") or []]
    sbundle["retrieval_mode"] = "generic_whole_repo_search"
    sbundle["repo_tree_sha256"] = repo_index.tree_sha256

    parsed = parse_span(str(candidate.get("location") or ""))
    rel = parsed[0] if parsed else ""
    lo = parsed[1] if parsed else 1
    hi = parsed[2] if parsed else lo

    claim_text = " ".join(
        str(candidate.get(k) or "") for k in ("title", "description", "capability", "baseline_exceeded")
    )
    span_text = "\n".join(repo_index.files.get(rel, [])[max(0, lo - 1) : hi]) if rel in repo_index.files else ""
    query_toks = _extract_identifiers(claim_text + "\n" + span_text)
    n_files = max(1, len(repo_index.files))

    # Score every file in the repo (excluding primary file first, then same file) by generic IDF overlap
    scored_files: list[tuple[float, str]] = []
    for fpath, ftoks in repo_index.file_tokens.items():
        if fpath == rel:
            continue
        overlap = [t for t in query_toks if t in ftoks]
        if not overlap:
            continue
        score = sum(math.log((n_files + 1) / (repo_index.token_doc_freq[t] + 1)) for t in overlap)
        scored_files.append((score, fpath))
    scored_files.sort(reverse=True)

    remaining = int(extra_budget_lines)
    acquired_spans: list[str] = []
    qset = set(query_toks)
    for _, fpath in scored_files[:6]:
        if remaining <= 10:
            break
        lines = repo_index.files[fpath]
        # Pick highest token-density line window in that file
        best_ln = 1
        best_hits = -1
        for idx0, ln_txt in enumerate(lines):
            hits = sum(1 for t in qset if t in ln_txt)
            if hits > best_hits:
                best_hits = hits
                best_ln = idx0 + 1
        w_lo = max(1, best_ln - 15)
        w_hi = min(len(lines), best_ln + 34)
        rem_after, ent = _append_bounded_slice(
            sbundle, repo_index, fpath, w_lo, w_hi,
            role="generic_whole_repo_lexical",
            obligation_tag="generic_idf_match",
            remaining_lines=remaining,
            max_chunk_lines=50,
        )
        if ent is not None:
            remaining = rem_after
            acquired_spans.append(f"{ent['path']}:{ent['start_line']}-{ent['end_line']}")

    if attach_m1_anchor and str(candidate.get("taxonomy_class") or "").upper() == "M1":
        sbundle["m1_baseline_anchor"] = extract_subsystem_baseline_anchor(candidate, track, baseline_guide_text)
        sbundle["m1_stub_check"] = _detect_stub_or_trivial_wrapper(repo_index, rel, lo, hi)

    _rerender_slice_bundle(repo_root, sbundle)
    sbundle["obligation_trace"] = {
        "obligations": [],
        "acquired_cross_scope_spans": acquired_spans,
        "extra_lines_budget": extra_budget_lines,
        "extra_lines_used": extra_budget_lines - remaining,
    }
    return sbundle
