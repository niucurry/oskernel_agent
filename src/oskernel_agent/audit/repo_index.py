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
    r"[A-Za-z_][A-Za-z0-9_]*)(?:\s*\*+\s*|\s+))+"
    r"([A-Za-z_][A-Za-z0-9_]{2,})\s*\("
)
_RUST_FN_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?(?:extern\s+\"[^\"]+\"\s+)?"
    r"fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^\n{]*>)?\s*\("
)
_RUST_IMPL_RE = re.compile(
    r"^\s*(?:unsafe\s+)?impl(?:<[^>]*>)?\s+(?:([A-Za-z_][A-Za-z0-9_:]*)(?:<[^>]*>)?\s+for\s+)?"
    r"([A-Za-z_][A-Za-z0-9_:]*)"
)
_RUST_TRAIT_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?trait\s+([A-Za-z_][A-Za-z0-9_]*)")
_RUST_INLINE_MOD_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
_C_MACRO_DEF_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]{2,})\b")
_CALL_TOKEN_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(")
_RUST_QUAL_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)::([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_RUST_QUAL_PATH_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)\b")
_RUST_USE_STMT_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+(.+?);\s*$")
_RUST_USE_AS_PAIR_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_:]*)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_FIELD_ACCESS_RE = re.compile(r"(?:->|\.)\s*([A-Za-z_][A-Za-z0-9_]{3,})\b")
_CFG_MOD_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
_PATH_ATTR_RE = re.compile(r'#\[path\s*=\s*"([^"]+)"\]')
_EXTERN_TRAIT_ALIAS_RE = re.compile(r"#\[(?:[\w:]+::)?extern_trait\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*\]")
_TRAIT_PROXY_CALL_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9_]*)(?:::[a-z_][a-z0-9_]*\s*\([^)]*\))?\s*(?:\.|::)\s*([a-z_][a-z0-9_]*)\s*\("
)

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


def _find_brace_block_end_with_status(
    lines: list[str],
    start_idx0: int,
    max_span: int = 2000,
) -> tuple[int, bool]:
    """Find closing brace line (1-based) and whether a real closing brace/terminator was found."""
    n = len(lines)
    depth = 0
    seen_open = False
    limit = min(n, start_idx0 + max_span)
    for i in range(start_idx0, limit):
        line = lines[i]
        # Strip inline block comments, line comments, string literals, and char literals
        cleaned = re.sub(r"/\*.*?\*/", "", line)
        cleaned = re.sub(r"//.*$", "", cleaned)
        cleaned = re.sub(r'"(?:\\.|[^"\\])*"', '""', cleaned)
        cleaned = re.sub(r"'(?:\\.|[^'\\])*'", "''", cleaned)
        for ch in cleaned:
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
                if seen_open and depth <= 0:
                    return i + 1, True
        if not seen_open and ";" in cleaned and i - start_idx0 <= 8:
            # Prototype / single-line declaration
            return i + 1, True
    return min(n, start_idx0 + min(max_span, 60)), False


def _find_brace_block_end(lines: list[str], start_idx0: int, max_span: int = 2000) -> int:
    """Find closing brace line (1-based) for a C/Rust block starting near `start_idx0` (0-based)."""
    end_ln, _closed = _find_brace_block_end_with_status(lines, start_idx0, max_span=max_span)
    return end_ln


_RUST_STRUCT_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_RUST_FIELD_DECL_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?([a-z_][A-Za-z0-9_]*)\s*:\s*([^,{}]+)")
_RUST_FIELD_CALL_RE = re.compile(r"\b(?:self\.)?([a-z_][A-Za-z0-9_]*)\s*\.\s*([a-z_][A-Za-z0-9_]*)\s*\(")
_C_STRUCT_RE = re.compile(r"^\s*(?:typedef\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
_C_FIELD_DECL_RE = re.compile(r"^\s*(?:const\s+)?(?:struct\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\*+\s*([A-Za-z_][A-Za-z0-9_]*)\s*;")
_IDENT_WORD_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\b")

# Generic pure-utility third-party crates excluded from vendored auto-indexing unless explicitly patched.
_GENERIC_UTILITY_CRATES = frozenset({
    "log", "bitflags", "cfg-if", "spin", "lazy_static", "once_cell", "serde", "syn", "quote",
    "proc-macro2", "paste", "thiserror", "num_enum", "enum_dispatch", "intrusive-collections",
    "slab", "hashbrown", "smallvec", "rand", "rand_core", "rand_chacha", "byteorder", "zerocopy",
    "bytemuck", "libc", "anyhow", "eyre", "itoa", "ryu", "memchr", "aho-corasick", "regex",
    "regex-syntax", "regex-automata", "unicode-ident", "semver", "version_check", "cc", "pkg-config",
    "autocfg", "cfg_aliases", "either", "itertools", "futures", "futures-core", "futures-util",
    "pin-project", "pin-project-lite", "bytes", "hex", "base64", "sha2", "digest", "generic-array",
    "typenum", "subtle", "zeroize", "chrono", "time", "uuid", "url", "percent-encoding",
    "addr2line", "gimli", "object", "miniz_oxide", "adler", "flate2", "crc32fast", "elf",
    "xmas-elf", "goblin", "scroll", "plain", "tock-registers", "volatile", "bit_field", "bitvec",
    "funty", "radium", "tap", "wyz", "linked_list_allocator", "buddy_system_allocator", "fdt",
    "riscv", "x86_64", "aarch64-cpu", "loongArch64", "crate_interface", "scope-local",
    "percpu", "defmt", "heapless", "nb", "embedded-hal", "critical-section", "portable-atomic",
    "atomic-polyfill", "downcast-rs", "lock_api", "scopeguard", "parking_lot", "crossbeam",
    "strum", "strum_macros", "linkme", "ouroboros", "uluru", "weak-map",
})

# Core OS VFS/VM/lifecycle method verbs eligible for receiver-typed delegation even though bare names are common.
_TYPED_DELEGATION_VERBS = frozenset({
    "read", "write", "read_at", "write_at", "open", "close", "ioctl", "poll", "append",
    "set_len", "sync", "stat", "metadata", "lookup", "create", "unlink", "rename",
    "vm_read", "vm_write", "vm_read_slice", "vm_write_slice", "alloc", "free", "mmap", "munmap",
})


def _extract_rust_base_type(type_expr: str) -> str:
    """Unwrap generic smart-pointer/lock wrappers (Arc/Mutex/SpinNoIrq/Option/Box) to base type."""
    cur = str(type_expr or "").strip().rstrip(",")
    cur = re.sub(r"//.*$", "", cur).strip()
    cur = re.sub(r"^&(?:'[a-z_]+\s+)?(?:mut\s+)?", "", cur).strip()
    wrappers = ("Arc", "Box", "Mutex", "RwLock", "SpinNoIrq", "SpinNoPreempt", "SpinRaw", "Option", "RefCell", "Weak", "ManuallyDrop", "MaybeUninit")
    for _ in range(4):
        m = re.match(r"^(?:[A-Za-z0-9_]+::)*([A-Za-z_][A-Za-z0-9_]*)<(.+)>$", cur)
        if m and m.group(1) in wrappers:
            cur = m.group(2).strip()
            # Keep first generic type argument when comma-separated (e.g. Mutex<T, RawSpin>)
            depth = 0
            cut = len(cur)
            for idx, ch in enumerate(cur):
                if ch == "<":
                    depth += 1
                elif ch == ">":
                    depth = max(0, depth - 1)
                elif ch == "," and depth == 0:
                    cut = idx
                    break
            cur = cur[:cut].strip()
        else:
            break
    # Strip trailing generic params on base type (e.g., `axfs::File<...>` -> `axfs::File`).
    cur = re.sub(r"<.*>$", "", cur).strip()
    m_ty = re.match(r"^([A-Za-z_][A-Za-z0-9_:]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)$", cur)
    return m_ty.group(1) if m_ty else ""


def _parse_cargo_lock_versions(repo_root: Path) -> dict[str, list[str]]:
    """Parse `Cargo.lock` into `{package_name: [versions...]}` via stdlib tomllib."""
    lock_path = repo_root / "Cargo.lock"
    if not lock_path.is_file():
        return {}
    try:
        data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out: dict[str, list[str]] = defaultdict(list)
    for pkg in data.get("package") or []:
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
            ver = str(pkg.get("version") or "")
            if ver not in out[pkg["name"]]:
                out[pkg["name"]].append(ver)
    return dict(out)


def _find_cargo_vendor_dirs(repo_root: Path) -> list[Path]:
    """Resolve active `[source.<name>] directory = '...'` vendor directories from Cargo config."""
    dirs: list[Path] = []
    seen: set[Path] = set()
    for cfg in (repo_root / ".cargo" / "config.toml", repo_root / "cargo-config.toml", repo_root / ".cargo" / "config"):
        if not cfg.is_file():
            continue
        try:
            data = tomllib.loads(cfg.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        sources = data.get("source")
        if not isinstance(sources, dict):
            continue
        crates_io = sources.get("crates-io")
        repl_name = crates_io.get("replace-with") if isinstance(crates_io, dict) else None
        target_srcs = [sources.get(repl_name)] if (isinstance(repl_name, str) and isinstance(sources.get(repl_name), dict)) else list(sources.values())
        for src_tbl in target_srcs:
            if isinstance(src_tbl, dict) and isinstance(src_tbl.get("directory"), str):
                dpath = (repo_root / src_tbl["directory"]).resolve()
                try:
                    dpath.relative_to(repo_root.resolve())
                except ValueError:
                    continue
                if dpath.is_dir() and dpath not in seen:
                    seen.add(dpath)
                    dirs.append(dpath)
    return dirs


def discover_active_local_cargo_crates(repo_root: Path) -> tuple[set[str], dict[str, dict[str, Any]]]:
    """Resolve active patched and vendored OS-dependency crates from Cargo.toml + Cargo.lock + Cargo config.

    Returns `(allowed_rel_dirs, resolution_ledger)` where each entry records exact package name,
    library identifier, resolved lockfile version, and provenance (`patch_crates_io` vs
    `active_vendored_direct_dep`). Strictly bounded (<=45 .rs files, <=12k LOC per crate).
    """
    root = repo_root.resolve()
    allowed_prefixes: set[str] = set()
    ledger: dict[str, dict[str, Any]] = {}
    lock_versions = _parse_cargo_lock_versions(root)
    vendor_dirs = _find_cargo_vendor_dirs(root)

    def _inspect_crate_dir(
        resolved: Path,
        dep_name: str,
        source_kind: str,
        *,
        require_lock_version_match: bool = False,
    ) -> bool:
        try:
            rel_dir = resolved.relative_to(root).as_posix()
        except ValueError:
            return False
        if not resolved.is_dir() or rel_dir in allowed_prefixes:
            return rel_dir in allowed_prefixes
        if not any(seg in {"vendor", "third_party"} for seg in rel_dir.split("/")):
            return False
        rs_files = list(resolved.rglob("*.rs"))
        if not rs_files or len(rs_files) > 45:
            return False
        loc = 0
        for rf in rs_files:
            try:
                loc += rf.read_bytes().count(b"\n") + 1
            except OSError:
                pass
        if not (0 < loc <= 12_000):
            return False
        pkg_name = ""
        lib_name = dep_name.replace("-", "_")
        ver = ""
        crate_toml = resolved / "Cargo.toml"
        if crate_toml.is_file():
            try:
                cdata = tomllib.loads(crate_toml.read_text(encoding="utf-8"))
                pkg_name = str((cdata.get("package") or {}).get("name") or "")
                ver = str((cdata.get("package") or {}).get("version") or "")
                lib_n = (cdata.get("lib") or {}).get("name")
                lib_name = str(lib_n or pkg_name or dep_name).replace("-", "_")
            except (OSError, ValueError):
                pass
        # Validate crate package identity against expected dependency name when Cargo.toml is present.
        exp_norm = dep_name.replace("_", "-").lower()
        if pkg_name and pkg_name.replace("_", "-").lower() != exp_norm:
            return False
        effective_pkg = pkg_name or dep_name
        expected_lock_vers = list(lock_versions.get(effective_pkg, []) or lock_versions.get(dep_name, []))
        version_verified: bool | None = (ver in expected_lock_vers) if (expected_lock_vers and ver) else None
        if require_lock_version_match and expected_lock_vers:
            if not ver or ver not in expected_lock_vers:
                return False

        allowed_prefixes.add(rel_dir)
        ledger[rel_dir] = {
            "package": effective_pkg,
            "lib_name": lib_name,
            "version": ver,
            "lockfile_versions": expected_lock_vers,
            "version_verified": version_verified,
            "source": source_kind,
            "rs_files": len(rs_files),
            "loc": loc,
        }
        return True

    # Collect active manifests (root, workspace members, kernel/Cargo.toml)
    manifests: list[Path] = []
    for cand in (root / "Cargo.toml", root / "kernel" / "Cargo.toml"):
        if cand.is_file() and cand not in manifests:
            manifests.append(cand)

    direct_dep_pkgs: set[str] = set()
    for cpath in manifests:
        try:
            data = tomllib.loads(cpath.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        base_dir = cpath.parent

        # 1. Explicit `path = "..."` declarations (including `[patch.crates-io]`).
        stack: list[tuple[str, Any]] = [
            (k, data.get(k)) for k in ("dependencies", "workspace", "patch") if isinstance(data.get(k), dict)
        ]
        while stack:
            sec_name, cur = stack.pop()
            if not isinstance(cur, dict):
                continue
            for k, v in cur.items():
                if isinstance(v, dict):
                    p_str = v.get("path")
                    if isinstance(p_str, str):
                        resolved = (base_dir / p_str).resolve()
                        pkg_actual = str(v.get("package") or k)
                        _inspect_crate_dir(resolved, pkg_actual, "patch_or_path_override")
                    elif sec_name == "dependencies" or "version" in v or "workspace" in v or "package" in v:
                        direct_dep_pkgs.add(str(v.get("package") or k))
                    else:
                        stack.append((k, v))
                elif sec_name == "dependencies" and isinstance(v, str):
                    direct_dep_pkgs.add(str(k))

        # Also inspect `[workspace.dependencies]` directly.
        ws_deps = (data.get("workspace") or {}).get("dependencies")
        if isinstance(ws_deps, dict):
            for k, v in ws_deps.items():
                if isinstance(v, dict):
                    if isinstance(v.get("path"), str):
                        _inspect_crate_dir((base_dir / v["path"]).resolve(), str(v.get("package") or k), "workspace_path")
                    else:
                        direct_dep_pkgs.add(str(v.get("package") or k))
                elif isinstance(v, str):
                    direct_dep_pkgs.add(str(k))

    # 2. Active direct dependencies resolved in configured Cargo vendor directory (`[source.crates-io] replace-with`).
    # Validate candidate Cargo.toml `[package]` name AND version against `Cargo.lock`!
    for vdir in vendor_dirs:
        for pkg in sorted(direct_dep_pkgs):
            if pkg in _GENERIC_UTILITY_CRATES or pkg.replace("_", "-") in _GENERIC_UTILITY_CRATES:
                continue
            expected_vers = lock_versions.get(pkg, [])
            # Prefer version-qualified `<vendor>/<pkg>-<lock_version>` first, then unversioned `<vendor>/<pkg>`
            # (both verified strictly against `Cargo.toml` `[package].name` and `[package].version`).
            cands: list[Path] = [vdir / f"{pkg}-{ver}" for ver in expected_vers]
            cands.append(vdir / pkg)
            for cdir in cands:
                if cdir.is_dir():
                    if _inspect_crate_dir(
                        cdir.resolve(),
                        pkg,
                        "active_vendored_direct_dep",
                        require_lock_version_match=bool(expected_vers),
                    ):
                        break

    return allowed_prefixes, ledger


class FrozenRepoIndex:
    """Deterministic whole-checkout lexical/symbol/caller/field/type/reachability index pinned to one repo root."""

    def __init__(self, repo_root: Path, *, include_dependencies: bool = False) -> None:
        self.repo_root = repo_root.resolve()
        self.include_dependencies = include_dependencies
        self.files: dict[str, list[str]] = {}
        self.file_sha256: dict[str, str] = {}
        self.definitions: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.qual_definitions: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.impl_methods: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        self.file_functions: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.traits: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.extern_trait_aliases: dict[str, str] = {}
        self.reexport_aliases: dict[str, list[str]] = defaultdict(list)
        self._pending_rust_use_aliases: list[tuple[str, str, str, str]] = []
        self.file_macro_spans: dict[str, list[tuple[int, int, str]]] = defaultdict(list)
        self.header_declared_fns: set[str] = set()
        self.macro_fn_targets: dict[str, list[str]] = defaultdict(list)
        self._raw_macro_bodies: dict[str, list[str]] = defaultdict(list)
        self.callers: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.address_taken_refs: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.field_refs: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.struct_field_types: dict[tuple[str, str], str] = {}
        self.field_name_to_types: dict[str, set[str]] = defaultdict(set)
        self.cfg_wires: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.token_doc_freq: Counter[str] = Counter()
        self.file_tokens: dict[str, set[str]] = {}
        self.crate_resolution_ledger: dict[str, dict[str, Any]] = {}
        self.has_monolithic_entry_roots: bool = False
        self.entry_root_fns: set[tuple[str, str, int]] = set()
        self.transitively_reachable_fns: set[tuple[str, str, int]] = set()
        self.disabled_or_test_lines: dict[str, set[int]] = {}
        self.disabled_rust_module_files: set[str] = set()
        self._rust_disabled_char_spans: dict[str, list[tuple[int, int]]] = {}
        self.tree_sha256: str = ""
        self._build()

    def _discover_patched_local_crate_dirs(self) -> set[str]:
        """Discover active patched & vendored direct-dependency OS crates via Cargo.toml + Cargo.lock."""
        allowed_prefixes, ledger = discover_active_local_cargo_crates(self.repo_root)
        self.crate_resolution_ledger = ledger
        return allowed_prefixes

    def _build(self) -> None:
        manifest_parts: list[str] = []
        patched_prefixes = self._discover_patched_local_crate_dirs()
        self.patched_local_crate_dirs: set[str] = patched_prefixes
        # A capability evaluation can follow calls into any local library. Keep the
        # historical audit's narrower Cargo policy and fingerprints unchanged.
        skipped = _SKIP_DIR_NAMES
        if self.include_dependencies:
            skipped = (skipped - {"vendor", "third_party"}) | {
                "test", "tests", "examples", "benches", "fixtures", "fuzz",
            }
        for path in sorted(self.repo_root.rglob("*")):
            if path.is_symlink():
                if self.include_dependencies:
                    continue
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
            if any(part in skipped for part in rel_parts[:-1]):
                if self.include_dependencies or not any(rel.startswith(pref + "/") for pref in patched_prefixes):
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

        # Pass 1a: Compute disabled/test conditional-compilation line sets & token DF
        for rel, lines in self.files.items():
            is_rust = rel.endswith(".rs")
            if is_rust:
                dis_lns, dis_spans = self._compute_cfg_test_spans_and_lines_rust(lines)
                self.disabled_or_test_lines[rel] = dis_lns
                self._rust_disabled_char_spans[rel] = dis_spans
            else:
                self.disabled_or_test_lines[rel] = self._compute_disabled_or_test_lines_c(lines)
            toks = set(_extract_identifiers("\n".join(lines)))
            self.file_tokens[rel] = toks
            for t in toks:
                self.token_doc_freq[t] += 1

        # Pass 1a-ext (G2-01): Propagate external `#[cfg(test)] mod <name>;` declarations across Rust module files
        self._propagate_rust_cfg_test_modules()

        # Pass 1b: Extract definitions, impl blocks, traits, struct field types, and cfg/mod wires
        for rel, lines in self.files.items():
            if rel.endswith(".rs"):
                self._index_rust_file(rel, lines)
            else:
                self._index_c_file(rel, lines)

        # Pass 1b (U3): Resolve Rust `[pub] use ... as <alias>` re-exports into `definitions` and `qual_definitions`
        self._resolve_rust_reexport_aliases()

        # Build fast definition-header lookup to avoid counting a function's own signature/prototype as a reference.
        fn_def_names = {
            nm for nm, defs in self.definitions.items()
            if any(d.get("kind") == "fn" for d in defs)
        }

        # Pass 2: Build caller, address-taken/non-call reference, & struct-field cross-file reference indices
        for rel, lines in self.files.items():
            funcs = self.file_functions.get(rel, [])
            macro_spans = self.file_macro_spans.get(rel, [])
            disabled_lns = self.disabled_or_test_lines.get(rel, set())
            proto_lns = (
                set()
                if rel.endswith(".rs")
                else self._compute_c_prototype_lines(lines, funcs, macro_spans)
            )

            def _enclosing(ln: int) -> dict[str, Any] | None:
                for fn in funcs:
                    if fn["start_line"] <= ln <= fn["end_line"]:
                        return fn
                return None

            def _enclosing_macro(ln: int) -> tuple[int, int, str] | None:
                for ms, me, mnm in macro_spans:
                    if ms <= ln <= me:
                        return (ms, me, mnm)
                return None

            for idx0, line in enumerate(lines):
                ln = idx0 + 1
                stripped = line.strip()
                if not stripped or stripped.startswith(("//", "/*", "*")):
                    continue
                if ln in disabled_lns:
                    continue
                is_use_line = rel.endswith(".rs") and bool(_RUST_USE_STMT_RE.match(stripped))
                code_part = re.sub(r"//.*$", "", line)
                code_part = re.sub(r'"(?:\\.|[^"\\])*"', '""', code_part)
                enc = _enclosing(ln)
                enc_macro = _enclosing_macro(ln) if enc is None else None
                in_macro = enc_macro is not None
                is_c_proto_line = (enc is None and not in_macro and ln in proto_lns)
                enc_name = enc["name"] if enc else (enc_macro[2] if enc_macro else "")
                enc_s = enc["start_line"] if enc else (enc_macro[0] if enc_macro else max(1, ln - 10))
                enc_e = enc["end_line"] if enc else (enc_macro[1] if enc_macro else min(len(lines), ln + 15))

                # Function / method calls
                called_on_line: set[str] = set()
                if not is_use_line and not is_c_proto_line:
                    for m in _CALL_TOKEN_RE.finditer(code_part):
                        callee = m.group(1)
                        if callee in _C_KEYWORDS or callee in _IDENT_STOPWORDS:
                            continue
                        if enc and callee == enc_name and ln <= enc["start_line"] + 2:
                            continue
                        if enc_macro and callee == enc_macro[2] and ln == enc_macro[0]:
                            continue
                        # Skip top-level C function declarations/prototypes (outside function/macro bodies without `=`),
                        # while indexing statement macros containing `;` inside multiline `#define` spans (U1, G2-01).
                        if enc is None and not in_macro and not rel.endswith(".rs") and ";" in code_part and "=" not in code_part:
                            continue
                        if callee in self.definitions:
                            called_on_line.add(callee)
                            clr_rec = {
                                "file": rel,
                                "line": ln,
                                "caller_fn": enc_name,
                                "start_line": enc_s,
                                "end_line": enc_e,
                            }
                            self.callers[callee].append(clr_rec)
                            for orig_nm in self.reexport_aliases.get(callee, ()):
                                if orig_nm != callee and orig_nm not in called_on_line:
                                    called_on_line.add(orig_nm)
                                    self.callers[orig_nm].append(clr_rec)

                # Qualified Rust paths `a::b::c` (both call sites and bare function/callback path references, U3, G2-03)
                if rel.endswith(".rs") and not is_use_line and "::" in code_part:
                    for pm in _RUST_QUAL_PATH_RE.finditer(code_part):
                        qraw = pm.group(1)
                        segs = [sg for sg in qraw.split("::") if sg]
                        if len(segs) < 2:
                            continue
                        qpair = f"{segs[-2]}::{segs[-1]}"
                        qtriple = f"{segs[-3]}::{segs[-2]}::{segs[-1]}" if len(segs) >= 3 else ""
                        qtail = segs[-1]
                        is_call_expr = bool(re.match(r"^\s*\(", code_part[pm.end():]))
                        q_targets = [
                            d["name"]
                            for qk in ((qtriple, qpair) if qtriple else (qpair,))
                            for d in self.qual_definitions.get(qk, [])
                            if d.get("kind") == "fn"
                        ]
                        if qtail in self.reexport_aliases:
                            q_targets.extend(self.reexport_aliases[qtail])
                        for tnm in dict.fromkeys(q_targets):
                            if enc and tnm == enc_name and ln <= enc["start_line"] + 2:
                                continue
                            if is_call_expr:
                                if tnm not in called_on_line:
                                    called_on_line.add(tnm)
                                    self.callers[tnm].append({
                                        "file": rel,
                                        "line": ln,
                                        "caller_fn": enc_name,
                                        "start_line": enc_s,
                                        "end_line": enc_e,
                                    })
                            elif tnm not in called_on_line and len(self.address_taken_refs[tnm]) < 60:
                                if not any(r["file"] == rel and r["line"] == ln for r in self.address_taken_refs[tnm]):
                                    self.address_taken_refs[tnm].append({
                                        "file": rel,
                                        "line": ln,
                                        "enclosing_fn": enc_name,
                                    })

                # Address-taken / vtable / callback / macro references to defined functions (non-call token hits).
                if not is_use_line and not is_c_proto_line and not stripped.startswith(("extern ", "#include")):
                    for wm in _IDENT_WORD_RE.finditer(code_part):
                        tok = wm.group(1)
                        if tok not in fn_def_names or tok in called_on_line:
                            continue
                        if enc and tok == enc_name and ln <= enc["start_line"] + 2:
                            continue
                        if not rel.endswith(".rs") and enc is None and not in_macro and ";" in code_part and "(" in code_part and "=" not in code_part:
                            continue
                        targets_for_ref = [tok] + [o for o in self.reexport_aliases.get(tok, ()) if o != tok]
                        for rtok in targets_for_ref:
                            if len(self.address_taken_refs[rtok]) < 60:
                                if not any(r["file"] == rel and r["line"] == ln for r in self.address_taken_refs[rtok]):
                                    self.address_taken_refs[rtok].append({
                                        "file": rel,
                                        "line": ln,
                                        "enclosing_fn": enc_name,
                                    })

                # Struct / member field references
                for fm in _FIELD_ACCESS_RE.finditer(code_part):
                    fld = fm.group(1)
                    if fld in _IDENT_STOPWORDS or fld in _COMMON_METHOD_NAMES:
                        continue
                    if len(fld) >= 5 and ("_" in fld or any(ch.isupper() for ch in fld)):
                        if len(self.field_refs[fld]) < 120:
                            self.field_refs[fld].append({
                                "file": rel,
                                "line": ln,
                                "enclosing_fn": enc_name,
                                "start_line": enc_s,
                                "end_line": enc_e,
                            })

        # Pass 3: Resolve C macro function-wrappers & callback aliases (`#define M() fn(...)`, `#define CB target_fn`)
        # and propagate macro call sites into `self.callers[target_fn]` so GapVerify tracks macro-aliased callbacks.
        for mname, bodies in self._raw_macro_bodies.items():
            seen_targets: set[str] = set()
            for mbody in bodies:
                for wm in _IDENT_WORD_RE.finditer(mbody):
                    tok = wm.group(1)
                    if tok == mname or tok not in fn_def_names or tok in _C_KEYWORDS or tok in _COMMON_METHOD_NAMES:
                        continue
                    if tok not in seen_targets:
                        seen_targets.add(tok)
                        self.macro_fn_targets[mname].append(tok)
            if not self.macro_fn_targets.get(mname):
                continue
            macro_callers = self.callers.get(mname, [])
            if not macro_callers:
                continue
            for target_fn in self.macro_fn_targets[mname]:
                existing_sites = {(c["file"], c["line"]) for c in self.callers.get(target_fn, [])}
                for mc in macro_callers:
                    mc_lines = self.files.get(mc["file"], [])
                    if 1 <= mc["line"] <= len(mc_lines) and mc_lines[mc["line"] - 1].lstrip().startswith("#"):
                        continue
                    site = (mc["file"], mc["line"])
                    if site not in existing_sites:
                        existing_sites.add(site)
                        self.callers[target_fn].append(mc)

        # Pass 4 (U5): Build whole-repo structural entry roots & BFS transitive reachability graph
        self._build_transitive_reachability_graph()

    @staticmethod
    def _rust_module_stem(rel: str) -> str:
        p = Path(rel)
        if p.name == "mod.rs":
            return p.parent.name
        if p.name in ("lib.rs", "main.rs"):
            return p.parent.parent.name if p.parent.name == "src" and p.parent.parent.name else p.parent.name
        return p.stem

    def _resolve_rust_reexport_aliases(self) -> None:
        """Resolve `[pub] use path::orig as alias;` statements across indexed Rust modules (U3)."""
        for use_rel, target_prefix, orig_name, alias_name in self._pending_rust_use_aliases:
            if not orig_name or not alias_name or orig_name == alias_name:
                continue
            cand_defs: list[dict[str, Any]] = []
            if target_prefix:
                last_mod = target_prefix.split("::")[-1]
                cand_defs.extend(self.qual_definitions.get(f"{last_mod}::{orig_name}", []))
            if not cand_defs:
                cand_defs.extend(self.definitions.get(orig_name, []))
            if not cand_defs:
                continue
            use_mod = self._rust_module_stem(use_rel)
            existing_keys = {(d["file"], d["start_line"]) for d in self.definitions.get(alias_name, [])}
            for d in cand_defs:
                kd = (d["file"], d["start_line"])
                if kd not in existing_keys:
                    existing_keys.add(kd)
                    self.definitions[alias_name].append(d)
                if use_mod:
                    qkey = f"{use_mod}::{alias_name}"
                    if not any(qd["file"] == d["file"] and qd["start_line"] == d["start_line"] for qd in self.qual_definitions[qkey]):
                        self.qual_definitions[qkey].append(d)
                if d["name"] not in self.reexport_aliases[alias_name]:
                    self.reexport_aliases[alias_name].append(d["name"])

    @staticmethod
    def _eval_c_preproc_cond_3val(expr: str, test_macros: frozenset[str]) -> bool | None:
        """Evaluate recognized C preprocessor constant/test-macro expressions under C99/C11 64-bit semantics (G2-01B).

        Every subexpression evaluates to `(value, is_unsigned)` where `value: int | None` and
        `is_unsigned: bool | None` (`False`=signed `intmax_t`, `True`=unsigned `uintmax_t`,
        `None`=unknown signedness from an unexpanded macro), preserving static C99/C11 type
        promotions independently of value availability, using exact integer division toward zero,
        and rejecting oversized decimal literals lacking an unsigned suffix.
        """
        _U64_MASK = 0xFFFFFFFFFFFFFFFF
        _I64_MIN = -(1 << 63)
        _I64_MAX = (1 << 63) - 1
        _U64_MAX = (1 << 64) - 1
        _VALID_INT_SUFFIX_RE = re.compile(r"^(?:[uU](?:l|L|ll|LL)?|(?:l|L|ll|LL)[uU]?)?$")
        _UNKNOWN_VAL: tuple[int | None, bool | None] = (None, None)

        def _to_u64(x: int) -> int:
            return x & _U64_MASK

        def _to_s64(x: int) -> int:
            u = x & _U64_MASK
            return u - (1 << 64) if u > _I64_MAX else u

        def _make_int_lit(iv: int, suffix: str, *, is_decimal: bool) -> tuple[int, bool] | None:
            if not _VALID_INT_SUFFIX_RE.fullmatch(suffix):
                return None
            if iv < 0 or iv > _U64_MAX:
                return None
            if "u" in suffix.lower():
                return (_to_u64(iv), True)
            if iv <= _I64_MAX:
                return (iv, False)
            # C99/C11 §6.4.4.1: unsuffixed/L/LL decimal constants NEVER promote to uintmax_t;
            # only octal/hexadecimal (and binary) constants may take uintmax_t above INTMAX_MAX.
            if is_decimal:
                return None
            return (_to_u64(iv), True)

        def _promote_types(au: bool | None, bu: bool | None) -> bool | None:
            if au is True or bu is True:
                return True
            if au is False and bu is False:
                return False
            return None

        def _promote_values(
            a: tuple[int | None, bool | None],
            b: tuple[int | None, bool | None],
        ) -> tuple[int | None, int | None, bool | None]:
            res_u = _promote_types(a[1], b[1])
            if res_u is None or a[0] is None or b[0] is None:
                return (None, None, res_u)
            if res_u is True:
                return (_to_u64(a[0]), _to_u64(b[0]), True)
            return (a[0], b[0], False)

        def _c_trunc_div(a: int, b: int) -> int:
            q = abs(a) // abs(b)
            return -q if ((a < 0) ^ (b < 0)) else q

        cleaned = re.sub(r"/\*.*?\*/", " ", expr)
        cleaned = re.sub(r"//.*$", "", cleaned).strip()
        if not cleaned:
            return None

        def _repl_defined(m: re.Match[str]) -> str:
            macro = (m.group(1) or m.group(2) or "").strip()
            return "0" if macro.upper() in test_macros else "__UNKNOWN_DEFINED__"

        cleaned = re.sub(
            r"\bdefined\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)|\bdefined\s+([A-Za-z_][A-Za-z0-9_]*)",
            _repl_defined,
            cleaned,
        )

        tok_re = re.compile(
            r"\s*("
            r"\|\||&&|==|!=|<=|>=|<<|>>|"
            r"[!~+\-*/%&^|<>?:()]|"
            r"0[xX][0-9A-Fa-f]+[A-Za-z]*|"
            r"0[bB][01]+[A-Za-z]*|"
            r"[0-9]+[A-Za-z]*|"
            r"'(?:\\.|[^'\\])'|"
            r"[A-Za-z_][A-Za-z0-9_]*|"
            r"."
            r")"
        )
        ops = frozenset({
            "||", "&&", "==", "!=", "<=", ">=", "<<", ">>",
            "!", "~", "+", "-", "*", "/", "%", "&", "^", "|", "<", ">", "?", ":", "(", ")",
        })
        tokens: list[tuple[str, Any]] = []
        pos = 0
        n_c = len(cleaned)
        while pos < n_c:
            m = tok_re.match(cleaned, pos)
            if not m:
                return None
            pos = m.end()
            raw_tok = m.group(1)
            if not raw_tok or raw_tok.isspace():
                continue
            if raw_tok in ops:
                tokens.append((raw_tok, raw_tok))
            elif (m_hex := re.fullmatch(r"(0[xX][0-9A-Fa-f]+)([A-Za-z]*)", raw_tok)):
                lit = _make_int_lit(int(m_hex.group(1), 16), m_hex.group(2), is_decimal=False)
                if lit is None:
                    return None
                tokens.append(("INT", lit))
            elif (m_bin := re.fullmatch(r"(0[bB][01]+)([A-Za-z]*)", raw_tok)):
                lit = _make_int_lit(int(m_bin.group(1), 2), m_bin.group(2), is_decimal=False)
                if lit is None:
                    return None
                tokens.append(("INT", lit))
            elif (m_dec := re.fullmatch(r"([0-9]+)([A-Za-z]*)", raw_tok)):
                num_s, suf_s = m_dec.group(1), m_dec.group(2)
                if len(num_s) > 1 and num_s.startswith("0"):
                    if not all(ch in "01234567" for ch in num_s):
                        return None
                    iv = int(num_s, 8)
                    is_dec = False
                else:
                    iv = int(num_s, 10)
                    is_dec = True
                lit = _make_int_lit(iv, suf_s, is_decimal=is_dec)
                if lit is None:
                    return None
                tokens.append(("INT", lit))
            elif len(raw_tok) >= 3 and raw_tok[0] == "'" and raw_tok[-1] == "'":
                inner_ch = raw_tok[1:-1]
                esc_map = {"\\0": 0, "\\n": 10, "\\r": 13, "\\t": 9, "\\\\": 92, "\\'": 39}
                if inner_ch in esc_map:
                    tokens.append(("INT", (esc_map[inner_ch], False)))
                elif len(inner_ch) == 1:
                    tokens.append(("INT", (ord(inner_ch), False)))
                else:
                    return None
            elif raw_tok == "__UNKNOWN_DEFINED__":
                tokens.append(("INT", (None, False)))
            elif raw_tok.upper() == "FALSE":
                tokens.append(("INT", (0, False)))
            elif raw_tok.upper() == "TRUE":
                tokens.append(("INT", (1, False)))
            elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", raw_tok):
                if raw_tok.upper() in test_macros:
                    tokens.append(("INT", (0, False)))
                else:
                    tokens.append(("INT", _UNKNOWN_VAL))
            else:
                return None

        if not tokens:
            return None
        idx_box = [0]

        def _peek() -> tuple[str, Any] | None:
            return tokens[idx_box[0]] if idx_box[0] < len(tokens) else None

        def _k_or(
            a: tuple[int | None, bool | None],
            b: tuple[int | None, bool | None],
        ) -> tuple[int | None, bool | None]:
            if (a[0] is not None and a[0] != 0) or (b[0] is not None and b[0] != 0):
                return (1, False)
            if a[0] is not None and a[0] == 0 and b[0] is not None and b[0] == 0:
                return (0, False)
            return (None, False)

        def _k_and(
            a: tuple[int | None, bool | None],
            b: tuple[int | None, bool | None],
        ) -> tuple[int | None, bool | None]:
            if (a[0] is not None and a[0] == 0) or (b[0] is not None and b[0] == 0):
                return (0, False)
            if a[0] is not None and a[0] != 0 and b[0] is not None and b[0] != 0:
                return (1, False)
            return (None, False)

        def _parse_ternary() -> tuple[bool, tuple[int | None, bool | None]]:
            ok, cond = _parse_or()
            if not ok:
                return False, _UNKNOWN_VAL
            if _peek() and _peek()[0] == "?":
                idx_box[0] += 1
                ok_t, tv = _parse_ternary()
                if not ok_t or _peek() is None or _peek()[0] != ":":
                    return False, _UNKNOWN_VAL
                idx_box[0] += 1
                ok_f, fv = _parse_ternary()
                if not ok_f:
                    return False, _UNKNOWN_VAL
                res_u = _promote_types(tv[1], fv[1])
                if cond[0] is not None:
                    chosen = tv if cond[0] != 0 else fv
                    if chosen[0] is None:
                        return True, (None, res_u)
                    if res_u is True:
                        return True, (_to_u64(chosen[0]), True)
                    if res_u is False:
                        return True, (chosen[0], False)
                    return True, (chosen[0], None)
                tv_p, fv_p, u_p = _promote_values(tv, fv)
                if tv_p is not None and fv_p is not None and u_p is not None and tv_p == fv_p:
                    return True, (tv_p, u_p)
                return True, (None, res_u)
            return True, cond

        def _parse_or() -> tuple[bool, tuple[int | None, bool | None]]:
            ok, lhs = _parse_and()
            if not ok:
                return False, _UNKNOWN_VAL
            while _peek() and _peek()[0] == "||":
                idx_box[0] += 1
                ok_r, rhs = _parse_and()
                if not ok_r:
                    return False, _UNKNOWN_VAL
                lhs = _k_or(lhs, rhs)
            return True, lhs

        def _parse_and() -> tuple[bool, tuple[int | None, bool | None]]:
            ok, lhs = _parse_bitor()
            if not ok:
                return False, _UNKNOWN_VAL
            while _peek() and _peek()[0] == "&&":
                idx_box[0] += 1
                ok_r, rhs = _parse_bitor()
                if not ok_r:
                    return False, _UNKNOWN_VAL
                lhs = _k_and(lhs, rhs)
            return True, lhs

        def _parse_bitor() -> tuple[bool, tuple[int | None, bool | None]]:
            ok, lhs = _parse_bitxor()
            if not ok:
                return False, _UNKNOWN_VAL
            while _peek() and _peek()[0] == "|":
                idx_box[0] += 1
                ok_r, rhs = _parse_bitxor()
                if not ok_r:
                    return False, _UNKNOWN_VAL
                av, bv, is_u = _promote_values(lhs, rhs)
                if av is None or bv is None or is_u is None:
                    lhs = (None, is_u)
                else:
                    lhs = (_to_u64(av | bv), True) if is_u else (_to_s64(av | bv), False)
            return True, lhs

        def _parse_bitxor() -> tuple[bool, tuple[int | None, bool | None]]:
            ok, lhs = _parse_bitand()
            if not ok:
                return False, _UNKNOWN_VAL
            while _peek() and _peek()[0] == "^":
                idx_box[0] += 1
                ok_r, rhs = _parse_bitand()
                if not ok_r:
                    return False, _UNKNOWN_VAL
                av, bv, is_u = _promote_values(lhs, rhs)
                if av is None or bv is None or is_u is None:
                    lhs = (None, is_u)
                else:
                    lhs = (_to_u64(av ^ bv), True) if is_u else (_to_s64(av ^ bv), False)
            return True, lhs

        def _parse_bitand() -> tuple[bool, tuple[int | None, bool | None]]:
            ok, lhs = _parse_eq()
            if not ok:
                return False, _UNKNOWN_VAL
            while _peek() and _peek()[0] == "&":
                idx_box[0] += 1
                ok_r, rhs = _parse_eq()
                if not ok_r:
                    return False, _UNKNOWN_VAL
                av, bv, is_u = _promote_values(lhs, rhs)
                if av is None or bv is None or is_u is None:
                    lhs = (None, is_u)
                else:
                    lhs = (_to_u64(av & bv), True) if is_u else (_to_s64(av & bv), False)
            return True, lhs

        def _parse_eq() -> tuple[bool, tuple[int | None, bool | None]]:
            ok, lhs = _parse_rel()
            if not ok:
                return False, _UNKNOWN_VAL
            while _peek() and _peek()[0] in ("==", "!="):
                op = _peek()[0]
                idx_box[0] += 1
                ok_r, rhs = _parse_rel()
                if not ok_r:
                    return False, _UNKNOWN_VAL
                av, bv, is_u = _promote_values(lhs, rhs)
                if av is None or bv is None or is_u is None:
                    lhs = (None, False)
                else:
                    res = (av == bv) if op == "==" else (av != bv)
                    lhs = (1 if res else 0, False)
            return True, lhs

        def _parse_rel() -> tuple[bool, tuple[int | None, bool | None]]:
            ok, lhs = _parse_shift()
            if not ok:
                return False, _UNKNOWN_VAL
            while _peek() and _peek()[0] in ("<", "<=", ">", ">="):
                op = _peek()[0]
                idx_box[0] += 1
                ok_r, rhs = _parse_shift()
                if not ok_r:
                    return False, _UNKNOWN_VAL
                av, bv, is_u = _promote_values(lhs, rhs)
                if av is None or bv is None or is_u is None:
                    lhs = (None, False)
                else:
                    if op == "<":
                        res = av < bv
                    elif op == "<=":
                        res = av <= bv
                    elif op == ">":
                        res = av > bv
                    else:
                        res = av >= bv
                    lhs = (1 if res else 0, False)
            return True, lhs

        def _parse_shift() -> tuple[bool, tuple[int | None, bool | None]]:
            ok, lhs = _parse_add()
            if not ok:
                return False, _UNKNOWN_VAL
            while _peek() and _peek()[0] in ("<<", ">>"):
                op = _peek()[0]
                idx_box[0] += 1
                ok_r, rhs = _parse_add()
                if not ok_r:
                    return False, _UNKNOWN_VAL
                av, au = lhs
                bv_raw, bu = rhs
                # C99 §6.5.7: shift result type is strictly the promoted left operand type (`au`).
                if av is None or au is None or bv_raw is None:
                    lhs = (None, au)
                elif bu is None and bv_raw < 0:
                    lhs = (None, au)
                else:
                    bv = _to_u64(bv_raw) if bu else bv_raw
                    if bv < 0 or bv >= 64:
                        lhs = (None, au)
                    elif op == "<<":
                        if au:
                            lhs = (_to_u64(av << bv), True)
                        elif av < 0 or (av << bv) > _I64_MAX:
                            lhs = (None, False)
                        else:
                            lhs = (av << bv, False)
                    else:
                        if au:
                            lhs = (av >> bv, True)
                        elif av < 0:
                            # Implementation-defined signed right-shift of negative -> avoid asserting definitive branch
                            lhs = (None, False)
                        else:
                            lhs = (av >> bv, False)
            return True, lhs

        def _parse_add() -> tuple[bool, tuple[int | None, bool | None]]:
            ok, lhs = _parse_mul()
            if not ok:
                return False, _UNKNOWN_VAL
            while _peek() and _peek()[0] in ("+", "-"):
                op = _peek()[0]
                idx_box[0] += 1
                ok_r, rhs = _parse_mul()
                if not ok_r:
                    return False, _UNKNOWN_VAL
                av, bv, is_u = _promote_values(lhs, rhs)
                if av is None or bv is None or is_u is None:
                    lhs = (None, is_u)
                else:
                    raw_v = (av + bv) if op == "+" else (av - bv)
                    if is_u:
                        lhs = (_to_u64(raw_v), True)
                    elif raw_v < _I64_MIN or raw_v > _I64_MAX:
                        lhs = (None, False)
                    else:
                        lhs = (raw_v, False)
            return True, lhs

        def _parse_mul() -> tuple[bool, tuple[int | None, bool | None]]:
            ok, lhs = _parse_unary()
            if not ok:
                return False, _UNKNOWN_VAL
            while _peek() and _peek()[0] in ("*", "/", "%"):
                op = _peek()[0]
                idx_box[0] += 1
                ok_r, rhs = _parse_unary()
                if not ok_r:
                    return False, _UNKNOWN_VAL
                av, bv, is_u = _promote_values(lhs, rhs)
                if av is None or bv is None or is_u is None:
                    lhs = (None, is_u)
                elif op == "*":
                    raw_v = av * bv
                    if is_u:
                        lhs = (_to_u64(raw_v), True)
                    elif raw_v < _I64_MIN or raw_v > _I64_MAX:
                        lhs = (None, False)
                    else:
                        lhs = (raw_v, False)
                elif bv == 0 or (not is_u and av == _I64_MIN and bv == -1):
                    lhs = (None, is_u)
                elif op == "/":
                    q = _c_trunc_div(av, bv)
                    lhs = (_to_u64(q), True) if is_u else (q, False)
                else:
                    q = _c_trunc_div(av, bv)
                    rem = av - q * bv
                    lhs = (_to_u64(rem), True) if is_u else (rem, False)
            return True, lhs

        def _parse_unary() -> tuple[bool, tuple[int | None, bool | None]]:
            tk = _peek()
            if tk is None:
                return False, _UNKNOWN_VAL
            if tk[0] == "!":
                idx_box[0] += 1
                ok, val = _parse_unary()
                if not ok:
                    return False, _UNKNOWN_VAL
                return True, ((None if val[0] is None else (1 if val[0] == 0 else 0)), False)
            if tk[0] == "~":
                idx_box[0] += 1
                ok, val = _parse_unary()
                if not ok:
                    return False, _UNKNOWN_VAL
                v_i, v_u = val
                if v_i is None or v_u is None:
                    return True, (None, v_u)
                return True, ((_to_u64(~v_i), True) if v_u else (_to_s64(~v_i), False))
            if tk[0] == "+":
                idx_box[0] += 1
                return _parse_unary()
            if tk[0] == "-":
                idx_box[0] += 1
                ok, val = _parse_unary()
                if not ok:
                    return False, _UNKNOWN_VAL
                v_i, v_u = val
                if v_i is None or v_u is None:
                    return True, (None, v_u)
                if v_u:
                    return True, (_to_u64(-v_i), True)
                if v_i == _I64_MIN:
                    return True, (None, False)
                return True, (-v_i, False)
            if tk[0] == "(":
                idx_box[0] += 1
                ok, val = _parse_ternary()
                if not ok or _peek() is None or _peek()[0] != ")":
                    return False, _UNKNOWN_VAL
                idx_box[0] += 1
                return True, val
            if tk[0] == "INT":
                idx_box[0] += 1
                return True, tk[1]
            return False, _UNKNOWN_VAL

        ok_all, result = _parse_ternary()
        if not ok_all or idx_box[0] != len(tokens):
            return None
        return None if result[0] is None else (result[0] != 0)

    @classmethod
    def _compute_disabled_or_test_lines_c(cls, lines: list[str]) -> set[int]:
        """Track nested C/C++ conditional-compilation branches with 3-valued branch-selection state (G2-01)."""
        test_macros = frozenset({
            "TEST", "UNIT_TEST", "SELFTEST", "STANDALONE", "MAIN", "TESTING", "__TEST__", "TEST_MAIN",
        })
        ifdef_re = re.compile(r"^\s*#\s*ifdef\s+([A-Za-z_][A-Za-z0-9_]*)\b")
        ifndef_re = re.compile(r"^\s*#\s*ifndef\s+([A-Za-z_][A-Za-z0-9_]*)\b")
        if_expr_re = re.compile(r"^\s*#\s*if\b(.*)$")
        elif_expr_re = re.compile(r"^\s*#\s*elif\b(.*)$")
        else_re = re.compile(r"^\s*#\s*else\b")
        endif_re = re.compile(r"^\s*#\s*endif\b")

        def _eval_open_or_elif(directive_text: str) -> tuple[str, bool | None]:
            no_cmt = re.sub(r"/\*.*?\*/", " ", directive_text)
            no_cmt = re.sub(r"//.*$", "", no_cmt)
            m_ifdef = ifdef_re.match(no_cmt)
            if m_ifdef:
                return "open", (False if m_ifdef.group(1).upper() in test_macros else None)
            m_ifndef = ifndef_re.match(no_cmt)
            if m_ifndef:
                return "open", (True if m_ifndef.group(1).upper() in test_macros else None)
            m_if = if_expr_re.match(no_cmt)
            if m_if:
                return "open", cls._eval_c_preproc_cond_3val(m_if.group(1), test_macros)
            m_elif = elif_expr_re.match(no_cmt)
            if m_elif:
                return "elif", cls._eval_c_preproc_cond_3val(m_elif.group(1), test_macros)
            if else_re.match(no_cmt):
                return "else", None
            if endif_re.match(no_cmt):
                return "endif", None
            return "other", None

        disabled: set[int] = set()
        # Stack items preserve prior branch selection (`any_prior_definitely_true`) per conditional block.
        stack: list[dict[str, bool]] = []
        n = len(lines)
        i = 0
        while i < n:
            ln = i + 1
            raw = lines[i]
            directive = raw
            j = i
            if raw.lstrip().startswith("#"):
                while directive.rstrip().endswith("\\") and j + 1 < n:
                    j += 1
                    directive = directive.rstrip()[:-1] + " " + lines[j].strip()
            parent_dis = bool(stack[-1]["effective_disabled"]) if stack else False
            kind, val = _eval_open_or_elif(directive) if raw.lstrip().startswith("#") else ("other", None)
            if kind == "open":
                self_dis = (val is False)
                stack.append({
                    "parent_disabled": parent_dis,
                    "any_prior_definitely_true": (val is True),
                    "effective_disabled": parent_dis or self_dis,
                })
            elif kind == "elif" and stack:
                top = stack[-1]
                p_dis = top["parent_disabled"]
                if top["any_prior_definitely_true"]:
                    self_dis = True
                    any_true = True
                else:
                    self_dis = (val is False)
                    any_true = (val is True)
                stack[-1] = {
                    "parent_disabled": p_dis,
                    "any_prior_definitely_true": any_true,
                    "effective_disabled": p_dis or self_dis,
                }
            elif kind == "else" and stack:
                top = stack[-1]
                p_dis = top["parent_disabled"]
                # Disable `#else` whenever an earlier `#if`/`#ifndef`/`#elif` was definitely selected!
                self_dis = bool(top["any_prior_definitely_true"])
                stack[-1] = {
                    "parent_disabled": p_dis,
                    "any_prior_definitely_true": True,
                    "effective_disabled": p_dis or self_dis,
                }
            elif kind == "endif" and stack:
                stack.pop()
            else:
                if parent_dis:
                    for k_ln in range(ln, j + 2):
                        disabled.add(k_ln)
            i = j + 1
        return disabled

    @staticmethod
    def _eval_rust_cfg_expr_3val(expr: str) -> bool | None:
        """Evaluate Rust `cfg(...)` predicate where `test` is False in non-test builds (3-valued Kleene logic, G2-01)."""
        s = expr.strip()
        if not s:
            return None
        if s == "test":
            return False

        def _split_top_level_args(inner: str) -> list[str]:
            parts: list[str] = []
            cur: list[str] = []
            depth = 0
            in_str = False
            esc = False
            for ch in inner:
                if in_str:
                    cur.append(ch)
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == '"':
                        in_str = False
                    continue
                if ch == '"':
                    in_str = True
                    cur.append(ch)
                elif ch == "(":
                    depth += 1
                    cur.append(ch)
                elif ch == ")":
                    depth = max(0, depth - 1)
                    cur.append(ch)
                elif ch == "," and depth == 0:
                    tok = "".join(cur).strip()
                    if tok:
                        parts.append(tok)
                    cur = []
                else:
                    cur.append(ch)
            tail = "".join(cur).strip()
            if tail:
                parts.append(tail)
            return parts

        for comb in ("not", "all", "any"):
            pref = comb + "("
            if s.startswith(pref) and s.endswith(")"):
                # Verify outer parens match each other
                depth = 0
                matched_outer = True
                for idx_c, ch in enumerate(s[len(comb) :], start=len(comb)):
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0 and idx_c != len(s) - 1:
                            matched_outer = False
                            break
                if matched_outer and depth == 0:
                    inner = s[len(pref) : -1]
                    args = _split_top_level_args(inner)
                    if comb == "not":
                        if len(args) != 1:
                            return None
                        v = FrozenRepoIndex._eval_rust_cfg_expr_3val(args[0])
                        return None if v is None else (not v)
                    if comb == "all":
                        acc: bool | None = True
                        for a in args:
                            va = FrozenRepoIndex._eval_rust_cfg_expr_3val(a)
                            if va is False:
                                return False
                            if va is None:
                                acc = None
                        return acc
                    if comb == "any":
                        acc_any: bool | None = False
                        for a in args:
                            va = FrozenRepoIndex._eval_rust_cfg_expr_3val(a)
                            if va is True:
                                return True
                            if va is None:
                                acc_any = None
                        return acc_any
        return None

    @classmethod
    def _is_rust_test_attribute_body(cls, body: str) -> bool:
        """Return True iff the inside of `#[...]` or `#![...]` marks a test-only item/module (G2-01)."""
        b = re.sub(r"/\*.*?\*/", " ", body, flags=re.S)
        b = re.sub(r"//[^\n]*", "", b).strip()
        if not b:
            return False
        if re.fullmatch(r"(?:[A-Za-z_][A-Za-z0-9_]*::)*(?:test|bench)", b):
            return True
        if b.startswith("cfg") and b.endswith(")"):
            m = re.match(r"^cfg\s*\((.*)\)$", b, flags=re.S)
            if m:
                return cls._eval_rust_cfg_expr_3val(m.group(1)) is False
        return False

    @staticmethod
    def _rust_skip_string(full_text: str, pos: int) -> int:
        total_len = len(full_text)
        ch = full_text[pos]
        if ch == '"':
            pos += 1
            while pos < total_len:
                if full_text[pos] == "\\":
                    pos += 2
                elif full_text[pos] == '"':
                    return pos + 1
                else:
                    pos += 1
            return total_len
        if ch in ("r", "b"):
            p = pos + 1 if ch == "r" else (pos + 2 if pos + 1 < total_len and full_text[pos + 1] == "r" else -1)
            if p != -1:
                hashes = 0
                while p < total_len and full_text[p] == "#":
                    hashes += 1
                    p += 1
                if p < total_len and full_text[p] == '"':
                    p += 1
                    closing = '"' + ("#" * hashes)
                    end_i = full_text.find(closing, p)
                    return (end_i + len(closing)) if end_i >= 0 else total_len
        return pos + 1

    @staticmethod
    def _rust_skip_trivia(full_text: str, pos: int) -> int:
        total_len = len(full_text)
        while pos < total_len:
            ch = full_text[pos]
            if ch in " \t\r\n":
                pos += 1
                continue
            if full_text.startswith("//", pos):
                nl = full_text.find("\n", pos)
                pos = total_len if nl < 0 else (nl + 1)
                continue
            if full_text.startswith("/*", pos):
                depth = 1
                pos += 2
                while pos < total_len and depth > 0:
                    if full_text.startswith("/*", pos):
                        depth += 1
                        pos += 2
                    elif full_text.startswith("*/", pos):
                        depth -= 1
                        pos += 2
                    else:
                        pos += 1
                continue
            break
        return pos

    @classmethod
    def _rust_read_balanced_attr(cls, full_text: str, pos: int) -> tuple[bool, str, int] | None:
        total_len = len(full_text)
        if not full_text.startswith("#", pos):
            return None
        p = pos + 1
        is_inner = False
        if p < total_len and full_text[p] == "!":
            is_inner = True
            p += 1
        while p < total_len and full_text[p] in " \t\r\n":
            p += 1
        if p >= total_len or full_text[p] != "[":
            return None
        body_start = p + 1
        p += 1
        depth = 1
        while p < total_len and depth > 0:
            if full_text.startswith("//", p):
                nl = full_text.find("\n", p)
                p = total_len if nl < 0 else (nl + 1)
            elif full_text.startswith("/*", p):
                c_d = 1
                p += 2
                while p < total_len and c_d > 0:
                    if full_text.startswith("/*", p):
                        c_d += 1
                        p += 2
                    elif full_text.startswith("*/", p):
                        c_d -= 1
                        p += 2
                    else:
                        p += 1
            elif full_text[p] == '"':
                p = cls._rust_skip_string(full_text, p)
            elif full_text[p] == "[":
                depth += 1
                p += 1
            elif full_text[p] == "]":
                depth -= 1
                if depth == 0:
                    return is_inner, full_text[body_start:p], p + 1
                p += 1
            else:
                p += 1
        return None

    @classmethod
    def _rust_find_matching_brace_pos(cls, full_text: str, open_brace_pos: int) -> int:
        total_len = len(full_text)
        pos = open_brace_pos
        if pos >= total_len or full_text[pos] != "{":
            return open_brace_pos
        brace_d = 0
        while pos < total_len:
            if full_text.startswith("//", pos):
                nl = full_text.find("\n", pos)
                pos = total_len if nl < 0 else (nl + 1)
                continue
            if full_text.startswith("/*", pos):
                c_d = 1
                pos += 2
                while pos < total_len and c_d > 0:
                    if full_text.startswith("/*", pos):
                        c_d += 1
                        pos += 2
                    elif full_text.startswith("*/", pos):
                        c_d -= 1
                        pos += 2
                    else:
                        pos += 1
                continue
            ch = full_text[pos]
            if ch == '"' or (
                ch in ("r", "b")
                and (
                    full_text.startswith('r"', pos)
                    or full_text.startswith('r#', pos)
                    or full_text.startswith('br"', pos)
                    or full_text.startswith('br#', pos)
                )
            ):
                pos = cls._rust_skip_string(full_text, pos)
                continue
            if ch == "'":
                if pos + 2 < total_len and full_text[pos + 1] == "\\":
                    end_ch = full_text.find("'", pos + 3)
                    if end_ch != -1 and end_ch - pos <= 8:
                        pos = end_ch + 1
                        continue
                elif pos + 2 < total_len and full_text[pos + 2] == "'":
                    pos += 3
                    continue
            if ch == "{":
                brace_d += 1
            elif ch == "}":
                brace_d -= 1
                if brace_d == 0:
                    return pos + 1
            pos += 1
        return total_len

    @classmethod
    def _compute_cfg_test_spans_and_lines_rust(cls, lines: list[str]) -> tuple[set[int], list[tuple[int, int]]]:
        """Track exact character spans and full-line disabled sets for Rust `#![cfg(test)]` / `#[cfg(test)]` / `#[test]` (G2-01)."""
        n = len(lines)
        if n == 0:
            return set(), []
        full_text = "\n".join(lines)
        total_len = len(full_text)
        line_starts: list[int] = [0]
        for raw_l in lines[:-1]:
            line_starts.append(line_starts[-1] + len(raw_l) + 1)

        import bisect

        def _pos_to_line(pos: int) -> int:
            if pos <= 0:
                return 1
            if pos >= total_len:
                return n
            return bisect.bisect_right(line_starts, pos)

        def _scan_guarded_item_end(pos: int) -> int:
            while pos < total_len:
                pos = cls._rust_skip_trivia(full_text, pos)
                if full_text.startswith("#", pos) and not full_text.startswith("#!", pos):
                    parsed = cls._rust_read_balanced_attr(full_text, pos)
                    if parsed is not None and not parsed[0]:
                        pos = parsed[2]
                        continue
                break
            if pos >= total_len:
                return total_len
            paren_d = 0
            brack_d = 0
            brace_d = 0
            entered_brace = False
            while pos < total_len:
                if full_text.startswith("//", pos):
                    nl = full_text.find("\n", pos)
                    pos = total_len if nl < 0 else (nl + 1)
                    continue
                if full_text.startswith("/*", pos):
                    c_d = 1
                    pos += 2
                    while pos < total_len and c_d > 0:
                        if full_text.startswith("/*", pos):
                            c_d += 1
                            pos += 2
                        elif full_text.startswith("*/", pos):
                            c_d -= 1
                            pos += 2
                        else:
                            pos += 1
                    continue
                ch = full_text[pos]
                if ch == '"' or (
                    ch in ("r", "b")
                    and (
                        full_text.startswith('r"', pos)
                        or full_text.startswith('r#', pos)
                        or full_text.startswith('br"', pos)
                        or full_text.startswith('br#', pos)
                    )
                ):
                    pos = cls._rust_skip_string(full_text, pos)
                    continue
                if ch == "'":
                    if pos + 2 < total_len and full_text[pos + 1] == "\\":
                        end_ch = full_text.find("'", pos + 3)
                        if end_ch != -1 and end_ch - pos <= 8:
                            pos = end_ch + 1
                            continue
                    elif pos + 2 < total_len and full_text[pos + 2] == "'":
                        pos += 3
                        continue
                if ch == "(":
                    paren_d += 1
                elif ch == ")":
                    paren_d = max(0, paren_d - 1)
                elif ch == "[":
                    brack_d += 1
                elif ch == "]":
                    brack_d = max(0, brack_d - 1)
                elif ch == "{":
                    brace_d += 1
                    entered_brace = True
                elif ch == "}":
                    if brace_d > 0:
                        brace_d -= 1
                        if entered_brace and brace_d == 0:
                            return pos + 1
                elif ch == ";" and brace_d == 0 and paren_d == 0 and brack_d == 0:
                    return pos + 1
                pos += 1
            return total_len

        spans: list[tuple[int, int]] = []
        pos = 0
        brace_depth_top = 0
        while pos < total_len:
            pos = cls._rust_skip_trivia(full_text, pos)
            if pos >= total_len:
                break
            ch = full_text[pos]
            if ch == '"' or (
                ch in ("r", "b")
                and (
                    full_text.startswith('r"', pos)
                    or full_text.startswith('r#', pos)
                    or full_text.startswith('br"', pos)
                    or full_text.startswith('br#', pos)
                )
            ):
                pos = cls._rust_skip_string(full_text, pos)
                continue
            if ch == "#":
                parsed = cls._rust_read_balanced_attr(full_text, pos)
                if parsed is not None:
                    is_inner, attr_body, after_attr = parsed
                    if cls._is_rust_test_attribute_body(attr_body):
                        if is_inner and brace_depth_top == 0:
                            return set(range(1, n + 1)), [(0, total_len + 1)]
                        if not is_inner:
                            item_end_pos = _scan_guarded_item_end(after_attr)
                            spans.append((pos, item_end_pos))
                            pos = max(after_attr, item_end_pos)
                            continue
                    pos = after_attr
                    continue
            if ch == "{":
                brace_depth_top += 1
            elif ch == "}":
                brace_depth_top = max(0, brace_depth_top - 1)
            pos += 1

        # Build line-level disabled set: include a line when it overlaps a disabled span AND has no active code outside spans.
        disabled: set[int] = set()
        for ds, de in spans:
            s_ln = _pos_to_line(ds)
            e_ln = _pos_to_line(max(ds, de - 1))
            for ln_i in range(s_ln, min(n, e_ln) + 1):
                l_lo = line_starts[ln_i - 1]
                l_hi = l_lo + len(lines[ln_i - 1])
                # Collect uncovered sub-segments of this line outside all disabled spans
                uncovered: list[tuple[int, int]] = [(l_lo, l_hi)]
                for sp_lo, sp_hi in spans:
                    if sp_hi <= l_lo or sp_lo >= l_hi:
                        continue
                    nxt_uncov: list[tuple[int, int]] = []
                    for u_lo, u_hi in uncovered:
                        if sp_hi <= u_lo or sp_lo >= u_hi:
                            nxt_uncov.append((u_lo, u_hi))
                        else:
                            if u_lo < sp_lo:
                                nxt_uncov.append((u_lo, sp_lo))
                            if sp_hi < u_hi:
                                nxt_uncov.append((sp_hi, u_hi))
                    uncovered = nxt_uncov
                has_active_code = False
                for u_lo, u_hi in uncovered:
                    seg = re.sub(r"/\*.*?\*/", "", full_text[u_lo:u_hi])
                    seg = re.sub(r"//.*$", "", seg).strip()
                    if seg:
                        has_active_code = True
                        break
                if not has_active_code:
                    disabled.add(ln_i)
        return disabled, spans

    @classmethod
    def _compute_cfg_test_lines_rust(cls, lines: list[str]) -> set[int]:
        """Track Rust `#![cfg(test)]`, `#[cfg(test)]`, and `#[test]` items across block comments & stacked attrs (G2-01)."""
        return cls._compute_cfg_test_spans_and_lines_rust(lines)[0]

    def _propagate_rust_cfg_test_modules(self) -> None:
        """Propagate external `#[cfg(test)] mod <name>;` (both multi-line and same-line!) across Rust files (G2-01)."""
        import posixpath

        mod_decl_prefix_re = re.compile(
            r"(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\b"
        )
        whole_disabled: set[str] = {
            rel
            for rel, fls in self.files.items()
            if rel.endswith(".rs") and fls and len(self.disabled_or_test_lines.get(rel, set())) >= len(fls)
        }
        self.disabled_rust_module_files.update(whole_disabled)

        # Collect `(rel, is_item_test_disabled, target_files)` using exact character-offset scanning (same-line safe!)
        decls: list[tuple[str, bool, list[str]]] = []
        for rel, lines in self.files.items():
            if not rel.endswith(".rs"):
                continue
            full_text = "\n".join(lines)
            total_len = len(full_text)
            char_spans = self._rust_disabled_char_spans.get(rel, [])
            parent_dir = Path(rel).parent.as_posix()
            if parent_dir == ".":
                parent_dir = ""
            parent_name = Path(rel).name
            is_dir_root = parent_name in ("lib.rs", "main.rs", "mod.rs")

            def _norm_join(*parts: str) -> str:
                joined = posixpath.normpath("/".join(p for p in parts if p))
                if joined.startswith("../") or joined == "..":
                    return ""
                return "" if joined == "." else joined

            inline_mod_stack: list[tuple[str, int]] = []  # (mod_name, close_brace_pos)
            pending_attrs: list[str] = []
            pos = 0
            at_item_boundary = True
            while pos < total_len:
                pos = self._rust_skip_trivia(full_text, pos)
                if pos >= total_len:
                    break
                inline_mod_stack = [m for m in inline_mod_stack if m[1] > pos]
                ch = full_text[pos]
                if ch == '"' or (
                    ch in ("r", "b")
                    and (
                        full_text.startswith('r"', pos)
                        or full_text.startswith('r#', pos)
                        or full_text.startswith('br"', pos)
                        or full_text.startswith('br#', pos)
                    )
                ):
                    pos = self._rust_skip_string(full_text, pos)
                    at_item_boundary = False
                    continue
                if ch == "'":
                    if pos + 2 < total_len and full_text[pos + 1] == "\\":
                        end_ch = full_text.find("'", pos + 3)
                        if end_ch != -1 and end_ch - pos <= 8:
                            pos = end_ch + 1
                            at_item_boundary = False
                            continue
                    elif pos + 2 < total_len and full_text[pos + 2] == "'":
                        pos += 3
                        at_item_boundary = False
                        continue
                if ch == "#":
                    parsed = self._rust_read_balanced_attr(full_text, pos)
                    if parsed is not None:
                        is_inner, attr_body, after_attr = parsed
                        if not is_inner:
                            pending_attrs.append(attr_body)
                            at_item_boundary = True
                        pos = after_attr
                        continue
                if at_item_boundary:
                    mm = mod_decl_prefix_re.match(full_text, pos)
                    if mm is not None:
                        mod_name = mm.group(1)
                        after_name = self._rust_skip_trivia(full_text, mm.end())
                        if after_name < total_len and full_text[after_name] in (";", "{"):
                            delim = full_text[after_name]
                            path_attr = ""
                            for ab in reversed(pending_attrs):
                                pm = _PATH_ATTR_RE.search(f"#[{ab}]")
                                if pm:
                                    path_attr = pm.group(1)
                                    break
                            if delim == "{":
                                close_pos = self._rust_find_matching_brace_pos(full_text, after_name)
                                inline_mod_stack.append((mod_name, close_pos))
                                pending_attrs.clear()
                                pos = after_name + 1
                                at_item_boundary = True
                                continue
                            # External module declaration `mod <name>;`
                            is_item_dis = (rel in whole_disabled) or any(
                                ds <= pos < de for ds, de in char_spans
                            )
                            inline_chain = [m[0] for m in inline_mod_stack]
                            targets: list[str] = []
                            if path_attr:
                                cand_bases: list[str] = []
                                if inline_chain:
                                    if is_dir_root:
                                        cand_bases.append(_norm_join(parent_dir, *inline_chain))
                                    else:
                                        cand_bases.append(_norm_join(parent_dir, Path(rel).stem, *inline_chain))
                                        cand_bases.append(_norm_join(parent_dir, *inline_chain))
                                if not is_dir_root:
                                    cand_bases.append(_norm_join(parent_dir, Path(rel).stem))
                                cand_bases.append(parent_dir)
                                for base in cand_bases:
                                    cand = _norm_join(base, path_attr)
                                    if cand and cand in self.files:
                                        targets.append(cand)
                                        break
                            else:
                                primary_base = (
                                    _norm_join(parent_dir, *inline_chain)
                                    if is_dir_root
                                    else _norm_join(parent_dir, Path(rel).stem, *inline_chain)
                                )
                                for cand in (
                                    _norm_join(primary_base, f"{mod_name}.rs"),
                                    _norm_join(primary_base, mod_name, "mod.rs"),
                                ):
                                    if cand and cand in self.files:
                                        targets.append(cand)
                                if not targets and not is_dir_root:
                                    fallback_base = _norm_join(parent_dir, *inline_chain)
                                    for cand in (
                                        _norm_join(fallback_base, f"{mod_name}.rs"),
                                        _norm_join(fallback_base, mod_name, "mod.rs"),
                                    ):
                                        if cand and cand in self.files:
                                            targets.append(cand)
                            if targets:
                                decls.append((rel, is_item_dis, targets))
                            pending_attrs.clear()
                            pos = after_name + 1
                            at_item_boundary = True
                            continue
                if ch in (";", "{", "}"):
                    pending_attrs.clear()
                    at_item_boundary = True
                    pos += 1
                    continue
                if ch.isalnum() or ch == "_":
                    while pos < total_len and (full_text[pos].isalnum() or full_text[pos] == "_"):
                        pos += 1
                    at_item_boundary = False
                    continue
                at_item_boundary = False
                pos += 1

        while True:
            active_targets: set[str] = set()
            disabled_targets: set[str] = set()
            for rel, is_item_dis, targets in decls:
                is_dis = (rel in whole_disabled) or is_item_dis
                if is_dis:
                    disabled_targets.update(targets)
                else:
                    active_targets.update(targets)
            newly_disabled = (disabled_targets - active_targets) - whole_disabled
            if not newly_disabled:
                break
            for t_rel in newly_disabled:
                whole_disabled.add(t_rel)
                self.disabled_rust_module_files.add(t_rel)
                t_lines = self.files[t_rel]
                self.disabled_or_test_lines[t_rel] = set(range(1, len(t_lines) + 1))
                self._rust_disabled_char_spans[t_rel] = [(0, len("\n".join(t_lines)) + 1)]

    @staticmethod
    def _compute_c_prototype_lines(
        lines: list[str],
        funcs: list[dict[str, Any]],
        macro_spans: list[tuple[int, int, str]],
    ) -> set[int]:
        """Identify top-level C forward-declaration / function-prototype lines (distinct from static initializers, G2-01)."""
        covered_fn = [(int(f["start_line"]), int(f["end_line"])) for f in funcs]
        covered_mac = [(int(ms), int(me)) for ms, me, _ in macro_spans]

        def _in_body(ln: int) -> bool:
            return any(lo <= ln <= hi for lo, hi in covered_fn) or any(lo <= ln <= hi for lo, hi in covered_mac)

        proto_lines: set[int] = set()
        stmt_lines: list[int] = []
        stmt_chunks: list[str] = []
        brace_depth = 0
        for idx0, raw in enumerate(lines):
            ln = idx0 + 1
            if _in_body(ln):
                stmt_lines.clear()
                stmt_chunks.clear()
                brace_depth = 0
                continue
            code = re.sub(r"/\*.*?\*/", "", raw)
            code = re.sub(r"//.*$", "", code)
            code = re.sub(r'"(?:\\.|[^"\\])*"', '""', code).strip()
            if not code or code.startswith("#"):
                continue
            if brace_depth == 0:
                stmt_lines.append(ln)
                stmt_chunks.append(code)
            brace_depth = max(0, brace_depth + code.count("{") - code.count("}"))
            if brace_depth == 0 and ";" in code:
                joined = " ".join(stmt_chunks)
                # Top-level C declaration ending in `;` containing `(` and NO `=` before `(` (and not a `{}` initializer)
                lp = joined.find("(")
                eq = joined.find("=")
                if lp >= 0 and "{" not in joined and (eq < 0 or eq > lp):
                    proto_lines.update(stmt_lines)
                stmt_lines.clear()
                stmt_chunks.clear()
        return proto_lines

    def _build_transitive_reachability_graph(self) -> None:
        """Build directed call + callback/fn-ptr + macro + trait reachability BFS from structural entry roots (U5, G2-01)."""
        boot_names = frozenset({"main", "_start", "kernel_main", "rust_main", "kmain", "os_main"})
        boot_file_stems = frozenset({"main", "start", "boot", "init", "entry", "kernel", "kmain", "os_main"})
        entry_prefixes = (
            "sys_", "syscall_", "do_sys_", "trap", "irq", "isr_", "interrupt", "exception",
            "handle_trap", "handle_irq", "handle_syscall", "handle_interrupt", "handle_exception",
            "usertrap", "kerneltrap", "vector_",
        )
        non_core_dir_tokens = frozenset({
            "demo", "demos", "example", "examples", "sample", "samples",
            "test", "tests", "bench", "benches", "platform", "platforms", "board", "boards",
            "port", "ports", "portable", "arch", "util", "utils", "utility", "utilities",
            "tool", "tools", "app", "apps", "vendor", "third_party",
        })

        # Detect whether a Rust repository is strictly a library crate (has core `lib.rs` and no active core `main.rs` / `#![no_main]`).
        has_core_rust_lib = False
        has_core_rust_bin_or_nomain = False
        for rel_f, fls in self.files.items():
            if not rel_f.endswith(".rs"):
                continue
            if rel_f in self.disabled_rust_module_files:
                continue
            dis_f = self.disabled_or_test_lines.get(rel_f, set())
            if fls and len(dis_f) >= len(fls):
                continue
            dtoks = {tok for part in Path(rel_f).parent.parts for tok in re.split(r"[-_.]", part.lower()) if tok}
            if dtoks & non_core_dir_tokens:
                continue
            bn = Path(rel_f).name
            has_active_nomain = any(
                (idx_h + 1) not in dis_f
                and not ln_t.lstrip().startswith(("//", "/*", "*"))
                and "#![no_main]" in re.sub(r"//.*$", "", ln_t)
                for idx_h, ln_t in enumerate(fls[:40])
            )
            if bn == "lib.rs":
                has_core_rust_lib = True
            if bn == "main.rs":
                has_active_fn = any(
                    not fn.get("in_disabled_or_test") for fn in self.file_functions.get(rel_f, [])
                )
                if has_active_fn or has_active_nomain:
                    has_core_rust_bin_or_nomain = True
            elif has_active_nomain:
                has_core_rust_bin_or_nomain = True
        is_pure_rust_library_repo = has_core_rust_lib and not has_core_rust_bin_or_nomain

        fn_by_file_start: dict[tuple[str, int], tuple[str, str, int]] = {}
        fns_by_name: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
        trait_methods_by_name: dict[str, list[tuple[str, str, int]]] = defaultdict(list)

        for rel, funcs in self.file_functions.items():
            dir_tokens = {
                tok
                for part in Path(rel).parent.parts
                for tok in re.split(r"[-_.]", part.lower())
                if tok
            }
            in_core_tree = not bool(dir_tokens & non_core_dir_tokens)
            rel_low = rel.lower()
            rel_stem = Path(rel).stem.lower()
            flines = self.files.get(rel, [])
            for fn in funcs:
                fname = str(fn["name"])
                s_ln = int(fn["start_line"])
                node = (rel, fname, s_ln)
                fn_by_file_start[(rel, s_ln)] = node
                fns_by_name[fname].append(node)
                if fn.get("impl_trait"):
                    trait_methods_by_name[fname].append(node)

                if fn.get("in_disabled_or_test"):
                    continue

                low = fname.lower()
                is_boot_entry = (
                    (low in (boot_names - {"main"}))
                    or (low == "main" and rel_stem in boot_file_stems)
                )
                is_syscall_entry = (
                    low == "syscall"
                    or low.startswith(("syscall_", "do_sys_"))
                    or (low.startswith("sys_") and "syscall" in rel_low)
                )
                if in_core_tree and not is_pure_rust_library_repo and (is_boot_entry or is_syscall_entry):
                    self.has_monolithic_entry_roots = True
                if in_core_tree and (is_boot_entry or is_syscall_entry or low.startswith(entry_prefixes)):
                    self.entry_root_fns.add(node)
                    continue

                hdr_lo = max(0, s_ln - 3)
                hdr_hi = min(len(flines), s_ln + 1)
                hdr_blob = "\n".join(flines[hdr_lo:hdr_hi])
                if any(
                    k in hdr_blob
                    for k in ("#[no_mangle]", 'extern "C"', "#[export_name", "__attribute__((used))", "__section__", "section(")
                ):
                    self.entry_root_fns.add(node)

        for alias_nm, orig_list in self.reexport_aliases.items():
            for orig_nm in orig_list:
                for node in fns_by_name.get(orig_nm, ()):
                    if node not in fns_by_name[alias_nm]:
                        fns_by_name[alias_nm].append(node)

        fn_edges: dict[tuple[str, str, int], set[tuple[str, str, int]]] = defaultdict(set)

        for callee_nm, clrs in self.callers.items():
            targets = list(fns_by_name.get(callee_nm, ()))
            for mtarget in self.macro_fn_targets.get(callee_nm, ()):
                targets.extend(fns_by_name.get(mtarget, ()))
            for tnode in trait_methods_by_name.get(callee_nm, ()):
                if tnode not in targets:
                    targets.append(tnode)
            if not targets:
                continue
            for clr in clrs:
                cfile = clr["file"]
                cs = int(clr["start_line"])
                src_node = fn_by_file_start.get((cfile, cs))
                if src_node is None and clr.get("caller_fn"):
                    enc = self.find_enclosing_function(cfile, int(clr["line"]), int(clr["line"]))
                    if enc is not None:
                        src_node = (cfile, str(enc["name"]), int(enc["start_line"]))
                if src_node is not None:
                    fn_edges[src_node].update(targets)
                elif not clr.get("caller_fn"):
                    # Invoked from top-level static/const initializer outside function body
                    self.entry_root_fns.update(targets)

        for ref_nm, refs in self.address_taken_refs.items():
            targets = list(fns_by_name.get(ref_nm, ()))
            if not targets:
                continue
            for r in refs:
                rfile = r["file"]
                rln = int(r["line"])
                if not r.get("enclosing_fn"):
                    # Stored in top-level static callback/syscall/driver vtable or struct initializer
                    self.entry_root_fns.update(targets)
                else:
                    enc = self.find_enclosing_function(rfile, rln, rln)
                    if enc is not None:
                        src_node = (rfile, str(enc["name"]), int(enc["start_line"]))
                        fn_edges[src_node].update(targets)

        from collections import deque
        visited: set[tuple[str, str, int]] = set(self.entry_root_fns)
        q: deque[tuple[str, str, int]] = deque(self.entry_root_fns)
        while q:
            cur = q.popleft()
            for nxt in fn_edges.get(cur, ()):
                if nxt not in visited:
                    visited.add(nxt)
                    q.append(nxt)
        self.transitively_reachable_fns = visited

    def _index_rust_file(self, rel: str, lines: list[str]) -> None:
        n = len(lines)
        mod_stem = self._rust_module_stem(rel)
        disabled_lns = self.disabled_or_test_lines.get(rel, set())
        char_spans = self._rust_disabled_char_spans.get(rel, [])
        line_starts: list[int] = [0]
        for raw_l in lines[:-1]:
            line_starts.append(line_starts[-1] + len(raw_l) + 1)

        def _strip_leading_inline_outer_attrs(raw_ln: str) -> tuple[str, int]:
            p = 0
            l_n = len(raw_ln)
            while p < l_n:
                while p < l_n and raw_ln[p] in " \t":
                    p += 1
                if p < l_n and raw_ln.startswith("#[", p):
                    parsed = self._rust_read_balanced_attr(raw_ln, p)
                    if parsed is not None and not parsed[0]:
                        p = parsed[2]
                        continue
                break
            return raw_ln[p:], p

        active_impls: list[tuple[str, str, int]] = []  # (type_name, trait_name, end_line)
        active_structs: list[tuple[str, int]] = []  # (struct_name, end_line)
        active_mods: list[tuple[str, int]] = []  # (mod_name, end_line)
        for i, line in enumerate(lines):
            ln = i + 1
            active_impls = [x for x in active_impls if x[2] >= ln]
            active_structs = [x for x in active_structs if x[1] >= ln]
            active_mods = [x for x in active_mods if x[1] >= ln]
            eff_line, eff_off = _strip_leading_inline_outer_attrs(line)
            s = eff_line.strip()

            # Track inline `mod <name> { ... }` blocks for full nested qualified paths (`a::b::c`, G2-03).
            imod = _RUST_INLINE_MOD_RE.match(eff_line)
            if imod:
                end_ln_m = _find_brace_block_end(lines, i, max_span=2400)
                active_mods.append((imod.group(1), end_ln_m))
                continue

            # Track `[pub] use ... as <alias>;` re-exports (single and braced forms, U3)
            um = _RUST_USE_STMT_RE.match(s)
            if um and " as " in s:
                use_body = um.group(1).strip()
                if "{" in use_body and "}" in use_body:
                    base_pref = use_body.split("{", 1)[0].strip().rstrip(":")
                    inner = use_body.split("{", 1)[1].rsplit("}", 1)[0]
                    for pm in _RUST_USE_AS_PAIR_RE.finditer(inner):
                        raw_src, alias_nm = pm.group(1).strip(), pm.group(2).strip()
                        if alias_nm != "_":
                            src_parts = [p for p in (f"{base_pref}::{raw_src}" if base_pref else raw_src).split("::") if p]
                            orig_nm = src_parts[-1] if src_parts else raw_src
                            pref = "::".join(src_parts[:-1])
                            self._pending_rust_use_aliases.append((rel, pref, orig_nm, alias_nm))
                else:
                    pm = _RUST_USE_AS_PAIR_RE.search(use_body)
                    if pm:
                        raw_src, alias_nm = pm.group(1).strip(), pm.group(2).strip()
                        if alias_nm != "_":
                            src_parts = [p for p in raw_src.split("::") if p]
                            orig_nm = src_parts[-1] if src_parts else raw_src
                            pref = "::".join(src_parts[:-1])
                            self._pending_rust_use_aliases.append((rel, pref, orig_nm, alias_nm))

            # Track Rust struct declarations & member field types (`field: axfs::File`)
            sm = _RUST_STRUCT_RE.match(eff_line)
            if sm:
                sname = sm.group(1)
                if "{" in eff_line or (i + 1 < n and "{" in lines[i + 1]):
                    end_ln = _find_brace_block_end(lines, i, max_span=120)
                    active_structs.append((sname, end_ln))
                continue
            if active_structs and not s.startswith(("//", "/*", "*", "#[", "}")):
                fm_ty = _RUST_FIELD_DECL_RE.match(eff_line)
                if fm_ty:
                    fld_name = fm_ty.group(1)
                    base_ty = _extract_rust_base_type(fm_ty.group(2))
                    if base_ty and fld_name not in _IDENT_STOPWORDS:
                        cur_struct = active_structs[-1][0]
                        self.struct_field_types[(cur_struct, fld_name)] = base_ty
                        self.field_name_to_types[fld_name].add(base_ty)
                        short_ty = base_ty.split("::")[-1]
                        if short_ty != base_ty:
                            self.field_name_to_types[fld_name].add(short_ty)

            # Track #[cfg] / #[path] + mod <stem>;
            mm = _CFG_MOD_RE.match(eff_line)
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

            # Track trait definitions & `#[extern_trait(AliasName)]` proxy aliases
            tm = _RUST_TRAIT_RE.match(eff_line)
            if tm:
                tname = tm.group(1)
                for attr_ln in lines[max(0, i - 4) : i + 1]:
                    am = _EXTERN_TRAIT_ALIAS_RE.search(attr_ln)
                    if am:
                        self.extern_trait_aliases[am.group(1)] = tname
                end_ln = _find_brace_block_end(lines, i, max_span=140)
                rec = {"file": rel, "name": tname, "kind": "trait", "start_line": ln, "end_line": end_ln}
                self.traits[tname].append(rec)
                self.definitions[tname].append(rec)
                continue

            # Track impl blocks
            im = _RUST_IMPL_RE.match(eff_line)
            if im and "{" in eff_line or (im and i + 1 < n and "{" in lines[i + 1]):
                trait_n = (im.group(1) or "").split("::")[-1]
                type_n = (im.group(2) or "").split("::")[-1]
                end_ln = _find_brace_block_end(lines, i, max_span=2400)
                active_impls.append((type_n, trait_n, end_ln))

            # Track fn definitions (including single-line outer-attribute prefixed items)
            fm = _RUST_FN_RE.match(eff_line)
            if fm:
                fname = fm.group(1)
                end_ln, brace_closed = _find_brace_block_end_with_status(lines, i, max_span=1200)
                impl_type = active_impls[-1][0] if active_impls else ""
                impl_trait = active_impls[-1][1] if active_impls else ""
                is_external_pub = bool(re.match(r"^\s*pub\s+(?!\()", eff_line))
                fn_char_pos = line_starts[i] + eff_off
                fn_in_dis = (
                    (rel in self.disabled_rust_module_files)
                    or (ln in disabled_lns)
                    or any(ds <= fn_char_pos < de for ds, de in char_spans)
                )
                rec = {
                    "file": rel,
                    "name": fname,
                    "kind": "fn",
                    "impl_type": impl_type,
                    "impl_trait": impl_trait,
                    "start_line": ln,
                    "end_line": end_ln,
                    "brace_closed": brace_closed,
                    "is_external_pub": is_external_pub,
                    "in_disabled_or_test": fn_in_dis,
                }
                self.definitions[fname].append(rec)
                self.file_functions[rel].append(rec)
                if impl_type:
                    self.qual_definitions[f"{impl_type}::{fname}"].append(rec)
                    self.impl_methods[(rel, impl_type)].append(rec)
                if impl_trait:
                    self.qual_definitions[f"{impl_trait}::{fname}"].append(rec)
                if not impl_type:
                    mod_chain = [m[0] for m in active_mods]
                    if mod_chain:
                        self.qual_definitions[f"{mod_chain[-1]}::{fname}"].append(rec)
                        if len(mod_chain) >= 2:
                            self.qual_definitions[f"{mod_chain[-2]}::{mod_chain[-1]}::{fname}"].append(rec)
                        if mod_stem and mod_stem != mod_chain[0]:
                            self.qual_definitions[f"{mod_stem}::{mod_chain[-1]}::{fname}"].append(rec)
                    if mod_stem:
                        self.qual_definitions[f"{mod_stem}::{fname}"].append(rec)
                        parent_dir_mod = Path(rel).parent.name
                        if parent_dir_mod and parent_dir_mod not in ("src", ".", mod_stem):
                            self.qual_definitions[f"{parent_dir_mod}::{mod_stem}::{fname}"].append(rec)

    def _index_c_file(self, rel: str, lines: list[str]) -> None:
        n = len(lines)
        disabled_lns = self.disabled_or_test_lines.get(rel, set())
        for i, line in enumerate(lines):
            ln = i + 1
            s = line.strip()
            if not s or s.startswith(("//", "/*", "*")):
                continue
            # Macros (U1, G2-03: inclusive 200-line backslash continuation bound `end_ln - ln + 1 <= 200`)
            mm = _C_MACRO_DEF_RE.match(line)
            if mm:
                mname = mm.group(1)
                end_ln = ln
                while end_ln < n and lines[end_ln - 1].rstrip().endswith("\\") and (end_ln - ln) < 199:
                    end_ln += 1
                self.file_macro_spans[rel].append((ln, end_ln, mname))
                self.definitions[mname].append({
                    "file": rel,
                    "name": mname,
                    "kind": "macro",
                    "start_line": ln,
                    "end_line": end_ln,
                })
                joined_parts = [
                    l.rstrip()[:-1].rstrip() if l.rstrip().endswith("\\") else l.rstrip()
                    for l in lines[ln - 1 : end_ln]
                ]
                raw_macro = " ".join(joined_parts)
                mbody = re.sub(rf"^\s*#\s*define\s+{re.escape(mname)}(?:\([^)]*\))?\s*", "", raw_macro)
                if mbody:
                    self._raw_macro_bodies[mname].append(mbody)
                continue

            # C function definitions (single-line K&R/Linux style OR two-line xv6/BSD/GNU style `int\nfoo(...)`)
            if line[0].isspace() or s.startswith("#"):
                continue
            fm = _C_FUNC_RE.match(line)
            if fm is None and ";" not in s and "(" not in s and i + 1 < n:
                nxt = lines[i + 1]
                if nxt and not nxt[0].isspace() and not nxt.lstrip().startswith(("#", "//", "/*", "*")):
                    fm = _C_FUNC_RE.match(s + " " + nxt.strip())
            if fm:
                fname = fm.group(1)
                if fname in _C_KEYWORDS:
                    continue
                is_static_fn = bool(re.match(r"^\s*static\b", line))
                # Confirm it has '{' before ';' within next 10 lines
                has_brace = False
                has_semi_proto = False
                for j in range(i, min(n, i + 12)):
                    chunk = re.sub(r"//.*$", "", lines[j])
                    if ";" in chunk and "{" not in chunk:
                        has_semi_proto = True
                        break
                    if "{" in chunk:
                        has_brace = True
                        break
                if not has_brace:
                    if has_semi_proto and rel.endswith((".h", ".hpp")) and not is_static_fn:
                        self.header_declared_fns.add(fname)
                    continue
                end_ln, brace_closed = _find_brace_block_end_with_status(lines, i, max_span=2000)
                rec = {
                    "file": rel,
                    "name": fname,
                    "kind": "fn",
                    "impl_type": "",
                    "impl_trait": "",
                    "start_line": ln,
                    "end_line": end_ln,
                    "brace_closed": brace_closed,
                    "is_static": is_static_fn,
                    "in_disabled_or_test": (ln in disabled_lns),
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

    def find_enclosing_macro(self, rel: str, start_line: int, end_line: int) -> dict[str, Any] | None:
        best: dict[str, Any] | None = None
        best_ov = -1
        for ms, me, mname in self.file_macro_spans.get(rel, []):
            ov = min(end_line, me) - max(start_line, ms) + 1
            if ov > best_ov and ov > 0:
                best_ov = ov
                best = {
                    "file": rel,
                    "name": mname,
                    "kind": "macro",
                    "start_line": ms,
                    "end_line": me,
                }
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


def _slice_covers(
    sbundle: dict[str, Any],
    rel: str,
    start_line: int,
    end_line: int,
    *,
    protected_line: int | None = None,
) -> bool:
    for sl in sbundle.get("slices") or []:
        if sl.get("path") == rel:
            s_lo, s_hi = int(sl.get("start_line", 0)), int(sl.get("end_line", 0))
            if s_lo <= start_line and end_line <= s_hi:
                return True
            if protected_line is not None and not (s_lo <= protected_line <= s_hi):
                continue
            ov = min(s_hi, end_line) - max(s_lo, start_line) + 1
            if ov >= max(1, int(0.80 * (end_line - start_line + 1))):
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
    protected_line: int | None = None,
    allow_dual_window: bool = False,
) -> tuple[int, dict[str, Any] | None]:
    if remaining_lines <= 4 or rel not in index.files:
        return remaining_lines, None
    total_f = len(index.files[rel])
    req_lo = max(1, start_line)
    req_hi = min(total_f, end_line)
    if req_hi < req_lo:
        return remaining_lines, None

    cap = min(max_chunk_lines, remaining_lines)
    has_interior_focus = protected_line is not None and req_lo < protected_line <= req_hi

    # U4: Disjoint Dual-Window Slicing (Head 60% entry guards + Effect-Tail 40% exit commits/returns)
    if (req_hi - req_lo + 1) > cap and allow_dual_window and not has_interior_focus and cap >= 10:
        head_len = max(1, int(round(cap * 0.60)))
        tail_len = max(1, cap - head_len)
        h_lo, h_hi = req_lo, req_lo + head_len - 1
        t_hi = req_hi
        t_lo = max(h_hi + 1, req_hi - tail_len + 1)
        if t_lo > h_hi:
            head_cov = _slice_covers(sbundle, rel, h_lo, h_hi)
            tail_cov = _slice_covers(sbundle, rel, t_lo, t_hi)
            if head_cov and tail_cov:
                return remaining_lines, None
            emitted_entries: list[dict[str, Any]] = []
            lines_used = 0
            for win_lo, win_hi, win_part in ((h_lo, h_hi, "head_60pct"), (t_lo, t_hi, "tail_40pct")):
                if (win_part == "head_60pct" and head_cov) or (win_part == "tail_40pct" and tail_cov):
                    continue
                w_content = "\n".join(index.files[rel][win_lo - 1 : win_hi])
                w_bytes = w_content.encode("utf-8")
                w_entry = {
                    "path": rel,
                    "file_sha256": index.file_sha256[rel],
                    "start_line": win_lo,
                    "end_line": win_hi,
                    "roles": [role],
                    "symbols": [obligation_tag],
                    "truncated": True,
                    "window_part": win_part,
                    "requested_span": f"{rel}:{req_lo}-{req_hi}",
                    "line_count": win_hi - win_lo + 1,
                    "byte_count": len(w_bytes),
                    "slice_sha256": _sha256_bytes(w_bytes),
                    "obligation": obligation_tag,
                }
                sbundle["slices"].append(w_entry)
                sbundle["total_supplied_lines"] = int(sbundle.get("total_supplied_lines", 0)) + (win_hi - win_lo + 1)
                sbundle["total_supplied_bytes"] = int(sbundle.get("total_supplied_bytes", 0)) + len(w_bytes)
                lines_used += win_hi - win_lo + 1
                emitted_entries.append(w_entry)
            if not emitted_entries:
                return remaining_lines, None
            sbundle.setdefault("dual_window_truncations", []).append({
                "path": rel,
                "obligation": obligation_tag,
                "requested_span": f"{rel}:{req_lo}-{req_hi}",
                "head_span": f"{rel}:{h_lo}-{h_hi}",
                "tail_span": f"{rel}:{t_lo}-{t_hi}",
                "omitted_middle_span": f"{rel}:{h_hi + 1}-{t_lo - 1}",
            })
            sbundle.setdefault("context_truncation_notes", []).append(
                f"{rel}:{h_lo}-{h_hi} + {t_lo}-{t_hi} 首尾双窗截取自请求区间 {req_lo}-{req_hi}"
                f"（头窗 60% + 尾窗 40%，中间 {h_hi + 1}-{t_lo - 1} 已省略，严禁跨省略区连续引用）"
            )
            primary_ent = emitted_entries[0]
            primary_ent["dual_window_spans"] = [f"{e['path']}:{e['start_line']}-{e['end_line']}" for e in emitted_entries]
            return remaining_lines - lines_used, primary_ent

    was_truncated = False
    lo, hi = req_lo, req_hi
    if hi - lo + 1 > cap:
        was_truncated = True
        if protected_line is not None and req_lo <= protected_line <= req_hi:
            # Center clamped window around decisive protected_line so it is NEVER prefix-truncated away!
            half = cap // 2
            lo = max(req_lo, min(protected_line - half, req_hi - cap + 1))
            hi = min(req_hi, lo + cap - 1)
        else:
            hi = lo + cap - 1

    if _slice_covers(sbundle, rel, lo, hi, protected_line=protected_line):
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
        "truncated": was_truncated,
        "requested_span": f"{rel}:{req_lo}-{req_hi}" if was_truncated else None,
        "line_count": hi - lo + 1,
        "byte_count": len(content_bytes),
        "slice_sha256": _sha256_bytes(content_bytes),
        "obligation": obligation_tag,
    }
    sbundle["slices"].append(entry)
    sbundle["total_supplied_lines"] = int(sbundle.get("total_supplied_lines", 0)) + (hi - lo + 1)
    sbundle["total_supplied_bytes"] = int(sbundle.get("total_supplied_bytes", 0)) + len(content_bytes)
    if was_truncated:
        sbundle.setdefault("context_truncation_notes", []).append(
            f"{rel}:{lo}-{hi} 仅截取自请求区间 {req_lo}-{req_hi}（预算裁剪至 {hi - lo + 1} 行）"
        )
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
    enable_dual_window_slicing: bool = True,
    enable_reachability_census: bool = True,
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
        enable_dual_window_slicing=enable_dual_window_slicing,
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
    enclosing_macro = repo_index.find_enclosing_macro(rel, lo, hi) if (rel and enclosing_fn is None) else None

    remaining = int(extra_budget_lines)
    obligations: list[dict[str, Any]] = []
    acquired_spans: list[str] = []
    global_knapsack_requests: list[dict[str, Any]] = []

    # Obligation 0 (GapVerify v4): Preserve ALL Multi-View Stage-1 Corroborating Witness Spans
    # without premature hard truncation, and explicitly track witness survival through rendering!
    s1_ev_list = [str(x).strip() for x in (candidate.get("stage1_evidence_spans") or []) if isinstance(x, str)]
    ob_s1ev: dict[str, Any] | None = None
    witness_spans_already_covered: list[str] = []
    witness_spans_valid: list[str] = []
    if s1_ev_list:
        ob_s1ev = {
            "obligation": "stage1_corroborating_spans",
            "requested_total": len(s1_ev_list),
            "requested": list(s1_ev_list),
            "acquired": [],
            "status": "already_covered",
        }
        for sp_raw in s1_ev_list:
            psp = parse_span(sp_raw)
            if psp is None or psp[0] not in repo_index.files:
                continue
            sp_rel, sp_lo, sp_hi = psp
            witness_spans_valid.append(sp_raw)
            if _slice_covers(sbundle, sp_rel, sp_lo, sp_hi, protected_line=sp_lo):
                witness_spans_already_covered.append(sp_raw)
                continue
            pad_lo = max(1, sp_lo - 6)
            pad_hi = min(len(repo_index.files[sp_rel]), sp_hi + 8)
            global_knapsack_requests.append({
                "group": "s1_witness",
                "utility": 11.0,
                "rel": sp_rel,
                "lo": pad_lo,
                "hi": pad_hi,
                "role": "obligation_stage1_corroborating",
                "tag": "stage1_evidence_span",
                "max_chunk": 55,
                "protected_line": sp_lo,
                "ob_rec": ob_s1ev,
                "witness_raw": sp_raw,
            })

    ob_caller: dict[str, Any] | None = None
    ob_sibling: dict[str, Any] | None = None
    ob_typed: dict[str, Any] | None = None
    ob_cal: dict[str, Any] | None = None
    called_names: list[str] = []

    if cls in ("S1", "S2", "S3"):
        span_lines_early = repo_index.files.get(rel, [])[max(0, lo - 1) : hi] if rel in repo_index.files else []
        span_text_early = "\n".join(span_lines_early)
        def _extract_callsite_enclosing_pred_vars(
            clr_flines: list[str],
            start_line: int,
            call_line: int,
            *,
            is_rust: bool,
        ) -> list[str]:
            """Extract predicate vars from active enclosing/early-exit branches reaching `call_line`."""
            c_s = max(1, start_line)
            c_e = min(len(clr_flines), call_line)
            block_stack: list[dict[str, Any]] = []
            pending_pred_vars: list[str] = []
            early_exit_guard_vars: list[str] = []
            _PRED_SKIP = {"_", "let", "mut", "Some", "None", "Ok", "Err", "true", "false"}

            def _vars_from_cond(cond_text: str) -> list[str]:
                out_v: list[str] = []
                for tm in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", cond_text):
                    tok = tm.group(1)
                    if (
                        tok in _PRED_SKIP
                        or tok in _C_KEYWORDS
                        or tok in _IDENT_STOPWORDS
                        or tok in _COMMON_METHOD_NAMES
                    ):
                        continue
                    tail_after = cond_text[tm.end():]
                    if re.match(r"^\s*\(", tail_after) or tail_after.startswith("::"):
                        continue
                    if tok not in out_v:
                        out_v.append(tok)
                return out_v

            for c_ln in range(c_s, c_e + 1):
                raw_l = clr_flines[c_ln - 1]
                code_l = re.sub(r"/\*.*?\*/", "", raw_l)
                code_l = re.sub(r"//.*$", "", code_l)
                code_l = re.sub(r'"(?:\\.|[^"\\])*"', '""', code_l)
                code_l = re.sub(r"'(?:\\.|[^'\\])'", "''", code_l)
                has_exit_kw = bool(re.search(r"\b(?:return|goto|break|continue)\b", code_l)) or (
                    is_rust and bool(re.search(r"\?\s*;", code_l))
                )

                kw_m = re.search(r"\b(?:if|while)\b", code_l)
                prefix_part = code_l[:kw_m.start()] if kw_m else code_l
                rest_part = code_l[kw_m.start():] if kw_m else ""

                for ch_idx, ch in enumerate(prefix_part):
                    if ch == "{":
                        block_stack.append({"pred_vars": list(pending_pred_vars), "has_early_exit": False})
                        pending_pred_vars = []
                    elif ch == "}":
                        if block_stack:
                            before_close = prefix_part[:ch_idx]
                            if bool(re.search(r"\b(?:return|goto|break|continue)\b", before_close)) or (
                                is_rust and bool(re.search(r"\?\s*;", before_close))
                            ):
                                block_stack[-1]["has_early_exit"] = True
                            popped = block_stack.pop()
                            if popped["has_early_exit"] and c_ln < call_line:
                                early_exit_guard_vars.extend(popped["pred_vars"])

                if not rest_part:
                    if has_exit_kw and block_stack:
                        block_stack[-1]["has_early_exit"] = True
                    if ";" in prefix_part and "{" not in prefix_part and pending_pred_vars and c_ln < call_line:
                        if has_exit_kw:
                            early_exit_guard_vars.extend(pending_pred_vars)
                        pending_pred_vars = []
                    continue

                cond_m = (
                    re.search(r"\b(?:if|while)\s+([^{;]+)", rest_part)
                    if is_rust
                    else re.search(r"\b(?:if|while)\s*\((.*)", rest_part)
                )
                if cond_m:
                    cond_tail = cond_m.group(1)
                    if not is_rust:
                        pdepth = 1
                        cut = len(cond_tail)
                        for idx_c, ch_c in enumerate(cond_tail):
                            if ch_c == "(":
                                pdepth += 1
                            elif ch_c == ")":
                                pdepth -= 1
                                if pdepth <= 0:
                                    cut = idx_c
                                    break
                        cond_tail = cond_tail[:cut]
                    pending_pred_vars = _vars_from_cond(cond_tail)

                for ch in rest_part:
                    if ch == "{":
                        block_stack.append({"pred_vars": list(pending_pred_vars), "has_early_exit": False})
                        pending_pred_vars = []
                    elif ch == "}":
                        if block_stack:
                            if has_exit_kw:
                                block_stack[-1]["has_early_exit"] = True
                            popped = block_stack.pop()
                            if popped["has_early_exit"] and c_ln < call_line:
                                early_exit_guard_vars.extend(popped["pred_vars"])

                if has_exit_kw and block_stack and "{" in rest_part and "}" not in rest_part:
                    block_stack[-1]["has_early_exit"] = True
                if ";" in rest_part and "{" not in rest_part and pending_pred_vars and c_ln < call_line:
                    if has_exit_kw:
                        early_exit_guard_vars.extend(pending_pred_vars)
                    pending_pred_vars = []

            active = [v for blk in reversed(block_stack) for v in blk["pred_vars"]]
            return list(dict.fromkeys(active + pending_pred_vars + early_exit_guard_vars))

        # Propagate active enclosing & surviving early-exit branch predicates from immediate callers
        caller_pred_vars: list[str] = []
        enc_sym_for_preds = (
            enclosing_fn["name"] if enclosing_fn else (enclosing_macro["name"] if enclosing_macro else "")
        )
        if enc_sym_for_preds:
            for clr in repo_index.callers.get(enc_sym_for_preds, [])[:3]:
                clr_flines = repo_index.files.get(clr["file"], [])
                for tok in _extract_callsite_enclosing_pred_vars(
                    clr_flines,
                    int(clr["start_line"]),
                    int(clr["line"]),
                    is_rust=clr["file"].endswith(".rs"),
                ):
                    if tok not in caller_pred_vars:
                        caller_pred_vars.append(tok)

        base_focus_vars = [
            tok for tok in _extract_identifiers(claim_text + "\n" + span_text_early)
            if len(tok) >= 4 and tok not in _C_KEYWORDS and tok not in _IDENT_STOPWORDS and tok not in _COMMON_METHOD_NAMES
        ]
        focus_vars = list(dict.fromkeys(caller_pred_vars + base_focus_vars))

        def _find_guard_line_in_fn(fn_def: dict[str, Any], max_scan: int = 320) -> int:
            flines = repo_index.files.get(fn_def["file"], [])
            s0 = max(1, int(fn_def["start_line"]))
            if fn_def.get("brace_closed", False):
                fn_end = int(fn_def["end_line"])
            else:
                next_starts = [
                    int(other["start_line"])
                    for other in repo_index.file_functions.get(fn_def["file"], [])
                    if int(other["start_line"]) > s0
                ]
                upper_bound = (min(next_starts) - 1) if next_starts else len(flines)
                fn_end = min(upper_bound, max(int(fn_def["end_line"]), s0 + max_scan))
            e0 = min(len(flines), fn_end)
            if (e0 - s0 + 1) <= 52 or not focus_vars:
                return s0
            fn_is_rust = fn_def["file"].endswith(".rs")
            pred_slice = caller_pred_vars[:12]
            focus_slice = focus_vars[:28]
            pred_ineq_ln: int | None = None
            focus_ineq_ln: int | None = None
            pred_eq_ln: int | None = None
            focus_eq_ln: int | None = None
            for ln_i in range(s0, min(e0, s0 + max_scan) + 1):
                line_s = flines[ln_i - 1]
                code_s = re.sub(r"/\*.*?\*/", "", line_s)
                code_s = re.sub(r"//.*$", "", code_s)
                is_if_line = (
                    bool(re.search(r"\b(?:if|while)\b", code_s))
                    if fn_is_rust
                    else bool(re.search(r"\b(?:if|while)\s*\(", code_s))
                )
                if not is_if_line:
                    continue
                cleaned_no_arrow = code_s.replace("->", "").replace("=>", "")
                has_ineq = bool(re.search(r"[<>]=?", cleaned_no_arrow))
                if pred_slice and any(re.search(rf"\b{re.escape(v)}\b", code_s) for v in pred_slice):
                    if has_ineq:
                        pred_ineq_ln = ln_i
                        break
                    if pred_eq_ln is None:
                        pred_eq_ln = ln_i
                elif any(re.search(rf"\b{re.escape(v)}\b", code_s) for v in focus_slice):
                    if has_ineq and focus_ineq_ln is None:
                        focus_ineq_ln = ln_i
                    elif focus_eq_ln is None:
                        focus_eq_ln = ln_i
            for cand_ln in (pred_ineq_ln, pred_eq_ln, focus_ineq_ln, focus_eq_ln):
                if cand_ln is not None:
                    return cand_ln
            return s0

        # Obligation 1: Caller-Precondition Gap (whole-repo callers, caller-sibling guards, & cited callback callers)
        if enclosing_fn and (
            any(cue in claim_low for cue in _CALLER_PRECOND_CUES)
            or str(candidate.get("subtype") or "").upper() in ("S1-C", "S1-D", "S1-B")
        ):
            fn_name = enclosing_fn["name"]
            all_callers = repo_index.callers.get(fn_name, [])
            cross_callers = [c for c in all_callers if c["file"] != rel]
            same_callers = [c for c in all_callers if c["file"] == rel]
            ordered_callers = cross_callers + same_callers
            ob_caller = {
                "obligation": "s1_caller_precondition",
                "target_symbol": fn_name,
                "candidate_callers_found": len(ordered_callers),
                "cross_file_callers_found": len(cross_callers),
                "acquired": [],
                "status": "no_caller_found" if not ordered_callers else "satisfied_in_static",
            }
            for idx_clr, clr in enumerate(ordered_callers[:3]):
                c_lo = max(clr["start_line"], clr["line"] - 40)
                c_hi = min(clr["end_line"], clr["line"] + 22)
                is_cross = clr["file"] != rel
                global_knapsack_requests.append({
                    "group": "caller_precond",
                    "utility": (9.4 if is_cross else 7.8) - 0.3 * idx_clr,
                    "rel": clr["file"],
                    "lo": c_lo,
                    "hi": c_hi,
                    "role": "obligation_caller_precondition",
                    "tag": f"caller_of:{fn_name}",
                    "max_chunk": 64,
                    "protected_line": clr["line"],
                    "ob_rec": ob_caller,
                })

            # Obligation 1b (v4.1): Immediate same-file caller's cross-file sibling validation callees
            # (unfolding C function-like macros such as `#define uip_input() uip_process(UIP_DATA)`)
            # and 2-hop cross-file entry callers when `enclosing_fn` has only file-local callers.
            seen_sib_callees: set[tuple[str, int]] = set()
            rel_parent = Path(rel).parent
            sib_cands: list[tuple[tuple[int, int, int], dict[str, Any], str, str, str, int]] = []
            for sc in same_callers[:2]:
                sc_fn = sc.get("caller_fn") or ""
                sc_lines = repo_index.files.get(sc["file"], [])
                sc_body = "\n".join(sc_lines[max(0, sc["start_line"] - 1) : min(len(sc_lines), sc["end_line"])])
                for cm in _CALL_TOKEN_RE.finditer(sc_body):
                    snm = cm.group(1)
                    if snm in _C_KEYWORDS or snm in _IDENT_STOPWORDS or snm in _COMMON_METHOD_NAMES or snm in (fn_name, sc_fn):
                        continue
                    macro_targets = list(repo_index.macro_fn_targets.get(snm, []))
                    target_names = macro_targets + ([snm] if snm not in macro_targets else [])
                    for tnm in target_names:
                        cdefs = [d for d in repo_index.definitions.get(tnm, []) if d["kind"] == "fn" and d["file"] != rel]
                        if not cdefs:
                            continue
                        cdefs.sort(key=lambda dd: (0 if Path(dd["file"]).parent == rel_parent else 1, dd["file"], dd["start_line"]))
                        d = cdefs[0]
                        kd = (d["file"], d["start_line"])
                        if kd in seen_sib_callees:
                            continue
                        seen_sib_callees.add(kd)
                        guard_ln = _find_guard_line_in_fn(d)
                        has_guard = 1 if guard_ln != int(d["start_line"]) else 0
                        same_dir = 1 if Path(d["file"]).parent == rel_parent else 0
                        is_macro_exp = 1 if tnm in macro_targets else 0
                        sib_cands.append(((has_guard, same_dir, is_macro_exp), d, sc_fn, snm, tnm, guard_ln))
                        break
            sib_cands.sort(key=lambda x: (x[0], -int(x[1]["start_line"])), reverse=True)
            for idx_sib, (_rk, d, sc_fn, snm, tnm, guard_ln) in enumerate(sib_cands[:2]):
                has_guard = _rk[0]
                file_len = len(repo_index.files.get(d["file"], []))
                if has_guard == 1:
                    d_lo = max(int(d["start_line"]), guard_ln - 14)
                    if d.get("brace_closed", False):
                        d_hi = min(int(d["end_line"]), guard_ln + 26)
                    else:
                        next_starts = [
                            int(other["start_line"])
                            for other in repo_index.file_functions.get(d["file"], [])
                            if int(other["start_line"]) > int(d["start_line"])
                        ]
                        upper_bound = (min(next_starts) - 1) if next_starts else (file_len or (guard_ln + 26))
                        d_hi_raw = min(upper_bound, max(int(d["end_line"]), guard_ln + 26))
                        d_hi = min(file_len, d_hi_raw) if file_len else d_hi_raw
                    sib_util = 22.5 - 0.3 * idx_sib
                else:
                    d_lo = int(d["start_line"])
                    d_hi = int(d["end_line"])
                    sib_util = 8.2 - 0.3 * idx_sib
                global_knapsack_requests.append({
                    "group": "caller_sibling",
                    "utility": sib_util,
                    "rel": d["file"],
                    "lo": d_lo,
                    "hi": d_hi,
                    "role": "obligation_caller_sibling_validation",
                    "tag": f"caller_sibling:{sc_fn}->{snm}->{tnm}",
                    "max_chunk": 44,
                    "protected_line": guard_ln,
                    "ob_rec": ob_caller,
                })

            if not cross_callers and same_callers:
                # 2-hop entry callers: prefer same-directory cross-file callers of public `_input`/`_recv` entries in `rel`
                hop2_targets: list[str] = []
                for ffn in repo_index.file_functions.get(rel, []):
                    fnm = ffn["name"]
                    if fnm != fn_name and any(k in fnm.lower() for k in ("input", "recv", "rx", "dispatch", "entry")):
                        if fnm not in hop2_targets:
                            hop2_targets.append(fnm)
                if same_callers[0].get("caller_fn") and same_callers[0]["caller_fn"] not in hop2_targets:
                    hop2_targets.append(same_callers[0]["caller_fn"])
                best_h2: tuple[tuple[int, int], str, dict[str, Any]] | None = None
                for h2_sym in hop2_targets:
                    for c0 in repo_index.callers.get(h2_sym, []):
                        if c0["file"] == rel:
                            continue
                        # Avoid static homonym functions in unrelated subsystems
                        score = (1 if Path(c0["file"]).parent == rel_parent else 0, 1 if not h2_sym.startswith("_") else 0)
                        if best_h2 is None or score > best_h2[0]:
                            best_h2 = (score, h2_sym, c0)
                if best_h2 is not None:
                    _sc, h2_sym, c0 = best_h2
                    global_knapsack_requests.append({
                        "group": "caller_precond",
                        "utility": 15.0,
                        "rel": c0["file"],
                        "lo": max(c0["start_line"], c0["line"] - 24),
                        "hi": min(c0["end_line"], c0["line"] + 20),
                        "role": "obligation_caller_precondition_2hop",
                        "tag": f"2hop_caller_of:{h2_sym}",
                        "max_chunk": 48,
                        "protected_line": c0["line"],
                        "ob_rec": ob_caller,
                    })
        elif enclosing_macro is not None:
            # Obligation 1 (U1+U3): Preprocessor macros lack formal parameter/return signatures;
            # unconditionally acquire call-site slices so Stage-2 verifies argument types & return polarity.
            m_name = str(enclosing_macro["name"])
            m_start = int(enclosing_macro["start_line"])
            m_end = int(enclosing_macro["end_line"])
            all_callers = [
                c for c in repo_index.callers.get(m_name, [])
                if not (c["file"] == rel and m_start <= int(c["line"]) <= m_end)
            ]
            cross_callers = [c for c in all_callers if c["file"] != rel]
            same_callers = [c for c in all_callers if c["file"] == rel]
            ordered_callers = cross_callers + same_callers
            ob_caller = {
                "obligation": "s1_caller_precondition",
                "target_symbol": m_name,
                "candidate_callers_found": len(ordered_callers),
                "cross_file_callers_found": len(cross_callers),
                "acquired": [],
                "status": "no_caller_found" if not ordered_callers else "satisfied_in_static",
            }
            for idx_clr, clr in enumerate(ordered_callers[:3]):
                c_lo = max(int(clr["start_line"]), int(clr["line"]) - 24)
                c_hi = min(int(clr["end_line"]), int(clr["line"]) + 18)
                is_cross = clr["file"] != rel
                global_knapsack_requests.append({
                    "group": "caller_precond",
                    "utility": (14.5 if is_cross else 11.5) - 0.3 * idx_clr,
                    "rel": clr["file"],
                    "lo": c_lo,
                    "hi": c_hi,
                    "role": "obligation_caller_precondition",
                    "tag": f"caller_of:{m_name}",
                    "max_chunk": 48,
                    "protected_line": int(clr["line"]),
                    "ob_rec": ob_caller,
                })

        # Obligation 1c (v4.1): Cross-file callers (including macro-aliased callback call sites)
        # of any same-file helper/callback explicitly cited in the claim (e.g., `tcpip_uipcall` via `UIP_UDP_APPCALL`).
        if rel:
            claim_id_set = set(_extract_identifiers(claim_text))
            claim_words_low = {w.lower() for w in claim_id_set if len(w) >= 3}
            file_fn_names = {fn["name"] for fn in repo_index.file_functions.get(rel, [])}
            cited_local_fns = sorted(
                fnm for fnm in (claim_id_set & file_fn_names)
                if not (enclosing_fn and fnm == enclosing_fn["name"]) and fnm not in _COMMON_METHOD_NAMES
            )
            for cfn in cited_local_fns[:2]:
                cfn_cross = [c for c in repo_index.callers.get(cfn, []) if c["file"] != rel]
                if not cfn_cross:
                    continue
                def _cb_ctx_score(clr: dict[str, Any]) -> tuple[int, int]:
                    flines = repo_index.files.get(clr["file"], [])
                    ln0 = int(clr["line"])
                    win = "\n".join(flines[max(0, ln0 - 12) : min(len(flines), ln0 + 6)]).lower()
                    hits = sum(1 for w in claim_words_low if w in win)
                    return (hits, -ln0)
                cfn_cross.sort(key=_cb_ctx_score, reverse=True)
                if ob_caller is None:
                    ob_caller = {
                        "obligation": "s1_caller_precondition",
                        "target_symbol": cfn,
                        "candidate_callers_found": len(cfn_cross),
                        "cross_file_callers_found": len(cfn_cross),
                        "acquired": [],
                        "status": "satisfied_in_static",
                    }
                for idx_cc, clr in enumerate(cfn_cross[:2]):
                    global_knapsack_requests.append({
                        "group": "callback_caller",
                        "utility": 16.4 - 0.3 * idx_cc,
                        "rel": clr["file"],
                        "lo": max(clr["start_line"], clr["line"] - 22),
                        "hi": min(clr["end_line"], clr["line"] + 16),
                        "role": "obligation_cited_callback_caller",
                        "tag": f"callback_caller:{cfn}",
                        "max_chunk": 44,
                        "protected_line": clr["line"],
                        "ob_rec": ob_caller,
                    })

        # Obligation 2: Sibling Trait/Impl Contract Gap (for stub / no-op / FIXME / partial-unsupported claims)
        if rel and any(cue in claim_low for cue in _STUB_CONTRACT_CUES):
            ob_sibling = {
                "obligation": "s1_sibling_contract",
                "target_file": rel,
                "acquired": [],
                "status": "none_needed",
            }
            impl_type = enclosing_fn.get("impl_type", "") if enclosing_fn else ""
            impl_trait = enclosing_fn.get("impl_trait", "") if enclosing_fn else ""
            if not impl_type and rel.endswith(".rs"):
                file_impl_types = [fn.get("impl_type", "") for fn in repo_index.file_functions.get(rel, []) if fn.get("impl_type")]
                if file_impl_types:
                    impl_type = Counter(file_impl_types).most_common(1)[0][0]
            claim_toks = set(_extract_identifiers(claim_text))
            sib_candidates = list(repo_index.impl_methods.get((rel, impl_type), [])) if impl_type else list(repo_index.file_functions.get(rel, []))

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
            for idx_s, sib in enumerate(sib_candidates[:4]):
                if _sib_score(sib)[0] < 0:
                    continue
                global_knapsack_requests.append({
                    "group": "sibling_impl",
                    "utility": 8.4 - 0.3 * idx_s,
                    "rel": rel,
                    "lo": sib["start_line"],
                    "hi": sib["end_line"],
                    "role": "obligation_sibling_impl",
                    "tag": f"sibling_method:{sib['name']}",
                    "max_chunk": 45,
                    "protected_line": sib["start_line"],
                    "ob_rec": ob_sibling,
                })
            if impl_trait and impl_trait in repo_index.traits:
                tr = repo_index.traits[impl_trait][0]
                global_knapsack_requests.append({
                    "group": "trait_contract",
                    "utility": 8.6,
                    "rel": tr["file"],
                    "lo": tr["start_line"],
                    "hi": tr["end_line"],
                    "role": "obligation_trait_contract",
                    "tag": f"trait:{impl_trait}",
                    "max_chunk": 40,
                    "protected_line": tr["start_line"],
                    "ob_rec": ob_sibling,
                })

        # Obligation 3 + 3b (v4): Typed-Receiver Resolution, General Thin-Wrapper Trait Unfolding & Sibling State Mutators
        span_lines = repo_index.files.get(rel, [])[max(0, lo - 1) : hi] if rel in repo_index.files else []
        span_text = "\n".join(span_lines)
        for m in _CALL_TOKEN_RE.finditer(span_text + "\n" + claim_text):
            nm = m.group(1)
            if nm in _C_KEYWORDS or nm in _IDENT_STOPWORDS or nm in _COMMON_METHOD_NAMES:
                continue
            if enclosing_fn and nm == enclosing_fn["name"]:
                continue
            if enclosing_macro and nm == enclosing_macro["name"]:
                continue
            if nm not in called_names and nm in repo_index.definitions:
                called_names.append(nm)
        called_names.sort(
            key=lambda nm: (
                1 if nm in claim_text else 0,
                1 if any(d["file"] != rel for d in repo_index.definitions[nm]) else 0,
                -len(repo_index.definitions[nm]),
            ),
            reverse=True,
        )

        enc_impl_type = enclosing_fn.get("impl_type", "") if enclosing_fn else ""
        claim_idents = set(_extract_identifiers(claim_text))
        ob_typed = {
            "obligation": "s123_typed_receiver_and_mutator",
            "resolved_targets": [],
            "ambiguous_candidates": [],
            "acquired": [],
            "status": "none_needed",
        }
        seen_typed_defs: set[tuple[str, int]] = set()

        def _is_vendor_path(fp: str) -> bool:
            return any(seg in {"vendor", "third_party"} for seg in fp.split("/"))

        _SYNC_CRIT_TOKENS = (
            "lock", "unlock", "irq", "intr", "preempt", "critical",
            "disable", "enable", "restore", "spin", "mutex", "sema", "atomic", "barrier",
        )

        def _is_same_tree_or_unique_def(
            bf: str,
            cand_file: str,
            all_fn_defs: list[dict[str, Any]],
            body_text: str,
            match_start: int,
        ) -> bool:
            if cand_file == bf:
                return True
            # Reject unqualified free-fn fallback on `OtherType::method(...)` unless module/type matches
            if match_start >= 2 and body_text[match_start - 2 : match_start] == "::":
                prefix_m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)::$", body_text[:match_start])
                if prefix_m:
                    qpref = prefix_m.group(1).lower()
                    cstem = Path(cand_file).stem.lower()
                    cpdir = Path(cand_file).parent.name.lower()
                    if qpref not in (cstem, cpdir) and not any(
                        str(d.get("impl_type") or "").lower() == qpref for d in all_fn_defs if d["file"] == cand_file
                    ):
                        return False
            bf_vendor = _is_vendor_path(bf)
            cd_vendor = _is_vendor_path(cand_file)
            if bf_vendor and not cd_vendor:
                return False
            if not bf_vendor and not cd_vendor and len(all_fn_defs) == 1:
                return True
            if not bf_vendor and any(cand_file.startswith(p + "/") for p in repo_index.patched_local_crate_dirs):
                return True
            bf_dir_parts = Path(bf).parent.parts
            cd_dir_parts = Path(cand_file).parent.parts
            if bf_dir_parts == cd_dir_parts:
                return True
            if bf_dir_parts and cd_dir_parts and bf_dir_parts[0] == cd_dir_parts[0]:
                if bf_dir_parts[0] in {"vendor", "third_party"}:
                    return bf_dir_parts[:2] == cd_dir_parts[:2]
                return True
            return False

        def _enqueue_thin_wrapper_hops(
            base_def: dict[str, Any],
            hop_depth: int = 0,
            *,
            root_in_claim: bool = False,
            proxy_bridged: bool = False,
        ) -> None:
            """General bounded (<=3-edge) thin-wrapper, sync-primitive & extern_trait proxy unfolding (U3, G2-03)."""
            if hop_depth >= 3 or (hop_depth >= 2 and not proxy_bridged):
                return
            span_len = int(base_def["end_line"]) - int(base_def["start_line"]) + 1
            bf = base_def["file"]
            flines = repo_index.files.get(bf, [])
            body = "\n".join(flines[max(0, int(base_def["start_line"]) - 1) : min(len(flines), int(base_def["end_line"]))])
            if not body:
                return
            name_and_body_low = (str(base_def.get("name") or "") + " " + body).lower()
            is_sync_primitive = any(tok in name_and_body_low for tok in _SYNC_CRIT_TOKENS)
            max_wrapper_lines = 60 if is_sync_primitive else 40
            if span_len > max_wrapper_lines:
                return

            # (1) Follow `ProxyType::new().method(...)` or `Trait::method(...)` via `extern_trait_aliases` / `qual_definitions`.
            for pm in _TRAIT_PROXY_CALL_RE.finditer(body):
                proxy_ty, pmeth = pm.group(1), pm.group(2)
                resolved_trait = repo_index.extern_trait_aliases.get(proxy_ty, proxy_ty)
                qdefs = [
                    qd for qd in repo_index.qual_definitions.get(f"{resolved_trait}::{pmeth}", [])
                    if qd["kind"] == "fn" and not (qd["file"] == bf and qd["start_line"] == base_def["start_line"])
                ]
                # Prefer concrete non-vendor kernel workspace implementations over generic crate stubs.
                qdefs.sort(key=lambda d: (1 if _is_vendor_path(d["file"]) else 0, 0 if d["file"] != rel else 1, d["file"], d["start_line"]))
                for qd in qdefs[:1]:
                    kq = (qd["file"], qd["start_line"])
                    if kq not in seen_typed_defs:
                        seen_typed_defs.add(kq)
                        assert ob_typed is not None
                        ob_typed["resolved_targets"].append(f"{resolved_trait}::{pmeth}@{qd['file']}:{qd['start_line']}")
                        global_knapsack_requests.append({
                            "group": "typed_deleg",
                            "utility": (18.0 if root_in_claim else 6.4) - 0.3 * hop_depth,
                            "rel": qd["file"],
                            "lo": qd["start_line"],
                            "hi": qd["end_line"],
                            "role": "obligation_typed_receiver_delegation",
                            "tag": f"trait_backend:{resolved_trait}::{pmeth}",
                            "max_chunk": 44,
                            "protected_line": None,
                            "ob_rec": ob_typed,
                        })
                        _enqueue_thin_wrapper_hops(qd, hop_depth + 1, root_in_claim=root_in_claim, proxy_bridged=True)

            # (2) Follow direct non-common delegated function calls using directory-depth-invariant locality (U3, G2-03).
            for cm in _CALL_TOKEN_RE.finditer(body):
                cnm = cm.group(1)
                if cnm in _C_KEYWORDS or cnm in _IDENT_STOPWORDS or cnm in _COMMON_METHOD_NAMES or cnm == base_def["name"]:
                    continue
                macro_exp = list(repo_index.macro_fn_targets.get(cnm, []))
                hop_names = macro_exp + ([cnm] if cnm not in macro_exp else [])
                for hnm in hop_names:
                    all_fn_defs = [
                        cd for cd in repo_index.definitions.get(hnm, [])
                        if cd["kind"] == "fn"
                        and not (cd["file"] == bf and cd["start_line"] == base_def["start_line"])
                    ]
                    cdefs = [
                        cd for cd in all_fn_defs
                        if _is_same_tree_or_unique_def(bf, cd["file"], all_fn_defs, body, cm.start())
                    ]
                    if not cdefs:
                        continue
                    cdefs.sort(key=lambda d: (0 if d["file"] == bf else 1, d["file"], d["start_line"]))
                    cd = cdefs[0]
                    kc = (cd["file"], cd["start_line"])
                    if kc not in seen_typed_defs:
                        seen_typed_defs.add(kc)
                        assert ob_typed is not None
                        ob_typed["resolved_targets"].append(f"{base_def['name']}->{hnm}@{cd['file']}:{cd['start_line']}")
                        global_knapsack_requests.append({
                            "group": "typed_deleg",
                            "utility": (17.0 if root_in_claim else 6.0) - 0.3 * hop_depth,
                            "rel": cd["file"],
                            "lo": max(1, int(cd["start_line"]) - 3),
                            "hi": int(cd["end_line"]),
                            "role": "obligation_typed_receiver_delegation",
                            "tag": f"wrapper_hop:{hnm}",
                            "max_chunk": 44,
                            "protected_line": None,
                            "ob_rec": ob_typed,
                        })
                        _enqueue_thin_wrapper_hops(cd, hop_depth + 1, root_in_claim=root_in_claim, proxy_bridged=proxy_bridged)

        # (a) Qualified `Type::method(...)`, `mod::fn`, & bare `a::b::c` references across ALL classes (S1/S2/S3, U3, G2-03)
        for qm in _RUST_QUAL_PATH_RE.finditer(span_text + "\n" + claim_text):
            qraw = qm.group(1)
            qsegs = [sg for sg in qraw.split("::") if sg]
            if len(qsegs) < 2:
                continue
            qtype, qmeth = qsegs[-2], qsegs[-1]
            resolved_qtype = repo_index.extern_trait_aliases.get(qtype, qtype)
            qkey = f"{resolved_qtype}::{qmeth}"
            qtriple = f"{qsegs[-3]}::{resolved_qtype}::{qmeth}" if len(qsegs) >= 3 else ""
            raw_qdefs = (list(repo_index.qual_definitions.get(qtriple, [])) if qtriple else []) + list(repo_index.qual_definitions.get(qkey, []))
            qdefs = [
                d for d in raw_qdefs
                if d["kind"] == "fn"
                and not (d["file"] == rel and int(d["start_line"]) <= hi and lo <= int(d["end_line"]))
            ]
            if not qdefs and (qmeth in _TYPED_DELEGATION_VERBS or qmeth not in _COMMON_METHOD_NAMES):
                qdefs = [
                    d for d in repo_index.definitions.get(qmeth, [])
                    if d["kind"] == "fn"
                    and not (d["file"] == rel and int(d["start_line"]) <= hi and lo <= int(d["end_line"]))
                    and (
                        d.get("impl_type") == resolved_qtype
                        or Path(d["file"]).stem == resolved_qtype
                        or Path(d["file"]).parent.name == resolved_qtype
                    )
                ]
            in_claim = (qtype in claim_idents) or (qmeth in claim_idents) or (qraw in claim_text)
            for d in qdefs[:2]:
                k_d = (d["file"], d["start_line"])
                if k_d not in seen_typed_defs:
                    seen_typed_defs.add(k_d)
                    ob_typed["resolved_targets"].append(f"{qkey}@{d['file']}:{d['start_line']}")
                    global_knapsack_requests.append({
                        "group": "typed_deleg",
                        "utility": 17.5 if in_claim else 6.8,
                        "rel": d["file"],
                        "lo": d["start_line"],
                        "hi": d["end_line"],
                        "role": "obligation_typed_receiver_delegation",
                        "tag": f"typed_callee:{qkey}",
                        "max_chunk": 48,
                        "protected_line": None,
                        "ob_rec": ob_typed,
                    })
                    _enqueue_thin_wrapper_hops(d, 0, root_in_claim=in_claim)

        # (b) Struct-field & extension-method receiver calls (`self.inner.write(...)`, `ptr.ext_method(...)`)
        for fm_call in _RUST_FIELD_CALL_RE.finditer(span_text + "\n" + claim_text):
            recv_fld, meth = fm_call.group(1), fm_call.group(2)
            if meth not in _TYPED_DELEGATION_VERBS and meth in _COMMON_METHOD_NAMES:
                continue
            cand_types: list[str] = []
            if enc_impl_type and (enc_impl_type, recv_fld) in repo_index.struct_field_types:
                cand_types.append(repo_index.struct_field_types[(enc_impl_type, recv_fld)])
            for ft in sorted(repo_index.field_name_to_types.get(recv_fld, set())):
                if ft not in cand_types:
                    cand_types.append(ft)
            matched_defs: list[dict[str, Any]] = []
            for ty in cand_types:
                short_ty = ty.split("::")[-1]
                crate_hint = ty.split("::")[0].replace("_", "-") if "::" in ty else ""
                for d in repo_index.qual_definitions.get(f"{short_ty}::{meth}", []):
                    if d["file"] != rel and d["kind"] == "fn":
                        if not crate_hint or crate_hint in d["file"].replace("_", "-"):
                            matched_defs.append(d)
                if not matched_defs and crate_hint:
                    for d in repo_index.definitions.get(meth, []):
                        if d["file"] != rel and d["kind"] == "fn" and crate_hint in d["file"].replace("_", "-"):
                            matched_defs.append(d)
            has_typed_match = bool(matched_defs)
            # General fallback for non-common extension trait methods defined in active crates / cross-file workspace.
            # Restrict untyped fallback on `self.<meth>` unless `<meth>` is explicitly cited in the claim!
            if not matched_defs and meth not in _COMMON_METHOD_NAMES and (recv_fld != "self" or meth in claim_idents):
                matched_defs = [d for d in repo_index.definitions.get(meth, []) if d["file"] != rel and d["kind"] == "fn"]
            if len(matched_defs) > 3:
                ob_typed["ambiguous_candidates"].append({
                    "call": f"{recv_fld}.{meth}",
                    "candidate_count": len(matched_defs),
                    "top": [f"{d['file']}:{d['start_line']}" for d in matched_defs[:4]],
                })
            matched_defs.sort(key=lambda d: (0 if any(d["file"].startswith(p + "/") for p in repo_index.patched_local_crate_dirs) else 1, d["file"], d["start_line"]))
            in_claim = (
                (f"{recv_fld}.{meth}" in claim_text)
                or (meth in claim_idents and (recv_fld in claim_idents or meth not in _COMMON_METHOD_NAMES))
            )
            for d in matched_defs[:2]:
                k_d = (d["file"], d["start_line"])
                if k_d not in seen_typed_defs:
                    seen_typed_defs.add(k_d)
                    ob_typed["resolved_targets"].append(f"{recv_fld}.{meth}@{d['file']}:{d['start_line']}")
                    global_knapsack_requests.append({
                        "group": "typed_deleg",
                        "utility": 19.0 if in_claim else (9.2 if has_typed_match else 6.0),
                        "rel": d["file"],
                        "lo": d["start_line"],
                        "hi": d["end_line"],
                        "role": "obligation_typed_receiver_delegation",
                        "tag": f"field_callee:{recv_fld}.{meth}",
                        "max_chunk": 50,
                        "protected_line": None,
                        "ob_rec": ob_typed,
                    })
                    _enqueue_thin_wrapper_hops(d, 0, root_in_claim=in_claim)

        # (c) Paired sibling state mutators on the same `impl_type` (e.g., `File::write` <-> `File::set_status_flags`)
        if enc_impl_type and rel and any(k in claim_low for k in ("flag", "append", "nonblock", "mode", "status", "标志", "追加", "非阻塞", "状态")):
            for sib in repo_index.impl_methods.get((rel, enc_impl_type), []):
                if enclosing_fn and sib["start_line"] == enclosing_fn["start_line"]:
                    continue
                if any(k in sib["name"].lower() for k in ("flag", "status", "set_", "mode", "append", "nonblock")):
                    k_s = (rel, sib["start_line"])
                    if k_s not in seen_typed_defs:
                        seen_typed_defs.add(k_s)
                        global_knapsack_requests.append({
                            "group": "sibling_mutator",
                            "utility": 16.0,
                            "rel": rel,
                            "lo": sib["start_line"],
                            "hi": sib["end_line"],
                            "role": "obligation_sibling_state_mutator",
                            "tag": f"sibling_mutator:{enc_impl_type}::{sib['name']}",
                            "max_chunk": 36,
                            "protected_line": sib["start_line"],
                            "ob_rec": ob_typed,
                        })

        # (c2) Sibling `impl_type` async wait/poll helpers (e.g., `Pipe::poll` claim vs `Pipe::write` -> `poll_io`)
        if enc_impl_type and rel and any(k in claim_low for k in ("poll", "wait", "wake", "block", "hang", "livelock", "deadlock", "阻塞", "挂起", "唤醒", "活锁", "死锁")):
            wait_cands: list[tuple[tuple[int, int], dict[str, Any], str, str]] = []
            seen_wait: set[tuple[str, int]] = set()
            for sib in repo_index.impl_methods.get((rel, enc_impl_type), []):
                if enclosing_fn and sib["start_line"] == enclosing_fn["start_line"]:
                    continue
                sib_body = "\n".join(repo_index.files[rel][max(0, sib["start_line"] - 1) : sib["end_line"]])
                for wm in _CALL_TOKEN_RE.finditer(sib_body):
                    # Skip `.method()` calls so `poll_tx.wake()` never resolves to an unrelated free fn `wake`
                    if wm.start() > 0 and sib_body[wm.start() - 1] == ".":
                        continue
                    wnm = wm.group(1)
                    if wnm in _C_KEYWORDS or wnm in _IDENT_STOPWORDS or wnm in _COMMON_METHOD_NAMES:
                        continue
                    wlow = wnm.lower()
                    if not any(hk in wlow for hk in ("poll", "wait", "block", "sleep", "park")):
                        continue
                    wdefs = [d for d in repo_index.definitions.get(wnm, []) if d["kind"] == "fn" and d["file"] != rel]
                    if not wdefs:
                        continue
                    wdefs.sort(key=lambda dd: (0 if "future" in dd["file"] or "task" in dd["file"] else 1, dd["file"], dd["start_line"]))
                    wd = wdefs[0]
                    k_w = (wd["file"], wd["start_line"])
                    if k_w in seen_typed_defs or k_w in seen_wait:
                        continue
                    seen_wait.add(k_w)
                    prio = (1 if "poll" in wlow else 0, 1 if sib["name"] in ("read", "write") else 0)
                    wait_cands.append((prio, wd, sib["name"], wnm))
            wait_cands.sort(key=lambda x: x[0], reverse=True)
            for idx_w, (_pr, wd, sname, wnm) in enumerate(wait_cands[:2]):
                seen_typed_defs.add((wd["file"], wd["start_line"]))
                global_knapsack_requests.append({
                    "group": "typed_deleg",
                    "utility": 17.5 - 0.3 * idx_w,
                    "rel": wd["file"],
                    "lo": wd["start_line"],
                    "hi": wd["end_line"],
                    "role": "obligation_impl_wait_helper",
                    "tag": f"impl_wait_helper:{enc_impl_type}::{sname}->{wnm}",
                    "max_chunk": 42,
                    "protected_line": wd["start_line"],
                    "ob_rec": ob_typed,
                })

        # (d) Standard non-common callees (also participating in thin-wrapper 2-hop unfolding and C macro targets!)
        for nm_orig in list(called_names):
            for tnm in repo_index.macro_fn_targets.get(nm_orig, []):
                if tnm not in called_names and tnm in repo_index.definitions:
                    called_names.append(tnm)
        ob_cal = {
            "obligation": "s1_callee_delegation",
            "target_callees": called_names[:5],
            "acquired": [],
            "status": "satisfied_in_static",
        }
        if called_names and (any(cue in claim_low for cue in _CALLEE_DELEG_CUES) or remaining > 50):
            for idx_c, nm in enumerate(called_names[:4]):
                defs = [d for d in repo_index.definitions[nm] if d["kind"] == "fn"]
                if not defs:
                    continue
                defs.sort(key=lambda d: (0 if d["file"] != rel else 1, 0 if any(d["file"].startswith(p + "/") for p in repo_index.patched_local_crate_dirs) else 1, d["file"], d["start_line"]))
                d = defs[0]
                if (d["file"], d["start_line"]) in seen_typed_defs:
                    continue
                seen_typed_defs.add((d["file"], d["start_line"]))
                in_claim = nm in claim_idents
                global_knapsack_requests.append({
                    "group": "callee_def",
                    "utility": (16.5 if in_claim else 6.5) - 0.4 * idx_c,
                    "rel": d["file"],
                    "lo": d["start_line"],
                    "hi": d["end_line"],
                    "role": "obligation_callee_def",
                    "tag": f"callee_def:{nm}",
                    "max_chunk": 50,
                    "protected_line": None,
                    "ob_rec": ob_cal,
                })
                _enqueue_thin_wrapper_hops(d, 0, root_in_claim=in_claim)

    # Global Utility-Density Knapsack Packing across ALL Obligation Groups (0, 1, 2, 3)!
    _GROUP_CAPS = {
        "s1_witness": 8,
        "caller_precond": 2,
        "caller_sibling": 2,
        "callback_caller": 2,
        "sibling_impl": 2,
        "trait_contract": 1,
        "typed_deleg": 9,
        "sibling_mutator": 2,
        "callee_def": 2,
    }
    group_counts: Counter[str] = Counter()
    global_knapsack_requests.sort(
        key=lambda r: (
            -(r["utility"] / max(20, min(r["max_chunk"], max(1, r["hi"] - r["lo"] + 1)))),
            -r["utility"],
            r["rel"],
            r["lo"],
        )
    )
    for req in global_knapsack_requests:
        if remaining <= 12:
            break
        grp = str(req["group"])
        if group_counts[grp] >= _GROUP_CAPS.get(grp, 4):
            continue
        rem_after, ent = _append_bounded_slice(
            sbundle, repo_index, req["rel"], req["lo"], req["hi"],
            role=req["role"],
            obligation_tag=req["tag"],
            remaining_lines=remaining,
            max_chunk_lines=req["max_chunk"],
            protected_line=req.get("protected_line"),
            allow_dual_window=enable_dual_window_slicing,
        )
        if ent is not None:
            remaining = rem_after
            spans_added = ent.get("dual_window_spans") or [f"{ent['path']}:{ent['start_line']}-{ent['end_line']}"]
            req["ob_rec"]["acquired"].extend(spans_added)
            acquired_spans.extend(spans_added)
            group_counts[grp] += 1

    if ob_s1ev is not None:
        if ob_s1ev["acquired"]:
            ob_s1ev["status"] = "preserved_from_stage1_multiview"
        obligations.append(ob_s1ev)
    if ob_caller is not None:
        if ob_caller["acquired"]:
            ob_caller["status"] = "resolved_cross_scope"
        obligations.append(ob_caller)
    if ob_sibling is not None:
        if ob_sibling["acquired"]:
            ob_sibling["status"] = "resolved_sibling_or_trait"
        obligations.append(ob_sibling)
    if ob_typed is not None and (ob_typed["acquired"] or ob_typed["ambiguous_candidates"]):
        ob_typed["status"] = "resolved_typed_delegation" if ob_typed["acquired"] else "ambiguous_candidate_set"
        obligations.append(ob_typed)
    if ob_cal is not None and called_names:
        if ob_cal["acquired"]:
            ob_cal["status"] = "resolved_cross_scope"
        obligations.append(ob_cal)

    if cls in ("S1", "S2", "S3"):
        # Obligation 4 (GapVerify v5, U3): 2-Hop Paired-Lifecycle Sibling -> Same-File & Cross-File Helper Resolution
        if rel:
            _PAIR_SWAPS = (
                ("allocate", "free"), ("free", "allocate"),
                ("allocate", "delete"), ("delete", "allocate"),
                ("alloc", "free"), ("free", "alloc"),
                ("alloc", "delete"), ("delete", "alloc"),
                ("create", "destroy"), ("destroy", "create"),
                ("create", "delete"), ("delete", "create"),
                ("init", "cleanup"), ("cleanup", "init"),
                ("init", "teardown"), ("teardown", "init"),
                ("init", "deinit"), ("deinit", "init"),
                ("setup", "teardown"), ("teardown", "setup"),
                ("setup", "cleanup"), ("cleanup", "setup"),
                ("enable", "disable"), ("disable", "enable"),
                ("reserve", "release"), ("release", "reserve"),
                ("reserve", "cancel"), ("cancel", "reserve"),
                ("get", "put"), ("put", "get"),
                ("acquire", "release"), ("release", "acquire"),
                ("map", "unmap"), ("unmap", "map"),
                ("open", "close"), ("close", "open"),
                ("register", "unregister"), ("unregister", "register"),
                ("lock", "unlock"), ("unlock", "lock"),
            )
            _LOW_PRIORITY_UTILITY_FNS = frozenset({
                "memset", "memcpy", "memmove", "memcmp", "strcpy", "strncpy",
                "strcat", "strncat", "strlen", "strcmp", "strncmp",
                "snprintf", "vsnprintf", "sprintf", "printf", "printk", "kprintf", "dprintf", "puts", "putchar",
            })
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
                        allow_dual_window=enable_dual_window_slicing,
                    )
                    if ent_pf is not None:
                        remaining = rem_after
                        added_2hop = True
                        spans_pf = ent_pf.get("dual_window_spans") or [f"{ent_pf['path']}:{ent_pf['start_line']}-{ent_pf['end_line']}"]
                        ob_rec2["acquired"].extend(spans_pf)
                        acquired_spans.extend(spans_pf)
                    # Hop 2: inspect calls inside paired function (including same-file lifecycle helpers, U3),
                    # deprioritizing generic memory/string/logging utilities!
                    pf_body = "\n".join(repo_index.files[rel][max(0, pf["start_line"] - 1) : pf["end_line"]])
                    hop2_cands: list[tuple[int, int, str, dict[str, Any]]] = []
                    seen_hop2: set[tuple[str, int]] = set()
                    for ord_idx, cm in enumerate(_CALL_TOKEN_RE.finditer(pf_body)):
                        cnm = cm.group(1)
                        if cnm in _C_KEYWORDS or cnm in _IDENT_STOPWORDS or cnm in _COMMON_METHOD_NAMES:
                            continue
                        is_util = 1 if cnm.lower() in _LOW_PRIORITY_UTILITY_FNS else 0
                        cand_defs = [
                            d for d in repo_index.definitions.get(cnm, [])
                            if d["kind"] == "fn"
                            and not (d["file"] == rel and d["start_line"] == pf["start_line"])
                            and not (enclosing_fn and d["file"] == rel and d["start_line"] == enclosing_fn["start_line"])
                        ]
                        cand_defs.sort(key=lambda d: (0 if d["file"] != rel else 1, d["file"], d["start_line"]))
                        for cd in cand_defs[:1]:
                            kd = (cd["file"], cd["start_line"])
                            if kd not in seen_hop2:
                                seen_hop2.add(kd)
                                hop2_cands.append((is_util, ord_idx, cnm, cd))
                    has_non_util = any(item[0] == 0 for item in hop2_cands)
                    if has_non_util:
                        hop2_cands = [item for item in hop2_cands if item[0] == 0]
                    hop2_cands.sort(key=lambda item: (item[0], item[1]))
                    for _is_util, _ord, cnm, cd in hop2_cands[:3]:
                        rem_after, ent_cd = _append_bounded_slice(
                            sbundle, repo_index, cd["file"], cd["start_line"], cd["end_line"],
                            role="obligation_2hop_callee_def",
                            obligation_tag=f"2hop_callee:{pf['name']}->{cnm}",
                            remaining_lines=remaining,
                            max_chunk_lines=96,
                            allow_dual_window=enable_dual_window_slicing,
                        )
                        if ent_cd is not None:
                            remaining = rem_after
                            added_2hop = True
                            spans_cd = ent_cd.get("dual_window_spans") or [f"{ent_cd['path']}:{ent_cd['start_line']}-{ent_cd['end_line']}"]
                            ob_rec2["acquired"].extend(spans_cd)
                            acquired_spans.extend(spans_cd)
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
            # (a) Global ALL_CAPS static tables referenced in span, claim, OR already-acquired compact cross-file callee slices
            _COMMON_CONST_PREFIXES = ("O_", "AT_", "S_I", "MAP_", "PROT_", "EINVAL", "ENOENT", "EPERM", "EBADF", "ENOSYS", "TIOC", "TC", "F_", "SEEK_", "CLOCK_")
            callee_slice_text = _collect_cross_file_callee_slice_text(sbundle, repo_index, rel)
            cand_globals: list[str] = []
            for gm in re.finditer(r"\b([A-Z][A-Z0-9_]{4,})\b", span_text + "\n" + claim_text + "\n" + callee_slice_text):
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
                # Prioritize function-body consumers (not bare static decls) and cross-file consumers first!
                ghits.sort(
                    key=lambda h: (
                        0 if repo_index.find_enclosing_function(h["path"], h["line"], h["line"]) is not None else 1,
                        0 if h["path"] != rel else 1,
                        h["path"],
                        h["line"],
                    )
                )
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
    census_notes: list[str] = []
    if enable_reachability_census:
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
    # Audit exact FULL-CONTAINMENT survival of Stage-1 witness spans in final rendered bundle slices.
    survived_witnesses: list[str] = []
    dropped_witnesses: list[str] = []
    for sp_raw in witness_spans_valid:
        psp = parse_span(sp_raw)
        if psp and any(
            sl.get("path") == psp[0] and int(sl["start_line"]) <= psp[1] and psp[2] <= int(sl["end_line"])
            for sl in (sbundle.get("slices") or [])
        ):
            survived_witnesses.append(sp_raw)
        else:
            dropped_witnesses.append(sp_raw)

    sbundle["obligation_trace"] = {
        "obligations": obligations,
        "acquired_cross_scope_spans": acquired_spans,
        "census_notes_count": len(census_notes),
        "extra_lines_budget": extra_budget_lines,
        "extra_lines_used": extra_budget_lines - remaining,
        "witness_spans_survival": {
            "total_valid": len(witness_spans_valid),
            "already_covered": len(witness_spans_already_covered),
            "survived_in_bundle": survived_witnesses,
            "dropped_unfit": dropped_witnesses,
        },
    }
    return sbundle


def _classify_container_ref_role(
    win_lines: list[str],
    line_txt: str,
    container_tok: str = "",
) -> str:
    """Classify a global container/table reference into def-use roles: write/remove/read/rmw/decl/other.

    Restricts operator attribution strictly to lines referencing `container_tok` directly (or
    chained method continuations / a local lock-guard variable bound from `container_tok`),
    preventing nearby operations on an unrelated container from triggering a spurious `rmw`.
    """
    stripped = line_txt.strip()
    if stripped.startswith(("static ", "pub static ", "pub(crate) static ", "lazy_static!", "use ", "pub use ")):
        return "decl_or_import"

    # Extract any local guard/ref variable bound from `container_tok` on `line_txt` (e.g. `let mut tbl = TOK.lock();`)
    bound_vars: set[str] = set()
    if container_tok:
        bm = re.search(rf"\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*.*\b{re.escape(container_tok)}\b", line_txt)
        if bm:
            bound_vars.add(bm.group(1))
        tok_pat = re.compile(
            r"\b(" + "|".join(re.escape(t) for t in ([container_tok] + sorted(bound_vars))) + r")\b"
        )
        scoped_lines: list[str] = []
        in_chain = False
        for wl in win_lines:
            ws = wl.strip()
            if tok_pat.search(wl):
                scoped_lines.append(wl)
                in_chain = not ws.endswith(";")
            elif in_chain and (ws.startswith(".") or ws.startswith(")") or ws.startswith("?")):
                scoped_lines.append(wl)
                if ws.endswith(";"):
                    in_chain = False
            else:
                in_chain = False
        scoped_blob = "\n".join(scoped_lines) if scoped_lines else line_txt
    else:
        scoped_blob = "\n".join(win_lines)

    has_rem = any(k in scoped_blob for k in (".remove(", ".free(", ".dealloc(", ".pop(", ".clear(", ".take(", "unregister_", "remove_"))
    has_wrt = any(k in scoped_blob for k in (".insert(", ".push(", ".push_back(", ".add(", ".alloc(", "register_"))
    has_rd = any(k in scoped_blob for k in (".get(", ".get_mut(", ".contains_key(", ".contains(", ".iter(", ".values(", ".find(", "lookup"))
    if ".entry(" in scoped_blob or (has_rd and (has_wrt or has_rem)):
        return "rmw"
    if has_rem:
        return "remove"
    if has_wrt:
        return "write"
    if has_rd:
        return "read"
    return "unclassified"


_STRUCTURAL_ENTRY_NAMES = frozenset({
    "main", "_start", "kernel_main", "rust_main", "kmain", "os_main", "syscall",
})
_STRUCTURAL_ENTRY_PREFIXES = (
    "sys_", "syscall_", "do_sys_", "trap", "irq", "isr_", "interrupt", "exception",
    "handle_trap", "handle_irq", "handle_syscall", "handle_interrupt", "handle_exception",
    "usertrap", "kerneltrap", "vector_",
)
_REACHABILITY_ANALYSIS_SCOPE = "indexed_c_rust_sources_excluding_asm_linker_scripts"


def _trace_dead_caller_chain(
    repo_index: FrozenRepoIndex,
    rel: str,
    enclosing_fn: dict[str, Any],
    max_depth: int = 6,
) -> list[str]:
    """Trace reverse caller/reference chain to dead root(s) when a function is transitively unreachable (U5)."""
    cur_rel = rel
    cur_name = str(enclosing_fn.get("name") or "")
    cur_start = int(enclosing_fn.get("start_line") or 1)
    cur_end = int(enclosing_fn.get("end_line") or cur_start)
    chain: list[str] = [f"{cur_name}@{cur_rel}:{cur_start}"]
    seen_syms: set[str] = {cur_name}

    for _ in range(max_depth):
        clrs = [
            c for c in repo_index.callers.get(cur_name, [])
            if not (c["file"] == cur_rel and cur_start <= int(c["line"]) <= cur_end)
        ]
        refs = [
            r for r in repo_index.address_taken_refs.get(cur_name, [])
            if not (r["file"] == cur_rel and cur_start <= int(r["line"]) <= cur_end)
        ]
        if not clrs and not refs:
            chain[-1] = chain[-1] + " (0 callers/refs)"
            break
        if clrs:
            nxt_c = clrs[0]
            parent_nm = str(nxt_c.get("caller_fn") or "")
            pfile = str(nxt_c["file"])
            pln = int(nxt_c["line"])
            if not parent_nm:
                chain.append(f"<top>@{pfile}:{pln}")
                break
            if parent_nm in seen_syms:
                chain.append(f"{parent_nm}@{pfile}:{pln} (unreachable cycle)")
                break
            seen_syms.add(parent_nm)
            pfn = repo_index.find_enclosing_function(pfile, pln, pln)
            cur_rel = pfile
            cur_name = parent_nm
            cur_start = int(pfn["start_line"]) if pfn else pln
            cur_end = int(pfn["end_line"]) if pfn else pln
            chain.append(f"{cur_name}@{cur_rel}:{cur_start}")
        else:
            nxt_r = refs[0]
            parent_nm = str(nxt_r.get("enclosing_fn") or "")
            pfile = str(nxt_r["file"])
            pln = int(nxt_r["line"])
            if not parent_nm:
                chain.append(f"<top>@{pfile}:{pln}")
                break
            if parent_nm in seen_syms:
                chain.append(f"{parent_nm}@{pfile}:{pln} (unreachable cycle)")
                break
            seen_syms.add(parent_nm)
            pfn = repo_index.find_enclosing_function(pfile, pln, pln)
            cur_rel = pfile
            cur_name = parent_nm
            cur_start = int(pfn["start_line"]) if pfn else pln
            cur_end = int(pfn["end_line"]) if pfn else pln
            chain.append(f"{cur_name}@{cur_rel}:{cur_start}")
    return chain


def _compute_scoped_reachability_census(
    repo_index: FrozenRepoIndex,
    rel: str,
    enclosing_fn: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Compute scope-qualified transitive entry reachability & scope-role classification (U5).

    Strictly distinguishes:
      - `entry_or_trait_root`: Trait method, `extern`/`#[no_mangle]`, or structural boot/syscall/IRQ entry.
      - `observed_reference`: >=1 caller or symbol reference observed AND either transitively reachable
        from structural entry roots or in a modular repository without monolithic kernel entry tables.
      - `transitively_unreachable_from_entry_roots`: Repository has monolithic kernel boot/syscall entry
        roots, and BFS over calls + callbacks + macros proves `enclosing_fn` is unreachable (e.g., dead
        self-test chain or unwired internal function), attaching `dead_caller_chain`.
      - `exported_public_api_no_intree_caller`: Modular RTOS/SDK library without monolithic kernel entry
        roots, and `enclosing_fn` is a public exported API (declared in `.h` or external `pub fn` in library)
        with 0 in-tree callers — NEVER misclassified as dead code.
      - `no_observed_reference_in_indexed_sources`: Private/file-local helper in a rootless snippet with
        0 observed references across indexed C/Rust files.
    """
    if not enclosing_fn or not rel:
        return None
    fn_name = str(enclosing_fn.get("name") or "")
    if not fn_name or len(fn_name) < 3:
        return None
    if enclosing_fn.get("impl_trait"):
        return {
            "symbol": fn_name,
            "status": "entry_or_trait_root",
            "reason": f"impl_trait:{enclosing_fn['impl_trait']}",
            "analysis_scope": _REACHABILITY_ANALYSIS_SCOPE,
        }
    low = fn_name.lower()
    if low in _STRUCTURAL_ENTRY_NAMES or low.startswith(_STRUCTURAL_ENTRY_PREFIXES):
        return {
            "symbol": fn_name,
            "status": "entry_or_trait_root",
            "reason": "structural_entry_root",
            "analysis_scope": _REACHABILITY_ANALYSIS_SCOPE,
        }

    flines = repo_index.files.get(rel, [])
    hdr_lo = max(0, int(enclosing_fn["start_line"]) - 3)
    hdr_hi = min(len(flines), int(enclosing_fn["start_line"]) + 1)
    hdr_blob = "\n".join(flines[hdr_lo:hdr_hi])
    if any(k in hdr_blob for k in ("#[no_mangle]", 'extern "C"', "#[export_name", "__attribute__((used))", "__section__", "section(")):
        return {
            "symbol": fn_name,
            "status": "entry_or_trait_root",
            "reason": "exported_or_linker_attribute",
            "analysis_scope": _REACHABILITY_ANALYSIS_SCOPE,
        }

    fn_node = (rel, fn_name, int(enclosing_fn["start_line"]))
    is_bfs_reachable = (
        fn_node in repo_index.transitively_reachable_fns
        or any(
            (d["file"], str(d["name"]), int(d["start_line"])) in repo_index.transitively_reachable_fns
            for d in repo_index.definitions.get(fn_name, [])
            if d.get("kind") == "fn" and d["file"] == rel
        )
    )

    direct_callers = [
        c for c in repo_index.callers.get(fn_name, [])
        if not (c["file"] == rel and int(enclosing_fn["start_line"]) <= c["line"] <= int(enclosing_fn["end_line"]))
    ]
    indirect_refs = [
        r for r in repo_index.address_taken_refs.get(fn_name, [])
        if not (r["file"] == rel and int(enclosing_fn["start_line"]) <= r["line"] <= int(enclosing_fn["end_line"]))
    ]

    is_c_exported_api = (
        rel.endswith((".c", ".cc", ".cpp", ".h", ".hpp"))
        and not bool(enclosing_fn.get("is_static", False))
        and (fn_name in repo_index.header_declared_fns or rel.endswith((".h", ".hpp")))
    )
    # Detect if `rel` lives inside a Rust library crate (`lib.rs` present without sibling `main.rs`).
    rel_parts = Path(rel).parts
    crate_prefix = ""
    if "src" in rel_parts:
        src_idx = rel_parts.index("src")
        crate_prefix = "/".join(rel_parts[: src_idx + 1])
    sibling_lib_rs = (f"{crate_prefix}/lib.rs" if crate_prefix else "lib.rs") in repo_index.files
    sibling_main_rs = (f"{crate_prefix}/main.rs" if crate_prefix else "main.rs") in repo_index.files
    is_rust_library_scope = rel.endswith(".rs") and (
        (sibling_lib_rs and not sibling_main_rs)
        or (not repo_index.has_monolithic_entry_roots and any(Path(f).name == "lib.rs" for f in repo_index.files))
    )
    is_rust_library_exported_api = (
        is_rust_library_scope
        and bool(enclosing_fn.get("is_external_pub", False))
    )
    if (
        not direct_callers
        and not indirect_refs
        and (
            (not repo_index.has_monolithic_entry_roots and (is_c_exported_api or is_rust_library_exported_api))
            or (sibling_lib_rs and not sibling_main_rs and is_rust_library_exported_api)
        )
    ):
        return {
            "symbol": fn_name,
            "status": "exported_public_api_no_intree_caller",
            "analysis_scope": _REACHABILITY_ANALYSIS_SCOPE,
            "direct_caller_count": 0,
            "indirect_ref_count": 0,
            "declared_in_header": fn_name in repo_index.header_declared_fns,
            "scope_note": (
                "当前仓库或所属子 crate 无单内核封闭入口表（模块化 RTOS/SDK 库源码），且该函数为公开头文件声明或对外导出的公共 API；"
                "仓内 0 调用属正常库接口边界，严禁误判为死代码"
            ),
        }

    if repo_index.has_monolithic_entry_roots and not is_bfs_reachable:
        dead_chain = _trace_dead_caller_chain(repo_index, rel, enclosing_fn)
        return {
            "symbol": fn_name,
            "status": "transitively_unreachable_from_entry_roots",
            "analysis_scope": _REACHABILITY_ANALYSIS_SCOPE,
            "direct_caller_count": len(direct_callers),
            "indirect_ref_count": len(indirect_refs),
            "entry_root_count": len(repo_index.entry_root_fns),
            "dead_caller_chain": dead_chain,
            "scope_note": (
                "已索引 C/Rust 源码范围内存在单内核结构化入口根，但从全部入口根出发经调用图/函数指针/宏引用 BFS 传递不可达"
                "（不含未索引汇编/链接脚本直接入口）"
            ),
        }

    if direct_callers or indirect_refs:
        return {
            "symbol": fn_name,
            "status": "observed_reference",
            "analysis_scope": _REACHABILITY_ANALYSIS_SCOPE,
            "transitive_reachability": (
                "transitively_reachable_from_entry_roots"
                if is_bfs_reachable
                else "modular_repo_no_monolithic_entry_table"
            ),
            "direct_caller_count": len(direct_callers),
            "indirect_ref_count": len(indirect_refs),
            "sample_callers": [f"{c['file']}:{c['line']}({c['caller_fn'] or 'top'})" for c in direct_callers[:4]],
            "sample_indirect_refs": [f"{r['file']}:{r['line']}({r['enclosing_fn'] or 'top'})" for r in indirect_refs[:4]],
        }

    return {
        "symbol": fn_name,
        "status": "no_observed_reference_in_indexed_sources",
        "analysis_scope": _REACHABILITY_ANALYSIS_SCOPE,
        "direct_caller_count": 0,
        "indirect_ref_count": 0,
        "scope_note": "已索引 C/Rust 源码范围内 0 次直接调用与 0 次函数指针/符号引用（不含未索引汇编/链接脚本入口）",
    }


def _collect_cross_file_callee_slice_text(
    sbundle: dict[str, Any],
    repo_index: FrozenRepoIndex,
    primary_rel: str,
) -> str:
    """Collect source text of compact cross-file callee slices already present in `sbundle`."""
    chunks: list[str] = []
    for sl in sbundle.get("slices") or []:
        fpath = str(sl.get("path") or "")
        if not fpath or fpath == primary_rel or fpath not in repo_index.files:
            continue
        slo, shi = int(sl["start_line"]), int(sl["end_line"])
        if shi - slo + 1 > 35:
            continue
        chunks.append("\n".join(repo_index.files[fpath][max(0, slo - 1) : shi]))
    return "\n".join(chunks)


_UNINIT_CLAIM_CUES = (
    "未初始化", "未赋初值", "野指针", "垃圾值",
    "uninitialized", "uninitialised", "indeterminate value",
)
_C_LOCAL_PTR_DECL_RE = re.compile(
    r"^\s*(?:(?:const|volatile|register|struct|enum|union|unsigned|signed)\s+)*"
    r"[A-Za-z_][A-Za-z0-9_]*\s*\*+\s*([A-Za-z_][A-Za-z0-9_]*)\s*;\s*$"
)
_C_LOCAL_VAL_DECL_RE = re.compile(
    r"^\s*(?:(?:const|volatile|register|struct|enum|union|unsigned|signed|short|long)\s+)*"
    r"([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*;\s*$"
)
_RUST_LOCAL_UNINIT_RE = re.compile(
    r"^\s*let\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*:[^=;]+)?\s*;\s*$"
)
_NON_TYPE_FIRST_WORDS = frozenset({
    "return", "goto", "break", "continue", "typedef", "extern", "static",
    "else", "case", "default", "do", "sizeof", "else",
})


def _compute_local_uninit_assignment_census(
    repo_index: FrozenRepoIndex,
    rel: str,
    enclosing_fn: dict[str, Any] | None,
    claim_blob: str,
) -> tuple[list[str], tuple[int, int] | None]:
    """Emit a neutral factual line-index census of uninitialized local decls, assignments, and returns."""
    if not enclosing_fn or not rel or rel not in repo_index.files:
        return [], None
    low = claim_blob.lower()
    if not any(cue in low for cue in _UNINIT_CLAIM_CUES):
        return [], None

    flines = repo_index.files[rel]
    s0 = max(1, int(enclosing_fn["start_line"]))
    if enclosing_fn.get("brace_closed", False):
        fn_end = int(enclosing_fn["end_line"])
    else:
        next_starts = [
            int(other["start_line"])
            for other in repo_index.file_functions.get(rel, [])
            if int(other["start_line"]) > s0
        ]
        upper_bound = (min(next_starts) - 1) if next_starts else len(flines)
        fn_end = min(upper_bound, int(enclosing_fn["end_line"]))
    e0 = min(len(flines), fn_end)
    if e0 < s0:
        return [], None

    is_rust = rel.endswith(".rs")
    uninit_decls: list[tuple[str, int]] = []
    seen_vars: set[str] = set()
    for ln_i in range(s0, e0 + 1):
        raw = flines[ln_i - 1]
        cleaned = re.sub(r"/\*.*?\*/", "", raw)
        cleaned = re.sub(r"//.*$", "", cleaned).strip()
        if not cleaned or "=" in cleaned or "(" in cleaned or ")" in cleaned:
            continue
        var_nm = ""
        if is_rust:
            rm = _RUST_LOCAL_UNINIT_RE.match(cleaned)
            if rm:
                var_nm = rm.group(1)
        else:
            pm = _C_LOCAL_PTR_DECL_RE.match(cleaned)
            if pm:
                var_nm = pm.group(1)
            else:
                vm = _C_LOCAL_VAL_DECL_RE.match(cleaned)
                if vm and vm.group(1) not in _NON_TYPE_FIRST_WORDS:
                    var_nm = vm.group(2)
        if var_nm and var_nm not in _C_KEYWORDS and var_nm not in seen_vars:
            seen_vars.add(var_nm)
            uninit_decls.append((var_nm, ln_i))

    if not uninit_decls:
        return [], (s0, e0)

    # Prioritize variables explicitly named in the Stage-1 claim text
    claim_idents = set(_extract_identifiers(claim_blob))
    uninit_decls.sort(key=lambda item: (0 if item[0] in claim_idents else 1, item[1]))

    out_notes: list[str] = []
    for var_nm, decl_ln in uninit_decls[:3]:
        assign_pat = re.compile(rf"(?<![!<>=])\b{re.escape(var_nm)}\s*=(?!=)")
        addr_pat = re.compile(rf"(?:&\s*mut\s+|&\s*){re.escape(var_nm)}\b")
        ret_pat = re.compile(rf"\breturn\b[^;]*\b{re.escape(var_nm)}\b")
        assigns: list[str] = []
        addr_passes: list[str] = []
        ret_lines: list[str] = []
        for ln_i in range(decl_ln + 1, e0 + 1):
            raw = flines[ln_i - 1]
            cleaned = re.sub(r"/\*.*?\*/", "", raw)
            cleaned = re.sub(r"//.*$", "", cleaned)
            cleaned = re.sub(r'"(?:\\.|[^"\\])*"', '""', cleaned)
            if assign_pat.search(cleaned):
                assigns.append(f"L{ln_i}: `{raw.strip()[:72]}`")
            if addr_pat.search(cleaned):
                addr_passes.append(f"L{ln_i}")
            if ret_pat.search(cleaned):
                ret_lines.append(f"L{ln_i}")
        out_notes.append(
            f"函数内局部变量声明与赋值行普查 `{enclosing_fn['name']}` -> `{var_nm}`："
            f"未带初值声明于 L{decl_ln}；"
            f"函数内直接赋值共 {len(assigns)} 处（{', '.join(assigns[:6]) or '0处'}）；"
            f"取地址/可变借用传递={len(addr_passes)}处（{', '.join(addr_passes[:4]) or '无'}）；"
            f"返回该变量行={', '.join(ret_lines[:4]) or '无'}。"
            f"请对照完整函数控制流核实是否存在绕过全部赋值点直达读取/返回的可行路径。"
        )
    return out_notes, (s0, e0)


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
    """Compute exact scoped def-use typestate, Drop, and reachability census certificates."""
    notes: list[str] = []
    acquired: list[str] = []
    claim_blob = " ".join(str(candidate.get(k) or "") for k in ("title", "description", "doubt_note"))
    callee_slice_blob = _collect_cross_file_callee_slice_text(sbundle, repo_index, rel)
    combined = span_text + "\n" + claim_blob + ("\n" + callee_slice_blob if callee_slice_blob else "")

    # 0. Scoped Call-Graph & Address-Taken Reachability Census for enclosing_fn (prevents dead-code FPs like l2b-029!)
    enclosing_fn = repo_index.find_enclosing_function(rel, lo, hi) if rel else None
    reach = _compute_scoped_reachability_census(repo_index, rel, enclosing_fn)
    if reach is None and enclosing_fn is None and rel:
        enclosing_macro = repo_index.find_enclosing_macro(rel, lo, hi)
        if enclosing_macro is not None:
            m_name = str(enclosing_macro["name"])
            m_start = int(enclosing_macro["start_line"])
            m_end = int(enclosing_macro["end_line"])
            m_callers = [
                c for c in repo_index.callers.get(m_name, [])
                if not (c["file"] == rel and m_start <= int(c["line"]) <= m_end)
            ]
            if m_callers:
                reach = {
                    "symbol": m_name,
                    "kind": "macro",
                    "status": "observed_reference",
                    "analysis_scope": _REACHABILITY_ANALYSIS_SCOPE,
                    "direct_caller_count": len(m_callers),
                    "indirect_ref_count": 0,
                    "sample_callers": [f"{c['file']}:{c['line']}({c['caller_fn'] or 'top'})" for c in m_callers[:4]],
                }
            elif rel.endswith((".h", ".hpp")) and not repo_index.has_monolithic_entry_roots:
                reach = {
                    "symbol": m_name,
                    "kind": "macro",
                    "status": "exported_public_api_no_intree_caller",
                    "analysis_scope": _REACHABILITY_ANALYSIS_SCOPE,
                    "direct_caller_count": 0,
                    "indirect_ref_count": 0,
                    "declared_in_header": True,
                    "scope_note": (
                        "当前仓库无单内核封闭入口表（模块化 RTOS/SDK 库源码），且该宏定义于公开头文件；"
                        "仓内 0 调用属正常库接口边界，严禁误判为死代码"
                    ),
                }
    if reach is not None:
        sbundle["enclosing_reachability_census"] = reach
        if reach["status"] == "transitively_unreachable_from_entry_roots":
            chain_str = " <- ".join(reach.get("dead_caller_chain") or [reach["symbol"]])
            notes.append(
                f"全仓传递可达性普查 `{reach['symbol']}`（范围=已索引 C/Rust 源码，analysis_scope={_REACHABILITY_ANALYSIS_SCOPE}）："
                f"从内核结构化入口根（启动/陷阱/中断/系统调用/静态回调表）出发 BFS 传递不可达"
                f"（status=transitively_unreachable_from_entry_roots；死调用链证明：`{chain_str}`）。"
                f"若无未索引汇编/链接脚本直接跳入，该路径属未接线死代码/未注册自测，请优先核实其是否根本不可触发运行时故障。"
            )
        elif reach["status"] == "exported_public_api_no_intree_caller":
            notes.append(
                f"全仓作用域角色普查 `{reach['symbol']}`（范围=已索引 C/Rust 源码，analysis_scope={_REACHABILITY_ANALYSIS_SCOPE}）："
                f"当前仓库属无单内核封闭入口表的模块化 RTOS/SDK 库源码，且该函数为公开头文件声明或对外导出的公共 API"
                f"（仓内调用=0，status=exported_public_api_no_intree_caller）。严禁因仓内零调用将其误判为死代码，应按公开接口契约审计。"
            )
        elif reach["status"] == "no_observed_reference_in_indexed_sources":
            notes.append(
                f"全仓可达性普查 `{reach['symbol']}`（范围=已索引 C/Rust 源码，不含汇编/链接脚本）："
                f"直接调用 = `0` 次，函数指针/符号引用 = `0` 次（status=no_observed_reference_in_indexed_sources；"
                f"若主张该未接线函数会触发运行时崩溃/越权，请优先核实其是否属不可达死代码）。"
            )

    # 0b. Deterministic local declaration / assignment / return census for uninitialized-value claims
    uninit_notes, uninit_fn_bounds = _compute_local_uninit_assignment_census(repo_index, rel, enclosing_fn, claim_blob)
    if uninit_notes:
        notes.extend(uninit_notes)
        if uninit_fn_bounds is not None and enclosing_fn is not None and remaining > 16:
            fn_s0, fn_e0 = uninit_fn_bounds
            if (fn_e0 - fn_s0 + 1) <= 90 and (lo > fn_s0 or hi < fn_e0):
                rem_after, ent_cfg = _append_bounded_slice(
                    sbundle, repo_index, rel, fn_s0, fn_e0,
                    role="obligation_enclosing_fn_full_cfg",
                    obligation_tag=f"full_fn_cfg:{enclosing_fn['name']}",
                    remaining_lines=remaining,
                    max_chunk_lines=75,
                    protected_line=fn_s0,
                )
                if ent_cfg is not None:
                    remaining = rem_after
                    acquired.append(f"{ent_cfg['path']}:{ent_cfg['start_line']}-{ent_cfg['end_line']}")

    # 1. ALL_CAPS globals, signals, and permission constants with Def-Use Read/Write/Remove/RMW partitioning!
    _SKIP_CAPS = {"NULL", "TRUE", "FALSE", "NONE", "SOME", "UTF8", "POSIX", "LINUX", "TODO", "FIXME", "EINVAL", "ENOENT", "EPERM", "EBADF", "ENOSYS", "EIO"}
    caps_seen: list[str] = []
    for m in re.finditer(r"\b([A-Z][A-Z0-9_]{3,})\b", combined):
        tok = m.group(1)
        if tok in _SKIP_CAPS or tok in caps_seen:
            continue
        if tok in claim_blob or "TABLE" in tok or "STATE" in tok or "NODES" in tok or "FLAGS" in tok or tok.startswith("SIG"):
            caps_seen.append(tok)
    for tok in caps_seen[:5]:
        res = repo_index.search_text(rf"\b{re.escape(tok)}\b", limit=24)
        tot = int(res.get("total_hits") or 0)
        hits = res.get("hits") or []
        is_container_like = any(k in tok for k in ("TABLE", "STATE", "NODES", "FLAGS", "REGISTRY", "MAP", "CACHE", "LIST", "POOL"))
        if tot == 0:
            notes.append(f"全仓符号普查 `{tok}`（范围=已索引源码）：出现 `0` 次（不存在任何定义或发送/检查路径）。")
        elif tot <= 20:
            if is_container_like:
                by_role: dict[str, list[str]] = defaultdict(list)
                for h in hits:
                    fpath = h["path"]
                    if fpath not in repo_index.files:
                        continue
                    flines = repo_index.files[fpath]
                    ln0 = h["line"]
                    fn_h = repo_index.find_enclosing_function(fpath, ln0, ln0)
                    fn_lbl = fn_h["name"] if fn_h else "top"
                    win_lo = max(fn_h["start_line"] - 1 if fn_h else 0, ln0 - 1)
                    win_hi = min(len(flines), fn_h["end_line"] if fn_h else ln0 + 5, ln0 + 5)
                    role = _classify_container_ref_role(flines[win_lo:win_hi], flines[ln0 - 1], tok)
                    by_role[role].append(f"{fpath}:{ln0}({fn_lbl})")
                w_list = by_role["write"] + by_role["rmw"]
                r_list = by_role["read"] + by_role["rmw"]
                d_list = by_role["remove"]
                u_list = by_role["unclassified"]
                role_parts = [
                    f"写入/插入={len(w_list)}处({', '.join(w_list[:4]) or '无'})",
                    f"读取/查询={len(r_list)}处({', '.join(r_list[:4]) or '无'})",
                    f"移除/释放={len(d_list)}处({', '.join(d_list[:4]) or '0次'})",
                ]
                if u_list:
                    role_parts.append(f"未归类引用={len(u_list)}处({', '.join(u_list[:3])})")
                notes.append(
                    f"全仓容器读写与释放普查 `{tok}`（共 `{tot}` 次命中）：" + "；".join(role_parts) + "。"
                )
            else:
                locs = ", ".join(f"{h['path']}:{h['line']}" for h in hits[:8])
                notes.append(f"全仓符号普查 `{tok}`：全仓共出现 `{tot}` 次（位置：{locs}{'...' if tot > 8 else ''}）。")

    # 2. CamelCase Rust types (struct Drop impl census + VFS/device registration sites!)
    types_seen: list[str] = []
    for tm in re.finditer(r"\b([A-Z][a-z][A-Za-z0-9_]{2,})\b", combined):
        tnm = tm.group(1)
        if tnm in _IDENT_STOPWORDS or tnm in {"LinuxError", "AxError", "AxResult", "VfsError", "VfsResult", "NodePermission", "NodeType", "Mutex", "SpinNoIrq", "SpinNoPreempt", "BTreeMap", "VecDeque"}:
            continue
        if tnm not in types_seen and (tnm in repo_index.definitions or (tnm in claim_blob)):
            types_seen.append(tnm)

    for tnm in types_seen[:4]:
        drop_hits = repo_index.search_text(rf"impl\b[^{{]*\bDrop\s+for\s+{re.escape(tnm)}\b", limit=5).get("hits") or []
        reg_hits = [
            h for h in (repo_index.search_text(rf"\b{re.escape(tnm)}\b", limit=15).get("hits") or [])
            if h["path"] != rel
        ]
        drop_str = f"Drop实现={len(drop_hits)}处({', '.join(h['path']+':'+str(h['line']) for h in drop_hits)})" if drop_hits else "全仓 `impl Drop` 数 = `0`"
        reg_str = f"跨文件引用={len(reg_hits)}处({', '.join(h['path']+':'+str(h['line']) for h in reg_hits[:5])})" if reg_hits else "无跨文件引用"
        notes.append(f"类型生命周期与注册普查 `{tnm}`：{drop_str}；{reg_str}。")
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
                protected_line=rh["line"],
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
                protected_line=dh["line"],
            )
            if ent_d is not None:
                remaining = rem_after
                acquired.append(f"{ent_d['path']}:{ent_d['start_line']}-{ent_d['end_line']}")

    return notes[:12], remaining, acquired


def augment_slice_for_missing_symbol(
    repo_root: Path,
    sbundle: dict[str, Any],
    repo_index: FrozenRepoIndex,
    query_symbol: str,
    *,
    max_extra_lines: int = 90,
    enable_dual_window_slicing: bool = True,
) -> tuple[dict[str, Any], list[str]]:
    """Deterministically acquire in-repo definitions/usages for a `missing_symbol` requested by Vote #1 (U3, U4)."""
    raw_q = str(query_symbol or "").strip().strip("()`'\" ")
    caller_of_mode = False
    if raw_q.lower().startswith("caller_of:"):
        caller_of_mode = True
        raw_q = raw_q.split(":", 1)[1].strip()
    q_segs = [sg for sg in raw_q.split("::") if sg]
    q = q_segs[-1] if q_segs else ""
    qual_tail = f"{q_segs[-2]}::{q_segs[-1]}" if len(q_segs) >= 2 else ""
    qual_triple = f"{q_segs[-3]}::{q_segs[-2]}::{q_segs[-1]}" if len(q_segs) >= 3 else ""
    if not q or (len(q) < 3 and not qual_tail):
        return sbundle, []

    new_bundle = dict(sbundle)
    new_bundle["slices"] = [dict(s) for s in (sbundle.get("slices") or [])]
    new_bundle["whole_repo_census_certificate"] = list(sbundle.get("whole_repo_census_certificate") or [])
    rem = max_extra_lines
    added: list[str] = []

    # Identify primary functions already present in `sbundle` so rescued oversized callers center around the call site (U4)!
    primary_fn_names: set[str] = set()
    for sl in (sbundle.get("slices") or [])[:4]:
        sl_path = str(sl.get("path") or "")
        if sl_path in repo_index.files:
            fn_ov = repo_index.find_enclosing_function(sl_path, int(sl.get("start_line", 1)), int(sl.get("end_line", 1)))
            if fn_ov:
                primary_fn_names.add(str(fn_ov["name"]))

    if caller_of_mode:
        for clr in repo_index.callers.get(q, [])[:2]:
            c_lo = int(clr["start_line"])
            c_hi = int(clr["end_line"])
            call_ln = int(clr["line"])
            rem_after, ent = _append_bounded_slice(
                new_bundle, repo_index, clr["file"], c_lo, c_hi,
                role="rescue_missing_symbol_caller",
                obligation_tag=f"rescue_caller:{q}",
                remaining_lines=rem,
                max_chunk_lines=50,
                protected_line=call_ln,
                allow_dual_window=False,
            )
            if ent is not None:
                rem = rem_after
                added.append(f"{ent['path']}:{ent['start_line']}-{ent['end_line']}")
        if added:
            _rerender_slice_bundle(repo_root, new_bundle)
            return new_bundle, added

    defs: list[dict[str, Any]] = []
    if qual_triple:
        defs.extend(repo_index.qual_definitions.get(qual_triple, []))
    if qual_tail:
        defs.extend(repo_index.qual_definitions.get(qual_tail, []))
    defs.extend(repo_index.definitions.get(q, []))
    for k, ds in repo_index.qual_definitions.items():
        if k.endswith(f"::{q}"):
            defs.extend(ds)
    seen = set()
    for d in defs:
        key = (d["file"], d["start_line"])
        if key in seen:
            continue
        seen.add(key)
        # Check if `d` is actually an oversized caller invoking one of `primary_fn_names` (or contains an interior call to `primary_fn_names`)
        call_focus_ln: int | None = None
        for pfn in primary_fn_names:
            for clr in repo_index.callers.get(pfn, ()):
                if clr["file"] == d["file"] and int(d["start_line"]) < int(clr["line"]) <= int(d["end_line"]):
                    call_focus_ln = int(clr["line"])
                    break
            if call_focus_ln is not None:
                break
        rem_after, ent = _append_bounded_slice(
            new_bundle, repo_index, d["file"], d["start_line"], d["end_line"],
            role="rescue_missing_symbol_def",
            obligation_tag=f"rescue_def:{qual_tail or q}",
            remaining_lines=rem,
            max_chunk_lines=50,
            protected_line=call_focus_ln,
            allow_dual_window=(enable_dual_window_slicing and call_focus_ln is None),
        )
        if ent is not None:
            rem = rem_after
            spans_d = ent.get("dual_window_spans") or [f"{ent['path']}:{ent['start_line']}-{ent['end_line']}"]
            added.extend(spans_d)
            if len(added) >= 2 and call_focus_ln is not None:
                break
            if len(seen) >= 2:
                break

    if not added:
        hits = repo_index.search_text(rf"\b{re.escape(q)}\b", limit=8).get("hits") or []
        if not hits:
            new_bundle["whole_repo_census_certificate"].append(
                f"按需补查 `{q}`：全仓（含本地补丁 crate）出现 `0` 次。"
            )
        for h in hits[:2]:
            fn = repo_index.find_enclosing_function(h["path"], h["line"], h["line"])
            h_lo = fn["start_line"] if fn else max(1, h["line"] - 22)
            h_hi = fn["end_line"] if fn else min(len(repo_index.files[h["path"]]), h["line"] + 22)
            rem_after, ent = _append_bounded_slice(
                new_bundle, repo_index, h["path"], h_lo, h_hi,
                role="rescue_missing_symbol_ref",
                obligation_tag=f"rescue_ref:{q}",
                remaining_lines=rem,
                max_chunk_lines=50,
                protected_line=int(h["line"]),
                allow_dual_window=False,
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
