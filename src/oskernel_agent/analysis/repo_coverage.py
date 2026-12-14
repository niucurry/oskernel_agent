"""Repository-level symbol graph, host-audited read recall, and gap-closure planning.

Measures exact file, line, function, and cross-file call-closure coverage directly
from host read_audit receipts, and plans budget-bounded gap-closing reads to overcome
single-agent under-reading on multi-file C and Rust OS kernels.
"""

from __future__ import annotations

import hashlib
import random
import re
import tomllib
from pathlib import Path

from .read_audit import merge_ranges
from .read_coverage import check_requirements, read_requirements, source_functions, source_references

_CODE_SUFFIXES = {".c", ".h", ".cc", ".cpp", ".hpp", ".rs"}
_IMPL_SUFFIXES = {".c", ".cc", ".cpp", ".rs"}
_HEADER_SUFFIXES = {".h", ".hpp"}

_FN_LIKE_MACRO_START_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\(")
_EXEC_MACRO_BODY_RE = re.compile(
    r"(?:\b(?:if|else|for|while|do|switch|case|goto|return)\b"
    r"|&&|\|\|"
    r"|<=|>=|==|!="
    r"|->|\[\s*[^\]\s]"
    r"|\?\s*[^:]+\s*:"
    r"|(?:^|[^A-Za-z0-9_])[<>](?!=|<|>))"
)
_ARITH_OR_PTR_OP_RE = re.compile(r"(?:\+|\-|\*|/|%|<<|>>|&|\||\^|~)")
_IDENT_TOKEN_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")


def header_has_executable_logic(raw_text: str, function_count: int = 0) -> bool:
    """Return True iff a C/C++ header contains inline/defined functions or executable function-like macros."""
    if int(function_count) > 0:
        return True
    if not raw_text:
        return False
    lines = raw_text.splitlines()
    n = len(lines)
    idx = 0
    while idx < n:
        line = lines[idx]
        m = _FN_LIKE_MACRO_START_RE.match(line)
        if not m:
            idx += 1
            continue
        end_idx = idx
        # Inclusive 200-line bound (`end_idx - idx + 1 <= 200`).
        while end_idx + 1 < n and lines[end_idx].rstrip().endswith("\\") and (end_idx - idx) < 199:
            end_idx += 1
        joined = "\n".join(ln.rstrip().rstrip("\\") for ln in lines[idx : end_idx + 1])
        # Strip block comments, line comments, and string/char literals before checking operators/control-flow.
        cleaned = re.sub(r"/\*.*?\*/", " ", joined, flags=re.S)
        cleaned = re.sub(r"//[^\n]*", " ", cleaned)
        cleaned = re.sub(r'"(?:\\.|[^"\\])*"', '""', cleaned)
        cleaned = re.sub(r"'(?:\\.|[^'\\])*'", "''", cleaned)
        # Extract parameter names from `#define NAME(params)` so parameter lists don't false-trigger.
        pdepth = 0
        first_lparen = -1
        body_pos = 0
        seen_lparen = False
        for ci, ch in enumerate(cleaned):
            if ch == "(":
                if not seen_lparen:
                    first_lparen = ci
                pdepth += 1
                seen_lparen = True
            elif ch == ")" and seen_lparen:
                pdepth -= 1
                if pdepth == 0:
                    body_pos = ci + 1
                    break
        param_names: set[str] = set()
        if first_lparen >= 0 and body_pos > first_lparen + 1:
            param_text = cleaned[first_lparen + 1 : body_pos - 1]
            param_names = {pm.group(1) for pm in _IDENT_TOKEN_RE.finditer(param_text)}
        body = cleaned[body_pos:].strip()
        if body:
            if _EXEC_MACRO_BODY_RE.search(body):
                return True
            if param_names and _ARITH_OR_PTR_OP_RE.search(body):
                body_idents = {bm.group(1) for bm in _IDENT_TOKEN_RE.finditer(body)}
                if body_idents & param_names:
                    return True
        idx = end_idx + 1
    return False
_SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", "target", "build", "dist",
    "vendor", "third_party", "thirdparty", "external", "test", "tests",
    "example", "examples", "bench", "benches", "demo", "demos",
}

# High-frequency Rust standard/trait/container method names that must NEVER be
# linked across arbitrary types when receiver type is unknown.
_RUST_COMMON_METHODS = frozenset({
    "new", "default", "drop", "fmt", "clone", "clone_from", "from", "into",
    "try_from", "try_into", "deref", "deref_mut", "as_ref", "as_mut",
    "borrow", "borrow_mut", "eq", "ne", "cmp", "partial_cmp", "hash",
    "index", "index_mut", "next", "iter", "iter_mut", "into_iter",
    "len", "is_empty", "capacity", "clear", "get", "get_mut", "set",
    "push", "pop", "insert", "remove", "retain", "contains", "contains_key",
    "entry", "keys", "values", "read", "write", "flush", "poll", "lock",
    "unlock", "try_lock", "read_lock", "write_lock", "close", "open", "seek",
    "stat", "ioctl", "metadata", "sync", "sync_all", "take", "replace",
    "unwrap", "expect", "ok", "err", "is_ok", "is_err", "is_some", "is_none",
    "map", "map_err", "and_then", "or_else", "unwrap_or", "unwrap_or_else",
    "collect", "count", "any", "all", "find", "filter", "fold", "for_each",
    "as_ptr", "as_mut_ptr", "as_slice", "as_mut_slice", "as_bytes", "as_str",
    "to_string", "to_owned", "to_vec", "to_bytes", "from_bytes", "from_bits",
    "from_bits_truncate", "bits", "add", "sub", "mul", "div", "rem",
    "bitand", "bitor", "bitxor", "not", "shl", "shr", "neg", "zero", "one",
    "min", "max", "clamp", "checked_add", "checked_sub", "saturating_add",
    "saturating_sub", "wrapping_add", "wrapping_sub", "align_up", "align_down",
    "is_aligned", "start", "end", "size", "name", "id", "flags", "mode",
    "addr", "vaddr", "paddr", "offset", "status", "error", "kind", "ty",
    "data", "inner", "init", "reset", "update", "check", "valid", "is_valid",
    "enable", "disable", "register", "unregister", "notify", "wait", "wake",
    "wake_all", "wake_one", "handle", "run", "exec", "call", "apply", "build",
    "create", "destroy", "free", "alloc", "dealloc", "release", "acquire",
    "bind", "connect", "accept", "send", "recv", "shutdown", "listen", "dup",
    "truncate", "rename", "unlink", "mkdir", "rmdir", "lookup", "read_at",
    "write_at", "read_dir", "set_len", "get_attr", "set_attr", "downcast_arc",
    "downcast_ref", "into_any", "as_any", "type_id", "fmt_debug", "into_file",
})


def _should_skip(rel_parts: tuple[str, ...]) -> bool:
    return any(part.casefold() in _SKIP_DIRS for part in rel_parts[:-1])


def _rust_file_module(rel: str) -> tuple[str, tuple[str, ...]]:
    """Derive `(crate_root, module_path_tuple)` from a `.rs` relative path.

    Examples:
      `kernel/src/lib.rs` -> `("kernel", ())`
      `kernel/src/mm/mod.rs` -> `("kernel", ("mm",))`
      `kernel/src/mm/access.rs` -> `("kernel", ("mm", "access"))`
      `crates/axmm/src/aspace.rs` -> `("crates/axmm", ("aspace",))`
      `src/main.rs` -> `("", ())`
      `mm/access.rs` (flat repo without src/) -> `("", ("mm", "access"))`
    """
    parts = Path(rel).parts
    crate_root = ""
    mod_raw = parts
    for idx in range(len(parts) - 2, -1, -1):
        if parts[idx] == "src":
            crate_root = "/".join(parts[:idx])
            mod_raw = parts[idx + 1:]
            break
    if not mod_raw:
        return crate_root, ()
    stem = Path(mod_raw[-1]).stem
    prefix = mod_raw[:-1]
    if stem in {"lib", "main", "mod"}:
        return crate_root, tuple(prefix)
    return crate_root, tuple(prefix) + (stem,)


def _discover_workspace_crates(root: Path, crate_roots: set[str]) -> dict[str, str]:
    """Map Cargo package identifiers (hyphens normalized to underscores) -> crate_root."""
    mapping: dict[str, str] = {}
    for croot in sorted(crate_roots):
        cargo = (root / croot / "Cargo.toml") if croot else (root / "Cargo.toml")
        if not cargo.is_file():
            continue
        try:
            data = tomllib.loads(cargo.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        pkg = data.get("package") or {}
        lib = data.get("lib") or {}
        name = lib.get("name") or pkg.get("name")
        if isinstance(name, str) and name.strip():
            ident = name.strip().replace("-", "_")
            mapping.setdefault(ident, croot)
    return mapping


def _rust_symbol_visible(
    caller: dict,
    target: dict,
    *,
    explicit_path: bool = False,
) -> bool:
    """Enforce Rust visibility rules between caller and target functions."""
    vis = target.get("visibility") or ("private" if target.get("is_static") else "pub")
    if vis == "local":
        return False
    if caller["path"] == target["path"]:
        return True
    if vis in {"pub", "trait_impl", "extern"}:
        return True
    same_crate = caller.get("crate_root", "") == target.get("crate_root", "")
    if not same_crate:
        return False
    if vis in {"pub(crate)", "pub(in)"}:
        return True
    caller_mod = tuple(caller.get("full_mod_path") or ())
    target_mods = target.get("all_mod_paths") or [tuple(target.get("full_mod_path") or ())]
    if vis == "pub(super)":
        for tmod in target_mods:
            parent = tmod[:-1]
            if caller_mod[:len(parent)] == parent:
                return True
        return False
    if vis == "private":
        # Child module can see private items in an ancestor module ONLY via explicit path / import.
        if not explicit_path:
            return False
        for tmod in target_mods:
            if len(caller_mod) > len(tmod) and caller_mod[:len(tmod)] == tmod:
                return True
        return False
    return False


def _merge_rust_scope_dict(scope_map: dict[str, dict], mod_path: tuple[str, ...]) -> tuple[dict[str, list[str]], list[list[str]]]:
    """Collect active `use` imports visible at `mod_path` inside a file (root + enclosing inline mods)."""
    explicit: dict[str, list[str]] = {}
    wildcards: list[list[str]] = []
    for depth in range(len(mod_path) + 1):
        key = "::".join(mod_path[:depth])
        bucket = scope_map.get(key)
        if not bucket:
            continue
        explicit.update(bucket.get("explicit") or {})
        for wc in bucket.get("wildcards") or []:
            if wc not in wildcards:
                wildcards.append(wc)
    return explicit, wildcards


def _normalize_rust_segments(
    segs: list[str],
    caller_crate: str,
    caller_mod: tuple[str, ...],
    crate_name_to_root: dict[str, str],
) -> tuple[str | None, tuple[str, ...], bool]:
    """Normalize a Rust path to `(target_crate, abs_segments, is_crate_anchored)`.

    Returns `(None, (), False)` when path clearly points to an external non-workspace crate
    (e.g. `core::mem::drop`, `alloc::vec::Vec`, `std::...`).
    """
    if not segs:
        return None, (), False
    head = segs[0]
    if head in {"core", "std", "alloc"}:
        return None, (), False
    if head == "crate":
        return caller_crate, tuple(segs[1:]), True
    if head == "self":
        return caller_crate, caller_mod + tuple(segs[1:]), True
    if head == "super":
        up = 0
        while up < len(segs) and segs[up] == "super":
            up += 1
        base = caller_mod[:-up] if up <= len(caller_mod) else ()
        return caller_crate, base + tuple(segs[up:]), True
    if head in crate_name_to_root:
        return crate_name_to_root[head], tuple(segs[1:]), True
    return caller_crate, tuple(segs), False


def build_repo_symbol_graph(
    repo: Path,
    *,
    scope_files: list[str] | tuple[str, ...] | None = None,
    compiled_index: Path | None = None,
    max_files: int = 2000,
) -> dict:
    """Index code files, function spans, and cross-file call edges in repo (or scope_files)."""
    root = repo.resolve()
    all_eligible: list[str] = []
    if scope_files is not None:
        seen = set()
        for raw in scope_files:
            norm = str(raw).replace("\\", "/").lstrip("./")
            if not norm or norm in seen:
                continue
            try:
                p = (root / norm).resolve()
                rel = p.relative_to(root).as_posix()
            except (OSError, ValueError):
                continue
            if p.is_file() and p.suffix.lower() in _CODE_SUFFIXES and rel not in seen:
                seen.add(rel)
                all_eligible.append(rel)
    else:
        for p in sorted(root.rglob("*")):
            if not p.is_file() or p.is_symlink() or p.suffix.lower() not in _CODE_SUFFIXES:
                continue
            try:
                rel = p.relative_to(root)
            except ValueError:
                continue
            if _should_skip(rel.parts):
                continue
            all_eligible.append(rel.as_posix())

    discovered_files = len(all_eligible)
    rel_paths = all_eligible[:max_files] if max_files >= 0 else list(all_eligible)
    scanned_files = len(rel_paths)
    omitted_files = max(0, discovered_files - scanned_files)
    truncated = omitted_files > 0

    files: dict[str, dict] = {}
    functions: dict[str, dict] = {}
    symbol_index: dict[str, list[str]] = {}
    rust_file_meta: dict[str, dict] = {}
    rust_crate_roots: set[str] = set()
    rust_file_mod_map: dict[str, tuple[str, tuple[str, ...]]] = {}
    rust_file_extra_mods: dict[str, list[tuple[str, ...]]] = {}

    for rel in sorted(rel_paths):
        inv = source_functions(root, rel, compiled_index=compiled_index)
        if not inv.get("sha256"):
            continue
        suffix = Path(rel).suffix.lower()
        funcs = inv.get("functions") or []
        if inv["status"] == "partial" and (inv.get("compiled_view") or {}).get("status") in {
            "indexed", "indexed_with_unmapped_functions",
        }:
            funcs = [f for f in funcs if f.get("compiled_binding")]
        is_rust = suffix == ".rs"
        crate_root = ""
        file_mod: tuple[str, ...] = ()
        if is_rust:
            crate_root, file_mod = _rust_file_module(rel)
            rust_crate_roots.add(crate_root)
            rust_file_mod_map[rel] = (crate_root, file_mod)
            rmeta = inv.get("rust_meta") or {}
            rust_file_meta[rel] = rmeta
            for ov in rmeta.get("mod_path_overrides") or []:
                base_dir = Path(rel).parent
                target_rel = (base_dir / ov["file_path"]).as_posix()
                alias_mod = file_mod + tuple(ov.get("mod_stack") or ()) + (ov["mod_name"],)
                rust_file_extra_mods.setdefault(target_rel, []).append(alias_mod)

        is_header = suffix in _HEADER_SUFFIXES
        exec_hdr = False
        if is_header:
            try:
                raw_hdr_txt = (root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                raw_hdr_txt = ""
            exec_hdr = header_has_executable_logic(raw_hdr_txt, len(funcs))

        files[rel] = {
            "path": rel,
            "sha256": inv["sha256"],
            "total_lines": inv.get("total_lines", 0),
            "status": inv["status"],
            "function_count": len(funcs),
            "is_impl": suffix in _IMPL_SUFFIXES,
            "is_header": is_header,
            "has_executable_header_logic": exec_hdr,
            "language": "rust" if is_rust else "c_family",
        }
        if is_rust:
            files[rel]["crate_root"] = crate_root
            files[rel]["module_path"] = "::".join(file_mod)

        for f in funcs:
            fn_id = f"{rel}:{f['start_line']}:{f['symbol']}"
            inline_mod = tuple(f.get("mod_path") or ())
            full_mod = file_mod + inline_mod if is_rust else ()
            entry = {
                "id": fn_id,
                "path": rel,
                "sha256": inv["sha256"],
                "symbol": f["symbol"],
                "qualified_symbol": f.get("qualified_symbol") or f["symbol"],
                "start_line": f["start_line"],
                "end_line": f["end_line"],
                "lines": max(1, f["end_line"] - f["start_line"] + 1),
                "is_static": bool(f.get("is_static")),
                "calls": list(f.get("calls") or []),
                "branch_points": int(f.get("branch_points") or 0),
                "parser_status": inv["status"],
                "compiled_binding": bool(f.get("compiled_binding")),
                "scope": "function",
                "language": "rust" if is_rust else "c_family",
            }
            if is_rust:
                entry.update({
                    "visibility": f.get("visibility") or ("private" if entry["is_static"] else "pub"),
                    "impl_type": f.get("impl_type"),
                    "impl_trait": f.get("impl_trait"),
                    "has_self": bool(f.get("has_self")),
                    "crate_root": crate_root,
                    "file_mod_path": file_mod,
                    "inline_mod_path": inline_mod,
                    "full_mod_path": full_mod,
                    "call_sites": list(f.get("call_sites") or []),
                })
            functions[fn_id] = entry
            symbol_index.setdefault(f["symbol"], []).append(fn_id)

    # Apply `#[path = "..."] mod alias;` extra module aliases (e.g. swap_stub.rs -> mod swap).
    for fn in functions.values():
        if fn["language"] != "rust":
            continue
        extras = rust_file_extra_mods.get(fn["path"]) or []
        all_mods = [fn["full_mod_path"]]
        for em in extras:
            cand = em + fn["inline_mod_path"]
            if cand not in all_mods:
                all_mods.append(cand)
        fn["all_mod_paths"] = all_mods

    crate_name_to_root = _discover_workspace_crates(root, rust_crate_roots)

    # Build Rust-specific indexes.
    rust_free_by_mod: dict[tuple[str, tuple[str, ...], str], list[str]] = {}
    rust_type_methods: dict[tuple[str, str], list[str]] = {}
    rust_trait_defaults: dict[tuple[str, str], list[str]] = {}
    rust_self_methods_by_name: dict[str, list[str]] = {}
    rust_reexports_by_mod: dict[tuple[str, tuple[str, ...]], dict] = {}
    rust_known_mods: dict[tuple[str, tuple[str, ...]], list[str]] = {}

    for rel, (croot, fmod) in rust_file_mod_map.items():
        rmeta = rust_file_meta.get(rel) or {}
        mod_aliases = [fmod] + list(rust_file_extra_mods.get(rel) or [])
        for ma in mod_aliases:
            rust_known_mods.setdefault((croot, ma), []).append(rel)
        for scope_key, bucket in (rmeta.get("reexports") or {}).items():
            sub_mod = tuple(scope_key.split("::")) if scope_key else ()
            for ma in mod_aliases:
                entry = rust_reexports_by_mod.setdefault((croot, ma + sub_mod), {"explicit": {}, "wildcards": []})
                entry["explicit"].update(bucket.get("explicit") or {})
                for wc in bucket.get("wildcards") or []:
                    if wc not in entry["wildcards"]:
                        entry["wildcards"].append(wc)

    for fn_id, fn in functions.items():
        if fn["language"] != "rust" or fn["visibility"] == "local":
            continue
        croot = fn["crate_root"]
        impl_type = fn["impl_type"]
        impl_trait = fn["impl_trait"]
        sym = fn["symbol"]
        if impl_type:
            rust_type_methods.setdefault((impl_type, sym), []).append(fn_id)
            if fn["has_self"] and fn["visibility"] != "private":
                rust_self_methods_by_name.setdefault(sym, []).append(fn_id)
        elif impl_trait:
            rust_trait_defaults.setdefault((impl_trait, sym), []).append(fn_id)
            if fn["has_self"]:
                rust_self_methods_by_name.setdefault(sym, []).append(fn_id)
        else:
            for mod_p in fn["all_mod_paths"]:
                rust_free_by_mod.setdefault((croot, mod_p, sym), []).append(fn_id)

    def resolve_rust_free_in_mod(
        croot: str,
        mod_prefix: tuple[str, ...],
        name: str,
        *,
        depth: int = 0,
        visited: set[tuple[str, tuple[str, ...], str]] | None = None,
    ) -> list[str]:
        if depth > 5:
            return []
        key = (croot, mod_prefix, name)
        if visited is None:
            visited = set()
        if key in visited:
            return []
        visited.add(key)

        direct = rust_free_by_mod.get(key)
        if direct:
            return list(direct)

        # Follow explicit and wildcard `pub use` re-exports in `mod_prefix`.
        reexp = rust_reexports_by_mod.get((croot, mod_prefix))
        if not reexp:
            return []
        found: list[str] = []
        exp_segs = (reexp.get("explicit") or {}).get(name)
        if exp_segs:
            tc, norm, anchored = _normalize_rust_segments(exp_segs, croot, mod_prefix, crate_name_to_root)
            if tc is not None and norm:
                if anchored:
                    found.extend(resolve_rust_free_in_mod(tc, norm[:-1], norm[-1], depth=depth + 1, visited=visited))
                else:
                    found.extend(resolve_rust_free_in_mod(tc, mod_prefix + norm[:-1], norm[-1], depth=depth + 1, visited=visited))
                    if not found:
                        found.extend(resolve_rust_free_in_mod(tc, norm[:-1], norm[-1], depth=depth + 1, visited=visited))
        if found:
            return found
        for wc_segs in reexp.get("wildcards") or []:
            tc, norm, anchored = _normalize_rust_segments(wc_segs, croot, mod_prefix, crate_name_to_root)
            if tc is None:
                continue
            target_mod = norm if anchored else (mod_prefix + norm)
            found.extend(resolve_rust_free_in_mod(tc, target_mod, name, depth=depth + 1, visited=visited))
            if found:
                return found
        return found

    def resolve_rust_scoped(
        caller: dict,
        segs: list[str],
        imports_explicit: dict[str, list[str]],
        *,
        trait_as: str | None = None,
    ) -> list[str]:
        if not segs:
            return []
        # Expand leading imported alias (e.g. `pseudofs::mount_all`, `FT::new`, `vm_load_string`).
        expanded = list(segs)
        seen_alias: set[str] = set()
        while expanded and expanded[0] in imports_explicit and expanded[0] not in seen_alias:
            head = expanded[0]
            seen_alias.add(head)
            repl = imports_explicit[head]
            if repl == expanded[:len(repl)]:
                break
            expanded = list(repl) + expanded[1:]

        croot = caller["crate_root"]
        cmod = caller["full_mod_path"]
        target_crate, norm, anchored = _normalize_rust_segments(expanded, croot, cmod, crate_name_to_root)
        if target_crate is None or not norm:
            return []

        name = norm[-1]
        prefix = norm[:-1]

        # 1. Explicit `<Type as Trait>::method` or `Type::method` (associated / UFCS call).
        if prefix:
            maybe_type = prefix[-1]
            type_cands = rust_type_methods.get((maybe_type, name))
            if type_cands:
                vis_cands = [
                    tid for tid in type_cands
                    if _rust_symbol_visible(caller, functions[tid], explicit_path=True)
                    and (trait_as is None or functions[tid].get("impl_trait") == trait_as)
                ]
                if vis_cands:
                    # Prefer matching module prefix if path includes module segments before Type.
                    mod_hint = prefix[:-1]
                    if mod_hint:
                        by_mod = [
                            tid for tid in vis_cands
                            if functions[tid]["crate_root"] == target_crate
                            and any(m[:len(mod_hint)] == mod_hint for m in functions[tid]["all_mod_paths"])
                        ]
                        if by_mod:
                            return by_mod
                    local = [tid for tid in vis_cands if functions[tid]["path"] == caller["path"]]
                    if local:
                        return local
                    same_crate = [tid for tid in vis_cands if functions[tid]["crate_root"] == target_crate]
                    return same_crate or vis_cands

            # Trait default method call `Trait::method` (never Cartesian-explode across concrete impls).
            tr_cands = rust_trait_defaults.get((maybe_type, name))
            if tr_cands:
                vis_tr = [tid for tid in tr_cands if _rust_symbol_visible(caller, functions[tid], explicit_path=True)]
                if vis_tr:
                    return vis_tr

            # If qualifier is a capitalized external type (e.g. Arc::new, Vec::new, String::from)
            # that is NOT defined in our repo, stop immediately without falling through to free fns.
            if maybe_type and maybe_type[0].isupper():
                return []

        # 2. Module-qualified free function call (`crate::mm::foo`, `super::bar`, `entry::init`, etc.).
        if anchored:
            cands = resolve_rust_free_in_mod(target_crate, prefix, name)
            if cands:
                return [tid for tid in cands if _rust_symbol_visible(caller, functions[tid], explicit_path=True)]
        else:
            # Relative path: try relative to caller module first, then relative to crate root.
            for base_mod in (cmod + prefix, prefix):
                cands = resolve_rust_free_in_mod(target_crate, base_mod, name)
                vis = [tid for tid in cands if _rust_symbol_visible(caller, functions[tid], explicit_path=True)]
                if vis:
                    return vis
        return []

    def resolve_rust_call_site(caller: dict, site: dict, imports_explicit: dict[str, list[str]], imports_wildcards: list[list[str]]) -> list[str]:
        kind = site["kind"]
        name = site["name"]
        caller_path = caller["path"]
        croot = caller["crate_root"]
        cmod = caller["full_mod_path"]

        if kind == "bare":
            # 1. Explicitly imported free function (`use crate::foo::bar; bar()`).
            if name in imports_explicit:
                res = resolve_rust_scoped(caller, [name], imports_explicit)
                if res:
                    return res
            # 2. Same-file free function in current or enclosing inline module.
            for depth in range(len(caller["inline_mod_path"]), -1, -1):
                mod_try = caller["file_mod_path"] + caller["inline_mod_path"][:depth]
                local = [
                    tid for tid in rust_free_by_mod.get((croot, mod_try, name), [])
                    if functions[tid]["path"] == caller_path
                ]
                if local:
                    return local
            # 3. Wildcard imports (`use super::*;`, `use crate::foo::*;`).
            for wc_segs in imports_wildcards:
                res = resolve_rust_scoped(caller, list(wc_segs) + [name], imports_explicit)
                if res:
                    return res
            return []

        if kind == "scoped":
            return resolve_rust_scoped(caller, site.get("path") or [], imports_explicit, trait_as=site.get("trait"))

        if kind in {"self_method", "self_assoc"}:
            impl_type = site.get("type")
            if impl_type:
                cands = rust_type_methods.get((impl_type, name), [])
                vis = [tid for tid in cands if _rust_symbol_visible(caller, functions[tid], explicit_path=True)]
                if vis:
                    local = [tid for tid in vis if functions[tid]["path"] == caller_path]
                    if local:
                        return local
                    same_crate = [tid for tid in vis if functions[tid]["crate_root"] == croot]
                    return same_crate or vis
            if kind == "self_method" and site.get("trait"):
                tr_cands = rust_trait_defaults.get((site["trait"], name), [])
                return [tid for tid in tr_cands if _rust_symbol_visible(caller, functions[tid], explicit_path=True)]
            return []

        if kind == "method":
            # 1. Receiver has a known local parameter / let type hint (e.g. `space: &mut AddrSpace`).
            rtypes = site.get("receiver_types") or []
            for rty in rtypes:
                cands = rust_type_methods.get((rty, name), [])
                vis = [
                    tid for tid in cands
                    if functions[tid].get("has_self")
                    and _rust_symbol_visible(caller, functions[tid], explicit_path=True)
                ]
                if vis:
                    local = [tid for tid in vis if functions[tid]["path"] == caller_path]
                    if local:
                        return local
                    same_crate = [tid for tid in vis if functions[tid]["crate_root"] == croot]
                    return same_crate or vis
            # 2. Unknown receiver type: never link high-frequency generic/trait names,
            #    and only link when a single unambiguous visible `has_self` method exists.
            if name in _RUST_COMMON_METHODS:
                return []
            all_cands = [
                tid for tid in rust_self_methods_by_name.get(name, [])
                if _rust_symbol_visible(caller, functions[tid], explicit_path=False)
            ]
            if len(all_cands) == 1:
                return all_cands
            local = [tid for tid in all_cands if functions[tid]["path"] == caller_path]
            if len(local) == 1:
                return local
            same_crate = [tid for tid in all_cands if functions[tid]["crate_root"] == croot]
            if len(same_crate) == 1:
                return same_crate
            return []

        return []

    # Track non-static exported symbols defined in multiple implementation files as diagnostic metadata.
    # NOTE: Do NOT blanket-exclude all cross-file edges between two files that share a
    # macro-conditional symbol; two .c files may share an #ifdef-guarded symbol while still
    # linking together with real unambiguous cross-file calls (e.g. main -> helper).
    exported_impl_by_sym: dict[str, set[str]] = {}
    for fn in functions.values():
        if files[fn["path"]]["is_impl"] and not fn["is_static"]:
            key_sym = fn["qualified_symbol"] if fn["language"] == "rust" else fn["symbol"]
            exported_impl_by_sym.setdefault(key_sym, set()).add(fn["path"])
    ambiguous_symbols = sorted(sym for sym, paths in exported_impl_by_sym.items() if len(paths) > 1)

    callees: dict[str, list[str]] = {}
    callers: dict[str, list[str]] = {fn_id: [] for fn_id in functions}
    for fn_id, fn in functions.items():
        caller_path = fn["path"]
        targets: list[str] = []
        seen_t: set[str] = set()
        if fn["language"] == "rust":
            rmeta = rust_file_meta.get(caller_path) or {}
            imp_explicit, imp_wildcards = _merge_rust_scope_dict(
                rmeta.get("imports") or {},
                fn["inline_mod_path"],
            )
            for site in fn.get("call_sites") or []:
                for target_id in resolve_rust_call_site(fn, site, imp_explicit, imp_wildcards):
                    if target_id == fn_id or target_id in seen_t:
                        continue
                    seen_t.add(target_id)
                    targets.append(target_id)
                    callers[target_id].append(fn_id)
        else:
            for sym in fn["calls"]:
                candidates = symbol_index.get(sym, [])
                if not candidates:
                    continue
                # Same-file definition always resolves locally (never link to sibling .c copies).
                local_cands = [tid for tid in candidates if functions[tid]["path"] == caller_path]
                pool = local_cands if local_cands else candidates
                for target_id in pool:
                    if target_id == fn_id or target_id in seen_t:
                        continue
                    target_fn = functions[target_id]
                    target_path = target_fn["path"]
                    if target_path != caller_path:
                        # Never link C bare calls into Rust impl methods or private Rust functions.
                        if target_fn["language"] == "rust":
                            if target_fn.get("impl_type") or target_fn.get("impl_trait"):
                                continue
                            if not _rust_symbol_visible(fn, target_fn, explicit_path=False):
                                continue
                        # C/C++ static functions in implementation files have internal (file) linkage.
                        elif target_fn["is_static"] and files[target_path]["is_impl"]:
                            continue
                    seen_t.add(target_id)
                    targets.append(target_id)
                    callers[target_id].append(fn_id)
        callees[fn_id] = sorted(targets)
    for fn_id in callers:
        callers[fn_id].sort()

    return {
        "repo_path": str(root),
        "files": files,
        "functions": functions,
        "symbol_index": symbol_index,
        "callees": callees,
        "callers": callers,
        "ambiguous_symbols": ambiguous_symbols,
        "max_files": max_files,
        "discovered_files": discovered_files,
        "scanned_files": scanned_files,
        "omitted_files": omitted_files,
        "truncated": truncated,
    }


_DIRECT_READ_TOOL_KINDS = frozenset({"read", "read_file", "find_symbol_definition"})


def _normalize_tool_kind(name: object) -> str:
    raw = str(name or "").strip()
    for prefix in ("os-kernel-tools_", "os-kernel-tools:", "os_kernel_tools_", "os_kernel_tools:"):
        if raw.startswith(prefix):
            return raw[len(prefix):]
    return raw


def _extract_direct_read_lines(audit: dict | None) -> dict[str, set[int]] | None:
    """Return per-file line sets returned by direct reading tools (excluding search_code/grep).

    Returns `None` if `audit` carries neither per-call provenance (`calls`) nor merged
    `direct_read_ranges`, allowing callers to fall back to a conservative sparse-hit heuristic.
    """
    if not isinstance(audit, dict):
        return None
    calls = audit.get("calls")
    if isinstance(calls, list):
        by_path: dict[str, set[int]] = {}
        for call in calls:
            if not isinstance(call, dict) or call.get("status") != "completed":
                continue
            if _normalize_tool_kind(call.get("tool")) not in _DIRECT_READ_TOOL_KINDS:
                continue
            for ev in call.get("evidence") or []:
                if not isinstance(ev, dict):
                    continue
                rel = ev.get("path")
                if not isinstance(rel, str) or not rel:
                    continue
                dst = by_path.setdefault(rel, set())
                for rng in ev.get("returned_ranges") or []:
                    if isinstance(rng, (list, tuple)) and len(rng) == 2:
                        lo_i, hi_i = int(rng[0]), int(rng[1])
                        if hi_i >= lo_i >= 1:
                            dst.update(range(lo_i, hi_i + 1))
        return by_path
    files_list = audit.get("files")
    if isinstance(files_list, list) and any(isinstance(f, dict) and "direct_read_ranges" in f for f in files_list):
        by_path = {}
        for f in files_list:
            if not isinstance(f, dict):
                continue
            rel = f.get("path")
            if not isinstance(rel, str) or not rel:
                continue
            if "direct_read_ranges" not in f:
                return None
            dst = by_path.setdefault(rel, set())
            for rng in f.get("direct_read_ranges") or []:
                if isinstance(rng, (list, tuple)) and len(rng) == 2:
                    lo_i, hi_i = int(rng[0]), int(rng[1])
                    if hi_i >= lo_i >= 1:
                        dst.update(range(lo_i, hi_i + 1))
        return by_path
    return None


def merge_read_audits(repo: Path, audits: list[dict | None]) -> dict:
    """Merge host-verified returned_ranges across sessions matching current repo bytes."""
    root = repo.resolve()
    by_path: dict[str, dict] = {}
    session_ids: list[str] = []
    run_ids: list[str] = []
    complete_any = False
    for audit in audits:
        if not isinstance(audit, dict):
            continue
        if audit.get("stream_status") == "complete":
            complete_any = True
        for sid in audit.get("session_ids") or []:
            if sid not in session_ids:
                session_ids.append(sid)
        if audit.get("run_id") and audit["run_id"] not in run_ids:
            run_ids.append(audit["run_id"])
        direct_map = _extract_direct_read_lines(audit)
        for f in audit.get("files") or []:
            rel = f.get("path")
            if not rel:
                continue
            try:
                p = (root / rel).resolve()
                p.relative_to(root)
                current_sha = hashlib.sha256(p.read_bytes()).hexdigest()
            except (OSError, ValueError):
                continue
            if f.get("sha256") != current_sha:
                continue
            entry = by_path.setdefault(
                rel,
                {"path": rel, "sha256": current_sha, "lines": set(), "direct_lines": set(), "has_direct_prov": True},
            )
            file_lines: set[int] = set()
            for rng in f.get("returned_ranges") or []:
                if isinstance(rng, (list, tuple)) and len(rng) == 2:
                    lo_i, hi_i = int(rng[0]), int(rng[1])
                    if hi_i >= lo_i >= 1:
                        file_lines.update(range(lo_i, hi_i + 1))
            entry["lines"].update(file_lines)
            if direct_map is None:
                entry["has_direct_prov"] = False
            elif entry["has_direct_prov"]:
                entry["direct_lines"].update(direct_map.get(rel, set()) & file_lines)
    merged_files = []
    for rel, info in sorted(by_path.items()):
        row = {"path": rel, "sha256": info["sha256"], "returned_ranges": merge_ranges(info["lines"])}
        if info["has_direct_prov"]:
            row["direct_read_ranges"] = merge_ranges(info["direct_lines"])
        merged_files.append(row)
    return {
        "run_id": "+".join(run_ids) if run_ids else None,
        "session_ids": session_ids,
        "stream_status": "complete" if complete_any else "unknown",
        "files": merged_files,
        "merged_sessions": len(run_ids),
    }


def _returned_line_count(returned_ranges: list[list[int]], total_lines: int) -> int:
    if total_lines <= 0 or not returned_ranges:
        return 0
    count = 0
    for lo, hi in returned_ranges:
        clamped_lo = max(1, int(lo))
        clamped_hi = min(total_lines, int(hi))
        if clamped_lo <= clamped_hi:
            count += clamped_hi - clamped_lo + 1
    return count


def measure_repo_read_coverage(
    repo: Path,
    audit: dict | None,
    graph: dict,
    *,
    parsed: dict | None = None,
) -> dict:
    """Measure exact host-audited file, line, function, and cross-file call-closure recall."""
    root = repo.resolve()
    audit_files = {f["path"]: f for f in (audit or {}).get("files", [])}
    files = graph["files"]
    functions = graph["functions"]

    total_files = len(files)
    impl_files = [rel for rel, info in files.items() if info["is_impl"]]
    total_impl_files = len(impl_files)

    touched_files = 0
    fully_read_files = 0
    touched_impl = 0
    fully_read_impl = 0
    total_lines = 0
    returned_lines = 0
    impl_total_lines = 0
    impl_returned_lines = 0
    unread_impl_files: list[str] = []

    for rel, info in sorted(files.items()):
        t_lines = info["total_lines"]
        total_lines += t_lines
        af = audit_files.get(rel)
        valid_ranges = af.get("returned_ranges", []) if af and af.get("sha256") == info["sha256"] else []
        r_lines = _returned_line_count(valid_ranges, t_lines)
        returned_lines += r_lines
        is_touched = r_lines > 0
        is_full = t_lines > 0 and r_lines >= max(1, int(t_lines * 0.95))
        if is_touched:
            touched_files += 1
        if is_full:
            fully_read_files += 1
        if info["is_impl"]:
            impl_total_lines += t_lines
            impl_returned_lines += r_lines
            if is_touched:
                touched_impl += 1
            else:
                unread_impl_files.append(rel)
            if is_full:
                fully_read_impl += 1

    fn_list = list(functions.values())
    checked_fns = check_requirements(root, audit, fn_list) if fn_list else []
    fn_status: dict[str, str] = {}
    returned_fn_ids: set[str] = set()
    partial_fn_ids: list[str] = []
    unread_fn_ids: list[str] = []
    for fn, chk in zip(fn_list, checked_fns):
        fid = fn["id"]
        fn_status[fid] = chk["status"]
        if chk["status"] == "returned":
            returned_fn_ids.add(fid)
        else:
            af = audit_files.get(fn["path"])
            ranges = af.get("returned_ranges", []) if af and af.get("sha256") == fn["sha256"] else []
            has_overlap = any(lo <= fn["end_line"] and fn["start_line"] <= hi for lo, hi in ranges)
            if has_overlap:
                partial_fn_ids.append(fid)
            else:
                unread_fn_ids.append(fid)

    # Anchor set for call closure: functions that were read (fully or partially) or cited in parsed.
    anchor_ids = set(returned_fn_ids) | set(partial_fn_ids)
    if parsed is not None:
        for raw_path, low, high in source_references(parsed):
            for fid, fn in functions.items():
                if fn["path"] == raw_path and fn["start_line"] <= high and low <= fn["end_line"]:
                    anchor_ids.add(fid)

    closure_targets: set[str] = set()
    cross_file_targets: set[str] = set()
    for aid in anchor_ids:
        caller_path = functions[aid]["path"]
        for cid in graph["callees"].get(aid, []):
            closure_targets.add(cid)
            if functions[cid]["path"] != caller_path:
                cross_file_targets.add(cid)

    closure_returned = closure_targets & returned_fn_ids
    cross_file_returned = cross_file_targets & returned_fn_ids
    unread_callees = sorted(closure_targets - returned_fn_ids)
    unread_cross_file_callees = sorted(cross_file_targets - returned_fn_ids)

    # Fixed-denominator full-graph cross-file callees and directed caller+callee co-read edges.
    full_graph_cross_file_targets: set[str] = set()
    cross_file_edges: list[tuple[str, str]] = []
    for caller_id, callees in graph["callees"].items():
        caller_path = functions[caller_id]["path"]
        for cid in callees:
            if functions[cid]["path"] != caller_path:
                full_graph_cross_file_targets.add(cid)
                cross_file_edges.append((caller_id, cid))
    full_graph_cross_file_returned = full_graph_cross_file_targets & returned_fn_ids
    cross_file_edge_coread_targets = len(cross_file_edges)
    cross_file_edge_coread_returned = sum(
        1 for caller_id, cid in cross_file_edges
        if caller_id in returned_fn_ids and cid in returned_fn_ids
    )

    ratio = lambda a, b: round(a / b, 4) if b > 0 else None
    return {
        "total_files": total_files,
        "touched_files": touched_files,
        "fully_read_files": fully_read_files,
        "file_touch_recall": ratio(touched_files, total_files),
        "file_full_recall": ratio(fully_read_files, total_files),
        "total_impl_files": total_impl_files,
        "touched_impl_files": touched_impl,
        "fully_read_impl_files": fully_read_impl,
        "impl_file_touch_recall": ratio(touched_impl, total_impl_files),
        "impl_file_full_recall": ratio(fully_read_impl, total_impl_files),
        "total_lines": total_lines,
        "returned_lines": returned_lines,
        "line_recall": ratio(returned_lines, total_lines),
        "impl_total_lines": impl_total_lines,
        "impl_returned_lines": impl_returned_lines,
        "impl_line_recall": ratio(impl_returned_lines, impl_total_lines),
        "total_functions": len(functions),
        "returned_functions": len(returned_fn_ids),
        "partial_functions": len(partial_fn_ids),
        "unread_functions": len(unread_fn_ids),
        "function_recall": ratio(len(returned_fn_ids), len(functions)),
        "call_closure_targets": len(closure_targets),
        "call_closure_returned": len(closure_returned),
        "call_closure_recall": ratio(len(closure_returned), len(closure_targets)),
        "cross_file_closure_targets": len(cross_file_targets),
        "cross_file_closure_returned": len(cross_file_returned),
        "cross_file_closure_recall": ratio(len(cross_file_returned), len(cross_file_targets)),
        "full_graph_cross_file_targets": len(full_graph_cross_file_targets),
        "full_graph_cross_file_returned": len(full_graph_cross_file_returned),
        "full_graph_cross_file_recall": ratio(len(full_graph_cross_file_returned), len(full_graph_cross_file_targets)),
        "cross_file_edge_coread_targets": cross_file_edge_coread_targets,
        "cross_file_edge_coread_returned": cross_file_edge_coread_returned,
        "cross_file_edge_coread_recall": ratio(cross_file_edge_coread_returned, cross_file_edge_coread_targets),
        "unread_impl_files": unread_impl_files,
        "unread_callees": unread_callees,
        "unread_cross_file_callees": unread_cross_file_callees,
    }


_READ_CHUNK_LINES = 200


def _split_chunks(start_line: int, end_line: int, max_chunk: int = _READ_CHUNK_LINES) -> list[tuple[int, int]]:
    chunks: list[tuple[int, int]] = []
    cur = int(start_line)
    end = int(end_line)
    while cur <= end:
        hi = min(end, cur + max_chunk - 1)
        chunks.append((cur, hi))
        cur = hi + 1
    return chunks


def measure_target_symbol_recall(
    repo: Path,
    audit: dict | None,
    graph: dict,
    targets: list[tuple],
) -> dict:
    """Measure exact host-audited recall against independently pre-registered target symbols.

    Each target may be `(path, symbol)` (resolved via `graph`, matching either bare `symbol`
    or Rust `qualified_symbol` such as `Type::method`) or `(path, symbol, start_line, end_line)`
    (explicit span fallback for macro/preprocessor-split functions in partial-parse C files).
    """
    root = repo.resolve()
    functions = graph["functions"]
    files = graph["files"]
    by_pair: dict[tuple[str, str], dict] = {}
    for fn in functions.values():
        qual = fn.get("qualified_symbol")
        if qual:
            by_pair.setdefault((fn["path"], qual), fn)
        by_pair.setdefault((fn["path"], fn["symbol"]), fn)
    resolved: list[dict] = []
    unresolved: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for item in targets:
        rel, sym = item[0], item[1]
        key = (rel.replace("\\", "/").lstrip("./"), sym)
        if key in seen:
            continue
        seen.add(key)
        fn = by_pair.get(key)
        if fn is None and len(item) >= 4:
            finfo = files.get(key[0])
            if finfo and finfo.get("sha256"):
                fn = {
                    "id": f"{key[0]}:{int(item[2])}:{key[1]}",
                    "path": key[0],
                    "sha256": finfo["sha256"],
                    "symbol": key[1],
                    "start_line": int(item[2]),
                    "end_line": int(item[3]),
                    "scope": "function",
                }
        if fn is None:
            unresolved.append({"path": key[0], "symbol": key[1]})
        else:
            resolved.append(fn)
    checked = check_requirements(root, audit, resolved) if resolved else []
    returned = [fn for fn, chk in zip(resolved, checked) if chk["status"] == "returned"]
    missed = [{"path": fn["path"], "symbol": fn.get("qualified_symbol") or fn["symbol"]} for fn, chk in zip(resolved, checked) if chk["status"] != "returned"]
    total = len(resolved) + len(unresolved)
    return {
        "total_targets": total,
        "resolved_targets": len(resolved),
        "returned_targets": len(returned),
        "recall": round(len(returned) / total, 4) if total > 0 else None,
        "missed_targets": missed,
        "unresolved_targets": unresolved,
    }


PLANNER_POLICIES = (
    "evidence_state",
    "evidence_state_coalesced",
    "graph_hubs_only",
    "sequential_chunks",
    "random_unread",
)


def plan_coverage_closure(
    repo: Path,
    audit: dict | None,
    graph: dict,
    parsed: dict | None = None,
    *,
    max_ranges: int = 16,
    max_lines: int = 1200,
    planner_policy: str = "evidence_state",
    seed: int = 0,
    max_files_per_batch: int | None = None,
    coalesce_gap: int = 40,
) -> dict:
    """Select unread repository ranges within a line/range budget under a controlled planner policy.

    Every emitted range subtracts lines already returned in `audit` (so partially-read long
    functions advance to unread tail chunks instead of re-reading lines 1..200) and is chunked
    to <= 200 lines (matching MCP read_file's hard limit).

    Supported `planner_policy` modes (for single-factor controlled ablations):
      - `evidence_state` (default): 5-tier draft-citation + explored-anchor cross-file callee
        + zero-touch impl blind-spot + centrality scheduler.
      - `evidence_state_coalesced`: evidence-state priority with relatedness-clustered file
        batching (`max_files_per_batch`, default 4) and same-file contiguous <=200-line
        coalescing (eliminates interstitial Swiss-cheese micro-ranges while preserving
        cross-file callee dependencies).
      - `graph_hubs_only`: static symbol-graph fan-in/fan-out/branch centrality across all unread
        impl functions (ignores draft citations and explored-anchor conditional callees).
      - `sequential_chunks`: deterministic lexicographic path order in <=200-line unread chunks
        (ignores symbol graph and draft state).
      - `random_unread`: uniform random selection (`seed`) over unread <=200-line impl chunks
        (ignores symbol graph and draft state).
    """
    if planner_policy not in PLANNER_POLICIES:
        raise ValueError(f"Unknown planner_policy: {planner_policy!r} (expected one of {PLANNER_POLICIES})")
    root = repo.resolve()
    cov_parsed = parsed if planner_policy in {"evidence_state", "evidence_state_coalesced"} else None
    cov = measure_repo_read_coverage(root, audit, graph, parsed=cov_parsed)
    functions = graph["functions"]
    files = graph["files"]
    callers = graph["callers"]
    callees_map = graph["callees"]
    audit_files_map = {
        f["path"]: f
        for f in (audit or {}).get("files", [])
        if isinstance(f, dict) and isinstance(f.get("path"), str)
    }

    def _already_returned_lines(rel: str, expected_sha: str | None) -> set[int]:
        af = audit_files_map.get(rel)
        if not af:
            return set()
        if expected_sha is None:
            finfo = files.get(rel)
            if finfo and finfo.get("sha256"):
                expected_sha = finfo["sha256"]
            else:
                try:
                    p = (root / rel).resolve()
                    p.relative_to(root)
                    expected_sha = hashlib.sha256(p.read_bytes()).hexdigest()
                except (OSError, ValueError):
                    return set()
        if af.get("sha256") != expected_sha:
            return set()
        lines: set[int] = set()
        for rng in af.get("returned_ranges") or []:
            if isinstance(rng, (list, tuple)) and len(rng) == 2:
                lo_r, hi_r = int(rng[0]), int(rng[1])
                if hi_r >= lo_r >= 1:
                    lines.update(range(lo_r, hi_r + 1))
        return lines

    selected: list[dict] = []
    seen_keys: set[tuple[str, int, int]] = set()
    planned_lines_by_path: dict[str, set[int]] = {}
    used_lines = 0
    gap_counts = {
        "cited_incomplete": 0,
        "cross_file_callee_gap": 0,
        "same_file_callee_gap": 0,
        "uncovered_impl_hubs": 0,
        "partial_impl_hubs": 0,
    }

    def try_add(
        item: dict,
        tier: str,
        reason: str,
        *,
        already_override: set[int] | None = None,
    ) -> bool:
        nonlocal used_lines
        lo_all, hi_all = int(item["start_line"]), int(item["end_line"])
        if lo_all > hi_all:
            return False
        rel = item["path"]
        item_sha = item.get("sha256") or files.get(rel, {}).get("sha256")
        real_already = _already_returned_lines(rel, item_sha)
        base_already = real_already if already_override is None else already_override
        already = base_already | planned_lines_by_path.get(rel, set())
        unread_lines = sorted(set(range(lo_all, hi_all + 1)) - already)
        if not unread_lines:
            return False
        chunks: list[tuple[int, int]] = []
        for seg_lo, seg_hi in merge_ranges(unread_lines):
            chunks.extend(_split_chunks(seg_lo, seg_hi, _READ_CHUNK_LINES))
        added_any = False
        for lo, hi in chunks:
            if used_lines >= max_lines:
                break
            hi = min(hi, lo + max_lines - used_lines - 1)
            if already_override is not None and not (set(range(lo, hi + 1)) - real_already):
                continue
            key = (rel, lo, hi)
            if key in seen_keys:
                continue
            span_lines = hi - lo + 1
            if len(selected) >= max_ranges:
                break
            seen_keys.add(key)
            planned_lines_by_path.setdefault(rel, set()).update(range(lo, hi + 1))
            used_lines += span_lines
            gap_counts[tier] += 1
            selected.append({
                "path": rel,
                "sha256": item_sha,
                "start_line": lo,
                "end_line": hi,
                "symbol": item.get("qualified_symbol") or item.get("symbol", ""),
                "scope": item.get("scope", "function"),
                "priority_tier": tier,
                "reason": reason,
            })
            added_any = True
        return added_any

    unread_impl_set = set(cov["unread_impl_files"])

    if planner_policy == "sequential_chunks":
        for rel in sorted(f for f, info in files.items() if info["is_impl"] and info["total_lines"] > 0):
            if len(selected) >= max_ranges or used_lines >= max_lines:
                break
            finfo = files[rel]
            tier = "uncovered_impl_hubs" if rel in unread_impl_set else "partial_impl_hubs"
            try_add(
                {"path": rel, "sha256": finfo["sha256"], "start_line": 1,
                 "end_line": finfo["total_lines"], "symbol": "", "scope": "declared_lines"},
                tier,
                "静态路径顺序分块补读",
            )
        return {
            "planner_policy": planner_policy,
            "coverage_before": cov,
            "targets": selected,
            "gap_counts": gap_counts,
            "planned_lines": used_lines,
        }

    if planner_policy == "random_unread":
        cand_chunks: list[tuple[dict, str]] = []
        for rel in sorted(f for f, info in files.items() if info["is_impl"] and info["total_lines"] > 0):
            finfo = files[rel]
            already = _already_returned_lines(rel, finfo["sha256"])
            rem = sorted(set(range(1, finfo["total_lines"] + 1)) - already)
            tier = "uncovered_impl_hubs" if rel in unread_impl_set else "partial_impl_hubs"
            for seg_lo, seg_hi in merge_ranges(rem):
                for c_lo, c_hi in _split_chunks(seg_lo, seg_hi, _READ_CHUNK_LINES):
                    cand_chunks.append((
                        {"path": rel, "sha256": finfo["sha256"], "start_line": c_lo,
                         "end_line": c_hi, "symbol": "", "scope": "declared_lines"},
                        tier,
                    ))
        rng = random.Random(seed)
        rng.shuffle(cand_chunks)
        for item, tier in cand_chunks:
            if len(selected) >= max_ranges or used_lines >= max_lines:
                break
            try_add(item, tier, f"随机未读分块采样（seed={seed}）")
        return {
            "planner_policy": planner_policy,
            "coverage_before": cov,
            "targets": selected,
            "gap_counts": gap_counts,
            "planned_lines": used_lines,
        }

    if planner_policy == "graph_hubs_only":
        impl_fns = [fn for fn in functions.values() if files.get(fn["path"], {}).get("is_impl")]
        if impl_fns:
            checked_all = check_requirements(root, audit, impl_fns)
            unread_fns = [fn for fn, chk in zip(impl_fns, checked_all) if chk["status"] != "returned"]
            unread_fns.sort(key=lambda fn: (
                -len(callers.get(fn["id"], [])),
                -len(callees_map.get(fn["id"], [])),
                -fn["branch_points"],
                fn["lines"],
                fn["id"],
            ))
            for fn in unread_fns:
                if len(selected) >= max_ranges or used_lines >= max_lines:
                    break
                tier = "uncovered_impl_hubs" if fn["path"] in unread_impl_set else "partial_impl_hubs"
                try_add(fn, tier, f"静态调用图中心度优先（入度 {len(callers.get(fn['id'], []))}，出度 {len(callees_map.get(fn['id'], []))}）")
        for rel in sorted(f for f, info in files.items() if info["is_impl"] and info["total_lines"] > 0):
            if len(selected) >= max_ranges or used_lines >= max_lines:
                break
            finfo = files[rel]
            tier = "uncovered_impl_hubs" if rel in unread_impl_set else "partial_impl_hubs"
            try_add(
                {"path": rel, "sha256": finfo["sha256"], "start_line": 1,
                 "end_line": finfo["total_lines"], "symbol": "", "scope": "declared_lines"},
                tier,
                "静态图中心度兜底未读区段",
            )
        return {
            "planner_policy": planner_policy,
            "coverage_before": cov,
            "targets": selected,
            "gap_counts": gap_counts,
            "planned_lines": used_lines,
        }

    if planner_policy == "evidence_state_coalesced":
        tier_order = {
            "cited_incomplete": 0,
            "cross_file_callee_gap": 1,
            "uncovered_impl_hubs": 2,
            "same_file_callee_gap": 3,
            "partial_impl_hubs": 4,
        }
        cross_set = set(cov["unread_cross_file_callees"])
        same_callee_set = set(cov["unread_callees"]) - cross_set
        file_signals: dict[str, dict] = {}
        direct_read_map = _extract_direct_read_lines(audit)

        # Precompute per-file returned function counts to distinguish substantive reading from
        # shallow search-only hits without modifying real read receipts or historical coverage scores.
        impl_fns = [fn for fn in functions.values() if files.get(fn["path"], {}).get("is_impl")]
        checked_impl = check_requirements(root, audit, impl_fns) if impl_fns else []
        returned_fns_by_path: dict[str, int] = {}
        for fn, chk in zip(impl_fns, checked_impl):
            if chk["status"] == "returned":
                returned_fns_by_path[fn["path"]] = returned_fns_by_path.get(fn["path"], 0) + 1

        def _substantive_read_state(rel: str, finfo: dict, real_already: set[int]) -> tuple[set[int], bool]:
            """Return `(substantive_already_lines, is_unexplored_impl)` for scheduling only.

            Files seen exclusively via search/grep (0 direct-read lines) or only via sparse
            1..3-line fragments (<10% of file, <=5 lines, 0 complete functions) keep blind-spot
            priority and schedule contiguous chunks rather than 1-line slivers.
            """
            total_l = int(finfo["total_lines"])
            is_impl = bool(finfo["is_impl"])
            if not real_already:
                return set(), is_impl
            if len(real_already) >= total_l:
                return set(real_already), False
            has_returned_fn = returned_fns_by_path.get(rel, 0) > 0
            if direct_read_map is not None:
                direct_lines = direct_read_map.get(rel, set()) & real_already
                if not direct_lines:
                    return set(), is_impl
                is_sparse_direct = (
                    is_impl
                    and not has_returned_fn
                    and len(direct_lines) <= 5
                    and (len(direct_lines) / total_l) < 0.10
                )
                if is_sparse_direct:
                    return set(), True
                return direct_lines, False
            # Fallback when audit lacks tool-call provenance: treat isolated 1..3-line matches
            # covering <=5 lines and <10% of the file as shallow/search-like (even if a 1-line
            # helper function happens to sit on the matched line).
            segs = merge_ranges(sorted(real_already))
            max_seg = max((hi - lo + 1 for lo, hi in segs), default=0)
            if (
                is_impl
                and len(real_already) <= 5
                and max_seg <= 3
                and (len(real_already) / total_l) < 0.10
            ):
                return set(), True
            substantive = set()
            for lo, hi in segs:
                if (hi - lo + 1) >= 4 or (len(real_already) / total_l) >= 0.10:
                    substantive.update(range(lo, hi + 1))
            return (substantive if substantive else set(real_already)), False

        unexplored_impl_set: set[str] = set()
        search_only_or_sparse_files: list[str] = []
        substantive_touched_impl = 0
        total_impl_count = 0
        for rel, finfo in sorted(files.items()):
            if not finfo["is_impl"] or finfo["total_lines"] <= 0:
                continue
            total_impl_count += 1
            real_alr = _already_returned_lines(rel, finfo["sha256"])
            _sub_alr, is_unexp = _substantive_read_state(rel, finfo, real_alr)
            if is_unexp:
                unexplored_impl_set.add(rel)
                if real_alr:
                    search_only_or_sparse_files.append(rel)
            else:
                substantive_touched_impl += 1

        def _ensure_file(rel: str) -> dict | None:
            finfo = files.get(rel)
            if not finfo or finfo["total_lines"] <= 0:
                return None
            if rel in file_signals:
                return file_signals[rel]
            real_already = _already_returned_lines(rel, finfo["sha256"])
            real_unread = sorted(set(range(1, finfo["total_lines"] + 1)) - real_already)
            if not real_unread:
                return None
            substantive_already, is_unexp_impl = _substantive_read_state(rel, finfo, real_already)
            plan_unread = sorted(set(range(1, finfo["total_lines"] + 1)) - substantive_already)
            if not plan_unread:
                return None
            is_impl = bool(finfo["is_impl"])
            rec = {
                "path": rel,
                "sha256": finfo["sha256"],
                "total_lines": finfo["total_lines"],
                "is_impl": is_impl,
                "is_unread_impl": is_unexp_impl,
                "real_already": real_already,
                "substantive_already": substantive_already,
                "unread_lines": plan_unread,
                "unread_set": set(plan_unread),
                "tier_rank": 2 if is_unexp_impl else (4 if is_impl else 5),
                "cross_count": 0,
                "branch_sum": 0,
                "spans": [],  # (lo, hi, tier, sym, rank)
            }
            file_signals[rel] = rec
            return rec

        # 1. Draft-cited incomplete ranges (highest file priority).
        if parsed is not None:
            cited_reqs = read_requirements(root, parsed)
            for req in check_requirements(root, audit, cited_reqs):
                if req["status"] not in {"returned", "source_changed_or_unavailable", "unresolved_reference"}:
                    rec = _ensure_file(req["path"])
                    if rec is not None:
                        rec["tier_rank"] = min(rec["tier_rank"], 0)
                        rec["spans"].append((
                            int(req["start_line"]), int(req["end_line"]),
                            "cited_incomplete", req.get("qualified_symbol") or req.get("symbol", ""), 0,
                        ))

        # 2. Cross-file unread callees (impl unexplored -> rank 1, impl substantively touched -> rank 3, header -> rank 5).
        for fid in cov["unread_cross_file_callees"]:
            fn = functions[fid]
            rec = _ensure_file(fn["path"])
            if rec is None:
                continue
            rec["cross_count"] += 1
            rec["branch_sum"] += int(fn.get("branch_points") or 0)
            r_val = 1 if rec["is_unread_impl"] else (3 if rec["is_impl"] else 5)
            rec["tier_rank"] = min(rec["tier_rank"], r_val)
            rec["spans"].append((
                int(fn["start_line"]), int(fn["end_line"]),
                "cross_file_callee_gap", fn.get("qualified_symbol") or fn.get("symbol", ""), 1,
            ))

        # 3. Remaining unexplored impl files (zero-read + search-only/sparse blind-spot closure).
        for rel in sorted(unexplored_impl_set):
            rec = _ensure_file(rel)
            if rec is not None:
                rec["tier_rank"] = min(rec["tier_rank"], 2)

        # 4. Same-file unread callees & unread functions in impl files.
        for fid in same_callee_set:
            fn = functions[fid]
            rec = _ensure_file(fn["path"])
            if rec is None:
                continue
            rec["branch_sum"] += int(fn.get("branch_points") or 0)
            rec["spans"].append((
                int(fn["start_line"]), int(fn["end_line"]),
                "same_file_callee_gap", fn.get("qualified_symbol") or fn.get("symbol", ""), 3,
            ))

        if impl_fns:
            unread_impl_fns = [fn for fn, chk in zip(impl_fns, checked_impl) if chk["status"] != "returned"]
            unread_impl_fns.sort(key=lambda fn: (
                -len(callers.get(fn["id"], [])), -fn["branch_points"], fn["lines"], fn["id"],
            ))
            fn_added_per_file: dict[str, int] = {}
            for fn in unread_impl_fns:
                rec = _ensure_file(fn["path"])
                if rec is None:
                    continue
                rec["branch_sum"] += int(fn.get("branch_points") or 0)
                if fn_added_per_file.get(fn["path"], 0) < 6:
                    tier_nm = "uncovered_impl_hubs" if rec["is_unread_impl"] else "partial_impl_hubs"
                    rec["spans"].append((
                        int(fn["start_line"]), int(fn["end_line"]),
                        tier_nm, fn.get("qualified_symbol") or fn.get("symbol", ""), tier_order[tier_nm],
                    ))
                    fn_added_per_file[fn["path"]] = fn_added_per_file.get(fn["path"], 0) + 1

        # 5. Any partially-read impl files that still have unread lines outside parsed functions.
        for rel, finfo in sorted(files.items()):
            if finfo["is_impl"] and finfo["total_lines"] > 0 and rel not in file_signals:
                _ensure_file(rel)

        # Build undirected cross-file dependency adjacency for relatedness clustering.
        file_neighbors: dict[str, set[str]] = {}
        for caller_id, callee_ids in callees_map.items():
            cp = functions[caller_id]["path"]
            for cid in callee_ids:
                tp = functions[cid]["path"]
                if cp != tp:
                    file_neighbors.setdefault(cp, set()).add(tp)
                    file_neighbors.setdefault(tp, set()).add(cp)

        def _file_priority_key(rel: str) -> tuple:
            rec = file_signals[rel]
            return (rec["tier_rank"], -rec["cross_count"], -rec["branch_sum"], -len(rec["unread_lines"]), rel)

        batch_file_cap = 4 if max_files_per_batch is None else max(1, int(max_files_per_batch))
        remaining_cands = set(file_signals.keys())
        chosen_files: list[str] = []

        # Always include cited_incomplete files first (up to batch_file_cap).
        cited_files = sorted((r for r in remaining_cands if file_signals[r]["tier_rank"] == 0), key=_file_priority_key)
        for rel in cited_files[:batch_file_cap]:
            chosen_files.append(rel)
            remaining_cands.remove(rel)

        while len(chosen_files) < batch_file_cap and remaining_cands:
            if not chosen_files:
                nxt = min(remaining_cands, key=_file_priority_key)
            else:
                chosen_neighbors: set[str] = set()
                for cf in chosen_files:
                    chosen_neighbors.update(file_neighbors.get(cf, ()))
                chosen_dirs = {str(Path(cf).parent) for cf in chosen_files}
                nxt = min(
                    remaining_cands,
                    key=lambda r: (
                        1 if file_signals[r]["tier_rank"] >= 5 else 0,
                        0 if (file_signals[r]["tier_rank"] <= 3 or file_signals[r]["spans"]) else 1,
                        0 if file_signals[r]["tier_rank"] <= 3 else 1,
                        0 if r in chosen_neighbors else 1,
                        0 if str(Path(r).parent) in chosen_dirs else 1,
                        _file_priority_key(r),
                    ),
                )
            chosen_files.append(nxt)
            remaining_cands.remove(nxt)

        gap_lim = max(0, int(coalesce_gap))
        max_chunks_large_file = 3

        def _annotate_chunk(rec: dict, lo: int, hi: int) -> tuple[str, str, str]:
            overlapping = [
                sp for sp in rec["spans"]
                if sp[0] <= hi and lo <= sp[1]
            ]
            if overlapping:
                overlapping.sort(key=lambda sp: (sp[4], sp[0]))
                best_tier = overlapping[0][2]
                syms = list(dict.fromkeys(sp[3] for sp in overlapping if sp[3]))[:4]
                sym_str = ",".join(syms)
                if best_tier == "cited_incomplete":
                    reason = f"同文件连续合并（含草稿已引用缺口：{sym_str or f'{lo}-{hi}'}）"
                elif best_tier == "cross_file_callee_gap":
                    reason = f"同文件连续合并（含跨文件被调函数：{sym_str or f'{lo}-{hi}'}）"
                else:
                    reason = f"同文件连续合并读取（覆盖关键符号：{sym_str}）" if sym_str else f"同文件连续合并读取（{lo}-{hi}）"
                return best_tier, sym_str, reason
            default_tier = "uncovered_impl_hubs" if rec["is_unread_impl"] else "partial_impl_hubs"
            return default_tier, "", f"同文件连续合并读取（共 {rec['total_lines']} 行）"

        selected_file_order: list[str] = []
        for rel in chosen_files:
            if len(selected) >= max_ranges or used_lines >= max_lines:
                break
            rec = file_signals[rel]
            unread_segs = merge_ranges(rec["unread_lines"])
            planned_chunks: list[tuple[int, int]] = []

            if len(rec["unread_lines"]) <= 400:
                for seg_lo, seg_hi in unread_segs:
                    planned_chunks.extend(_split_chunks(seg_lo, seg_hi, _READ_CHUNK_LINES))
            else:
                # Project priority spans onto contiguous unread segments, coalesce nearby spans,
                # and expand tiny anchors inside their unread segment up to _READ_CHUNK_LINES.
                seg_anchors: dict[tuple[int, int], list[tuple[int, int, int]]] = {}
                for sp_lo, sp_hi, _t, _s, sp_rank in rec["spans"]:
                    for seg_lo, seg_hi in unread_segs:
                        ov_lo = max(sp_lo, seg_lo)
                        ov_hi = min(sp_hi, seg_hi)
                        if ov_lo <= ov_hi:
                            seg_anchors.setdefault((seg_lo, seg_hi), []).append((ov_lo, ov_hi, sp_rank))
                expanded_lines: set[int] = set()
                candidate_windows: list[tuple[int, int, int]] = []  # (min_rank, lo, hi)
                for (seg_lo, seg_hi), anchors in seg_anchors.items():
                    anchors.sort(key=lambda a: (a[0], a[1]))
                    merged_anc: list[list[int]] = []
                    for a_lo, a_hi, a_rank in anchors:
                        if (merged_anc
                                and a_lo - merged_anc[-1][1] - 1 <= gap_lim
                                and max(merged_anc[-1][1], a_hi) - merged_anc[-1][0] + 1 <= _READ_CHUNK_LINES):
                            merged_anc[-1][1] = max(merged_anc[-1][1], a_hi)
                            merged_anc[-1][2] = min(merged_anc[-1][2], a_rank)
                        else:
                            merged_anc.append([a_lo, a_hi, a_rank])
                    for c_lo, c_hi, c_rank in merged_anc:
                        span_len = c_hi - c_lo + 1
                        if span_len < _READ_CHUNK_LINES and rec["is_impl"]:
                            need = _READ_CHUNK_LINES - span_len
                            before_pad = need // 2
                            after_pad = need - before_pad
                            new_lo = max(seg_lo, c_lo - before_pad)
                            leftover_before = (c_lo - before_pad) - new_lo
                            new_hi = min(seg_hi, c_hi + after_pad + max(0, -leftover_before))
                            # If hit seg_hi early, shift start earlier inside seg_lo..seg_hi.
                            cur_len = new_hi - new_lo + 1
                            if cur_len < _READ_CHUNK_LINES and new_lo > seg_lo:
                                new_lo = max(seg_lo, new_hi - _READ_CHUNK_LINES + 1)
                            c_lo, c_hi = new_lo, new_hi
                        candidate_windows.append((c_rank, c_lo, c_hi))

                # Keep highest-priority windows first, up to max_chunks_large_file chunks.
                candidate_windows.sort(key=lambda w: (w[0], w[1]))
                chunk_budget_lines = max_chunks_large_file * _READ_CHUNK_LINES
                for _w_rank, w_lo, w_hi in candidate_windows:
                    if len(expanded_lines) >= chunk_budget_lines:
                        break
                    for ln in range(w_lo, w_hi + 1):
                        if ln in rec["unread_set"]:
                            expanded_lines.add(ln)
                            if len(expanded_lines) >= chunk_budget_lines:
                                break
                if not expanded_lines:
                    for seg_lo, seg_hi in unread_segs:
                        for ln in range(seg_lo, seg_hi + 1):
                            expanded_lines.add(ln)
                            if len(expanded_lines) >= chunk_budget_lines:
                                break
                        if len(expanded_lines) >= chunk_budget_lines:
                            break
                for m_lo, m_hi in merge_ranges(sorted(expanded_lines)):
                    planned_chunks.extend(_split_chunks(m_lo, m_hi, _READ_CHUNK_LINES))
                planned_chunks = planned_chunks[:max_chunks_large_file]

            file_emitted = False
            for lo, hi in planned_chunks:
                if len(selected) >= max_ranges or used_lines >= max_lines:
                    break
                tier, sym_str, reason = _annotate_chunk(rec, lo, hi)
                if try_add(
                    {
                        "path": rel,
                        "sha256": rec["sha256"],
                        "start_line": lo,
                        "end_line": hi,
                        "symbol": sym_str,
                        "scope": "declared_lines",
                    },
                    tier,
                    reason,
                    already_override=rec["substantive_already"],
                ):
                    file_emitted = True
            if file_emitted:
                selected_file_order.append(rel)

        substantive_impl_recall = (
            round(substantive_touched_impl / total_impl_count, 4) if total_impl_count > 0 else None
        )
        return {
            "planner_policy": planner_policy,
            "coverage_before": cov,
            "targets": selected,
            "selected_files": selected_file_order,
            "search_only_or_sparse_files": search_only_or_sparse_files,
            "substantive_impl_touch_recall": substantive_impl_recall,
            "gap_counts": gap_counts,
            "planned_lines": used_lines,
        }

    # Default `evidence_state` policy:
    # Tier 1: cited ranges in draft that were not completely returned.
    if parsed is not None:
        cited_reqs = read_requirements(root, parsed)
        for req in check_requirements(root, audit, cited_reqs):
            if req["status"] not in {"returned", "source_changed_or_unavailable", "unresolved_reference"}:
                try_add(req, "cited_incomplete", "草稿已引用但尚未完整读取")

    # Tier 2a: unread cross-file direct callees inside UNREAD implementation files first
    # (simultaneously closes cross-file edges AND opens zero-coverage blind-spot files).
    cross_set = set(cov["unread_cross_file_callees"])
    callee_rank = lambda fid: (-len(callers.get(fid, [])), -functions[fid]["branch_points"], functions[fid]["lines"], fid)
    cross_impl_unread = [
        fid for fid in cov["unread_cross_file_callees"]
        if files.get(functions[fid]["path"], {}).get("is_impl") and functions[fid]["path"] in unread_impl_set
    ]
    cross_impl_touched = [
        fid for fid in cov["unread_cross_file_callees"]
        if files.get(functions[fid]["path"], {}).get("is_impl") and functions[fid]["path"] not in unread_impl_set
    ]
    cross_hdr = [fid for fid in cov["unread_cross_file_callees"] if not files.get(functions[fid]["path"], {}).get("is_impl")]
    for fid in sorted(cross_impl_unread, key=callee_rank):
        fn = functions[fid]
        try_add(fn, "cross_file_callee_gap", f"已读函数的跨文件未触达实现被调函数（被 {len(callers.get(fid, []))} 处调用）")

    # Tier 3: remaining unread implementation files (eliminate 100% blind spots BEFORE secondary
    # callees in already-touched utility files such as string.c or header inline helpers).
    for rel in cov["unread_impl_files"]:
        finfo = files[rel]
        if finfo["total_lines"] <= 0:
            continue
        if finfo["total_lines"] <= 400:
            try_add(
                {"path": rel, "sha256": finfo["sha256"], "start_line": 1,
                 "end_line": finfo["total_lines"], "symbol": "", "scope": "declared_lines"},
                "uncovered_impl_hubs",
                f"未覆盖的实现文件（共 {finfo['total_lines']} 行）",
            )
        else:
            file_fns = [fn for fn in functions.values() if fn["path"] == rel]
            file_fns.sort(key=lambda fn: (-len(callers.get(fn["id"], [])), -fn["branch_points"], fn["start_line"]))
            added = 0
            for fn in file_fns[:3]:
                if try_add(fn, "uncovered_impl_hubs", f"未覆盖实现文件的核心函数（分支数 {fn['branch_points']}）"):
                    added += 1
            if not added:
                try_add(
                    {"path": rel, "sha256": finfo["sha256"], "start_line": 1,
                     "end_line": min(_READ_CHUNK_LINES, finfo["total_lines"]), "symbol": "", "scope": "declared_lines"},
                    "uncovered_impl_hubs",
                    "未覆盖实现文件（首段 200 行）",
                )

    # Tier 4: cross-file callees in already-touched impl files, header helpers, then same-file callees.
    for fid in sorted(cross_impl_touched, key=callee_rank):
        fn = functions[fid]
        try_add(fn, "cross_file_callee_gap", f"已读函数的跨文件实现被调函数（被 {len(callers.get(fid, []))} 处调用）")
    for fid in sorted(cross_hdr, key=callee_rank):
        fn = functions[fid]
        try_add(fn, "cross_file_callee_gap", f"已读函数的跨文件头文件辅助函数（被 {len(callers.get(fid, []))} 处调用）")
    for fid in sorted((f for f in cov["unread_callees"] if f not in cross_set), key=callee_rank):
        fn = functions[fid]
        try_add(fn, "same_file_callee_gap", f"已读函数的同文件被调函数（分支数 {fn['branch_points']}）")

    # Tier 5: remaining unread functions in partially-read implementation files, ranked by centrality.
    if len(selected) < max_ranges and used_lines < max_lines:
        fn_list = [fn for fn in functions.values() if files.get(fn["path"], {}).get("is_impl") and fn["path"] not in unread_impl_set]
        if fn_list:
            checked_rem = check_requirements(root, audit, fn_list)
            unread_rem = [fn for fn, chk in zip(fn_list, checked_rem) if chk["status"] != "returned"]
            unread_rem.sort(key=lambda fn: (-len(callers.get(fn["id"], [])), -fn["branch_points"], fn["lines"], fn["id"]))
            for fn in unread_rem:
                if len(selected) >= max_ranges or used_lines >= max_lines:
                    break
                try_add(fn, "partial_impl_hubs", f"已触达实现文件的未读核心函数（被 {len(callers.get(fn['id'], []))} 处调用）")

    return {
        "planner_policy": planner_policy,
        "coverage_before": cov,
        "targets": selected,
        "gap_counts": gap_counts,
        "planned_lines": used_lines,
    }
