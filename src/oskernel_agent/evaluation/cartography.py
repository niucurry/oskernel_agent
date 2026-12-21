"""Multi-resolution repository cartography and full-repository highlight census.

General-purpose C/Rust entry discovery and module-level project mechanism scanning
without repository-specific symbol hardcoding.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from .authorization import Authority, project_delta
from .decisions import attribution

# Standard POSIX / UNIX / Linux ABI syscall family equivalences.
ABI_FAMILIES: dict[str, tuple[str, ...]] = {
    "execve": ("exec", "execveat", "do_execve"),
    "execveat": ("execve", "exec"),
    "exec": ("execve", "execveat"),
    "openat": ("open", "openat2"),
    "open": ("openat",),
    "unlinkat": ("unlink",),
    "unlink": ("unlinkat",),
    "mkdirat": ("mkdir",),
    "mkdir": ("mkdirat",),
    "fstat": ("stat", "newfstatat", "fstatat"),
    "fstatat": ("fstat", "stat", "newfstatat"),
    "stat": ("fstat", "fstatat", "newfstatat"),
    "dup3": ("dup2", "dup"),
    "dup2": ("dup3", "dup"),
    "dup": ("dup2", "dup3"),
    "pipe2": ("pipe",),
    "pipe": ("pipe2",),
    "wait4": ("waitpid", "wait", "waitid"),
    "waitpid": ("wait4", "wait"),
    "wait": ("waitpid", "wait4"),
    "getdents64": ("getdents",),
    "getdents": ("getdents64",),
    "mmap2": ("mmap",),
    "mmap": ("mmap2",),
    "clone": ("fork", "clone3"),
    "fork": ("clone",),
    "nanosleep": ("clock_nanosleep", "sleep"),
    "clock_nanosleep": ("nanosleep", "sleep"),
    "exit_group": ("exit",),
    "exit": ("exit_group",),
    "getcpu": ("sched_getcpu",),
}

DOMAIN_DIRS: dict[str, tuple[str, ...]] = {
    "filesystem": ("fs", "vfs", "file", "inode", "dentry", "procfs", "ext4", "fat"),
    "memory": ("mm", "mem", "vm", "page", "frame", "alloc"),
    "process": ("task", "proc", "process", "thread", "exec"),
    "scheduler": ("sched", "task", "proc", "manager", "cpu"),
    "ipc": ("ipc", "pipe", "signal", "shm", "futex", "sync"),
    "syscall": ("syscall", "sys", "time", "timer"),
    "device": ("driver", "drivers", "device", "devices", "dev", "tty", "uart", "console", "sbi", "virtio", "block"),
    "architecture": ("arch", "trap", "boot", "entry", "riscv", "loongarch", "hal", "irq", "interrupt", "timer"),
    "synchronization": ("sync", "lock", "mutex", "futex", "pipe", "fs", "task"),
}

DOMAIN_BASE_ITEMS: dict[str, str] = {
    "memory": "MM07",
    "filesystem": "FS14",
    "scheduler": "SC05",
    "synchronization": "CC01",
    "ipc": "IP01",
    "process": "PR02",
}

_DISPATCH_ARM = re.compile(
    r"(?:case\s+SYS_|\[SYS_|Sysno::|SYSCALL_|Syscall::|SyscallId::|SYS_)([A-Za-z0-9_]+)"
    r"\s*(?::(?!:)|\]\s*=|=>)\s*(?:\{\s*)?"
    r"(?:(?:return|let\s+\w+\s*=)\s+)?"
    r"(?:(?:Some|Ok)\s*\(\s*)?"
    r"(?:\w+::)*&?([A-Za-z_]\w*)\s*(?:\(|[,};])",
    re.I,
)

_ATTR_ENTRY = re.compile(
    r"#\[\s*(?:[\w:]+::)?(?:arch_interrupt|interrupt|exception|no_mangle|export_name|main)\b|"
    r'\bextern\s+"C"\s+fn\b'
)

_STOP_STEMS = {"sys", "do", "handle", "init", "get", "set", "new", "run", "raw"}


def expand_entry_names(entries: tuple[str, ...], anchor: str, dispatch_map: dict[str, list[str]]) -> list[str]:
    """Expand canonical standard entry symbols across POSIX/Linux ABI families and dispatch tables."""
    names = list(entries)
    for raw in entries:
        if "::" in raw:
            continue
        stem = raw[4:] if raw.startswith("sys_") else raw
        low = stem.lower()
        variants = [low, *ABI_FAMILIES.get(low, ())]
        for v in variants:
            if anchor == "dispatch" or raw.startswith("sys_"):
                for prefix in ("sys_", "syscall_", "do_sys_", "__sys_", "k"):
                    cand = prefix + v
                    if cand not in names:
                        names.append(cand)
                for mapped in dispatch_map.get(v, ()):
                    if mapped not in names:
                        names.append(mapped)
            else:
                if v not in names:
                    names.append(v)
    return names


def extract_dispatch_aliases(sources) -> dict[str, list[str]]:
    """Recover syscall handler aliases across C switch/array tables and Rust match arms."""
    result: dict[str, list[str]] = {}
    for path, (origin, _) in sources.origins.items():
        if origin == "third_party":
            continue
        code = "\n".join(sources.clean(path))
        for key, target in _DISPATCH_ARM.findall(code):
            if target.lower() in {"none", "err", "ok", "some", "enosys", "einval"}:
                continue
            bucket = result.setdefault(key.lower(), [])
            if target not in bucket:
                bucket.append(target)
    return result


def crate_root(path: str) -> str:
    """Identify the enclosing crate/subproject prefix (e.g. 'os/src/' or 'kernel/')."""
    if "/src/" in path:
        return path.partition("/src/")[0] + "/src/"
    parts = PurePosixPath(path).parts
    return parts[0] + "/" if len(parts) > 1 else ""


def _clean_file_text(sources, path: str) -> str:
    cache = getattr(sources, "_v2_file_text", None)
    if cache is None:
        cache = {}
        sources._v2_file_text = cache
    if path not in cache:
        cache[path] = "\n".join(sources.clean(path))
    return cache[path]


_USE_STMT = re.compile(r"(?m)^\s*(?:pub\s+)?use\s+([^;]+);")


def _parsed_imports(sources, path: str) -> set[str]:
    cache = getattr(sources, "_v2_imports_cache", None)
    if cache is None:
        cache = {}
        sources._v2_imports_cache = cache
    if path not in cache:
        tokens: set[str] = set()
        if path.endswith(".rs"):
            text = _clean_file_text(sources, path)
            for clause in _USE_STMT.findall(text):
                tokens.update(re.findall(r"[A-Za-z_]\w*", clause))
        cache[path] = tokens
    return cache[path]


def deshadow_candidates(sources, caller_path: str, name: str, candidates: list[dict], line_text: str = "") -> list[dict]:
    """Resolve ambiguity caused by vendor/third-party crates or sibling drivers defining same-named functions."""
    if len(candidates) <= 1:
        return candidates
    local = [f for f in candidates if f["file"] == caller_path]
    if len(local) == 1:
        return local

    caller_origin = sources.origins[caller_path][0]
    root = crate_root(caller_path)

    # Fast O(1) Rust import matching via pre-tokenized `use` statements
    if caller_path.endswith(".rs"):
        use_tokens = _parsed_imports(sources, caller_path)
        if use_tokens:
            non_tp_cands = (
                [f for f in candidates if sources.origins[f["file"]][0] != "third_party"]
                if caller_origin != "third_party"
                else candidates
            )
            pool = non_tp_cands or candidates
            if len(pool) <= 24:
                imported = []
                for fn in pool:
                    stem = PurePosixPath(fn["file"]).stem
                    if stem != "mod" and stem in use_tokens:
                        imported.append(fn)
                    else:
                        parts = PurePosixPath(fn["file"]).with_suffix("").parts
                        if len(parts) >= 2 and parts[-2] not in {"src", "mod", "lib"} and parts[-2] in use_tokens:
                            imported.append(fn)
                if len(imported) == 1:
                    return imported

    # Filter out third_party vendor definitions when calling from non-third-party kernel code
    if caller_origin != "third_party":
        same_crate = [
            f for f in candidates
            if root and f["file"].startswith(root) and sources.origins[f["file"]][0] != "third_party"
        ]
        if len(same_crate) == 1:
            return same_crate
        proj_only = [f for f in candidates if sources.origins[f["file"]][0] == "project"]
        if len(proj_only) == 1:
            return proj_only
        non_tp = [f for f in candidates if sources.origins[f["file"]][0] != "third_party"]
        if len(non_tp) == 1:
            return non_tp
    return candidates


def _entry_stems(item) -> set[str]:
    tokens = {h.lower() for h in item.hints if len(h) >= 3}
    for e in item.entries:
        clean = e.split("::")[-1]
        for part in re.split(r"[^A-Za-z0-9]+", clean):
            low = part.lower()
            if len(low) >= 3 and low not in _STOP_STEMS:
                tokens.add(low)
    return tokens


def _project_method_sites(sources) -> dict[str, tuple]:
    cache = getattr(sources, "_v2_method_sites", None)
    if cache is not None:
        return cache
    sites: dict[str, tuple] = {}
    rx = re.compile(r"\.\s*([A-Za-z_]\w{3,})\s*\(")
    for p, (orig, _) in sources.origins.items():
        if orig != "project" or not p.endswith(".rs"):
            continue
        for idx, line in enumerate(sources.clean(p), 1):
            if "." not in line:
                continue
            for m in rx.finditer(line):
                nm = m.group(1)
                if nm not in sites:
                    sites[nm] = (sources.span(p, idx, idx),)
    sources._v2_method_sites = sites
    return sites


def _attachment_span(sources, fn: dict):
    """Verify a candidate function is genuinely attached to kernel execution or interrupt entry."""
    path, start = fn["file"], fn["start_line"]
    name = fn["name"]
    origin = sources.origins[path][0]
    if (path, name, start) in sources.index.entry_root_fns:
        return (sources.span(path, start, start),)
    raw_lines = sources.index.files[path]
    header_window = "\n".join(raw_lines[max(0, start - 4) : min(len(raw_lines), start + 1)])
    if origin == "project" and _ATTR_ENTRY.search(header_window):
        return (sources.span(path, max(1, start - 1), start),)
    for ref in (*sources.index.callers.get(name, ()), *sources.index.address_taken_refs.get(name, ())):
        cpath, cline = ref["file"], ref["line"]
        if cpath == path and fn["start_line"] <= cline <= fn["end_line"]:
            continue
        if sources.origins[cpath][0] == "project":
            cleaned = sources.clean(cpath)
            if 1 <= cline <= len(cleaned) and name in cleaned[cline - 1]:
                return (sources.span(cpath, cline, cline),)
    if path.endswith(".rs") and len(name) >= 4:
        hit = _project_method_sites(sources).get(name)
        if hit:
            return hit
    return ()


def _eligible_functions(sources) -> list[tuple[dict, str, str]]:
    cache = getattr(sources, "_v2_eligible_fns", None)
    if cache is not None:
        return cache
    out = []
    for defs in sources.index.definitions.values():
        for fn in defs:
            if fn.get("kind") != "fn" or fn.get("in_disabled_or_test") or not fn.get("brace_closed", True):
                continue
            path = fn["file"]
            origin = sources.origins.get(path, ("third_party", ""))[0]
            if origin != "third_party":
                out.append((fn, path, origin))
    sources._v2_eligible_fns = out
    return out


def discover_entries(item, sources, limit: int = 3):
    """Deterministic structural cartography fallback when exact symbol roots are absent."""
    stems = _entry_stems(item)
    dom_dirs = DOMAIN_DIRS.get(item.domain, ())
    allow_unknown_origin = item.domain in {"device", "architecture"}
    scored = []

    for fn, path, origin in _eligible_functions(sources):
        if origin == "unknown" and not allow_unknown_origin:
            continue
        name_low = fn["name"].lower()
        path_low = path.lower()
        path_parts = {p.lower() for p in PurePosixPath(path).with_suffix("").parts}

        stem_hits = sum(1 for t in stems if t in name_low)
        path_hits = sum(1 for t in stems if t in path_low)
        dom_hit = int(bool(path_parts & set(dom_dirs)) or any(d in path_low for d in dom_dirs))
        if stem_hits == 0 and (path_hits == 0 or not dom_hit):
            continue

        lines = sources.clean(path)
        body = "\n".join(lines[fn["start_line"] - 1 : fn["end_line"]])
        if len(body.strip()) < 20:
            continue

        clause_hits = sum(1 for ck in item.checks if ck.positive.search(body))
        if clause_hits < len(item.checks):
            callee_names = set(re.findall(r"\b([A-Za-z_]\w{2,})\s*\(", body))
            for cname in list(callee_names)[:16]:
                for cfn in sources.index.definitions.get(cname, ())[:3]:
                    if cfn.get("kind") == "fn" and sources.origins.get(cfn["file"], ("third_party",))[0] != "third_party":
                        cbody = "\n".join(
                            sources.clean(cfn["file"])[cfn["start_line"] - 1 : cfn["end_line"]]
                        )
                        clause_hits = max(
                            clause_hits,
                            sum(
                                1
                                for ck in item.checks
                                if ck.positive.search(body) or ck.positive.search(cbody)
                            ),
                        )
        if clause_hits == 0 and stem_hits < 2:
            continue

        route = _attachment_span(sources, fn)
        if not route:
            continue

        score = (
            clause_hits * 10
            + stem_hits * 4
            + dom_hit * 3
            + min(path_hits, 3)
            + (2 if origin == "project" else 0)
        )
        scored.append((score, fn["file"], fn["start_line"], fn, route))

    scored.sort(key=lambda x: (-x[0], x[1], x[2]))
    seen = set()
    results = []
    for _, path, start, fn, route in scored:
        if (path, start) in seen:
            continue
        seen.add((path, start))
        results.append((fn, route))
        if len(results) >= limit:
            break
    return results


_MECHANISM_TOKENS = re.compile(
    r"\b(?:cache|dcache|lru|cow|copy_on_write|steal|balance|migrate|reclaim|swap|"
    r"prefetch|radix|rcu|seqlock|rwlock|wait_queue|wake|futex|ring_buffer|zero_copy|buddy|slab)\w*",
    re.I,
)


def scan_repo_merits(sources, items: dict[str, dict], existing_merits: list[dict], reviewer, max_modules: int = 3) -> list[dict]:
    """Full-repository open highlight census over uncovered high-substance project modules."""
    if not reviewer:
        return []
    covered_files = {
        e["ref"].rsplit(":", 1)[0]
        for m in existing_merits
        for e in m.get("evidence", ())
    }
    candidates = []
    for fn, path, origin in _eligible_functions(sources):
        if origin != "project" or path in covered_files:
            continue
        span_len = fn["end_line"] - fn["start_line"] + 1
        if span_len < 14 or span_len > 220:
            continue
        path_low = path.lower()
        domain = next(
            (d for d, dirs in DOMAIN_DIRS.items() if any(seg in path_low for seg in dirs)),
            None,
        )
        base_id = DOMAIN_BASE_ITEMS.get(domain or "")
        if not base_id or items.get(base_id, {}).get("status") != "implemented":
            continue
        body = "\n".join(sources.clean(path)[fn["start_line"] - 1 : fn["end_line"]])
        mech_hits = len(set(m.lower() for m in _MECHANISM_TOKENS.findall(fn["name"] + " " + body)))
        if mech_hits < 2:
            continue
        route = _attachment_span(sources, fn)
        if not route:
            continue
        span = sources.span(path, fn["start_line"], min(fn["end_line"], fn["start_line"] + 90))
        from dataclasses import asdict
        if not project_delta([asdict(span)], sources):
            continue
        candidates.append((-mech_hits, path, fn["start_line"], base_id, fn, route))

    candidates.sort()
    chosen_files = set()
    discovered = []
    for _, path, _, base_id, fn, route in candidates:
        if path in chosen_files or len(chosen_files) >= max_modules:
            continue
        block = sources._block(fn, route)
        if not block:
            continue
        chosen_files.add(path)
        proposal = reviewer.propose_module_merit(
            base_id=base_id,
            base_standard=items[base_id],
            sources=sources,
            block=block,
            existing_names=[m["name"] for m in existing_merits + discovered],
        )
        if proposal and attribution(proposal["evidence"], sources) == "credited" and project_delta(proposal["evidence"], sources):
            discovered.append(proposal)
    return discovered
