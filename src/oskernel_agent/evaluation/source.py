"""Find attached implementations, retaining library paths and provenance for each span."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from functools import cached_property
from importlib.util import find_spec
from pathlib import Path, PurePosixPath

from ..analysis.source_evidence import _strip_c_comments_preserving_code_lines
from ..audit.repo_index import FrozenRepoIndex, _COMMON_METHOD_NAMES
from ..comparison.report.libraries import discover_library_context, match_library
from ..paths import PROJECT_ROOT
from .standard import Item

_STRING = re.compile(r'"(?:\\.|[^"\\])*"')
_CALL = re.compile(r"(?<![.>])\b([A-Za-z_]\w{2,})\s*\(")
_METHOD = re.compile(r"\.\s*([A-Za-z_]\w{2,})\s*\(")
_DISPATCH = re.compile(r"\b(?:case|SYS_\w+|Sysno|\w*syscall\w*|\w*dispatch\w*)\b|=>")
_STUB = re.compile(
    r"(?:return\s+)?(?:-?(?:ENOSYS|EOPNOTSUPP|ENOTSUP)|"
    r"Err\([\w:]*?(?:Unsupported|NotImplemented|OperationNotSupported|ENOSYS)\)|"
    r'(?:unimplemented|todo)!\(\s*(?:"")?\s*\))\s*;?'
)


@dataclass(frozen=True)
class Source:
    ref: str
    origin: str
    library: str
    text: str


@dataclass
class Block:
    path: str
    line: int
    name: str
    body: str
    chain: tuple[Source, ...]
    entry: tuple[str, int] = ("", 0)
    guards: tuple[tuple[str, str], ...] = ()
    depth: int = 0

    @cached_property
    def flow(self):
        from .control import Flow

        return Flow(self)

    @cached_property
    def code(self) -> str:
        # Keep newlines so that matches in stripped code retain their physical line numbers.
        return _STRING.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), self.body)

    @property
    def stub(self) -> bool:
        return bool(_STUB.fullmatch(self.code.strip()))

    def line_at(self, offset: int) -> int:
        return self.line + self.body.count("\n", 0, offset)


class Sources:
    def __init__(self, repo: Path, ownership: dict[str, str] | None = None):
        self.repo = repo.resolve()
        self.index = FrozenRepoIndex(repo, include_dependencies=True)
        if not self.index.files:
            raise ValueError("仓库中没有可索引的 C/Rust 源文件")
        self._clean = {}
        self.ownership = {} if ownership is None else ownership
        if not isinstance(self.ownership, dict) or any(
            not isinstance(prefix, str)
            or not prefix
            or PurePosixPath(prefix).is_absolute()
            or ".." in PurePosixPath(prefix).parts
            or kind not in ("third_party", "unknown", "project")
            for prefix, kind in self.ownership.items()
        ):
            raise ValueError("来源映射应为相对目录或文件到 project / third_party / unknown 的对象")
        registry = PROJECT_ROOT / "config/libraries.yaml"
        if not find_spec("yaml"):
            # Use the comparison subsystem's built-in registry in stdlib-only installs.
            registry = registry.with_suffix(".builtin")
        context = discover_library_context(repo, path=str(registry))
        self.origins = {}
        prefixes = sorted(self.ownership, key=len, reverse=True)
        for path, lines in self.index.files.items():
            library = match_library(path, path=str(registry), context=context)
            parts = {s.lower() for s in PurePosixPath(path).parts[:-1]}
            if not library and parts & {"deps", "dependencies", "third-party", "vendored"}:
                library = "dependency"
            if not library and re.search(r"@addtogroup\s+lwext4\b", "\n".join(lines[:80]), re.I):
                library = "lwext4"
            kind = "third_party" if library else "project"
            if not library and parts & {"lib", "libs", "upstream", "packages"}:
                kind = "unknown"
            # External annotations may demote any path. Known libraries cannot be
            # promoted by a broad project annotation.
            for prefix in prefixes:
                if path == prefix or path.startswith(prefix.rstrip("/") + "/"):
                    if not library:
                        kind = self.ownership[prefix]
                    break
            self.origins[path] = kind, library or ""
        self.snapshot = {
            "tree_sha256": self.index.tree_sha256,
            "origins_sha256": hashlib.sha256(
                json.dumps(self.origins, sort_keys=True).encode()
            ).hexdigest(),
            "files": len(self.origins),
            "third_party_files": sum(o == "third_party" for o, _ in self.origins.values()),
            "unknown_files": sum(o == "unknown" for o, _ in self.origins.values()),
        }

    def clean(self, path: str) -> list[str]:
        if path not in self._clean:
            lines = self.index.files[path]
            out = [""] * len(lines)
            disabled = self.index.disabled_or_test_lines.get(path, set())
            for i, line in _strip_c_comments_preserving_code_lines(
                lines, nested_block=path.endswith(".rs")
            ):
                if i + 1 not in disabled and not line.lstrip().startswith("#"):
                    out[i] = line
            self._clean[path] = out
        return self._clean[path]

    def span(self, path: str, low: int, high: int) -> Source:
        return Source(
            f"{path}:{low}-{high}",
            *self.origins[path],
            "\n".join(self.index.files[path][low - 1 : high]),
        )

    def contribution(self, proof: dict) -> tuple[str, str]:
        """Check the cited lines, not a model's description of their ownership."""
        path, span = proof["ref"].rsplit(":", 1)
        lo, hi = map(int, span.split("-"))
        code = _STRING.sub('""', "\n".join(self.clean(path)[lo - 1 : hi]))
        origin = self.origins[path][0]
        if origin == "project":
            # A local call site alone cannot turn a library mechanism into a merit.
            for match in _CALL.finditer(code):
                name = match[1]
                defs = self._functions(name)
                if path.endswith(".rs"):
                    qualified = re.search(r"(\w+)(?:::\w+)*::$", code[: match.start()])
                    if qualified:
                        module = qualified[1]
                        defs = [
                            d
                            for d in defs
                            if module in PurePosixPath(d["file"]).parts
                            or module == PurePosixPath(d["file"]).stem
                        ]
                origins = {self.origins[d["file"]][0] for d in defs}
                if origins == {"third_party"}:
                    return "third_party", code
                if origins and "project" not in origins:
                    return "unknown", code
            # Shared method names cannot resolve a receiver. For distinctive
            # methods, require a unique implementation and a matching import.
            methods = _METHOD.findall(code) + re.findall(r"->\s*(\w+)\s*\(", code)
            for name in set(methods) - _COMMON_METHOD_NAMES:
                defs = self._functions(name)
                if len(defs) != 1:
                    continue
                target = defs[0]["file"]
                kind = self.origins[target][0]
                if kind == "project":
                    continue
                if path.endswith(".rs"):
                    crate = PurePosixPath(target.partition("/src/")[0]).name.replace("-", "_")
                    if not re.search(r"\b" + re.escape(crate) + r"::", "\n".join(self.clean(path))):
                        continue
                return kind, code
        return origin, code

    def _block(self, fn: dict, chain: tuple[Source, ...]) -> Block | None:
        path, low, high = fn["file"], fn["start_line"], fn["end_line"]
        if fn.get("in_disabled_or_test") or not fn.get("brace_closed", True):
            return None
        lines = self.clean(path)
        text = "\n".join(lines[low - 1 : high])
        header, brace, tail = text.partition("{")
        if not brace or not re.search(r"\b" + re.escape(fn["name"]) + r"\b", header):
            return None
        return Block(path, low + header.count("\n"), fn["name"], tail.rpartition("}")[0], chain)

    def _functions(self, name: str) -> list[dict]:
        return [
            fn
            for fn in self.index.definitions.get(name, ())
            if fn.get("kind") == "fn" and not fn.get("in_disabled_or_test")
        ]

    def roots(self, item: Item, *, imports=False, v2=False):
        if item.literal:
            # Literal nodes may be registered through a callback, not a symbol of the same name.
            rx = re.compile(r'"(?:/[^"]*/)?' + re.escape(item.literal) + r'"')
            seen = set()
            for path, raw in self.index.files.items():
                for no, line in enumerate(raw, 1):
                    if item.literal not in line or not rx.search(self.clean(path)[no - 1]):
                        continue
                    fn = self.index.find_enclosing_function(path, no, no)
                    if fn and (path, fn["start_line"]) not in seen:
                        seen.add((path, fn["start_line"]))
                        if self.origins[path][0] == "third_party":
                            # A library-side registration must be attached by the project.
                            if len(self._functions(fn["name"])) != 1:
                                continue
                            link = next(
                                (
                                    r
                                    for r in self.index.callers[fn["name"]]
                                    if self.origins[r["file"]][0] == "project"
                                    and fn["name"] in self.clean(r["file"])[r["line"] - 1]
                                ),
                                None,
                            )
                            if not link:
                                continue
                            yield fn, (self.span(link["file"], link["line"], link["line"]),)
                            continue
                        yield fn, (self.span(path, no, no),)
            return
        if v2:
            from .cartography import discover_entries, expand_entry_names

            names = expand_entry_names(item.entries, item.anchor, self.v2_dispatch_aliases)
        else:
            names = list(item.entries)
        if item.anchor == "kernel":
            # Board/architecture prefixes commonly qualify entry symbols.
            suffixes = tuple("_" + name for name in names if len(name) >= 6 and "::" not in name)
            names.extend(
                n for n in self.index.definitions if n.endswith(suffixes) and n not in names
            )
        elif not v2:
            for name in item.entries:
                if name.startswith("sys_"):
                    names.extend(prefix + name[4:] for prefix in ("syscall_", "do_sys_", "__sys_"))
                    names.extend(self.dispatch_aliases.get(name[4:].lower(), ()))
        found_any = False
        seen_fns = set()
        for name in dict.fromkeys(names):
            if "::" in name:
                for fn, route in self._trait_methods(name, v2=v2):
                    key = (fn["file"], fn["start_line"])
                    if key not in seen_fns:
                        seen_fns.add(key)
                        found_any = True
                        yield fn, route
                continue
            candidates = self._functions(name)
            for fn in candidates:
                path, no = fn["file"], fn["start_line"]
                key = (path, no)
                if key in seen_fns:
                    continue
                if item.anchor == "kernel" and self.origins[path][0] == "project":
                    if (path, name, no) in self.index.entry_root_fns or re.fullmatch(
                        r"(?:\w+_)?(?:start_kernel|kernel_main|kmain|rust_main)", name
                    ):
                        seen_fns.add(key)
                        found_any = True
                        yield fn, (self.span(path, no, no),)
                        continue
                hops = 3 if item.anchor == "kernel" else (2 if v2 else 0)
                route = self._link(
                    fn, item.anchor, hops, imports=imports or v2, v2=v2
                )
                if route:
                    seen_fns.add(key)
                    found_any = True
                    yield fn, route
        if v2 and not found_any:
            for fn, route in discover_entries(item, self):
                key = (fn["file"], fn["start_line"])
                if key not in seen_fns:
                    seen_fns.add(key)
                    yield fn, route

    def _trait_methods(self, qualified, *, v2=False):
        """Match a concrete Rust impl and require a project-side construction site."""
        typ, method = map(re.escape, qualified.rsplit("::", 1))
        pattern = re.compile(r"\bimpl(?:\s*<[^>]+>)?\s+[\w:]+\s+for\s+" + typ + r"\b") if v2 else re.compile(r"\bimpl\s+\w+\s+for\s+" + typ + r"\s*\{")
        create = (
            re.compile(r"\b" + typ + r"\s*(?:::|\{)")
            if v2
            else re.compile(r"\b" + typ + r"::(?:new|default)\s*\(|\b\w+:\s*" + typ + r"\s*[,}]")
        )
        definitions = []
        sites = []
        raw_type = qualified.rsplit("::", 1)[0]
        for path, (origin, _) in self.origins.items():
            if not path.endswith(".rs") or not any(raw_type in s for s in self.index.files[path]):
                continue
            lines = self.clean(path)
            for no, raw in enumerate(lines, 1):
                if raw_type not in raw:
                    continue
                line = _STRING.sub('""', raw)
                if (
                    origin == "project"
                    and create.search(line)
                    and self.index.find_enclosing_function(path, no, no)
                ):
                    sites.append(self.span(path, no, no))
                if pattern.search(line):
                    for fn in self._functions(qualified.rsplit("::", 1)[1]):
                        if fn["file"] == path and fn["start_line"] > no:
                            between = lines[no : fn["start_line"] - 1]
                            if not any(s.startswith("}") for s in between):
                                if not v2 or origin != "third_party":
                                    definitions.append((fn, self.span(path, no, no)))
        if sites and (len(definitions) == 1 or (v2 and definitions)):
            for fn, header in (definitions[:3] if v2 else definitions[:1]):
                yield fn, (sites[0], header)

    def _runtime(self, fn):
        """Recognise a Rust runtime registered by attribute and calling project main."""
        if fn["name"] != "rust_main":
            return ()
        path, no = fn["file"], fn["start_line"]
        attr = self.index.files[path][max(0, no - 4) : no - 1]
        if not any(s.strip().startswith("#[") and "::main" in s for s in attr):
            return ()
        if not any(self.origins[f["file"]][0] == "project" for f in self._functions("main")):
            return ()
        module = PurePosixPath(path).parent.parent.name.replace("-", "_")
        for entry, (origin, _) in self.origins.items():
            if origin != "project" or not entry.endswith(".rs"):
                continue
            for line, text in enumerate(self.clean(entry), 1):
                if text.strip() != f"extern crate {module};":
                    continue
                for call in range(no, fn["end_line"] + 1):
                    if re.search(r"\bmain\s*\(\s*\)", self.clean(path)[call - 1]):
                        return (
                            self.span(entry, line, line),
                            self.span(path, no - 1, no),
                            self.span(path, call, call),
                        )
        return ()

    @cached_property
    def v2_dispatch_aliases(self):
        from .cartography import extract_dispatch_aliases

        return extract_dispatch_aliases(self)

    @cached_property
    def dispatch_aliases(self):
        """Recover renamed handlers from C switch/table and Rust match labels."""
        labels = re.compile(
            r"(?:case\s+SYS_|\[SYS_|Sysno::)(\w+)\s*(?::(?!:)|\]\s*=|=>)"
            r"\s*(?:\{\s*)?(?:return\s+|\w+\s*=\s*)?(?:\w+::)*&?(\w+)",
            re.I,
        )
        result = {}
        for path, (origin, _) in self.origins.items():
            if origin == "third_party":
                continue
            code = _STRING.sub('""', "\n".join(self.clean(path)))
            for key, name in labels.findall(code):
                result.setdefault(key.lower(), []).append(name)
        return result

    def _rust_imports(self, path, name, definitions):
        """Resolve sibling module imports without crossing crate boundaries."""
        parent = PurePosixPath(path).parent
        text = "\n".join(self.clean(path))
        result = []
        for d in definitions:
            dest = PurePosixPath(d["file"])
            if dest.parent != parent or dest.suffix != ".rs":
                continue
            module = re.escape(dest.stem)
            if re.search(r"\bmod\s+" + module + r"\s*;", text) and re.search(
                r"\buse\s+(?:self::)?"
                + module
                + r"::(?:\*|"
                + re.escape(name)
                + r"|\{[^}]*\b"
                + re.escape(name)
                + r"\b[^}]*\})\s*;",
                text,
            ):
                result.append(d)
        return result

    def _link(self, fn, anchor, remaining, visited=(), *, imports=False, v2=False):
        """Follow actual callers backwards until the project connects the dependency."""
        from .cartography import deshadow_candidates

        name = fn["name"]
        if name in visited:
            return ()
        if anchor == "kernel" and (runtime := self._runtime(fn)):
            return runtime
        candidates = self._functions(name)
        pending = []
        symbol = re.escape(name)
        for indirect, refs in [(False, self.index.callers), (True, self.index.address_taken_refs)]:
            raw_refs = refs.get(name, ())
            if v2 and len(raw_refs) > 64:
                raw_refs = [r for r in raw_refs if self.origins.get(r["file"], ("third_party",))[0] != "third_party"]
            for ref in raw_refs:
                path, no = ref["file"], ref["line"]
                lines = self.clean(path)
                line = _STRING.sub('""', lines[no - 1])
                local = [f for f in candidates if f["file"] == path]
                scoped = []
                if path.endswith(".rs"):
                    prefix = re.search(r"\b(\w+)::" + symbol + r"\s*\(", line)
                    if prefix and prefix[1] not in {"self", "crate", "super", "Self"}:
                        scoped = [
                            f for f in candidates if prefix[1] in PurePosixPath(f["file"]).parts
                        ]
                    elif "/src/" in path and re.search(r"\.\s*" + symbol + r"\s*\(", line):
                        crate = path.partition("/src/")[0] + "/src/"
                        scoped = [f for f in candidates if f["file"].startswith(crate)]
                    elif (imports or v2) and len(candidates) > 1 and not local and not prefix:
                        scoped = self._rust_imports(path, name, candidates)
                resolved = scoped or local or [f for f in candidates if not f.get("is_static")]
                if v2 and len(resolved) > 1:
                    resolved = deshadow_candidates(self, path, name, resolved, line)
                if resolved != [fn]:
                    continue
                if (
                    not scoped
                    and path != fn["file"]
                    and re.search(r"(?:\.|->)\s*" + symbol + r"\s*\(", line)
                ):
                    continue
                if indirect:
                    if not re.search(
                        r"(?:=|=>|:\s|register\w*\s*\()\s*&?\b" + symbol + r"\b(?!\s*\()", line
                    ):
                        continue
                elif not re.search(r"\b" + symbol + r"\s*\(", line):
                    continue
                context = _STRING.sub('""', " ".join(lines[max(0, no - 3) : no]))
                caller = ref.get("caller_fn") or ref.get("enclosing_fn") or ""
                if caller == name:
                    continue
                is_disp = bool(_DISPATCH.search(context + " " + caller))
                if anchor == "dispatch" and not is_disp:
                    if v2 and remaining and caller and self.origins[path][0] != "third_party":
                        src = self.span(path, max(1, no - 1), no)
                        pending.append((path, no, src))
                    continue
                src = self.span(path, max(1, no - 1), no)
                if self.origins[path][0] != "third_party":
                    return (src,)
                if remaining and caller:
                    pending.append((path, no, src))
        for path, no, src in pending[:12]:
            parent = self.index.find_enclosing_function(path, no, no)
            if parent:
                route = self._link(
                    parent, anchor, remaining - 1, (*visited, name), imports=imports, v2=v2
                )
                if route:
                    return (*route, src)
        return ()

    def _targets(self, block, item, *, v2=False):
        from .cartography import crate_root, deshadow_candidates

        edges = []
        calls = list(_CALL.finditer(block.code))
        if block.path.endswith(".rs"):
            calls.extend(_METHOD.finditer(block.code))
        seen = set()
        for match in calls:
            name = match[1]
            if name in {"if", "while", "for", "match", "return", "sizeof"}:
                continue
            if v2:
                call_key = (match.re == _METHOD, name)
                if call_key in seen and len(self.index.definitions.get(name, ())) > 8:
                    continue
                seen.add(call_key)
            defs = self._functions(name)
            local = [d for d in defs if d["file"] == block.path]
            if match.re == _METHOD:
                # Methods on an unknown receiver cannot be resolved by a global name.
                if len(defs) > 1 and not v2 and re.search(r"\)\s*\??\s*$", block.code[: match.start()]):
                    continue
                trivial = {
                    "new",
                    "default",
                    "read",
                    "write",
                    "get",
                    "set",
                    "clone",
                    "from",
                    "into",
                    "try_from",
                }
                if v2:
                    trivial = {"new", "default", "clone", "from", "into", "try_from", "unwrap", "expect", "as_ref", "as_mut", "len", "is_empty"}
                if name in trivial:
                    continue
                if len(local) == 1:
                    targets = local
                elif v2:
                    croot = crate_root(block.path)
                    crate_defs = [
                        d for d in defs
                        if (not croot or d["file"].startswith(croot))
                        and self.origins[d["file"]][0] != "third_party"
                    ]
                    targets = deshadow_candidates(self, block.path, name, crate_defs)
                    if len(targets) > 1:
                        # Prefer method definition in a file matching item hints
                        hinted = [
                            d for d in targets
                            if any(h.lower() in d["file"].lower() for h in item.hints)
                        ]
                        if len(hinted) == 1:
                            targets = hinted
                else:
                    continue
            else:
                targets = local or [d for d in defs if not d.get("is_static")]
            prefix = re.search(r"(\w+)::$", block.code[max(0, match.start() - 80) : match.start()])
            if prefix and prefix[1] not in {"self", "crate", "super", "Self"}:
                scoped = [
                    d
                    for d in targets
                    if prefix[1] in PurePosixPath(d["file"]).parts
                    or PurePosixPath(d["file"]).stem == prefix[1]
                ]
                if scoped:
                    targets = scoped
            if v2 and len(targets) > 1:
                targets = deshadow_candidates(self, block.path, name, targets)
            if len(targets) != 1:
                continue
            target = targets[0]
            no = block.line_at(match.start())
            tokens = (name + " " + target["file"]).lower()
            score = sum(t.lower() in tokens for t in item.hints)
            edges.append((-score, target, self.span(block.path, no, no), match.start()))
        return sorted(edges, key=lambda edge: edge[0])

    def trace(
        self, item: Item, depth: int = 2, limit: int = 32, *, guarded=False, imports=False, v2=False
    ) -> list[Block]:
        """Prioritise related calls within each level, keeping entry chains distinct."""
        from .control import combine

        queue = [
            (fn, chain, 0, (fn["file"], fn["start_line"]), ())
            for fn, chain in self.roots(item, imports=imports, v2=v2)
        ]
        blocks, seen = [], set()
        for fn, chain, level, entry, guards in queue:
            key = entry, fn["file"], fn["start_line"], guards
            if key in seen:
                continue
            seen.add(key)
            block = self._block(fn, chain)
            if not block:
                continue
            block.entry = entry
            block.guards, block.depth = guards, level
            blocks.append(block)
            if len(blocks) >= limit:
                break
            if level == depth or block.stub:
                continue
            for _, target, src, offset in self._targets(block, item, v2=v2):
                context = combine(guards, block.flow.at(offset)) if guarded else ()
                if context is not None:
                    queue.append((target, (*chain, src), level + 1, entry, context))
        return blocks
