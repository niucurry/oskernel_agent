"""Function boundaries and bounded read requirements; no semantic recall claims."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path


def walk(node):
    yield node
    for child in node.named_children:
        yield from walk(child)


def syntax_tree(suffix: str, data: bytes):
    """Parse C/C++/Rust source; None for other languages, raises if no parser."""
    if suffix not in {".c", ".h", ".cc", ".cpp", ".hpp", ".rs"}:
        return None
    from tree_sitter import Language, Parser
    if suffix in {".c", ".h"}:
        import tree_sitter_c as grammar
    elif suffix == ".rs":
        import tree_sitter_rust as grammar
    else:
        import tree_sitter_cpp as grammar
    return Parser(Language(grammar.language())).parse(data)


def _node_text(node) -> str:
    return node.text.decode("utf-8", errors="replace")


def _rust_base_type(node) -> str | None:
    """Extract the base identifier name of a Rust type node (unwrapping refs/generics/paths)."""
    cur = node
    for _ in range(8):
        if cur is None:
            return None
        t = cur.type
        if t in {"type_identifier", "identifier"}:
            return _node_text(cur)
        if t in {"reference_type", "pointer_type", "generic_type"}:
            cur = cur.child_by_field_name("type")
        elif t == "scoped_type_identifier":
            cur = cur.child_by_field_name("name")
        else:
            return None
    return None


def _rust_type_candidates(node) -> list[str]:
    """Extract candidate concrete type names from a parameter or let type annotation.

    Unwraps references and common smart-pointer/guard wrappers (e.g. `&mut Arc<AddrSpace>`
    -> `["Arc", "AddrSpace"]`) while ignoring `dyn Trait` so calls never Cartesian-explode.
    """
    out: list[str] = []

    def visit(n, depth: int = 0) -> None:
        if n is None or depth > 6:
            return
        t = n.type
        if t in {"type_identifier", "identifier"}:
            name = _node_text(n)
            if name and name not in out:
                out.append(name)
        elif t in {"reference_type", "pointer_type"}:
            visit(n.child_by_field_name("type"), depth + 1)
        elif t == "scoped_type_identifier":
            nm = n.child_by_field_name("name")
            if nm is not None:
                visit(nm, depth + 1)
        elif t == "generic_type":
            base = _rust_base_type(n.child_by_field_name("type"))
            if base and base not in out:
                out.append(base)
            targs = n.child_by_field_name("type_arguments")
            if targs is not None:
                for child in targs.named_children:
                    if child.type not in {"lifetime", "dynamic_type"}:
                        visit(child, depth + 1)

    visit(node)
    return out


def _rust_path_segments(node) -> tuple[list[str], str | None]:
    """Parse a Rust path node into `(segments, trait_as)`.

    Handles `crate::a::b`, `Type::method`, `Vec::<u8>::new`, and `<Type as Trait>::method`.
    """
    if node is None:
        return [], None
    t = node.type
    if t in {"identifier", "type_identifier", "crate", "super", "self"}:
        return [_node_text(node)], None
    if t == "scoped_identifier":
        path_n = node.child_by_field_name("path")
        name_n = node.child_by_field_name("name")
        prefix, trait_as = _rust_path_segments(path_n) if path_n is not None else ([], None)
        tail = [_node_text(name_n)] if name_n is not None else []
        return prefix + tail, trait_as
    if t == "scoped_type_identifier":
        path_n = node.child_by_field_name("path")
        name_n = node.child_by_field_name("name")
        prefix, trait_as = _rust_path_segments(path_n) if path_n is not None else ([], None)
        tail = [_node_text(name_n)] if name_n is not None else []
        return prefix + tail, trait_as
    if t == "generic_type":
        return _rust_path_segments(node.child_by_field_name("type"))
    if t == "bracketed_type":
        for child in node.named_children:
            if child.type == "qualified_type":
                ty = _rust_base_type(child.child_by_field_name("type"))
                tr = _rust_base_type(child.child_by_field_name("alias"))
                return ([ty] if ty else []), tr
            return _rust_path_segments(child)
    return [], None


def _parse_rust_use_tree(node, prefix: list[str], explicit: dict[str, list[str]], wildcards: list[list[str]]) -> None:
    if node is None:
        return
    t = node.type
    if t == "scoped_use_list":
        path_n = node.child_by_field_name("path")
        list_n = node.child_by_field_name("list")
        segs, _ = _rust_path_segments(path_n) if path_n is not None else ([], None)
        _parse_rust_use_tree(list_n, prefix + segs, explicit, wildcards)
    elif t == "use_list":
        for child in node.named_children:
            _parse_rust_use_tree(child, prefix, explicit, wildcards)
    elif t == "use_as_clause":
        path_n = node.child_by_field_name("path")
        alias_n = node.child_by_field_name("alias")
        segs, _ = _rust_path_segments(path_n) if path_n is not None else ([], None)
        if alias_n is not None and (prefix or segs):
            alias = _node_text(alias_n)
            if alias != "_":
                explicit[alias] = prefix + segs
    elif t == "use_wildcard":
        sub = next((c for c in node.named_children), None)
        segs, _ = _rust_path_segments(sub) if sub is not None else ([], None)
        full = prefix + segs
        if full and full not in wildcards:
            wildcards.append(full)
    elif t == "self":
        if prefix:
            explicit[prefix[-1]] = list(prefix)
    elif t in {"identifier", "scoped_identifier"}:
        segs, _ = _rust_path_segments(node)
        full = prefix + segs
        if full:
            explicit[full[-1]] = full


def _rust_visibility(node, *, in_fn: bool, in_trait: bool, attrs: list[str]) -> str:
    if in_fn:
        return "local"
    vis_node = next((c for c in node.children if c.type == "visibility_modifier"), None)
    if vis_node is not None:
        text = re.sub(r"\s+", "", _node_text(vis_node))
        if text == "pub":
            return "pub"
        if text == "pub(crate)":
            return "pub(crate)"
        if text == "pub(super)":
            return "pub(super)"
        if text == "pub(self)":
            return "private"
        if text.startswith("pub(in"):
            return "pub(in)"
        return "pub"
    if in_trait:
        return "trait_impl"
    if any("no_mangle" in a or "export_name" in a for a in attrs):
        return "extern"
    return "private"


def _rust_has_self(fn_node) -> bool:
    params = fn_node.child_by_field_name("parameters")
    if params is None:
        return False
    for child in params.named_children:
        if child.type == "self_parameter":
            return True
        if child.type == "parameter":
            pat = child.child_by_field_name("pattern")
            if pat is not None and _node_text(pat).strip() in {"self", "mut self"}:
                return True
    return False


def _rust_local_var_types(fn_node) -> dict[str, list[str]]:
    """Collect simple variable -> candidate type names from parameters and let bindings."""
    var_types: dict[str, list[str]] = {}
    params = fn_node.child_by_field_name("parameters")
    if params is not None:
        for child in params.named_children:
            if child.type != "parameter":
                continue
            pat = child.child_by_field_name("pattern")
            ty = child.child_by_field_name("type")
            if pat is not None and pat.type == "identifier" and ty is not None:
                cands = _rust_type_candidates(ty)
                if cands:
                    var_types[_node_text(pat)] = cands
    body = fn_node.child_by_field_name("body")
    if body is None:
        return var_types

    def scan(n) -> None:
        if n.type == "function_item":
            return
        if n.type == "let_declaration":
            pat = n.child_by_field_name("pattern")
            if pat is not None and pat.type == "identifier":
                vname = _node_text(pat)
                ty = n.child_by_field_name("type")
                cands = _rust_type_candidates(ty) if ty is not None else []
                if not cands:
                    val = n.child_by_field_name("value")
                    if val is not None:
                        if val.type == "call_expression":
                            cf = val.child_by_field_name("function")
                            if cf is not None and cf.type == "generic_function":
                                cf = cf.child_by_field_name("function")
                            if cf is not None and cf.type == "scoped_identifier":
                                segs, _ = _rust_path_segments(cf)
                                if len(segs) >= 2 and segs[-2] and segs[-2][0].isupper() and segs[-2] != "Self":
                                    cands = [segs[-2]]
                        elif val.type == "struct_expression":
                            st = _rust_base_type(val.child_by_field_name("name"))
                            if st and st != "Self":
                                cands = [st]
                if cands:
                    var_types[vname] = cands
        for c in n.named_children:
            scan(c)

    scan(body)
    return var_types


def _extract_rust_calls(
    body,
    *,
    impl_type: str | None,
    impl_trait: str | None,
    local_var_types: dict[str, list[str]],
) -> tuple[list[str], list[dict]]:
    """Extract raw call texts (backwards compatible) and structured call_sites from a Rust body."""
    raw_calls: set[str] = set()
    call_sites: list[dict] = []
    seen_sites: set[tuple] = set()

    def scan(n) -> None:
        if n.type == "function_item":
            return
        if n.type == "call_expression":
            fn_node = n.child_by_field_name("function")
            if fn_node is not None:
                raw_calls.add(_node_text(fn_node))
                unwrapped = fn_node
                while unwrapped is not None and unwrapped.type == "generic_function":
                    unwrapped = unwrapped.child_by_field_name("function")
                if unwrapped is not None:
                    site: dict | None = None
                    key: tuple | None = None
                    if unwrapped.type == "identifier":
                        name = _node_text(unwrapped)
                        site = {"kind": "bare", "name": name}
                        key = ("bare", name)
                    elif unwrapped.type == "scoped_identifier":
                        segs, trait_as = _rust_path_segments(unwrapped)
                        if segs:
                            if segs[0] == "Self" and len(segs) == 2 and impl_type:
                                site = {"kind": "self_assoc", "name": segs[1], "type": impl_type}
                                key = ("self_assoc", impl_type, segs[1])
                            else:
                                site = {"kind": "scoped", "path": segs, "name": segs[-1]}
                                if trait_as:
                                    site["trait"] = trait_as
                                key = ("scoped", tuple(segs), trait_as)
                    elif unwrapped.type == "field_expression":
                        val = unwrapped.child_by_field_name("value")
                        fld = unwrapped.child_by_field_name("field")
                        if fld is not None:
                            mname = _node_text(fld)
                            if val is not None and val.text == b"self":
                                site = {"kind": "self_method", "name": mname}
                                if impl_type:
                                    site["type"] = impl_type
                                if impl_trait:
                                    site["trait"] = impl_trait
                                key = ("self_method", impl_type, impl_trait, mname)
                            else:
                                rtypes: list[str] = []
                                if val is not None and val.type == "identifier":
                                    rtypes = local_var_types.get(_node_text(val), [])
                                site = {"kind": "method", "name": mname}
                                if rtypes:
                                    site["receiver_types"] = rtypes
                                key = ("method", mname, tuple(rtypes))
                    if site is not None and key is not None and key not in seen_sites:
                        seen_sites.add(key)
                        call_sites.append(site)
        for c in n.named_children:
            scan(c)

    scan(body)
    return sorted(raw_calls), call_sites


def _extract_rust_file(root_node, data: bytes) -> tuple[list[dict], dict]:
    """Extract Rust functions (with visibility, impl/trait context, structured calls) and module imports."""
    functions: list[dict] = []
    imports_by_mod: dict[tuple[str, ...], dict] = {}
    reexports_by_mod: dict[tuple[str, ...], dict] = {}
    mod_path_overrides: list[dict] = []

    def ensure_bucket(store: dict[tuple[str, ...], dict], key: tuple[str, ...]) -> dict:
        return store.setdefault(key, {"explicit": {}, "wildcards": []})

    def visit_children(
        container,
        *,
        mod_stack: tuple[str, ...],
        impl_type: str | None,
        impl_trait: str | None,
        in_fn: bool,
    ) -> None:
        pending_attrs: list[str] = []
        for child in container.named_children:
            ctype = child.type
            if ctype == "attribute_item":
                pending_attrs.append(_node_text(child))
                continue
            attrs = pending_attrs
            pending_attrs = []

            if ctype == "use_declaration" and not in_fn:
                arg = child.child_by_field_name("argument")
                has_vis = any(c.type == "visibility_modifier" for c in child.children)
                imp = ensure_bucket(imports_by_mod, mod_stack)
                _parse_rust_use_tree(arg, [], imp["explicit"], imp["wildcards"])
                if has_vis:
                    reexp = ensure_bucket(reexports_by_mod, mod_stack)
                    _parse_rust_use_tree(arg, [], reexp["explicit"], reexp["wildcards"])
                continue

            if ctype == "mod_item":
                mname_node = child.child_by_field_name("name")
                mname = _node_text(mname_node) if mname_node is not None else None
                mbody = child.child_by_field_name("body")
                if mname and mbody is None:
                    for attr in attrs:
                        m = re.search(r'path\s*=\s*"([^"]+)"', attr)
                        if m:
                            mod_path_overrides.append({
                                "mod_stack": list(mod_stack),
                                "mod_name": mname,
                                "file_path": m.group(1),
                            })
                elif mname and mbody is not None:
                    visit_children(
                        mbody,
                        mod_stack=mod_stack + (mname,),
                        impl_type=None,
                        impl_trait=None,
                        in_fn=in_fn,
                    )
                continue

            if ctype == "impl_item":
                ty = _rust_base_type(child.child_by_field_name("type"))
                tr = _rust_base_type(child.child_by_field_name("trait"))
                ibody = child.child_by_field_name("body")
                if ibody is not None:
                    visit_children(
                        ibody,
                        mod_stack=mod_stack,
                        impl_type=ty,
                        impl_trait=tr,
                        in_fn=in_fn,
                    )
                continue

            if ctype == "trait_item":
                tr = _rust_base_type(child.child_by_field_name("name"))
                tbody = child.child_by_field_name("body")
                if tbody is not None:
                    visit_children(
                        tbody,
                        mod_stack=mod_stack,
                        impl_type=None,
                        impl_trait=tr,
                        in_fn=in_fn,
                    )
                continue

            if ctype == "function_item":
                if child.has_error:
                    continue
                body = child.child_by_field_name("body")
                name_node = child.child_by_field_name("name")
                if not name_node or not body or data[body.start_byte:body.start_byte + 1] != b"{":
                    continue
                symbol = _node_text(name_node)
                if symbol in {"if", "else", "for", "while", "do", "switch"}:
                    continue
                fn_impl_type = None if in_fn else impl_type
                fn_impl_trait = None if in_fn else impl_trait
                vis = _rust_visibility(child, in_fn=in_fn, in_trait=bool(fn_impl_trait), attrs=attrs)
                has_self = False if in_fn else _rust_has_self(child)
                if in_fn:
                    qual = symbol
                elif fn_impl_type:
                    qual = f"{fn_impl_type}::{symbol}"
                elif fn_impl_trait:
                    qual = f"{fn_impl_trait}::{symbol}"
                elif mod_stack:
                    qual = f"{'::'.join(mod_stack)}::{symbol}"
                else:
                    qual = symbol
                local_types = _rust_local_var_types(child)
                calls, call_sites = _extract_rust_calls(
                    body,
                    impl_type=fn_impl_type,
                    impl_trait=fn_impl_trait,
                    local_var_types=local_types,
                )
                functions.append({
                    "symbol": symbol,
                    "qualified_symbol": qual,
                    "start_line": child.start_point[0] + 1,
                    "end_line": child.end_point[0] + 1,
                    "is_static": vis in {"private", "local"},
                    "visibility": vis,
                    "impl_type": fn_impl_type,
                    "impl_trait": fn_impl_trait,
                    "has_self": has_self,
                    "mod_path": list(mod_stack),
                    "body_byte": body.start_byte,
                    "body_end_byte": body.end_byte,
                    "calls": calls,
                    "call_sites": call_sites,
                    "branch_points": sum(
                        n.type in {
                            "if_statement", "if_expression", "for_statement", "for_expression",
                            "while_statement", "while_expression", "do_statement",
                            "case_statement", "match_arm", "conditional_expression",
                        }
                        for n in walk(body)
                    ),
                })
                # Also visit nested functions inside body so their spans remain indexable,
                # marked as local (`in_fn=True`).
                visit_children(body, mod_stack=mod_stack, impl_type=None, impl_trait=None, in_fn=True)
                continue

            # Descend into blocks / macro / cfg blocks that may wrap items or nested functions.
            if child.named_children:
                visit_children(
                    child,
                    mod_stack=mod_stack,
                    impl_type=impl_type,
                    impl_trait=impl_trait,
                    in_fn=in_fn,
                )

    visit_children(root_node, mod_stack=(), impl_type=None, impl_trait=None, in_fn=False)
    rust_meta = {
        "imports": {"::".join(k): v for k, v in imports_by_mod.items()},
        "reexports": {"::".join(k): v for k, v in reexports_by_mod.items()},
        "mod_path_overrides": mod_path_overrides,
    }
    return functions, rust_meta


def source_functions(repo: Path, raw_path: str, *, compiled_index: Path | None = None) -> dict:
    root = repo.resolve()
    try:
        path = (root / raw_path).resolve()
        relative = path.relative_to(root).as_posix()
        if path.stat().st_size > 10_000_000:
            return {"status": "too_large", "functions": []}
        data = path.read_bytes()
    except (OSError, ValueError):
        return {"status": "unavailable", "functions": []}
    result = {"path": relative, "sha256": hashlib.sha256(data).hexdigest(),
              "total_lines": len(data.splitlines()), "functions": []}
    suffix = path.suffix.lower()
    try:
        tree = syntax_tree(suffix, data)
    except (ImportError, RuntimeError, TypeError, ValueError):
        return dict(result, status="parser_unavailable")
    if tree is None:
        return dict(result, status="unsupported")

    if suffix == ".rs":
        functions, rust_meta = _extract_rust_file(tree.root_node, data)
        result["functions"] = functions
        result["rust_meta"] = rust_meta
        result["status"] = "partial" if tree.root_node.has_error else "parsed"
        return result

    visit = walk
    static_decls: set[str] = set()
    if suffix in {".c", ".h", ".cc", ".cpp", ".hpp"}:
        for child in tree.root_node.named_children:
            if child.type == "declaration" and not child.has_error:
                if any(c.type == "storage_class_specifier" and c.text == b"static" for c in child.children):
                    for fn_decl in (n for n in visit(child) if n.type == "function_declarator"):
                        ident = fn_decl.child_by_field_name("declarator")
                        while ident and ident.type in {"pointer_declarator", "parenthesized_declarator"}:
                            ident = ident.child_by_field_name("declarator") or next(iter(ident.named_children), None)
                        if ident is not None:
                            static_decls.add(ident.text.decode("utf-8", errors="replace"))

    for node in visit(tree.root_node):
        if node.type not in {"function_definition", "function_item"} or node.has_error:
            continue
        body = node.child_by_field_name("body")
        name = node.child_by_field_name("name")
        if name is None:
            decl = node.child_by_field_name("declarator")
            fn = next((n for n in visit(decl) if n.type == "function_declarator"), None) if decl else None
            name = fn.child_by_field_name("declarator") if fn else None
            while name and name.type in {"pointer_declarator", "parenthesized_declarator"}:
                name = name.child_by_field_name("declarator") or next(iter(name.named_children), None)
        if not name or not body or data[body.start_byte:body.start_byte + 1] != b"{":
            continue
        symbol = name.text.decode("utf-8", errors="replace")
        if symbol in {"if", "else", "for", "while", "do", "switch"}:
            continue
        is_static = (
            node.type == "function_definition"
            and (
                any(c.type == "storage_class_specifier" and c.text == b"static" for c in node.children)
                or symbol in static_decls
            )
        )
        calls = sorted({n.child_by_field_name("function").text.decode("utf-8", errors="replace")
                        for n in visit(body) if n.type == "call_expression"
                        and n.child_by_field_name("function") is not None})
        result["functions"].append({"symbol": symbol, "start_line": node.start_point[0] + 1,
                                    "end_line": node.end_point[0] + 1,
                                    "is_static": is_static,
                                    "body_byte": body.start_byte, "body_end_byte": body.end_byte, "calls": calls,
                                    "branch_points": sum(n.type in {
                                        "if_statement", "if_expression", "for_statement", "for_expression",
                                        "while_statement", "while_expression", "do_statement",
                                        "case_statement", "match_arm", "conditional_expression",
                                    } for n in visit(body))})

    if suffix in {".c", ".h", ".cc", ".cpp", ".hpp"}:
        seen_spans = {(f["start_line"], f["end_line"]) for f in result["functions"]}
        macro_containers = {"translation_unit", "preproc_if", "preproc_ifdef", "preproc_elif", "preproc_else"}
        for container in visit(tree.root_node):
            if container.type not in macro_containers:
                continue
            children = container.named_children
            for idx in range(len(children) - 1):
                hdr, body = children[idx], children[idx + 1]
                if (
                    hdr.type != "expression_statement"
                    or body.type != "compound_statement"
                    or hdr.text.rstrip().endswith(b";")
                    or data[body.start_byte:body.start_byte + 1] != b"{"
                ):
                    continue
                call_node = next((c for c in hdr.named_children if c.type == "call_expression"), None)
                fn_node = call_node.child_by_field_name("function") if call_node is not None else None
                if fn_node is None or fn_node.type != "identifier":
                    continue
                macro_name = fn_node.text.decode("utf-8", errors="replace")
                if macro_name in {"if", "else", "for", "while", "do", "switch", "return", "sizeof"}:
                    continue
                args_node = call_node.child_by_field_name("arguments")
                first_ident = None
                if args_node is not None:
                    for arg in args_node.named_children:
                        if arg.type == "identifier":
                            first_ident = arg.text.decode("utf-8", errors="replace")
                            break
                symbol = f"{macro_name}({first_ident})" if first_ident else macro_name
                span_key = (hdr.start_point[0] + 1, body.end_point[0] + 1)
                if span_key in seen_spans:
                    continue
                seen_spans.add(span_key)
                calls = sorted({
                    n.child_by_field_name("function").text.decode("utf-8", errors="replace")
                    for n in visit(body)
                    if n.type == "call_expression" and n.child_by_field_name("function") is not None
                })
                result["functions"].append({
                    "symbol": symbol,
                    "start_line": span_key[0],
                    "end_line": span_key[1],
                    "is_static": True,
                    "macro_defined": True,
                    "body_byte": body.start_byte,
                    "body_end_byte": body.end_byte,
                    "calls": calls,
                    "branch_points": sum(n.type in {
                        "if_statement", "if_expression", "for_statement", "for_expression",
                        "while_statement", "while_expression", "do_statement",
                        "case_statement", "match_arm", "conditional_expression",
                    } for n in visit(body)),
                })
        result["functions"].sort(key=lambda f: (f["start_line"], f["end_line"], f["symbol"]))
    result["status"] = "partial" if tree.root_node.has_error else "parsed"
    directory = compiled_index or os.environ.get("AGENT_COMPILED_INDEX")
    if directory and result["status"] == "partial" and suffix == ".c":
        from .compiled_view import apply_index
        return apply_index(root, Path(directory), result, data)
    return result


_REFERENCE = re.compile(
    r"([\w./\\-]+\.(?:c|h|cc|cpp|hpp|rs|S|s|asm|toml|md|py|sh)):(\d+)(?:[-–—](\d+))?"
)


def source_references(value: object) -> list[tuple[str, int, int]]:
    """Inspect user-visible values, excluding model-provided audit metadata."""
    refs = set()

    def visit(item):
        if isinstance(item, str):
            for path, low, high in _REFERENCE.findall(item):
                refs.add((path.replace("\\", "/"), int(low), int(high or low)))
        elif isinstance(item, dict):
            for key, child in item.items():
                if key not in {"read_audit", "read_evidence", "canary_observations", "evidence_plan", "evaluation_assertions", "recall_check"}:
                    visit(child)
        elif isinstance(item, list):
            for child in item:
                visit(child)
    visit(value)
    return sorted(refs)


def read_requirements(repo: Path, result: dict) -> list[dict]:
    inventories = {}
    requirements = {}
    for raw, low, high in source_references(result):
        if raw not in inventories:
            inventories[raw] = source_functions(repo, raw)
        inventory = inventories[raw]
        path = inventory.get("path", raw)
        valid = bool(inventory.get("sha256")) and 1 <= low <= high <= inventory.get("total_lines", 0)
        # Expand to every intersecting function, while retaining any cited
        # declarations outside functions as a separate line-range requirement.
        candidates = inventory["functions"]
        if (inventory["status"] == "partial"
                and (inventory.get("compiled_view") or {}).get("status") in {"indexed", "indexed_with_unmapped_functions"}):
            candidates = [f for f in candidates if f.get("compiled_binding")]
        functions = [f for f in candidates
                     if f["start_line"] <= high and low <= f["end_line"]] if valid else []
        spans = [dict(f, scope="function") for f in functions]
        if not any(f["start_line"] <= low and high <= f["end_line"] for f in functions):
            spans.append({"start_line": low, "end_line": high, "symbol": "",
                          "scope": "cited_lines" if valid else "unresolved_reference"})
        for span in spans:
            item = {"path": path, "sha256": inventory.get("sha256"),
                    "start_line": span["start_line"], "end_line": span["end_line"],
                    "symbol": span["symbol"], "scope": span["scope"],
                    "parser_status": inventory["status"]}
            if span.get("compiled_binding"):
                item["compiled_binding"] = True
            requirements[(path, item["start_line"], item["end_line"], item["scope"])] = item
    return list(requirements.values())


def check_requirements(repo: Path, audit: dict | None, requirements: list[dict]) -> list[dict]:
    files = {f["path"]: f for f in (audit or {}).get("files", [])}
    hashes = {}
    checked = []
    for req in requirements:
        item = dict(req, status="unknown", missing_ranges=[])
        if req["scope"] == "unresolved_reference" or not 1 <= req["start_line"] <= req["end_line"]:
            item["status"] = "unresolved_reference"
            checked.append(item)
            continue
        path = req["path"]
        if path not in hashes:
            try:
                candidate = (repo / path).resolve()
                candidate.relative_to(repo.resolve())
                hashes[path] = hashlib.sha256(candidate.read_bytes()).hexdigest()
            except (OSError, ValueError):
                hashes[path] = None
        file = files.get(path)
        if not req.get("sha256") or hashes[path] != req["sha256"]:
            item["status"] = "source_changed_or_unavailable"
        elif file and file["sha256"] != req["sha256"]:
            item["status"] = "source_changed_or_unavailable"
        else:
            start, end = req["start_line"], req["end_line"]
            for lo, hi in sorted((file or {}).get("returned_ranges", [])):
                if hi < start or lo > end:
                    continue
                if start < lo:
                    item["missing_ranges"].append([start, min(lo - 1, end)])
                start = max(start, hi + 1)
            if start <= end:
                item["missing_ranges"].append([start, end])
            if not item["missing_ranges"]:
                item["status"] = "returned"
            elif audit and audit.get("stream_status") == "complete" and not audit.get("unresolved_tool_calls"):
                item["status"] = "not_observed"
        checked.append(item)
    return checked
