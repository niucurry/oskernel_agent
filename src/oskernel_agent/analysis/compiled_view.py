"""Resolve individual symbols in a partial C file using an evaluator-owned GCC -E index."""

from __future__ import annotations

from pathlib import Path

from .execution_evidence import digest, object_digest, parse_json, repository_inventory


def apply_index(repo: Path, directory: Path, raw: dict, data: bytes) -> dict:
    # An explicitly supplied evaluator index has the same trust boundary as an
    # evidence plan. Never use commands, paths to executables or code from it.
    directory = directory.expanduser().resolve()
    if directory == repo or repo in directory.parents:
        raise ValueError("编译视图索引必须来自被评仓库之外")
    try:
        protocol = parse_json((directory / "protocol.json").read_bytes())
        units = protocol["units"]
        path = raw["path"]
        if path not in units:
            return dict(raw, compiled_view={"status": "not_indexed"})
        index = units.index(path)
        unit = parse_json((directory / f"index-{index:02d}.json").read_bytes())
        if (units.count(path) != 1 or unit["path"] != path or unit.get("original_sha256") != raw["sha256"]
                or protocol["source_inventory_sha256"] != object_digest(repository_inventory(repo))):
            return dict(raw, compiled_view={"status": "snapshot_mismatch"})
        if unit.get("status") == "preprocess_failed":
            return dict(raw, compiled_view={"status": "preprocess_failed"})
        if unit.get("compiled_parse_status") != "parsed":
            return dict(raw, compiled_view={"status": "compiled_parse_incomplete"})
        if "-E" not in protocol["command_prefix"] or not unit.get("configuration_scope"):
            raise ValueError("missing compiler configuration")
        keys = ("symbol", "start_line", "end_line", "body_byte", "body_end_byte")
        bindings = {tuple(f[k] for k in keys): f for f in unit["bound_functions"]}
        functions = []
        lines = data.splitlines(keepends=True)
        for f in raw["functions"]:
            binding = bindings.pop(tuple(f[k] for k in keys), None)
            if binding is not None:
                fragment = b"".join(lines[f["start_line"] - 1:f["end_line"]])
                if (binding["binding"] != "compiled_origin_and_original_body_agree"
                        or digest(fragment) != binding["original_fragment_sha256"]):
                    raise ValueError("original fragment no longer matches the compiled index")
                f = dict(f, compiled_binding=True)
            functions.append(f)
        if bindings or len(unit["bound_functions"]) != sum(bool(f.get("compiled_binding")) for f in functions):
            raise ValueError("ambiguous original function binding")
        return dict(raw, functions=functions, compiled_view={
            "status": unit["status"], "scope": unit["configuration_scope"],
            "preprocessed_sha256": unit["preprocessed_sha256"],
            "bound_count": len(unit["bound_functions"]), "unmapped_functions": unit["unmapped_functions"],
            "raw_functions_without_binding": unit["raw_functions_without_binding"]})
    except (OSError, KeyError, TypeError, ValueError) as exc:
        return dict(raw, compiled_view={"status": "index_unavailable", "reason": type(exc).__name__})
