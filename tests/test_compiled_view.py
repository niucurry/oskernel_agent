import json

from oskernel_agent.analysis.evidence_plan import _resolve_target
from oskernel_agent.analysis.execution_evidence import digest, object_digest, repository_inventory
from oskernel_agent.analysis.read_coverage import source_functions


def test_only_bound_partial_symbols_resolve_for_exact_snapshot(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    data = b"BAD MACRO !!!\n;\nint active(void) { return 1; }\nint excluded(void) { return 2; }\n"
    (repo / "m.c").write_bytes(data)
    (repo / "settings.h").write_text("#define SELECT_ACTIVE 1\n")
    raw = source_functions(repo, "m.c")
    assert raw["status"] == "partial"
    active, = [f for f in raw["functions"] if f["symbol"] == "active"]
    (tmp_path / "protocol.json").write_text(json.dumps({"units": ["m.c"], "command_prefix": ["gcc", "-E"],
        "source_inventory_sha256": object_digest(repository_inventory(repo))}))
    (tmp_path / "index-00.json").write_text(json.dumps({"path": "m.c", "original_sha256": digest(data),
        "compiled_parse_status": "parsed", "status": "indexed", "configuration_scope": "test",
        "preprocessed_sha256": "f"*64, "unmapped_functions": [], "raw_functions_without_binding": ["excluded"],
        "bound_functions": [dict(active, binding="compiled_origin_and_original_body_agree",
                                 original_fragment_sha256=digest(data.splitlines(keepends=True)[2]))]}))
    target = {"id": "f", "purpose": "定义", "path": "m.c", "symbol": "active"}
    assert _resolve_target(repo, target, {})["resolution"] == "unreliable_parse"
    monkeypatch.setenv("AGENT_COMPILED_INDEX", str(tmp_path))
    assert _resolve_target(repo, target, {})["resolution"] == "resolved"
    assert _resolve_target(repo, dict(target, symbol="excluded"), {})["resolution"] != "resolved"
    (repo / "settings.h").write_text("#undef SELECT_ACTIVE\n")
    assert _resolve_target(repo, target, {})["resolution"] == "unreliable_parse"
