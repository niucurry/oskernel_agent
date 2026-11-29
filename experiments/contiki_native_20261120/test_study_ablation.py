import json
from pathlib import Path

from experiments.contiki_native_20261120 import study_ablation as sa


def test_build_public_contract_and_error_taxonomy(tmp_path):
    frozen = tmp_path / "frozen"
    frozen.mkdir()
    src_dir = Path(__file__).resolve().parent
    (frozen / "enrollment.json").write_bytes((src_dir / "enrollment.json").read_bytes())
    (frozen / "protocol.json").write_bytes((src_dir / "protocol.json").read_bytes())
    tasks, plan_raw = sa.build_public_contract(frozen)
    assert len(tasks) == 8 and len(plan_raw["items"]) == 8
    assert [t["case_id"] for t in tasks] == list(sa.CASE_SYMBOLS)
    assert all(len(i["evidence"]) == len(sa.CASE_SYMBOLS[t["case_id"]]) for t, i in zip(tasks, plan_raw["items"]))

    # Verify error resolution classification attributes read-audit vs execution counterexamples cleanly.
    design = {"units": [{"id": "u1", "oracle": {"label": False}}, {"id": "u2", "oracle": {"label": False}}]}
    run_dir = tmp_path / "run"
    proj_dir = run_dir / "state_driven/run/worker"
    proj_dir.mkdir(parents=True)
    (proj_dir / "final-projection.json").write_text(json.dumps({
        "predictions": [
            {"unit_id": "u1", "raw_prediction": "true", "source_prediction": "unknown",
             "review_prediction": "unknown", "scheduled_prediction": "unknown", "no_read_audit_prediction": "unknown",
             "execution_status": "not_run", "review_status": "not_reviewed"},
            {"unit_id": "u2", "raw_prediction": "true", "source_prediction": "true",
             "review_prediction": "true", "scheduled_prediction": "unknown", "no_read_audit_prediction": "unknown",
             "execution_status": "counterexample_observed", "review_status": "not_reviewed"},
        ],
    }))
    rows = {r["method"]: r for r in sa.classify_error_resolution(design, run_dir)}
    by_uid = {i["unit_id"]: i for i in rows["state_driven"]["items"]}
    assert by_uid["u1"]["caught_by"] == "read_audit_or_source_gate"
    assert by_uid["u2"]["caught_by"] == "execution_counterexample"
