import importlib.util
import json
from pathlib import Path

import pytest

BASE = Path(__file__).resolve().parent
loader = importlib.util.spec_from_file_location("contiki_native_runner_tests", BASE / "run.py")
runner = importlib.util.module_from_spec(loader)
loader.loader.exec_module(runner)
CASE = {"id": "fixture", "setup": {"started": 1}, "predicate": {"value": 2}}


def receipt(**changes):
    return {"timed_out": False, "returncode": 0, "stderr": "begin fixture\nend fixture\n",
            "stdout": '{"started":1,"value":2}\n'} | changes


def attempt(raw):
    status, fields = runner.observation(CASE, raw)
    return {"status": status, "fields": fields}


@pytest.mark.parametrize(("changes", "status"), [
    ({"timed_out": True}, "timeout"), ({"returncode": 9}, "nonzero_exit"),
    ({"stderr": "begin fixture"}, "incomplete_phases"),
    ({"stdout": '{"started":1,"value":2,"value":2}'}, "invalid_output"),
    ({"stdout": '{"started":1,"value":true}'}, "invalid_fields"),
    ({"stdout": '{"started":1}'}, "invalid_fields"),
    ({"stdout": '{"started":0,"value":0}'}, "precondition_failed"),
])
def test_unknown_keeps_both_slots(changes, status):
    bad = attempt(receipt(**changes))
    assert bad["status"] == status
    row = runner.summarize(CASE, [attempt(receipt()), bad])
    assert row["label"] is None and len(row["attempts"]) == 2


def test_agreement_is_about_raw_fields_and_can_establish_false():
    a = attempt(receipt(stdout='{"started":1,"value":3}'))
    b = attempt(receipt(stdout='{"started":1,"value":4}'))
    assert runner.summarize(CASE, [a, a])["label"] is False
    assert runner.summarize(CASE, [a, b])["label"] is None
    assert runner.summarize(CASE, [a])["label"] is None
    assert runner.summarize(CASE, [attempt(receipt())] * 2)["label"] is True


def test_enrolled_predicates_distinct_from_setup_and_exact_roster():
    enrollment = runner.read(BASE / "enrollment.json")
    protocol = runner.read(BASE / "protocol.json")
    assert runner.sha(BASE / "enrollment.json") == protocol["enrollment_sha256"]
    assert [r["id"] for r in enrollment["cases"]] == [r["id"] for r in protocol["cases"]]
    assert len(enrollment["cases"]) == len({r["id"] for r in protocol["cases"]}) == 8
    for case in protocol["cases"]:
        assert case["setup"] and case["predicate"]
        assert not case["setup"].keys() & case["predicate"].keys()
        positive = {"timed_out": False, "returncode": 0, "stdout": json.dumps(case["setup"] | case["predicate"]),
                    "stderr": f"begin {case['id']}\nend {case['id']}\n"}
        assert runner.observation(case, positive)[0] == "observed"


def test_reject_wrong_freeze_before_creating_execution(tmp_path):
    runner.save(tmp_path / "freeze.json", {"id": "fixture"})
    with pytest.raises(ValueError, match="digest mismatch"):
        runner.execute(tmp_path, "0" * 64)
    assert not (tmp_path / "execution").exists()
