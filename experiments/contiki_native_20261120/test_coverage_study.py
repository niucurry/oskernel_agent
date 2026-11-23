import gzip
import importlib.util
import json
from pathlib import Path

import pytest

BASE = Path(__file__).resolve().parent
loader = importlib.util.spec_from_file_location("contiki_coverage_test", BASE / "coverage_study.py")
study = importlib.util.module_from_spec(loader)
loader.loader.exec_module(study)


def test_whole_span_budget_and_duplicate_calls():
    funcs = {k: {"bytes": n} for k, n in (("a", 5), ("b", 7), ("c", 3))}
    assert study.pack(["a", "b", "a", "c"], funcs, 8) == {"chosen": ["a", "c"], "skipped": ["b"], "bytes": 8}


def test_hits_keep_file_identity_and_exclude_uncounted_lines():
    functions = {"f": {"path": "a.c", "start": 1, "end": 4}}
    got = study.measure({"chosen": ["f"], "bytes": 8}, functions, {("a.c", 1), ("a.c", 2), ("b.c", 1)}, {("a.c", 2), ("b.c", 1)})
    assert got == {"hit": 1, "executed": 2, "selected_countable": 2, "source_bytes": 8}


def test_profile_requires_all_units_and_deduplicates_line_rows(tmp_path):
    (tmp_path / "a.c").write_text("x\ny\n")
    rows = [{"line_number": 1, "count": 0}, {"line_number": 1, "count": 2}, {"line_number": 2, "count": 0}]
    raw = {"current_working_directory": "/work", "gcc_version": "13.3.0", "files": [{"file": "upstream/a.c", "lines": rows}]}
    (tmp_path / "a.gcov.json.gz").write_bytes(gzip.compress(json.dumps(raw).encode()))
    assert study.counts(tmp_path, ["a.c"], tmp_path) == ({("a.c", 1), ("a.c", 2)}, {("a.c", 1)})
    with pytest.raises(ValueError, match="incomplete"):
        study.counts(tmp_path, ["a.c", "b.c"], tmp_path)
