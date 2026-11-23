"""Re-export raw GCC counters and recompute selected source bytes and all paired overlap counts."""
import argparse
import gzip
import hashlib
import json
import subprocess
from collections import Counter
from pathlib import Path


def need(condition, field):
    if not condition:
        raise ValueError(field)


def hashfile(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def read(p):
    return json.loads(p.read_bytes())


def verify(frozen, expected):
    need(hashfile(frozen / "freeze.json") == expected, "selection freeze")
    spec, rules = read(frozen / "freeze.json"), read(frozen / "protocol.json")
    need(all(hashfile(frozen / f) == h for f, h in spec["inputs"].items()) and spec["profile_runs"] == 0, "frozen files")
    src = Path(spec["finite"])
    need(hashfile(src / "freeze.json") == rules["parent_freeze_sha256"] and
         hashfile(src / "execution/result.json") == rules["parent_result_sha256"], "parent freeze and results")
    parent = read(src / "freeze.json")
    upstream = Path(parent["repo"])
    archive = frozen / "execution"
    result = read(archive / "result.json")
    need(result["freeze_sha256"] == expected and result["source_unchanged"] and not result["failure"], "trace completion")
    lookup = read(frozen / "selections.json")
    bins = read(archive / "instrumented.json")
    need(hashfile(Path("/usr/bin/gcov-13")) == spec["gcov_sha256"] and
         all(hashfile(archive / "build" / f) == h for f, h in bins.items()), "profiling toolchain")
    sources = read(src / "protocol.json")["sources"]
    lines = {p: (upstream / p).read_bytes().splitlines(keepends=True) for p in sources}
    ranges = {}
    for name, fn in lookup["functions"].items():
        location = range(fn["start"], fn["end"] + 1)
        raw = b"".join(lines[fn["path"]][n - 1] for n in location)
        need(len(raw) == fn["bytes"] and hashlib.sha256(raw).hexdigest() == fn["sha256"], name + " original function")
        ranges[name] = {(fn["path"], n) for n in location}
    parent_rows = {c["id"]: c for c in read(src / "execution/result.json")["items"]}
    total, pairs, exports = {}, [], 0
    need(set(result["items"]) == set(parent_rows) == set(spec["case_order"]), "case denominator")
    for case in spec["case_order"]:
        saved, folder = result["items"][case], archive / case
        need(saved["status"] == "observed" and all(hashfile(folder / n) == h for n, h in (bins | saved["raw"]).items()), case + " raw inputs")
        original = read(folder / "observe.json")
        need(original["returncode"] == 0 and not original["timed_out"] and original["stdout"].encode() == (folder / "observe.stdout").read_bytes()
             and json.loads(original["stdout"]) == saved["fields"] and all(a["fields"] == saved["fields"] for a in parent_rows[case]["attempts"]), case + " outputs")
        instrumented, hit = set(), set()
        for i, path in enumerate(sources, 1):
            out = subprocess.run(["/usr/bin/gcov-13", "--json-format", "--stdout", f"unit-{i}.gcno"], cwd=folder,
                                 env={"PATH": "/usr/bin", "LC_ALL": "C"}, capture_output=True, timeout=10, check=True)
            data = json.loads(out.stdout)
            need(not out.stderr and data == json.loads(gzip.decompress((folder / f"unit-{i}.gcov.json.gz").read_bytes())), case + " raw profile")
            entry, = [f for f in data["files"] if f["file"].removeprefix("/work/") == "upstream/" + path]
            for row in entry["lines"]:
                key = path, row["line_number"]
                instrumented.add(key)
                if row["count"] > 0:
                    hit.add(key)
            exports += 1
        for cap, methods in lookup["choices"][case].items():
            measured = {}
            for method, selection in methods.items():
                chosen = set().union(*(ranges[name] for name in selection["chosen"]))
                used = sum(len(lines[path][n - 1]) for path, n in chosen)
                need(used == selection["bytes"] <= int(cap), case + " selection size")
                scores = {"hit": sum(k in chosen for k in hit), "executed": len(hit),
                          "selected_countable": len(chosen & instrumented), "source_bytes": used}
                need(scores == saved["scores"][cap][method], case + " overlap")
                total.setdefault(cap, {}).setdefault(method, Counter()).update(scores)
                measured[method] = scores
            pairs.append({"case": case, "byte_cap": int(cap), "executed": len(hit), "methods": measured,
                          "added_hits": measured["one_hop"]["hit"] - measured["api"]["hit"]})
    return {"frozen_sha256": expected, "result_sha256": hashfile(archive / "result.json"),
            "binary_sha256": bins["observation"], "case_unit_profiles_reexported": exports,
            "cases": len(spec["case_order"]), "paired_cells": pairs, "totals": total,
            "matched_original_behavior": True, "external_model_requests": 0}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frozen", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = verify(args.frozen, args.sha256)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps(data["totals"]))
