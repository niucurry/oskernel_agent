"""Reconstruct raw Contiki source windows and independently export the existing GCC counters."""
import argparse
import gzip
import hashlib
import json
import subprocess
from collections import Counter
from pathlib import Path


def need(ok, name):
    if not ok:
        raise ValueError(name)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def reconstruct(selection, source, functions, length):
    segments, available, complete_lines, touched_lines = [], bytearray(), set(), set()
    for name in selection["chosen"]:
        fn = functions[name]
        file, first, end = fn["path"], fn["start"], fn["end"]
        before, full, partial = len(available), 0, 0
        for n in range(first, end + 1):
            start = len(available)
            available.extend(source[file][n - 1])
            if len(available) <= length:
                full += 1
                complete_lines.add((file, n))
            elif start < length:
                partial = length - start
                touched_lines.add((file, n))
        need(hashlib.sha256(available[before:]).hexdigest() == fn["sha256"], name + " bytes")
        if before < length:
            segments.append({"symbol": name, "path": file, "start": first, "end": end, "delivered_bytes": min(len(available), length) - before,
                             "complete_lines": full, "partial_line_bytes": partial, "complete_function": len(available) <= length})
    need(len(available) == selection["bytes"] and length <= len(available), "source byte budget")
    return bytes(available), segments, complete_lines, touched_lines


def profile(case_dir, sources, previous, baseline, bins):
    need(previous["status"] == "observed" and all(sha(case_dir / n) == s for n, s in (previous["raw"] | bins).items()), "raw evidence")
    reply = read(case_dir / "observe.json")
    actual = (case_dir / "observe.stdout").read_bytes()
    need(reply["returncode"] == 0 and not reply["timed_out"] and actual == reply["stdout"].encode()
         and json.loads(actual) == previous["fields"] and len(baseline["attempts"]) == 2
         and all(a["fields"] == previous["fields"] for a in baseline["attempts"]), "three behavioral observations")
    possible, executed = set(), set()
    for i, path in enumerate(sources, 1):
        runner = subprocess.run(["/usr/bin/gcov-13", "--json-format", "--stdout", f"unit-{i}.gcno"], cwd=case_dir,
                                env={"PATH": "/usr/bin", "LC_ALL": "C"}, capture_output=True, check=True, timeout=10)
        data = json.loads(runner.stdout)
        need(not runner.stderr and data == json.loads(gzip.decompress((case_dir / f"unit-{i}.gcov.json.gz").read_bytes())), "GCC export differs")
        unit, = [r for r in data["files"] if r["file"].removeprefix("/work/") == "upstream/" + path]
        for line in unit["lines"]:
            key = (path, line["line_number"])
            possible.add(key)
            if line["count"] > 0:
                executed.add(key)
    return possible, executed


def verify(directory, expected):
    enrollment, rule = read(directory / "enrollment.json"), read(directory / "protocol.json")
    original = Path(enrollment["original_selection"])
    result = read(directory / "result.json")
    view = read(directory / "views.json")
    need(sha(directory / "result.json") == expected and sha(directory / "views.json") == result["views_sha256"]
         and sha(directory / "protocol.json") == result["protocol_sha256"] == enrollment["protocol_sha256"],
         "equal-byte study fingerprints")
    need(sha(original / "freeze.json") == rule["previous_freeze_sha256"] and
         sha(original / "execution/result.json") == result["previous_execution_sha256"] == rule["previous_execution_sha256"], "original run")
    previous, frozen = read(original / "execution/result.json"), read(original / "freeze.json")
    need(not previous["failure"] and previous["source_unchanged"] and sha(Path("/usr/bin/gcov-13")) == frozen["gcov_sha256"]
         and all(sha(original / p) == h for p, h in frozen["inputs"].items()), "original configuration")
    selections = read(original / "selections.json")
    bins = read(original / "execution/instrumented.json")
    finite = Path(frozen["finite"])
    need(sha(finite / "execution/result.json") == read(original / "protocol.json")["parent_result_sha256"]
         and sha(finite / "freeze.json") == read(original / "protocol.json")["parent_freeze_sha256"], "unmodified baseline")
    prior_items = {i["id"]: i for i in read(finite / "execution/result.json")["items"]}
    repo = Path(read(finite / "freeze.json")["repo"])
    sources = read(finite / "protocol.json")["sources"]
    tree = read(finite / "upstream-tree.json")
    need(all(sha(repo / p) == tree[p]["sha256"] for p in sources), "actual source files")
    lines = {p: (repo / p).read_bytes().splitlines(keepends=True) for p in sources}
    roster = {(case, cap) for case in frozen["case_order"] for cap in (1024, 4096)}
    views = {(g["case"], g["cap"]): g for g in view["pairs"]}
    scores = {(g["case"], g["cap"]): g for g in result["pairs"]}
    need(set(views) == set(scores) == roster and len(views) == len(view["pairs"]) == len(result["pairs"]), "all sixteen pairs")
    totals, sensitivity, changes, paths = {}, {}, {}, set()
    for case in frozen["case_order"]:
        saved = previous["items"][case]
        possible, executed = profile(original / "execution" / case, sources, saved, prior_items[case], bins)
        for cap in (1024, 4096):
            record, score = views[case, cap], scores[case, cap]
            pair = selections["choices"][case][str(cap)]
            limit = record["common_bytes"]
            full = []
            for method in ("api", "one_hop"):
                selected = record["methods"][method]
                content, pieces, complete, touched = reconstruct(pair[method], lines, selections["functions"], limit)
                full.append(content)
                filename = f"{case}-{cap}-{method}.bin"
                payload = directory / "inputs" / filename
                paths.add(filename)
                need(selected["pieces"] == pieces and filename == selected["file"] and content[:limit] == payload.read_bytes()
                     and sha(payload) == selected["sha256"], "materialized input interval")
                content[:limit].decode("utf-8", errors="strict")
                original_scores = saved["scores"][str(cap)][method]
                computed = {"hit": len(complete & executed), "executed": len(executed), "selected_countable": len(complete & possible),
                            "unexecuted_countable": len((complete & possible) - executed), "bytes": limit,
                            "complete_functions": sum(p["complete_function"] for p in pieces),
                            "partial_line_bytes": sum(p["partial_line_bytes"] for p in pieces),
                            "before_bytes": len(content), "before_hits": original_scores["hit"]}
                need(computed == score["methods"][method], "per-case source/coverage score")
                totals.setdefault(str(cap), {}).setdefault(method, Counter()).update(computed)
                sensitivity.setdefault(str(cap), Counter())[method] += len((complete | touched) & executed)
            maximum = min(map(len, full))
            # A valid UTF-8 truncation boundary never splits a continuation byte.
            need(all(any(candidate < len(s) and 0x80 <= s[candidate] <= 0xbf for s in full)
                     for candidate in range(limit + 1, maximum + 1)), "not the largest common valid prefix")
            delta = score["methods"]["one_hop"]["hit"] - score["methods"]["api"]["hit"]
            changes.setdefault(str(cap), Counter())["more" if delta > 0 else "fewer" if delta < 0 else "same"] += 1
    need(paths == {p.name for p in (directory / "inputs").iterdir()} and totals == result["totals"], "complete payload roster and totals")
    return {"result_sha256": expected, "views_sha256": result["views_sha256"], "pairs": len(roster),
            "verified_payloads": len(paths), "reexported_profiles": len(sources) * len(frozen["case_order"]),
            "behavior_triplets": len(frozen["case_order"]), "paired_changes": changes, "totals": totals,
            "hypothetical_hits_including_partial_lines": sensitivity, "new_model_requests": 0}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--result-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    receipt = verify(args.directory, args.result_sha256)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps({k: receipt[k] for k in ("verified_payloads", "reexported_profiles", "paired_changes", "hypothetical_hits_including_partial_lines")}))
