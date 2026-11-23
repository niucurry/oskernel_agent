"""Reconstruct native-core labels from separate raw files, ELF and compiler outputs."""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from oskernel_agent.analysis.execution_evidence import parse_json


def checked(ok, error):
    if not ok:
        raise ValueError(error)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return parse_json(path.read_bytes())


def verify(frozen, expected):
    checked(sha(frozen / "freeze.json") == expected, "freeze hash")
    spec = read(frozen / "freeze.json")
    checked(all(sha(frozen / name) == h for name, h in spec["inputs"].items()), "frozen file hash")
    repo = Path(spec["repo"])
    out, stage = frozen / "execution", frozen / "execution/stage"
    tree = read(frozen / "upstream-tree.json")
    git = ["/usr/bin/git", "-C", str(repo)]
    checked(subprocess.check_output([*git, "rev-parse", "HEAD", "HEAD^{tree}"]).decode().splitlines()
            == [spec["commit"], spec["git_tree"]], "revision")
    checked(not subprocess.check_output([*git, "status", "--porcelain", "--untracked-files=all"]), "checkout changes")
    entries = subprocess.check_output([*git, "ls-tree", "-rz", "HEAD"]).rstrip(b"\0").split(b"\0")
    found = set()
    for entry in entries:
        prefix, raw_path = entry.decode().split("\t")
        mode, kind, oid = prefix.split()
        found.add(raw_path)
        row = tree[raw_path]
        checked((row["mode"], row["object"]) == (mode, oid), raw_path)
        if kind == "blob":
            checked(sha(repo / raw_path) == row["sha256"], "source changed: " + raw_path)
        else:
            checked(mode == "160000" and kind == "commit" and "sha256" not in row, "gitlink")
    checked(found == set(tree), "source denominator")

    protocol, enrollment = read(frozen / "protocol.json"), read(frozen / "enrollment.json")
    cases = protocol["cases"]
    ids = [case["id"] for case in cases]
    result = read(out / "result.json")
    checked(ids == spec["case_order"] == [t["id"] for t in enrollment["cases"]] == [t["id"] for t in result["items"]],
            "case denominator/order")
    checked(spec["executions_so_far"] == 0 and spec["observed_labels"] == [None] * len(ids)
            and read(out / "started.json")["freeze_sha256"] == result["freeze_sha256"] == expected, "run binding")
    checked(sha(stage / "harness.c") == spec["inputs"]["harness.c"], "harness")
    units = read(frozen / "unit-inputs.json")
    compiled = set()
    for i, unit in enumerate(["harness.c", *protocol["sources"]]):
        cmd = read(out / f"compile-{i}.json")
        checked(cmd["returncode"] == 0 and not cmd["timed_out"] and cmd["argv"][-4] == "-c", "compiler exit")
        paths = (stage / f"unit-{i}.d").read_text().replace("\\\n", " ").split(":", 1)[1].split()
        upstream = {p.removeprefix("upstream/") for p in paths if p.startswith("upstream/")}
        checked(set(paths) == {"upstream/" + p for p in upstream} | ({"harness.c"} if i == 0 else set())
                and upstream == set(units[unit]), "compiler dependencies")
        compiled.update(upstream)
    checked(all(sha(stage / "upstream" / p) == tree[p]["sha256"] for p in compiled), "staged inputs")
    elf = stage / "observation"
    binary = read(out / "binary.json")
    checked(sha(elf) == binary["sha256"] and all(sha(stage / n) == h for n, h in binary["objects"].items()), "binary")
    symbols = {r[2]: r[0] for line in subprocess.check_output(
        ["/usr/bin/nm", "-g", "--defined-only", elf], text=True).splitlines() if len(r := line.split()) == 3 and r[1] == "T"}
    checked(set(protocol["symbols"]) == set(binary["linked_symbols"]), "linked function denominator")
    for name, saved in binary["linked_symbols"].items():
        checked(symbols[name] == saved["address"], name)
        loc = subprocess.check_output(["/usr/bin/addr2line", "-f", "-e", elf, symbols[name]], text=True).splitlines()
        checked(loc[0] == name and loc[1].split(" (")[0] == f"/work/upstream/{saved['path']}:{saved['line']}", name)
        checked(1 <= saved["line"] <= len((repo / saved["path"]).read_bytes().splitlines()), name + " source range")

    raw_hashes, rows = {}, []
    for case, saved in zip(cases, result["items"], strict=True):
        values = []
        checked(len(saved["attempts"]) == protocol["replicates"] == 2, case["id"] + " repetitions")
        for index, attempt in enumerate(saved["attempts"], 1):
            name = f"{case['id']}-{index}"
            capture = out / (name + ".json")
            log = read(capture)
            stdout, stderr = [(out / (name + "." + channel)).read_bytes() for channel in ("stdout", "stderr")]
            checked(stdout.decode() == log["stdout"] and stderr.decode() == log["stderr"], name + " raw channels")
            checked(sha(capture) == attempt["raw_sha256"], name + " digest")
            checked(log["argv"][-2:] == ["/work/observation", case["id"]] and log["work_readonly"]
                    and "--unshare-all" in log["argv"] and "--clearenv" in log["argv"]
                    and log["wall_time_limit_seconds"] == protocol["case_seconds"], name + " invocation")
            checked(log["returncode"] == 0 and log["timed_out"] is False
                    and stderr.decode().splitlines() == ["begin " + case["id"], "end " + case["id"]], name + " completion")
            fields = parse_json(stdout)
            checked(type(fields) is dict and set(fields) == set(case["setup"]) | set(case["predicate"])
                    and all(type(v) is int for v in fields.values()), name + " field types")
            checked(attempt["fields"] == fields and attempt["status"] == "observed", name + " saved observation")
            checked(all(fields[k] == v for k, v in case["setup"].items()), name + " preconditions")
            values.append(fields)
            for ext in ("json", "stdout", "stderr"):
                raw_hashes[name + "." + ext] = sha(out / (name + "." + ext))
        checked(values[0] == values[1], case["id"] + " repetitions disagree")
        label = dict((k, values[0][k]) for k in case["predicate"]) == case["predicate"]
        checked(label is saved["label"], case["id"] + " saved truth")
        rows.append({"id": case["id"], "label": label, "fields": values[0]})
    checked(result["source_unchanged"] and result["staged_inputs_unchanged"] and not result["failure"], "end state")
    return {"freeze_sha256": expected, "result_sha256": sha(out / "result.json"), "binary_sha256": sha(elf),
            "tracked_blobs": sum("sha256" in r for r in tree.values()), "gitlinks": sum(r["mode"] == "160000" for r in tree.values()),
            "compiled_upstream_files": len(compiled), "linked_symbols": sorted(binary["linked_symbols"]),
            "raw_hashes": raw_hashes, "cases": rows, "replicates_per_case": 2, "external_model_requests": 0}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--frozen", required=True, type=Path)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--output", required=True, type=Path)
    args = cli.parse_args()
    receipt = verify(args.frozen, args.sha256)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, ensure_ascii=False, sort_keys=True, indent=2)
        stream.write("\n")
    print(json.dumps({k: receipt[k] for k in ("tracked_blobs", "gitlinks", "compiled_upstream_files", "result_sha256")}))
