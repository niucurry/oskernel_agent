"""Select source before coverage, then measure one independent GCC trace per enrolled case."""
from __future__ import annotations

import argparse
import gzip
import importlib.util
import json
import shutil
import subprocess
import time
from pathlib import Path

from oskernel_agent.analysis import read_coverage
from oskernel_agent.analysis.execution_evidence import digest, parse_json

BASE = Path(__file__).resolve().parent
GCOV = "/usr/bin/gcov-13"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(p):
    return digest(p.read_bytes())


def read(p):
    return parse_json(p.read_bytes())


def save(p, data):
    with p.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    impl = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(impl)
    return impl


def pack(names, functions, budget):
    chosen, skipped, cost = [], [], 0
    for name in dict.fromkeys(names):
        size = functions[name]["bytes"]
        if cost + size > budget:
            skipped.append(name)
        else:
            chosen.append(name)
            cost += size
    return {"chosen": chosen, "skipped": skipped, "bytes": cost}


def freeze(finite, out):
    rules = read(BASE / "coverage_protocol.json")
    require(sha(finite / "freeze.json") == rules["parent_freeze_sha256"]
            and sha(finite / "execution/result.json") == rules["parent_result_sha256"], "original behavioral experiment")
    parent = read(finite / "freeze.json")
    repo = Path(parent["repo"])
    require(out != finite and finite not in out.parents and repo not in out.parents and out != repo, "use separate output")
    require(all(sha(finite / n) == h for n, h in parent["inputs"].items()), "original frozen materials")
    tree = read(finite / "upstream-tree.json")
    protocol = read(finite / "protocol.json")
    functions = {}
    for path in protocol["sources"]:
        source = (repo / path).read_bytes()
        inventory = read_coverage.source_functions(repo, path)
        require(inventory["status"] == "parsed" and inventory["sha256"] == digest(source) == tree[path]["sha256"], path)
        lines = source.splitlines(keepends=True)
        for f in inventory["functions"]:
            symbol = f["symbol"]
            require(symbol not in functions, "ambiguous symbol")
            start, end = f["start_line"], f["end_line"]
            raw = b"".join(lines[start - 1:end])
            functions[symbol] = {"path": path, "start": start, "end": end, "sha256": digest(raw),
                                 "bytes": len(raw), "calls": sorted(set(f["calls"]))}
    require(set(parent["case_order"]) == set(rules["cases"]), "case denominator")
    choices = {}
    for case, direct in rules["cases"].items():
        expanded = list(direct[:2])
        for root in direct[:2]:
            expanded.extend(name for name in functions[root]["calls"] if name in functions)
        expanded.extend(direct[2:])
        choices[case] = {str(cap): {method: pack(order, functions, cap) for method, order in
                                    (("api", direct), ("one_hop", expanded))} for cap in rules["source_byte_budgets"]}
    gcc = protocol["compiler"]
    commands = {}
    for name in [*(f"compile-{i}" for i in range(5)), "link"]:
        previous = read(finite / "execution" / (name + ".json"))["argv"]
        commands[name] = [gcc, "--coverage", *previous[previous.index(gcc) + 1:]]
    out.mkdir(mode=0o700)
    for filename, target in (("coverage_protocol.json", "protocol.json"), ("coverage_study.py", "runner.py")):
        shutil.copyfile(BASE / filename, out / target)
    save(out / "selections.json", {"functions": functions, "choices": choices})
    freeze_record = {"finite": str(finite), "inputs": {p.name: sha(p) for p in out.iterdir()},
                     "read_coverage_sha256": sha(Path(read_coverage.__file__)), "gcov_sha256": sha(Path(GCOV)),
                     "commands": commands, "case_order": parent["case_order"], "profile_runs": 0, "created_unix": time.time()}
    save(out / "freeze.json", freeze_record)
    return sha(out / "freeze.json")


def counts(folder, sources, upstream):
    possible, executed, seen = set(), set(), set()
    files = sorted(folder.glob("*.gcov.json.gz"))
    require(len(files) == len(sources), "incomplete set of gcov JSON files")
    for file in files:
        with gzip.open(file, "rb") as stream:
            data = parse_json(stream.read())
        require(data["current_working_directory"] == "/work" and data["gcc_version"].startswith("13."), "unexpected compiler coordinates")
        for item in data["files"]:
            raw = item["file"].removeprefix("/work/")
            if raw not in {"upstream/" + p for p in sources}:
                continue
            path = raw.removeprefix("upstream/")
            seen.add(path)
            n = len((upstream / path).read_bytes().splitlines())
            for line in item["lines"]:
                number, count = line["line_number"], line["count"]
                require(type(number) is int and 1 <= number <= n and type(count) is int and count >= 0, "invalid source counter")
                possible.add((path, number))
                if count:
                    executed.add((path, number))
    require(seen == set(sources) and executed, "missing measured translation unit or empty trace")
    return possible, executed


def measure(selection, functions, possible, executed):
    wanted = {(functions[name]["path"], line) for name in selection["chosen"]
              for line in range(functions[name]["start"], functions[name]["end"] + 1)}
    return {"hit": len(wanted & executed), "executed": len(executed),
            "selected_countable": len(wanted & possible), "source_bytes": selection["bytes"]}


def execute(frozen, expected):
    require(sha(frozen / "freeze.json") == expected, "study digest differs")
    spec = read(frozen / "freeze.json")
    require(all(sha(frozen / n) == h for n, h in spec["inputs"].items()) and sha(Path(__file__)) == spec["inputs"]["runner.py"]
            and sha(Path(GCOV)) == spec["gcov_sha256"] and sha(Path(read_coverage.__file__)) == spec["read_coverage_sha256"], "frozen implementation")
    finite = Path(spec["finite"])
    rules, selections = read(frozen / "protocol.json"), read(frozen / "selections.json")
    require(sha(finite / "freeze.json") == rules["parent_freeze_sha256"] and
            sha(finite / "execution/result.json") == rules["parent_result_sha256"], "parent outputs changed")
    parent = read(finite / "freeze.json")
    require(all(sha(Path(p)) == h for p, h in parent["tools"].items())
            and all(sha(finite / n) == h for n, h in parent["inputs"].items()), "parent build changed")
    native = module(finite / "runner.py", "frozen_contiki_reader")
    isolated = module(finite / "isolation.py", "frozen_contiki_process").isolated
    tree = read(finite / "upstream-tree.json")
    repo = Path(parent["repo"])
    require(native.source_tree(repo, parent["commit"]) == tree, "original checkout differs")
    protocol = read(finite / "protocol.json")
    baseline = {r["id"]: r for r in read(finite / "execution/result.json")["items"]}
    src_hashes = {p: tree[p]["sha256"] for files in read(finite / "unit-inputs.json").values() for p in files}
    out = frozen / "execution"
    out.mkdir(mode=0o700)
    save(out / "started.json", {"freeze_sha256": expected, "started_unix": time.time()})
    build = out / "build"
    build.mkdir()
    originals = finite / "execution/stage"
    results = {case: {"status": "not_run"} for case in spec["case_order"]}
    failure = None
    try:
        shutil.copytree(originals / "upstream", build / "upstream")
        shutil.copyfile(finite / "harness.c", build / "harness.c")
        require(all(sha(build / "upstream" / p) == s for p, s in src_hashes.items()), "copied sources")
        for name in [*(f"compile-{i}" for i in range(5)), "link"]:
            step = isolated(build, spec["commands"][name], out, name, writable=True, timeout=protocol["build_seconds_per_command"])
            require(step["returncode"] == 0 and not step["timed_out"], name + " failed")
        require(all((build / f"unit-{i}.d").read_bytes() == (originals / f"unit-{i}.d").read_bytes() for i in range(5)), "different include closure")
        binary = build / "observation"
        immutable = {"observation": sha(binary), **{f"unit-{i}.gcno": sha(build / f"unit-{i}.gcno") for i in range(5)}}
        save(out / "instrumented.json", immutable)
        for case in spec["case_order"]:
            folder = out / case
            folder.mkdir()
            try:
                for filename in immutable:
                    shutil.copy2(build / filename, folder / filename)
                run = isolated(folder, ["/work/observation", case], folder, "observe", writable=True, timeout=protocol["case_seconds"])
                require(run["returncode"] == 0 and not run["timed_out"] and run["stderr"].splitlines() ==
                        ["begin " + case, "end " + case], "instrumented run incomplete")
                values = parse_json(run["stdout"])
                references = baseline[case]["attempts"]
                require(all(type(v) is int for v in values.values()) and len(references) == 2 and
                        all(r["status"] == "observed" and r["fields"] == values for r in references), "instrumented behavior differs")
                require(all((folder / f"unit-{i}.gcda").is_file() for i in range(5)), "missing profile counter file")
                gcov = isolated(folder, [GCOV, "--json-format", *[f"unit-{i}.gcno" for i in range(1, 5)]],
                                folder, "gcov", writable=True, timeout=protocol["build_seconds_per_command"])
                require(gcov["returncode"] == 0 and not gcov["timed_out"] and not gcov["stderr"], "gcov export failed")
                require(all(sha(folder / n) == h for n, h in immutable.items()), "binary or profile notes changed")
                possible, executed = counts(folder, protocol["sources"], build / "upstream")
                scores = {cap: {method: measure(choice, selections["functions"], possible, executed)
                                for method, choice in methods.items()} for cap, methods in selections["choices"][case].items()}
                results[case] = {"status": "observed", "fields": values, "scores": scores,
                                 "raw": {p.name: sha(p) for p in folder.iterdir() if p.name not in immutable}}
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
                results[case] = {"status": "unavailable", "reason": str(exc)}
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        failure = str(exc)
    try:
        intact = native.source_tree(repo, parent["commit"]) == tree and sha(build / "harness.c") == parent["inputs"]["harness.c"]
        intact = intact and all(sha(build / "upstream" / p) == h for p, h in src_hashes.items())
    except (OSError, ValueError, subprocess.SubprocessError):
        intact = False
    if not intact:
        for row in results.values():
            row.pop("scores", None)
            row.update(status="unavailable", reason="source integrity check failed")
    result = {"freeze_sha256": expected, "failure": failure, "source_unchanged": intact, "items": results, "model_requests": 0}
    save(out / "result.json", result)
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="action", required=True)
    new = commands.add_parser("freeze")
    new.add_argument("--finite", type=Path, required=True)
    new.add_argument("--output", type=Path, required=True)
    run = commands.add_parser("measure")
    run.add_argument("--frozen", type=Path, required=True)
    run.add_argument("--sha256", required=True)
    args = cli.parse_args()
    if args.action == "freeze":
        print(freeze(args.finite.resolve(), args.output.resolve()))
    else:
        result = execute(args.frozen.resolve(), args.sha256)
        print(json.dumps({c: r.get("reason", r["status"]) for c, r in result["items"].items()}))
        if result["failure"] or not result["source_unchanged"] or any(r["status"] != "observed" for r in result["items"].values()):
            raise SystemExit(1)
