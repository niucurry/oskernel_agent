"""Freeze and run the enrolled, finite Contiki-NG native-core observations."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import platform
import shutil
import subprocess
import time
from pathlib import Path

from oskernel_agent.analysis import execution_evidence as evidence

BASE = Path(__file__).resolve().parent
CLEAN_ENV = {"PATH": "/usr/bin", "LC_ALL": "C"}
FAMILY_HOME = Path("/home/niu")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    return evidence.digest(path.read_bytes())


def read(path):
    return evidence.parse_json(path.read_bytes())


def save(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def command(argv, cwd):
    return subprocess.check_output(argv, cwd=cwd, env=CLEAN_ENV, timeout=40)


def source_tree(repo, commit):
    def git(*args):
        return command(["/usr/bin/git", *args], repo)

    require(git("rev-parse", "HEAD").decode().strip() == commit, "wrong subject commit")
    require(not git("status", "--porcelain", "--untracked-files=all"), "subject checkout changed")
    tree = {}
    for line in git("ls-tree", "-rz", commit).split(b"\0"):
        if not line:
            continue
        header, name = line.split(b"\t", 1)
        mode, kind, oid = header.decode().split()
        relative = os.fsdecode(name)
        path = repo / relative
        row = {"mode": mode, "object": oid}
        if mode == "160000" and kind == "commit":
            require(not path.exists() or (path.is_dir() and not any(path.iterdir())), "unexpected populated submodule")
        else:
            require(kind == "blob" and mode in ("100644", "100755") and not path.is_symlink(), "unexpected entry type")
            data = path.read_bytes()
            blob = b"blob " + str(len(data)).encode() + b"\0" + data
            require(hashlib.sha1(blob).hexdigest() == oid, "checkout differs from immutable Git blob: " + relative)
            row["sha256"] = evidence.digest(data)
        tree[relative] = row
    return tree


def depfiles(raw):
    return raw.replace("\\\n", " ").split(":", 1)[1].split()


def inputs_by_unit(repo, protocol):
    units = {}
    flags = [*protocol["flags"], *["-I" + p for p in protocol["include_paths"]]]
    for unit in ["harness.c", *protocol["sources"]]:
        source = str(BASE / unit) if unit == "harness.c" else unit
        raw = command([protocol["compiler"], *flags, "-MM", source], repo)
        paths = set(depfiles(raw.decode()))
        if unit == "harness.c":
            paths.remove(source)
        units[unit] = sorted(paths)
    return units


def tool_files(repo, gcc):
    paths = {gcc, "/usr/bin/bwrap", "/usr/bin/nm", "/usr/bin/addr2line", "/usr/bin/as", "/usr/bin/ld"}
    for arg in ("-print-prog-name=cc1", "-print-prog-name=collect2", "-print-file-name=libc.so.6"):
        paths.add(str(Path(command([gcc, arg], repo).decode().strip()).resolve(strict=True)))
    return {p: sha(Path(p)) for p in sorted(paths)}


def freeze(repo, enrollment_dir, out):
    from exposure import audit

    protocol = read(BASE / "protocol.json")
    enrollment = read(enrollment_dir / "enrollment.json")
    early = read(enrollment_dir / "enrollment-receipt.json")
    require(sha(enrollment_dir / "enrollment.json") == protocol["enrollment_sha256"] == early["sha256"]
            == sha(BASE / "enrollment.json"), "candidate enrollment changed")
    require(early["repository_checked_out"] is False and early["executions"] == early["model_requests"] == 0,
            "unexpected enrollment receipt")
    ids = [row["id"] for row in enrollment["cases"]]
    require(ids == [row["id"] for row in protocol["cases"]] and len(set(ids)) == early["cases"] == 8
            and protocol["replicates"] == 2, "changed denominator")
    tree = source_tree(repo, enrollment["commit"])
    units = inputs_by_unit(repo, protocol)
    selected = {p: tree[p]["sha256"] for files in units.values() for p in files}
    history = audit(FAMILY_HOME / "agent-research", FAMILY_HOME / "agent-independent-data-20261117",
                    FAMILY_HOME / "agent-recall-integration-20261101/acceptance-fa1a8acf", selected)
    tools = tool_files(repo, protocol["compiler"])
    require(out != repo and repo not in out.parents, "output inside subject")
    out.mkdir(mode=0o700)
    for src, name in ((BASE / "protocol.json", "protocol.json"), (BASE / "harness.c", "harness.c"),
                      (Path(__file__), "runner.py"), (BASE / "exposure.py", "exposure.py"),
                      (BASE.parent / "execution_validation_20261114/run.py", "isolation.py"),
                      (enrollment_dir / "enrollment.json", "enrollment.json"),
                      (enrollment_dir / "enrollment-receipt.json", "enrollment-receipt.json"),
                      (repo / "LICENSE.md", "LICENSE.md")):
        shutil.copyfile(src, out / name)
    save(out / "upstream-tree.json", tree)
    save(out / "exposure.json", history)
    save(out / "unit-inputs.json", units)
    spec = {"commit": enrollment["commit"], "repo": str(repo), "git_tree": command(
        ["/usr/bin/git", "rev-parse", "HEAD^{tree}"], repo).decode().strip(),
        "compiler_version": command([protocol["compiler"], "--version"], repo).decode().splitlines()[0],
        "machine": platform.machine(), "tools": tools, "parser_sha256": sha(Path(evidence.__file__)),
        "inputs": {p.name: sha(p) for p in out.iterdir()}, "case_order": ids,
        "repetitions": 2, "executions_so_far": 0, "observed_labels": [None] * len(ids),
        "freeze_unix": time.time(), "external_model_requests": 0}
    save(out / "freeze.json", spec)
    return sha(out / "freeze.json")


def observation(case, receipt):
    if receipt["timed_out"]:
        return "timeout", None
    if receipt["returncode"] != 0:
        return "nonzero_exit", None
    if receipt["stderr"].splitlines() != [phase + " " + case["id"] for phase in ("begin", "end")]:
        return "incomplete_phases", None
    try:
        fields = evidence.parse_json(receipt["stdout"])
    except ValueError:
        return "invalid_output", None
    if not isinstance(fields, dict) or set(fields) != case["setup"].keys() | case["predicate"].keys():
        return "invalid_fields", None
    if any(type(value) is not int for value in fields.values()):
        return "invalid_fields", None
    if any(fields[key] != value for key, value in case["setup"].items()):
        return "precondition_failed", fields
    return "observed", fields


def summarize(case, attempts):
    valid = (len(attempts) == 2 and all(r["status"] == "observed" for r in attempts)
             and attempts[0]["fields"] == attempts[1]["fields"])
    label = all(attempts[0]["fields"][k] == v for k, v in case["predicate"].items()) if valid else None
    return {"id": case["id"], "label": label, "attempts": attempts}


def build(stage, out, protocol, units, isolated):
    gcc = protocol["compiler"]
    objects = []
    for i, unit in enumerate(["harness.c", *protocol["sources"]]):
        source = unit if unit == "harness.c" else "upstream/" + unit
        obj, dep = f"unit-{i}.o", f"unit-{i}.d"
        args = [gcc, *protocol["flags"], *["-Iupstream/" + p for p in protocol["include_paths"]],
                "-MMD", "-MF", dep, "-c", source, "-o", obj]
        log = isolated(stage, args, out, f"compile-{i}", writable=True, timeout=protocol["build_seconds_per_command"])
        require(log["returncode"] == 0 and not log["timed_out"], f"compile failed: {unit}")
        paths = set(depfiles((stage / dep).read_text()))
        expected = {"upstream/" + path for path in units[unit]}
        if unit == "harness.c":
            expected.add(unit)
        require(paths == expected, "compiler used different inputs: " + unit)
        objects.append(obj)
    link = isolated(stage, [gcc, *objects, "-Wl,-z,defs", "-o", "observation"], out, "link",
                    timeout=protocol["build_seconds_per_command"], writable=True)
    require(link["returncode"] == 0 and not link["timed_out"], "link failed")
    binary = stage / "observation"
    binary_data = binary.read_bytes()
    require(binary_data[:6] == b"\x7fELF\x02\x01" and int.from_bytes(binary_data[18:20], "little") == 62,
            "expected x86-64 ELF")
    nm = command(["/usr/bin/nm", "--defined-only", "-g", str(binary)], stage).decode()
    functions = {words[2]: words[0] for line in nm.splitlines() if len(words := line.split()) == 3 and words[1] == "T"}
    locations = {}
    for name in protocol["symbols"]:
        with_line = command(["/usr/bin/addr2line", "-e", str(binary), functions[name]], stage).decode().strip()
        location, number = with_line.split(" (", 1)[0].rsplit(":", 1)
        relative = Path(location).relative_to("/work/upstream").as_posix()
        require(relative in protocol["sources"] and int(number) > 0, "wrong compiled origin: " + name)
        locations[name] = {"path": relative, "line": int(number), "address": functions[name]}
    return {"sha256": sha(binary), "linked_symbols": locations, "objects": {name: sha(stage / name) for name in objects}}


def execute(frozen, expected):
    require(sha(frozen / "freeze.json") == expected, "freeze digest mismatch")
    spec = read(frozen / "freeze.json")
    require(all(sha(frozen / p) == s for p, s in spec["inputs"].items()), "frozen files changed")
    require(sha(Path(__file__)) == spec["inputs"]["runner.py"] and sha(Path(evidence.__file__)) == spec["parser_sha256"],
            "executing different evaluator")
    require(all(sha(Path(p)) == s for p, s in spec["tools"].items()), "toolchain changed")
    protocol, repo = read(frozen / "protocol.json"), Path(spec["repo"])
    tree = read(frozen / "upstream-tree.json")
    units = read(frozen / "unit-inputs.json")
    require(source_tree(repo, spec["commit"]) == tree, "source differs from freeze")
    loader = importlib.util.spec_from_file_location("contiki_frozen_isolation", frozen / "isolation.py")
    shared = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(shared)
    out = frozen / "execution"
    out.mkdir(mode=0o700)
    save(out / "started.json", {"freeze_sha256": expected, "started_unix": time.time()})
    stage = out / "stage"
    attempts = {case["id"]: [] for case in protocol["cases"]}
    failure = None
    selected = sorted({p for paths in units.values() for p in paths})
    try:
        stage.mkdir()
        shutil.copyfile(frozen / "harness.c", stage / "harness.c")
        for path in selected:
            dest = stage / "upstream" / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(repo / path, dest)
        require(all(sha(stage / "upstream" / p) == tree[p]["sha256"] for p in selected), "stage copy differs")
        binary = build(stage, out, protocol, units, shared.isolated)
        save(out / "binary.json", binary)
        for case in protocol["cases"]:
            for repeat in range(1, protocol["replicates"] + 1):
                name = f"{case['id']}-{repeat}"
                log = shared.isolated(stage, ["/work/observation", case["id"]], out, name, timeout=protocol["case_seconds"])
                status, fields = observation(case, log)
                attempts[case["id"]].append({"status": status, "fields": fields, "raw_sha256": sha(out / (name + ".json"))})
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        failure = f"{type(exc).__name__}: {exc}"
    rows = []
    for case in protocol["cases"]:
        slots = attempts[case["id"]]
        slots.extend({"status": "not_run", "fields": None} for _ in range(protocol["replicates"] - len(slots)))
        rows.append(summarize(case, slots))
    try:
        unchanged = source_tree(repo, spec["commit"]) == tree
        staged_unchanged = (sha(stage / "harness.c") == spec["inputs"]["harness.c"]
                            and all(sha(stage / "upstream" / p) == tree[p]["sha256"] for p in selected))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        unchanged = staged_unchanged = False
        failure = (failure + "; " if failure else "") + f"final inventory: {exc}"
    result = {"freeze_sha256": expected, "failure": failure, "source_unchanged": unchanged,
              "staged_inputs_unchanged": staged_unchanged, "external_model_requests": 0, "items": rows}
    save(out / "result.json", result)
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="action", required=True)
    new = commands.add_parser("freeze")
    for name in ("repo", "enrollment-dir", "output"):
        new.add_argument("--" + name, type=Path, required=True)
    run = commands.add_parser("execute")
    run.add_argument("--frozen", type=Path, required=True)
    run.add_argument("--sha256", required=True)
    args = cli.parse_args()
    if args.action == "freeze":
        print(freeze(args.repo.resolve(), args.enrollment_dir.resolve(), args.output.resolve()))
    else:
        result = execute(args.frozen.resolve(), args.sha256)
        print(json.dumps({k: v for k, v in result.items() if k != "items"}, ensure_ascii=False))
        print(json.dumps({row["id"]: row["label"] for row in result["items"]}))
        if result["failure"] or not (result["source_unchanged"] and result["staged_inputs_unchanged"]):
            raise SystemExit(1)
