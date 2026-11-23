"""Materialize equal-size prefixes of the historical selections, then score complete lines."""
import argparse
import hashlib
from collections import Counter
from pathlib import Path

from experiments.contiki_native_20261120 import coverage_study as old


RULES = "95b052a114ce3a7770c5471b4c9b619d0e55553774d871d159c5d8e477a80d7f"
METHODS = ("api", "one_hop")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def common_limit(a, b):
    for stream in (a, b):
        stream.decode("utf-8", errors="strict")
    limit = min(len(a), len(b))
    while any(limit < len(s) and s[limit] & 0xc0 == 0x80 for s in (a, b)):
        limit -= 1
    return limit


def describe(chosen, functions, source_lines, limit):
    remaining, pieces, output = limit, [], bytearray()
    for name in chosen:
        if remaining == 0:
            break
        fn = functions[name]
        lines = source_lines[fn["path"]][fn["start"] - 1:fn["end"]]
        fragment = b"".join(lines)
        old.require(len(fragment) == fn["bytes"] and sha(fragment) == fn["sha256"], "frozen function " + name)
        size = min(remaining, len(fragment))
        output.extend(fragment[:size])
        complete, used = 0, 0
        for line in lines:
            if used + len(line) > size:
                break
            complete += 1
            used += len(line)
        pieces.append({"symbol": name, "path": fn["path"], "start": fn["start"], "end": fn["end"],
                       "delivered_bytes": size, "complete_lines": complete, "partial_line_bytes": size - used,
                       "complete_function": size == len(fragment)})
        remaining -= size
    old.require(remaining == 0, "not enough original source")
    return bytes(output), pieces


def parents(directory):
    rules, registration = old.read(directory / "protocol.json"), old.read(directory / "enrollment.json")
    archive = Path(registration["original_selection"])
    old.require(old.sha(directory / "protocol.json") == old.sha(Path(__file__).with_name("matched_bytes_protocol.json"))
                == RULES == registration["protocol_sha256"] and old.sha(archive / "freeze.json") == rules["previous_freeze_sha256"],
                "original protocols")
    provenance = old.read(archive / "freeze.json")
    old.require(all(old.sha(archive / n) == v for n, v in provenance["inputs"].items())
                and registration["previous_selections_sha256"] == provenance["inputs"]["selections.json"], "frozen ordering")
    finite = Path(provenance["finite"])
    old.require(old.sha(finite / "freeze.json") == old.read(archive / "protocol.json")["parent_freeze_sha256"], "original repository")
    return archive, finite, provenance, rules


def materialize(directory):
    archive, finite, parent, _ = parents(directory)
    repo = Path(old.read(finite / "freeze.json")["repo"])
    tree = old.read(finite / "upstream-tree.json")
    picks = old.read(archive / "selections.json")
    functions = picks["functions"]
    lines = {}
    for path in {f["path"] for f in functions.values()}:
        data = (repo / path).read_bytes()
        old.require(sha(data) == tree[path]["sha256"], "source hash")
        lines[path] = data.splitlines(keepends=True)
    store = directory / "inputs"
    store.mkdir(mode=0o700)
    rows = []
    for case in parent["case_order"]:
        for cap in ("1024", "4096"):
            pair = picks["choices"][case][cap]
            full = {m: describe(pair[m]["chosen"], functions, lines, pair[m]["bytes"])[0] for m in METHODS}
            limit = common_limit(full["api"], full["one_hop"])
            row = {"case": case, "cap": int(cap), "common_bytes": limit, "methods": {}}
            for method in METHODS:
                payload, pieces = describe(pair[method]["chosen"], functions, lines, limit)
                old.require(payload == full[method][:limit], "wrong view prefix")
                name = f"{case}-{cap}-{method}.bin"
                with (store / name).open("xb") as f:
                    f.write(payload)
                row["methods"][method] = {"file": name, "sha256": sha(payload), "before_bytes": len(full[method]), "pieces": pieces}
            rows.append(row)
    old.save(directory / "views.json", {"protocol_sha256": RULES, "implementation_sha256": old.sha(Path(__file__)), "pairs": rows})


def score(directory, expected):
    archive, finite, parent, rules = parents(directory)
    old.require(old.sha(directory / "views.json") == expected
                and old.sha(archive / "execution/result.json") == rules["previous_execution_sha256"], "locked views and outcomes")
    meta = old.read(directory / "views.json")
    previous = old.read(archive / "execution/result.json")["items"]
    sources = old.read(finite / "protocol.json")["sources"]
    repo = Path(old.read(finite / "freeze.json")["repo"])
    observed = {}
    for case in parent["case_order"]:
        folder = archive / "execution" / case
        old.require(all(old.sha(folder / f) == h for f, h in previous[case]["raw"].items()), "raw path counters")
        observed[case] = old.counts(folder, sources, repo)
    rows, totals = [], {}
    for pair in meta["pairs"]:
        case, cap = pair["case"], str(pair["cap"])
        possible, executed = observed[case]
        row = {"case": case, "cap": int(cap), "methods": {}}
        total = totals.setdefault(cap, {m: Counter() for m in METHODS})
        for method, view in pair["methods"].items():
            raw = (directory / "inputs" / view["file"]).read_bytes()
            old.require(sha(raw) == view["sha256"] and len(raw) == pair["common_bytes"], "input bytes")
            complete = {(p["path"], n) for p in view["pieces"] for n in range(p["start"], p["start"] + p["complete_lines"])}
            earlier = previous[case]["scores"][cap][method]
            values = {"hit": len(complete & executed), "executed": len(executed), "selected_countable": len(complete & possible),
                      "unexecuted_countable": len((complete & possible) - executed), "bytes": len(raw),
                      "complete_functions": sum(p["complete_function"] for p in view["pieces"]),
                      "partial_line_bytes": sum(p["partial_line_bytes"] for p in view["pieces"]),
                      "before_bytes": view["before_bytes"], "before_hits": earlier["hit"]}
            old.require(values["hit"] <= earlier["hit"] and view["before_bytes"] == earlier["source_bytes"], "not a prefix of original result")
            row["methods"][method] = values
            total[method].update(values)
        rows.append(row)
    old.save(directory / "result.json", {"views_sha256": expected, "protocol_sha256": RULES, "previous_execution_sha256": rules["previous_execution_sha256"],
                                         "pairs": rows, "totals": totals, "new_subject_processes": 0, "new_model_requests": 0})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="action", required=True)
    for action in ("materialize", "score"):
        command = sub.add_parser(action)
        command.add_argument("--directory", type=Path, required=True)
        if action == "score":
            command.add_argument("--views-sha256", required=True)
    args = cli.parse_args()
    if args.action == "materialize":
        materialize(args.directory)
        print(old.sha(args.directory / "views.json"))
    else:
        score(args.directory, args.views_sha256)
        print(old.sha(args.directory / "result.json"))
