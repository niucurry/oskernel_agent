"""Re-use executable observations. Program names and expected results never enter prompts."""

from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from pathlib import Path

from oskernel_agent.evaluation.judging.evidence import VERSION, freeze, prepare, read, write
from oskernel_agent.evaluation.pipeline import evaluate
from oskernel_agent.evaluation.provenance import fingerprint
from oskernel_agent.evaluation.source import Sources
from oskernel_agent.evaluation.standard import load_profile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--study", type=Path, default=Path("data/output/kernel_study"))
    parser.add_argument("--out", type=Path, default=Path("data/output/kernel_judge/programs"))
    args = parser.parse_args()
    std = load_profile("kernel")
    baselines = {}
    packets = []
    labels = {}
    records = {}
    for case in ("stateful", "controls"):
        base = args.study / case
        material = read(base / "measurements.json")
        if material["standard"] != std.info["sha256"]:
            raise ValueError("标准不一致")
        for row in material["rows"]:
            if case == "controls" and row["item"] != "FS12":
                continue
            files = read(base / row["key"] / "program.json")
            if (
                hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
                != row["fixture_sha256"]
            ):
                raise ValueError("源程序变化")
            with tempfile.TemporaryDirectory() as temp:
                repo = Path(temp) / "repo"
                for name, code in files.items():
                    dest = (repo / name).resolve()
                    if not dest.is_relative_to(repo):
                        raise ValueError("路径越界")
                    dest.parent.mkdir(exist_ok=True, parents=True)
                    dest.write_text(code)
                src = Sources(repo)
                if src.snapshot["tree_sha256"] != row["tree"]:
                    raise ValueError("索引变化")
                include = {row["item"]}
                if row["item"] == "SC-A3":
                    include.add("SC05")
                report = evaluate(
                    repo,
                    std,
                    engine="coherent",
                    sources=src,
                    exclude=[s.id for s in std.items if s.id not in include],
                )
                plan = prepare(repo, report, sources=src)
            salt = row["tree"][:16]
            key = salt + "-" + row["item"]
            if key in labels or plan["skipped"]:
                raise ValueError("对照样例重复或无法取证 " + row["key"])
            labels[key] = dict(
                key=row["key"],
                expected=row["expected"],
                observed=row["observed"],
                owner=row["owner"],
                family=row["family"],
                level=row["difficulty"],
                study=case,
                previous=row["engines"]["coherent"]["status"],
            )
            records[key] = report["provenance"]["decision_sha256"]
            for packet in plan["packets"]:
                item = packet["id"]
                packet["id"] = salt + "-" + item
                meta = plan["baseline"][item]
                if packet["merit"]:
                    meta["base"] = salt + "-" + meta["base"]
                    packet["merit"]["base"] = meta["base"]
                baselines[packet["id"]] = dict(meta, standard_item=item)
                packets.append(packet)
    plan = dict(
        version=VERSION,
        repo="programs",
        source={"programs": len(labels)},
        standard=std.info["sha256"],
        discovery=fingerprint(records),
        scope="all",
        extra=False,
        baseline=baselines,
        packets=sorted(packets, key=lambda x: fingerprint(x["id"])),
        skipped={},
    )
    freeze(args.out, plan)
    write(args.out / "measurements.json", labels)
    print(len(labels), "programs", len(packets), "packets")


if __name__ == "__main__":
    main()
