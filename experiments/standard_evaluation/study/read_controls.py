"""Supplemental semantic evaluation on the same 81 source trees. No labels in prompts."""

import argparse
import json
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from controls import BASE
from run import write
from oskernel_agent.evaluation.pipeline import evaluate
from oskernel_agent.evaluation.review import Reviewer
from oskernel_agent.evaluation.session import BailianSession
from oskernel_agent.evaluation.standard import load_profile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--online", action="store_true", help="otherwise replay offline")
    parser.add_argument("--stateful", action="store_true")
    args = parser.parse_args()
    base = BASE.parent / "stateful" if args.stateful else BASE
    std = load_profile("kernel")
    rows = json.loads((base / "measurements.json").read_text())["rows"]

    def run(row):
        key = row["key"]
        root = base / key
        folder = root / "model"
        session = BailianSession(folder) if args.online else BailianSession.replay(folder)
        reviewer = Reviewer("", "", session.model, session=session)
        if not args.stateful:
            reviewer.packet_format = "flat"
        item = row["item"]
        skip = [i.id for i in std.items if i.id not in {item, "SC05" if row["owner"] else item}]
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            for path, code in json.loads((root / "program.json").read_text()).items():
                target = (repo / path).resolve()
                if not target.is_relative_to(repo):
                    raise ValueError("越界文件")
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_text(code)
            report = evaluate(repo, std, engine="coherent", exclude=skip, reviewer=reviewer)
            if report["source"]["tree_sha256"] != row["tree"]:
                raise ValueError("源码变化")
            if args.online:
                write(folder / "evaluation.json", report)
            else:
                expected = json.loads((folder / "evaluation.json").read_text())
                if (
                    report["method"]["physical_requests"]
                    or report["provenance"]["decision_sha256"]
                    != expected["provenance"]["decision_sha256"]
                ):
                    raise ValueError(key)
        return (
            key,
            report["provenance"]["decision_sha256"],
            [x["kind"] for x in report["method"]["review_queue"]],
        )

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(run, rows))
    hashes = {k: h for k, h, _ in results}
    if not args.online:
        write(base / "triage.json", {k: a for k, _, a in results if a})
    write(base / ("online.json" if args.online else "replay.json"), hashes)
    print("matched" if not args.online else "reviewed", len(hashes))


if __name__ == "__main__":
    main()
