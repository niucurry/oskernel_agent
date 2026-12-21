"""Offline defaults. Explicit --online only for a fresh or resumed model run."""

from __future__ import annotations

import argparse
import hashlib
import json
import tarfile
import shutil
import time
import urllib.request
from pathlib import Path

from oskernel_agent.evaluation.pipeline import evaluate
from oskernel_agent.evaluation.report import render
from oskernel_agent.evaluation.review import Reviewer
from oskernel_agent.evaluation.session import BailianSession
from oskernel_agent.evaluation.source import Sources
from oskernel_agent.evaluation.standard import load_profile

HERE = Path(__file__).parent
ROOT = HERE.resolve().parents[2]
OUT = ROOT / "data/output/kernel_study"
REFERENCE = json.loads((HERE / "external.json").read_text())
ENGINES = ("legacy", "no-guards", "no-project", "shallow", "coherent")


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def fetch(name, spec, download):
    root = OUT / "external" / name
    archive = root.with_suffix(".tgz")
    if not archive.exists():
        if not download:
            raise ValueError("缺少外部快照，请显式添加 --fetch")
        archive.parent.mkdir(exist_ok=True, parents=True)
        url = f"https://codeload.github.com/{spec['project']}/tar.gz/{spec['commit']}"
        with urllib.request.urlopen(url, timeout=60) as response:
            archive.write_bytes(response.read())
    if hashlib.sha256(archive.read_bytes()).hexdigest() != spec["archive"]:
        raise ValueError("外部源码压缩包摘要不一致")
    with tarfile.open(archive, "r:gz") as tar:
        expected = set()
        for member in tar:
            if not member.isfile():
                continue
            rel = Path(*Path(member.name).parts[1:])
            path = root / rel
            if not path.resolve().is_relative_to(root.resolve()):
                raise ValueError("非法路径")
            expected.add(rel)
            data = tar.extractfile(member).read()
            if not path.exists():
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(data)
            elif data != path.read_bytes():
                raise ValueError(f"外部文件已修改 {rel}")
        if any(p.relative_to(root) not in expected for p in root.rglob("*") if p.is_file()):
            raise ValueError("外部目录出现额外文件")
    for value in spec["reference"].values():
        for citation in value[1:3]:
            path, lines = citation.split(":")
            lo, hi = map(int, lines.split("-"))
            if not 1 <= lo <= hi <= len((root / path).read_text().splitlines()):
                raise ValueError("参考行范围无效")
    return root


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["external", "competition"])
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--original", action="store_true", help="reproduce initial path policy")
    parser.add_argument(
        "--mapped", action="store_true", help="current prompt with explicit function ranges"
    )
    parser.add_argument("--only", choices=["sc7", "mossos", "xv6", "rcore"])
    parser.add_argument(
        "--rescore", action="store_true", help="offline rescore using original request cache"
    )
    flags = parser.add_mutually_exclusive_group()
    flags.add_argument("--online", action="store_true")
    flags.add_argument("--replay", action="store_true")
    parser.add_argument(
        "--model", choices=["deepseek-v4.1-flash", "qwen3.8-flash"], default="deepseek-v4.1-flash"
    )
    args = parser.parse_args()
    if args.rescore and (args.original or args.online or args.replay):
        parser.error("--rescore is offline and applies only to revision 2")
    if args.mapped and (args.original or not (args.online or args.replay)):
        parser.error("--mapped requires --online or --replay")
    std = load_profile("kernel")
    real = args.phase == "competition"
    for name in ["sc7", "mossos"] if real else REFERENCE:
        if args.only and name != args.only:
            continue
        repo = (
            ROOT.parent / "benchmarks/kernels" / name
            if real
            else fetch(name, REFERENCE[name], args.fetch)
        )
        exclude = (
            [] if real else [i.id for i in std.items if i.id not in REFERENCE[name]["reference"]]
        )
        start = time.monotonic()
        index = Sources(repo)
        print(name, "index", round(time.monotonic() - start, 2), flush=True)
        model_run = args.online or args.replay or args.rescore
        base = OUT if args.original else OUT / "revision"
        if args.mapped:
            base = OUT / "final"
        for engine in ["coherent"] if model_run or not args.original else ENGINES:
            folder = (
                base
                / (
                    ("semantic" if args.model.startswith("deepseek") else "qwen")
                    if model_run
                    else "static/" + engine
                )
                / name
            )
            if engine == "coherent" and args.original:
                engine = "joint-v1"
            reviewer = None
            if model_run:
                original = OUT / folder.parent.name / name
                if (
                    not args.original
                    and not args.replay
                    and not args.mapped
                    and (original / "responses").exists()
                ):
                    target = folder / "responses"
                    target.mkdir(parents=True, exist_ok=True, mode=0o700)
                    for entry in (original / "responses").glob("*.json"):
                        if not (target / entry.name).exists():
                            shutil.copy2(entry, target / entry.name)
                if args.rescore:
                    session = BailianSession.replay(original)
                else:
                    session = (
                        BailianSession.replay(folder)
                        if args.replay
                        else BailianSession(folder, args.model)
                    )
                reviewer = Reviewer("", "", session.model, session=session)
                if not args.mapped:
                    reviewer.packet_format = "flat"  # frozen comparison prompts
            start = time.monotonic()
            report = evaluate(
                repo, std, sources=index, exclude=exclude, engine=engine, reviewer=reviewer, jobs=3
            )
            print(name, engine, report["basic"], round(time.monotonic() - start, 2), flush=True)
            if args.replay:
                old = json.loads((folder / "evaluation.json").read_text())
                if (
                    old["provenance"]["decision_sha256"] != report["provenance"]["decision_sha256"]
                    or report["method"]["physical_requests"]
                ):
                    raise ValueError("原始决定无法复现")
                folder = base / "replay" / folder.parent.name / name
            write(folder / "evaluation.json", report)
            (folder / "report.html").write_text(render(report))


if __name__ == "__main__":
    main()
