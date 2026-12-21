"""[Research-only post-hoc audit utility] Never invoked by production oskernel-evaluate."""

from __future__ import annotations

import argparse
from pathlib import Path

from .ballots import JUDGES, batches
from .audit import review_experiment
from .consensus import merge
from .evidence import freeze, load_plan, prepare, read, verify_sources, write
from .report import render
from .runner import run


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="[仅限论文科研阶段验证使用] 对已完成的阿里云百炼国产模型实验答卷做事后独立审核，不参与实际内核评价系统部署与计分"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    check=commands.add_parser("audit",help="读取百炼原始答卷，另存审核意见")
    check.add_argument("--experiment",type=Path,required=True,help="主实验目录，含 evaluation.json 与原始回执")
    check.add_argument("--out",type=Path,required=True,help="单独保存审核意见的目录")
    check.add_argument("--judge",choices=tuple(JUDGES),help="单独补齐一位审核者的记录")
    check.add_argument("--workers",type=int,choices=range(1,5),default=1)
    check.add_argument("--agy",default="agy")
    check.add_argument("--online", action="store_true",help="将现有判定、理由和证据发给审核者，不改变实验结果")
    p = commands.add_parser("prepare", help="离线生成历史对照所用证据包")
    p.add_argument("--report", type=Path, required=True, help="原 evaluation.json")
    p.add_argument("--scope", default="all", choices=("all", "changes", "findings"))
    p.add_argument(
        "--extra", action="store_true", help="为 Rust 典型接口补充检索线索，单列未连接引用"
    )
    r = commands.add_parser("run", help="离线读取历史独立评判缓存")
    r.add_argument("--judge", choices=tuple(JUDGES), help="只取回一位评审的记录，暂不汇总")
    r.add_argument(
        "--workers", type=int, choices=range(1, 5), default=1, help="每个模型的最大并行批数"
    )
    offline = commands.add_parser("replay", help="严格离线复核并生成报告")
    for sub in (p, r, offline):
        sub.add_argument("--out", type=Path, required=True, help="证据包目录，与原报告分开")
        sub.add_argument("--repo", type=Path, required=sub is p, help="同时核验当前源码快照")
        sub.add_argument("--ownership", type=Path, help="外部项目归属 JSON")
    args = parser.parse_args(argv)
    out = args.out
    try:
        if args.command=="audit":
            n,skipped=review_experiment(args.experiment,out,online=args.online,workers=args.workers,
                agy=args.agy,judges=(args.judge,) if args.judge else tuple(JUDGES))
            print(f"审核 {n} 项，未送审 {skipped} 项。主实验答卷保持不变。")
            return
        if args.ownership and (
            not args.repo or args.ownership.resolve().is_relative_to(args.repo.resolve())
        ):
            raise ValueError("请指定源码目录，并使用仓库外的归属清单")
        if args.repo and out.resolve().is_relative_to(args.repo.resolve()):
            raise ValueError("结果目录应位于被测仓库外")
        ownership = read(args.ownership) if args.ownership else None
        if args.command == "prepare":
            if out.resolve() == args.report.parent.resolve() or (out / "evaluation.json").exists():
                raise ValueError("请将证据包与原报告分开")
            plan = prepare(
                args.repo,
                read(args.report),
                scope=args.scope,
                ownership=ownership,
                extra=args.extra,
            )
            plan = freeze(out, plan)
            print(
                f"送审 {len(plan['packets'])} 条，每位评审 {len(list(batches(plan)))} 批，跳过或推导 {len(plan['skipped'])} 条"
            )
            return
        plan = load_plan(out)
        if args.repo:
            verify_sources(plan, args.repo, ownership)
        if (out / "evaluation.json").exists():
            raise ValueError("禁止覆盖原评判目录")
        if args.command == "run":
            results = run(
                plan,
                out,
                workers=args.workers,
                judges=(args.judge,) if args.judge else tuple(JUDGES),
            )
        else:
            results = run(plan, out)
        records = [r for judge in results.values() for r in judge["records"]]
        fresh = sum(r["fresh"] for r in records)
        print(
            f"共读取 {len(records)} 次回答，新增 {fresh} 次，无效 {sum(bool(r.get('invalid')) for r in records)} 次"
        )
        if len(results) == len(JUDGES):
            result = merge(plan, results)
            html = render(result, plan)
            write(out / "result.json", result)
            (out / "report.html").write_text(html, encoding="utf-8")
            print(out / "report.html", result["sha256"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
