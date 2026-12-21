"""Run an offline evaluation, or explicitly opt in to two semantic readings per item."""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path

from .pipeline import evaluate
from .report import render
from .standard import SUBSYSTEMS, load_profile, load_standard


def main(argv=None):
    parser = argparse.ArgumentParser(description="按标准核对内核功能及项目亮点，默认离线")
    parser.add_argument("--repo", type=Path, required=True, help="被评价仓库")
    parser.add_argument("--out", type=Path, required=True, help="报告目录")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument(
        "--profile",
        choices=["kernel", "kernel-v1", *SUBSYSTEMS],
        default="kernel",
        help="默认按 2026 赛规十域评价，kernel-v1 保留历史实验",
    )
    scope.add_argument("--standard", type=Path, help="外部标准 JSON")
    parser.add_argument(
        "--stage",
        choices=["preliminary", "final"],
        default="final",
        help="初赛仅 QEMU，决赛包含两种真机",
    )
    parser.add_argument(
        "--observations", type=Path, help="可选的实测记录清单 JSON，需绑定源码和标准摘要"
    )
    parser.add_argument(
        "--engine",
        choices=[
            "auto",
            "v2",
            "v2-no-cartography",
            "v2-no-dataflow",
            "v2-single-read",
            "raw-llm",
            "coherent",
            "joint-v1",
            "legacy",
            "shallow",
            "no-guards",
            "no-project",
        ],
        default="auto",
        help="联合求解 v2、历史 v1 或消融实验臂。auto 默认保持历史 coherent 兼容",
    )
    parser.add_argument("--jobs", type=int, choices=range(1, 9), default=1, help="并发评价项数")
    parser.add_argument("--ownership", type=Path, help="外部来源映射 JSON")
    parser.add_argument("--exclude", action="append", default=[], help="声明不适用的编号，可重复")
    channel = parser.add_mutually_exclusive_group()
    channel.add_argument(
        "--bailian",
        action="store_true",
        help="显式使用实验配置中的百炼凭证，发送证据片段并保留调用记录",
    )
    channel.add_argument(
        "--replay", type=Path, help="只读取已有百炼结果目录，缺记录即停止，完全离线"
    )
    channel.add_argument("--upstream", help="显式启用语义复核，将相关源码发至指定 OpenAI 兼容 API")
    parser.add_argument("--model", help="语义复核模型，密钥取自 OSKERNEL_EVAL_API_KEY")
    args = parser.parse_args(argv)
    if not args.repo.is_dir():
        parser.error("仓库目录不存在")
    if not args.bailian and bool(args.upstream) != bool(args.model):
        parser.error("--upstream 和 --model 必须同时指定")
    for path in (args.standard, args.ownership, args.observations):
        if path and path.resolve().is_relative_to(args.repo.resolve()):
            parser.error("标准、来源映射和实测清单必须在被测仓库外")
    if args.replay and args.replay.resolve() == args.out.resolve():
        parser.error("离线复用必须写到新的结果目录")
    if args.out.resolve().is_relative_to(args.repo.resolve()):
        parser.error("评价结果必须保存在被测仓库外")
    reviewer = None
    if args.upstream:
        from .review import Reviewer

        reviewer = Reviewer(args.upstream, os.getenv("OSKERNEL_EVAL_API_KEY", ""), args.model)
    try:
        standard = load_standard(args.standard) if args.standard else load_profile(args.profile)
        if args.bailian or args.replay:
            from .review import Reviewer
            from .session import DEFAULT_MODEL, BailianSession

            session = (
                BailianSession.replay(args.replay)
                if args.replay
                else BailianSession(args.out, args.model or DEFAULT_MODEL)
            )
            reviewer = Reviewer("", "", session.model, session=session)
        origins = json.loads(args.ownership.read_text(encoding="utf-8")) if args.ownership else {}
        if args.replay:
            previous = json.loads((args.replay / "evaluation.json").read_text(encoding="utf-8"))
            if args.engine == "auto":
                args.engine = (
                    "joint-v1"
                    if previous["method"].get("algorithm") == "joint-witness-1"
                    else previous["method"].get("engine", "legacy")
                )
        report = evaluate(
            args.repo,
            standard,
            ownership=origins,
            exclude=args.exclude,
            reviewer=reviewer,
            jobs=args.jobs,
            engine=args.engine,
            stage=args.stage,
            observations_path=args.observations,
        )
        if (
            args.engine == "auto"
            and standard.info.get("areas")
            and report["method"]["engine"] == "legacy"
        ):
            print(
                "未安装语法解析器，本次使用旧规则。请安装 requirements.txt 中的三项 tree-sitter 依赖以启用联合求解。"
            )
        if args.replay and previous.get("provenance"):
            expected = previous["provenance"]["decision_sha256"]
            if report["provenance"]["decision_sha256"] != expected:
                raise ValueError("离线复放与原判定不一致，请单独标记重评分")
            queue = previous["provenance"].get("review_queue_sha256")
            if queue and report["provenance"]["review_queue_sha256"] != queue:
                raise ValueError("人工复核清单摘要不一致")
            report["provenance"]["replayed_decision_sha256"] = expected
        html = render(report)
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "evaluation.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        (args.out / "report.html").write_text(html, encoding="utf-8")
    except (ValueError, OSError, re.error) as exc:
        parser.error(str(exc))
    print(
        f"{report['repo']}  {report['basic']}  亮点 {len(report['merits'])}  {args.out / 'report.html'}"
    )
    if reviewer:
        print(
            json.dumps(
                {
                    k: v
                    for k, v in report["method"].items()
                    if k not in {"request_sha256", "response_sha256", "review_queue"}
                },
                ensure_ascii=False,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
