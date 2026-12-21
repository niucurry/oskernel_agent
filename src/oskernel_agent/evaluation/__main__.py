"""Production kernel evaluation CLI: offline static analysis or Alibaba Cloud Bailian domestic models only."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from .pipeline import evaluate
from .report import render
from .session import DEFAULT_MODEL, RATES, BailianSession, ensure_domestic_bailian_model
from .standard import SUBSYSTEMS, load_profile, load_standard


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="按 2026 标准评价内核功能、自研亮点与分级缺陷（默认离线；在线语义评价仅使用阿里云百炼国产模型）"
    )
    parser.add_argument("--repo", type=Path, required=True, help="被评价内核仓库路径")
    parser.add_argument("--out", type=Path, required=True, help="评价报告输出目录")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument(
        "--profile",
        choices=["kernel", "kernel-v1", *SUBSYSTEMS],
        default="kernel",
        help="默认按 2026 赛规十域综合评价，kernel-v1 保留早期历史兼容",
    )
    scope.add_argument("--standard", type=Path, help="外部自定义标准 JSON")
    parser.add_argument(
        "--stage",
        choices=["preliminary", "final"],
        default="final",
        help="初赛仅 QEMU，决赛包含两种真机实测项清单",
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
        help="默认 auto 启用 v2 引擎（多分辨率制图+Def-Use数据流+存在性见证+Selective-K3）",
    )
    parser.add_argument("--jobs", type=int, choices=range(1, 9), default=1, help="并发评价项数")
    parser.add_argument("--ownership", type=Path, help="外部代码归属映射 JSON")
    parser.add_argument("--exclude", action="append", default=[], help="声明不适用的标准编号，可重复")
    channel = parser.add_mutually_exclusive_group()
    channel.add_argument(
        "--bailian",
        action="store_true",
        help="启用阿里云百炼平台国产大模型语义评价（读取 config.toml 中的 [api] 凭证）",
    )
    channel.add_argument(
        "--replay", type=Path, help="仅离线复放已有阿里云百炼结果目录，缺记录即停止，完全不联网"
    )
    parser.add_argument(
        "--model",
        help=f"指定阿里云百炼国产模型（默认 {DEFAULT_MODEL}；可选 {', '.join(RATES)}）",
    )
    args = parser.parse_args(argv)
    if not args.repo.is_dir():
        parser.error("仓库目录不存在")
    if args.model and not args.bailian:
        parser.error("--model 仅在启用 --bailian 在线评价时配合使用")
    for path in (args.standard, args.ownership, args.observations):
        if path and path.resolve().is_relative_to(args.repo.resolve()):
            parser.error("标准、来源映射和实测清单必须在被测仓库外")
    if args.replay and args.replay.resolve() == args.out.resolve():
        parser.error("离线复用必须写到新的结果目录")
    if args.out.resolve().is_relative_to(args.repo.resolve()):
        parser.error("评价结果必须保存在被测仓库外")
    reviewer = None
    try:
        if args.model:
            ensure_domestic_bailian_model(args.model)
        standard = load_standard(args.standard) if args.standard else load_profile(args.profile)
        if args.bailian or args.replay:
            from .review import Reviewer

            session = (
                BailianSession.replay(args.replay)
                if args.replay
                else BailianSession(args.out, args.model)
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
