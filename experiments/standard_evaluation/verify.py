"""Reconcile locally stored reports, physical request ledgers and frozen source excerpts."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from oskernel_agent.evaluation.session import ENDPOINTS, DEFAULT_MODEL, estimate, tokens
from oskernel_agent.evaluation.standard import load_profile


def require(condition, label):
    if not condition:
        raise ValueError(f"验证失败，{label}")


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def verify_sources(report, repo):
    rows = {r["id"]: r for r in report["items"]}
    source = {}
    unique = set()

    def verify(e):
        path, span = e["ref"].rsplit(":", 1)
        if path not in source:
            file = (repo / path).resolve()
            require(file.is_relative_to(repo.resolve()), "路径范围")
            source[path] = file.read_text(encoding="utf-8", errors="replace").splitlines()
        lo, hi = map(int, span.split("-"))
        require(1 <= lo <= hi <= len(source[path]), "证据行范围")
        require("\n".join(source[path][lo - 1 : hi]) == e["text"], "源码原文")
        unique.add(e["ref"])

    standard = load_profile(
        "kernel-v1" if report["standard"]["id"] == "macro-kernel-1.0" else "kernel"
    )
    require(report["standard"]["sha256"] == standard.info["sha256"], "标准版本")
    require(set(rows) == {i.id for i in standard.items}, "标准编号")
    for item in rows.values():
        for check in item["checks"]:
            for span in check["evidence"] + check["route"]:
                verify(span)
    for m in report["merits"]:
        require(rows[m["base"]]["status"] == "implemented" and m["evidence"], "基础能力")
        for span in m["evidence"]:
            verify(span)
            require(span["origin"] == "project", "增量归属")
    require(len(unique) == report["validation"]["unique_spans"], "去重后引用数")


def run(folder, kernels, stages):
    receipts = {}
    bill = Counter()
    for stage in stages:
        for path in stage.glob("*/calls.jsonl"):
            for line in path.read_text(encoding="utf-8").splitlines():
                row = json.loads(line)
                bill["attempts"] += 1
                if row["status"] == 200:
                    require(row["returned_models"] == [DEFAULT_MODEL], "平台返回模型")
                    receipts[row["sha256"]] = row
                    bill.update(tokens(row["usage"]))
                else:
                    bill["failed"] += 1

    results = {}
    used = set()
    for name in ("controls", "sc7", "mossos"):
        root = folder / name
        report = read(root / ("controls.json" if name == "controls" else "evaluation.json"))
        method = report["method"]
        endpoint = next(k for k, v in ENDPOINTS.items() if v == method["channel"])
        counts = Counter()
        for key in method["request_sha256"]:
            saved = read(root / "responses" / (key + ".json"))
            raw = json.dumps([endpoint, saved["request"]], ensure_ascii=False, sort_keys=True)
            require(hashlib.sha256(raw.encode()).hexdigest() == key == saved["sha256"], "请求摘要")
            require(
                key in receipts and receipts[key]["usage"] == saved["response"]["usage"], "用量回执"
            )
            counts.update(tokens(receipts[key]["usage"]))
            used.add(key)
        require(counts == Counter(method["usage"]), "请求计量")
        if name == "controls":
            results[name] = {"cases": report["cases"], "correct": report["correct"]}
        else:
            verify_sources(report, kernels / name)
            results[name] = {k: report[k] for k in ("basic", "advanced", "validation")}
        results[name]["requests"] = method["requests"]

    summary = {
        "reports": results,
        "physical": dict(bill),
        "unique_used": len(used),
        "unused_responses": len(set(receipts) - used),
        "model": DEFAULT_MODEL,
        "estimated_rmb": estimate(DEFAULT_MODEL, bill),
    }
    (folder / "validation.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--kernels", type=Path, default=Path("../benchmarks/kernels"))
    parser.add_argument("--ledgers", type=Path, nargs="+")
    args = parser.parse_args()
    run(args.folder, args.kernels, args.ledgers or [args.folder])
