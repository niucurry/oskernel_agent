"""Small labelled C examples for functionality/attribution, including a naming holdout."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from oskernel_agent.evaluation.pipeline import evaluate
from oskernel_agent.evaluation.review import Reviewer
from oskernel_agent.evaluation.session import DEFAULT_MODEL, BailianSession
from oskernel_agent.evaluation.standard import load_standard

SPEC = {
    "id": "storage-control-1",
    "title": "存储控制样例",
    "scope": "只核对写入与变化统计",
    "items": [
        {
            "id": "B",
            "name": "保存数值",
            "entries": ["sys_store"],
            "checks": [["store", "把输入 n 存入持久的全局数值变量", r"saved_value\s*=\s*n\b"]],
        },
        {
            "id": "A",
            "base": "B",
            "name": "变化计数",
            "entries": ["sys_store"],
            "checks": [
                ["count", "仅当新旧值不同时累加变化次数", r"if\s*\(saved_value != n\) changes\+\+"]
            ],
        },
    ],
}
DISPATCH = "int dispatch(int n) { return sys_store(n); }\n"
ADAPTER = "int sys_store(int n) { return backend(n); }\n"
LOGIC = """int saved_value, changes;
int backend(int n) {
    if (saved_value != n) changes++;
    saved_value = n;
    return saved_value;
}
"""
# Expected answers are only consumed after evaluating the separate source tree.
CASES = {
    "project": (DISPATCH + ADAPTER + LOGIC, "", "implemented", "credited"),
    "library": (DISPATCH + ADAPTER, LOGIC, "implemented", "dependency"),
    "unconnected": (ADAPTER, LOGIC, "unknown", "unmet"),
    "unsupported": (
        DISPATCH + "int sys_store(int n) { return -ENOSYS; }\n",
        "",
        "missing",
        "unmet",
    ),
    "renamed": (
        DISPATCH + ADAPTER + LOGIC.replace("saved_value", "last_number"),
        "",
        "implemented",
        "credited",
    ),
}


def run(out, online=False):
    out.mkdir(parents=True, exist_ok=True)
    session = BailianSession(out) if online else None
    reviewer = Reviewer("", "", DEFAULT_MODEL, session=session) if session else None
    results = []
    with TemporaryDirectory() as tmp:
        spec = Path(tmp) / "spec.json"
        spec.write_text(json.dumps(SPEC, ensure_ascii=False), encoding="utf-8")
        standard = load_standard(spec)
        for name, (kernel, lib, base, merit) in CASES.items():
            repo = Path(tmp) / name
            repo.mkdir()
            (repo / "kernel.c").write_text(kernel, encoding="utf-8")
            if lib:
                (repo / "vendor").mkdir()
                (repo / "vendor" / "store.c").write_text(lib, encoding="utf-8")
            report = evaluate(repo, standard, reviewer=reviewer)
            first, second = report["items"]
            expected = [base, merit]
            actual = [first["status"], second["merit"]]
            result = {
                "case": name,
                "expected": expected,
                "actual": actual,
                "pass": actual == expected,
                "static": first["static_status"],
                "items": report["items"],
                "merits": report["merits"],
            }
            results.append(result)
            print(name, actual, expected, flush=True)
    summary = {
        "mode": "semantic" if online else "static",
        "cases": len(results),
        "correct": sum(x["pass"] for x in results),
        "results": results,
        "method": reviewer.summary() if reviewer else {},
    }
    (out / "controls.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        summary["correct"],
        "/",
        len(results),
        {k: v for k, v in summary["method"].items() if k != "request_sha256"},
    )
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--bailian", action="store_true")
    args = parser.parse_args()
    run(args.out, args.bailian)
