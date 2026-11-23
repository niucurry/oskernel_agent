"""Three report methods on the existing frozen FreeRTOS public tasks and case binary."""

from __future__ import annotations

import shutil
from pathlib import Path

from oskernel_agent.analysis.execution_evidence import digest
from oskernel_agent.engines.validation_execution import ExecutionCases
from oskernel_agent.reports.html_tree import render_tree_html
from report_contract import PREFIX, write_json

# Existing evaluator build of the frozen public configuration and harness.
BINARY_SHA = "2c1f4d3fcf79bac9bbcb0e29bafacc2249e40179e0bb6ce2261f230543816194"
METHODS = {
    "author": {"coverage_rereads": 0, "recall": False, "review": False, "decision": "raw_prediction"},
    "review": {"coverage_rereads": 0, "recall": False, "review": True, "decision": "review_prediction"},
    "state-driven": {"coverage_rereads": 2, "recall": True, "review": True, "validation_credits": 10,
                     "decision": "scheduled_prediction"},
}


def execution_cases(task, questions, work):
    source = Path("/inputs/subject")
    if digest(source.read_bytes()) != BINARY_SHA:
        raise ValueError("Unexpected finite case executable")
    directory = work / "validation"
    directory.mkdir()
    shutil.copyfile(source, directory / "subject")
    cases = []
    for item, q in zip(task.evidence_plan["items"], questions, strict=True):
        for polarity, prefix in ((True, PREFIX["true"]), (False, PREFIX["false"])):
            cases.append({"item_id": q["id"], "scope": item["scope"], "conditions": [q["conditions"]],
                          "statement": prefix + q["statement"], "argv": [q["invocation_case_argument"]],
                          "checks": q["predicate"]["checks"], "polarity": polarity})
    manifest = directory / "cases.json"
    write_json(manifest, {"binary": "subject", "binary_sha256": BINARY_SHA,
                          "source_inventory_sha256": questions[0]["repository_inventory_sha256"], "cases": cases})
    return ExecutionCases(task.repo_path, manifest)


def bind_modules(task, questions):
    expected = sorted(q["id"] for q in questions)
    previous = task.cache_validator

    def validate(result):
        error = previous(result)
        if error is not True:
            return error
        modules = result.get("modules")
        if (not isinstance(modules, list) or not modules or any(
                not isinstance(m, dict) or not isinstance(m.get("name"), str) or not m["name"].strip()
                or not isinstance(m.get("summary"), str) or not m["summary"].strip()
                or not isinstance(m.get("item_ids"), list) or not m["item_ids"]
                or not all(isinstance(k, str) for k in m["item_ids"]) for m in modules)
                or sorted(k for m in modules for k in m["item_ids"]) != expected):
            return "按实现职责组织 modules，每项评价恰好归入一个模块"
        return True

    task.cache_validator = validate
    task.user_request += ('\n为 OS 比赛评委撰写 FreeRTOS 子系统描述报告。先形成按评价项核对的断言，'
                          '再按队列与同步、堆管理、任务调度等实际职责组织正文。输出 modules 数组，'
                          '每项含 name、summary（用中文解释模块如何工作及实现边界）、item_ids。'
                          '八项评价各归入一个模块。评委正文将从每个模块绑定的断言及证据生成。')


def scheduled_predictions(projection):
    items = {r["claim_id"]: r for r in projection["reviewed_assertions"]["items"]}
    for row in projection["predictions"]:
        item = items[row["claim_id"]]
        # Accept a runtime claim only for an exact bounded observation with source
        # provenance. Contradiction, failed execution and unseen cases abstain.
        row["scheduled_prediction"] = (row["source_prediction"] if
            item["execution_status"] == "bounded_observations" and item["status"] not in
            {"contradicted", "adjudicated_contradicted", "disputed"} else "unknown")


def render_report(result, projection, work):
    section = projection["reviewed_assertions"] or projection["source_assertions"]
    rows = {r["item_id"]: r for r in section["items"]}
    nodes = [dict(name=m["name"], summary=m["summary"], evaluation_assertions=dict(section,
                  items=[rows[k] for k in m["item_ids"]])) for m in result["modules"]]
    report = {"meta": {"repo": "FreeRTOS-Kernel", "team_id": "开发集"}, "tree": {"children": nodes}}
    write_json(work / "report.json", report)
    (work / "report.html").write_text(render_tree_html(report, "FreeRTOS 子系统描述报告"), encoding="utf-8")
