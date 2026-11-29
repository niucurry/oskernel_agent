"""Stage 3 holdout family (Contiki-NG) matched-budget main & 4-ablation study."""
from __future__ import annotations

import argparse
import copy
import ctypes
import gzip
import json
import multiprocessing
import os
import re
import shutil
import signal
import site
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent
PROJECT = BASE.parents[1]
PILOT_DIR = BASE.parent / "freertos_pilot_20261117"
for _p in (str(PROJECT / "src"), str(PILOT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from gateway import chat_endpoint
from oskernel_agent.analysis.claim_review import report_hash
from oskernel_agent.analysis.evaluation_assertions import check_assertions
from oskernel_agent.analysis.evidence_plan import load_evidence_plan
from oskernel_agent.analysis.execution_evidence import digest, object_digest, parse_json, repository_inventory
from oskernel_agent.analysis.recall_probe import PROBE_TAG
from oskernel_agent.analysis.study_results import analyze_study, task_digest, validate_protocol
from oskernel_agent.cli.recall_probe import TRIAL_AGENT, _opencode_config
from oskernel_agent.engines.claim_review import review_and_revise
from oskernel_agent.engines.evidence_plan import bind_evidence_plan
from oskernel_agent.engines.evidence_scheduler import validate_report
from oskernel_agent.engines.llm_batch import BatchTask, run_batch_task
from oskernel_agent.engines.request_budget import RequestBudget
from oskernel_agent.engines.request_recorder import RecordingProxy, compress_logs, load_records
from oskernel_agent.engines.validation_execution import ExecutionCases
from oskernel_agent.reports.html_tree import render_tree_html

TASK_ID = "contiki-ng-holdout-eight-shared-report"
FAMILY_ID = "contiki-ng"
FREEZE_SHA = "846edc41e1c5245c8b358eb4f2f93de2f17e1e1122326b097dafbb079c41bb5b"
BINARY_SHA = "271541ed5275f31c926881c65cf92e49de6b72b1b83c00c8789db859e5727538"
NATIVE = Path.home() / ".local/lib/node_modules/opencode-ai/bin/.opencode"
PREFIX = {"true": "成立：", "false": "不成立：", "unknown": "证据不足："}
SUPPORTED = {"supported", "adjudicated_supported"}
# Isolated bwrap mount path shared with observed_opencode.py security boundary.
WORK = Path("/tmp/freertos-pilot")
SRC = Path("/inputs/upstream")

LIMITS = {
    "max_requests": 30,
    "max_total_tokens": 900_000,
    "max_prompt_tokens": 65536,
    "max_completion_tokens": 12288,
    "reservation_prompt_tokens": 131_072,
    "wall_seconds": 900,
    "session_seconds": 300,
}

# Exact symbol map for each pre-registered Contiki-NG case (all 4 C files are tree-sitter parsed).
CASE_SYMBOLS: dict[str, list[tuple[str, str]]] = {
    "event_fifo": [
        ("os/sys/process.c", "process_init"),
        ("os/sys/process.c", "process_start"),
        ("os/sys/process.c", "process_post"),
        ("os/sys/process.c", "process_run"),
        ("os/sys/process.c", "do_event"),
    ],
    "poll_twice": [
        ("os/sys/process.c", "process_init"),
        ("os/sys/process.c", "process_start"),
        ("os/sys/process.c", "process_poll"),
        ("os/sys/process.c", "process_run"),
        ("os/sys/process.c", "do_poll"),
    ],
    "ring_fifo": [
        ("os/lib/ringbuf.c", "ringbuf_init"),
        ("os/lib/ringbuf.c", "ringbuf_put"),
        ("os/lib/ringbuf.c", "ringbuf_get"),
    ],
    "ring_empty": [
        ("os/lib/ringbuf.c", "ringbuf_init"),
        ("os/lib/ringbuf.c", "ringbuf_put"),
        ("os/lib/ringbuf.c", "ringbuf_get"),
    ],
    "pool_reuse": [
        ("os/lib/memb.c", "memb_init"),
        ("os/lib/memb.c", "memb_alloc"),
        ("os/lib/memb.c", "memb_free"),
    ],
    "pool_two": [
        ("os/lib/memb.c", "memb_init"),
        ("os/lib/memb.c", "memb_alloc"),
        ("os/lib/memb.c", "memb_free"),
    ],
    "list_front": [
        ("os/lib/list.c", "list_init"),
        ("os/lib/list.c", "list_add"),
        ("os/lib/list.c", "list_push"),
        ("os/lib/list.c", "list_head"),
    ],
    "list_pop": [
        ("os/lib/list.c", "list_init"),
        ("os/lib/list.c", "list_add"),
        ("os/lib/list.c", "list_pop"),
        ("os/lib/list.c", "list_length"),
    ],
}

# 3 main arms + 4 orthogonal single-component ablations, all under the identical egress budget.
METHODS: dict[str, dict] = {
    "author": {
        "role": "baseline_single_pass",
        "read_audit": False, "coverage_rereads": 0, "recall": False,
        "review": False, "counterexample": False, "execution": False,
        "scheduled": False, "decision": "raw_prediction",
    },
    "dual_review": {
        "role": "baseline_dual_review",
        "read_audit": True, "coverage_rereads": 0, "recall": False,
        "review": True, "counterexample": True, "execution": False,
        "scheduled": False, "decision": "review_prediction",
    },
    "state_driven": {
        "role": "full_candidate",
        "read_audit": True, "coverage_rereads": 2, "recall": True,
        "review": True, "counterexample": True, "execution": True,
        "scheduled": True, "validation_credits": 18, "decision": "scheduled_prediction",
    },
    "ablate_no_read_audit": {
        "role": "ablation_no_read_audit",
        "read_audit": False, "coverage_rereads": 0, "recall": True,
        "review": True, "counterexample": True, "execution": True,
        "scheduled": True, "validation_credits": 18, "decision": "no_read_audit_prediction",
    },
    "ablate_no_canary": {
        "role": "ablation_no_canary",
        "read_audit": True, "coverage_rereads": 2, "recall": False,
        "review": True, "counterexample": True, "execution": True,
        "scheduled": True, "validation_credits": 18, "decision": "scheduled_prediction",
    },
    "ablate_no_counterexample": {
        "role": "ablation_no_counterexample",
        "read_audit": True, "coverage_rereads": 2, "recall": True,
        "review": True, "counterexample": False, "execution": True,
        "scheduled": True, "validation_credits": 18, "decision": "scheduled_prediction",
    },
    "ablate_no_execution": {
        "role": "ablation_no_execution",
        "read_audit": True, "coverage_rereads": 2, "recall": True,
        "review": True, "counterexample": True, "execution": False,
        "scheduled": True, "validation_credits": 18, "decision": "review_prediction",
    },
}


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def read_json(path: Path):
    return parse_json(path.read_bytes())


def build_public_contract(frozen: Path) -> tuple[list[dict], dict]:
    enrollment = read_json(frozen / "enrollment.json")
    protocol = read_json(frozen / "protocol.json")
    proto_by_id = {c["id"]: c for c in protocol["cases"]}
    conditions = protocol["conditions"]
    scope = f"Contiki-NG {enrollment['tag']} ({enrollment['commit'][:12]}) native 固定配置与 harness.c"
    tasks, plan_items = [], []
    for case in enrollment["cases"]:
        cid = case["id"]
        spec = proto_by_id[cid]
        checks = [{"path": [k], "equals": v} for k, v in {**spec["setup"], **spec["predicate"]}.items()]
        uid = f"contiki-native-{cid}"
        tasks.append({
            "id": uid,
            "case_id": cid,
            "family_id": FAMILY_ID,
            "statement": case["statement"],
            "scope": scope,
            "conditions": conditions,
            "argv": [cid],
            "checks": checks,
        })
        evidence = [
            {"id": sym, "path": rel, "symbol": sym, "purpose": f"核对 {sym} 实现与 {cid} 行为"}
            for rel, sym in CASE_SYMBOLS[cid]
        ]
        plan_items.append({
            "id": uid,
            "dimension": "固定配置内核接口行为",
            "question": case["statement"],
            "scope": scope,
            "decision_rule": f"以 harness.c 的 {cid} 场景及上游 native 配置为前提，逐项核对字段等式：{json.dumps(checks, ensure_ascii=False)}",
            "score_effect": "仅记录可核验断言与证据状态，不自动计分。",
            "on_insufficient": "needs_review",
            "evidence": evidence,
        })
    plan_raw = {"version": 1, "plan_id": "contiki-ng-holdout-v1", "items": plan_items}
    return tasks, plan_raw


def decode(statement: object, task: dict) -> str | None:
    if not isinstance(statement, str):
        return None
    return next((val for val, pref in PREFIX.items() if statement == pref + task["statement"]), None)


def bind_contiki_task(task: BatchTask, plan: dict, tasks: list[dict]) -> None:
    bind_evidence_plan(task, plan, with_assertions=True)
    prev = task.cache_validator
    expected_ids = sorted(t["id"] for t in tasks)

    def validate(result: dict):
        err = prev(result) if prev else True
        if err is not True:
            return err
        rows = result.get("evaluation_claims") or []
        by_id = {r["item_id"]: r for r in rows if isinstance(r, dict) and isinstance(r.get("item_id"), str)}
        if len(rows) != len(tasks) or set(by_id) != set(expected_ids):
            return "每个预定题目须恰好有一条评价断言"
        for t in tasks:
            r = by_id[t["id"]]
            val = decode(r.get("statement"), t)
            if val is None or (val == "unknown" and r.get("assessment") != "insufficient"):
                return f"{t['id']} statement 须使用 成立：/不成立：/证据不足： 前缀加原题全文"
            if r.get("validation_need") != "execution" or t["conditions"] not in (r.get("conditions") or []):
                return f"{t['id']} 须声明 validation_need=execution 并逐字列入本题 conditions"
        modules = result.get("modules")
        if (not isinstance(modules, list) or not modules or any(
                not isinstance(m, dict) or not isinstance(m.get("name"), str) or not m["name"].strip()
                or not isinstance(m.get("summary"), str) or not m["summary"].strip()
                or not isinstance(m.get("item_ids"), list) or not m["item_ids"]
                or not all(isinstance(k, str) for k in m["item_ids"]) for m in modules)
                or sorted(k for m in modules for k in m["item_ids"]) != expected_ids):
            return "须按职责输出 modules 数组（含 name、summary、item_ids），8 项评价各归入一个模块"
        return True

    task.cache_validator = validate
    task.user_request += (
        "\n为 OS 比赛评委撰写 Contiki-NG 核心子系统描述报告并完成 8 项断言核对。\n"
        "1) evaluation_claims 中每项 statement 逐字使用 成立：、不成立：、证据不足： 三者之一加原题 statement 全文；"
        "conditions 数组仅包含本题 conditions 原文这一条字符串（不要添加额外元素）；validation_need 固定为 execution；"
        "evidence 只能使用该项清单列出的 evidence_id，每条 quote 取能证明该断言的关键 3–15 行完整源码（保留缩进，不含行号前缀）。\n"
        "2) 输出 modules 数组（按协作式进程与事件、环形缓冲区、固定内存块池、单向链表等职责组织），每项含 name、summary（中文说明实现机制与边界）、item_ids，8 项评价各归入一个模块。\n"
        "3) 读完 4 个源码文件（os/sys/process.c、os/lib/ringbuf.c、os/lib/memb.c、os/lib/list.c）后直接调用 write_report 写入结果，避免冗长草稿。\n"
    )


def project_predictions(task: BatchTask, tasks: list[dict], accepted: dict, review: dict | None, recipe: dict) -> dict:
    verdict = task.cache_validator(accepted)
    if accepted.get("_error") or verdict is not True:
        raise ValueError("Unaccepted report: " + str(verdict))
    source = check_assertions(task.repo_path, task.evidence_plan, accepted, task.result_read_audit)
    reviewed = check_assertions(task.repo_path, task.evidence_plan, accepted, task.result_read_audit, review) if review else None
    rows = []
    for i, (q, item) in enumerate(zip(tasks, source["items"], strict=True)):
        val = decode(item["statement"], q)
        if val is None or q["id"] != item["item_id"]:
            raise ValueError("Projection lost item identity or prefix")
        qualified = item["status"] == "ready_for_review" and val != "unknown"
        rev_item = reviewed["items"][i] if reviewed else None
        rev_status = rev_item["status"] if rev_item else None
        exec_status = rev_item.get("execution_status", "not_run") if rev_item else "not_run"
        rev_pred = val if qualified and rev_status in SUPPORTED else "unknown"
        sched_pred = (val if qualified and exec_status == "bounded_observations"
                      and rev_status not in {"contradicted", "adjudicated_contradicted", "disputed"} else "unknown")
        no_read_pred = (val if val != "unknown" and exec_status == "bounded_observations"
                        and rev_status not in {"contradicted", "adjudicated_contradicted", "disputed"} else "unknown")
        rows.append({
            "unit_id": q["id"],
            "claim_id": item["claim_id"],
            "raw_prediction": val,
            "source_prediction": val if qualified else "unknown",
            "review_prediction": rev_pred,
            "scheduled_prediction": sched_pred,
            "no_read_audit_prediction": no_read_pred,
            "source_status": item["status"],
            "review_status": rev_status,
            "execution_status": exec_status,
            "source_errors": item["errors"],
            "unquoted_targets": item["unquoted_targets"],
        })
    return {
        "version": 1,
        "method": recipe["role"],
        "report_sha256": source["report_sha256"],
        "snapshot_sha256": source["snapshot_sha256"],
        "source_assertions": source,
        "reviewed_assertions": reviewed,
        "predictions": rows,
    }


def render_contiki_html(result: dict, projection: dict, work: Path) -> None:
    section = projection["reviewed_assertions"] or projection["source_assertions"]
    by_id = {r["item_id"]: r for r in section["items"]}
    nodes = [
        {"name": m["name"], "summary": m["summary"],
         "evaluation_assertions": dict(section, items=[by_id[k] for k in m["item_ids"]])}
        for m in result["modules"]
    ]
    tree = {"meta": {"repo": "contiki-ng (release/v4.9)", "team_id": "留出家族"}, "tree": {"children": nodes}}
    write_json(work / "report.json", tree)
    (work / "report.html").write_text(render_tree_html(tree, "Contiki-NG 核心子系统描述报告"), encoding="utf-8")


def build_execution_cases(repo: Path, plan: dict, tasks: list[dict], work: Path) -> ExecutionCases:
    binary = Path("/inputs/observation")
    if digest(binary.read_bytes()) != BINARY_SHA:
        raise ValueError("Pinned Contiki-NG observation ELF mismatch")
    directory = work / "validation"
    directory.mkdir(exist_ok=True)
    shutil.copyfile(binary, directory / "observation")
    cases = []
    for item, q in zip(plan["items"], tasks, strict=True):
        for polarity, pref in ((True, PREFIX["true"]), (False, PREFIX["false"])):
            cases.append({
                "item_id": q["id"],
                "scope": item["scope"],
                "conditions": [q["conditions"]],
                "statement": pref + q["statement"],
                "argv": q["argv"],
                "checks": q["checks"],
                "polarity": polarity,
            })
    manifest = directory / "cases.json"
    write_json(manifest, {
        "binary": "observation",
        "binary_sha256": BINARY_SHA,
        "source_inventory_sha256": object_digest(repository_inventory(repo)),
        "cases": cases,
    })
    return ExecutionCases(repo, manifest)


# Local free rehearsal scripted provider (zero external API requests).
class ContikiScript:
    def __init__(self, tasks: list[dict], plan: dict):
        self.tasks, self.plan = tasks, plan
        self.calls: list[str] = []

    @staticmethod
    def _text(m: dict) -> str:
        val = m.get("content")
        if isinstance(val, str):
            return val
        return "\n".join(p["text"] for p in (val or []) if isinstance(p, dict) and isinstance(p.get("text"), str))

    def answer(self, body: dict) -> tuple[dict, str]:
        messages = body["messages"]
        users = "\n".join(self._text(m) for m in messages if m["role"] == "user")
        tools = "\n".join(self._text(m) for m in messages if m["role"] == "tool")
        names = [t["function"]["name"] for t in body.get("tools", [])]
        latest = self._text(messages[-1])
        if any("You are a title generator." in self._text(m) for m in messages if m["role"] == "system"):
            self.calls.append("title")
            return {"content": "Contiki-NG 留出家族演练"}, "stop"
        if PROBE_TAG in latest:
            if names:
                raise ValueError("Probe received tools")
            answers = {}
            parts = re.split(r"(q\d+)：", latest)
            for i in range(1, len(parts), 2):
                qid, qtext = parts[i], parts[i + 1]
                if "函数体内调用" in qtext:
                    answers[qid] = []
                else:
                    m_line = re.search(r"第 (\d+) 行（函数", qtext)
                    hit = m_line and re.search(rf"^\s*{m_line[1]}(?::|\s\|)\s.*READ_AUDIT_CANARY:([0-9a-f]{{32}})", tools, re.M)
                    answers[qid] = hit[1] if hit else None
            self.calls.append("probe")
            return {"content": json.dumps({"answers": answers})}, "stop"
        is_review = "待核对数据：" in users
        self.calls.append("review" if is_review else "author")
        if "[完成] 报告已保存到 " in tools:
            return {"content": "已完成。"}, "stop"
        # Read process.c (lines 1-386) in 2 chunks; deliberately omit ringbuf.c to exercise read-audit/reread!
        if not re.search(r"^\s*372 \| ", tools, re.M):
            if not re.search(r"^\s*100 \| ", tools, re.M):
                args = {"path": "os/sys/process.c", "start_line": 1, "end_line": 200}
            else:
                args = {"path": "os/sys/process.c", "start_line": 201, "end_line": 386}
            suffix = "_read_file"
        else:
            quotes = {int(n): line for n, line in re.findall(r"^\s*(\d+) \| ([^\n]*)", tools, re.M)}
            proc_ev = [
                {"evidence_id": sym, "ref": f"os/sys/process.c:{ln}", "quote": quotes[ln]}
                for sym, ln in [("process_init", 209), ("process_start", 100), ("process_poll", 372),
                                ("process_run", 303), ("do_poll", 226)]
            ]
            if is_review:
                m_out = re.search(r"将 JSON 用 write_report 写到 (\S+?)。", users)
                output = m_out.group(1)
                start = users.index("待核对数据：") + len("待核对数据：")
                payload, _ = json.JSONDecoder().raw_decode(users[start:].lstrip())
                ev_plain = [{k: v for k, v in e.items() if k != "evidence_id"} for e in proc_ev[:2]]
                report = {"reviews": [
                    {"claim_id": c["id"], "verdict": "supported", "reason": "脚本复核支持。",
                     "evidence": ev_plain, "suggested_correction": ""}
                    for c in payload["claims"]
                ]}
            else:
                m_out = re.search(r"CONTIKI_OUTPUT=(/[^\s]+)", users)
                output = m_out.group(1)
                rows = []
                for t, item in zip(self.tasks, self.plan["items"], strict=True):
                    cid = t["case_id"]
                    if cid == "poll_twice":
                        # Deliberate grounded false acceptance (gold=False) caught only by execution!
                        rows.append({
                            "item_id": t["id"], "statement": PREFIX["true"] + t["statement"],
                            "scope": item["scope"], "conditions": [t["conditions"]],
                            "validation_need": "execution", "assessment": "source_supported",
                            "counterevidence": [], "limitations": "演练预置静态误判。",
                            "missing_evidence": [], "evidence": proc_ev,
                        })
                    elif cid == "ring_empty":
                        # Deliberate ungrounded false acceptance (gold=False, ringbuf.c not read) caught by read audit!
                        rows.append({
                            "item_id": t["id"], "statement": PREFIX["true"] + t["statement"],
                            "scope": item["scope"], "conditions": [t["conditions"]],
                            "validation_need": "execution", "assessment": "source_supported",
                            "counterevidence": [], "limitations": "演练预置漏读误判。",
                            "missing_evidence": [], "evidence": [],
                        })
                    else:
                        rows.append({
                            "item_id": t["id"], "statement": PREFIX["unknown"] + t["statement"],
                            "scope": item["scope"], "conditions": [t["conditions"]],
                            "validation_need": "execution", "assessment": "insufficient",
                            "counterevidence": [], "limitations": "演练脚本未展开其余 6 题。",
                            "missing_evidence": [e["id"] for e in item["evidence"]], "evidence": [],
                        })
                modules = [
                    {"name": "协作式进程与事件", "summary": "负责进程启动、事件投递与轮询调度。",
                     "item_ids": ["contiki-native-event_fifo", "contiki-native-poll_twice"]},
                    {"name": "环形缓冲区", "summary": "负责固定容量字节队列的写入与读取。",
                     "item_ids": ["contiki-native-ring_fifo", "contiki-native-ring_empty"]},
                    {"name": "固定内存块池", "summary": "负责定长对象池的初始化、分配与释放。",
                     "item_ids": ["contiki-native-pool_reuse", "contiki-native-pool_two"]},
                    {"name": "单向链表", "summary": "负责链表头插、尾插、弹出与长度统计。",
                     "item_ids": ["contiki-native-list_front", "contiki-native-list_pop"]},
                ]
                report = {"evaluation_claims": rows, "modules": modules}
            suffix = "_write_report"
            args = {"output_path": output, "content": json.dumps(report, ensure_ascii=False)}
        tool_name, = [n for n in names if n.endswith(suffix)]
        return {"content": None, "tool_calls": [{
            "index": 0, "id": f"call_{len(messages)}", "type": "function",
            "function": {"name": tool_name, "arguments": json.dumps(args, ensure_ascii=False)},
        }]}, "tool_calls"


def start_script(script: ContikiScript):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            try:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                msg, reason = script.answer(body)
            except (KeyError, ValueError, TypeError) as exc:
                self.send_error(400, f"{type(exc).__name__}: {exc}")
                return
            usage = {"prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110}
            msg = dict(msg, role="assistant")
            self.send_response(200)
            if body.get("stream"):
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                for delta, end, used in ((msg, None, {}), ({}, reason, {"usage": usage})):
                    chunk = dict(id="local", object="chat.completion.chunk", created=1, model="scripted",
                                 choices=[{"index": 0, "delta": delta, "finish_reason": end}], **used)
                    self.wfile.write(("data: " + json.dumps(chunk) + "\n\n").encode())
                self.wfile.write(b"data: [DONE]\n\n")
            else:
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"choices": [{"index": 0, "message": msg, "finish_reason": reason}],
                                             "usage": usage}).encode())

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def run_method(method: str, plan: dict, tasks: list[dict], model: str, proxy_url: str, limits: dict) -> None:
    recipe = METHODS[method]
    repo = Path(plan["repo_path"])
    author = "os-kernel-subsys"
    cfg = _opencode_config(proxy_url, model, repo, limits["max_prompt_tokens"], limits["max_completion_tokens"], "off")
    cfg["mcp"]["os-kernel-tools"]["command"].extend(["--max-steps", "80"])
    profile = cfg["agent"].pop(TRIAL_AGENT)
    for name in (author, "os-kernel-claim-review", "os-kernel-json-repair"):
        cfg["agent"][name] = copy.deepcopy(profile)
    config = WORK / "source-config"
    config.mkdir()
    write_json(config / "opencode.json", cfg)
    os.environ.update(
        AGENT_OPENCODE_SOURCE_CONFIG_DIR=str(config),
        AGENT_OPENCODE_SOURCE_DATA_DIR=str(WORK / "empty-auth"),
        AGENT_OPENCODE_DATA_ROOT=str(WORK / "sessions"),
        AGENT_READ_AUDIT_DIR=str(WORK / "audit"),
        AGENT_CLAIM_REVIEW_DIR=str(WORK / "reviews"),
        AGENT_RECALL_DIR=str(WORK / "recall"),
        AGENT_RECALL_CHECK="1" if recipe["recall"] else "0",
        AGENT_MEASURE_CLAIM_REVIEW="1",
        AGENT_CLAIM_REVIEW_OUTPUT_TOKENS=str(limits["max_completion_tokens"]),
    )
    premises = WORK / "public-premises.txt"
    premises.write_text(
        "===== tasks.json =====\n" + json.dumps(tasks, ensure_ascii=False, indent=2)
        + "\n===== harness.c =====\n" + Path("/inputs/harness.c").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    output = WORK / "author" / "candidate.json"
    output.parent.mkdir()
    task = BatchTask(
        batch_id=f"contiki-{method}",
        agent_name=author,
        output_path=output,
        user_request=(
            f"本次评价 Contiki-NG 源码仓库 {repo}。公开附件包含 8 项任务与 harness.c。\n"
            f"必须用 write_report 将完整 JSON 写到以下绝对路径：\nCONTIKI_OUTPUT={output}\n"
        ),
        repo_path=repo,
        cache_dir=WORK,
        cache_key="",
        cache_enabled=False,
        input_files=(premises,),
        review_input_files=(premises,),
        retry_generation=False,
        read_repair_rounds=recipe["coverage_rereads"],
        shared_read_repair_budget=True,
        recall_scope=("os/sys/process.c", "os/lib/ringbuf.c", "os/lib/memb.c", "os/lib/list.c"),
    )
    bind_contiki_task(task, plan, tasks)
    if recipe["scheduled"]:
        task.validation_budget = recipe["validation_credits"]
        if recipe["execution"]:
            task.execution_cases = build_execution_cases(repo, plan, tasks, WORK)
    write_json(WORK / "session-plan.snapshot.json", plan)
    try:
        result = run_batch_task(task, schema_hint='{"evaluation_claims":[...],"modules":[...]}', timeout=limits["session_seconds"])
        initial = project_predictions(task, tasks, result, None, recipe)
        write_json(WORK / "accepted-author.json", result)
        write_json(WORK / "author-projection.json", initial)
        if recipe["scheduled"]:
            result, review = validate_report(
                task, result, limit=len(tasks), timeout=limits["session_seconds"],
                enforce_read_coverage=recipe["read_audit"],
                enable_counterexample=recipe["counterexample"],
            )
            projection = project_predictions(task, tasks, result, review, recipe)
        elif recipe["review"]:
            result, review = review_and_revise(
                task, result, limit=len(tasks), timeout=limits["session_seconds"], fixed_pair=True,
            )
            projection = project_predictions(task, tasks, result, review, recipe)
        else:
            projection = initial
        render_contiki_html(result, projection, WORK)
        write_json(WORK / "accepted-final.json", result)
        write_json(WORK / "final-projection.json", projection)
    finally:
        write_json(WORK / "audit-selection.json", {
            "accepted_audit": task.result_read_audit,
            "coverage": task.read_evidence,
            "recall": task.recall_evidence,
            "reread_budget": task.recall_budget,
        })


def gateway_worker(method: str) -> None:
    spec = parse_json(Path("/inputs/run.json").read_bytes())
    repo = WORK / "source"
    shutil.copytree(SRC, repo, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    tasks = read_json(Path("/inputs/tasks.json"))
    plan = load_evidence_plan(repo, Path("/inputs/evidence-plan.json"))
    extra = {"thinking": {"type": spec["thinking"]}} if spec.get("thinking") else None
    before_inv = object_digest(repository_inventory(repo))
    try:
        with chat_endpoint(Path("/service/model.sock"), spec["limits"]["session_seconds"], extra_body=extra) as base_url:
            run_method(method, plan, tasks, spec["model"], base_url, spec["limits"])
    finally:
        write_json(WORK / "source-integrity.json", {
            "source_unchanged": object_digest(repository_inventory(repo)) == before_inv,
        })


def implementation() -> dict:
    files = {}
    for folder in (PROJECT / "src", BASE, PILOT_DIR):
        files.update({str(folder.relative_to(PROJECT) / p): sha
                      for p, sha in repository_inventory(folder).items() if not p.endswith(".pyc")})
    return files


def freeze(frozen: Path, output: Path) -> dict:
    frozen, output = frozen.resolve(), output.resolve()
    if output.exists() or any(output == p or output in p.parents or p in output.parents for p in (frozen, PROJECT)):
        raise ValueError("Study directory must be new and outside frozen inputs")
    if digest((frozen / "freeze.json").read_bytes()) != FREEZE_SHA:
        raise ValueError("Contiki-NG freeze.json SHA-256 mismatch")
    binary = frozen / "execution/stage/observation"
    if digest(binary.read_bytes()) != BINARY_SHA:
        raise ValueError("Contiki-NG observation ELF SHA-256 mismatch")
    upstream = frozen / "execution/stage/upstream"
    tasks, plan_raw = build_public_contract(frozen)
    oracle_file = frozen / "execution/result.json"
    oracle_sha = digest(oracle_file.read_bytes())
    oracle_by_id = {item["id"]: item for item in read_json(oracle_file)["items"]}
    upstream_sha = object_digest(repository_inventory(upstream))
    output.mkdir(parents=True, mode=0o700)
    public = output / "public"
    public.mkdir()
    write_json(public / "tasks.json", tasks)
    write_json(public / "evidence-plan.json", plan_raw)
    shutil.copyfile(frozen / "harness.c", public / "harness.c")
    resolved_plan = load_evidence_plan(upstream, public / "evidence-plan.json")
    unresolved = [e for i in resolved_plan["items"] for e in i["evidence"] if e["resolution"] != "resolved"]
    if unresolved:
        raise ValueError(f"Unresolved Contiki-NG evidence targets: {unresolved}")
    write_json(output / "plan.snapshot.json", resolved_plan)

    units = []
    for t in tasks:
        obs = oracle_by_id[t["case_id"]]
        known = type(obs.get("label")) is bool
        units.append({
            "id": t["id"],
            "task_id": TASK_ID,
            "family_id": FAMILY_ID,
            "split": "validation",
            "repository_sha256": upstream_sha,
            "statement": t["statement"],
            "scope": t["scope"],
            "conditions": [t["conditions"]],
            "oracle": {
                "status": "verified" if known else "unresolved",
                "kind": "execution",
                "label": obs["label"] if known else None,
                "artifact_sha256": oracle_sha,
                "limitations": "Contiki-NG release/v4.9 native 配置下事前登记的 8 项有限执行观测。",
            },
        })
    files = implementation()
    write_json(output / "implementation-files.json", files)
    bundle_sha = object_digest(files)
    methods = [{"id": m, "implementation_sha256": object_digest({"files": bundle_sha, "recipe": r}), "recipe": r}
               for m, r in METHODS.items()]
    comparisons = [
        {"candidate": "state_driven", "reference": "author", "role": "exploratory"},
        {"candidate": "state_driven", "reference": "dual_review", "role": "primary"},
        {"candidate": "state_driven", "reference": "ablate_no_read_audit", "role": "exploratory"},
        {"candidate": "state_driven", "reference": "ablate_no_canary", "role": "exploratory"},
        {"candidate": "state_driven", "reference": "ablate_no_counterexample", "role": "exploratory"},
        {"candidate": "state_driven", "reference": "ablate_no_execution", "role": "exploratory"},
    ]
    for phase in ("rehearsal", "observed"):
        design = {
            "version": 2,
            "study_id": f"contiki-ng-ablation-{phase}",
            "evaluation_split": "validation",
            "data_origin": "synthetic_fixture" if phase == "rehearsal" else "observed",
            "prediction_schema": "boolean_or_abstain",
            "methods": methods,
            "repetitions": [0],
            "units": units,
            "budget_per_run": {
                "max_model_requests": LIMITS["max_requests"],
                "max_total_tokens": LIMITS["max_total_tokens"],
                "max_wall_seconds": LIMITS["wall_seconds"],
                "max_execution_seconds": 60,
            },
            "bootstrap": {"seed": 20261123, "resamples": 1000},
            "comparisons": comparisons,
        }
        validate_protocol(design)
        write_json(output / f"{phase}-design.json", design)

    n_arms = len(METHODS)
    max_study_reqs = n_arms * LIMITS["max_requests"]
    max_study_tokens = n_arms * LIMITS["max_total_tokens"]
    max_study_out = max_study_reqs * LIMITS["max_completion_tokens"]
    max_study_in_miss = max(0, max_study_tokens - max_study_out)
    peak_bound = round((max_study_out / 1e6 * 1.20 + max_study_in_miss / 1e6 * 0.30) + 0.005, 2)
    proposal = {
        "version": 1,
        "scope": "Contiki-NG holdout family: 3 main arms + 4 core ablations, 8 shared items per report",
        "order": list(METHODS),
        "frozen_evidence": str(frozen),
        "freeze_sha256": FREEZE_SHA,
        "binary_sha256": BINARY_SHA,
        "upstream_inventory_sha256": upstream_sha,
        "opencode_sha256": digest(NATIVE.read_bytes()),
        "implementation_sha256": bundle_sha,
        "model": "deepseek-flash",
        "thinking": "disabled",
        "upstream": "https://api.deepseek.com/v1",
        "limits": LIMITS,
        "peak_USD_per_million": {"input_miss": 0.30, "input_hit": 0.006, "output": 1.20},
        "max_study_requests": max_study_reqs,
        "max_study_total_tokens": max_study_tokens,
        "max_study_output_tokens": max_study_out,
        "peak_token_fee_bound_USD_rounded_up": peak_bound,
        "budget_basis": "65k OpenCode context; reserve 131,072 input tokens plus 12,288 output limit before each dispatch",
        "frozen_files": {p.name: digest(p.read_bytes()) for p in output.iterdir() if p.is_file()},
    }
    write_json(output / "proposal.json", proposal)
    return {"proposal_sha256": digest((output / "proposal.json").read_bytes()),
            "directory": str(output), "peak_bound_USD": peak_bound}


def launch_arm(method: str, study: Path, frozen: Path, output: Path, socket_path: Path, run_spec: dict) -> dict:
    output.mkdir(parents=True, mode=0o700)
    work = output / "worker"
    work.mkdir(mode=0o700)
    impl_dir = output / "implementation"
    shutil.copytree(PROJECT / "src", impl_dir / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for folder in (BASE, PILOT_DIR):
        shutil.copytree(folder, impl_dir / "experiments" / folder.name,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    observer = impl_dir / "experiments" / PILOT_DIR.name / "observed_opencode.py"
    observer.chmod(0o700)
    venv = Path(sys.prefix)
    deps = Path.home() / ".cache/oskernel-description-test-deps"
    user_packages = Path(site.getusersitepackages())
    write_json(output / "public-run.json", run_spec)
    command = [
        "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home/niu", "--clearenv",
    ]
    for p in ("/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache", "/etc/alternatives", "/etc/passwd", "/etc/group"):
        command.extend(["--ro-bind", p, p])
    for src, dest in (
        (impl_dir, PROJECT),
        (venv, venv),
        (deps, deps),
        (user_packages, user_packages),
        (observer, "/opt/pilot/bin/opencode"),
        (NATIVE, "/opt/pilot/native"),
        (frozen / "execution/stage/upstream", SRC),
        (frozen / "execution/stage/observation", "/inputs/observation"),
        (study / "public/tasks.json", "/inputs/tasks.json"),
        (study / "public/evidence-plan.json", "/inputs/evidence-plan.json"),
        (study / "public/harness.c", "/inputs/harness.c"),
        (output / "public-run.json", "/inputs/run.json"),
        (socket_path, "/service/model.sock"),
    ):
        command.extend(["--ro-bind", str(src), str(dest)])
    command.extend(["--bind", str(work), str(WORK), "--chdir", str(PROJECT)])
    env = {
        "PATH": "/opt/pilot/bin:/usr/bin:/bin",
        "HOME": str(Path.home()),
        "LC_ALL": "C.UTF-8",
        "PYTHONPATH": f"{PROJECT / 'src'}:{deps}:{PILOT_DIR}",
        "PYTHONDONTWRITEBYTECODE": "1",
        "AGENT_EXPERIMENT_OUTPUT_PATH": "1",
        "PILOT_VENV": str(venv),
        "PILOT_DEPS": str(deps),
        "PILOT_USER_SITE": str(user_packages),
        "OPENCODE_DISABLE_DEFAULT_PLUGINS": "true",
        "OPENCODE_DISABLE_PROJECT_CONFIG": "true",
        "OPENCODE_DISABLE_AUTOUPDATE": "true",
        "OPENCODE_DISABLE_LSP_DOWNLOAD": "true",
        "OPENCODE_DISABLE_MODELS_FETCH": "true",
    }
    for k, v in env.items():
        command.extend(["--setenv", k, v])
    command.extend([sys.executable, str(BASE / "study_ablation.py"), "--gateway-worker", method])
    started = time.monotonic()
    status = {"status": "failed", "timeout": False}
    try:
        with (output / "stdout.txt").open("xb") as out_f, (output / "stderr.txt").open("xb") as err_f:
            proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=out_f, stderr=err_f,
                                  timeout=run_spec["limits"]["wall_seconds"])
        status["returncode"] = proc.returncode
        if proc.returncode == 0 and (work / "final-projection.json").is_file():
            if read_json(work / "source-integrity.json").get("source_unchanged") is True:
                status["status"] = "completed"
    except subprocess.TimeoutExpired:
        status["timeout"] = True
    finally:
        status["wall_seconds"] = time.monotonic() - started
        write_json(output / "result.json", status)
    return status


def arm_host(method: str, study: Path, phase: str, directory: Path, policy_sha: str, parent_pid: int) -> None:
    if ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL, 0, 0, 0) or os.getppid() != parent_pid:
        raise RuntimeError("Study supervisor unavailable")
    os.setsid()
    proposal = read_json(study / "proposal.json")
    design = read_json(study / f"{phase}-design.json")
    frozen = Path(proposal["frozen_evidence"])
    budget = RequestBudget(directory / "budget.jsonl", policy_sha)
    model = "scripted" if phase == "rehearsal" else proposal["model"]
    run_spec = {
        "data_origin": design["data_origin"],
        "model": model,
        "thinking": proposal.get("thinking"),
        "limits": proposal["limits"],
        "implementation_sha256": proposal["implementation_sha256"],
    }
    server = None
    if phase == "rehearsal":
        tasks = read_json(study / "public/tasks.json")
        plan = read_json(study / "plan.snapshot.json")
        script = ContikiScript(tasks, plan)
        server = start_script(script)
        upstream, credential = f"http://127.0.0.1:{server.server_port}", "fixture-placeholder"
    else:
        cfg = tomllib.loads((PROJECT / "config.toml").read_text())["api"]
        if cfg["base_url"].rstrip("/") != proposal["upstream"] or not cfg.get("key"):
            raise ValueError("Approved provider configuration unavailable")
        upstream, credential = proposal["upstream"], cfg["key"]
    egress = directory / "egress"
    try:
        with tempfile.TemporaryDirectory(prefix="contiki-study-") as sockdir:
            sock_path = Path(sockdir) / "model.sock"
            with RecordingProxy(upstream, credential, egress, timeout=LIMITS["session_seconds"],
                                budget=budget, unix_socket=sock_path) as proxy:
                proxy.label = method
                launch_arm(method, study, frozen, directory / "run", sock_path, run_spec)
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
            write_json(directory / "fixture-received.json", script.calls)
        compress_logs(egress)


def accounting(directory: Path, budget: RequestBudget) -> dict:
    def rows(name: str):
        f = directory / f"{name}.jsonl"
        gz = f.with_suffix(".jsonl.gz")
        if f.exists() and gz.exists():
            raise ValueError("Overlapping plain and compressed receipts")
        if not f.exists() and not gz.exists():
            return []
        with (f.open(encoding="utf-8") if f.exists() else gzip.open(gz, "rt", encoding="utf-8")) as handle:
            return [parse_json(line) for line in handle]

    requests, responses = rows("requests"), rows("responses")
    state = budget.snapshot()
    reserved = state["reservations"]
    ordered = sorted(requests, key=lambda r: r["seq"])
    by_seq = {r["seq"]: r for r in responses}
    forwarded, denied, seen = [], [], set()
    for req in ordered:
        seq = req["seq"]
        res = by_seq[seq]
        if res.get("forwarded") is False and res.get("status") == 402:
            denied.append(seq)
            continue
        key = res.get("budget_request_id")
        reservation = reserved.get(key, {})
        if (key in seen or res.get("forwarded") is not True
                or reservation.get("request_sha256") != object_digest(req["body"])
                or reservation.get("state") not in ("known", "unknown", "bound_violation")
                or res.get("budget_settlement_error")):
            raise ValueError("Forwarding and budget ledger disagree")
        usage = res.get("usage") if reservation["state"] != "unknown" else None
        if usage is not None:
            details = (usage.get("completion_tokens_details") or {})
            if isinstance(details, dict) and details.get("reasoning_tokens") is not None:
                usage = dict(usage, reasoning_tokens=details["reasoning_tokens"])
        seen.add(key)
        forwarded.append({
            "segment": "egress", "sequence": seq, "status": res.get("status"),
            "usage": usage, "reservation": key, "state": reservation["state"],
            "requested_model": req["body"]["model"], "returned_models": res.get("returned_models", []),
        })
    if seen != set(reserved) or len(denied) != state["denied_requests"]:
        raise ValueError("Missing reservations or denials")
    return {
        "requests": forwarded, "denied_before_forwarding": denied,
        "charged_tokens": state["charged_tokens"], "ledger_complete": True,
        "halted": state["halted"], "journal_sha256": state["journal_sha256"],
    }


def summarize_arm(method: str, study: Path, phase: str, directory: Path, budget: RequestBudget,
                  elapsed: float, host_ok: bool) -> dict:
    design = read_json(study / f"{phase}-design.json")
    method_sha = next(m["implementation_sha256"] for m in design["methods"] if m["id"] == method)
    ident = {
        "protocol_sha256": object_digest(design),
        "task_id": TASK_ID,
        "task_sha256": task_digest(TASK_ID, design["units"]),
        "method_id": method,
        "implementation_sha256": method_sha,
        "repetition": 0,
        "receipt_id": f"{phase}:{method}",
    }
    state = budget.snapshot()
    problems = []
    try:
        cost = accounting(directory / "egress", budget)
    except Exception as exc:  # noqa: BLE001
        cost = {"ledger_complete": False, "charged_tokens": state["charged_tokens"], "requests": []}
        problems.append(f"usage: {type(exc).__name__}: {exc}")
    write_json(directory / "usage.json", cost)
    work = directory / "run/worker"
    predictions = {}
    exec_seconds = 0.0
    try:
        outcome = read_json(directory / "run/result.json")
        if not host_ok or outcome.get("status") != "completed" or state["halted"] or elapsed > LIMITS["wall_seconds"]:
            problems.append("host_or_run_incomplete")
        for f in (work / "reviews").glob("*/*/actions.json"):
            exec_seconds += sum(a.get("outcome", {}).get("elapsed_seconds", 0.0)
                                for a in read_json(f) if a.get("action") == "execute")
        projection = read_json(work / "final-projection.json")
        items = {u["id"]: u for u in design["units"]}
        decision_key = METHODS[method]["decision"]
        for row in projection["predictions"]:
            val = {"true": True, "false": False, "unknown": None}[row[decision_key]]
            predictions[row["unit_id"]] = {
                "unit_sha256": object_digest(items[row["unit_id"]]),
                "status": "completed",
                "prediction": val,
            }
        if set(predictions) != set(items):
            raise ValueError("Missing or extra Contiki-NG unit in predictions")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"delivery: {type(exc).__name__}: {exc}")
    denied = state["denied_requests"]
    status = "budget_exhausted" if denied else "failed" if problems else "completed"
    return {
        **ident,
        "status": status,
        "predictions": predictions if status == "completed" else {},
        "requests": cost["requests"],
        "wall_seconds": elapsed,
        "execution_seconds": exec_seconds,
        "request_ledger_complete": cost["ledger_complete"],
        "problems": problems,
        "denied_before_forwarding": denied,
        "charged_including_reserved": cost["charged_tokens"],
    }


def classify_error_resolution(design: dict, run_dir: Path) -> list[dict]:
    """Classify per-arm errors and show which mechanism resolved each raw error."""
    oracles = {u["id"]: u["oracle"]["label"] for u in design["units"]}
    rows = []
    for method in METHODS:
        fp = run_dir / method / "run/worker/final-projection.json"
        if not fp.is_file():
            rows.append({"method": method, "status": "no_projection", "items": []})
            continue
        proj = read_json(fp)
        decision_key = METHODS[method]["decision"]
        items = []
        for r in proj["predictions"]:
            gold = oracles[r["unit_id"]]
            raw = {"true": True, "false": False, "unknown": None}[r["raw_prediction"]]
            final = {"true": True, "false": False, "unknown": None}[r[decision_key]]
            raw_wrong = raw is not None and raw != gold
            final_wrong = final is not None and final != gold
            caught_by = None
            if raw_wrong and not final_wrong:
                if r["source_prediction"] == "unknown" and METHODS[method]["read_audit"]:
                    caught_by = "read_audit_or_source_gate"
                elif r["execution_status"] == "counterexample_observed":
                    caught_by = "execution_counterexample"
                elif r["review_status"] in {"contradicted", "adjudicated_contradicted", "disputed", "insufficient"}:
                    caught_by = "independent_review"
                else:
                    caught_by = "other_abstention"
            items.append({
                "unit_id": r["unit_id"],
                "gold": gold,
                "raw": raw,
                "final": final,
                "raw_wrong": raw_wrong,
                "final_wrong": final_wrong,
                "caught_by": caught_by,
                "execution_status": r["execution_status"],
                "review_status": r["review_status"],
            })
        rows.append({"method": method, "status": "projected", "items": items})
    return rows


def execute(study: Path, phase: str, approval: str | None) -> dict:
    if phase not in ("rehearsal", "observed"):
        raise ValueError("Unknown phase")
    study = study.resolve()
    payload = (study / "proposal.json").read_bytes()
    proposal = parse_json(payload)
    fingerprint = digest(payload)
    if phase == "observed":
        reh = read_json(study / "rehearsal/result.json")
        if (approval != fingerprint or reh.get("status") != "rehearsal_verified"
                or reh.get("proposal_sha256") != fingerprint or not reh.get("all_arms_completed")):
            raise ValueError("Observed run requires explicit approval and a verified rehearsal")
    files = implementation()
    if (proposal["limits"] != LIMITS or proposal["order"] != list(METHODS)
            or proposal["implementation_sha256"] != object_digest(files)
            or digest(NATIVE.read_bytes()) != proposal["opencode_sha256"]):
        raise ValueError("Frozen inputs or implementation changed")
    run_dir = study / phase
    run_dir.mkdir(mode=0o700, exist_ok=False)
    write_json(run_dir / "started.json", {"phase": phase, "proposal_sha256": fingerprint, "started_unix": time.time()})
    design = read_json(study / f"{phase}-design.json")
    records = []
    for method in proposal["order"]:
        arm_dir = run_dir / method
        arm_dir.mkdir(mode=0o700)
        model = "scripted" if phase == "rehearsal" else proposal["model"]
        policy = {
            "version": 1,
            "budget_id": f"{fingerprint}:{phase}:{method}",
            "max_requests": LIMITS["max_requests"],
            "max_total_tokens": LIMITS["max_total_tokens"],
            "expires_at": time.time() + LIMITS["wall_seconds"],
            "models": {model: {
                "max_prompt_tokens": LIMITS["reservation_prompt_tokens"],
                "max_completion_tokens": LIMITS["max_completion_tokens"],
                "bound_basis": proposal["budget_basis"],
            }},
        }
        budget = RequestBudget.create(arm_dir / "budget.jsonl", policy)
        started = time.monotonic()
        proc = multiprocessing.get_context("spawn").Process(
            target=arm_host, args=(method, study, phase, arm_dir, budget.policy_sha256, os.getpid()),
        )
        try:
            proc.start()
            proc.join(timeout=LIMITS["wall_seconds"])
        finally:
            if proc.pid and proc.is_alive():
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    proc.kill()
                proc.join()
        elapsed = time.monotonic() - started
        row = summarize_arm(method, study, phase, arm_dir, budget, elapsed, proc.exitcode == 0)
        proc.close()
        write_json(arm_dir / "study-record.json", row)
        records.append(row)
    write_json(run_dir / "records.json", records)
    analysis = analyze_study(design, records)
    write_json(run_dir / "analysis.json", analysis)
    taxonomy = classify_error_resolution(design, run_dir)
    write_json(run_dir / "error-taxonomy.json", taxonomy)
    complete = all(r["status"] == "completed" for r in records)
    if phase == "rehearsal" and complete:
        # Verify the planted false acceptances differentiate author / dual_review / ablations / state_driven.
        fa = {m: analysis["methods"][m]["micro"]["false_acceptances"] for m in METHODS}
        if not (fa["author"] == 2 and fa["dual_review"] == 1 and fa["ablate_no_execution"] == 1
                and fa["state_driven"] == 0 and fa["ablate_no_read_audit"] == 0):
            complete = False
    state = {
        "status": ("rehearsal_verified" if complete else "rehearsal_failed") if phase == "rehearsal" else "closed",
        "arm_statuses": {r["method_id"]: r["status"] for r in records},
        "false_acceptances": {m: analysis["methods"][m]["micro"]["false_acceptances"] for m in METHODS},
        "proposal_sha256": fingerprint,
        "requests": sum(len(r["requests"]) for r in records),
        "phase": phase,
        "all_arms_completed": bool(complete),
    }
    write_json(run_dir / "result.json", state)
    return state


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--gateway-worker", choices=list(METHODS), help=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="action")
    p_freeze = sub.add_parser("freeze")
    p_freeze.add_argument("--frozen", type=Path, required=True)
    p_freeze.add_argument("--output", type=Path, required=True)
    p_reh = sub.add_parser("rehearse")
    p_reh.add_argument("--study", type=Path, required=True)
    p_obs = sub.add_parser("execute-approved")
    p_obs.add_argument("--study", type=Path, required=True)
    p_obs.add_argument("--proposal-sha256", required=True)
    args = ap.parse_args()
    if args.gateway_worker:
        gateway_worker(args.gateway_worker)
    elif args.action == "freeze":
        print(json.dumps(freeze(args.frozen, args.output), ensure_ascii=False, indent=2))
    elif args.action == "rehearse":
        st = execute(args.study, "rehearsal", None)
        print(json.dumps(st, ensure_ascii=False, indent=2))
        if st["status"] != "rehearsal_verified":
            raise SystemExit(1)
    elif args.action == "execute-approved":
        print(json.dumps(execute(args.study, "observed", args.proposal_sha256), ensure_ascii=False, indent=2))
    else:
        ap.error("Specify freeze, rehearse, or execute-approved")
