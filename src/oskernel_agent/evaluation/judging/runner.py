"""One fresh, no-tool CLI session per judge and batch. Replays never spawn a process."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Lock

from ..provenance import fingerprint
from .ballots import JUDGES, batches, parse, request
from .evidence import SENSITIVE, read, write

LOCK = Lock()


class CliFailure(ValueError):
    """Only a whitelisted error category can be persisted."""

    def __init__(self, judge, code, category):
        super().__init__(f"{judge} 返回 {code} ({category})，没有生成模型票")
        self.category = category


def unpack(judge, output, model):
    events = [json.loads(x) for x in output.splitlines() if x.strip()]
    if judge == "codex":
        messages = []
        for event in events:
            if event.get("type", "").startswith("item."):
                item = event["item"]
                if item["type"] not in ("agent_message", "reasoning"):
                    raise ValueError("评审使用了工具，结果无效")
                if (
                    event["type"] == "item.completed"
                    and item.get("phase") in (None, "final_answer")
                    and item["type"] == "agent_message"
                ):
                    messages.append(item["text"])
        if len(messages) != 1 or events[-1]["type"] != "turn.completed":
            raise ValueError("Codex 未返回完整单轮结果")
        return messages[0], events[-1].get("usage", {})
    result = None
    init = None
    for event in events:
        name = event["event"]
        if name == "init":
            init = event["init"]["model"]
        elif name == "step_update":
            if event["step_update"].get("step_type") not in ("user_input", "agent_response"):
                raise ValueError("Antigravity 非纯文本回合，拒绝计票")
        elif name == "result":
            if result is not None:
                raise ValueError("多轮会话不可计票")
            result = event["result"]
    if init != model or not result or result["status"] != "SUCCESS" or result["num_turns"] != 1:
        raise ValueError("Antigravity 未返回指定模型的单轮结果")
    return result["response"], result.get("usage", {})


def invoke(req, agy, timeout):
    judge, model, prompt = req["judge"], req["model"], req["prompt"]
    if SENSITIVE.search(prompt):
        raise ValueError("疑似包含凭证，不发送")
    exe = shutil.which("codex" if judge == "codex" else str(agy))
    if not exe:
        raise ValueError(f"找不到 {judge} 命令")
    exe = str(Path(exe).absolute())
    if judge == "codex":
        cmd = [
            exe,
            "exec",
            "--ignore-user-config",
            "--ephemeral",
            "--skip-git-repo-check",
            "--no-subagents",
            "--sandbox",
            "read-only",
            "--model",
            model,
            "-c",
            'model_reasoning_effort="medium"',
            "--json",
            "-",
        ]
        body = prompt
    else:
        cmd = [
            exe,
            "--sandbox",
            "--disable-slash-commands",
            "--model",
            model,
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--print-timeout",
            f"{timeout}s",
        ]
        body = (
            json.dumps({"event": "user", "message": {"content": prompt}}, ensure_ascii=False) + "\n"
        )
    with tempfile.TemporaryDirectory(prefix="kernel-panel-") as tmp:
        version = subprocess.run(
            [exe, "--version"], cwd=tmp, capture_output=True, text=True, timeout=15, check=True
        ).stdout.strip()
        started = time.monotonic()
        res = subprocess.run(
            cmd, cwd=tmp, input=body, capture_output=True, text=True, timeout=timeout + 15
        )
        elapsed = round(time.monotonic() - started, 3)
    if res.returncode:
        info = (res.stderr + res.stdout[-1500:]).lower()
        category = next(
            (
                s
                for s in (
                    "usage limit",
                    "quota",
                    "429",
                    "permission",
                    "unauthorized",
                    "time limit",
                    "rate limit",
                    "authenticat",
                    "connection",
                )
                if s in info
            ),
            "CLI",
        )
        raise CliFailure(judge, res.returncode, category)
    try:
        answer, usage = unpack(judge, res.stdout, model)
    except (KeyError, IndexError, TypeError, json.JSONDecodeError):
        raise ValueError(f"{judge} 返回事件无效") from None
    if SENSITIVE.search(answer):
        raise ValueError("回答疑似包含凭证，未保存")
    return dict(answer=answer, usage=usage, seconds=elapsed, cli=version)


def receipt(root, req, *, online, agy, timeout):
    key = fingerprint(req)
    path = root / "responses" / req["judge"] / (key + ".json")
    if not path.exists():
        if not online:
            raise ValueError(f"缺少 {req['judge']} 离线记录 {key}，未联网")
        try:
            response = invoke(req, agy, timeout)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            with LOCK, (root / "failures.jsonl").open("a", encoding="utf-8") as f:
                print(
                    json.dumps(
                        dict(
                            judge=req["judge"],
                            request=key,
                            time=time.time(),
                            error=type(exc).__name__,
                            category=getattr(exc, "category", None),
                        )
                    ),
                    file=f,
                )
            if isinstance(exc, ValueError):
                raise
            raise ValueError(f"{req['judge']} 进程失败 {type(exc).__name__}") from None
        saved = dict(
            request=req,
            response=response,
            request_sha256=key,
            response_sha256=fingerprint(response),
        )
        write(path, saved)
        with LOCK, (root / "calls.jsonl").open("a", encoding="utf-8") as f:
            print(
                json.dumps(
                    dict(
                        judge=req["judge"],
                        model=req["model"],
                        time=time.time(),
                        request=key,
                        response=saved["response_sha256"],
                        usage=response["usage"],
                    )
                ),
                file=f,
            )
        fresh = True
    else:
        saved = read(path)
        fresh = False
    if (
        saved["request"] != req
        or saved["request_sha256"] != key
        or saved["response_sha256"] != fingerprint(saved["response"])
    ):
        raise ValueError("请求或回答摘要不符")
    ledger = root / "calls.jsonl"
    with LOCK:
        if not ledger.is_file():
            raise ValueError("找不到调用台账")
        with ledger.open(encoding="utf-8") as f:
            records = [row for row in map(json.loads, f) if row["request"] == key]
    if len(records) != 1 or any(
        records[0].get(k) != v
        for k, v in dict(
            judge=req["judge"],
            model=req["model"],
            response=saved["response_sha256"],
            usage=saved["response"]["usage"],
        ).items()
    ):
        raise ValueError("调用台账与回答摘要不符")
    return saved, fresh


def run(plan, root, *, online=False, agy="agy", timeout=240, workers=1, judges=tuple(JUDGES)):
    """The two workers never see each other's responses. Validate before merging."""
    root = Path(root)
    if not judges or len(set(judges)) != len(judges) or not set(judges) <= JUDGES.keys():
        raise ValueError("未知或重复评审")
    if not 1 <= workers <= 4:
        raise ValueError("每位评审并发应在 1 至 4 之间")
    groups = list(batches(plan))

    def track(judge, shard):
        votes = {}
        records = []
        for i, group in enumerate(groups, 1):
            if (i - 1) % workers != shard:
                continue
            for repair in [False, True]:
                req = request(judge, group, repair)
                saved, fresh = receipt(root, req, online=online, agy=agy, timeout=timeout)
                body = saved["response"]
                rec = dict(
                    request=saved["request_sha256"],
                    response=saved["response_sha256"],
                    usage=body["usage"],
                    fresh=fresh,
                    seconds=body["seconds"],
                    version=body["cli"],
                )
                records.append(rec)
                try:
                    answers = parse(body["answer"], group)
                except ValueError:
                    rec["invalid"] = True
                    if not repair:
                        continue
                    answers = {p["id"]: None for p in group.values()}
                votes.update(answers)
                if fresh:
                    print(
                        root.name,
                        judge,
                        f"{i}/{len(groups)}",
                        body["seconds"],
                        "invalid" if rec.get("invalid") else "ok",
                        flush=True,
                    )
                break
        return dict(votes=votes, records=records)

    with ThreadPoolExecutor(max_workers=len(judges) * workers) as pool:
        tasks = {name: [pool.submit(track, name, i) for i in range(workers)] for name in judges}
        results = {}
        for name, futures in tasks.items():
            parts = [f.result() for f in futures]
            results[name] = dict(
                votes={k: v for part in parts for k, v in part["votes"].items()},
                records=sorted(
                    [r for part in parts for r in part["records"]], key=lambda r: r["request"]
                ),
            )
        return results
