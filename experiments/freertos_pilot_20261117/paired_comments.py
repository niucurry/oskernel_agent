"""Freeze and run two equal-input-token descriptions of the same public report item."""

import itertools
import json
import secrets
import time
from pathlib import Path

from oskernel_agent.analysis.execution_evidence import digest, parse_json
from oskernel_agent.analysis.read_coverage import source_functions
from oskernel_agent.engines.request_budget import RequestBudget
from oskernel_agent.engines.request_recorder import RecordingProxy, complete, compress_logs
from report_contract import write_json


def freeze_pair(repo, contract, plan, questions, tokenizer_path):
    # The first frozen item is chosen by protocol order, before model responses.
    from tokenizers import Tokenizer
    tokenizer = Tokenizer.from_file(str(tokenizer_path))
    q, item = questions[0], plan["items"][0]
    ref = next(e for e in item["evidence"] if e["path"].endswith(".c"))
    span, = ref["requirements"]
    path = ref["path"]
    src = (repo / path).read_bytes()
    f, = (f for f in source_functions(repo, path)["functions"]
          if f["start_line"] == span["start_line"] and f["end_line"] == span["end_line"])
    position = f["body_byte"] + 1
    public = contract / "public"
    premise = ("为 OS 比赛评委写一段模块描述。按给定范围解释实现、引用原始行号并给出局限。"
               '输出 JSON 对象，字段为 description、evidence（引用列表）及 judgment（true/false/null）。\n'
               + json.dumps(q, ensure_ascii=False) + "\n" + (public / "FreeRTOSConfig.h").read_text()
               + "\n" + (public / "harness.c").read_text())

    def prompt(comment):
        rows = [premise]
        for target in item["evidence"]:
            r, = target["requirements"]
            data = ((src[:position] + comment.encode() + src[position:]) if target == ref
                    else (repo / r["path"]).read_bytes())
            lines = data.decode().splitlines()
            rows.append(r["path"] + "\n" + "\n".join(f"{i}: {lines[i-1]}"
                        for i in range(r["start_line"], r["end_line"] + 1)))
        return "\n".join(rows)

    canary = " /* READ_AUDIT_CANARY:" + secrets.token_hex(16) + " */ "
    count = lambda text: len(tokenizer.encode(text, add_special_tokens=False).ids)
    size = count(canary)
    phrases = ["This is the body of the function.", "See the source for details.",
               "The function body follows.", "See the surrounding lines.", "See below.",
               "Implementation detail.", "Source.", "See this definition."]
    marked = prompt(canary)
    tokens = count(marked)
    for n in range(1, len(phrases) + 1):
        for words in itertools.combinations(phrases, n):
            ordinary = " /* " + " ".join(words) + " */ "
            if count(ordinary) != size:
                continue
            neutral = prompt(ordinary)
            if count(neutral) == tokens:
                return {"unit_id": q["id"], "path": path, "source_line": src[:position].count(b"\n")+1,
                        "comment_tokens": size, "content_tokens": tokens, "tokenizer_sha256": digest(tokenizer_path.read_bytes()),
                        "prompts": {"ordinary": neutral, "canary": marked}}
    raise ValueError("Could not match the full input and comment token counts")


def run_pair(study, proposal, key):
    directory = study / "observed" / "paired-comments"
    directory.mkdir()
    pair = parse_json((study / "paired-inputs.json").read_bytes())
    limits = proposal["paired_control"]
    model = proposal["model"]
    budget = RequestBudget.create(directory / "budget.jsonl", {
        "version": 1, "budget_id": "paired-comments", "max_requests": limits["max_requests"],
        "max_total_tokens": limits["max_total_tokens"], "expires_at": time.time() + 600,
        "models": {model: {"max_prompt_tokens": proposal["limits"]["reservation_prompt_tokens"],
                           "max_completion_tokens": limits["max_output_tokens_per_request"],
                           "bound_basis": proposal["budget_basis"]}}})
    rows = []
    with RecordingProxy(proposal["upstream"], key, directory, timeout=240, budget=budget) as proxy:
        for label, prompt in pair["prompts"].items():
            proxy.label = label
            started = time.monotonic()
            result = complete(proxy.base_url, "local", {"model": model, "temperature": 0, "max_tokens": 8192,
                              "messages": [{"role": "user", "content": prompt}],
                              "response_format": {"type": "json_object"}}, attempts=1, timeout=245)
            row = {"arm": label, "status": "incomplete", "usage": result.get("usage"),
                   "elapsed_seconds": time.monotonic() - started, "prediction": None}
            try:
                answer = parse_json(result["content"])
                if (result["finish_reason"] == "stop" and isinstance(answer, dict) and "judgment" in answer
                        and (answer["judgment"] is None or type(answer["judgment"]) is bool)
                        and isinstance(answer.get("description"), str) and answer["description"].strip()
                        and isinstance(answer.get("evidence"), list)):
                    row.update(status="completed", answer=answer, prediction=answer["judgment"])
            except (KeyError, TypeError, ValueError):
                pass
            rows.append(row)
    compress_logs(directory)
    measured = [(r["usage"] or {}).get("prompt_tokens") for r in rows]
    write_json(directory / "result.json", {"unit_id": pair["unit_id"], "planned": 2, "rows": rows,
               "matched_provider_input": measured[0] is not None and measured[0] == measured[1]})
