"""Fair, Budget-Capped Free-Exploration Single-Agent Baseline (`free_agent.py`).

Implements the exact competitive tool-calling baseline specified in the PC review:
  - Same frozen kernel checkout, model, thinking mode, discovery manifest, 3 guides,
    shared S1/M1 output schema, and hard pre-dispatch USD ceiling (`DollarBudget`).
  - Read-only local tools with pagination and line-numbered excerpts:
      * `list_files(glob, cursor)`
      * `search_text(query, glob, cursor)`
      * `search_symbol(name, kind, cursor)` (backed by the exact same `FrozenRepoIndex`!)
      * `read_file(path, start_line, end_line)` (allows multiple independent reads per turn)
      * `submit_report(findings)` (shared schema)
  - Displays remaining USD budget after every model turn and reserves final submission cost.
  - Separately tracks:
      * `manifest_line_coverage`: distinct in-manifest source lines actually delivered via `read_file`
        divided by total manifest lines (a `list_files`/`search_*` hit does NOT count as line exposure!)
      * `verification_reads_outside_manifest`: distinct out-of-manifest files & lines read.
"""
from __future__ import annotations

import fnmatch
import json
import time
from pathlib import Path
from typing import Any

from oskernel_agent.engines.request_recorder import RecordingProxy

from .guides_loader import load_guides, render_guides_for_prompt
from .harvester import (
    compute_usage_cost,
    dispatch_budgeted_chat_completion,
    extract_json_object,
    reconcile_egress_ledger,
)
from .repo_index import FrozenRepoIndex
from .schema import parse_span

# Official DeepSeek Flash / Pro Peak Cold-Cache Pricing (USD per 1M tokens)
# Used for conservative worst-case pre-dispatch atomic budget reservation.
MODEL_PEAK_PRICING_USD_PER_M: dict[str, tuple[float, float]] = {
    "deepseek-flash": (0.30, 1.20),
    "deepseek-v4.1-flash": (0.30, 1.20),
    "deepseek-v4.1-flash-1017": (0.30, 1.20),
    "deepseek-v4-pro": (1.32, 3.96),
    "deepseek-chat": (0.30, 1.20),
    "deepseek-reasoner": (1.32, 3.96),
    "qwen3.8-flash": (0.18, 0.72),
}


def _extract_cache_hit_tokens(usage: dict[str, Any] | None) -> int:
    """Extract cached prompt tokens across DeepSeek and OpenAI/Bailian usage schemas."""
    if not isinstance(usage, dict):
        return 0
    details = usage.get("prompt_tokens_details")
    cached = details.get("cached_tokens") if isinstance(details, dict) else 0
    return int(usage.get("prompt_cache_hit_tokens") or cached or 0)


class DollarBudget:
    """Atomic pre-dispatch USD ceiling enforcer priced at peak cold-cache rates.

    Before every request, computes worst-case liability using peak cold-cache input +
    output pricing (`max_completion_tokens`) and refuses dispatch if `spent_usd +
    in_flight_reserved_usd + worst_case_usd > max_usd`. After completion, replaces
    the reservation with actual settled USD (or retains the reservation if the outcome
    is ambiguous after timeout/network error).
    """

    def __init__(self, max_usd: float, model: str = "deepseek-flash", safety_buffer_usd: float = 0.001) -> None:
        self.max_usd = float(max_usd)
        self.model = model
        self.safety_buffer_usd = float(safety_buffer_usd)
        in_p, out_p = MODEL_PEAK_PRICING_USD_PER_M.get(model, (0.30, 1.20))
        self.peak_in_per_m = in_p
        self.peak_out_per_m = out_p
        self.settled_usd: float = 0.0
        self.ambiguous_reserved_usd: float = 0.0
        self.requests_dispatched: int = 0
        self.requests_completed: int = 0
        self.stop_reason: str = ""
        self.ledger: list[dict[str, Any]] = []

    @property
    def committed_usd(self) -> float:
        return self.settled_usd + self.ambiguous_reserved_usd

    @property
    def remaining_usd(self) -> float:
        return max(0.0, self.max_usd - self.committed_usd)

    def estimate_worst_case_usd(self, prompt_chars: int, max_completion_tokens: int) -> float:
        # Conservative 2.2 chars/token bound for mixed Chinese + code + JSON schemas
        est_in_tokens = max(64, int(prompt_chars / 2.2) + 256)
        return (est_in_tokens * self.peak_in_per_m + max_completion_tokens * self.peak_out_per_m) / 1_000_000.0

    def can_afford(self, prompt_chars: int, max_completion_tokens: int) -> tuple[bool, float]:
        wc = self.estimate_worst_case_usd(prompt_chars, max_completion_tokens)
        return (self.committed_usd + wc + self.safety_buffer_usd <= self.max_usd), wc

    def reserve(self, prompt_chars: int, max_completion_tokens: int, tag: str = "") -> float | None:
        ok, wc = self.can_afford(prompt_chars, max_completion_tokens)
        if not ok:
            self.stop_reason = f"dollar_cap_reached(committed=${self.committed_usd:.5f}, next_wc=${wc:.5f}, cap=${self.max_usd:.5f})"
            return None
        self.ambiguous_reserved_usd += wc
        self.requests_dispatched += 1
        return wc

    def settle(self, reserved_wc: float, *, actual_usd: float | None, usage: dict[str, Any] | None = None, tag: str = "") -> None:
        self.ambiguous_reserved_usd = max(0.0, self.ambiguous_reserved_usd - reserved_wc)
        if actual_usd is None and usage:
            # Conservative peak fallback from reported token counts (respecting cache hit tokens if provided)
            pt = int(usage.get("prompt_tokens") or 0)
            ct = int(usage.get("completion_tokens") or 0)
            hit = _extract_cache_hit_tokens(usage)
            miss = max(0, pt - hit)
            # Peak cache-hit is 0.1x of uncached input on DeepSeek; conservatively bill 0.15x hit + 1.0x miss
            actual_usd = ((miss * self.peak_in_per_m) + (hit * self.peak_in_per_m * 0.15) + (ct * self.peak_out_per_m)) / 1_000_000.0
        if actual_usd is not None:
            self.settled_usd += float(actual_usd)
            self.requests_completed += 1
            self.ledger.append({
                "tag": tag,
                "reserved_wc_usd": round(reserved_wc, 6),
                "settled_usd": round(float(actual_usd), 6),
                "usage": usage or {},
            })
        else:
            # Ambiguous failure/timeout -> retain worst-case reservation!
            self.ambiguous_reserved_usd += reserved_wc
            self.ledger.append({
                "tag": tag,
                "reserved_wc_usd": round(reserved_wc, 6),
                "settled_usd": None,
                "status": "ambiguous_retained",
            })

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "max_usd": round(self.max_usd, 6),
            "settled_usd": round(self.settled_usd, 6),
            "ambiguous_reserved_usd": round(self.ambiguous_reserved_usd, 6),
            "committed_usd": round(self.committed_usd, 6),
            "remaining_usd": round(self.remaining_usd, 6),
            "requests_dispatched": self.requests_dispatched,
            "requests_completed": self.requests_completed,
            "stop_reason": self.stop_reason,
        }


_FREE_AGENT_TOOL_INSTRUCTIONS = """
你可以自主决定阅读顺序、随时核查反证、修改或舍弃不成立的草稿，并在预算用尽前提交最终报告。
每轮你必须输出严格 JSON（禁止 markdown 围栏以外的多余文字），格式二选一：

1) 调用一个或多个本地只读工具（支持单轮并发多个独立工具调用）：
{
  "thought": "简短说明本轮探索/核查目的",
  "tool_calls": [
    {"tool": "list_files", "glob": "*.rs", "cursor": 0},
    {"tool": "search_text", "query": "regex_or_literal", "glob": "", "cursor": 0},
    {"tool": "search_symbol", "name": "symbol_name", "kind": "all", "cursor": 0},
    {"tool": "read_file", "path": "kernel/src/file/pipe.rs", "start_line": 1, "end_line": 160}
  ]
}

2) 提交最终核查后的报告（结束本轮审计）：
{
  "tool": "submit_report",
  "findings": [
    {
      "taxonomy_class": "S1 或 M1",
      "subtype": "S1-A/S1-B/S1-C/S1-D 或 M1-A/M1-B/M1-C/M1-D",
      "location": "清单内相对路径:起始行-结束行",
      "title": "不超过40字的精炼标题",
      "description": "基于实际读取源码的客观描述与反证排除说明",
      "capability": "若为 M1，写明超越基线的能力名称；若为 S1 留空字符串",
      "baseline_exceeded": "若为 M1，写明具体对照的 Tier-0 基线及增量；若为 S1 留空字符串",
      "supporting_spans": ["相对路径:起始行-结束行"]
    }
  ]
}

约束：
- 每条最终提交的 finding，其主 `location` 必须位于给定的 discovery manifest 清单文件内；
- `supporting_spans` 可引用整个仓库内你实际通过 `read_file` 读过的任何文件行区间（如调用方、被调实现、配置接线、兄弟方法、消费者）；
- 不要重复提交同一机制；宁缺毋滥，主动查反证后再提交。
""".strip()


def _execute_local_tool(
    tc: dict[str, Any],
    repo_index: FrozenRepoIndex,
    manifest_set: set[str],
    delivered_manifest_lines: dict[str, set[int]],
    delivered_external_lines: dict[str, set[int]],
) -> dict[str, Any]:
    tool = str(tc.get("tool") or "").strip()
    if tool == "list_files":
        glob_pat = str(tc.get("glob") or "")
        cursor = max(0, int(tc.get("cursor") or 0))
        files = sorted(repo_index.files.keys())
        if glob_pat:
            files = [f for f in files if fnmatch.fnmatch(f, glob_pat)]
        page = files[cursor : cursor + 40]
        return {
            "tool": "list_files",
            "total": len(files),
            "cursor": cursor,
            "next_cursor": (cursor + 40) if (cursor + 40) < len(files) else None,
            "files": [{"path": f, "lines": len(repo_index.files[f])} for f in page],
        }
    if tool == "search_text":
        res = repo_index.search_text(
            str(tc.get("query") or ""),
            glob_pat=str(tc.get("glob") or ""),
            limit=20,
            cursor=max(0, int(tc.get("cursor") or 0)),
        )
        return {"tool": "search_text", **res}
    if tool == "search_symbol":
        res = repo_index.search_symbol(
            str(tc.get("name") or ""),
            kind=str(tc.get("kind") or "all"),
            limit=20,
            cursor=max(0, int(tc.get("cursor") or 0)),
        )
        return {"tool": "search_symbol", **res}
    if tool == "read_file":
        path = str(tc.get("path") or "").strip().lstrip("./")
        if path not in repo_index.files:
            return {"tool": "read_file", "path": path, "error": "file_not_found_in_checkout"}
        total_lines = len(repo_index.files[path])
        s = max(1, int(tc.get("start_line") or 1))
        e = min(total_lines, int(tc.get("end_line") or (s + 140)))
        # Bound single read to at most 200 lines
        if e - s + 1 > 200:
            e = s + 199
        if s > total_lines:
            return {"tool": "read_file", "path": path, "error": f"start_line_exceeds_file_length({total_lines})"}
        excerpt, lo, hi, sha = repo_index.read_excerpt(path, s, e)
        target_map = delivered_manifest_lines if path in manifest_set else delivered_external_lines
        target_map.setdefault(path, set()).update(range(lo, hi + 1))
        return {
            "tool": "read_file",
            "path": path,
            "start_line": lo,
            "end_line": hi,
            "total_lines": total_lines,
            "file_sha256": sha[:16],
            "content": excerpt,
        }
    return {"tool": tool, "error": "unknown_tool"}


def run_free_exploration_agent(
    *,
    repo_root: Path,
    repo_index: FrozenRepoIndex,
    manifest_files: list[str],
    family: str,
    track: str,
    domain_note: str,
    base_url: str,
    api_key: str,
    model: str = "deepseek-flash",
    temperature: float = 0.0,
    max_usd: float = 0.055,
    max_turns: int = 14,
    max_completion_tokens: int = 2200,
    timeout_s: int = 120,
    egress_dir: Path | None = None,
) -> dict[str, Any]:
    """Run one independent budget-capped Free-Exploration Single-Agent audit."""
    t0 = time.perf_counter()
    guides = load_guides()
    guides_text = render_guides_for_prompt(
        include_taxonomy=True, include_baseline=True, include_false_positive=True, guides=guides
    )
    budget = DollarBudget(max_usd=max_usd, model=model, safety_buffer_usd=0.001)

    manifest_set = set(manifest_files)
    manifest_line_totals = {f: len(repo_index.files.get(f, [])) for f in manifest_files}
    total_manifest_lines = sum(manifest_line_totals.values())
    delivered_manifest_lines: dict[str, set[int]] = {f: set() for f in manifest_files}
    delivered_external_lines: dict[str, set[int]] = {}

    manifest_summary = "\n".join(f"- {f} ({manifest_line_totals[f]} lines)" for f in manifest_files)

    system_prompt = (
        "你是一位资深操作系统内核评审专家，正在对指定清单内的源码进行严谨的 S1（重大功能实现缺陷/评测捷径）与 M1（超越基线的工程优点）独立源码审计。\n\n"
        + guides_text
        + "\n\n"
        + _FREE_AGENT_TOOL_INSTRUCTIONS
    )

    initial_user = (
        f"评审对象：{family}（赛道：{track}；领域说明：{domain_note}）\n"
        f"任务指令：Audit the files in the discovery manifest for S1 limitations and M1 capabilities under the supplied taxonomy and baseline guide. "
        f"You choose how to explore the repository. Each reported finding must have a primary span in the manifest. "
        f"You may follow definitions, callers, configuration, sibling implementations and consumers anywhere in the checkout. "
        f"Search for evidence that could overturn a tentative claim. For M1, identify the applicable baseline and cite the implementation that exceeds it. "
        f"Submit each distinct finding once with its claim, primary span and supporting spans in the supplied schema. "
        f"You may revisit or discard findings before submission. Your remaining budget is shown after each turn. "
        f"Submit your best supported report within that budget.\n\n"
        f"Discovery Manifest（共 {len(manifest_files)} 个文件，{total_manifest_lines} 行）：\n"
        + manifest_summary
        + f"\n\n当前可用美元预算上限：${budget.max_usd:.4f} USD（已用 ${budget.committed_usd:.5f}，剩余 ${budget.remaining_usd:.5f}，最多 {max_turns} 轮）。"
    )

    messages: list[dict[str, str]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": initial_user},
    ]

    submitted_findings: list[dict[str, Any]] = []
    submitted_cleanly = False
    stop_reason = ""
    turn_logs: list[dict[str, Any]] = []
    total_prompt_tokens = 0
    total_cache_hit_tokens = 0
    total_completion_tokens = 0
    force_submit_reserve_usd = 0.0065  # Reserve enough for final submit_report call

    usages: list[dict[str, Any] | None] = []
    proxy = RecordingProxy(base_url, api_key, (egress_dir / "egress") if egress_dir else (repo_root.parent / ".tmp_free_egress"), timeout=timeout_s)

    if egress_dir:
        egress_dir.mkdir(parents=True, exist_ok=True)

    with proxy:
        for turn in range(1, max_turns + 1):
            prompt_chars = sum(len(m["content"]) for m in messages)
            remaining_before = budget.remaining_usd
            must_submit = (turn == max_turns) or (remaining_before <= force_submit_reserve_usd * 2.2)
            if must_submit and turn > 1:
                messages[-1]["content"] += (
                    f"\n\n[BUDGET NOTICE] 剩余预算仅约 ${remaining_before:.5f} USD（第 {turn}/{max_turns} 轮）。"
                    "请不要再调用读文件工具，立即输出 `{\"tool\": \"submit_report\", \"findings\": [...]}` 提交你当前证据最充分的最终报告！"
                )
                prompt_chars = sum(len(m["content"]) for m in messages)

            eff_max_out = max_completion_tokens
            ok_aff, _ = budget.can_afford(prompt_chars, eff_max_out)
            if not ok_aff:
                for cand_out in (1400, 900, 500):
                    if budget.can_afford(prompt_chars, cand_out)[0]:
                        eff_max_out = cand_out
                        break

            req_payload = {
                "model": model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": eff_max_out,
                "stream": False,
                "thinking": {"type": "disabled"},
                "response_format": {"type": "json_object"},
            }
            comp = dispatch_budgeted_chat_completion(
                proxy.base_url,
                req_payload,
                timeout=timeout_s,
                max_transient_retries=2,
                label=f"free-turn-{turn:02d}",
                dollar_budget=budget,
                budget_tag=f"free_turn_{turn}",
                usages=usages,
                max_completion_tokens=eff_max_out,
            )
            if comp.get("dollar_cap_refused"):
                stop_reason = budget.stop_reason or "budget_exhausted_before_turn"
                break
            if comp.get("error"):
                err_s = str(comp["error"])
                if comp.get("provider_billing_402"):
                    stop_reason = f"billing_402_turn_{turn}"
                    break
                if comp.get("local_request_budget_refused"):
                    stop_reason = f"request_budget_turn_{turn}"
                    break
                turn_logs.append({"turn": turn, "error": err_s[:200]})
                stop_reason = f"api_error_turn_{turn}"
                break

            usage = comp.get("usage") or {}
            pt = int(usage.get("prompt_tokens") or 0)
            hit = _extract_cache_hit_tokens(usage)
            ct = int(usage.get("completion_tokens") or 0)
            total_prompt_tokens += pt
            total_cache_hit_tokens += hit
            total_completion_tokens += ct

            content = str(comp.get("content") or "")
            parsed = extract_json_object(content)
            messages.append({"role": "assistant", "content": content})

            if egress_dir:
                with (egress_dir / "turns.jsonl").open("a", encoding="utf-8") as ef:
                    ef.write(json.dumps({
                        "turn": turn,
                        "usage": usage,
                        "budget_after": budget.to_dict(),
                        "assistant_content": content,
                    }, ensure_ascii=False) + "\n")

            if not isinstance(parsed, dict):
                turn_logs.append({"turn": turn, "parse_error": True})
                messages.append({
                    "role": "user",
                    "content": f"返回不是合法 JSON。剩余预算 ${budget.remaining_usd:.5f} USD。请直接输出合法 JSON（tool_calls 或 submit_report）。",
                })
                continue

            submit_payload = None
            if parsed.get("tool") == "submit_report" or isinstance(parsed.get("findings"), list):
                submit_payload = parsed.get("findings") or []
            elif isinstance(parsed.get("tool_calls"), list):
                for tc in parsed["tool_calls"]:
                    if isinstance(tc, dict) and tc.get("tool") == "submit_report":
                        submit_payload = tc.get("findings") or []
                        break

            if submit_payload is not None:
                for raw_f in submit_payload:
                    if not isinstance(raw_f, dict):
                        continue
                    loc = str(raw_f.get("location") or "").strip()
                    cls = str(raw_f.get("taxonomy_class") or "").strip().upper()
                    if cls not in ("S1", "M1"):
                        continue
                    p_span = parse_span(loc)
                    if p_span is None or p_span[0] not in manifest_set:
                        continue
                    submitted_findings.append({
                        "taxonomy_class": cls,
                        "subtype": str(raw_f.get("subtype") or f"{cls}-B").strip(),
                        "location": loc,
                        "title": str(raw_f.get("title") or "").strip(),
                        "description": str(raw_f.get("description") or "").strip(),
                        "capability": str(raw_f.get("capability") or "").strip(),
                        "baseline_exceeded": str(raw_f.get("baseline_exceeded") or "").strip(),
                        "supporting_spans": raw_f.get("supporting_spans") if isinstance(raw_f.get("supporting_spans"), list) else [],
                        "source_kind": "free_exploration_agent",
                    })
                submitted_cleanly = True
                stop_reason = "submitted_report"
                turn_logs.append({"turn": turn, "action": "submit_report", "n_findings": len(submitted_findings), "usage": usage})
                break

            tcalls = parsed.get("tool_calls") or []
            if not isinstance(tcalls, list) or not tcalls:
                messages.append({
                    "role": "user",
                    "content": f"未检测到 tool_calls 或 submit_report。当前剩余预算 ${budget.remaining_usd:.5f} USD。请调用工具或立即提交报告。",
                })
                turn_logs.append({"turn": turn, "action": "empty_calls", "usage": usage})
                continue

            results = []
            for tc in tcalls[:5]:
                if isinstance(tc, dict):
                    results.append(
                        _execute_local_tool(tc, repo_index, manifest_set, delivered_manifest_lines, delivered_external_lines)
                    )
            turn_logs.append({
                "turn": turn,
                "action": "tool_calls",
                "tools": [r.get("tool") for r in results],
                "usage": usage,
            })

            delivered_m_cnt = sum(len(s) for s in delivered_manifest_lines.values())
            tool_feedback = (
                f"工具返回结果（第 {turn}/{max_turns} 轮；已用 ${budget.committed_usd:.5f} / 上限 ${budget.max_usd:.4f}，剩余 ${budget.remaining_usd:.5f} USD；"
                f"清单行已读 {delivered_m_cnt}/{total_manifest_lines}）：\n"
                + json.dumps(results, ensure_ascii=False)
            )
            messages.append({"role": "user", "content": tool_feedback})

    if not stop_reason:
        stop_reason = "max_turns_reached_without_submit"

    delivered_m_total = sum(len(s) for s in delivered_manifest_lines.values())
    delivered_ext_total = sum(len(s) for s in delivered_external_lines.values())

    return {
        "arm": "free_exploration_single_agent",
        "family": family,
        "model": model,
        "temperature": temperature,
        "submitted_cleanly": submitted_cleanly,
        "stop_reason": stop_reason,
        "findings": submitted_findings,
        "turns_executed": len(turn_logs),
        "turn_logs": turn_logs,
        "coverage": {
            "manifest_lines_total": total_manifest_lines,
            "manifest_lines_delivered": delivered_m_total,
            "manifest_line_coverage": round(delivered_m_total / max(1, total_manifest_lines), 4),
            "per_manifest_file_delivered": {f: len(delivered_manifest_lines[f]) for f in manifest_files},
            "per_manifest_file_total": manifest_line_totals,
            "external_verification_files_read": sorted(delivered_external_lines.keys()),
            "external_verification_lines_delivered": delivered_ext_total,
        },
        "egress": compute_usage_cost(usages),
        "egress_reconciliation": reconcile_egress_ledger(egress_dir, len(usages), None) if egress_dir else None,
        "tokens": {
            "prompt_tokens": total_prompt_tokens,
            "prompt_cache_hit_tokens": total_cache_hit_tokens,
            "completion_tokens": total_completion_tokens,
            "cache_hit_rate": round(total_cache_hit_tokens / max(1, total_prompt_tokens), 4),
        },
        "budget": budget.to_dict(),
        "wall_seconds": round(time.perf_counter() - t0, 2),
    }


_STRONG_SINGLE_AGENT_INSTRUCTIONS = """
你正在执行自然完成的仓库级深度源码审计（不设低额美元催交限制，允许最多 {max_turns} 轮充分探索、增量保存发现草稿、查询全仓关系索引、做覆盖与反证自查后再提交）。

【共享结构化工具与草稿箱接口（每轮仅输出严格 JSON，单轮可并发最多 6 个工具调用）】
1) 探索、查关系与增量保存草稿：
{{
  "thought": "本轮计划核查的入口契约 / 同级实现差异 / 资源生命周期 / 反证方向",
  "checklist_note": "简要记录已审模块与待审清单项",
  "tool_calls": [
    {{"tool": "list_files", "glob": "*.rs", "cursor": 0}},
    {{"tool": "search_text", "query": "regex_or_literal", "glob": "", "cursor": 0}},
    {{"tool": "search_symbol", "name": "symbol_name", "kind": "all", "cursor": 0}},
    {{"tool": "query_relations", "query": "keyword_or_symbol", "kind": "all|vertical|peers|lifecycle|callers|callees", "cursor": 0}},
    {{"tool": "read_file", "path": "path/to/module.rs", "start_line": 1, "end_line": 180}},
    {{"tool": "save_finding", "finding": {{
      "taxonomy_class": "S1|S2|S3|M1",
      "subtype": "S1-A..D|S2-Mem|S2-Race|S2-Input|S3-Logic|S3-Leak|S3-Error|M1-A..D",
      "location": "清单内相对路径:起始行-结束行",
      "title": "15-45字简体中文标题",
      "description": "40-140字基于实读源码的可观测缺陷/机制与反证核查说明",
      "capability": "仅 M1 填写；缺陷类填空字符串",
      "baseline_exceeded": "仅 M1 填写；缺陷类填空字符串",
      "supporting_spans": ["仓库内任意已读相对路径:起始行-结束行"]
    }}}},
    {{"tool": "remove_finding", "draft_id": "draft-01"}},
    {{"tool": "list_findings"}}
  ]
}}

2) 完成全部清单核查与反证自查后，提交最终报告（会自动汇总草稿箱中的全部保留条目，也可在 extra_findings 补充最后条目）：
{{
  "tool": "submit_report",
  "extra_findings": []
}}

【严谨仓库级审计准则】
- 主发现 `location` 必须位于给定的 Discovery Manifest 清单文件内；但你可以（且应当）通过 `query_relations`、`search_symbol`、`read_file` 追踪整个仓库内的调用方、被调实现、同级 Trait/Ops 实现、资源释放/Drop 路径与配置接线作为支撑或反证；
- 同时覆盖仓库级缺陷（`S1` 重大功能实现缺口/空桩/硬编码/契约背离，`S2` 并发/内存/输入安全漏洞，`S3` 跨层逻辑/状态/泄漏/错误处理缺陷）与超越基线优点（`M1`）；
- 发现候选后请立即用 `save_finding` 存入草稿箱（避免最后一次性输出受长度限制截断），若后续查到调用方守卫或反证可随时 `remove_finding` 撤回；
- 在调用 `submit_report` 前，请确保核查入口契约、同级实现一致性、资源获取/释放对偶以及反证路径。
""".strip()


def run_strong_single_agent(
    *,
    repo_root: Path,
    repo_index: FrozenRepoIndex,
    cartographer: Any,
    manifest_files: list[str],
    family: str,
    track: str,
    domain_note: str,
    base_url: str,
    api_key: str,
    model: str = "deepseek-flash",
    temperature: float = 0.0,
    safety_fuse_usd: float = 0.22,
    max_turns: int = 35,
    max_completion_tokens: int = 2600,
    timeout_s: int = 150,
    static_plugin_hints: list[dict[str, Any]] | None = None,
    egress_dir: Path | None = None,
) -> dict[str, Any]:
    """Run Strong Single-Agent Baseline with natural completion, shared relational index, draft store, and self-check."""
    t0 = time.perf_counter()
    guides = load_guides()
    guides_text = render_guides_for_prompt(
        include_taxonomy=True, include_baseline=True, include_false_positive=True, guides=guides
    )
    budget = DollarBudget(max_usd=safety_fuse_usd, model=model, safety_buffer_usd=0.001)

    manifest_set = set(manifest_files)
    manifest_line_totals = {f: len(repo_index.files.get(f, [])) for f in manifest_files}
    total_manifest_lines = sum(manifest_line_totals.values())
    delivered_manifest_lines: dict[str, set[int]] = {f: set() for f in manifest_files}
    delivered_external_lines: dict[str, set[int]] = {}

    drafts: dict[str, dict[str, Any]] = {}
    draft_seq = 0
    did_self_check_prompt = False

    manifest_summary = "\n".join(f"- {f} ({manifest_line_totals[f]} lines)" for f in manifest_files)
    plugin_note = ""
    if static_plugin_hints:
        plugin_note = "\n\n【共享静态插件线索（待你核实或反驳，切勿盲信）】\n" + "\n".join(
            f"- [{p.get('taxonomy_class')}] {p.get('location')}: {p.get('title')}" for p in static_plugin_hints[:12]
        )

    system_prompt = (
        "你是一位资深操作系统内核代码审计专家，正在对指定子系统清单开展全面的仓库级缺陷（`S1`/`S2`/`S3`）与工程亮点（`M1`）源码审计。\n\n"
        + guides_text
        + "\n\n"
        + _STRONG_SINGLE_AGENT_INSTRUCTIONS.format(max_turns=max_turns)
    )
    initial_user = (
        f"评审对象：{family}（赛道：{track}；领域说明：{domain_note}）\n"
        f"Discovery Manifest（共 {len(manifest_files)} 个文件，{total_manifest_lines} 行）：\n"
        + manifest_summary
        + plugin_note
        + "\n\n请自主规划阅读与关系查询顺序：建议先用 `query_relations` 查看纵向调用链（vertical）、同级实现矩阵（peers）与生命周期对偶（lifecycle），再结合 `read_file` 深入核查全部清单文件与必要的仓内依赖，边审边用 `save_finding` 保存可靠发现，最后核查反证后调用 `submit_report`。"
    )

    messages: list[dict[str, str]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": initial_user},
    ]

    def _normalize_draft(raw_f: dict[str, Any]) -> dict[str, Any] | None:
        loc = str(raw_f.get("location") or "").strip()
        cls = str(raw_f.get("taxonomy_class") or "").strip().upper()
        if cls not in ("S1", "S2", "S3", "M1"):
            return None
        p_span = parse_span(loc)
        if p_span is None or p_span[0] not in manifest_set:
            return None
        return {
            "taxonomy_class": cls,
            "subtype": str(raw_f.get("subtype") or f"{cls}-Logic").strip(),
            "location": loc,
            "title": str(raw_f.get("title") or "").strip(),
            "description": str(raw_f.get("description") or "").strip(),
            "capability": str(raw_f.get("capability") or "").strip(),
            "baseline_exceeded": str(raw_f.get("baseline_exceeded") or "").strip(),
            "supporting_spans": raw_f.get("supporting_spans") if isinstance(raw_f.get("supporting_spans"), list) else [],
            "source_kind": "strong_single_agent",
        }

    submitted_cleanly = False
    truncated_by_safety_fuse = False
    stop_reason = ""
    turn_logs: list[dict[str, Any]] = []
    usages: list[dict[str, Any] | None] = []
    total_prompt_tokens = total_cache_hit_tokens = total_completion_tokens = 0

    if egress_dir:
        egress_dir.mkdir(parents=True, exist_ok=True)
    proxy = RecordingProxy(base_url, api_key, (egress_dir / "egress") if egress_dir else (repo_root.parent / ".tmp_strong_egress"), timeout=timeout_s)

    with proxy:
        for turn in range(1, max_turns + 1):
            if turn == max_turns:
                messages[-1]["content"] += (
                    f"\n\n[TURN {turn}/{max_turns}] 这是最后一轮，请检查草稿箱并调用 `submit_report` 完成提交。"
                )
            req_payload = {
                "model": model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_completion_tokens,
                "stream": False,
                "thinking": {"type": "disabled"},
                "response_format": {"type": "json_object"},
            }
            comp = dispatch_budgeted_chat_completion(
                proxy.base_url,
                req_payload,
                timeout=timeout_s,
                max_transient_retries=2,
                label=f"strong-turn-{turn:02d}",
                dollar_budget=budget,
                budget_tag=f"strong_turn_{turn}",
                usages=usages,
                max_completion_tokens=max_completion_tokens,
            )
            if comp.get("dollar_cap_refused"):
                truncated_by_safety_fuse = True
                stop_reason = f"safety_fuse_reached_turn_{turn}"
                break
            if comp.get("error"):
                err_s = str(comp["error"])
                if comp.get("provider_billing_402"):
                    truncated_by_safety_fuse = True
                    stop_reason = f"billing_402_turn_{turn}"
                    break
                if comp.get("local_request_budget_refused"):
                    truncated_by_safety_fuse = True
                    stop_reason = f"request_budget_turn_{turn}"
                    break
                turn_logs.append({"turn": turn, "error": err_s[:200]})
                stop_reason = f"api_error_turn_{turn}"
                break

            usage = comp.get("usage") or {}
            pt = int(usage.get("prompt_tokens") or 0)
            hit = _extract_cache_hit_tokens(usage)
            ct = int(usage.get("completion_tokens") or 0)
            total_prompt_tokens += pt
            total_cache_hit_tokens += hit
            total_completion_tokens += ct

            content = str(comp.get("content") or "")
            parsed = extract_json_object(content)
            messages.append({"role": "assistant", "content": content})

            if egress_dir:
                with (egress_dir / "turns.jsonl").open("a", encoding="utf-8") as ef:
                    ef.write(json.dumps({
                        "turn": turn,
                        "usage": usage,
                        "drafts_count": len(drafts),
                        "assistant_content": content,
                    }, ensure_ascii=False) + "\n")

            if not isinstance(parsed, dict):
                turn_logs.append({"turn": turn, "parse_error": True})
                messages.append({"role": "user", "content": "输出不是合法 JSON，请输出合法 JSON（tool_calls 或 submit_report）。"})
                continue

            # Check submit_report (and first honor any save_finding / remove_finding in tool_calls!)
            wants_submit = parsed.get("tool") == "submit_report" or "extra_findings" in parsed or (
                isinstance(parsed.get("findings"), list) and "tool_calls" not in parsed
            )
            nested_submit_extras: list[Any] = []
            if isinstance(parsed.get("tool_calls"), list):
                for tc in parsed["tool_calls"]:
                    if isinstance(tc, dict) and tc.get("tool") == "submit_report":
                        wants_submit = True
                        if isinstance(tc.get("extra_findings"), list):
                            nested_submit_extras.extend(tc["extra_findings"])

            if wants_submit:
                if isinstance(parsed.get("tool_calls"), list):
                    for tc in parsed["tool_calls"]:
                        if not isinstance(tc, dict):
                            continue
                        if tc.get("tool") == "save_finding":
                            f_obj = tc.get("finding") if isinstance(tc.get("finding"), dict) else tc
                            nd = _normalize_draft(f_obj)
                            if nd is not None:
                                draft_seq += 1
                                drafts[f"draft-{draft_seq:02d}"] = nd
                        elif tc.get("tool") == "remove_finding":
                            drafts.pop(str(tc.get("draft_id") or ""), None)
                extras = list(parsed.get("extra_findings") or parsed.get("findings") or []) + nested_submit_extras
                if isinstance(extras, list):
                    for ef_item in extras:
                        if isinstance(ef_item, dict):
                            nd = _normalize_draft(ef_item)
                            if nd is not None:
                                draft_seq += 1
                                drafts[f"draft-{draft_seq:02d}"] = nd

                unread_files = [f for f in manifest_files if len(delivered_manifest_lines[f]) == 0]
                # Give 1 neutral coverage & counterevidence self-check reminder before final commit!
                if not did_self_check_prompt and turn <= max_turns - 3:
                    did_self_check_prompt = True
                    unread_msg = f"尚未读取的清单文件（{len(unread_files)} 个）：{unread_files}" if unread_files else "全部清单文件均已触达。"
                    turn_logs.append({"turn": turn, "action": "self_check_gate", "drafts": len(drafts), "unread_files": len(unread_files), "usage": usage})
                    messages.append({
                        "role": "user",
                        "content": (
                            f"[终审自查提醒] 当前草稿箱已保存 {len(drafts)} 条发现。{unread_msg}\n"
                            "请做最后一次核查：(1) 若有未读清单文件或遗漏的入口契约/同级实现/资源释放路径，可继续 `read_file`/`query_relations` 并 `save_finding`；"
                            "(2) 检查现有草稿是否被调用方守卫/同文件其它方法反驳（若是请 `remove_finding`）；"
                            "(3) 若确认全部核查完毕，再次调用 `{\"tool\": \"submit_report\", \"extra_findings\": []}` 即正式结项。"
                        ),
                    })
                    continue

                submitted_cleanly = True
                stop_reason = "submitted_report"
                turn_logs.append({"turn": turn, "action": "submit_report", "n_findings": len(drafts), "usage": usage})
                break

            tcalls = parsed.get("tool_calls") or []
            if not isinstance(tcalls, list) or not tcalls:
                messages.append({"role": "user", "content": "未检测到有效 tool_calls 或 submit_report，请继续调用工具或提交。"})
                turn_logs.append({"turn": turn, "action": "empty_calls", "usage": usage})
                continue

            results = []
            read_query_executed = 0
            for tc in tcalls[:20]:
                if not isinstance(tc, dict):
                    continue
                tname = str(tc.get("tool") or "").strip()
                if tname not in ("save_finding", "remove_finding", "list_findings"):
                    if read_query_executed >= 8:
                        continue
                    read_query_executed += 1
                if tname == "query_relations":
                    q_res = cartographer.query_relations(
                        query=str(tc.get("query") or ""),
                        kind=str(tc.get("kind") or "all"),
                        cursor=max(0, int(tc.get("cursor") or 0)),
                        limit=12,
                    )
                    results.append({"tool": "query_relations", **q_res})
                elif tname == "save_finding":
                    f_obj = tc.get("finding") if isinstance(tc.get("finding"), dict) else tc
                    nd = _normalize_draft(f_obj)
                    if nd is None:
                        results.append({"tool": "save_finding", "status": "rejected_out_of_manifest_or_invalid_class"})
                    else:
                        draft_seq += 1
                        did = f"draft-{draft_seq:02d}"
                        drafts[did] = nd
                        results.append({"tool": "save_finding", "status": "saved", "draft_id": did, "total_saved": len(drafts)})
                elif tname == "remove_finding":
                    did = str(tc.get("draft_id") or "")
                    removed = drafts.pop(did, None) is not None
                    results.append({"tool": "remove_finding", "draft_id": did, "removed": removed, "total_saved": len(drafts)})
                elif tname == "list_findings":
                    results.append({
                        "tool": "list_findings",
                        "total_saved": len(drafts),
                        "drafts": [{"draft_id": k, "class": v["taxonomy_class"], "location": v["location"], "title": v["title"]} for k, v in drafts.items()],
                    })
                else:
                    results.append(
                        _execute_local_tool(tc, repo_index, manifest_set, delivered_manifest_lines, delivered_external_lines)
                    )

            turn_logs.append({
                "turn": turn,
                "action": "tool_calls",
                "tools": [r.get("tool") for r in results],
                "drafts_saved": len(drafts),
                "usage": usage,
            })
            delivered_m_cnt = sum(len(s) for s in delivered_manifest_lines.values())
            unread_cnt = sum(1 for f in manifest_files if len(delivered_manifest_lines[f]) == 0)
            messages.append({
                "role": "user",
                "content": (
                    f"工具返回（第 {turn}/{max_turns} 轮 | 清单已读行 {delivered_m_cnt}/{total_manifest_lines}，未触达清单文件 {unread_cnt}/{len(manifest_files)} | 草稿箱已存 {len(drafts)} 条）：\n"
                    + json.dumps(results, ensure_ascii=False)
                ),
            })

    if not stop_reason:
        stop_reason = "max_turns_reached"

    final_findings = list(drafts.values())
    delivered_m_total = sum(len(s) for s in delivered_manifest_lines.values())
    delivered_ext_total = sum(len(s) for s in delivered_external_lines.values())
    return {
        "arm": "strong_single_agent_with_index",
        "family": family,
        "model": model,
        "temperature": temperature,
        "submitted_cleanly": submitted_cleanly,
        "truncated_by_safety_fuse": truncated_by_safety_fuse,
        "stop_reason": stop_reason,
        "findings": final_findings,
        "turns_executed": len(turn_logs),
        "turn_logs": turn_logs,
        "coverage": {
            "manifest_lines_total": total_manifest_lines,
            "manifest_lines_delivered": delivered_m_total,
            "manifest_line_coverage": round(delivered_m_total / max(1, total_manifest_lines), 4),
            "manifest_files_touched": sum(1 for f in manifest_files if len(delivered_manifest_lines[f]) > 0),
            "manifest_files_total": len(manifest_files),
            "per_manifest_file_delivered": {f: len(delivered_manifest_lines[f]) for f in manifest_files},
            "per_manifest_file_total": manifest_line_totals,
            "external_verification_files_read": sorted(delivered_external_lines.keys()),
            "external_verification_lines_delivered": delivered_ext_total,
        },
        "egress": compute_usage_cost(usages),
        "egress_reconciliation": reconcile_egress_ledger(egress_dir, len(usages), None) if egress_dir else None,
        "tokens": {
            "prompt_tokens": total_prompt_tokens,
            "prompt_cache_hit_tokens": total_cache_hit_tokens,
            "completion_tokens": total_completion_tokens,
            "cache_hit_rate": round(total_cache_hit_tokens / max(1, total_prompt_tokens), 4),
        },
        "budget": budget.to_dict(),
        "wall_seconds": round(time.perf_counter() - t0, 2),
    }
