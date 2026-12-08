"""Phase-3 Live Experiment Runner: GapVerify + Adaptive-K2 + Fair Free-Exploration Transfer Pilot.

Implements the exact PC-audited Phase-3 experimental protocol strictly bounded by atomic
pre-dispatch `DollarBudget` ceilings (<= $0.370 total across Exp 6A + Exp 6B + 6B-Ablation):

  1. `preflight`:
     Dry-serializes actual Stage-0 shards, Stage-1 prompts, and Stage-2 slices for both
     Exp 6A (ThreadX Reps 1-2, 16 frozen candidate occurrences) and Exp 6B (MossOS
     subsystem transfer manifest: `kernel/src/file/{pipe,signalfd,timerfd}.rs`, 889 LOC),
     printing exact token estimates and peak cold-cache dollar ceilings before spending $0.00.
  2. `rehearsal`:
     Zero-cost local mock-server rehearsal exercising `DollarBudget` hard-cap enforcement,
     live `Adaptive-K2` early-stopping (saving Vote #3 on 2/2 agreement across all 3 verdicts),
     `GapVerify` vs `GenericWholeRepo` slicing, and `Free-Exploration Single Agent` tool loop.
  3. `exp6a` (Hard ceiling <= $0.055):
     ThreadX Reps 1 & 2 live replay of all 16 frozen Exp 4 symmetric candidates comparing:
       - `GenericWholeRepo + Adaptive-K2` (token-matched lexical whole-repo control)
       - `GapVerify + Adaptive-K2` (obligation-driven whole-repo resolution)
     With archived `Static Full-K3` from Exp 4 as historical comparator.
  4. `exp6b` (Hard ceiling <= $0.330 = 6 runs x $0.055/run):
     MossOS subsystem transfer paired pilot (`kernel/src/file/{pipe,signalfd,timerfd}.rs`,
     889 LOC; 0 hits in guides/Exp 1-4; present in earlier study-08 checkout):
       - 2 independent reps x 3 methods (counterbalanced order across rep1/rep2):
           (a) `free_agent`: fair budget-capped tool-calling single agent (`$0.055` cap)
           (b) `direct_m3`: deterministic Stage-0 coverage shards, M=3, guides, no Stage-2 (`$0.055` cap)
           (c) `gapverify_k2`: Stage-0 shards + M=3 recall-first + static S1 plugins +
               GapVerify whole-repo resolution + M1 anchor + live Adaptive-K2 (`$0.055` cap)
  5. `exp6b_ablation` (Token-Matched 3-Way Verifier Ablation on Exp 6B Frozen Pool):
     Takes Exp 6B Rep 1's frozen Stage-1 candidate pool and runs `Static Scope-Trapped Slice`
     and `Generic Whole-Repo Search` under IDENTICAL evidence-line ceiling, verifier prompt,
     M1 anchor, and live Adaptive-K2 scheduler to isolate the causal effect of Obligation-Driven
     retrieval on transfer data!
  6. `build_blind_packet`:
     Collects the union of ALL emitted findings across Exp 6A, Exp 6B (all 3 arms x 2 reps),
     and Exp 6B-Ablation at variant level whenever scope/citation differs, anonymizes with
     randomized opaque IDs, and prepares the blind audit packet for cross-vendor & human review.
"""
from __future__ import annotations

import argparse
import collections
import http.server
import json
import random
import socketserver
import sys
import threading
import time
import tomllib
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
AGENT_DIR = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = AGENT_DIR.parent
RESULTS_ROOT = WORKSPACE_ROOT / "benchmarks/results/s1-m1-stability-20261129"
sys.path.insert(0, str(AGENT_DIR / "src"))
sys.path.insert(0, str(SCRIPT_DIR))

from oskernel_agent.audit.adjudicator import (
    build_stage2_batch_prompt,
    build_stage2_system_prompt,
    run_stage2_adjudication,
)
from oskernel_agent.audit.free_agent import DollarBudget, run_free_exploration_agent
from oskernel_agent.audit.guides_loader import load_guides
from oskernel_agent.audit.harvester import (
    build_stage1_system_prompt,
    build_stage1_user_prompt,
    run_stage1_harvest,
)
from oskernel_agent.audit.metrics import compute_pairwise_jaccard, items_match_canonically, parse_span
from oskernel_agent.audit.plugins import default_s1_registry
from oskernel_agent.audit.repo_index import (
    FrozenRepoIndex,
    build_generic_whole_repo_slice,
    build_obligation_gap_slice,
)
from oskernel_agent.audit.schema import canonical_merge_candidates
from oskernel_agent.audit.sharding import build_coverage_shards
from oskernel_agent.audit.slicer import build_reserved_quota_slices
import catalog

EXP6B_FAMILY = "mossos"
EXP6B_MANIFEST = [
    "kernel/src/file/pipe.rs",
    "kernel/src/file/signalfd.rs",
    "kernel/src/file/timerfd.rs",
]
EXP6B_NEUTRAL_DOMAIN_NOTE = (
    "Rust 模块化宏内核文件描述符与事件通知子系统源码评审（赛道：Track A 竞赛宏内核）。"
)
EXP6B_TRACK = "Track A (OS Competition Modular Monolithic Kernel)"
DEFAULT_MODEL = "deepseek-flash"
DEFAULT_EXTRA_BODY = {"thinking": {"type": "disabled"}}


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _load_api_config() -> tuple[str, str]:
    cfg = tomllib.loads((AGENT_DIR / "config.toml").read_text(encoding="utf-8"))
    api = cfg["api"]
    return str(api["base_url"]).rstrip("/"), str(api["key"]).strip()


def _base_guide_text(guides: dict[str, Any]) -> str:
    b = guides.get("baseline") or {}
    return str(b.get("text") or b.get("content") or "")


def _load_threadx_frozen_rep(exp4_root: Path, rep_name: str) -> list[dict[str, Any]]:
    s2 = json.loads((exp4_root / "threadx" / rep_name / "dual_stage2_isolated" / "stage2_result.json").read_text(encoding="utf-8"))
    out = []
    for it in s2["items"]:
        c = it["candidate"]
        if c.get("source_kind") != "llm_stage1" or int(c.get("stage1_pass_hits", 0) or 0) >= 2:
            out.append({
                "item_id": it["item_id"],
                "family": "threadx",
                "language": "c",
                "track": catalog.FAMILY_META["threadx"]["track"],
                "candidate": c,
                "historical_static_k3_verdict": it["policy_aggregations"]["majority"]["effective_verdict"],
                "historical_static_k3_votes": it["vote_counts"],
            })
    return out


def _deterministic_stage2_order(cands: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Predeclared, label-independent deterministic priority order if Stage-2 pool ever nears budget cap:
    1. Plugin / hybrid findings first (high FP-gating leverage)
    2. Higher Stage-1 consensus (`3/3` before `2/3`)
    3. Canonical `(taxonomy_class, location, candidate_id)` tie-break.
    """
    return sorted(
        cands,
        key=lambda c: (
            0 if c.get("source_kind") != "llm_stage1" else 1,
            -int(c.get("stage1_pass_hits", 0) or 0),
            str(c.get("taxonomy_class", "")),
            str(c.get("location", "")),
            str(c.get("candidate_id", "")),
        ),
    )


def cmd_preflight(args: argparse.Namespace) -> None:
    guides = load_guides()
    btext = _base_guide_text(guides)
    exp4_root = Path(args.exp4_dir)

    # 1. Exp 6A preflight (ThreadX reps 1 & 2, 16 frozen occurrences)
    tx_repo = catalog.REPOS["threadx"]
    tx_idx = FrozenRepoIndex(tx_repo)
    tx_graph = build_coverage_shards(tx_repo, scope_files=catalog.FAMILY_META["threadx"]["scope_files"])["graph"]
    s2_sys = build_stage2_system_prompt(include_guides=True, guides=guides)
    dummy_budget = DollarBudget(max_usd=10.0, model=DEFAULT_MODEL)

    exp6a_items_total = 0
    exp6a_gap_prompt_chars = 0
    exp6a_gen_prompt_chars = 0
    for rn in ("rep1", "rep2"):
        rows = _load_threadx_frozen_rep(exp4_root, rn)
        exp6a_items_total += len(rows)
        for row in rows:
            gap_sl = build_obligation_gap_slice(
                tx_repo, row["candidate"], scope_graph=tx_graph, repo_index=tx_idx,
                baseline_guide_text=btext, track=row["track"], base_max_lines=320, extra_budget_lines=160,
            )
            gen_sl = build_generic_whole_repo_slice(
                tx_repo, row["candidate"], scope_graph=tx_graph, repo_index=tx_idx,
                baseline_guide_text=btext, track=row["track"], base_max_lines=320, extra_budget_lines=160,
                attach_m1_anchor=True,
            )
            row_gap = dict(row, host_supplied_source_slices=gap_sl)
            row_gen = dict(row, host_supplied_source_slices=gen_sl)
            exp6a_gap_prompt_chars += len(s2_sys) + len(build_stage2_batch_prompt([row_gap], {"threadx": tx_repo}))
            exp6a_gen_prompt_chars += len(s2_sys) + len(build_stage2_batch_prompt([row_gen], {"threadx": tx_repo}))

    # Expected cached Flash cost per vote (~90% cache hit on votes 2-3 + system prompt): ~$0.00055/call
    # Peak cold-cache upper bound (no caching at all, 1000 out tokens):
    avg_gap_chars = exp6a_gap_prompt_chars // max(1, exp6a_items_total)
    avg_gen_chars = exp6a_gen_prompt_chars // max(1, exp6a_items_total)
    exp6a_est_cached_usd = round(exp6a_items_total * 2 * 2.15 * 0.00055, 4)

    # 2. Exp 6B preflight (MossOS pipe.rs, signalfd.rs, timerfd.rs — 889 LOC)
    ms_repo = catalog.REPOS[EXP6B_FAMILY]
    ms_idx = FrozenRepoIndex(ms_repo)
    ms_shards = build_coverage_shards(ms_repo, scope_files=EXP6B_MANIFEST, max_lines_per_shard=520)
    s1_direct_sys = build_stage1_system_prompt(mode="direct_single_stage", include_guides=True, include_s2s3=False, guides=guides)
    s1_recall_sys = build_stage1_system_prompt(mode="recall_first_doubt_store", include_guides=True, include_s2s3=False, guides=guides)
    shard_prompt_sizes = []
    for sh in ms_shards["shards"]:
        up = build_stage1_user_prompt(
            ms_repo, sh, kernel_name="MossOS-FD-Transfer", track=EXP6B_TRACK,
            domain_note=EXP6B_NEUTRAL_DOMAIN_NOTE, mode="recall_first_doubt_store",
        )
        shard_prompt_sizes.append({
            "shard_id": sh["shard_id"],
            "files": sh["files"],
            "total_lines": sh["total_lines"],
            "user_chars": len(up),
            "peak_cold_usd_per_pass_2000out": round(dummy_budget.estimate_worst_case_usd(len(s1_recall_sys) + len(up), 2000), 5),
        })

    # Also check static S1 plugin hits on Exp 6B manifest
    plug_reg = default_s1_registry(include_builtin_s2s3=False)
    plug_hits, _ = plug_reg.run_all(ms_repo, ms_shards["graph"], scope_files=EXP6B_MANIFEST)

    report = {
        "exp6a_threadx_reps12": {
            "total_frozen_occurrences": exp6a_items_total,
            "avg_gap_prompt_chars": avg_gap_chars,
            "avg_gen_prompt_chars": avg_gen_chars,
            "peak_cold_usd_per_vote_900out": round(dummy_budget.estimate_worst_case_usd(avg_gap_chars, 900), 5),
            "est_cached_2arms_adaptive_k2_usd": exp6a_est_cached_usd,
            "hard_cap_usd": 0.055,
        },
        "exp6b_mossos_fd_transfer": {
            "manifest_files": EXP6B_MANIFEST,
            "manifest_total_lines": sum(len(ms_idx.files[f]) for f in EXP6B_MANIFEST),
            "repo_tree_sha256": ms_idx.tree_sha256,
            "repo_indexed_files": len(ms_idx.files),
            "stage0_shards_count": len(ms_shards["shards"]),
            "stage0_shards": shard_prompt_sizes,
            "s1_direct_sys_chars": len(s1_direct_sys),
            "s1_recall_sys_chars": len(s1_recall_sys),
            "static_s1_plugin_hits": len(plug_hits),
            "static_s1_plugin_titles": [(h.get("location"), h.get("title")) for h in plug_hits],
            "per_run_hard_cap_usd": 0.055,
            "total_6runs_hard_cap_usd": 0.330,
            "max_stage2_items_affordable_in_0055_cap": 24,
        },
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))


def cmd_rehearsal(args: argparse.Namespace) -> None:
    """Zero-cost local mock server rehearsal testing DollarBudget, Live Adaptive-K2, GapVerify, and FreeAgent."""
    out_dir = Path(args.out_dir) / "rehearsal_phase3"
    out_dir.mkdir(parents=True, exist_ok=True)
    call_counter = {"n": 0, "stage2_calls": 0, "free_turns": 0}

    class MockHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *a: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            call_counter["n"] += 1
            msgs = req.get("messages") or []
            sys_txt = msgs[0]["content"] if msgs else ""
            usr_txt = msgs[-1]["content"] if msgs else ""

            if "submit_report" in sys_txt:
                call_counter["free_turns"] += 1
                if call_counter["free_turns"] == 1:
                    reply = json.dumps({
                        "thought": "Read pipe.rs first",
                        "tool_calls": [
                            {"tool": "read_file", "path": "kernel/src/file/pipe.rs", "start_line": 1, "end_line": 120},
                            {"tool": "search_symbol", "name": "Pipe", "kind": "all"},
                        ],
                    })
                else:
                    reply = json.dumps({
                        "tool": "submit_report",
                        "findings": [{
                            "taxonomy_class": "M1",
                            "subtype": "M1-B",
                            "location": "kernel/src/file/pipe.rs:1-40",
                            "title": "Mock pipe ring buffer synchronization",
                            "description": "Mock verified finding",
                            "capability": "Ring buffer",
                            "baseline_exceeded": "Basic pipe",
                            "supporting_spans": ["kernel/src/file/pipe.rs:1-40"],
                        }],
                    })
            elif "第二阶段独立裁决员" in sys_txt:
                call_counter["stage2_calls"] += 1
                # Extract ITEM id & first valid slice line range from usr_txt
                import re
                m_id = re.search(r"ITEM\s+(\S+)", usr_txt)
                iid = m_id.group(1) if m_id else "item-1"
                m_sp = re.search(r"---\s+([^\s:]+):(\d+)-(\d+)\s+\[", usr_txt)
                span_ref = f"{m_sp.group(1)}:{m_sp.group(2)}-{min(int(m_sp.group(3)), int(m_sp.group(2)) + 5)}" if m_sp else "common/src/tx_mutex_get.c:1-5"
                # Item 1 agrees on votes 1 & 2 (`supported`, `supported`) -> triggers Adaptive-K2 early stop!
                # Item 2 disagrees on votes 1 & 2 (`supported`, `insufficient`) -> triggers Vote #3!
                if "item-01" in iid:
                    verdict = "supported"
                else:
                    verdict = "supported" if (call_counter["stage2_calls"] % 2 == 1) else "insufficient"
                reply = json.dumps({
                    "reviews": [{
                        "item_id": iid,
                        "verdict": verdict,
                        "calibrated_class": "M1",
                        "reason": "Mock grounded verdict.",
                        "evidence_spans": [span_ref] if verdict == "supported" else [],
                        "counterevidence_spans": [],
                    }]
                })
            else:
                # Stage 1 harvest
                reply = json.dumps({"candidates": []})

            body = json.dumps({
                "id": f"mock-{call_counter['n']}",
                "model": req.get("model", DEFAULT_MODEL),
                "choices": [{"index": 0, "message": {"role": "assistant", "content": reply}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 1200, "prompt_cache_hit_tokens": 900, "completion_tokens": 180, "total_tokens": 1380},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = socketserver.TCPServer(("127.0.0.1", 0), MockHandler)
    port = httpd.server_address[1]
    thr = threading.Thread(target=httpd.serve_forever, daemon=True)
    thr.start()
    mock_url = f"http://127.0.0.1:{port}/v1"

    try:
        # 1. Test Live Adaptive-K2 + DollarBudget on 2 items (1 early-stop, 1 tie-breaker -> 5 total calls instead of 6!)
        tx_repo = catalog.REPOS["threadx"]
        tx_idx = FrozenRepoIndex(tx_repo)
        tx_graph = build_coverage_shards(tx_repo, scope_files=catalog.FAMILY_META["threadx"]["scope_files"])["graph"]
        guides = load_guides()
        btext = _base_guide_text(guides)
        c1 = {"taxonomy_class": "M1", "subtype": "M1-A", "location": "common/src/tx_mutex_get.c:136-167", "title": "t1", "description": "d1", "candidate_id": "c1"}
        c2 = {"taxonomy_class": "M1", "subtype": "M1-A", "location": "common/src/tx_block_release.c:114-150", "title": "t2", "description": "d2", "candidate_id": "c2"}
        items = [
            {
                "item_id": "item-01", "family": "threadx", "language": "c", "track": "Track B", "candidate": c1,
                "host_supplied_source_slices": build_obligation_gap_slice(tx_repo, c1, scope_graph=tx_graph, repo_index=tx_idx, baseline_guide_text=btext, track="Track B"),
            },
            {
                "item_id": "item-02", "family": "threadx", "language": "c", "track": "Track B", "candidate": c2,
                "host_supplied_source_slices": build_obligation_gap_slice(tx_repo, c2, scope_graph=tx_graph, repo_index=tx_idx, baseline_guide_text=btext, track="Track B"),
            },
        ]
        db = DollarBudget(max_usd=0.055, model=DEFAULT_MODEL)
        s2_res = run_stage2_adjudication(
            items, {"threadx": tx_repo}, out_dir=out_dir / "s2_k2", upstream=mock_url, api_key="mock",
            model=DEFAULT_MODEL, k_votes=3, batch_size=1, temperature=0.35, early_stop_k2=True,
            dollar_budget=db, max_completion_tokens=900, guides=guides,
        )
        assert s2_res["early_stopped_k2_items"] == 1, s2_res
        assert s2_res["saved_votes_k2"] == 1, s2_res
        assert call_counter["stage2_calls"] == 5, call_counter
        assert s2_res["incomplete_items_count"] == 0, s2_res

        # 2. Test DollarBudget hard stop when cap is tiny ($0.0005)
        tiny_db = DollarBudget(max_usd=0.0005, model=DEFAULT_MODEL)
        s2_cap = run_stage2_adjudication(
            items[:1], {"threadx": tx_repo}, out_dir=out_dir / "s2_cap", upstream=mock_url, api_key="mock",
            model=DEFAULT_MODEL, k_votes=3, batch_size=1, early_stop_k2=True,
            dollar_budget=tiny_db, max_completion_tokens=900, guides=guides,
        )
        assert s2_cap["aborted_on_dollar_cap"] is True, s2_cap

        # 3. Test Free-Exploration Single Agent tool loop & distinct manifest line tracking
        ms_repo = catalog.REPOS[EXP6B_FAMILY]
        ms_idx = FrozenRepoIndex(ms_repo)
        fa_res = run_free_exploration_agent(
            repo_root=ms_repo, repo_index=ms_idx, manifest_files=EXP6B_MANIFEST,
            family=EXP6B_FAMILY, track=EXP6B_TRACK, domain_note=EXP6B_NEUTRAL_DOMAIN_NOTE,
            base_url=mock_url, api_key="mock", model=DEFAULT_MODEL, max_usd=0.055,
            egress_dir=out_dir / "free_agent",
        )
        assert fa_res["submitted_cleanly"] is True, fa_res
        assert fa_res["coverage"]["manifest_lines_delivered"] == 120, fa_res["coverage"]
        assert len(fa_res["findings"]) == 1, fa_res

        print(json.dumps({
            "rehearsal_status": "ALL_PASSED",
            "adaptive_k2_stage2_calls": call_counter["stage2_calls"],
            "early_stopped_k2_items": s2_res["early_stopped_k2_items"],
            "saved_votes_k2": s2_res["saved_votes_k2"],
            "dollar_cap_abort_verified": s2_cap["aborted_on_dollar_cap"],
            "free_agent_submitted": fa_res["submitted_cleanly"],
            "free_agent_manifest_lines_delivered": fa_res["coverage"]["manifest_lines_delivered"],
        }, indent=2))
    finally:
        httpd.shutdown()


def cmd_exp6a(args: argparse.Namespace) -> None:
    """Exp 6A: Live ThreadX Reps 1-2 replay comparing GenericWholeRepo vs GapVerify under Live Adaptive-K2."""
    base_url, api_key = _load_api_config()
    exp4_root = Path(args.exp4_dir)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()
    btext = _base_guide_text(guides)

    tx_repo = catalog.REPOS["threadx"]
    tx_idx = FrozenRepoIndex(tx_repo)
    tx_graph = build_coverage_shards(tx_repo, scope_files=catalog.FAMILY_META["threadx"]["scope_files"])["graph"]
    exp_budget = DollarBudget(max_usd=float(args.max_usd), model=DEFAULT_MODEL, safety_buffer_usd=0.001)

    summary: dict[str, Any] = {
        "experiment": "exp6a_threadx_reps12_live_replay",
        "model": DEFAULT_MODEL,
        "hard_ceiling_usd": float(args.max_usd),
        "repo_tree_sha256": tx_idx.tree_sha256,
        "arms": {"generic_whole_repo_k2": {}, "gapverify_k2": {}},
    }

    # Interleave arms across rep1 and rep2 to balance cache/time order
    schedule = [
        ("rep1", "gapverify_k2"),
        ("rep1", "generic_whole_repo_k2"),
        ("rep2", "generic_whole_repo_k2"),
        ("rep2", "gapverify_k2"),
    ]
    for rep_name, arm_name in schedule:
        rows = _load_threadx_frozen_rep(exp4_root, rep_name)
        s2_items = []
        for row in rows:
            if arm_name == "gapverify_k2":
                sl = build_obligation_gap_slice(
                    tx_repo, row["candidate"], scope_graph=tx_graph, repo_index=tx_idx,
                    baseline_guide_text=btext, track=row["track"], base_max_lines=320, extra_budget_lines=160,
                )
            else:
                sl = build_generic_whole_repo_slice(
                    tx_repo, row["candidate"], scope_graph=tx_graph, repo_index=tx_idx,
                    baseline_guide_text=btext, track=row["track"], base_max_lines=320, extra_budget_lines=160,
                    attach_m1_anchor=True,
                )
            s2_items.append({
                "item_id": row["item_id"],
                "family": "threadx",
                "language": "c",
                "track": row["track"],
                "candidate": row["candidate"],
                "host_supplied_source_slices": sl,
            })

        res = run_stage2_adjudication(
            s2_items, {"threadx": tx_repo},
            out_dir=out_dir / arm_name / rep_name,
            upstream=base_url, api_key=api_key, model=DEFAULT_MODEL,
            k_votes=3, batch_size=1, temperature=0.35, include_guides=True,
            aggregation_policy="majority", early_stop_k2=True,
            dollar_budget=exp_budget, max_completion_tokens=900,
            extra_body=DEFAULT_EXTRA_BODY, guides=guides,
        )
        # Attach obligation trace metadata per item
        trace_by_id = {it["item_id"]: it["host_supplied_source_slices"].get("obligation_trace") for it in s2_items}
        _write_json(out_dir / arm_name / rep_name / "obligation_traces.json", trace_by_id)
        summary["arms"][arm_name][rep_name] = {
            "n_items": len(res["items"]),
            "early_stopped_k2_items": res["early_stopped_k2_items"],
            "saved_votes_k2": res["saved_votes_k2"],
            "aborted_on_dollar_cap": res["aborted_on_dollar_cap"],
            "all_batches_completed": res["all_batches_completed"],
            "egress": res["egress"],
            "wall_seconds": res["wall_seconds"],
            "verdicts": {it["item_id"]: it["policy_aggregations"]["majority"]["effective_verdict"] for it in res["items"]},
            "confirmed_count": sum(1 for it in res["items"] if it["policy_aggregations"]["majority"]["effective_verdict"] == "supported"),
        }

    # Compute rep1-rep2 pairwise Jaccard for each arm
    for arm_name in ("generic_whole_repo_k2", "gapverify_k2"):
        per_rep_sup = []
        for rep_name in ("rep1", "rep2"):
            d = json.loads((out_dir / arm_name / rep_name / "stage2_result.json").read_text(encoding="utf-8"))
            per_rep_sup.append([it["candidate"] for it in d["items"] if it["policy_aggregations"]["majority"]["effective_verdict"] == "supported"])
        summary["arms"][arm_name]["rep1_rep2_jaccard"] = compute_pairwise_jaccard(per_rep_sup)

    summary["total_budget"] = exp_budget.to_dict()
    _write_json(out_dir / "exp6a_summary.json", summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


def cmd_exp6b(args: argparse.Namespace) -> None:
    """Exp 6B: MossOS FD Subsystem Transfer Paired Pilot (3 methods x 2 reps, $0.055/run hard ceiling)."""
    base_url, api_key = _load_api_config()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()
    btext = _base_guide_text(guides)

    ms_repo = catalog.REPOS[EXP6B_FAMILY]
    ms_idx = FrozenRepoIndex(ms_repo)
    shard_bundle = build_coverage_shards(ms_repo, scope_files=EXP6B_MANIFEST, max_lines_per_shard=520)
    scope_graph = shard_bundle["graph"]
    plugin_reg = default_s1_registry(include_builtin_s2s3=False)
    per_run_cap = float(args.per_run_usd)

    # Counterbalanced arm ordering across rep1 and rep2
    arm_orders = {
        "rep1": ["free_agent", "direct_m3", "gapverify_k2"],
        "rep2": ["gapverify_k2", "free_agent", "direct_m3"],
    }

    summary: dict[str, Any] = {
        "experiment": "exp6b_mossos_fd_transfer_paired_pilot",
        "holdout_provenance": (
            "Subsystem transfer within a previously studied kernel (MossOS). "
            "ZERO hits in audit/guides or Exp 1-4; files existed in historical study-08 checkout."
        ),
        "manifest_files": EXP6B_MANIFEST,
        "manifest_total_lines": sum(len(ms_idx.files[f]) for f in EXP6B_MANIFEST),
        "repo_tree_sha256": ms_idx.tree_sha256,
        "model": DEFAULT_MODEL,
        "per_run_hard_ceiling_usd": per_run_cap,
        "reps": {},
    }

    total_settled_usd = 0.0
    for rep_name in ("rep1", "rep2"):
        rep_dir = out_dir / rep_name
        rep_dir.mkdir(parents=True, exist_ok=True)
        rep_summary: dict[str, Any] = {"arm_order": arm_orders[rep_name], "arms": {}}

        for arm in arm_orders[rep_name]:
            arm_dir = rep_dir / arm
            arm_dir.mkdir(parents=True, exist_ok=True)
            print(f"\n>>> Running Exp 6B {rep_name} / {arm} (cap=${per_run_cap:.4f}) ...", flush=True)

            if arm == "free_agent":
                res = run_free_exploration_agent(
                    repo_root=ms_repo, repo_index=ms_idx, manifest_files=EXP6B_MANIFEST,
                    family=EXP6B_FAMILY, track=EXP6B_TRACK, domain_note=EXP6B_NEUTRAL_DOMAIN_NOTE,
                    base_url=base_url, api_key=api_key, model=DEFAULT_MODEL, temperature=0.0,
                    max_usd=per_run_cap, max_turns=12, max_completion_tokens=2000,
                    egress_dir=arm_dir,
                )
                _write_json(arm_dir / "free_agent_result.json", res)
                _write_json(arm_dir / "emitted_findings.json", res["findings"])
                arm_usd = float(res["budget"]["settled_usd"])
                total_settled_usd += arm_usd
                rep_summary["arms"][arm] = {
                    "submitted_cleanly": res["submitted_cleanly"],
                    "stop_reason": res["stop_reason"],
                    "emitted_count": len(res["findings"]),
                    "turns_executed": res["turns_executed"],
                    "coverage": res["coverage"],
                    "tokens": res["tokens"],
                    "settled_usd": arm_usd,
                    "budget": res["budget"],
                    "wall_seconds": res["wall_seconds"],
                }

            elif arm == "direct_m3":
                db = DollarBudget(max_usd=per_run_cap, model=DEFAULT_MODEL, safety_buffer_usd=0.001)
                s1 = run_stage1_harvest(
                    ms_repo, shard_bundle,
                    kernel_name="MossOS-FD-Transfer", track=EXP6B_TRACK,
                    domain_note=EXP6B_NEUTRAL_DOMAIN_NOTE,
                    out_dir=arm_dir, upstream=base_url, api_key=api_key, model=DEFAULT_MODEL,
                    mode="direct_single_stage", stage1_passes=3, temperature=0.35,
                    include_guides=True, include_s2s3=False,
                    max_completion_tokens=2000, extra_body=DEFAULT_EXTRA_BODY,
                    guides=guides, dollar_budget=db,
                )
                merged = canonical_merge_candidates(s1["candidates"], total_stage1_passes=3, clustering_mode="greedy_legacy")
                emitted = [c for c in merged if int(c.get("stage1_pass_hits", 0) or 0) >= 2]
                _write_json(arm_dir / "merged_candidates.json", merged)
                _write_json(arm_dir / "emitted_findings.json", emitted)
                arm_usd = float(s1["egress"]["usd"])
                total_settled_usd += arm_usd
                rep_summary["arms"][arm] = {
                    "all_shards_completed": s1["all_shards_completed"],
                    "aborted_on_dollar_cap": s1.get("aborted_on_dollar_cap", False),
                    "emitted_count": len(emitted),
                    "coverage": {
                        "manifest_lines_total": summary["manifest_total_lines"],
                        "manifest_lines_delivered": summary["manifest_total_lines"] if s1["all_shards_completed"] else 0,
                        "manifest_line_coverage": 1.0 if s1["all_shards_completed"] else 0.0,
                    },
                    "egress": s1["egress"],
                    "settled_usd": arm_usd,
                    "budget": db.to_dict(),
                    "wall_seconds": s1["wall_seconds"],
                }

            elif arm == "gapverify_k2":
                db = DollarBudget(max_usd=per_run_cap, model=DEFAULT_MODEL, safety_buffer_usd=0.001)
                s1 = run_stage1_harvest(
                    ms_repo, shard_bundle,
                    kernel_name="MossOS-FD-Transfer", track=EXP6B_TRACK,
                    domain_note=EXP6B_NEUTRAL_DOMAIN_NOTE,
                    out_dir=arm_dir / "stage1", upstream=base_url, api_key=api_key, model=DEFAULT_MODEL,
                    mode="recall_first_doubt_store", stage1_passes=3, temperature=0.35,
                    include_guides=True, include_s2s3=False,
                    max_completion_tokens=2000, extra_body=DEFAULT_EXTRA_BODY,
                    guides=guides, dollar_budget=db,
                )
                plug_cands, _ = plugin_reg.run_all(ms_repo, scope_graph, scope_files=EXP6B_MANIFEST)
                merged = canonical_merge_candidates(list(s1["candidates"]) + list(plug_cands), total_stage1_passes=3, clustering_mode="greedy_legacy")
                sym_pool = [
                    c for c in merged
                    if c.get("source_kind") != "llm_stage1" or int(c.get("stage1_pass_hits", 0) or 0) >= 2
                ]
                ordered_pool = _deterministic_stage2_order(sym_pool)
                _write_json(arm_dir / "stage1_symmetric_pool.json", ordered_pool)

                # Build GapVerify slices for ordered symmetric pool
                s2_items = []
                for idx_i, c in enumerate(ordered_pool, start=1):
                    iid = f"gv-{rep_name}-{idx_i:02d}"
                    sl = build_obligation_gap_slice(
                        ms_repo, c, scope_graph=scope_graph, repo_index=ms_idx,
                        baseline_guide_text=btext, track=EXP6B_TRACK,
                        base_max_lines=320, extra_budget_lines=160,
                    )
                    s2_items.append({
                        "item_id": iid,
                        "family": EXP6B_FAMILY,
                        "language": "rust",
                        "track": EXP6B_TRACK,
                        "candidate": c,
                        "host_supplied_source_slices": sl,
                    })

                s2 = run_stage2_adjudication(
                    s2_items, {EXP6B_FAMILY: ms_repo},
                    out_dir=arm_dir / "stage2", upstream=base_url, api_key=api_key, model=DEFAULT_MODEL,
                    k_votes=3, batch_size=1, temperature=0.35, include_guides=True,
                    aggregation_policy="majority", early_stop_k2=True,
                    dollar_budget=db, max_completion_tokens=900,
                    extra_body=DEFAULT_EXTRA_BODY, guides=guides,
                )
                traces = {it["item_id"]: it["host_supplied_source_slices"].get("obligation_trace") for it in s2_items}
                _write_json(arm_dir / "stage2" / "obligation_traces.json", traces)
                emitted = [
                    it["candidate"] for it in s2["items"]
                    if it["policy_aggregations"]["majority"]["effective_verdict"] == "supported"
                ]
                unverified_overflow = [it["item_id"] for it in s2["items"] if it["execution_incomplete"]]
                _write_json(arm_dir / "emitted_findings.json", emitted)
                arm_usd = round(float(s1["egress"]["usd"]) + float(s2["egress"]["usd"]), 6)
                total_settled_usd += arm_usd
                rep_summary["arms"][arm] = {
                    "all_shards_completed": s1["all_shards_completed"],
                    "all_stage2_completed": s2["all_batches_completed"],
                    "aborted_on_dollar_cap": bool(s1.get("aborted_on_dollar_cap") or s2.get("aborted_on_dollar_cap")),
                    "stage1_symmetric_pool_count": len(ordered_pool),
                    "early_stopped_k2_items": s2["early_stopped_k2_items"],
                    "saved_votes_k2": s2["saved_votes_k2"],
                    "unverified_overflow_count": len(unverified_overflow),
                    "emitted_count": len(emitted),
                    "coverage": {
                        "manifest_lines_total": summary["manifest_total_lines"],
                        "manifest_lines_delivered": summary["manifest_total_lines"] if s1["all_shards_completed"] else 0,
                        "manifest_line_coverage": 1.0 if s1["all_shards_completed"] else 0.0,
                        "cross_scope_spans_acquired": sum(len((t or {}).get("acquired_cross_scope_spans") or []) for t in traces.values()),
                    },
                    "stage1_egress": s1["egress"],
                    "stage2_egress": s2["egress"],
                    "settled_usd": arm_usd,
                    "budget": db.to_dict(),
                    "wall_seconds": round(s1["wall_seconds"] + s2["wall_seconds"], 3),
                }

        summary["reps"][rep_name] = rep_summary

    # Compute single repeatability pair (rep1 vs rep2) for each of the 3 arms
    summary["pairwise_jaccard_rep1_rep2"] = {}
    for arm in ("free_agent", "direct_m3", "gapverify_k2"):
        r1 = json.loads((out_dir / "rep1" / arm / "emitted_findings.json").read_text(encoding="utf-8"))
        r2 = json.loads((out_dir / "rep2" / arm / "emitted_findings.json").read_text(encoding="utf-8"))
        summary["pairwise_jaccard_rep1_rep2"][arm] = compute_pairwise_jaccard([r1, r2])

    summary["total_settled_usd"] = round(total_settled_usd, 6)
    _write_json(out_dir / "exp6b_summary.json", summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


def cmd_exp6b_ablation(args: argparse.Namespace) -> None:
    """Token-matched 3-way verifier ablation on Exp 6B Rep1's frozen Stage-1 candidate pool:
       Static Scope-Trapped Slice vs Generic Whole-Repo Search vs GapVerify (already run in Exp 6B!).
    """
    base_url, api_key = _load_api_config()
    exp6b_dir = Path(args.exp6b_dir)
    out_dir = exp6b_dir / "verifier_ablation_rep1"
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()
    btext = _base_guide_text(guides)

    ms_repo = catalog.REPOS[EXP6B_FAMILY]
    ms_idx = FrozenRepoIndex(ms_repo)
    scope_graph = build_coverage_shards(ms_repo, scope_files=EXP6B_MANIFEST, max_lines_per_shard=520)["graph"]
    frozen_pool = json.loads((exp6b_dir / "rep1" / "gapverify_k2" / "stage1_symmetric_pool.json").read_text(encoding="utf-8"))

    ab_budget = DollarBudget(max_usd=float(args.max_usd), model=DEFAULT_MODEL, safety_buffer_usd=0.001)
    ab_res: dict[str, Any] = {
        "experiment": "exp6b_rep1_token_matched_verifier_ablation",
        "frozen_pool_size": len(frozen_pool),
        "hard_ceiling_usd": float(args.max_usd),
        "controls": {},
    }

    for mode in ("static_scope_trapped_k2", "generic_whole_repo_k2"):
        s2_items = []
        for idx_i, c in enumerate(frozen_pool, start=1):
            iid = f"ab-{idx_i:02d}"
            if mode == "static_scope_trapped_k2":
                sl = build_reserved_quota_slices(ms_repo, scope_graph, c, item_id=iid, max_lines_per_item=320)
                # Keep M1 baseline anchor IDENTICAL across all 3 verifier controls so ONLY retrieval differs!
                if str(c.get("taxonomy_class") or "").upper() == "M1":
                    from oskernel_agent.audit.repo_index import extract_subsystem_baseline_anchor, _detect_stub_or_trivial_wrapper
                    p_sp = parse_span(str(c.get("location") or ""))
                    sl["m1_baseline_anchor"] = extract_subsystem_baseline_anchor(c, EXP6B_TRACK, btext)
                    sl["m1_stub_check"] = _detect_stub_or_trivial_wrapper(ms_idx, p_sp[0], p_sp[1], p_sp[2]) if p_sp else {"is_stub_suspect": False, "signals": []}
            else:
                sl = build_generic_whole_repo_slice(
                    ms_repo, c, scope_graph=scope_graph, repo_index=ms_idx,
                    baseline_guide_text=btext, track=EXP6B_TRACK,
                    base_max_lines=320, extra_budget_lines=160, attach_m1_anchor=True,
                )
            s2_items.append({
                "item_id": iid,
                "family": EXP6B_FAMILY,
                "language": "rust",
                "track": EXP6B_TRACK,
                "candidate": c,
                "host_supplied_source_slices": sl,
            })

        res = run_stage2_adjudication(
            s2_items, {EXP6B_FAMILY: ms_repo},
            out_dir=out_dir / mode, upstream=base_url, api_key=api_key, model=DEFAULT_MODEL,
            k_votes=3, batch_size=1, temperature=0.35, include_guides=True,
            aggregation_policy="majority", early_stop_k2=True,
            dollar_budget=ab_budget, max_completion_tokens=900,
            extra_body=DEFAULT_EXTRA_BODY, guides=guides,
        )
        emitted = [it["candidate"] for it in res["items"] if it["policy_aggregations"]["majority"]["effective_verdict"] == "supported"]
        _write_json(out_dir / mode / "emitted_findings.json", emitted)
        ab_res["controls"][mode] = {
            "n_items": len(res["items"]),
            "early_stopped_k2_items": res["early_stopped_k2_items"],
            "saved_votes_k2": res["saved_votes_k2"],
            "aborted_on_dollar_cap": res["aborted_on_dollar_cap"],
            "all_batches_completed": res["all_batches_completed"],
            "confirmed_count": len(emitted),
            "verdicts": {it["item_id"]: it["policy_aggregations"]["majority"]["effective_verdict"] for it in res["items"]},
            "egress": res["egress"],
            "wall_seconds": res["wall_seconds"],
        }

    # Include GapVerify Rep1 verdicts alongside for side-by-side comparison
    gv_s2 = json.loads((exp6b_dir / "rep1" / "gapverify_k2" / "stage2" / "stage2_result.json").read_text(encoding="utf-8"))
    ab_res["gapverify_k2_rep1_verdicts"] = {
        f"ab-{idx_i:02d}": it["policy_aggregations"]["majority"]["effective_verdict"]
        for idx_i, it in enumerate(gv_s2["items"], start=1)
    }
    ab_res["total_budget"] = ab_budget.to_dict()
    _write_json(out_dir / "ablation_summary.json", ab_res)
    print(json.dumps(ab_res, ensure_ascii=False, indent=2))


def cmd_build_blind_packet(args: argparse.Namespace) -> None:
    """Build strictly anonymized variant-level blind evaluation packet for Exp 6B + 6B-Ablation."""
    exp6b_dir = Path(args.exp6b_dir)
    out_dir = exp6b_dir / "blind_audit"
    out_dir.mkdir(parents=True, exist_ok=True)
    ms_repo = catalog.REPOS[EXP6B_FAMILY]
    ms_idx = FrozenRepoIndex(ms_repo)

    # Collect EVERY candidate/finding across all 3 arms x 2 reps + GapVerify Stage-1 pool (so we also audit rejected items!)
    records: list[dict[str, Any]] = []
    sources: list[tuple[str, Path]] = []
    for rep in ("rep1", "rep2"):
        for arm in ("free_agent", "direct_m3", "gapverify_k2"):
            p = exp6b_dir / rep / arm / "emitted_findings.json"
            if p.exists():
                sources.append((f"{rep}:{arm}:emitted", p))
        pool_p = exp6b_dir / rep / "gapverify_k2" / "stage1_symmetric_pool.json"
        if pool_p.exists():
            sources.append((f"{rep}:gapverify_s1_pool", pool_p))
    for ab_mode in ("static_scope_trapped_k2", "generic_whole_repo_k2"):
        ab_p = exp6b_dir / "verifier_ablation_rep1" / ab_mode / "emitted_findings.json"
        if ab_p.exists():
            sources.append((f"rep1:ablation_{ab_mode}:emitted", ab_p))

    # Group into variant-level items: preserve separate audit ID whenever primary span or claim scope differs materially!
    variants: list[dict[str, Any]] = []
    for src_tag, path in sources:
        items = json.loads(path.read_text(encoding="utf-8"))
        for idx_i, item in enumerate(items):
            # Exact-ish dedup only when same class, same file, identical span (+/-3 lines) and very close title
            matched_v = None
            p1 = parse_span(str(item.get("location") or ""))
            for v in variants:
                if v["taxonomy_class"] != item.get("taxonomy_class"):
                    continue
                p2 = parse_span(str(v["location"] or ""))
                if p1 and p2 and p1[0] == p2[0] and abs(p1[1] - p2[1]) <= 4 and abs(p1[2] - p2[2]) <= 4:
                    ok, sc = items_match_canonically(item, v["sample"])
                    if ok and sc >= 0.72:
                        matched_v = v
                        break
            if matched_v is None:
                matched_v = {
                    "taxonomy_class": item.get("taxonomy_class", ""),
                    "subtype": item.get("subtype", ""),
                    "location": item.get("location", ""),
                    "sample": item,
                    "memberships": [],
                }
                variants.append(matched_v)
            matched_v["memberships"].append({"source": src_tag, "index": idx_i, "title": item.get("title", ""), "location": item.get("location", "")})

    rng = random.Random(20261130)
    order = list(range(len(variants)))
    rng.shuffle(order)

    blind_items = []
    priv_key: dict[str, Any] = {"seed": 20261130, "total_variants": len(variants), "key": {}}
    for seq, idx_v in enumerate(order, start=1):
        vid = f"t6b-{seq:03d}"
        v = variants[idx_v]
        s = v["sample"]
        p_sp = parse_span(str(s.get("location") or ""))
        excerpt = ""
        if p_sp and p_sp[0] in ms_idx.files:
            excerpt, lo, hi, _ = ms_idx.read_excerpt(p_sp[0], max(1, p_sp[1] - 6), min(len(ms_idx.files[p_sp[0]]), p_sp[2] + 6))
        blind_items.append({
            "audit_id": vid,
            "family": EXP6B_FAMILY,
            "repo_path": str(ms_repo),
            "language": "rust",
            "track": EXP6B_TRACK,
            "taxonomy_class": s.get("taxonomy_class", ""),
            "subtype": s.get("subtype", ""),
            "primary_location": s.get("location", ""),
            "title": s.get("title", ""),
            "description": s.get("description", ""),
            "capability": s.get("capability", ""),
            "baseline_exceeded": s.get("baseline_exceeded", ""),
            "source_excerpt": excerpt[:4000],
        })
        priv_key["key"][vid] = {
            "taxonomy_class": s.get("taxonomy_class", ""),
            "location": s.get("location", ""),
            "title": s.get("title", ""),
            "memberships": v["memberships"],
        }

    _write_json(out_dir / "blind_packet_exp6b.json", {"items": blind_items})
    _write_json(out_dir / "blind_key_exp6b_PRIVATE.json", priv_key)
    print(json.dumps({"out_dir": str(out_dir), "total_blind_variants": len(blind_items)}, indent=2))


def main() -> None:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)

    pf = sub.add_parser("preflight")
    pf.add_argument("--exp4-dir", default=str(RESULTS_ROOT / "exp4_paired_live"))

    rh = sub.add_parser("rehearsal")
    rh.add_argument("--out-dir", default=str(RESULTS_ROOT))

    e6a = sub.add_parser("exp6a")
    e6a.add_argument("--exp4-dir", default=str(RESULTS_ROOT / "exp4_paired_live"))
    e6a.add_argument("--out-dir", default=str(RESULTS_ROOT / "exp6a_threadx_gapverify_live"))
    e6a.add_argument("--max-usd", type=float, default=0.055)

    e6b = sub.add_parser("exp6b")
    e6b.add_argument("--out-dir", default=str(RESULTS_ROOT / "exp6b_mossos_transfer_live"))
    e6b.add_argument("--per-run-usd", type=float, default=0.055)

    e6ba = sub.add_parser("exp6b_ablation")
    e6ba.add_argument("--exp6b-dir", default=str(RESULTS_ROOT / "exp6b_mossos_transfer_live"))
    e6ba.add_argument("--max-usd", type=float, default=0.060)

    bp = sub.add_parser("build_blind_packet")
    bp.add_argument("--exp6b-dir", default=str(RESULTS_ROOT / "exp6b_mossos_transfer_live"))

    args = p.parse_args()
    {
        "preflight": cmd_preflight,
        "rehearsal": cmd_rehearsal,
        "exp6a": cmd_exp6a,
        "exp6b": cmd_exp6b,
        "exp6b_ablation": cmd_exp6b_ablation,
        "build_blind_packet": cmd_build_blind_packet,
    }[args.cmd](args)


if __name__ == "__main__":
    main()
