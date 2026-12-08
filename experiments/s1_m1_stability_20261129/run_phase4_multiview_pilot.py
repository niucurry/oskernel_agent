"""Phase-4 Multi-View Repository-Level Auditing Pilot (18-File, 5,792-LOC Syscall-VFS-TTY Slice).

Evaluates whether moving cross-file relational evidence into Stage-1 discovery (`HostCartographer`
Multi-View Units: Vertical Contracts + Peer Matrices + Lifecycle Couplings + 100% Residual Coverage)
coupled with 2-Hop `GapVerify v2` and Live `Adaptive-K2` decisively outperforms a Strong,
Unconstrained Single-Agent Baseline (`StrongSingleAgent` with 35 turns natural completion,
shared relational index `query_relations`, incremental draft store, and self-check gate) at
comparable cost.

Subcommands:
  - `preflight`: Zero-cost serialization of all 18 Multi-View discovery units, relation co-delivery
    metrics vs old horizontal sharding, and token estimates.
  - `reg2`: Live verification of the 2 historical counterexamples (`audit-050` & `ab-06`) under
    `GapVerify v2` 2-hop cross-scope resolution.
  - `run_pair --pair 1|2`: Runs one complete counterbalanced pair (`pair 1`: StrongSingleAgent ->
    MultiView-v2; `pair 2`: MultiView-v2 -> StrongSingleAgent), recording exact CNY balance before
    and after.
  - `run_horizontal_control`: Optional single run of `Horizontal Flat Shards (M=1) + GapVerify v2`
    using the exact same verifier to isolate Discovery vs Verification gains.
  - `build_blind_packet`: Anonymizes all emitted S1/S2/S3 defects (and M1 merits separately)
    for blind root-cause & pre-sealed recall evaluation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
import time
import tomllib
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
AGENT_DIR = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = AGENT_DIR.parent
RESULTS_ROOT = WORKSPACE_ROOT / "benchmarks/results/s1-m1-stability-20261129"
sys.path.insert(0, str(AGENT_DIR / "src"))
sys.path.insert(0, str(SCRIPT_DIR))

from oskernel_agent.audit.adjudicator import run_stage2_adjudication
from oskernel_agent.audit.cartographer import HostCartographer
from oskernel_agent.audit.free_agent import DollarBudget, run_strong_single_agent
from oskernel_agent.audit.guides_loader import load_guides
from oskernel_agent.audit.harvester import (
    build_stage1_system_prompt,
    build_stage1_user_prompt,
    run_stage1_harvest,
)
from oskernel_agent.audit.metrics import items_match_canonically, parse_span
from oskernel_agent.audit.plugins import default_s1_registry
from oskernel_agent.audit.repo_index import FrozenRepoIndex, build_obligation_gap_slice
from oskernel_agent.audit.schema import canonical_merge_candidates
from oskernel_agent.audit.sharding import build_coverage_shards
import catalog

DEFAULT_MODEL = "deepseek-flash"
DEFAULT_EXTRA_BODY = {"thinking": {"type": "disabled"}, "response_format": {"type": "json_object"}}
EXP7_FAMILY = "mossos"
EXP7_TRACK = "Track A (OS Competition Modular Monolithic Kernel)"
EXP7_DOMAIN_NOTE = (
    "Rust 模块化宏内核系统调用分派、VFS 文件转发、伪文件系统设备抽象与终端/伪终端（TTY/PTY/行规程）多层级子系统源码审计。"
)


def _get_manifest(ms_repo: Path) -> list[str]:
    base = [
        "kernel/src/syscall/mod.rs",
        "kernel/src/syscall/fs/ctl.rs",
        "kernel/src/file/mod.rs",
        "kernel/src/file/fs.rs",
        "kernel/src/pseudofs/mod.rs",
        "kernel/src/pseudofs/device.rs",
        "kernel/src/pseudofs/dir.rs",
        "kernel/src/pseudofs/fs.rs",
        "kernel/src/pseudofs/dev/mod.rs",
    ]
    tty_files = sorted(str(p.relative_to(ms_repo)) for p in (ms_repo / "kernel/src/pseudofs/dev/tty").rglob("*.rs"))
    return base + tty_files


def _load_api_config() -> tuple[str, str]:
    cfg = tomllib.loads((AGENT_DIR / "config.toml").read_text(encoding="utf-8"))
    api = cfg["api"]
    return str(api["base_url"]).rstrip("/"), str(api["key"]).strip()


def _query_cny_balance(api_key: str) -> float | None:
    for attempt in range(3):
        req = urllib.request.Request(
            "https://api.deepseek.com/user/balance",
            headers={"Authorization": f"Bearer {api_key}"},
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                for info in data.get("balance_infos") or []:
                    if info.get("currency") == "CNY":
                        return float(info.get("total_balance"))
        except Exception:
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
    return None


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def cmd_preflight(args: argparse.Namespace) -> None:
    ms_repo = catalog.REPOS[EXP7_FAMILY]
    manifest = _get_manifest(ms_repo)
    ms_idx = FrozenRepoIndex(ms_repo)
    cart = HostCartographer(ms_idx, manifest)
    mv = cart.build_multi_view_units(max_lines_per_unit=560, packing_strategy="greedy_v3")

    old_sb = build_coverage_shards(ms_repo, scope_files=manifest, max_lines_per_shard=520)
    old_codeliv = cart.evaluate_relation_codelivery([{"file_ranges": sh["chunks"], "files": sh["files"]} for sh in old_sb["shards"]])

    guides = load_guides()
    s1_sys = build_stage1_system_prompt(mode="recall_first_doubt_store", include_guides=True, include_s2s3=True, guides=guides)
    unit_chars = []
    for u in mv["shards"]:
        u_copy = dict(u, _repo_index=ms_idx)
        up = build_stage1_user_prompt(
            ms_repo, u_copy, kernel_name="MossOS-VFS-TTY-18", track=EXP7_TRACK,
            domain_note=EXP7_DOMAIN_NOTE, mode="recall_first_doubt_store", include_s2s3=True,
        )
        unit_chars.append({"shard_id": u["shard_id"], "view": u["view_kind"], "lines": u["total_lines"], "user_chars": len(up)})

    plug_reg = default_s1_registry(include_builtin_s2s3=True)
    plug_hits, _ = plug_reg.run_all(ms_repo, old_sb["graph"], scope_files=manifest)

    print(json.dumps({
        "manifest_files_count": len(manifest),
        "manifest_total_lines": mv["manifest_total_lines"],
        "line_coverage_ratio": mv["line_coverage_ratio"],
        "missing_lines": mv["missing_lines"],
        "multi_view_units_count": mv["total_units"],
        "unit_counts_by_view": mv["unit_counts_by_view"],
        "total_prompt_lines": mv["total_prompt_lines_across_units"],
        "redundancy_factor": mv["redundancy_factor"],
        "old_flat_shards_count": len(old_sb["shards"]),
        "old_flat_codelivery": old_codeliv,
        "multiview_v2_codelivery": mv["relation_codelivery"],
        "s1_sys_chars": len(s1_sys),
        "total_user_chars_18units": sum(x["user_chars"] for x in unit_chars),
        "static_plugin_hits_s1s2s3": len(plug_hits),
        "units_preview": unit_chars[:8],
    }, ensure_ascii=False, indent=2))


def cmd_reg2(args: argparse.Namespace) -> None:
    """Live regression check on `audit-050` (SC7 slab/pmem 2-hop) and `ab-06` (MossOS timerfd CLOCK_TAI 2-hop)."""
    base_url, api_key = _load_api_config()
    out_dir = Path(args.out_dir) / "reg2_gapverify_v2_live"
    out_dir.mkdir(parents=True, exist_ok=True)
    cny_before = _query_cny_balance(api_key)

    guides = load_guides()
    btext = str((guides.get("baseline") or {}).get("text") or "")

    sc7 = catalog.REPOS["sc7"]
    sc7_idx = FrozenRepoIndex(sc7)
    sc7_gr = build_coverage_shards(sc7, scope_files=catalog.FAMILY_META["sc7"]["scope_files"])["graph"]
    c_050 = {
        "taxonomy_class": "S1", "subtype": "S1-C",
        "location": "kernel/slab_common.c:226-257",
        "title": "slab_alloc 对超过1024字节请求退化为整页分配且 slab_free 释放页数不匹配",
        "description": "slab_alloc 对 >1024 字节调用 pmem_alloc_pages(pages) 分配多页，而 slab_free 调用 pmem_free_pages(addr, 1) 固定传入 1 页导致多页块只释放第一页而泄漏其余页",
        "candidate_id": "reg-audit-050",
    }
    sl_050 = build_obligation_gap_slice(sc7, c_050, scope_graph=sc7_gr, repo_index=sc7_idx, baseline_guide_text=btext, track="Track A", base_max_lines=320, extra_budget_lines=180)

    ms = catalog.REPOS["mossos"]
    ms_idx = FrozenRepoIndex(ms)
    ms_gr = build_coverage_shards(ms, scope_files=["kernel/src/file/pipe.rs", "kernel/src/file/signalfd.rs", "kernel/src/file/timerfd.rs"])["graph"]
    c_ab06 = {
        "taxonomy_class": "M1", "subtype": "M1-A",
        "location": "kernel/src/file/timerfd.rs:271-303",
        "title": "timerfd 对外支持 CLOCK_TAI 等多时钟源与时间命名空间偏移",
        "description": "timerfd 通过 timer_clock_now 对外支持 CLOCK_TAI、CLOCK_REALTIME、CLOCK_MONOTONIC 等多种时钟源创建定时器",
        "capability": "对外支持 CLOCK_TAI 多时钟源定时器创建与转换",
        "baseline_exceeded": "仅支持单一时钟的基础定时器",
        "candidate_id": "reg-ab-06",
    }
    sl_ab06 = build_obligation_gap_slice(ms, c_ab06, scope_graph=ms_gr, repo_index=ms_idx, baseline_guide_text=btext, track="Track A", base_max_lines=320, extra_budget_lines=180)

    items = [
        {"item_id": "reg-audit-050", "family": "sc7", "language": "c", "track": "Track A", "candidate": c_050, "host_supplied_source_slices": sl_050},
        {"item_id": "reg-ab-06", "family": "mossos", "language": "rust", "track": "Track A", "candidate": c_ab06, "host_supplied_source_slices": sl_ab06},
    ]
    res = run_stage2_adjudication(
        items, {"sc7": sc7, "mossos": ms},
        out_dir=out_dir, upstream=base_url, api_key=api_key, model=DEFAULT_MODEL,
        k_votes=3, batch_size=1, temperature=0.35, include_guides=True,
        aggregation_policy="majority", early_stop_k2=True,
        max_completion_tokens=900, extra_body=DEFAULT_EXTRA_BODY, guides=guides,
    )
    cny_after = _query_cny_balance(api_key)
    summary = {
        "cny_before": cny_before,
        "cny_after": cny_after,
        "cny_delta": round((cny_before - cny_after), 4) if (cny_before is not None and cny_after is not None) else None,
        "peak_formula_usd": res["egress"]["usd"],
        "verdicts": {
            it["item_id"]: {
                "verdict": it["policy_aggregations"]["majority"]["effective_verdict"],
                "votes": it["vote_counts"],
                "early_stopped_k2": it["early_stopped_k2"],
                "reason": it["reason"],
                "verified_counterevidence_spans": [s["ref"] for s in (it.get("verified_counterevidence_spans") or [])],
            }
            for it in res["items"]
        },
    }
    _write_json(out_dir / "reg2_summary.json", summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


def _run_multiview_v2_once(
    *,
    run_dir: Path,
    ms_repo: Path,
    ms_idx: FrozenRepoIndex,
    cart: HostCartographer,
    manifest: list[str],
    base_url: str,
    api_key: str,
    guides: dict[str, Any],
    use_flat_shards: bool = False,
    resume_stage1: bool = False,
) -> dict[str, Any]:
    run_dir.mkdir(parents=True, exist_ok=True)
    btext = str((guides.get("baseline") or {}).get("text") or "")
    flat_sb = build_coverage_shards(ms_repo, scope_files=manifest, max_lines_per_shard=520)
    scope_graph = flat_sb["graph"]

    if use_flat_shards:
        harvest_bundle = flat_sb
        arm_label = "horizontal_flat_v2"
    else:
        mv = cart.build_multi_view_units(max_lines_per_unit=560, packing_strategy="greedy_v3")
        for u in mv["shards"]:
            u["_repo_index"] = ms_idx
        harvest_bundle = {"shards": mv["shards"], "graph": scope_graph, "meta": {k: v for k, v in mv.items() if k != "shards"}}
        arm_label = "multiview_v2"

    s1_res_path = run_dir / "stage1" / "stage1_result.json"
    pool_path = run_dir / "stage1_merged_pool.json"
    if resume_stage1 and s1_res_path.exists() and pool_path.exists():
        s1 = json.loads(s1_res_path.read_text(encoding="utf-8"))
        merged_pool = json.loads(pool_path.read_text(encoding="utf-8"))
        if not use_flat_shards:
            for u in harvest_bundle["shards"]:
                u.pop("_repo_index", None)
    else:
        # Stage 1: M=1 discovery pass per unit (cross-view structural overlap replaces wasteful M=3 blind repetition!)
        s1 = run_stage1_harvest(
            ms_repo, harvest_bundle,
            kernel_name="MossOS-VFS-TTY-18", track=EXP7_TRACK, domain_note=EXP7_DOMAIN_NOTE,
            out_dir=run_dir / "stage1", upstream=base_url, api_key=api_key, model=DEFAULT_MODEL,
            mode="recall_first_doubt_store", stage1_passes=1, temperature=0.20,
            include_guides=True, include_s2s3=True, max_completion_tokens=4096,
            extra_body=DEFAULT_EXTRA_BODY, timeout=75, max_workers=4, guides=guides,
        )
        # Strip non-serializable `_repo_index` before saving metadata
        if not use_flat_shards:
            for u in harvest_bundle["shards"]:
                u.pop("_repo_index", None)
            _write_json(run_dir / "multiview_units_meta.json", harvest_bundle["meta"])

        plug_reg = default_s1_registry(include_builtin_s2s3=True)
        plug_cands, _ = plug_reg.run_all(ms_repo, scope_graph, scope_files=manifest)

        # Deduplicate cross-view candidates by canonical root-cause matching before Stage 2!
        merged_pool = canonical_merge_candidates(list(s1["candidates"]) + list(plug_cands), total_stage1_passes=1, clustering_mode="greedy_legacy")
        _write_json(pool_path, merged_pool)

    # Stage 2: GapVerify v2 (2-hop cross-scope resolution) + Live Adaptive-K2 on every merged candidate
    s2_items = []
    for idx_i, c in enumerate(merged_pool, start=1):
        iid = str(c.get("candidate_id") or f"cand-{idx_i:03d}")
        sl = build_obligation_gap_slice(
            ms_repo, c, scope_graph=scope_graph, repo_index=ms_idx,
            baseline_guide_text=btext, track=EXP7_TRACK, base_max_lines=320, extra_budget_lines=240,
        )
        s2_items.append({
            "item_id": iid,
            "family": EXP7_FAMILY,
            "language": "rust",
            "track": EXP7_TRACK,
            "candidate": c,
            "host_supplied_source_slices": sl,
        })

    s2 = run_stage2_adjudication(
        s2_items, {EXP7_FAMILY: ms_repo},
        out_dir=run_dir / "stage2", upstream=base_url, api_key=api_key, model=DEFAULT_MODEL,
        k_votes=3, batch_size=1, temperature=0.35, include_guides=True,
        aggregation_policy="majority", early_stop_k2=True,
        max_completion_tokens=950, extra_body=DEFAULT_EXTRA_BODY, timeout=60, max_workers=4, guides=guides,
    )
    traces = {it["item_id"]: it["host_supplied_source_slices"].get("obligation_trace") for it in s2_items}
    _write_json(run_dir / "stage2" / "obligation_traces.json", traces)

    emitted_all = []
    for it in s2["items"]:
        if it["policy_aggregations"]["majority"]["effective_verdict"] == "supported":
            c_out = dict(it["candidate"])
            c_out["verified_spans"] = [s["ref"] for s in (it.get("verified_spans") or [])]
            c_out["adjudicator_reason"] = it.get("reason", "")
            emitted_all.append(c_out)

    emitted_defects = [c for c in emitted_all if c.get("taxonomy_class") in ("S1", "S2", "S3")]
    emitted_merits = [c for c in emitted_all if c.get("taxonomy_class") == "M1"]
    _write_json(run_dir / "emitted_all.json", emitted_all)
    _write_json(run_dir / "emitted_defects.json", emitted_defects)
    _write_json(run_dir / "emitted_merits.json", emitted_merits)

    peak_usd = round(float(s1["egress"]["usd"]) + float(s2["egress"]["usd"]), 6)
    return {
        "arm": arm_label,
        "all_stage1_completed": s1["all_shards_completed"],
        "all_stage2_completed": s2["all_batches_completed"],
        "discovery_units_count": len(harvest_bundle["shards"]),
        "stage1_merged_pool_count": len(merged_pool),
        "early_stopped_k2_items": s2["early_stopped_k2_items"],
        "saved_votes_k2": s2["saved_votes_k2"],
        "emitted_total": len(emitted_all),
        "emitted_defects_s1s2s3": len(emitted_defects),
        "emitted_merits_m1": len(emitted_merits),
        "stage1_egress": s1["egress"],
        "stage2_egress": s2["egress"],
        "peak_formula_usd": peak_usd,
        "wall_seconds": round(s1["wall_seconds"] + s2["wall_seconds"], 2),
    }


def _run_strong_agent_once(
    *,
    run_dir: Path,
    ms_repo: Path,
    ms_idx: FrozenRepoIndex,
    cart: HostCartographer,
    manifest: list[str],
    base_url: str,
    api_key: str,
) -> dict[str, Any]:
    run_dir.mkdir(parents=True, exist_ok=True)
    flat_sb = build_coverage_shards(ms_repo, scope_files=manifest, max_lines_per_shard=520)
    plug_reg = default_s1_registry(include_builtin_s2s3=True)
    plug_cands, _ = plug_reg.run_all(ms_repo, flat_sb["graph"], scope_files=manifest)

    res = run_strong_single_agent(
        repo_root=ms_repo, repo_index=ms_idx, cartographer=cart, manifest_files=manifest,
        family=EXP7_FAMILY, track=EXP7_TRACK, domain_note=EXP7_DOMAIN_NOTE,
        base_url=base_url, api_key=api_key, model=DEFAULT_MODEL, temperature=0.0,
        safety_fuse_usd=0.22, max_turns=35, max_completion_tokens=2600,
        static_plugin_hints=plug_cands, egress_dir=run_dir,
    )
    _write_json(run_dir / "strong_agent_result.json", res)
    emitted_all = res["findings"]
    emitted_defects = [c for c in emitted_all if c.get("taxonomy_class") in ("S1", "S2", "S3")]
    emitted_merits = [c for c in emitted_all if c.get("taxonomy_class") == "M1"]
    _write_json(run_dir / "emitted_all.json", emitted_all)
    _write_json(run_dir / "emitted_defects.json", emitted_defects)
    _write_json(run_dir / "emitted_merits.json", emitted_merits)
    return {
        "arm": "strong_single_agent_with_index",
        "submitted_cleanly": res["submitted_cleanly"],
        "truncated_by_safety_fuse": res["truncated_by_safety_fuse"],
        "stop_reason": res["stop_reason"],
        "turns_executed": res["turns_executed"],
        "coverage": res["coverage"],
        "emitted_total": len(emitted_all),
        "emitted_defects_s1s2s3": len(emitted_defects),
        "emitted_merits_m1": len(emitted_merits),
        "egress": res["egress"],
        "peak_formula_usd": res["egress"]["usd"],
        "wall_seconds": res["wall_seconds"],
    }


def cmd_run_pair(args: argparse.Namespace) -> None:
    base_url, api_key = _load_api_config()
    out_dir = Path(args.out_dir) / f"pair{args.pair}"
    out_dir.mkdir(parents=True, exist_ok=True)

    ms_repo = catalog.REPOS[EXP7_FAMILY]
    manifest = _get_manifest(ms_repo)
    ms_idx = FrozenRepoIndex(ms_repo)
    cart = HostCartographer(ms_idx, manifest)
    guides = load_guides()

    order = ["strong_single_agent", "multiview_v2"] if int(args.pair) == 1 else ["multiview_v2", "strong_single_agent"]
    existing_summary = {}
    if getattr(args, "resume", False) and (out_dir / "pair_summary.json").exists():
        existing_summary = json.loads((out_dir / "pair_summary.json").read_text(encoding="utf-8")).get("arms") or {}
    pair_summary: dict[str, Any] = {
        "pair": int(args.pair),
        "arm_order": order,
        "manifest_files_count": len(manifest),
        "manifest_total_lines": sum(len(ms_idx.files[f]) for f in manifest),
        "arms": dict(existing_summary),
    }

    for arm in order:
        if getattr(args, "resume", False) and arm in pair_summary["arms"]:
            prev = pair_summary["arms"][arm]
            if prev.get("submitted_cleanly") or prev.get("all_stage2_completed"):
                print(f"\n>>> [Pair {args.pair}] Reusing completed {arm} from pair_summary.json", flush=True)
                continue
        cny_b = _query_cny_balance(api_key)
        print(f"\n>>> [Pair {args.pair}] Running {arm} (CNY before={cny_b}) ...", flush=True)
        if arm == "strong_single_agent":
            res = _run_strong_agent_once(
                run_dir=out_dir / arm, ms_repo=ms_repo, ms_idx=ms_idx, cart=cart,
                manifest=manifest, base_url=base_url, api_key=api_key,
            )
        else:
            res = _run_multiview_v2_once(
                run_dir=out_dir / arm, ms_repo=ms_repo, ms_idx=ms_idx, cart=cart,
                manifest=manifest, base_url=base_url, api_key=api_key, guides=guides,
                use_flat_shards=False, resume_stage1=bool(getattr(args, "resume", False)),
            )
        cny_a = _query_cny_balance(api_key)
        res["cny_before"] = cny_b
        res["cny_after"] = cny_a
        res["actual_billed_cny"] = round(cny_b - cny_a, 4) if (cny_b is not None and cny_a is not None) else None
        pair_summary["arms"][arm] = res
        _write_json(out_dir / "pair_summary.json", pair_summary)

    print(json.dumps(pair_summary, ensure_ascii=False, indent=2))


def cmd_run_horizontal_control(args: argparse.Namespace) -> None:
    base_url, api_key = _load_api_config()
    out_dir = Path(args.out_dir) / "horizontal_flat_v2_control"
    ms_repo = catalog.REPOS[EXP7_FAMILY]
    manifest = _get_manifest(ms_repo)
    ms_idx = FrozenRepoIndex(ms_repo)
    cart = HostCartographer(ms_idx, manifest)
    guides = load_guides()

    cny_b = _query_cny_balance(api_key)
    res = _run_multiview_v2_once(
        run_dir=out_dir, ms_repo=ms_repo, ms_idx=ms_idx, cart=cart,
        manifest=manifest, base_url=base_url, api_key=api_key, guides=guides, use_flat_shards=True,
    )
    cny_a = _query_cny_balance(api_key)
    res["cny_before"] = cny_b
    res["cny_after"] = cny_a
    res["actual_billed_cny"] = round(cny_b - cny_a, 4) if (cny_b is not None and cny_a is not None) else None
    _write_json(out_dir / "horizontal_summary.json", res)
    print(json.dumps(res, ensure_ascii=False, indent=2))


def cmd_build_blind_packet(args: argparse.Namespace) -> None:
    root = Path(args.out_dir)
    ms_repo = catalog.REPOS[EXP7_FAMILY]
    ms_idx = FrozenRepoIndex(ms_repo)

    sources: list[tuple[str, Path]] = []
    for p_name in ("pair1", "pair2"):
        for arm in ("strong_single_agent", "multiview_v2"):
            dp = root / p_name / arm / "emitted_defects.json"
            if dp.exists():
                sources.append((f"{p_name}:{arm}:defects", dp))
            mp = root / p_name / arm / "emitted_merits.json"
            if mp.exists():
                sources.append((f"{p_name}:{arm}:merits", mp))
    hz_d = root / "horizontal_flat_v2_control" / "emitted_defects.json"
    if hz_d.exists():
        sources.append(("control:horizontal_flat_v2:defects", hz_d))
    hz_m = root / "horizontal_flat_v2_control" / "emitted_merits.json"
    if hz_m.exists():
        sources.append(("control:horizontal_flat_v2:merits", hz_m))

    # Preserve EVERY individual finding occurrence in the blind packet (deduplicating ONLY near-identical text+span)
    # so the blind judge can group valid findings into true underlying root causes without premature loss!
    entries: list[dict[str, Any]] = []
    for src_tag, path in sources:
        items = json.loads(path.read_text(encoding="utf-8"))
        for idx_i, it in enumerate(items):
            matched = None
            p1 = parse_span(str(it.get("location") or ""))
            for ent in entries:
                if ent["taxonomy_class"] != it.get("taxonomy_class"):
                    continue
                p2 = parse_span(str(ent["location"] or ""))
                if p1 and p2 and p1[0] == p2[0] and abs(p1[1] - p2[1]) <= 5 and abs(p1[2] - p2[2]) <= 5:
                    ok, sc = items_match_canonically(it, ent["sample"])
                    if ok and sc >= 0.75:
                        matched = ent
                        break
            if matched is None:
                matched = {
                    "taxonomy_class": it.get("taxonomy_class", ""),
                    "subtype": it.get("subtype", ""),
                    "location": it.get("location", ""),
                    "sample": it,
                    "memberships": [],
                }
                entries.append(matched)
            matched["memberships"].append({
                "source": src_tag,
                "index": idx_i,
                "location": it.get("location", ""),
                "title": it.get("title", ""),
            })

    rng = random.Random(20261201)
    order = list(range(len(entries)))
    rng.shuffle(order)

    blind_items = []
    priv_key: dict[str, Any] = {"seed": 20261201, "total_entries": len(entries), "key": {}}
    for seq, idx_e in enumerate(order, start=1):
        eid = f"e7-{seq:03d}"
        ent = entries[idx_e]
        s = ent["sample"]
        p_sp = parse_span(str(s.get("location") or ""))
        excerpt = ""
        if p_sp and p_sp[0] in ms_idx.files:
            excerpt, _, _, _ = ms_idx.read_excerpt(p_sp[0], max(1, p_sp[1] - 8), min(len(ms_idx.files[p_sp[0]]), p_sp[2] + 8))
        sup_spans = s.get("verified_spans") or s.get("supporting_spans") or s.get("stage1_evidence_spans") or []
        blind_items.append({
            "audit_id": eid,
            "taxonomy_class": s.get("taxonomy_class", ""),
            "subtype": s.get("subtype", ""),
            "primary_location": s.get("location", ""),
            "supporting_spans": sup_spans[:5],
            "title": s.get("title", ""),
            "description": s.get("description", ""),
            "capability": s.get("capability", ""),
            "baseline_exceeded": s.get("baseline_exceeded", ""),
            "source_excerpt": excerpt[:4000],
        })
        priv_key["key"][eid] = {
            "taxonomy_class": s.get("taxonomy_class", ""),
            "location": s.get("location", ""),
            "title": s.get("title", ""),
            "memberships": ent["memberships"],
        }

    bdir = root / "blind_audit"
    _write_json(bdir / "blind_packet_exp7.json", {"items": blind_items})
    _write_json(bdir / "blind_key_exp7_PRIVATE.json", priv_key)
    print(json.dumps({"blind_dir": str(bdir), "total_blind_entries": len(blind_items)}, indent=2))


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--out-dir", default=str(RESULTS_ROOT / "exp7_multiview_repo_pilot"))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("preflight")
    sub.add_parser("reg2")
    rp = sub.add_parser("run_pair")
    rp.add_argument("--pair", type=int, choices=[1, 2], required=True)
    rp.add_argument("--resume", action="store_true")
    sub.add_parser("run_horizontal_control")
    sub.add_parser("build_blind_packet")

    args = p.parse_args()
    {
        "preflight": cmd_preflight,
        "reg2": cmd_reg2,
        "run_pair": cmd_run_pair,
        "run_horizontal_control": cmd_run_horizontal_control,
        "build_blind_packet": cmd_build_blind_packet,
    }[args.cmd](args)


if __name__ == "__main__":
    main()
