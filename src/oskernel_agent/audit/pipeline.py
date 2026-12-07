"""Unified Two-Stage Coverage-Complete Self-Consistent Audit Pipeline & CLI.

Connects:
  Stage 0: Deterministic Coverage-Complete Sharding (`sharding.py` over `repo_coverage`)
  Stage 1: Recall-First Doubt-Store LLM Harvesting (`harvester.py`) + Built-in/External Plugins (`plugins.py`)
  Merge  : Canonical Cross-Source Deduplication (`schema.py`)
  Stage 2: Reserved-Quota Host-Sliced K-Vote Self-Consistency Adjudication (`slicer.py` + `adjudicator.py`)
  Deliver: Judge-Facing HTML + JSON Audit Report (`report.py`)
"""
from __future__ import annotations

import argparse
import json
import tomllib
from pathlib import Path
from typing import Any

from .adjudicator import run_stage2_adjudication
from .guides_loader import guides_manifest, load_guides
from .harvester import compute_usage_cost, run_stage1_harvest
from .plugins import PluginRegistry, SarifExternalPlugin, default_s1_registry
from .report import build_delivery_report, render_judge_html
from .schema import canonical_merge_candidates, filter_stage1_consensus
from .sharding import build_coverage_shards
from .slicer import build_reserved_quota_slices


def run_two_stage_audit(
    repo: Path,
    *,
    kernel_name: str,
    family_id: str,
    track: str,
    domain_note: str,
    out_dir: Path,
    upstream: str,
    api_key: str,
    model: str,
    scope_files: list[str] | None = None,
    stage1_passes: int = 3,
    stage1_min_s1_hits: int = 2,
    stage1_min_m1_hits: int = 2,
    k_votes: int = 3,
    stage1_temperature: float = 0.30,
    stage2_temperature: float = 0.35,
    aggregation_policy: str = "majority",
    include_guides: bool = True,
    use_plugins: bool = True,
    include_builtin_s2s3: bool = False,
    external_sarif_paths: list[Path] | None = None,
    max_lines_per_shard: int = 520,
    max_lines_per_slice: int = 420,
    stage2_batch_size: int = 1,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute the full Dual-Stage Self-Consistent Coverage-Complete Audit pipeline (Dual-SC)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()
    g_manifest = guides_manifest(guides)

    # Stage 0: Deterministic 100%-coverage sharding.
    sharding = build_coverage_shards(
        repo,
        scope_files=scope_files,
        max_lines_per_shard=max_lines_per_shard,
    )
    graph = sharding["graph"]

    # Stage 1A: Deterministic S1 (+ optional S2/S3) plugins.
    plugin_candidates: list[dict[str, Any]] = []
    plugin_counts: dict[str, int] = {}
    if use_plugins:
        reg: PluginRegistry = default_s1_registry(include_builtin_s2s3=include_builtin_s2s3)
        for sp in external_sarif_paths or []:
            reg.register(SarifExternalPlugin(sp))
        plugin_candidates, plugin_counts = reg.run_all(repo, graph, scope_files=sharding["manifest_files"])

    # Stage 1B: Prefix-Cached Multi-Pass Recall-First Doubt-Store LLM Harvesting over all shards.
    stage1 = run_stage1_harvest(
        repo,
        sharding,
        kernel_name=kernel_name,
        track=track,
        domain_note=domain_note,
        out_dir=out_dir / "stage1",
        upstream=upstream,
        api_key=api_key,
        model=model,
        mode="recall_first_doubt_store",
        stage1_passes=stage1_passes,
        include_guides=include_guides,
        include_s2s3=include_builtin_s2s3,
        temperature=stage1_temperature,
        extra_body=extra_body,
        guides=guides,
    )

    # Canonical deduplication, medoid canonical phrasing & Stage-1 consensus gating!
    merged_all = canonical_merge_candidates(
        stage1["candidates"] + plugin_candidates,
        graph=graph,
        total_stage1_passes=stage1_passes,
    )
    merged, dropped_low_freq = filter_stage1_consensus(
        merged_all,
        total_passes=stage1_passes,
        min_s1_hits=stage1_min_s1_hits,
        min_m1_hits=stage1_min_m1_hits,
        always_keep_plugins=True,
    )
    (out_dir / "merged_candidates_all.json").write_text(
        json.dumps(merged_all, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "merged_candidates.json").write_text(
        json.dumps(merged, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "dropped_low_freq_candidates.json").write_text(
        json.dumps(dropped_low_freq, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    # Build reserved-quota host source slices for every merged candidate.
    stage2_inputs: list[dict[str, Any]] = []
    for cand in merged:
        sbundle = build_reserved_quota_slices(
            repo,
            graph,
            cand,
            item_id=cand["candidate_id"],
            max_lines_per_item=max_lines_per_slice,
        )
        stage2_inputs.append({
            "item_id": cand["candidate_id"],
            "family": family_id,
            "language": "rust" if any(f.endswith(".rs") for f in sharding["manifest_files"]) else "c",
            "track": track,
            "candidate": cand,
            "host_supplied_source_slices": sbundle,
        })

    # Stage 2: Independent Host-Sliced K-Vote Self-Consistency Adjudication.
    if stage2_inputs:
        stage2 = run_stage2_adjudication(
            stage2_inputs,
            {family_id: repo.resolve()},
            out_dir=out_dir / "stage2",
            upstream=upstream,
            api_key=api_key,
            model=model,
            k_votes=k_votes,
            batch_size=stage2_batch_size,
            temperature=stage2_temperature,
            include_guides=include_guides,
            legacy_finding_mode=False,
            aggregation_policy=aggregation_policy,
            extra_body=extra_body,
            guides=guides,
        )
    else:
        stage2 = {
            "stage": "stage2_adjudication",
            "k_votes": k_votes,
            "all_batches_completed": True,
            "items": [],
            "batch_logs": [],
            "egress": compute_usage_cost([]),
            "wall_seconds": 0.0,
        }

    # Build final delivery JSON + Judge HTML (for both primary policy and majority comparison).
    delivery = build_delivery_report(
        kernel_name=kernel_name,
        family_id=family_id,
        track=track,
        guides_sha=g_manifest,
        exposure_audit=sharding["exposure_audit"],
        plugin_counts=plugin_counts,
        merged_candidates=merged,
        stage2_result=stage2,
        policy=aggregation_policy,
    )
    html_text = render_judge_html(delivery)
    (out_dir / "delivery.json").write_text(json.dumps(delivery, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out_dir / "report.html").write_text(html_text, encoding="utf-8")

    total_usd = round(stage1["egress"]["usd"] + stage2["egress"]["usd"], 6)
    total_tokens = stage1["egress"]["total_tokens"] + stage2["egress"]["total_tokens"]
    total_reqs = stage1["egress"]["requests"] + stage2["egress"]["requests"]

    return {
        "pipeline": "dual_stage_self_consistent",
        "stage1_passes": stage1_passes,
        "stage2_batch_size": stage2_batch_size,
        "guides_manifest_sha256": g_manifest,
        "exposure_audit": sharding["exposure_audit"],
        "plugin_counts": plugin_counts,
        "merged_candidates_all_count": len(merged_all),
        "merged_candidates_count": len(merged),
        "dropped_low_freq_count": len(dropped_low_freq),
        "stage1": stage1,
        "stage2": stage2,
        "delivery": delivery,
        "total_requests": total_reqs,
        "total_tokens": total_tokens,
        "total_usd": total_usd,
        "total_wall_seconds": round(stage1["wall_seconds"] + stage2["wall_seconds"], 3),
    }


def _load_api_config(config_path: Path) -> tuple[str, str]:
    data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    api = data.get("api") or {}
    return str(api["base_url"]), str(api["key"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run OS Kernel Dual-Stage Self-Consistent S1/M1 Audit (Dual-SC).")
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--name", default="OS Kernel")
    parser.add_argument("--family", default="target_kernel")
    parser.add_argument("--track", default="Track A (OS Competition Kernel)")
    parser.add_argument("--domain-note", default="OS kernel source review.")
    parser.add_argument("--config", type=Path, default=Path("config.toml"))
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--stage1-passes", type=int, default=3)
    parser.add_argument("--k-votes", type=int, default=3)
    parser.add_argument("--stage2-batch-size", type=int, default=1)
    parser.add_argument("--policy", default="majority", choices=("majority", "strict_consensus", "k1_first"))
    parser.add_argument("--include-s2s3", action="store_true")
    parser.add_argument("--sarif", type=Path, action="append", default=[])
    args = parser.parse_args(argv)

    upstream, api_key = _load_api_config(args.config)
    res = run_two_stage_audit(
        args.repo,
        kernel_name=args.name,
        family_id=args.family,
        track=args.track,
        domain_note=args.domain_note,
        out_dir=args.out,
        upstream=upstream,
        api_key=api_key,
        model=args.model,
        stage1_passes=args.stage1_passes,
        k_votes=args.k_votes,
        stage2_batch_size=args.stage2_batch_size,
        aggregation_policy=args.policy,
        include_builtin_s2s3=args.include_s2s3,
        external_sarif_paths=args.sarif,
        extra_body={"thinking": {"type": "disabled"}},
    )
    print(json.dumps({
        "summary_counts": res["delivery"]["summary_counts"],
        "total_requests": res["total_requests"],
        "total_tokens": res["total_tokens"],
        "total_usd": res["total_usd"],
        "report_html": str(args.out / "report.html"),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
