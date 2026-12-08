"""Unified Two-Stage Coverage-Complete Self-Consistent Audit Pipeline & CLI (v4.0).

Connects one canonical, versioned execution path shared by production runs & benchmarks:
  Stage 0  : `FrozenRepoIndex` + `HostCartographer` Submodular Multi-View Units (or Flat Base Shards)
  Stage 1  : Recall-First Doubt-Store LLM Harvesting (`harvester.py`) + Built-in/SARIF Plugins (`plugins.py`)
  Merge    : Permutation-Invariant Constrained Correlation Clustering (`schema.py`)
  Stage 1.5: `GapVerify` Cross-Scope Proof-Obligation Slicer & Scoped Def-Use/Reachability Census (`repo_index.py`)
  Stage 2  : Firewall-Isolated MSPRT / Selective-K2 / Majority Adjudicator (`adjudicator.py`)
  Deliver  : Judge-Facing HTML + JSON Audit Report (`report.py`)
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import tomllib
from pathlib import Path
from typing import Any

from .adjudicator import run_stage2_adjudication
from .cartographer import HostCartographer
from .free_agent import DollarBudget
from .guides_loader import guides_manifest, load_guides
from .harvester import compute_usage_cost, run_stage1_harvest
from .plugins import PluginRegistry, SarifExternalPlugin, default_s1_registry
from .repo_index import FrozenRepoIndex, build_obligation_gap_slice
from .report import build_delivery_report, render_judge_html
from .schema import canonical_merge_candidates, filter_stage1_consensus
from .sharding import build_coverage_shards
from .slicer import build_reserved_quota_slices


@dataclasses.dataclass(frozen=True)
class AuditPipelineConfig:
    """Versioned configuration unifying production `audit/pipeline.py` and experiment runners."""

    schema_version: str = "audit-v4.0"
    discovery_mode: str = "flat"            # "flat" | "multiview_submodular" | "multiview_greedy_v3"
    clustering_mode: str = "correlation"    # "correlation" | "greedy_legacy"
    slicing_mode: str = "reserved_quota"    # "reserved_quota" | "gapverify"
    aggregation_policy: str = "majority"    # "majority" | "strict_consensus" | "k1_first" | "selective_k2" | "msprt"
    enable_symbol_rescue: bool = False
    msprt_alpha_fp: float = 0.08
    msprt_beta_fn: float = 0.10
    max_lines_per_shard: int = 520
    max_lines_per_slice: int = 420
    gapverify_extra_lines: int = 180
    max_vertical_units: int = 6
    max_peer_units: int = 4
    max_lifecycle_units: int = 3

    def config_sha256(self) -> str:
        raw = json.dumps(dataclasses.asdict(self), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    @classmethod
    def v4_default(cls) -> "AuditPipelineConfig":
        """Canonical v4.0 Top-Journal configuration (Submodular Multi-View + Correlation + GapVerify + MSPRT)."""
        return cls(
            schema_version="audit-v4.0",
            discovery_mode="multiview_submodular",
            clustering_mode="correlation",
            slicing_mode="gapverify",
            aggregation_policy="msprt",
            enable_symbol_rescue=True,
            max_lines_per_shard=560,
            max_lines_per_slice=340,
            gapverify_extra_lines=180,
        )


def build_discovery_bundle(
    repo: Path,
    *,
    scope_files: list[str] | None = None,
    config: AuditPipelineConfig | None = None,
    repo_index: FrozenRepoIndex | None = None,
) -> tuple[dict[str, Any], FrozenRepoIndex | None, HostCartographer | None]:
    """Deterministically build Stage-0 discovery units under `config` (single source of truth)."""
    cfg = config or AuditPipelineConfig()
    base_sharding = build_coverage_shards(
        repo,
        scope_files=scope_files,
        max_lines_per_shard=cfg.max_lines_per_shard,
    )
    need_index = cfg.discovery_mode.startswith("multiview") or cfg.slicing_mode == "gapverify" or cfg.enable_symbol_rescue
    idx = repo_index if (repo_index is not None or not need_index) else FrozenRepoIndex(repo)
    if not cfg.discovery_mode.startswith("multiview"):
        return base_sharding, idx, None

    assert idx is not None
    cart = HostCartographer(idx, base_sharding["manifest_files"])
    p_strat = "submodular" if cfg.discovery_mode == "multiview_submodular" else "greedy_v3"
    mv = cart.build_multi_view_units(
        max_lines_per_unit=cfg.max_lines_per_shard,
        max_vertical_units=cfg.max_vertical_units,
        max_peer_units=cfg.max_peer_units,
        max_lifecycle_units=cfg.max_lifecycle_units,
        clean_base_shards=base_sharding["shards"],
        packing_strategy=p_strat,
    )
    bundle = dict(base_sharding)
    bundle["shards"] = mv["shards"]
    bundle["multiview_meta"] = {k: v for k, v in mv.items() if k != "shards"}
    bundle["repo_index"] = idx
    return bundle, idx, cart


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
    discovery_mode: str = "flat",
    clustering_mode: str = "correlation",
    slicing_mode: str = "reserved_quota",
    enable_symbol_rescue: bool = False,
    msprt_alpha_fp: float = 0.08,
    msprt_beta_fn: float = 0.10,
    max_workers: int = 1,
    dollar_cap_usd: float | None = None,
    config: AuditPipelineConfig | None = None,
) -> dict[str, Any]:
    """Execute the unified Coverage-Complete Self-Consistent Audit pipeline (v2–v4)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    cfg = config or AuditPipelineConfig(
        discovery_mode=discovery_mode,
        clustering_mode=clustering_mode,
        slicing_mode=slicing_mode,
        aggregation_policy=aggregation_policy,
        enable_symbol_rescue=enable_symbol_rescue,
        msprt_alpha_fp=msprt_alpha_fp,
        msprt_beta_fn=msprt_beta_fn,
        max_lines_per_shard=max_lines_per_shard,
        max_lines_per_slice=max_lines_per_slice,
    )
    dollar_budget = DollarBudget(dollar_cap_usd, model=model) if dollar_cap_usd is not None else None
    guides = load_guides()
    g_manifest = guides_manifest(guides)
    btext = str((guides.get("baseline") or {}).get("text") or "")

    # Stage 0: Deterministic 100%-coverage discovery units (flat or submodular multi-view).
    sharding, repo_idx, _cart = build_discovery_bundle(repo, scope_files=scope_files, config=cfg)
    graph = sharding["graph"]

    # Stage 1A: Deterministic S1 (+ optional S2/S3) plugins.
    plugin_candidates: list[dict[str, Any]] = []
    plugin_counts: dict[str, int] = {}
    if use_plugins:
        reg: PluginRegistry = default_s1_registry(include_builtin_s2s3=include_builtin_s2s3)
        for sp in external_sarif_paths or []:
            reg.register(SarifExternalPlugin(sp))
        plugin_candidates, plugin_counts = reg.run_all(repo, graph, scope_files=sharding["manifest_files"])

    # Stage 1B: Prefix-Cached Recall-First Doubt-Store LLM Harvesting over all units.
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
        max_workers=max_workers,
        guides=guides,
        dollar_budget=dollar_budget,
        repo_index=repo_idx,
    )

    # Canonical deduplication (permutation-invariant constrained correlation clustering by default).
    merged_all = canonical_merge_candidates(
        stage1["candidates"] + plugin_candidates,
        graph=graph,
        total_stage1_passes=stage1_passes,
        clustering_mode=cfg.clustering_mode,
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

    # Stage 1.5: Build host source slices (Reserved-Quota or GapVerify Cross-Scope + Census).
    stage2_inputs: list[dict[str, Any]] = []
    lang = "rust" if any(f.endswith(".rs") for f in sharding["manifest_files"]) else "c"
    for cand in merged:
        if cfg.slicing_mode == "gapverify" and repo_idx is not None:
            sbundle = build_obligation_gap_slice(
                repo,
                cand,
                scope_graph=graph,
                repo_index=repo_idx,
                baseline_guide_text=btext,
                track=track,
                base_max_lines=cfg.max_lines_per_slice,
                extra_budget_lines=cfg.gapverify_extra_lines,
            )
        else:
            sbundle = build_reserved_quota_slices(
                repo,
                graph,
                cand,
                item_id=cand["candidate_id"],
                max_lines_per_item=cfg.max_lines_per_slice,
            )
        stage2_inputs.append({
            "item_id": cand["candidate_id"],
            "family": family_id,
            "language": lang,
            "track": track,
            "candidate": cand,
            "host_supplied_source_slices": sbundle,
        })

    # Stage 2: Independent Host-Sliced K-Vote Self-Consistency / MSPRT Adjudication.
    eff_pol = cfg.aggregation_policy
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
            aggregation_policy=eff_pol,
            selective_k2=(eff_pol == "selective_k2"),
            msprt_early_stop=(eff_pol == "msprt"),
            msprt_alpha_fp=cfg.msprt_alpha_fp,
            msprt_beta_fn=cfg.msprt_beta_fn,
            repo_index_by_family={family_id: repo_idx} if (cfg.enable_symbol_rescue and repo_idx is not None) else None,
            dollar_budget=dollar_budget,
            max_workers=max_workers,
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

    # Build final delivery JSON + Judge HTML.
    delivery = build_delivery_report(
        kernel_name=kernel_name,
        family_id=family_id,
        track=track,
        guides_sha=g_manifest,
        exposure_audit=sharding["exposure_audit"],
        plugin_counts=plugin_counts,
        merged_candidates=merged,
        stage2_result=stage2,
        policy=eff_pol,
    )
    html_text = render_judge_html(delivery)
    (out_dir / "delivery.json").write_text(json.dumps(delivery, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out_dir / "report.html").write_text(html_text, encoding="utf-8")

    total_usd = round(stage1["egress"]["usd"] + stage2["egress"]["usd"], 6)
    total_tokens = stage1["egress"]["total_tokens"] + stage2["egress"]["total_tokens"]
    total_reqs = stage1["egress"]["requests"] + stage2["egress"]["requests"]

    return {
        "pipeline": "dual_stage_self_consistent",
        "pipeline_config": dataclasses.asdict(cfg),
        "pipeline_config_sha256": cfg.config_sha256(),
        "stage1_passes": stage1_passes,
        "stage2_batch_size": stage2_batch_size,
        "guides_manifest_sha256": g_manifest,
        "exposure_audit": sharding["exposure_audit"],
        "multiview_meta": sharding.get("multiview_meta"),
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


def run_v4_audit(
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
    stage1_passes: int = 1,
    k_votes: int = 3,
    include_builtin_s2s3: bool = True,
    max_workers: int = 1,
    dollar_cap_usd: float | None = None,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convenience entry point running the canonical v4.0 algorithmic suite end-to-end."""
    return run_two_stage_audit(
        repo,
        kernel_name=kernel_name,
        family_id=family_id,
        track=track,
        domain_note=domain_note,
        out_dir=out_dir,
        upstream=upstream,
        api_key=api_key,
        model=model,
        scope_files=scope_files,
        stage1_passes=stage1_passes,
        stage1_min_s1_hits=1,
        stage1_min_m1_hits=1,
        stage1_temperature=0.0,
        k_votes=k_votes,
        include_builtin_s2s3=include_builtin_s2s3,
        max_workers=max_workers,
        dollar_cap_usd=dollar_cap_usd,
        extra_body=extra_body,
        config=AuditPipelineConfig.v4_default(),
    )


def _load_api_config(config_path: Path) -> tuple[str, str]:
    data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    api = data.get("api") or {}
    return str(api["base_url"]), str(api["key"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run OS Kernel Multi-View Self-Consistent Audit Pipeline (v4.0).")
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--name", default="OS Kernel")
    parser.add_argument("--family", default="target_kernel")
    parser.add_argument("--track", default="Track A (OS Competition Kernel)")
    parser.add_argument("--domain-note", default="OS kernel source review.")
    parser.add_argument("--config", type=Path, default=Path("config.toml"))
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--scope-file", action="append", default=None, help="Repeatable relative file path to restrict audit scope.")
    parser.add_argument("--stage1-passes", type=int, default=1)
    parser.add_argument("--stage1-temperature", type=float, default=None)
    parser.add_argument("--k-votes", type=int, default=3)
    parser.add_argument("--stage2-batch-size", type=int, default=1)
    parser.add_argument("--max-workers", type=int, default=1)
    parser.add_argument("--max-lines-per-shard", type=int, default=560)
    parser.add_argument("--max-lines-per-slice", type=int, default=340)
    parser.add_argument("--dollar-cap-usd", type=float, default=None)
    parser.add_argument("--discovery-mode", default="multiview_submodular", choices=("flat", "multiview_submodular", "multiview_greedy_v3"))
    parser.add_argument("--clustering-mode", default="correlation", choices=("correlation", "greedy_legacy"))
    parser.add_argument("--slicing-mode", default="gapverify", choices=("reserved_quota", "gapverify"))
    parser.add_argument("--policy", default="msprt", choices=("majority", "strict_consensus", "k1_first", "selective_k2", "msprt"))
    parser.add_argument("--enable-symbol-rescue", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--include-s2s3", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--sarif", type=Path, action="append", default=[])
    args = parser.parse_args(argv)

    upstream, api_key = _load_api_config(args.config)
    s1_temp = (
        float(args.stage1_temperature)
        if args.stage1_temperature is not None
        else (0.0 if args.stage1_passes <= 1 else 0.30)
    )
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
        scope_files=args.scope_file,
        stage1_passes=args.stage1_passes,
        stage1_min_s1_hits=1 if args.stage1_passes <= 1 else 2,
        stage1_min_m1_hits=1 if args.stage1_passes <= 1 else 2,
        stage1_temperature=s1_temp,
        k_votes=args.k_votes,
        stage2_batch_size=args.stage2_batch_size,
        max_lines_per_shard=args.max_lines_per_shard,
        max_lines_per_slice=args.max_lines_per_slice,
        max_workers=args.max_workers,
        dollar_cap_usd=args.dollar_cap_usd,
        aggregation_policy=args.policy,
        discovery_mode=args.discovery_mode,
        clustering_mode=args.clustering_mode,
        slicing_mode=args.slicing_mode,
        enable_symbol_rescue=args.enable_symbol_rescue,
        include_builtin_s2s3=args.include_s2s3,
        external_sarif_paths=args.sarif,
        extra_body={"thinking": {"type": "disabled"}},
    )
    print(json.dumps({
        "pipeline_config_sha256": res["pipeline_config_sha256"],
        "summary_counts": res["delivery"]["summary_counts"],
        "total_requests": res["total_requests"],
        "total_tokens": res["total_tokens"],
        "total_usd": res["total_usd"],
        "report_html": str(args.out / "report.html"),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
