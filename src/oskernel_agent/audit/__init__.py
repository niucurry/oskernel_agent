"""Coverage-Complete, Baseline-Calibrated, Self-Consistent OS Kernel Audit subsystem.

Implements:
  - Sashiko-style version-pinned markdown guides (`taxonomy_guide.md`,
    `baseline_knowledge.md`, `false_positive_guide.md`)
  - Deterministic 100%-coverage sharding over `repo_coverage` symbol graphs
  - Pluggable candidate harvesters (S1 hardcode/stub built-ins + SARIF/JSON S2/S3 plugins)
  - Stage-1 Recall-First Doubt-Store LLM harvesting ("有疑问的先存起来")
  - Reserved-Quota Host Source Slicer v2 (mixed-case macros + IDF peer ranking)
  - Stage-2 Independent Host-Sliced K-Vote Self-Consistency Adjudicator
  - Rigorous multi-run stability & accuracy metrics + judge-facing HTML/JSON reports
"""
from .adjudicator import (
    aggregate_msprt_votes,
    aggregate_self_consistency_votes,
    compute_host_corroboration_prior,
    compute_vote_grounding_score,
    msprt_should_stop,
    run_stage2_adjudication,
)
from .cartographer import (
    HostCartographer,
    compute_peer_deviance_profile,
    solve_exact_bundle_cover,
    solve_submodular_multiview_cover,
)
from .guides_loader import guides_manifest, load_guides, render_guides_for_prompt
from .harvester import compute_usage_cost, run_stage1_harvest
from .metrics import (
    calibrate_conformal_risk_control,
    calibrate_learn_then_test_fdr,
    calibrate_report_fdp_envelope_crc,
    compute_fixed_pool_verdict_stability,
    compute_multi_run_recovery_consistency,
    compute_pairwise_jaccard,
    evaluate_fixed_pool_adjudication,
    evaluate_run_against_gold,
    hungarian_max_weight_matching,
)
from .pipeline import AuditPipelineConfig, build_discovery_bundle, run_two_stage_audit, run_v4_audit
from .plugins import (
    AuditPlugin,
    BuiltInS2S3StaticPlugin,
    HardcodeIntegrityPlugin,
    PluginRegistry,
    SarifExternalPlugin,
    StaticS1StubPlugin,
    default_s1_registry,
)
from .repo_index import FrozenRepoIndex, build_obligation_gap_slice, discover_active_local_cargo_crates
from .report import build_delivery_report, render_judge_html
from .schema import (
    canonical_merge_candidates,
    correlation_cluster_candidates,
    filter_stage1_consensus,
    items_match_canonically,
    normalize_taxonomy,
)
from .sharding import build_coverage_shards, render_shard_for_prompt
from .slicer import build_reserved_quota_slices, check_slice_span, render_slice_bundle
from .symbol_fallback import build_audit_symbol_graph

__all__ = [
    "AuditPipelineConfig",
    "AuditPlugin",
    "BuiltInS2S3StaticPlugin",
    "FrozenRepoIndex",
    "HardcodeIntegrityPlugin",
    "HostCartographer",
    "PluginRegistry",
    "SarifExternalPlugin",
    "StaticS1StubPlugin",
    "aggregate_msprt_votes",
    "aggregate_self_consistency_votes",
    "build_coverage_shards",
    "build_delivery_report",
    "build_discovery_bundle",
    "build_obligation_gap_slice",
    "build_reserved_quota_slices",
    "calibrate_conformal_risk_control",
    "calibrate_learn_then_test_fdr",
    "calibrate_report_fdp_envelope_crc",
    "canonical_merge_candidates",
    "check_slice_span",
    "compute_fixed_pool_verdict_stability",
    "compute_host_corroboration_prior",
    "compute_multi_run_recovery_consistency",
    "compute_pairwise_jaccard",
    "compute_peer_deviance_profile",
    "compute_usage_cost",
    "compute_vote_grounding_score",
    "correlation_cluster_candidates",
    "default_s1_registry",
    "discover_active_local_cargo_crates",
    "evaluate_fixed_pool_adjudication",
    "evaluate_run_against_gold",
    "filter_stage1_consensus",
    "guides_manifest",
    "hungarian_max_weight_matching",
    "items_match_canonically",
    "load_guides",
    "msprt_should_stop",
    "normalize_taxonomy",
    "render_guides_for_prompt",
    "render_judge_html",
    "render_shard_for_prompt",
    "render_slice_bundle",
    "run_stage1_harvest",
    "run_stage2_adjudication",
    "run_two_stage_audit",
    "run_v4_audit",
    "solve_exact_bundle_cover",
    "solve_submodular_multiview_cover",
]
