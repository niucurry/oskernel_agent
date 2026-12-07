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
from .adjudicator import aggregate_self_consistency_votes, run_stage2_adjudication
from .guides_loader import guides_manifest, load_guides, render_guides_for_prompt
from .harvester import compute_usage_cost, run_stage1_harvest
from .metrics import (
    compute_fixed_pool_verdict_stability,
    compute_multi_run_recovery_consistency,
    compute_pairwise_jaccard,
    evaluate_fixed_pool_adjudication,
    evaluate_run_against_gold,
)
from .pipeline import run_two_stage_audit
from .plugins import (
    AuditPlugin,
    BuiltInS2S3StaticPlugin,
    HardcodeIntegrityPlugin,
    PluginRegistry,
    SarifExternalPlugin,
    StaticS1StubPlugin,
    default_s1_registry,
)
from .report import build_delivery_report, render_judge_html
from .schema import (
    canonical_merge_candidates,
    filter_stage1_consensus,
    items_match_canonically,
    normalize_taxonomy,
)
from .sharding import build_coverage_shards, render_shard_for_prompt
from .slicer import build_reserved_quota_slices, check_slice_span, render_slice_bundle
from .symbol_fallback import build_audit_symbol_graph

__all__ = [
    "AuditPlugin",
    "BuiltInS2S3StaticPlugin",
    "HardcodeIntegrityPlugin",
    "PluginRegistry",
    "SarifExternalPlugin",
    "StaticS1StubPlugin",
    "aggregate_self_consistency_votes",
    "build_coverage_shards",
    "build_delivery_report",
    "build_reserved_quota_slices",
    "canonical_merge_candidates",
    "check_slice_span",
    "compute_fixed_pool_verdict_stability",
    "compute_multi_run_recovery_consistency",
    "compute_pairwise_jaccard",
    "compute_usage_cost",
    "default_s1_registry",
    "evaluate_fixed_pool_adjudication",
    "evaluate_run_against_gold",
    "filter_stage1_consensus",
    "guides_manifest",
    "items_match_canonically",
    "load_guides",
    "normalize_taxonomy",
    "render_guides_for_prompt",
    "render_judge_html",
    "render_shard_for_prompt",
    "render_slice_bundle",
    "run_stage1_harvest",
    "run_stage2_adjudication",
    "run_two_stage_audit",
]
