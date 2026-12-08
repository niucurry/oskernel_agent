"""Phase-5/v4 Paper-Grade Multi-Subsystem Controlled Validation Runner.

Supports reproducible, version-hashed live evaluations & zero-API-cost fault-injection
rehearsals across C & Rust OS kernel subsystems:
  1. `gate_s2_sc7_6files`: 6 unseen C files (2,217 LOC) in SC7 (`file.c`, `fifo.c`,
     `pipe.c`, `vfs_vfat.c`, `namespace.c`, `thread.c`).
  2. `large_l1_mossos_18files`: 18 Rust files (5,792 LOC) in MossOS (Syscall/VFS/Pseudofs/TTY).
  3. `large_l2_sc7_14files`: 14 unseen C files (7,487 LOC) in SC7 (VFS/FS/Pipe/FIFO/Proc/Signal/NS).

Explicit, SHA-256-versioned treatment & ablation arms (zero silent aliasing):
  - `strong_single_agent`     : Unconstrained single-agent baseline with shared relational index
                                (`query_relations`), incremental draft store, and dollar fuse.
  - `horizontal_flat_v31`     : Flat shards + Greedy Legacy merge + GapVerify + Selective-K2.
  - `multiview_v34`           : Greedy-v3 Multi-View + Greedy Legacy merge + GapVerify + Selective-K2
                                (legacy names `multiview_v31..v33` map explicitly with `canonical_arm="multiview_v34"`).
  - `horizontal_flat_v4_msprt`: Flat shards + Correlation Clustering + GapVerify v4 + MSPRT.
  - `multiview_v4_selective_k2`: Submodular Multi-View + Correlation Clustering + GapVerify v4 + Selective-K2.
  - `multiview_v4_msprt`      : Full canonical v4.0 suite (Submodular Multi-View + Correlation + GapVerify v4 + MSPRT).

Subcommands:
  - `run_suite`   : Run selected arms with per-arm dollar fuse, strict completion gating,
                    journal-preserving `--resume`, full scored-pool export, and ledger reconciliation.
  - `build_blind` : Sealed, permutation-invariant blind-audit packet builder using Correlation Clustering
                    (excluding incomplete attempts unless `--include-incomplete`, refusing silent overwrite).
  - `rehearse`    : Zero-API-cost 4-worker multi-fault release-gate rehearsal (format retry, bare `[]`,
                    symbol rescue, missing usage retention, local RequestBudget denial, provider 402,
                    interrupted `--resume`, and byte-identical blind-packet rebuild).
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import random
import re
import sys
import threading
import time
import tomllib
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
from oskernel_agent.audit.guides_loader import guides_manifest, load_guides
from oskernel_agent.audit.harvester import run_stage1_harvest
from oskernel_agent.audit.metrics import parse_span
from oskernel_agent.audit.pipeline import AuditPipelineConfig, build_discovery_bundle
from oskernel_agent.audit.plugins import default_s1_registry
from oskernel_agent.audit.repo_index import FrozenRepoIndex, build_obligation_gap_slice
from oskernel_agent.audit.report import build_delivery_report, render_judge_html
from oskernel_agent.audit.schema import (
    canonical_merge_candidates,
    candidate_digest,
    correlation_cluster_candidates,
)
from oskernel_agent.audit.sharding import build_coverage_shards
import catalog

DEFAULT_MODEL = "deepseek-flash"
DEFAULT_EXTRA_BODY = {"thinking": {"type": "disabled"}, "response_format": {"type": "json_object"}}
DEFAULT_ARM_FUSE_USD = 0.45
DEFAULT_STRONG_AGENT_FUSE_USD = 0.28


def _mossos_18_manifest(ms_repo: Path) -> list[str]:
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


SUITES: dict[str, dict[str, Any]] = {
    "gate_s2_sc7_6files": {
        "family": "sc7",
        "language": "c",
        "kernel_name": "SC7-VFS-IPC-6",
        "track": "Track A (OS Competition Monolithic C Kernel)",
        "domain_note": "C 语言宏内核 VFS 文件表与读写分派、管道/命名管道（pipe/fifo）、VFAT 适配、命名空间与线程子系统源码审计。",
        "manifest_fn": lambda _r: [
            "kernel/fs/file.c",
            "kernel/fs/fifo.c",
            "kernel/fs/pipe.c",
            "kernel/fs/vfs_vfat.c",
            "kernel/namespace.c",
            "kernel/thread.c",
        ],
        "max_turns_single": 38,
        "max_lines_per_unit": 520,
        "max_vertical_units": 4,
        "max_peer_units": 2,
        "max_lifecycle_units": 2,
    },
    "large_l1_mossos_18files": {
        "family": "mossos",
        "language": "rust",
        "kernel_name": "MossOS-VFS-TTY-18",
        "track": "Track A (OS Competition Modular Monolithic Kernel)",
        "domain_note": "Rust 模块化宏内核系统调用分派、VFS 文件转发、伪文件系统设备抽象与终端/伪终端（TTY/PTY/行规程）多层级子系统源码审计。",
        "manifest_fn": _mossos_18_manifest,
        "max_turns_single": 42,
        "max_lines_per_unit": 560,
        "max_vertical_units": 6,
        "max_peer_units": 4,
        "max_lifecycle_units": 3,
    },
    "large_l2_sc7_14files": {
        "family": "sc7",
        "language": "c",
        "kernel_name": "SC7-VFS-FS-Signal-Proc-14",
        "track": "Track A (OS Competition Monolithic C Kernel)",
        "domain_note": "C 语言宏内核 VFS 文件系统层（file/fs/inode/vfs_ext4/vfs_vfat/bio/blockdev）、IPC（pipe/fifo）、procfs、信号处理、控制台与命名空间/线程多层级子系统源码审计。",
        "manifest_fn": lambda _r: [
            "kernel/fs/file.c",
            "kernel/fs/fs.c",
            "kernel/fs/inode.c",
            "kernel/fs/vfs_ext4.c",
            "kernel/fs/vfs_vfat.c",
            "kernel/fs/fifo.c",
            "kernel/fs/pipe.c",
            "kernel/fs/bio.c",
            "kernel/fs/blockdev.c",
            "kernel/procfs.c",
            "kernel/signal.c",
            "kernel/namespace.c",
            "kernel/thread.c",
            "kernel/console.c",
        ],
        "max_turns_single": 45,
        "max_lines_per_unit": 560,
        "max_vertical_units": 6,
        "max_peer_units": 4,
        "max_lifecycle_units": 3,
    },
}

LEGACY_ARM_ALIASES: dict[str, str] = {
    "multiview_v31": "multiview_v34",
    "multiview_v32": "multiview_v34",
    "multiview_v33": "multiview_v34",
}

PIPELINE_ARM_CONFIGS: dict[str, AuditPipelineConfig] = {
    "horizontal_flat_v31": AuditPipelineConfig(
        schema_version="audit-v3.1",
        discovery_mode="flat",
        clustering_mode="greedy_legacy",
        slicing_mode="gapverify",
        aggregation_policy="selective_k2",
        enable_symbol_rescue=True,
        max_lines_per_shard=560,
        max_lines_per_slice=320,
        gapverify_extra_lines=260,
    ),
    "multiview_v34": AuditPipelineConfig(
        schema_version="audit-v3.4",
        discovery_mode="multiview_greedy_v3",
        clustering_mode="greedy_legacy",
        slicing_mode="gapverify",
        aggregation_policy="selective_k2",
        enable_symbol_rescue=True,
        max_lines_per_shard=560,
        max_lines_per_slice=320,
        gapverify_extra_lines=260,
    ),
    "horizontal_flat_v4_msprt": AuditPipelineConfig(
        schema_version="audit-v4.0",
        discovery_mode="flat",
        clustering_mode="correlation",
        slicing_mode="gapverify",
        aggregation_policy="msprt",
        enable_symbol_rescue=True,
        max_lines_per_shard=560,
        max_lines_per_slice=340,
        gapverify_extra_lines=180,
    ),
    "multiview_v4_selective_k2": AuditPipelineConfig(
        schema_version="audit-v4.0",
        discovery_mode="multiview_submodular",
        clustering_mode="correlation",
        slicing_mode="gapverify",
        aggregation_policy="selective_k2",
        enable_symbol_rescue=True,
        max_lines_per_shard=560,
        max_lines_per_slice=340,
        gapverify_extra_lines=180,
    ),
    "multiview_v4_msprt": AuditPipelineConfig.v4_default(),
}

ALL_VALID_ARMS: tuple[str, ...] = (
    "strong_single_agent",
    *PIPELINE_ARM_CONFIGS.keys(),
    *LEGACY_ARM_ALIASES.keys(),
)


def resolve_arm_config(arm_name: str, suite_cfg: dict[str, Any]) -> tuple[str, AuditPipelineConfig | None]:
    """Resolve an arm name to `(canonical_arm_name, AuditPipelineConfig | None)`."""
    if arm_name == "strong_single_agent":
        return "strong_single_agent", None
    canonical = LEGACY_ARM_ALIASES.get(arm_name, arm_name)
    if canonical not in PIPELINE_ARM_CONFIGS:
        raise ValueError(f"Unknown arm: {arm_name!r}; expected one of {sorted(ALL_VALID_ARMS)}")
    base_cfg = PIPELINE_ARM_CONFIGS[canonical]
    cfg = dataclasses.replace(
        base_cfg,
        max_lines_per_shard=int(suite_cfg.get("max_lines_per_unit", base_cfg.max_lines_per_shard)),
        max_vertical_units=int(suite_cfg.get("max_vertical_units", base_cfg.max_vertical_units)),
        max_peer_units=int(suite_cfg.get("max_peer_units", base_cfg.max_peer_units)),
        max_lifecycle_units=int(suite_cfg.get("max_lifecycle_units", base_cfg.max_lifecycle_units)),
    )
    return canonical, cfg


def _load_api_config(config_path: Path | None = None) -> tuple[str, str]:
    p = config_path or (AGENT_DIR / "config.toml")
    cfg = tomllib.loads(p.read_text(encoding="utf-8"))
    api = cfg["api"]
    return str(api["base_url"]).rstrip("/"), str(api["key"]).strip()


def _query_cny_balance(base_url: str, api_key: str) -> float | None:
    if not api_key or api_key == "mock" or "api.deepseek.com" not in (base_url or "").lower():
        return None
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


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _archive_existing_arm_dir(arm_dir: Path) -> Path | None:
    """Preserve an interrupted/partial arm directory (and its RequestBudget journals) before retry."""
    if not arm_dir.exists():
        return None
    k = 1
    while True:
        dst = arm_dir.parent / f"{arm_dir.name}.incomplete_attempt_{k}"
        if not dst.exists():
            arm_dir.rename(dst)
            return dst
        k += 1


def _is_arm_completed_cleanly(prev: dict[str, Any]) -> bool:
    """Strict completion predicate for `--resume` and `build_blind` (never accepts partial Stage 1/2).

    Explicit `arm_completed_cleanly` is always authoritative (never overridden by legacy heuristics).
    """
    if "arm_completed_cleanly" in prev:
        return prev["arm_completed_cleanly"] is True
    # Backward compatibility ONLY for historical Phase-5 summaries lacking `arm_completed_cleanly`:
    if prev.get("arm") == "strong_single_agent":
        return bool(
            prev.get("submitted_cleanly")
            and not prev.get("truncated_by_safety_fuse")
            and not str(prev.get("stop_reason") or "").startswith(("billing_402", "api_error", "request_budget"))
            and (prev.get("egress_reconciliation") or {}).get("ledger_reconciled", True)
        )
    return bool(
        prev.get("all_stage1_completed")
        and prev.get("all_stage2_completed")
        and not prev.get("aborted_on_billing_error")
        and not prev.get("aborted_on_dollar_cap")
        and not prev.get("aborted_on_request_budget")
        and int(prev.get("incomplete_items_count") or 0) == 0
        and (prev.get("stage1_reconciliation") or {}).get("ledger_reconciled", True)
        and (prev.get("stage2_reconciliation") or {}).get("ledger_reconciled", True)
    )


def _validate_resume_provenance(
    prev_doc: dict[str, Any],
    *,
    suite_name: str,
    family: str,
    model: str,
    repo_tree_sha: str,
    guides_sha: dict[str, Any],
    manifest: list[str],
) -> None:
    """Refuse `--resume` if suite-level model, repo tree, manifest, or guides changed."""
    checks = [
        ("suite", prev_doc.get("suite"), suite_name),
        ("family", prev_doc.get("family"), family),
        ("model", prev_doc.get("model"), model),
        ("repo_tree_sha256", prev_doc.get("repo_tree_sha256"), repo_tree_sha),
        ("guides_manifest_sha256", prev_doc.get("guides_manifest_sha256"), guides_sha),
        ("manifest_files", prev_doc.get("manifest_files"), manifest),
    ]
    mismatches = [
        f"{field}: stored={old!r} != current={cur!r}"
        for field, old, cur in checks
        if old != cur
    ]
    if mismatches:
        raise ValueError(
            "Refusing --resume into tag with mismatched suite provenance ("
            + "; ".join(mismatches)
            + "); launch with a fresh --tag instead."
        )


def _validate_resume_arm_identity(
    arm_name: str,
    prev_arm: dict[str, Any],
    *,
    canonical_arm: str,
    cfg: AuditPipelineConfig | None,
    model: str,
    repo_tree_sha: str,
    guides_sha: dict[str, Any],
    manifest: list[str],
    strong_max_turns: int,
    strong_fuse_usd: float,
) -> None:
    """Refuse `--resume` reuse if an arm's treatment configuration or provenance drifted."""
    mismatches: list[str] = []
    if prev_arm.get("canonical_arm", prev_arm.get("arm")) != canonical_arm:
        mismatches.append(f"canonical_arm: stored={prev_arm.get('canonical_arm')!r} != current={canonical_arm!r}")
    if cfg is not None:
        if prev_arm.get("pipeline_config_sha256") != cfg.config_sha256():
            mismatches.append(
                f"pipeline_config_sha256: stored={prev_arm.get('pipeline_config_sha256')!r} != current={cfg.config_sha256()!r}"
            )
    else:
        if "max_turns_configured" in prev_arm and int(prev_arm["max_turns_configured"]) != int(strong_max_turns):
            mismatches.append(
                f"max_turns_configured: stored={prev_arm['max_turns_configured']!r} != current={strong_max_turns!r}"
            )
        if "safety_fuse_usd" in prev_arm and abs(float(prev_arm["safety_fuse_usd"]) - float(strong_fuse_usd)) > 1e-9:
            mismatches.append(
                f"safety_fuse_usd: stored={prev_arm['safety_fuse_usd']!r} != current={strong_fuse_usd!r}"
            )
    for fld, cur in (
        ("model", model),
        ("repo_tree_sha256", repo_tree_sha),
        ("guides_manifest_sha256", guides_sha),
        ("manifest_files", manifest),
    ):
        if fld in prev_arm and prev_arm[fld] != cur:
            mismatches.append(f"{fld}: stored={prev_arm[fld]!r} != current={cur!r}")
    if mismatches:
        raise ValueError(
            f"Refusing --resume on arm `{arm_name}` with mismatched treatment provenance ("
            + "; ".join(mismatches)
            + "); launch with a fresh --tag instead."
        )


def run_pipeline_arm(
    *,
    arm_name: str,
    canonical_arm: str,
    cfg: AuditPipelineConfig,
    run_dir: Path,
    suite_cfg: dict[str, Any],
    repo: Path,
    repo_idx: FrozenRepoIndex,
    manifest: list[str],
    base_url: str,
    api_key: str,
    guides: dict[str, Any],
    model: str = DEFAULT_MODEL,
    max_workers: int = 4,
    arm_fuse_usd: float = DEFAULT_ARM_FUSE_USD,
    stage1_max_requests: int | None = None,
    stage2_max_requests: int | None = None,
    stage1_timeout: int = 75,
    stage2_timeout: int = 60,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute one version-hashed pipeline arm with full scored-pool export & ledger reconciliation."""
    archived_prev = _archive_existing_arm_dir(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    fam = suite_cfg["family"]
    lang = suite_cfg["language"]
    track = suite_cfg["track"]
    btext = str((guides.get("baseline") or {}).get("text") or "")
    eff_extra = DEFAULT_EXTRA_BODY if extra_body is None else extra_body
    dollar_fuse = DollarBudget(max_usd=arm_fuse_usd, model=model) if arm_fuse_usd > 0 else None

    harvest_bundle, _idx, _cart = build_discovery_bundle(
        repo,
        scope_files=manifest,
        config=cfg,
        repo_index=repo_idx,
    )
    scope_graph = harvest_bundle["graph"]
    if harvest_bundle.get("multiview_meta"):
        _write_json(run_dir / "multiview_units_meta.json", harvest_bundle["multiview_meta"])

    s1 = run_stage1_harvest(
        repo,
        harvest_bundle,
        kernel_name=suite_cfg["kernel_name"],
        track=track,
        domain_note=suite_cfg["domain_note"],
        out_dir=run_dir / "stage1",
        upstream=base_url,
        api_key=api_key,
        model=model,
        mode="recall_first_doubt_store",
        stage1_passes=1,
        temperature=0.0,
        include_guides=True,
        include_s2s3=True,
        max_requests=stage1_max_requests,
        max_completion_tokens=4096,
        extra_body=eff_extra,
        timeout=stage1_timeout,
        max_workers=max_workers,
        guides=guides,
        dollar_budget=dollar_fuse,
        repo_index=repo_idx,
    )

    plug_reg = default_s1_registry(include_builtin_s2s3=True)
    plug_cands, plug_counts = plug_reg.run_all(repo, scope_graph, scope_files=manifest)
    merged_pool = canonical_merge_candidates(
        list(s1["candidates"]) + list(plug_cands),
        graph=scope_graph,
        total_stage1_passes=1,
        clustering_mode=cfg.clustering_mode,
    )
    _write_json(run_dir / "stage1_merged_pool.json", merged_pool)

    # Skip Stage 2 if Stage 1 aborted on billing, dollar fuse, or local request budget!
    s1_aborted = bool(
        s1.get("aborted_on_billing_error")
        or s1.get("aborted_on_dollar_cap")
        or s1.get("aborted_on_request_budget")
    )
    s2_items: list[dict[str, Any]] = []
    if not s1_aborted:
        for idx_i, c in enumerate(merged_pool, start=1):
            iid = str(c.get("candidate_id") or f"cand-{idx_i:03d}")
            sl = build_obligation_gap_slice(
                repo,
                c,
                scope_graph=scope_graph,
                repo_index=repo_idx,
                baseline_guide_text=btext,
                track=track,
                base_max_lines=cfg.max_lines_per_slice,
                extra_budget_lines=cfg.gapverify_extra_lines,
            )
            s2_items.append({
                "item_id": iid,
                "family": fam,
                "language": lang,
                "track": track,
                "candidate": c,
                "host_supplied_source_slices": sl,
            })

    if s2_items:
        s2 = run_stage2_adjudication(
            s2_items,
            {fam: repo},
            out_dir=run_dir / "stage2",
            upstream=base_url,
            api_key=api_key,
            model=model,
            k_votes=3,
            batch_size=1,
            temperature=0.35,
            include_guides=True,
            aggregation_policy=cfg.aggregation_policy,
            selective_k2=(cfg.aggregation_policy == "selective_k2"),
            msprt_early_stop=(cfg.aggregation_policy == "msprt"),
            msprt_alpha_fp=cfg.msprt_alpha_fp,
            msprt_beta_fn=cfg.msprt_beta_fn,
            repo_index_by_family={fam: repo_idx} if cfg.enable_symbol_rescue else None,
            dollar_budget=dollar_fuse,
            max_requests=stage2_max_requests,
            max_completion_tokens=950,
            extra_body=eff_extra,
            timeout=stage2_timeout,
            max_workers=max_workers,
            guides=guides,
        )
    else:
        s2 = {
            "stage": "stage2_adjudication",
            "model": model,
            "k_votes": 3,
            "all_batches_completed": not s1_aborted,
            "aborted_on_billing_error": bool(s1.get("aborted_on_billing_error")),
            "aborted_on_dollar_cap": bool(s1.get("aborted_on_dollar_cap")),
            "aborted_on_request_budget": bool(s1.get("aborted_on_request_budget")),
            "request_budget_stop_reason": str(s1.get("request_budget_stop_reason") or ""),
            "incomplete_items_count": 0,
            "saved_votes_k2": 0,
            "rescue_calls": 0,
            "items": [],
            "batch_logs": [],
            "egress": {
                "requests": 0,
                "known_usage_requests": 0,
                "unknown_usage_requests": 0,
                "prompt_cache_hit_tokens": 0,
                "prompt_cache_miss_tokens": 0,
                "prompt_tokens_total": 0,
                "completion_tokens_total": 0,
                "total_tokens": 0,
                "peak_prompt_tokens": 0,
                "usd": 0.0,
            },
            "egress_reconciliation": {
                "proxy_total_records": 0,
                "proxy_forwarded_attempts": 0,
                "proxy_local_refusals": 0,
                "local_refusal_reasons": [],
                "recorded_usages_count": 0,
                "budget_reservations_used": 0,
                "budget_denied_requests": 0,
                "budget_halted": False,
                "ledger_reconciled": True,
            },
            "wall_seconds": 0.0,
        }

    # Export FULL adjudicated scored pool for downstream CRC / LTT calibration (all merged items!).
    scored_pool: list[dict[str, Any]] = []
    emitted_all: list[dict[str, Any]] = []
    for it in s2["items"]:
        scored_entry = {
            "item_id": it["item_id"],
            "taxonomy_class": it["candidate"].get("taxonomy_class", ""),
            "subtype": it["candidate"].get("subtype", ""),
            "location": it["candidate"].get("location", ""),
            "enclosing_symbol": it["candidate"].get("enclosing_symbol", ""),
            "title": it["candidate"].get("title", ""),
            "primary_policy": it.get("primary_policy", cfg.aggregation_policy),
            "decision": it["decision"],
            "effective_verdict": it["effective_verdict"],
            "prior_p_valid": it.get("prior_p_valid"),
            "posterior_p_valid": it.get("posterior_p_valid"),
            "score_eligible": it.get("score_eligible", False),
            "scheduled_k": it.get("scheduled_k", 3),
            "completed_k": it.get("completed_k", 0),
            "effective_k": it.get("effective_k", 0),
            "stopped_early": it.get("stopped_early", False),
            "stop_hypothesis": it.get("stop_hypothesis", "none"),
            "execution_incomplete": it.get("execution_incomplete", False),
            "vote_counts": it.get("vote_counts", {}),
        }
        scored_pool.append(scored_entry)
        if it["effective_verdict"] == "supported":
            c_out = dict(it["candidate"])
            c_out["verified_spans"] = [s["ref"] for s in (it.get("verified_spans") or [])]
            c_out["adjudicator_reason"] = it.get("reason", "")
            c_out["posterior_p_valid"] = it.get("posterior_p_valid")
            c_out["prior_p_valid"] = it.get("prior_p_valid")
            c_out["score_eligible"] = it.get("score_eligible", False)
            c_out["scheduled_k"] = it.get("scheduled_k", 3)
            c_out["completed_k"] = it.get("completed_k", 0)
            c_out["effective_k"] = it.get("effective_k", 0)
            c_out["stopped_early"] = it.get("stopped_early", False)
            c_out["primary_policy"] = it.get("primary_policy", cfg.aggregation_policy)
            emitted_all.append(c_out)

    emitted_defects = [c for c in emitted_all if c.get("taxonomy_class") in ("S1", "S2", "S3")]
    emitted_merits = [c for c in emitted_all if c.get("taxonomy_class") == "M1"]
    _write_json(run_dir / "stage2_scored_pool.json", scored_pool)
    _write_json(run_dir / "emitted_all.json", emitted_all)
    _write_json(run_dir / "emitted_defects.json", emitted_defects)
    _write_json(run_dir / "emitted_merits.json", emitted_merits)

    delivery = build_delivery_report(
        kernel_name=suite_cfg["kernel_name"],
        family_id=fam,
        track=track,
        guides_sha=guides_manifest(guides),
        exposure_audit=harvest_bundle["exposure_audit"],
        plugin_counts=plug_counts,
        merged_candidates=merged_pool,
        stage2_result=s2,
        policy=cfg.aggregation_policy,
    )
    _write_json(run_dir / "delivery.json", delivery)
    (run_dir / "report.html").write_text(render_judge_html(delivery), encoding="utf-8")

    s1_rec = s1.get("egress_reconciliation") or {}
    s2_rec = s2.get("egress_reconciliation") or {}
    aborted_billing = bool(s1.get("aborted_on_billing_error") or s2.get("aborted_on_billing_error"))
    aborted_dollar = bool(s1.get("aborted_on_dollar_cap") or s2.get("aborted_on_dollar_cap"))
    aborted_req_budget = bool(s1.get("aborted_on_request_budget") or s2.get("aborted_on_request_budget"))
    arm_completed_cleanly = bool(
        s1.get("all_shards_completed")
        and s2.get("all_batches_completed")
        and (not aborted_billing)
        and (not aborted_dollar)
        and (not aborted_req_budget)
        and int(s2.get("incomplete_items_count") or 0) == 0
        and bool(s1_rec.get("ledger_reconciled"))
        and bool(s2_rec.get("ledger_reconciled"))
    )

    peak_usd = round(float(s1["egress"]["usd"]) + float(s2["egress"]["usd"]), 6)
    arm_res = {
        "arm": arm_name,
        "canonical_arm": canonical_arm,
        "model": model,
        "repo_tree_sha256": repo_idx.tree_sha256,
        "guides_manifest_sha256": guides_manifest(guides),
        "manifest_files": list(manifest),
        "pipeline_config": dataclasses.asdict(cfg),
        "pipeline_config_sha256": cfg.config_sha256(),
        "archived_prior_attempt": str(archived_prev.name) if archived_prev else None,
        "arm_completed_cleanly": arm_completed_cleanly,
        "all_stage1_completed": bool(s1["all_shards_completed"]),
        "all_stage2_completed": bool(s2["all_batches_completed"]),
        "aborted_on_billing_error": aborted_billing,
        "aborted_on_dollar_cap": aborted_dollar,
        "aborted_on_request_budget": aborted_req_budget,
        "request_budget_stop_reason": str(s1.get("request_budget_stop_reason") or s2.get("request_budget_stop_reason") or ""),
        "incomplete_items_count": int(s2.get("incomplete_items_count") or 0),
        "discovery_units_count": len(harvest_bundle["shards"]),
        "dropped_out_of_shard_total": int(s1.get("dropped_out_of_shard_total") or 0),
        "stage1_merged_pool_count": len(merged_pool),
        "scored_pool_count": len(scored_pool),
        "saved_votes_early_stop": int(s2.get("saved_votes_k2") or 0),
        "rescue_calls": int(s2.get("rescue_calls") or 0),
        "emitted_total": len(emitted_all),
        "emitted_defects_s1s2s3": len(emitted_defects),
        "emitted_merits_m1": len(emitted_merits),
        "stage1_egress": s1["egress"],
        "stage2_egress": s2["egress"],
        "stage1_reconciliation": s1_rec,
        "stage2_reconciliation": s2_rec,
        "estimated_pre_dispatch_dollar_fuse": dollar_fuse.to_dict() if dollar_fuse is not None else None,
        "peak_formula_usd": peak_usd,
        "wall_seconds": round(float(s1["wall_seconds"]) + float(s2["wall_seconds"]), 2),
    }
    _write_json(run_dir / "arm_summary.json", arm_res)
    return arm_res


def run_strong_agent_arm(
    *,
    run_dir: Path,
    suite_cfg: dict[str, Any],
    repo: Path,
    repo_idx: FrozenRepoIndex,
    cart: HostCartographer,
    manifest: list[str],
    base_url: str,
    api_key: str,
    model: str = DEFAULT_MODEL,
    guides_sha: dict[str, Any] | None = None,
    safety_fuse_usd: float = DEFAULT_STRONG_AGENT_FUSE_USD,
    max_turns_override: int | None = None,
) -> dict[str, Any]:
    archived_prev = _archive_existing_arm_dir(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    flat_sb = build_coverage_shards(repo, scope_files=manifest, max_lines_per_shard=suite_cfg["max_lines_per_unit"])
    plug_reg = default_s1_registry(include_builtin_s2s3=True)
    plug_cands, _ = plug_reg.run_all(repo, flat_sb["graph"], scope_files=manifest)
    eff_max_turns = int(max_turns_override or suite_cfg["max_turns_single"])

    res = run_strong_single_agent(
        repo_root=repo,
        repo_index=repo_idx,
        cartographer=cart,
        manifest_files=manifest,
        family=suite_cfg["family"],
        track=suite_cfg["track"],
        domain_note=suite_cfg["domain_note"],
        base_url=base_url,
        api_key=api_key,
        model=model,
        temperature=0.0,
        safety_fuse_usd=safety_fuse_usd,
        max_turns=eff_max_turns,
        max_completion_tokens=2800,
        static_plugin_hints=plug_cands,
        egress_dir=run_dir,
    )
    _write_json(run_dir / "strong_agent_result.json", res)
    emitted_all = res["findings"]
    emitted_defects = [c for c in emitted_all if c.get("taxonomy_class") in ("S1", "S2", "S3")]
    emitted_merits = [c for c in emitted_all if c.get("taxonomy_class") == "M1"]
    _write_json(run_dir / "emitted_all.json", emitted_all)
    _write_json(run_dir / "emitted_defects.json", emitted_defects)
    _write_json(run_dir / "emitted_merits.json", emitted_merits)
    eg_rec = res.get("egress_reconciliation") or {}
    stop_r = str(res.get("stop_reason") or "")
    arm_completed_cleanly = bool(
        res["submitted_cleanly"]
        and (not res["truncated_by_safety_fuse"])
        and (not stop_r.startswith(("billing_402", "api_error", "request_budget")))
        and bool(eg_rec.get("ledger_reconciled", True))
    )
    arm_res = {
        "arm": "strong_single_agent",
        "canonical_arm": "strong_single_agent",
        "model": model,
        "repo_tree_sha256": repo_idx.tree_sha256,
        "guides_manifest_sha256": guides_sha if guides_sha is not None else guides_manifest(load_guides()),
        "manifest_files": list(manifest),
        "max_turns_configured": eff_max_turns,
        "safety_fuse_usd": float(safety_fuse_usd),
        "archived_prior_attempt": str(archived_prev.name) if archived_prev else None,
        "arm_completed_cleanly": arm_completed_cleanly,
        "submitted_cleanly": res["submitted_cleanly"],
        "truncated_by_safety_fuse": res["truncated_by_safety_fuse"],
        "stop_reason": stop_r,
        "turns_executed": res["turns_executed"],
        "coverage": res["coverage"],
        "emitted_total": len(emitted_all),
        "emitted_defects_s1s2s3": len(emitted_defects),
        "emitted_merits_m1": len(emitted_merits),
        "egress": res["egress"],
        "egress_reconciliation": eg_rec,
        "estimated_pre_dispatch_dollar_fuse": res.get("budget"),
        "peak_formula_usd": res["egress"]["usd"],
        "wall_seconds": res["wall_seconds"],
    }
    _write_json(run_dir / "arm_summary.json", arm_res)
    return arm_res


def execute_suite_run(
    *,
    suite_name: str,
    tag: str,
    arms: list[str],
    out_root: Path,
    base_url: str,
    api_key: str,
    model: str = DEFAULT_MODEL,
    max_workers: int = 4,
    arm_fuse_usd: float = DEFAULT_ARM_FUSE_USD,
    strong_fuse_usd: float = DEFAULT_STRONG_AGENT_FUSE_USD,
    resume: bool = False,
    query_balance: bool = True,
    manifest_override: list[str] | None = None,
    stage1_max_requests: int | None = None,
    stage2_max_requests: int | None = None,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Programmatic entrypoint for executing a suite tag (shared by CLI `run_suite` and `rehearse`)."""
    suite_cfg = SUITES[suite_name]
    out_dir = out_root / suite_name / tag
    out_dir.mkdir(parents=True, exist_ok=True)

    repo = catalog.REPOS[suite_cfg["family"]]
    manifest = list(manifest_override) if manifest_override is not None else suite_cfg["manifest_fn"](repo)
    repo_idx = FrozenRepoIndex(repo)
    cart = HostCartographer(repo_idx, manifest)
    guides = load_guides()

    cur_guides_sha = guides_manifest(guides)
    summary_path = out_dir / "suite_summary.json"
    existing_arms: dict[str, Any] = {}
    if resume and summary_path.exists():
        prev_doc = json.loads(summary_path.read_text(encoding="utf-8"))
        _validate_resume_provenance(
            prev_doc,
            suite_name=suite_name,
            family=suite_cfg["family"],
            model=model,
            repo_tree_sha=repo_idx.tree_sha256,
            guides_sha=cur_guides_sha,
            manifest=manifest,
        )
        existing_arms = prev_doc.get("arms") or {}

    summary: dict[str, Any] = {
        "suite": suite_name,
        "tag": tag,
        "family": suite_cfg["family"],
        "language": suite_cfg["language"],
        "model": model,
        "repo_tree_sha256": repo_idx.tree_sha256,
        "guides_manifest_sha256": cur_guides_sha,
        "manifest_files": manifest,
        "manifest_files_count": len(manifest),
        "manifest_total_lines": sum(len(repo_idx.files[f]) for f in manifest),
        "arm_order": arms,
        "account_wide_cny_balance_note": "cny_before/cny_after reflect account-wide DeepSeek balance; use stage egress + reconciliation for per-arm attribution.",
        "arms": dict(existing_arms),
    }

    for arm in arms:
        canonical_arm, cfg = resolve_arm_config(arm, suite_cfg)
        if resume and arm in summary["arms"]:
            _validate_resume_arm_identity(
                arm,
                summary["arms"][arm],
                canonical_arm=canonical_arm,
                cfg=cfg,
                model=model,
                repo_tree_sha=repo_idx.tree_sha256,
                guides_sha=cur_guides_sha,
                manifest=manifest,
                strong_max_turns=int(suite_cfg["max_turns_single"]),
                strong_fuse_usd=strong_fuse_usd,
            )
            if _is_arm_completed_cleanly(summary["arms"][arm]):
                print(f">>> [{suite_name}:{tag}] Reusing cleanly completed arm `{arm}`", flush=True)
                continue
        cny_b = _query_cny_balance(base_url, api_key) if query_balance else None
        print(f"\n>>> [{suite_name}:{tag}] Running {arm} (canonical={canonical_arm}, CNY before={cny_b}) ...", flush=True)
        if canonical_arm == "strong_single_agent":
            res = run_strong_agent_arm(
                run_dir=out_dir / arm,
                suite_cfg=suite_cfg,
                repo=repo,
                repo_idx=repo_idx,
                cart=cart,
                manifest=manifest,
                base_url=base_url,
                api_key=api_key,
                model=model,
                guides_sha=cur_guides_sha,
                safety_fuse_usd=strong_fuse_usd,
            )
        else:
            assert cfg is not None
            res = run_pipeline_arm(
                arm_name=arm,
                canonical_arm=canonical_arm,
                cfg=cfg,
                run_dir=out_dir / arm,
                suite_cfg=suite_cfg,
                repo=repo,
                repo_idx=repo_idx,
                manifest=manifest,
                base_url=base_url,
                api_key=api_key,
                guides=guides,
                model=model,
                max_workers=max_workers,
                arm_fuse_usd=arm_fuse_usd,
                stage1_max_requests=stage1_max_requests,
                stage2_max_requests=stage2_max_requests,
                extra_body=extra_body,
            )
        cny_a = _query_cny_balance(base_url, api_key) if query_balance else None
        res["cny_before"] = cny_b
        res["cny_after"] = cny_a
        res["actual_billed_cny"] = round(cny_b - cny_a, 4) if (cny_b is not None and cny_a is not None) else None
        summary["arms"][arm] = res
        _write_json(summary_path, summary)

    return summary


def cmd_run_suite(args: argparse.Namespace) -> None:
    base_url, api_key = _load_api_config(Path(args.config) if args.config else None)
    arms = [x.strip() for x in args.arms.split(",") if x.strip()]
    summary = execute_suite_run(
        suite_name=args.suite,
        tag=args.tag,
        arms=arms,
        out_root=Path(args.out_dir),
        base_url=base_url,
        api_key=api_key,
        model=args.model,
        max_workers=args.max_workers,
        arm_fuse_usd=args.arm_fuse_usd,
        strong_fuse_usd=args.strong_fuse_usd,
        resume=args.resume,
        query_balance=True,
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))


def build_sealed_blind_packet(
    *,
    suite_name: str,
    out_root: Path,
    private_key_out: Path,
    tags: list[str] | None = None,
    packet_tag: str | None = None,
    include_incomplete: bool = False,
    overwrite: bool = False,
    _reverse_source_order_for_test: bool = False,
) -> dict[str, Any]:
    """Build a sealed, permutation-invariant blind-audit packet using Correlation Clustering.

    Excludes incomplete/aborted arms and `.incomplete_attempt_*` directories by default,
    records exact input SHA-256 hashes in `blind_packet_manifest.json`, and guarantees
    byte-identical outputs regardless of source/arm/item iteration order.
    """
    suite_cfg = SUITES[suite_name]
    repo = catalog.REPOS[suite_cfg["family"]]
    repo_idx = FrozenRepoIndex(repo)
    suite_root = out_root / suite_name

    allowed_tags = set(tags) if tags else None
    tag_dirs = sorted(
        p for p in suite_root.iterdir()
        if p.is_dir() and not p.name.startswith("blind_audit") and (allowed_tags is None or p.name in allowed_tags)
    )

    sources: list[tuple[str, Path]] = []
    excluded_arms: list[dict[str, str]] = []
    included_tags_seen: set[str] = set()

    for tag_dir in tag_dirs:
        sum_path = tag_dir / "suite_summary.json"
        arm_meta_map: dict[str, Any] = {}
        if sum_path.exists():
            arm_meta_map = (json.loads(sum_path.read_text(encoding="utf-8")).get("arms") or {})
        for arm_dir in sorted(p for p in tag_dir.iterdir() if p.is_dir()):
            if ".incomplete_attempt_" in arm_dir.name:
                excluded_arms.append({"tag": tag_dir.name, "arm": arm_dir.name, "reason": "archived_incomplete_attempt"})
                continue
            arm_meta = arm_meta_map.get(arm_dir.name)
            if arm_meta is None and (arm_dir / "arm_summary.json").exists():
                arm_meta = json.loads((arm_dir / "arm_summary.json").read_text(encoding="utf-8"))
            is_clean = _is_arm_completed_cleanly(arm_meta) if isinstance(arm_meta, dict) else False
            if not is_clean and not include_incomplete:
                excluded_arms.append({"tag": tag_dir.name, "arm": arm_dir.name, "reason": "arm_not_completed_cleanly"})
                continue
            included_tags_seen.add(tag_dir.name)
            for kind_name, fname in (("defects", "emitted_defects.json"), ("merits", "emitted_merits.json")):
                fp = arm_dir / fname
                if fp.exists():
                    sources.append((f"{tag_dir.name}:{arm_dir.name}:{kind_name}", fp))

    if _reverse_source_order_for_test:
        sources = list(reversed(sources))

    raw_occurrences: list[dict[str, Any]] = []
    input_manifest: list[dict[str, Any]] = []
    for src_tag, path in sources:
        items = json.loads(path.read_text(encoding="utf-8"))
        input_manifest.append({
            "source": src_tag,
            "path": str(path.relative_to(suite_root)),
            "sha256": _sha256_file(path),
            "item_count": len(items),
        })
        iter_items = list(reversed(list(enumerate(items)))) if _reverse_source_order_for_test else list(enumerate(items))
        for idx_i, it in iter_items:
            occ = dict(it)
            occ["_blind_membership"] = {
                "source": src_tag,
                "index": idx_i,
                "location": str(it.get("location") or ""),
                "title": str(it.get("title") or ""),
            }
            raw_occurrences.append(occ)

    input_manifest.sort(key=lambda r: (r["source"], r["path"]))
    clusters, cluster_diag = correlation_cluster_candidates(raw_occurrences, graph=None)

    canonical_entries: list[dict[str, Any]] = []
    for cl in clusters:
        memberships = sorted(
            [dict(m["_blind_membership"]) for m in cl],
            key=lambda mm: (mm["source"], int(mm["index"]), mm["location"], mm["title"]),
        )
        clean_members = [{k: v for k, v in m.items() if k != "_blind_membership"} for m in cl]
        merged_rep = canonical_merge_candidates(clean_members, graph=None, total_stage1_passes=1, clustering_mode="correlation")[0]
        all_sup_spans = sorted({
            str(sp)
            for m in clean_members
            for sp in (m.get("verified_spans") or m.get("supporting_spans") or m.get("stage1_evidence_spans") or [])
            if isinstance(sp, str) and sp.strip()
        })
        canonical_entries.append({
            "rep": merged_rep,
            "supporting_spans": all_sup_spans[:6],
            "memberships": memberships,
            "sort_key": (
                str(merged_rep.get("taxonomy_class") or ""),
                str(merged_rep.get("location") or ""),
                str(merged_rep.get("title") or ""),
                candidate_digest(merged_rep),
            ),
        })

    canonical_entries.sort(key=lambda e: e["sort_key"])

    rng = random.Random(20261202)
    order = list(range(len(canonical_entries)))
    rng.shuffle(order)

    blind_items: list[dict[str, Any]] = []
    priv_key: dict[str, Any] = {
        "suite": suite_name,
        "included_tags": sorted(included_tags_seen),
        "total_entries": len(canonical_entries),
        "clustering_diagnostics": cluster_diag,
        "key": {},
    }
    for seq, idx_e in enumerate(order, start=1):
        eid = f"b-{seq:03d}"
        ent = canonical_entries[idx_e]
        s = ent["rep"]
        p_sp = parse_span(str(s.get("location") or ""))
        excerpt = ""
        if p_sp and p_sp[0] in repo_idx.files:
            excerpt, _, _, _ = repo_idx.read_excerpt(
                p_sp[0], max(1, p_sp[1] - 10), min(len(repo_idx.files[p_sp[0]]), p_sp[2] + 10)
            )
        blind_items.append({
            "audit_id": eid,
            "taxonomy_class": s.get("taxonomy_class", ""),
            "subtype": s.get("subtype", ""),
            "primary_location": s.get("location", ""),
            "supporting_spans": ent["supporting_spans"],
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

    eff_ptag = packet_tag or ("blind_audit_" + ("_".join(sorted(included_tags_seen)) if included_tags_seen else "empty"))
    bdir = suite_root / eff_ptag
    packet_path = bdir / "blind_packet.json"
    if packet_path.exists() and not overwrite:
        raise FileExistsError(f"Refusing to overwrite existing sealed blind packet {packet_path}; pass --overwrite or a new --packet-tag.")
    if private_key_out.exists() and not overwrite:
        raise FileExistsError(f"Refusing to overwrite existing private key {private_key_out}; pass --overwrite or a new path.")

    packet_obj = {
        "suite": suite_name,
        "packet_tag": eff_ptag,
        "included_tags": sorted(included_tags_seen),
        "items": blind_items,
    }
    manifest_obj = {
        "suite": suite_name,
        "packet_tag": eff_ptag,
        "included_tags": sorted(included_tags_seen),
        "include_incomplete": include_incomplete,
        "included_sources": input_manifest,
        "excluded_arms": sorted(excluded_arms, key=lambda r: (r["tag"], r["arm"])),
        "total_raw_occurrences": len(raw_occurrences),
        "total_blind_entries": len(blind_items),
        "clustering_diagnostics": cluster_diag,
    }
    _write_json(packet_path, packet_obj)
    _write_json(bdir / "blind_packet_manifest.json", manifest_obj)
    _write_json(private_key_out, priv_key)
    return {
        "blind_packet": str(packet_path),
        "blind_manifest": str(bdir / "blind_packet_manifest.json"),
        "private_key": str(private_key_out),
        "total": len(blind_items),
        "excluded_arms_count": len(excluded_arms),
        "packet_sha256": _sha256_file(packet_path),
        "private_key_sha256": _sha256_file(private_key_out),
    }


def cmd_build_blind(args: argparse.Namespace) -> None:
    tags = [x.strip() for x in args.tags.split(",") if x.strip()] if args.tags else None
    res = build_sealed_blind_packet(
        suite_name=args.suite,
        out_root=Path(args.out_dir),
        private_key_out=Path(args.private_key_out),
        tags=tags,
        packet_tag=args.packet_tag,
        include_incomplete=args.include_incomplete,
        overwrite=args.overwrite,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))


# =============================================================================
# Zero-API-Cost Multi-Fault 4-Worker Release-Gate Rehearsal
# =============================================================================

class _MultiFaultMockServer:
    """Thread-safe localhost OpenAI-compatible server with deterministic fault injection."""

    def __init__(self, mode: str = "clean_with_retry_and_rescue") -> None:
        self.mode = mode
        self._lock = threading.Lock()
        self.calls = 0
        self.format_retry_injected = False
        self.bare_empty_injected = False
        self.rescue_triggered = False
        self.missing_usage_injected = False
        self.provider_402_injected = False
        self._strong_turns = 0
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.url = f"http://127.0.0.1:{self._server.server_port}/v1"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def _make_handler(self):
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):  # noqa: A002
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                msgs = body.get("messages") or []
                sys_txt = str(msgs[0].get("content") or "") if msgs else ""
                user_txt = str(msgs[-1].get("content") or "") if msgs else ""

                with parent._lock:
                    parent.calls += 1
                    call_no = parent.calls

                    if parent.mode == "provider_402_mid_run" and call_no >= 2:
                        parent.provider_402_injected = True
                        raw = json.dumps({
                            "error": {
                                "message": "Insufficient Balance",
                                "type": "insufficient_balance",
                            }
                        }).encode("utf-8")
                        self.send_response(402)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                        return

                    omit_usage = False
                    if parent.mode == "missing_usage" and not parent.missing_usage_injected:
                        parent.missing_usage_injected = True
                        omit_usage = True

                    if "submit_report" in sys_txt:
                        parent._strong_turns += 1
                        turn_n = parent._strong_turns
                        if turn_n == 1:
                            content_str = json.dumps({
                                "thought": "Read file.c and save a finding",
                                "tool_calls": [
                                    {"tool": "read_file", "path": "kernel/fs/file.c", "start_line": 1, "end_line": 80},
                                    {
                                        "tool": "save_finding",
                                        "finding": {
                                            "taxonomy_class": "S1",
                                            "subtype": "S1-B",
                                            "location": "kernel/fs/file.c:1-25",
                                            "title": "演练单智能体候选缺陷",
                                            "description": "免费释放门禁演练构造的确定性缺陷条目。",
                                            "supporting_spans": ["kernel/fs/file.c:1-25"],
                                        },
                                    },
                                ],
                            }, ensure_ascii=False)
                        else:
                            content_str = json.dumps({
                                "tool": "submit_report",
                                "extra_findings": [],
                            }, ensure_ascii=False)
                    elif "================ ITEM " in user_txt:
                        m_id = re.search(r"================ ITEM ([^\s=]+) ================", user_txt)
                        iid = m_id.group(1) if m_id else "cand-001"
                        m_sl = re.search(r"--- ([^\s:]+):(\d+)-(\d+) \[", user_txt)
                        sp = (
                            f"{m_sl.group(1)}:{m_sl.group(2)}-{min(int(m_sl.group(3)), int(m_sl.group(2)) + 6)}"
                            if m_sl
                            else "kernel/fs/file.c:1-5"
                        )
                        if (
                            parent.mode == "clean_with_retry_and_rescue"
                            and not parent.rescue_triggered
                            and "filealloc" not in user_txt
                        ):
                            parent.rescue_triggered = True
                            verdict = "insufficient"
                            msym = "filealloc"
                            ev_sp: list[str] = []
                        else:
                            verdict = "supported"
                            msym = ""
                            ev_sp = [sp]
                        content_str = json.dumps({
                            "reviews": [{
                                "item_id": iid,
                                "verdict": verdict,
                                "calibrated_class": "S1",
                                "reason": f"Mock Stage-2 verdict={verdict} at {sp}.",
                                "evidence_spans": ev_sp,
                                "counterevidence_spans": [],
                                "missing_symbol": msym,
                            }]
                        }, ensure_ascii=False)
                    else:
                        # Stage 1 harvesting: test bare `[]`, format retry, and grounded candidate emission!
                        is_retry_prompt = "上一次输出未通过格式校验" in user_txt
                        if parent.mode == "clean_with_retry_and_rescue" and not parent.format_retry_injected and not is_retry_prompt:
                            parent.format_retry_injected = True
                            content_str = "NOT_VALID_JSON_TRIGGER_FORMAT_RETRY"
                        elif parent.mode == "clean_with_retry_and_rescue" and not parent.bare_empty_injected and not is_retry_prompt:
                            parent.bare_empty_injected = True
                            content_str = "[]"
                        else:
                            # Support both clean base (`=== path:lo-hi (`) and multi-view (`--- FILE: path:lo-hi [`) headers!
                            src_txt = str(msgs[1].get("content") or "") if len(msgs) > 1 else user_txt
                            m_ch = re.search(r"(?:=== |--- FILE: )([^\s:]+):(\d+)-(\d+) (?:\(|\[)", src_txt)
                            cands = []
                            if m_ch:
                                rel, lo, hi = m_ch.group(1), int(m_ch.group(2)), int(m_ch.group(3))
                                loc = f"{rel}:{lo}-{min(hi, lo + 10)}"
                                cands.append({
                                    "taxonomy_class": "S1",
                                    "subtype": "S1-B",
                                    "location": loc,
                                    "title": f"演练候选 ({rel}:{lo})",
                                    "description": f"多故障释放门禁演练在 {loc} 构造的候选。",
                                    "capability": "",
                                    "baseline_exceeded": "",
                                    "harvester_confidence": "uncertain",
                                    "doubt_note": "演练待核实",
                                    "evidence_spans": [loc],
                                })
                            content_str = json.dumps({"candidates": cands}, ensure_ascii=False)

                resp: dict[str, Any] = {
                    "id": f"mock-{call_no}",
                    "choices": [{"message": {"role": "assistant", "content": content_str}}],
                }
                if not omit_usage:
                    resp["usage"] = {
                        "prompt_tokens": 420,
                        "completion_tokens": 90,
                        "total_tokens": 510,
                        "prompt_cache_hit_tokens": 180,
                        "prompt_cache_miss_tokens": 240,
                    }
                raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        return Handler

    def __enter__(self) -> "_MultiFaultMockServer":
        self._thread.start()
        return self

    def __exit__(self, *args) -> None:
        self._server.shutdown()
        self._server.server_close()


def run_release_gate_rehearsal(out_dir: Path) -> dict[str, Any]:
    """Execute Codex's full 6-scenario credential-free 4-worker Release-Gate rehearsal."""
    out_dir.mkdir(parents=True, exist_ok=True)
    mini_manifest = ["kernel/fs/file.c", "kernel/fs/pipe.c"]

    # Scenario 1: Clean 4-worker run across strong_single_agent + v34 + horizontal_v4 + multiview_v4_msprt
    # with format retry, bare `[]`, and 1-hop symbol rescue!
    with _MultiFaultMockServer("clean_with_retry_and_rescue") as srv_clean:
        s_clean = execute_suite_run(
            suite_name="gate_s2_sc7_6files",
            tag="clean_4w",
            arms=["strong_single_agent", "horizontal_flat_v4_msprt", "multiview_v34", "multiview_v4_msprt"],
            out_root=out_dir,
            base_url=srv_clean.url,
            api_key="mock",
            model="mock-model",
            max_workers=4,
            arm_fuse_usd=0.50,
            strong_fuse_usd=0.50,
            resume=False,
            query_balance=False,
            manifest_override=mini_manifest,
        )
        sc1_ok = (
            all(s_clean["arms"][a]["arm_completed_cleanly"] for a in s_clean["arms"])
            and srv_clean.format_retry_injected
            and srv_clean.bare_empty_injected
            and srv_clean.rescue_triggered
            and all(
                (s_clean["arms"][a].get("stage1_reconciliation") or {}).get("ledger_reconciled", True)
                and (s_clean["arms"][a].get("stage2_reconciliation") or {}).get("ledger_reconciled", True)
                and (s_clean["arms"][a].get("egress_reconciliation") or {}).get("ledger_reconciled", True)
                for a in s_clean["arms"]
            )
            and (out_dir / "gate_s2_sc7_6files" / "clean_4w" / "multiview_v4_msprt" / "stage2_scored_pool.json").exists()
        )

    # Scenario 2: Missing `usage` retains worst-case reservation in BOTH pipeline & strong_single_agent!
    with _MultiFaultMockServer("missing_usage") as srv_mu1:
        s_mu_pipe = execute_suite_run(
            suite_name="gate_s2_sc7_6files",
            tag="missing_usage_pipe",
            arms=["multiview_v4_msprt"],
            out_root=out_dir,
            base_url=srv_mu1.url,
            api_key="mock",
            model="mock-model",
            max_workers=4,
            arm_fuse_usd=0.50,
            query_balance=False,
            manifest_override=mini_manifest,
        )
    with _MultiFaultMockServer("missing_usage") as srv_mu2:
        s_mu_strong = execute_suite_run(
            suite_name="gate_s2_sc7_6files",
            tag="missing_usage_strong",
            arms=["strong_single_agent"],
            out_root=out_dir,
            base_url=srv_mu2.url,
            api_key="mock",
            model="mock-model",
            max_workers=1,
            strong_fuse_usd=0.50,
            query_balance=False,
            manifest_override=mini_manifest,
        )
    mu_pipe_arm = s_mu_pipe["arms"]["multiview_v4_msprt"]
    mu_strong_arm = s_mu_strong["arms"]["strong_single_agent"]
    sc2_ok = (
        mu_pipe_arm["stage1_egress"]["unknown_usage_requests"] >= 1
        and float(mu_pipe_arm["estimated_pre_dispatch_dollar_fuse"]["ambiguous_reserved_usd"]) > 0.0
        and mu_pipe_arm["stage1_reconciliation"]["ledger_reconciled"]
        and mu_strong_arm["egress"]["unknown_usage_requests"] >= 1
        and float(mu_strong_arm["estimated_pre_dispatch_dollar_fuse"]["ambiguous_reserved_usd"]) > 0.0
        and mu_strong_arm["egress_reconciliation"]["ledger_reconciled"]
    )

    # Scenario 3: Local RequestBudget denial (`stage1_max_requests=1`) is distinguished from provider 402!
    with _MultiFaultMockServer("simple_clean") as srv_rb:
        s_rb = execute_suite_run(
            suite_name="gate_s2_sc7_6files",
            tag="local_budget_denial",
            arms=["multiview_v4_msprt"],
            out_root=out_dir,
            base_url=srv_rb.url,
            api_key="mock",
            model="mock-model",
            max_workers=4,
            arm_fuse_usd=0.50,
            query_balance=False,
            manifest_override=mini_manifest,
            stage1_max_requests=1,
        )
    rb_arm = s_rb["arms"]["multiview_v4_msprt"]
    sc3_ok = (
        rb_arm["aborted_on_request_budget"] is True
        and rb_arm["aborted_on_billing_error"] is False
        and rb_arm["arm_completed_cleanly"] is False
        and rb_arm["stage1_reconciliation"]["proxy_local_refusals"] >= 1
        and rb_arm["stage1_reconciliation"]["ledger_reconciled"] is True
    )

    # Scenario 4 + 5: Provider HTTP 402 mid-run -> visibly partial -> interrupted `--resume` preserves journal & completes!
    with _MultiFaultMockServer("simple_clean") as srv_r1:
        s_res1 = execute_suite_run(
            suite_name="gate_s2_sc7_6files",
            tag="resume_test",
            arms=["multiview_v34"],
            out_root=out_dir,
            base_url=srv_r1.url,
            api_key="mock",
            model="mock-model",
            max_workers=4,
            arm_fuse_usd=0.50,
            resume=False,
            query_balance=False,
            manifest_override=mini_manifest,
        )
    with _MultiFaultMockServer("provider_402_mid_run") as srv_402:
        s_res_402 = execute_suite_run(
            suite_name="gate_s2_sc7_6files",
            tag="resume_test",
            arms=["multiview_v34", "multiview_v4_msprt"],
            out_root=out_dir,
            base_url=srv_402.url,
            api_key="mock",
            model="mock-model",
            max_workers=4,
            arm_fuse_usd=0.50,
            resume=True,
            query_balance=False,
            manifest_override=mini_manifest,
        )
    arm_402 = s_res_402["arms"]["multiview_v4_msprt"]
    sc4_ok = (
        s_res1["arms"]["multiview_v34"]["arm_completed_cleanly"] is True
        and arm_402["aborted_on_billing_error"] is True
        and arm_402["aborted_on_request_budget"] is False
        and arm_402["arm_completed_cleanly"] is False
        and arm_402["stage1_reconciliation"]["ledger_reconciled"] is True
    )
    with _MultiFaultMockServer("simple_clean") as srv_r2:
        s_res_final = execute_suite_run(
            suite_name="gate_s2_sc7_6files",
            tag="resume_test",
            arms=["multiview_v34", "multiview_v4_msprt"],
            out_root=out_dir,
            base_url=srv_r2.url,
            api_key="mock",
            model="mock-model",
            max_workers=4,
            arm_fuse_usd=0.50,
            resume=True,
            query_balance=False,
            manifest_override=mini_manifest,
        )
    archived_dir = out_dir / "gate_s2_sc7_6files" / "resume_test" / "multiview_v4_msprt.incomplete_attempt_1"
    sc5_ok = (
        s_res_final["arms"]["multiview_v4_msprt"]["arm_completed_cleanly"] is True
        and s_res_final["arms"]["multiview_v4_msprt"]["archived_prior_attempt"] == "multiview_v4_msprt.incomplete_attempt_1"
        and (archived_dir / "stage1" / "budget.jsonl").exists()
        and s_res_final["arms"]["multiview_v4_msprt"]["stage1_reconciliation"]["ledger_reconciled"] is True
        and s_res_final["arms"]["multiview_v4_msprt"]["stage2_reconciliation"]["ledger_reconciled"] is True
    )

    # Scenario 6: Sealed blind-packet rebuild byte-for-byte identity under reversed source/item order
    # (and strict exclusion of incomplete `local_budget_denial` & `.incomplete_attempt_1`!).
    bp1 = build_sealed_blind_packet(
        suite_name="gate_s2_sc7_6files",
        out_root=out_dir,
        private_key_out=out_dir / "priv_key_1.json",
        tags=["clean_4w", "resume_test", "local_budget_denial"],
        packet_tag="blind_audit_repro_1",
        include_incomplete=False,
        overwrite=True,
        _reverse_source_order_for_test=False,
    )
    bp2 = build_sealed_blind_packet(
        suite_name="gate_s2_sc7_6files",
        out_root=out_dir,
        private_key_out=out_dir / "priv_key_2.json",
        tags=["clean_4w", "resume_test", "local_budget_denial"],
        packet_tag="blind_audit_repro_2",
        include_incomplete=False,
        overwrite=True,
        _reverse_source_order_for_test=True,
    )
    # Compare packet items & key bytes (packet_tag field differs by name between repro_1/repro_2; verify items & private key byte-equal!)
    p1_obj = json.loads(Path(bp1["blind_packet"]).read_text(encoding="utf-8"))
    p2_obj = json.loads(Path(bp2["blind_packet"]).read_text(encoding="utf-8"))
    p1_items_bytes = json.dumps(p1_obj["items"], ensure_ascii=False, indent=2).encode("utf-8")
    p2_items_bytes = json.dumps(p2_obj["items"], ensure_ascii=False, indent=2).encode("utf-8")
    k1_bytes = Path(bp1["private_key"]).read_bytes()
    k2_bytes = Path(bp2["private_key"]).read_bytes()
    sc6_ok = (
        p1_items_bytes == p2_items_bytes
        and k1_bytes == k2_bytes
        and bp1["total"] >= 1
        and bp1["excluded_arms_count"] >= 2  # excludes `local_budget_denial` arm AND `.incomplete_attempt_1`!
    )

    # Scenario 7: Codex Round-6 counterexamples (explicit failed arm, duplicate/pending/halted ledger, resume mismatch)!
    from oskernel_agent.audit.harvester import reconcile_egress_ledger

    explicit_false_arm = {
        "arm": "multiview_v4_msprt",
        "arm_completed_cleanly": False,
        "all_stage1_completed": True,
        "all_stage2_completed": True,
        "incomplete_items_count": 0,
        "stage1_reconciliation": {"ledger_reconciled": False},
    }
    ce1_blocked = _is_arm_completed_cleanly(explicit_false_arm) is False

    # Counterexample 2: duplicate receipt `'a'`, missing receipt `'b'`, bound_violation + pending + halted!
    bad_stage_dir = out_dir / "_bad_ledger_check"
    (bad_stage_dir / "egress").mkdir(parents=True, exist_ok=True)
    (bad_stage_dir / "egress" / "responses.jsonl").write_text(
        "\n".join(json.dumps({"forwarded": True, "budget_request_id": "a"}) for _ in range(2)) + "\n",
        encoding="utf-8",
    )

    class _BadSnapBudget:
        def snapshot(self) -> dict[str, Any]:
            return {
                "requests_used": 2,
                "denied_requests": 0,
                "halted": True,
                "reservations": {"a": {"state": "bound_violation"}, "b": {"state": "pending"}},
            }

    bad_rec = reconcile_egress_ledger(bad_stage_dir, 2, _BadSnapBudget())  # type: ignore[arg-type]
    ce2_blocked = (
        bad_rec["ledger_reconciled"] is False
        and bad_rec["duplicate_receipt_ids"] == 1
        and bad_rec["pending_reservations"] == 1
        and bad_rec["bound_violation_reservations"] == 1
        and bad_rec["receipt_id_set_matches"] is False
    )

    # Counterexample 3: `--resume` with changed model OR changed arm config hash MUST raise ValueError!
    ce3_model_blocked = False
    try:
        execute_suite_run(
            suite_name="gate_s2_sc7_6files",
            tag="resume_test",
            arms=["multiview_v34"],
            out_root=out_dir,
            base_url="http://127.0.0.1:1/v1",
            api_key="mock",
            model="different-model",
            resume=True,
            query_balance=False,
            manifest_override=mini_manifest,
        )
    except ValueError:
        ce3_model_blocked = True

    ce3_cfg_blocked = False
    drifted_tag = out_dir / "gate_s2_sc7_6files" / "resume_cfg_drift"
    drifted_tag.mkdir(parents=True, exist_ok=True)
    src_sum = json.loads((out_dir / "gate_s2_sc7_6files" / "resume_test" / "suite_summary.json").read_text(encoding="utf-8"))
    src_sum["tag"] = "resume_cfg_drift"
    src_sum["arms"]["multiview_v4_msprt"]["pipeline_config_sha256"] = "0" * 64
    _write_json(drifted_tag / "suite_summary.json", src_sum)
    try:
        execute_suite_run(
            suite_name="gate_s2_sc7_6files",
            tag="resume_cfg_drift",
            arms=["multiview_v4_msprt"],
            out_root=out_dir,
            base_url="http://127.0.0.1:1/v1",
            api_key="mock",
            model="mock-model",
            resume=True,
            query_balance=False,
            manifest_override=mini_manifest,
        )
    except ValueError:
        ce3_cfg_blocked = True

    sc7_ok = bool(ce1_blocked and ce2_blocked and ce3_model_blocked and ce3_cfg_blocked)

    summary = {
        "release_gate_all_passed": bool(sc1_ok and sc2_ok and sc3_ok and sc4_ok and sc5_ok and sc6_ok and sc7_ok),
        "scenario_1_clean_4w_retry_bare_empty_rescue": sc1_ok,
        "scenario_2_missing_usage_retained_not_zero": sc2_ok,
        "scenario_3_local_request_budget_vs_provider_402": sc3_ok,
        "scenario_4_provider_402_partial_visibly_marked": sc4_ok,
        "scenario_5_interrupted_resume_preserves_journal": sc5_ok,
        "scenario_6_blind_packet_sealed_permutation_byte_identical": sc6_ok,
        "scenario_7_round6_counterexamples_blocked": sc7_ok,
        "blind_packet_entries": bp1["total"],
        "blind_packet_excluded_incomplete_arms": bp1["excluded_arms_count"],
    }
    _write_json(out_dir / "release_gate_rehearsal_summary.json", summary)
    return summary


def cmd_rehearse(args: argparse.Namespace) -> None:
    res = run_release_gate_rehearsal(Path(args.out_dir))
    print(json.dumps(res, ensure_ascii=False, indent=2))
    if not res["release_gate_all_passed"]:
        raise SystemExit(1)


def main() -> None:
    p = argparse.ArgumentParser(description="Phase-5 / v4.0 Paper-Grade Multi-Subsystem Experiment Runner.")
    p.add_argument("--out-dir", default=str(RESULTS_ROOT / "phase6_v4_validation"))
    sub = p.add_subparsers(dest="cmd", required=True)

    rs = sub.add_parser("run_suite")
    rs.add_argument("--suite", choices=sorted(SUITES.keys()), required=True)
    rs.add_argument("--tag", default="run1")
    rs.add_argument(
        "--arms",
        default="strong_single_agent,horizontal_flat_v4_msprt,multiview_v34,multiview_v4_msprt",
        help=f"Comma-separated arms from: {', '.join(ALL_VALID_ARMS)}",
    )
    rs.add_argument("--model", default=DEFAULT_MODEL)
    rs.add_argument("--config", default=None, help="Path to config.toml (defaults to agent/config.toml).")
    rs.add_argument("--max-workers", type=int, default=4)
    rs.add_argument("--arm-fuse-usd", type=float, default=DEFAULT_ARM_FUSE_USD)
    rs.add_argument("--strong-fuse-usd", type=float, default=DEFAULT_STRONG_AGENT_FUSE_USD)
    rs.add_argument("--resume", action="store_true")

    bb = sub.add_parser("build_blind")
    bb.add_argument("--suite", choices=sorted(SUITES.keys()), required=True)
    bb.add_argument("--private-key-out", required=True)
    bb.add_argument("--tags", default=None, help="Optional comma-separated tag names to include.")
    bb.add_argument("--packet-tag", default=None, help="Output subdirectory under suite root.")
    bb.add_argument("--include-incomplete", action="store_true")
    bb.add_argument("--overwrite", action="store_true")

    sub.add_parser("rehearse")

    args = p.parse_args()
    {"run_suite": cmd_run_suite, "build_blind": cmd_build_blind, "rehearse": cmd_rehearse}[args.cmd](args)


if __name__ == "__main__":
    main()
