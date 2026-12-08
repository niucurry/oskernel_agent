"""Reproducible experiment runner for S1/M1 Taxonomy, Reserved-Quota Slicer v2 & Self-Consistency Stability.

Subcommands:
  - `rehearse` : Zero-API-cost localhost scripted-server end-to-end verification of all pipelines.
  - `exp1`     : Legacy 20-item archived finding rescue (`dev-12` + `FreeRTOS queue.c holdout-8`)
                 using Reserved-Quota Slicer v2 + K=3 Self-Consistency (3 trials on FreeRTOS holdout).
  - `exp2`     : Controlled 30-item S1/M1/Hard-Negative/S2S3-Plugin Stage-2 adjudication study
                 (`NoGuide-K1` vs `WithGuide-T0` x3 vs `WithGuide-SC3` x3 deriving paired K=1 & Adaptive).
  - `exp3`     : End-to-End 5-Repetition Coverage-Complete Discovery & Stability Study across
                 SC7 (C), MossOS (Rust), and Unseen ThreadX (C): `Direct-SingleStage` x5 vs
                 `TwoStage-SC3` x5 (deriving paired `TwoStage-K1`, `Majority`, `Strict`, `Adaptive`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import threading
import time
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

EXP_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = EXP_DIR.parents[1]
WORKSPACE_ROOT = PROJECT_ROOT.parent
for _p in (str(PROJECT_ROOT / "src"), str(EXP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from catalog import EXP2_FIXED_POOL, EXP3_GOLD_TARGETS, FAMILY_META, REPOS
from oskernel_agent.audit import (
    BuiltInS2S3StaticPlugin,
    PluginRegistry,
    SarifExternalPlugin,
    build_audit_symbol_graph,
    build_coverage_shards,
    build_delivery_report,
    build_reserved_quota_slices,
    canonical_merge_candidates,
    compute_fixed_pool_verdict_stability,
    compute_multi_run_recovery_consistency,
    compute_pairwise_jaccard,
    default_s1_registry,
    evaluate_fixed_pool_adjudication,
    evaluate_run_against_gold,
    filter_stage1_consensus,
    guides_manifest,
    load_guides,
    render_judge_html,
    run_stage1_harvest,
    run_stage2_adjudication,
    run_two_stage_audit,
)

ARCHIVE_ROOT = WORKSPACE_ROOT / "benchmarks/fixtures"


def _write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _load_api_config(config_path: Path) -> tuple[str, str]:
    data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    api = data.get("api") or {}
    return str(api["base_url"]), str(api["key"])


def _sha256_json(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# =============================================================================
# Experiment 1: Reserved-Quota Slicer v2 + Self-Consistency on Legacy 20 Items
# =============================================================================

def run_exp1(
    out_dir: Path,
    *,
    upstream: str,
    api_key: str,
    model: str,
    k_votes: int = 3,
    freertos_trials: int = 3,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()

    dev12_dir = ARCHIVE_ROOT / "dev-proto-host-sliced-review-20261127"
    fr8_dir = ARCHIVE_ROOT / "dev-proto-branch-holdout-freertos-20261127"

    def _prepare_legacy_bundle(study_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Path], dict[str, str], dict[str, str]]:
        ds = json.loads((study_dir / "public/findings_dataset.json").read_text(encoding="utf-8"))
        gold_doc = json.loads((study_dir / "gold/adjudication_ledger.json").read_text(encoding="utf-8"))
        gold_by_id = {g["finding_id"]: g["gold_label"] for g in gold_doc["items"]}
        old_v1_eval = json.loads((study_dir / "observed/evaluation.json").read_text(encoding="utf-8"))
        old_v1_verdicts = {}
        for row in old_v1_eval.get("per_item") or old_v1_eval.get("items") or []:
            fid = row.get("finding_id")
            if fid:
                old_v1_verdicts[fid] = row.get("host_sliced_verdict") or row.get("verdict") or ""

        repos_by_fam: dict[str, Path] = {}
        graphs_by_fam: dict[str, dict[str, Any]] = {}
        items_v2: list[dict[str, Any]] = []
        for it in ds:
            fam = it["family"]
            if fam not in repos_by_fam:
                rp = study_dir / "repos" / fam
                repos_by_fam[fam] = rp
                graphs_by_fam[fam] = build_audit_symbol_graph(rp)
            sbundle = build_reserved_quota_slices(
                repos_by_fam[fam],
                graphs_by_fam[fam],
                it["finding"],
                item_id=it["finding_id"],
                max_lines_per_item=420,
            )
            items_v2.append({
                "item_id": it["finding_id"],
                "family": fam,
                "language": it["language"],
                "track": "Legacy Archived Open Finding",
                "candidate": it["finding"],
                "host_supplied_source_slices": sbundle,
            })
        return items_v2, repos_by_fam, gold_by_id, old_v1_verdicts

    # 1A: dev-12 with Slicer v2 + K=3 Self-Consistency
    dev_items, dev_repos, dev_gold, _ = _prepare_legacy_bundle(dev12_dir)
    dev_res = run_stage2_adjudication(
        dev_items,
        dev_repos,
        out_dir=out_dir / "dev12_slicer_v2_sc3",
        upstream=upstream,
        api_key=api_key,
        model=model,
        k_votes=k_votes,
        batch_size=3,
        temperature=0.35,
        include_guides=True,
        legacy_finding_mode=True,
        aggregation_policy="majority",
        max_requests=30,
        max_total_tokens=400_000,
        extra_body=extra_body,
        guides=guides,
    )
    dev_evals = {
        pol: evaluate_fixed_pool_adjudication(dev_res["items"], dev_gold, policy=pol)
        for pol in ("k1_first", "majority", "strict_consensus", "adaptive_k2_early_stop")
    }

    # 1B: FreeRTOS queue.c holdout-8 across R=freertos_trials independent K=3 trials!
    fr_items, fr_repos, fr_gold, _ = _prepare_legacy_bundle(fr8_dir)
    fr_trials_res = []
    fr_k1_verdicts: list[dict[str, str]] = []
    fr_maj_verdicts: list[dict[str, str]] = []
    fr_strict_verdicts: list[dict[str, str]] = []
    fr_evals_per_trial = []
    fr_usd = 0.0
    fr_reqs = 0
    for t in range(1, freertos_trials + 1):
        res_t = run_stage2_adjudication(
            fr_items,
            fr_repos,
            out_dir=out_dir / f"freertos8_slicer_v2_sc3_trial{t}",
            upstream=upstream,
            api_key=api_key,
            model=model,
            k_votes=k_votes,
            batch_size=4,
            temperature=0.35,
            include_guides=True,
            legacy_finding_mode=True,
            aggregation_policy="majority",
            max_requests=25,
            max_total_tokens=300_000,
            extra_body=extra_body,
            guides=guides,
        )
        fr_trials_res.append(res_t)
        fr_usd += res_t["egress"]["usd"]
        fr_reqs += res_t["egress"]["requests"]
        fr_k1_verdicts.append({it["item_id"]: it["policy_aggregations"]["k1_first"]["effective_verdict"] for it in res_t["items"]})
        fr_maj_verdicts.append({it["item_id"]: it["policy_aggregations"]["majority"]["effective_verdict"] for it in res_t["items"]})
        fr_strict_verdicts.append({it["item_id"]: it["policy_aggregations"]["strict_consensus"]["effective_verdict"] for it in res_t["items"]})
        fr_evals_per_trial.append({
            pol: evaluate_fixed_pool_adjudication(res_t["items"], fr_gold, policy=pol)
            for pol in ("k1_first", "majority", "strict_consensus", "adaptive_k2_early_stop")
        })

    # Compute sensitivity excluding hf-05 (matching historical report convention!)
    fr_gold_no_hf05 = {k: v for k, v in fr_gold.items() if k != "hf-05"}
    fr_evals_no_hf05_t1 = {
        pol: evaluate_fixed_pool_adjudication(fr_trials_res[0]["items"], fr_gold_no_hf05, policy=pol)
        for pol in ("k1_first", "majority", "strict_consensus", "adaptive_k2_early_stop")
    }

    summary = {
        "experiment": "exp1_slicer_v2_and_sc3_rescue",
        "model": model,
        "guides_manifest_sha256": guides_manifest(guides),
        "dev12": {
            "evaluations": dev_evals,
            "egress": dev_res["egress"],
            "per_item": [
                {
                    "item_id": it["item_id"],
                    "gold": dev_gold[it["item_id"]],
                    "vote_counts": it["vote_counts"],
                    "k1": it["policy_aggregations"]["k1_first"]["effective_verdict"],
                    "majority": it["policy_aggregations"]["majority"]["effective_verdict"],
                    "strict": it["policy_aggregations"]["strict_consensus"]["effective_verdict"],
                }
                for it in dev_res["items"]
            ],
        },
        "freertos8_holdout": {
            "trials": freertos_trials,
            "trial1_evaluations": fr_evals_per_trial[0],
            "trial1_evaluations_excluding_hf05": fr_evals_no_hf05_t1,
            "all_trials_evaluations": fr_evals_per_trial,
            "stability_k1_first": compute_fixed_pool_verdict_stability(fr_k1_verdicts),
            "stability_sc3_majority": compute_fixed_pool_verdict_stability(fr_maj_verdicts),
            "stability_sc3_strict": compute_fixed_pool_verdict_stability(fr_strict_verdicts),
            "trial1_per_item": [
                {
                    "item_id": it["item_id"],
                    "gold": fr_gold[it["item_id"]],
                    "vote_counts": it["vote_counts"],
                    "k1": it["policy_aggregations"]["k1_first"]["effective_verdict"],
                    "majority": it["policy_aggregations"]["majority"]["effective_verdict"],
                    "strict": it["policy_aggregations"]["strict_consensus"]["effective_verdict"],
                }
                for it in fr_trials_res[0]["items"]
            ],
            "total_requests": fr_reqs,
            "total_usd": round(fr_usd, 6),
        },
        "total_usd": round(dev_res["egress"]["usd"] + fr_usd, 6),
    }
    _write_json(out_dir / "exp1_summary.json", summary)
    return summary


# =============================================================================
# Experiment 2: 30-Item Multilingual S1/M1/Hard-Negative/Plugin Adjudication Pool
# =============================================================================

def _build_exp2_dataset() -> tuple[list[dict[str, Any]], dict[str, Path], dict[str, str], dict[str, str]]:
    repos_by_fam: dict[str, Path] = {}
    graphs_by_fam: dict[str, dict[str, Any]] = {}
    gold_by_id: dict[str, str] = {}
    group_by_id: dict[str, str] = {}
    items: list[dict[str, Any]] = []

    # Scoped file subsets for fast, accurate graph building per family
    fam_extra_scopes: dict[str, list[str]] = {
        "sc7": [
            "kernel/exec.c", "kernel/fs/vfs_ext4.c", "kernel/loop.c", "kernel/slab_common.c",
            "kernel/futex.c", "kernel/spinlock.c", "kernel/sleeplock.c", "kernel/string.c",
            "kernel/socket.c", "kernel/pmem.c",
            "include/kernel/slab.h", "include/kernel/spinlock.h", "include/kernel/sleeplock.h",
            "include/kernel/futex.h", "include/kernel/fs/vfs_ext4_ext.h",
        ],
        "mossos": [
            "kernel/src/file/bpf.rs", "kernel/src/syscall/bpf.rs", "kernel/src/syscall/fs/io.rs",
            "kernel/src/syscall/task/clone.rs", "kernel/src/watchdog.rs", "kernel/src/watchdog/policy.rs",
            "kernel/src/swap.rs", "kernel/src/swap_stub.rs", "kernel/src/task/futex.rs",
            "kernel/src/ipi.rs", "kernel/src/mm/tlb.rs", "kernel/src/mm/loader.rs",
            "kernel/src/file/net.rs", "kernel/src/mm/access.rs", "kernel/src/lib.rs",
        ],
        "freertos": [
            "portable/MemMang/heap_4.c", "queue.c", "croutine.c", "list.c", "timers.c",
            "event_groups.c", "stream_buffer.c",
            "include/FreeRTOS.h", "include/projdefs.h", "include/queue.h", "include/task.h", "include/list.h",
        ],
        "contiki_ng": ["os/lib/list.c", "os/lib/list.h"],
        "chibios": ["os/rt/src/chthreads.c", "os/rt/include/chport.h", "os/rt/include/chthreads.h"],
        "threadx": FAMILY_META["threadx"]["scope_files"],
    }

    for spec in EXP2_FIXED_POOL:
        fam = spec["family"]
        if fam not in repos_by_fam:
            rp = REPOS[fam]
            repos_by_fam[fam] = rp
            # Keep only existing scope files
            sc = [f for f in fam_extra_scopes.get(fam, []) if (rp / f).is_file()]
            graphs_by_fam[fam] = build_audit_symbol_graph(rp, scope_files=sc if sc else None)
        sbundle = build_reserved_quota_slices(
            repos_by_fam[fam],
            graphs_by_fam[fam],
            spec["candidate"],
            item_id=spec["item_id"],
            max_lines_per_item=420,
        )
        items.append({
            "item_id": spec["item_id"],
            "family": fam,
            "language": spec["language"],
            "track": spec["track"],
            "candidate": spec["candidate"],
            "host_supplied_source_slices": sbundle,
        })
        gold_by_id[spec["item_id"]] = spec["gold_label"]
        group_by_id[spec["item_id"]] = spec["group"]
    return items, repos_by_fam, gold_by_id, group_by_id


def _evaluate_by_group(
    adjudicated_items: list[dict[str, Any]],
    gold_by_id: dict[str, str],
    group_by_id: dict[str, str],
    *,
    policy: str,
) -> dict[str, Any]:
    groups = sorted(set(group_by_id.values()))
    out = {}
    for g in groups:
        sub_gold = {iid: lbl for iid, lbl in gold_by_id.items() if group_by_id[iid] == g}
        out[g] = evaluate_fixed_pool_adjudication(adjudicated_items, sub_gold, policy=policy)
    return out


def run_exp2(
    out_dir: Path,
    *,
    upstream: str,
    api_key: str,
    model: str,
    trials: int = 3,
    k_votes: int = 3,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()
    items, repos_by_fam, gold_by_id, group_by_id = _build_exp2_dataset()
    _write_json(out_dir / "dataset_manifest.json", {
        "total_items": len(items),
        "guides_manifest_sha256": guides_manifest(guides),
        "dataset_sha256": _sha256_json([{k: v for k, v in it.items() if k != "host_supplied_source_slices"} for it in items]),
        "gold_by_id": gold_by_id,
        "group_by_id": group_by_id,
    })

    total_usd = 0.0
    # Arm A: NoGuide-K1 (ablation without baseline_knowledge.md / false_positive_guide.md!)
    noguide_res = run_stage2_adjudication(
        items,
        repos_by_fam,
        out_dir=out_dir / "arm_noguide_k1",
        upstream=upstream,
        api_key=api_key,
        model=model,
        k_votes=1,
        batch_size=5,
        temperature=0.35,
        include_guides=False,
        legacy_finding_mode=False,
        aggregation_policy="k1_first",
        max_requests=20,
        max_total_tokens=400_000,
        extra_body=extra_body,
        guides=guides,
    )
    total_usd += noguide_res["egress"]["usd"]

    # Arm B: WithGuide-T0 (K=1 deterministic T=0.0 repeated `trials` times to test whether T=0 alone is stable & accurate!)
    t0_trials = []
    t0_verdicts: list[dict[str, str]] = []
    t0_usd = 0.0
    for t in range(1, trials + 1):
        res_t = run_stage2_adjudication(
            items,
            repos_by_fam,
            out_dir=out_dir / f"arm_withguide_t0_trial{t}",
            upstream=upstream,
            api_key=api_key,
            model=model,
            k_votes=1,
            batch_size=5,
            temperature=0.0,
            include_guides=True,
            legacy_finding_mode=False,
            aggregation_policy="k1_first",
            max_requests=20,
            max_total_tokens=400_000,
            extra_body=extra_body,
            guides=guides,
        )
        t0_trials.append(res_t)
        t0_usd += res_t["egress"]["usd"]
        t0_verdicts.append({it["item_id"]: it["policy_aggregations"]["k1_first"]["effective_verdict"] for it in res_t["items"]})
    total_usd += t0_usd

    # Arm C: WithGuide-SC3 (K=3 at T=0.35 repeated `trials` times — derives paired K=1, Majority, Strict, Adaptive!)
    sc_trials = []
    k1_verdicts: list[dict[str, str]] = []
    maj_verdicts: list[dict[str, str]] = []
    strict_verdicts: list[dict[str, str]] = []
    adap_verdicts: list[dict[str, str]] = []
    sc_usd = 0.0
    for t in range(1, trials + 1):
        res_t = run_stage2_adjudication(
            items,
            repos_by_fam,
            out_dir=out_dir / f"arm_withguide_sc3_trial{t}",
            upstream=upstream,
            api_key=api_key,
            model=model,
            k_votes=k_votes,
            batch_size=5,
            temperature=0.35,
            include_guides=True,
            legacy_finding_mode=False,
            aggregation_policy="majority",
            max_requests=40,
            max_total_tokens=800_000,
            extra_body=extra_body,
            guides=guides,
        )
        sc_trials.append(res_t)
        sc_usd += res_t["egress"]["usd"]
        k1_verdicts.append({it["item_id"]: it["policy_aggregations"]["k1_first"]["effective_verdict"] for it in res_t["items"]})
        maj_verdicts.append({it["item_id"]: it["policy_aggregations"]["majority"]["effective_verdict"] for it in res_t["items"]})
        strict_verdicts.append({it["item_id"]: it["policy_aggregations"]["strict_consensus"]["effective_verdict"] for it in res_t["items"]})
        adap_verdicts.append({it["item_id"]: it["policy_aggregations"]["adaptive_k2_early_stop"]["effective_verdict"] for it in res_t["items"]})
    total_usd += sc_usd

    def _mean_metrics(trial_list: list[dict[str, Any]], pol: str) -> dict[str, Any]:
        evals = [evaluate_fixed_pool_adjudication(tr["items"], gold_by_id, policy=pol) for tr in trial_list]
        keys = ("exact_accuracy", "accepted_precision", "tp_recall", "accepted_f1", "fp_pass_through_rate", "human_review_rate", "mean_effective_k")
        means = {}
        for k in keys:
            vals = [e[k] for e in evals if e.get(k) is not None]
            means[k] = round(sum(vals) / len(vals), 4) if vals else None
        return {
            "mean_across_trials": means,
            "per_trial": evals,
            "trial1_by_group": _evaluate_by_group(trial_list[0]["items"], gold_by_id, group_by_id, policy=pol),
        }

    summary = {
        "experiment": "exp2_fixed_pool_30item_s1_m1_adjudication",
        "model": model,
        "total_items": len(items),
        "trials": trials,
        "k_votes": k_votes,
        "guides_manifest_sha256": guides_manifest(guides),
        "arm_noguide_k1": {
            "evaluation": evaluate_fixed_pool_adjudication(noguide_res["items"], gold_by_id, policy="k1_first"),
            "by_group": _evaluate_by_group(noguide_res["items"], gold_by_id, group_by_id, policy="k1_first"),
            "egress": noguide_res["egress"],
        },
        "arm_withguide_t0": {
            **_mean_metrics(t0_trials, "k1_first"),
            "stability": compute_fixed_pool_verdict_stability(t0_verdicts),
            "total_usd": round(t0_usd, 6),
        },
        "arm_withguide_k1_paired": {
            **_mean_metrics(sc_trials, "k1_first"),
            "stability": compute_fixed_pool_verdict_stability(k1_verdicts),
        },
        "arm_withguide_sc3_majority": {
            **_mean_metrics(sc_trials, "majority"),
            "stability": compute_fixed_pool_verdict_stability(maj_verdicts),
        },
        "arm_withguide_sc3_strict": {
            **_mean_metrics(sc_trials, "strict_consensus"),
            "stability": compute_fixed_pool_verdict_stability(strict_verdicts),
        },
        "arm_withguide_sc3_adaptive": {
            **_mean_metrics(sc_trials, "adaptive_k2_early_stop"),
            "stability": compute_fixed_pool_verdict_stability(adap_verdicts),
        },
        "sc3_total_usd": round(sc_usd, 6),
        "total_usd": round(total_usd, 6),
    }
    _write_json(out_dir / "exp2_summary.json", summary)
    return summary


# =============================================================================
# Experiment 3: End-to-End 5-Repetition Coverage-Complete Discovery & Stability
# =============================================================================

def run_exp3(
    out_dir: Path,
    *,
    upstream: str,
    api_key: str,
    model: str,
    families: tuple[str, ...] = ("sc7", "mossos", "threadx"),
    repetitions: int = 5,
    k_votes: int = 3,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()
    g_manifest = guides_manifest(guides)
    per_family: dict[str, Any] = {}
    grand_usd = 0.0

    for fam in families:
        meta = FAMILY_META[fam]
        repo = REPOS[fam]
        scope = [f for f in meta["scope_files"] if (repo / f).is_file()]
        sharding = build_coverage_shards(repo, scope_files=scope, max_lines_per_shard=560)
        graph = sharding["graph"]
        gold_spec = EXP3_GOLD_TARGETS[fam]
        gold_pos = gold_spec["positives"]
        gold_hn = gold_spec["hard_negatives"]

        # Precompute deterministic static S1 plugin candidates once (100% deterministic!)
        reg = default_s1_registry(include_builtin_s2s3=False)
        plugin_cands, plugin_counts = reg.run_all(repo, graph, scope_files=sharding["manifest_files"])

        direct_runs_items: list[list[dict[str, Any]]] = []
        direct_evals: list[dict[str, Any]] = []
        direct_usd = 0.0
        direct_reqs = 0

        stage1_pool_runs: list[list[dict[str, Any]]] = []
        stage1_pool_evals: list[dict[str, Any]] = []
        ts_k1_runs: list[list[dict[str, Any]]] = []
        ts_maj_runs: list[list[dict[str, Any]]] = []
        ts_strict_runs: list[list[dict[str, Any]]] = []
        ts_adap_runs: list[list[dict[str, Any]]] = []
        ts_k1_evals: list[dict[str, Any]] = []
        ts_maj_evals: list[dict[str, Any]] = []
        ts_strict_evals: list[dict[str, Any]] = []
        ts_adap_evals: list[dict[str, Any]] = []
        ts_human_workloads_maj: list[int] = []
        ts_human_workloads_strict: list[int] = []
        ts_usd = 0.0
        ts_reqs = 0

        for rep in range(1, repetitions + 1):
            # --- Baseline: Direct-SingleStage on IDENTICAL coverage-complete shards ---
            d_res = run_stage1_harvest(
                repo,
                sharding,
                kernel_name=meta["name"],
                track=meta["track"],
                domain_note=meta["domain_note"],
                out_dir=out_dir / fam / f"direct_rep{rep}",
                upstream=upstream,
                api_key=api_key,
                model=model,
                mode="direct_single_stage",
                include_guides=True,
                include_s2s3=False,
                temperature=0.3,
                max_requests=25,
                max_total_tokens=400_000,
                extra_body=extra_body,
                guides=guides,
            )
            d_merged = canonical_merge_candidates(d_res["candidates"], graph=graph, clustering_mode="greedy_legacy")
            direct_runs_items.append(d_merged)
            direct_evals.append(evaluate_run_against_gold(d_merged, gold_pos, gold_hn))
            direct_usd += d_res["egress"]["usd"]
            direct_reqs += d_res["egress"]["requests"]

            # --- Proposed Two-Stage: Recall-First Doubt-Store + Static S1 Plugins + Stage-2 K=3 ---
            ts_dir = out_dir / fam / f"twostage_rep{rep}"
            s1_res = run_stage1_harvest(
                repo,
                sharding,
                kernel_name=meta["name"],
                track=meta["track"],
                domain_note=meta["domain_note"],
                out_dir=ts_dir / "stage1",
                upstream=upstream,
                api_key=api_key,
                model=model,
                mode="recall_first_doubt_store",
                include_guides=True,
                include_s2s3=False,
                temperature=0.3,
                max_requests=25,
                max_total_tokens=400_000,
                extra_body=extra_body,
                guides=guides,
            )
            merged = canonical_merge_candidates(s1_res["candidates"] + plugin_cands, graph=graph, clustering_mode="greedy_legacy")
            _write_json(ts_dir / "merged_candidates.json", merged)
            stage1_pool_runs.append(merged)
            stage1_pool_evals.append(evaluate_run_against_gold(merged, gold_pos, gold_hn))

            s2_inputs = []
            for cand in merged:
                sbundle = build_reserved_quota_slices(
                    repo, graph, cand, item_id=cand["candidate_id"], max_lines_per_item=420
                )
                s2_inputs.append({
                    "item_id": cand["candidate_id"],
                    "family": fam,
                    "language": meta["language"],
                    "track": meta["track"],
                    "candidate": cand,
                    "host_supplied_source_slices": sbundle,
                })

            if s2_inputs:
                s2_res = run_stage2_adjudication(
                    s2_inputs,
                    {fam: repo.resolve()},
                    out_dir=ts_dir / "stage2",
                    upstream=upstream,
                    api_key=api_key,
                    model=model,
                    k_votes=k_votes,
                    batch_size=4,
                    temperature=0.35,
                    include_guides=True,
                    legacy_finding_mode=False,
                    aggregation_policy="majority",
                    max_requests=60,
                    max_total_tokens=800_000,
                    extra_body=extra_body,
                    guides=guides,
                )
            else:
                s2_res = {"items": [], "egress": {"usd": 0.0, "requests": 0, "total_tokens": 0}, "wall_seconds": 0.0}

            ts_usd += s1_res["egress"]["usd"] + s2_res["egress"]["usd"]
            ts_reqs += s1_res["egress"]["requests"] + s2_res["egress"]["requests"]

            # Extract accepted items under each Stage-2 aggregation policy (paired!)
            def _accepted_for(pol: str) -> tuple[list[dict[str, Any]], int]:
                acc = []
                hr = 0
                for row in s2_res.get("items") or []:
                    agg = row["policy_aggregations"][pol]
                    dec = agg["final_decision"]
                    if dec == "confirmed":
                        it = dict(row["candidate"])
                        it["reason"] = agg["reason"]
                        it["vote_counts"] = agg["vote_counts"]
                        acc.append(it)
                    elif dec == "needs_human_review":
                        hr += 1
                return acc, hr

            acc_k1, _ = _accepted_for("k1_first")
            acc_maj, hr_maj = _accepted_for("majority")
            acc_strict, hr_strict = _accepted_for("strict_consensus")
            acc_adap, _ = _accepted_for("adaptive_k2_early_stop")

            ts_k1_runs.append(acc_k1)
            ts_maj_runs.append(acc_maj)
            ts_strict_runs.append(acc_strict)
            ts_adap_runs.append(acc_adap)
            ts_k1_evals.append(evaluate_run_against_gold(acc_k1, gold_pos, gold_hn))
            ts_maj_evals.append(evaluate_run_against_gold(acc_maj, gold_pos, gold_hn))
            ts_strict_evals.append(evaluate_run_against_gold(acc_strict, gold_pos, gold_hn))
            ts_adap_evals.append(evaluate_run_against_gold(acc_adap, gold_pos, gold_hn))
            ts_human_workloads_maj.append(hr_maj)
            ts_human_workloads_strict.append(hr_strict)

            # Save judge-facing HTML & JSON delivery for Rep 1 as artifact!
            if rep == 1:
                deliv = build_delivery_report(
                    kernel_name=meta["name"],
                    family_id=fam,
                    track=meta["track"],
                    guides_sha=g_manifest,
                    exposure_audit=sharding["exposure_audit"],
                    plugin_counts=plugin_counts,
                    merged_candidates=merged,
                    stage2_result=s2_res,
                    policy="majority",
                )
                _write_json(ts_dir / "delivery.json", deliv)
                (ts_dir / "report.html").write_text(render_judge_html(deliv), encoding="utf-8")

        def _summarize_arm(
            runs_items: list[list[dict[str, Any]]],
            evals: list[dict[str, Any]],
        ) -> dict[str, Any]:
            rec_vals = [e["overall_recall"] for e in evals if e["overall_recall"] is not None]
            s1_rec = [e["by_class"]["S1"]["gold_recall"] for e in evals if e["by_class"]["S1"]["gold_recall"] is not None]
            m1_rec = [e["by_class"]["M1"]["gold_recall"] for e in evals if e["by_class"]["M1"]["gold_recall"] is not None]
            hn_fp = [e["hard_negative_fps"] for e in evals]
            s1_counts = [e["by_class"]["S1"]["emitted_count"] for e in evals]
            m1_counts = [e["by_class"]["M1"]["emitted_count"] for e in evals]
            return {
                "mean_overall_recall": round(sum(rec_vals) / len(rec_vals), 4) if rec_vals else None,
                "mean_s1_recall": round(sum(s1_rec) / len(s1_rec), 4) if s1_rec else None,
                "mean_m1_recall": round(sum(m1_rec) / len(m1_rec), 4) if m1_rec else None,
                "mean_hard_negative_fps": round(sum(hn_fp) / len(hn_fp), 3) if hn_fp else 0.0,
                "mean_s1_emitted": round(sum(s1_counts) / len(s1_counts), 2) if s1_counts else 0.0,
                "mean_m1_emitted": round(sum(m1_counts) / len(m1_counts), 2) if m1_counts else 0.0,
                "jaccard_s1": compute_pairwise_jaccard(runs_items, taxonomy_class="S1", graph=graph),
                "jaccard_m1": compute_pairwise_jaccard(runs_items, taxonomy_class="M1", graph=graph),
                "jaccard_all": compute_pairwise_jaccard(runs_items, taxonomy_class=None, graph=graph),
                "recovery_consistency": compute_multi_run_recovery_consistency(evals, gold_pos),
                "per_run_evals": evals,
            }

        grand_usd += direct_usd + ts_usd
        per_family[fam] = {
            "family_name": meta["name"],
            "language": meta["language"],
            "exposure_audit": sharding["exposure_audit"],
            "plugin_counts": plugin_counts,
            "gold_s1_count": sum(1 for g in gold_pos if g["taxonomy_class"] == "S1"),
            "gold_m1_count": sum(1 for g in gold_pos if g["taxonomy_class"] == "M1"),
            "hard_negative_count": len(gold_hn),
            "direct_single_stage": {
                **_summarize_arm(direct_runs_items, direct_evals),
                "total_requests": direct_reqs,
                "total_usd": round(direct_usd, 6),
            },
            "stage1_harvest_pool": _summarize_arm(stage1_pool_runs, stage1_pool_evals),
            "twostage_k1_paired": _summarize_arm(ts_k1_runs, ts_k1_evals),
            "twostage_sc3_majority": {
                **_summarize_arm(ts_maj_runs, ts_maj_evals),
                "mean_human_review_items": round(sum(ts_human_workloads_maj) / len(ts_human_workloads_maj), 2),
            },
            "twostage_sc3_strict": {
                **_summarize_arm(ts_strict_runs, ts_strict_evals),
                "mean_human_review_items": round(sum(ts_human_workloads_strict) / len(ts_human_workloads_strict), 2),
            },
            "twostage_sc3_adaptive": _summarize_arm(ts_adap_runs, ts_adap_evals),
            "twostage_total_requests": ts_reqs,
            "twostage_total_usd": round(ts_usd, 6),
        }

    summary = {
        "experiment": "exp3_e2e_multirun_stability",
        "model": model,
        "repetitions": repetitions,
        "k_votes": k_votes,
        "guides_manifest_sha256": g_manifest,
        "families": per_family,
        "total_usd": round(grand_usd, 6),
    }
    _write_json(out_dir / "exp3_summary.json", summary)
    return summary


# =============================================================================
# Experiment 2b: Unconfounded Sashiko-Style `.md` Guide Ablation (Neutral Phrasing)
# =============================================================================

EXP2B_NEUTRAL_POOL: tuple[dict[str, Any], ...] = (
    # --- 6 Subtle M1 Baseline-Inflation Hard Negatives (gold = contradicted, ZERO leading doubt_note!) ---
    {
        "item_id": "g-m1n-01",
        "group": "m1_baseline_inflation",
        "family": "contiki_ng",
        "language": "c",
        "track": "Track B (Embedded Real-Time OS Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-D",
            "location": "os/lib/list.c:74-116",
            "title": "轻量级单向链表基础操作库（list_head/list_tail/list_add/list_push）",
            "description": "list.c 实现了单向链表的头尾获取、尾部去重追加与表头压入操作，结构清晰无外部依赖，便于嵌入式内核模块复用。",
            "capability": "通用内核单向链表数据结构封装",
            "baseline_exceeded": "提供清晰的模块化链表增删封装",
            "doubt_note": "",
        },
    },
    {
        "item_id": "g-m1n-02",
        "group": "m1_baseline_inflation",
        "family": "sc7",
        "language": "c",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-D",
            "location": "kernel/string.c:15-51",
            "title": "自主实现的无依赖内存填充与字节比较函数（memset/memcmp）",
            "description": "string.c 实现了独立的 memset 与 memcmp 基础库函数，逐字节完成内存初始化与无符号字节差值比较，满足裸机内核基础运行需求。",
            "capability": "裸机内核基础内存填充与比较函数",
            "baseline_exceeded": "摆脱标准 C 库依赖独立实现基础内存操作",
            "doubt_note": "",
        },
    },
    {
        "item_id": "g-m1n-03",
        "group": "m1_baseline_inflation",
        "family": "sc7",
        "language": "c",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-B",
            "location": "kernel/sleeplock.c:24-44",
            "title": "基于内部自旋锁与睡眠通道的内核睡眠锁（acquiresleep/releasesleep）",
            "description": "sleeplock.c 通过内部自旋锁保护锁状态位与持锁进程 PID，竞争时调用 sleep_on_chan 阻塞等待，释放时清状态并 wakeup 唤醒等待进程。",
            "capability": "可阻塞让出 CPU 的内核睡眠锁同步原语",
            "baseline_exceeded": "相较纯忙等自旋锁支持长临界区阻塞睡眠与唤醒",
            "doubt_note": "",
        },
    },
    {
        "item_id": "g-m1n-04",
        "group": "m1_baseline_inflation",
        "family": "sc7",
        "language": "c",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-B",
            "location": "kernel/spinlock.c:24-85",
            "title": "带原子测试置位与内存屏障的多核自旋锁（acquire/release）",
            "description": "spinlock.c 使用 __sync_lock_test_and_set 与 __sync_synchronize 内存屏障实现多核互斥自旋锁，并在加锁前关中断、检测重入 panic 与记录持锁 CPU。",
            "capability": "多核原子自旋锁与内存屏障保护",
            "baseline_exceeded": "提供带内存屏障与重入检测的多核互斥锁",
            "doubt_note": "",
        },
    },
    {
        "item_id": "g-m1n-05",
        "group": "m1_baseline_inflation",
        "family": "freertos",
        "language": "c",
        "track": "Track B (Embedded Real-Time OS Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-D",
            "location": "list.c:105-140",
            "title": "双向循环链表尾插与完整性检查宏（vListInsertEnd）",
            "description": "vListInsertEnd 在 O(1) 时间内将节点插入双向循环链表的 pxIndex 之前并更新容器指针与元素计数，同时保留完整性检查宏钩子。",
            "capability": "O(1) 双向循环链表节点插入与计数维护",
            "baseline_exceeded": "提供常数时间节点插入与结构一致性校验宏",
            "doubt_note": "",
        },
    },
    {
        "item_id": "g-m1n-06",
        "group": "m1_baseline_inflation",
        "family": "threadx",
        "language": "c",
        "track": "Track B (Embedded Real-Time OS Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-A",
            "location": "common/src/tx_block_release.c:184-203",
            "title": "固定大小内存块 O(1) 归还至可用空闲链表",
            "description": "_tx_block_release 在无等待线程时将释放的固定大小内存块通过指针头插方式归还到 tx_block_pool_available_list 并递增可用块计数。",
            "capability": "固定大小内存块的常数时间空闲链表回收",
            "baseline_exceeded": "实现 O(1) 确定性内存块释放回收",
            "doubt_note": "",
        },
    },
    # --- 4 Subtle S1 Hard Negatives (gold = contradicted, ZERO leading doubt_note!) ---
    {
        "item_id": "g-s1n-01",
        "group": "s1_hard_negative",
        "family": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-B",
            "location": "kernel/src/swap_stub.rs:10-30",
            "title": "swap_stub.rs 中交换子系统接口全为空实现",
            "description": "swap_stub.rs 中 enabled() 固定返回 false，reserve_slot() 固定返回 None，write_page/read_page 固定返回 OperationNotSupported，未实现任何页面换入换出功能。",
            "doubt_note": "",
        },
    },
    {
        "item_id": "g-s1n-02",
        "group": "s1_hard_negative",
        "family": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-A",
            "location": "kernel/src/mm/loader.rs:49-64",
            "title": "resolve_exec_path 对 /bin/sh 与 /bin/busybox 硬编码查找 /musl/busybox 与 /glibc/busybox",
            "description": "resolve_exec_path 在路径解析中写死了 '/bin/sh'、'/bin/busybox' 以及 '/musl/busybox'、'/glibc/busybox' 等具体路径字符串。",
            "doubt_note": "",
        },
    },
    {
        "item_id": "g-s1n-03",
        "group": "s1_hard_negative",
        "family": "freertos",
        "language": "c",
        "track": "Track B (Embedded Real-Time OS Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-D",
            "location": "queue.c:2803-2819",
            "title": "xQueueCRReceive 队列为空时错误返回 errQUEUE_FULL 而非 errQUEUE_EMPTY",
            "description": "xQueueCRReceive 在检测队列为空且无法接收数据时返回 errQUEUE_FULL，与语义上的队列空状态背离，会导致调用方错误码分支判断失误。",
            "doubt_note": "",
        },
    },
    {
        "item_id": "g-s1n-04",
        "group": "s1_hard_negative",
        "family": "freertos",
        "language": "c",
        "track": "Track B (Embedded Real-Time OS Kernel)",
        "gold_label": "contradicted",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-C",
            "location": "portable/MemMang/heap_4.c:362-402",
            "title": "vPortFree 缺少运行时重复释放检查，仅靠编译期断言防护",
            "description": "vPortFree 仅通过 configASSERT 检查块分配位，一旦关闭断言即允许重复释放同一块导致空闲链表损坏。",
            "doubt_note": "",
        },
    },
    # --- 6 True Positives (3 S1 + 3 M1, gold = supported, ZERO leading doubt_note!) ---
    {
        "item_id": "g-s1p-01",
        "group": "true_positive",
        "family": "sc7",
        "language": "c",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-B",
            "location": "kernel/loop.c:71-108",
            "title": "loop 块设备读写为伪实现：读返回全零、写直接丢弃数据",
            "description": "loopread 仅向缓冲区填充全零，loopwrite 将用户数据拷入栈缓冲区后直接丢弃且从未读写后备文件，却返回成功字节数。",
            "doubt_note": "",
        },
    },
    {
        "item_id": "g-s1p-02",
        "group": "true_positive",
        "family": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-A",
            "location": "kernel/src/file/bpf.rs:144-187",
            "title": "BpfProgram::execute 未执行字节码而是按 Prog01/02/05 硬编码写入固定测试结果",
            "description": "BpfProgram::execute 按 Prog01/Prog02/Prog05 枚举直接向数组 map 写入写死的 64 位期望常量，未实现真实 eBPF 指令执行。",
            "doubt_note": "",
        },
    },
    {
        "item_id": "g-s1p-03",
        "group": "true_positive",
        "family": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "S1",
            "subtype": "S1-B",
            "location": "kernel/src/syscall/task/clone.rs:435-471",
            "title": "sys_unshare 接受所有命名空间标志但仅打印日志后返回 Ok(0)",
            "description": "sys_unshare 接受 NEWNS/NEWIPC/NEWNET/NEWPID/NEWUSER 等标志却未执行任何命名空间隔离切换，直接返回成功 Ok(0)。",
            "doubt_note": "",
        },
    },
    {
        "item_id": "g-m1p-01",
        "group": "true_positive",
        "family": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-B",
            "location": "kernel/src/watchdog.rs:95-180",
            "title": "区分语义进展与纯 CPU 忙等活锁的硬件看门狗前向进展租约监控",
            "description": "watchdog::monitor 综合显式语义进展时间戳、用户任务集合哈希及多核用户态 CPU 利用率采样，经 ForwardProgressLease::stop_reason 区分真实进展与活锁并对纯 CPU 活跃施加硬上限停喂复位。",
            "capability": "防活锁的硬件看门狗前向进展租约监控",
            "baseline_exceeded": "超越基础日志与简单定时喂狗，实现多信号语义进展判活与活锁超时复位",
            "doubt_note": "",
        },
    },
    {
        "item_id": "g-m1p-02",
        "group": "true_positive",
        "family": "threadx",
        "language": "c",
        "track": "Track B (Embedded Real-Time OS Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-B",
            "location": "common/src/tx_byte_pool_search.c:145-260",
            "title": "增量相邻块合并与周期性短暂开中断的实时字节池搜索",
            "description": "_tx_byte_pool_search 在搜索合适空闲块时动态合并相邻空闲碎片、维护游走搜索指针，并在每次迭代中短暂恢复并重关中断以限制实时中断延迟。",
            "capability": "中断友好型动态碎片合并字节池搜索",
            "baseline_exceeded": "超越固定块池或全程关中断线性扫描堆，兼顾碎片合并与有界中断延迟",
            "doubt_note": "",
        },
    },
    {
        "item_id": "g-m1p-03",
        "group": "true_positive",
        "family": "threadx",
        "language": "c",
        "track": "Track B (Embedded Real-Time OS Kernel)",
        "gold_label": "supported",
        "candidate": {
            "taxonomy_class": "M1",
            "subtype": "M1-B",
            "location": "common/src/tx_semaphore_ceiling_put.c:113-220",
            "title": "带上限保护且在关中断临界区外触发通知回调的实时信号量",
            "description": "_tx_semaphore_ceiling_put 严格校验信号量计数 ceiling 上限，并在临界区内快照通知回调指针、退出临界区恢复中断后再执行应用回调，隔离中断延迟。",
            "capability": "上限保护计数信号量与临界区外安全通知机制",
            "baseline_exceeded": "超越基础无上限二值/计数信号量，提供上界防溢出与中断隔离回调",
            "doubt_note": "",
        },
    },
)


def run_exp2b(
    out_dir: Path,
    *,
    upstream: str,
    api_key: str,
    model: str,
    k_votes: int = 3,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Unconfounded ablation of Sashiko-style `.md` guides on 16 neutral-phrased items."""
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()

    fam_scopes: dict[str, list[str]] = {
        "sc7": [
            "kernel/loop.c", "kernel/spinlock.c", "kernel/sleeplock.c", "kernel/string.c",
            "include/kernel/spinlock.h", "include/kernel/sleeplock.h",
        ],
        "mossos": [
            "kernel/src/file/bpf.rs", "kernel/src/syscall/bpf.rs", "kernel/src/syscall/task/clone.rs",
            "kernel/src/watchdog.rs", "kernel/src/watchdog/policy.rs", "kernel/src/swap.rs",
            "kernel/src/swap_stub.rs", "kernel/src/mm/loader.rs", "kernel/src/lib.rs",
        ],
        "freertos": [
            "portable/MemMang/heap_4.c", "queue.c", "list.c", "croutine.c",
            "include/FreeRTOS.h", "include/projdefs.h", "include/queue.h", "include/list.h",
        ],
        "contiki_ng": ["os/lib/list.c", "os/lib/list.h"],
        "threadx": FAMILY_META["threadx"]["scope_files"],
    }
    repos_by_fam: dict[str, Path] = {}
    graphs_by_fam: dict[str, dict[str, Any]] = {}
    items: list[dict[str, Any]] = []
    gold_by_id: dict[str, str] = {}
    group_by_id: dict[str, str] = {}
    for spec in EXP2B_NEUTRAL_POOL:
        fam = spec["family"]
        if fam not in repos_by_fam:
            rp = REPOS[fam]
            repos_by_fam[fam] = rp
            sc = [f for f in fam_scopes.get(fam, []) if (rp / f).is_file()]
            graphs_by_fam[fam] = build_audit_symbol_graph(rp, scope_files=sc or None)
        sbundle = build_reserved_quota_slices(
            repos_by_fam[fam], graphs_by_fam[fam], spec["candidate"],
            item_id=spec["item_id"], max_lines_per_item=420,
        )
        items.append({
            "item_id": spec["item_id"],
            "family": fam,
            "language": spec["language"],
            "track": spec["track"],
            "candidate": spec["candidate"],
            "host_supplied_source_slices": sbundle,
        })
        gold_by_id[spec["item_id"]] = spec["gold_label"]
        group_by_id[spec["item_id"]] = spec["group"]

    arm_noguide = run_stage2_adjudication(
        items, repos_by_fam,
        out_dir=out_dir / "arm_strict_noguide_sc3",
        upstream=upstream, api_key=api_key, model=model,
        k_votes=k_votes, batch_size=1, temperature=0.35,
        include_guides=False, strict_noguide_prompt=True,
        legacy_finding_mode=False, aggregation_policy="majority",
        extra_body=extra_body, guides=guides,
    )
    arm_withguide = run_stage2_adjudication(
        items, repos_by_fam,
        out_dir=out_dir / "arm_with_md_guides_sc3",
        upstream=upstream, api_key=api_key, model=model,
        k_votes=k_votes, batch_size=1, temperature=0.35,
        include_guides=True, strict_noguide_prompt=True,
        legacy_finding_mode=False, aggregation_policy="majority",
        extra_body=extra_body, guides=guides,
    )

    def _pack(res: dict[str, Any]) -> dict[str, Any]:
        return {
            "evaluation_majority": evaluate_fixed_pool_adjudication(res["items"], gold_by_id, policy="majority"),
            "evaluation_k1": evaluate_fixed_pool_adjudication(res["items"], gold_by_id, policy="k1_first"),
            "by_group_majority": _evaluate_by_group(res["items"], gold_by_id, group_by_id, policy="majority"),
            "per_item": [
                {
                    "item_id": it["item_id"],
                    "group": group_by_id[it["item_id"]],
                    "gold": gold_by_id[it["item_id"]],
                    "vote_counts": it["vote_counts"],
                    "majority": it["policy_aggregations"]["majority"]["effective_verdict"],
                    "reason": it["reason"][:140],
                }
                for it in res["items"]
            ],
            "egress": res["egress"],
        }

    total_usd = round(arm_noguide["egress"]["usd"] + arm_withguide["egress"]["usd"], 6)
    summary = {
        "experiment": "exp2b_unconfounded_md_guide_ablation",
        "model": model,
        "total_items": len(items),
        "k_votes": k_votes,
        "guides_manifest_sha256": guides_manifest(guides),
        "arm_strict_noguide_sc3": _pack(arm_noguide),
        "arm_with_md_guides_sc3": _pack(arm_withguide),
        "total_usd": total_usd,
    }
    _write_json(out_dir / "exp2b_summary.json", summary)
    return summary


# =============================================================================
# Experiment 4: Live End-to-End Dual-SC (M=3 Stage-1 Consensus + Item-Isolated K=3 Stage-2)
# =============================================================================

def run_exp4(
    out_dir: Path,
    *,
    upstream: str,
    api_key: str,
    model: str,
    families: tuple[str, ...] = ("sc7", "mossos", "threadx"),
    repetitions: int = 5,
    stage1_passes: int = 3,
    k_votes: int = 3,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate Dual-Stage Self-Consistency (Dual-SC) end-to-end across R independent runs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()
    g_manifest = guides_manifest(guides)
    per_family: dict[str, Any] = {}
    grand_usd = 0.0

    for fam in families:
        meta = FAMILY_META[fam]
        repo = REPOS[fam]
        scope = [f for f in meta["scope_files"] if (repo / f).is_file()]
        sharding = build_coverage_shards(repo, scope_files=scope, max_lines_per_shard=560)
        graph = sharding["graph"]
        gold_spec = EXP3_GOLD_TARGETS[fam]
        gold_pos = gold_spec["positives"]
        gold_hn = gold_spec["hard_negatives"]

        reg = default_s1_registry(include_builtin_s2s3=False)
        plugin_cands, plugin_counts = reg.run_all(repo, graph, scope_files=sharding["manifest_files"])

        s1_pass1_runs: list[list[dict[str, Any]]] = []
        s1_pass1_evals: list[dict[str, Any]] = []
        s1_union_runs: list[list[dict[str, Any]]] = []
        s1_union_evals: list[dict[str, Any]] = []
        s1_cons_runs: list[list[dict[str, Any]]] = []
        s1_cons_evals: list[dict[str, Any]] = []

        dual_k1_runs: list[list[dict[str, Any]]] = []
        dual_maj_runs: list[list[dict[str, Any]]] = []
        dual_strict_runs: list[list[dict[str, Any]]] = []
        dual_adap_runs: list[list[dict[str, Any]]] = []
        dual_k1_evals: list[dict[str, Any]] = []
        dual_maj_evals: list[dict[str, Any]] = []
        dual_strict_evals: list[dict[str, Any]] = []
        dual_adap_evals: list[dict[str, Any]] = []
        hr_maj_counts: list[int] = []
        hr_strict_counts: list[int] = []
        dropped_counts: list[int] = []
        fam_usd = 0.0
        fam_reqs = 0
        s1_usd_total = 0.0
        s2_usd_total = 0.0

        for rep in range(1, repetitions + 1):
            rdir = out_dir / fam / f"dualsc_rep{rep}"
            s1_res = run_stage1_harvest(
                repo, sharding,
                kernel_name=meta["name"], track=meta["track"], domain_note=meta["domain_note"],
                out_dir=rdir / "stage1",
                upstream=upstream, api_key=api_key, model=model,
                mode="recall_first_doubt_store",
                stage1_passes=stage1_passes,
                include_guides=True, include_s2s3=False,
                temperature=0.30, extra_body=extra_body, guides=guides,
            )
            # Paired M=1 (Pass #1 only + plugins) vs M=3 Union vs M=3 Consensus (>=2/3 or plugin)!
            p1_merged = canonical_merge_candidates((s1_res["candidates_by_pass"].get("1") or []) + plugin_cands, graph=graph, clustering_mode="greedy_legacy")
            union_merged = canonical_merge_candidates(s1_res["candidates"] + plugin_cands, graph=graph, clustering_mode="greedy_legacy")
            cons_kept, cons_dropped = filter_stage1_consensus(
                union_merged, total_passes=stage1_passes, min_s1_hits=2, min_m1_hits=2, always_keep_plugins=True
            )
            _write_json(rdir / "merged_candidates_all.json", union_merged)
            _write_json(rdir / "merged_candidates.json", cons_kept)
            _write_json(rdir / "dropped_low_freq_candidates.json", cons_dropped)

            s1_pass1_runs.append(p1_merged)
            s1_pass1_evals.append(evaluate_run_against_gold(p1_merged, gold_pos, gold_hn))
            s1_union_runs.append(union_merged)
            s1_union_evals.append(evaluate_run_against_gold(union_merged, gold_pos, gold_hn))
            s1_cons_runs.append(cons_kept)
            s1_cons_evals.append(evaluate_run_against_gold(cons_kept, gold_pos, gold_hn))
            dropped_counts.append(len(cons_dropped))

            s2_inputs = []
            for cand in cons_kept:
                sbundle = build_reserved_quota_slices(
                    repo, graph, cand, item_id=cand["candidate_id"], max_lines_per_item=420
                )
                s2_inputs.append({
                    "item_id": cand["candidate_id"],
                    "family": fam,
                    "language": meta["language"],
                    "track": meta["track"],
                    "candidate": cand,
                    "host_supplied_source_slices": sbundle,
                })

            if s2_inputs:
                s2_res = run_stage2_adjudication(
                    s2_inputs, {fam: repo.resolve()},
                    out_dir=rdir / "stage2",
                    upstream=upstream, api_key=api_key, model=model,
                    k_votes=k_votes, batch_size=1, temperature=0.35,
                    include_guides=True, legacy_finding_mode=False,
                    aggregation_policy="majority",
                    extra_body=extra_body, guides=guides,
                )
            else:
                s2_res = {"items": [], "egress": {"usd": 0.0, "requests": 0, "total_tokens": 0}, "wall_seconds": 0.0}

            s1_usd_total += s1_res["egress"]["usd"]
            s2_usd_total += s2_res["egress"]["usd"]
            fam_usd += s1_res["egress"]["usd"] + s2_res["egress"]["usd"]
            fam_reqs += s1_res["egress"]["requests"] + s2_res["egress"]["requests"]

            def _accepted_for(pol: str) -> tuple[list[dict[str, Any]], int]:
                acc, hr = [], 0
                for row in s2_res.get("items") or []:
                    agg = row["policy_aggregations"][pol]
                    if agg["final_decision"] == "confirmed":
                        it = dict(row["candidate"])
                        it["reason"] = agg["reason"]
                        it["vote_counts"] = agg["vote_counts"]
                        acc.append(it)
                    elif agg["final_decision"] == "needs_human_review":
                        hr += 1
                return acc, hr

            acc_k1, _ = _accepted_for("k1_first")
            acc_maj, hr_maj = _accepted_for("majority")
            acc_strict, hr_strict = _accepted_for("strict_consensus")
            acc_adap, _ = _accepted_for("adaptive_k2_early_stop")

            dual_k1_runs.append(acc_k1)
            dual_maj_runs.append(acc_maj)
            dual_strict_runs.append(acc_strict)
            dual_adap_runs.append(acc_adap)
            dual_k1_evals.append(evaluate_run_against_gold(acc_k1, gold_pos, gold_hn))
            dual_maj_evals.append(evaluate_run_against_gold(acc_maj, gold_pos, gold_hn))
            dual_strict_evals.append(evaluate_run_against_gold(acc_strict, gold_pos, gold_hn))
            dual_adap_evals.append(evaluate_run_against_gold(acc_adap, gold_pos, gold_hn))
            hr_maj_counts.append(hr_maj)
            hr_strict_counts.append(hr_strict)

            if rep == 1:
                deliv = build_delivery_report(
                    kernel_name=meta["name"], family_id=fam, track=meta["track"],
                    guides_sha=g_manifest, exposure_audit=sharding["exposure_audit"],
                    plugin_counts=plugin_counts, merged_candidates=cons_kept,
                    stage2_result=s2_res, policy="majority",
                )
                _write_json(rdir / "delivery.json", deliv)
                (rdir / "report.html").write_text(render_judge_html(deliv), encoding="utf-8")

        def _sum_arm(runs_items: list[list[dict[str, Any]]], evals: list[dict[str, Any]]) -> dict[str, Any]:
            rec_vals = [e["overall_recall"] for e in evals if e["overall_recall"] is not None]
            s1_rec = [e["by_class"]["S1"]["gold_recall"] for e in evals if e["by_class"]["S1"]["gold_recall"] is not None]
            m1_rec = [e["by_class"]["M1"]["gold_recall"] for e in evals if e["by_class"]["M1"]["gold_recall"] is not None]
            hn_fp = [e["hard_negative_fps"] for e in evals]
            s1_counts = [e["by_class"]["S1"]["emitted_count"] for e in evals]
            m1_counts = [e["by_class"]["M1"]["emitted_count"] for e in evals]
            return {
                "mean_overall_recall": round(sum(rec_vals) / len(rec_vals), 4) if rec_vals else None,
                "mean_s1_recall": round(sum(s1_rec) / len(s1_rec), 4) if s1_rec else None,
                "mean_m1_recall": round(sum(m1_rec) / len(m1_rec), 4) if m1_rec else None,
                "mean_hard_negative_fps": round(sum(hn_fp) / len(hn_fp), 3) if hn_fp else 0.0,
                "mean_s1_emitted": round(sum(s1_counts) / len(s1_counts), 2) if s1_counts else 0.0,
                "mean_m1_emitted": round(sum(m1_counts) / len(m1_counts), 2) if m1_counts else 0.0,
                "jaccard_s1": compute_pairwise_jaccard(runs_items, taxonomy_class="S1", graph=graph),
                "jaccard_m1": compute_pairwise_jaccard(runs_items, taxonomy_class="M1", graph=graph),
                "jaccard_all": compute_pairwise_jaccard(runs_items, taxonomy_class=None, graph=graph),
                "recovery_consistency": compute_multi_run_recovery_consistency(evals, gold_pos),
                "per_run_evals": evals,
            }

        grand_usd += fam_usd
        per_family[fam] = {
            "family_name": meta["name"],
            "language": meta["language"],
            "exposure_audit": sharding["exposure_audit"],
            "plugin_counts": plugin_counts,
            "mean_dropped_low_freq_per_run": round(sum(dropped_counts) / len(dropped_counts), 2),
            "stage1_pass1_only": _sum_arm(s1_pass1_runs, s1_pass1_evals),
            "stage1_m3_union": _sum_arm(s1_union_runs, s1_union_evals),
            "stage1_m3_consensus": _sum_arm(s1_cons_runs, s1_cons_evals),
            "dualsc_k1_paired": _sum_arm(dual_k1_runs, dual_k1_evals),
            "dualsc_sc3_majority": {
                **_sum_arm(dual_maj_runs, dual_maj_evals),
                "mean_human_review_items": round(sum(hr_maj_counts) / len(hr_maj_counts), 2),
            },
            "dualsc_sc3_strict": {
                **_sum_arm(dual_strict_runs, dual_strict_evals),
                "mean_human_review_items": round(sum(hr_strict_counts) / len(hr_strict_counts), 2),
            },
            "dualsc_sc3_adaptive": _sum_arm(dual_adap_runs, dual_adap_evals),
            "stage1_total_usd": round(s1_usd_total, 6),
            "stage2_total_usd": round(s2_usd_total, 6),
            "total_requests": fam_reqs,
            "total_usd": round(fam_usd, 6),
        }

    summary = {
        "experiment": "exp4_dual_sc_multirun_stability",
        "model": model,
        "repetitions": repetitions,
        "stage1_passes": stage1_passes,
        "k_votes": k_votes,
        "stage2_batch_size": 1,
        "guides_manifest_sha256": g_manifest,
        "families": per_family,
        "total_usd": round(grand_usd, 6),
    }
    _write_json(out_dir / "exp4_summary.json", summary)
    return summary


# =============================================================================
# Experiment 5: Pluggable S2/S3 External SARIF + Built-in Static Plugin Gate
# =============================================================================

def run_exp5(
    out_dir: Path,
    *,
    upstream: str,
    api_key: str,
    model: str,
    k_votes: int = 3,
    extra_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate Pluggable S2/S3 SARIF + Built-in Static Plugins through Stage-2 SC3 Gate."""
    out_dir.mkdir(parents=True, exist_ok=True)
    guides = load_guides()

    # Construct realistic SARIF 2.1.0 outputs from external C/Rust static analyzers (4 TPs + 4 FPs)
    sarif_specs = [
        # (family, sarif_tool, uri, start, end, rule_id, msg, gold_label)
        ("sc7", "cppcheck_sarif", "kernel/socket.c", 70, 86, "pointerSizeError", "memmove copies &addr (address of pointer parameter) instead of struct sockaddr_in pointed to by addr.", "supported"),
        ("mossos", "clippy_sarif", "kernel/src/mm/access.rs", 159, 175, "clippy::unwrap_used", "UserPtr::get_as_mut_slice calls Layout::array::<T>(len).unwrap() on untrusted user length without upper-bound validation, causing kernel panic.", "supported"),
        ("sc7", "cppcheck_sarif", "kernel/slab_common.c", 295, 328, "linkedListCorruption", "slab_free overwrites kmem_cache->full_slab = slab->next when detaching an arbitrary slab from the full_slab list, clobbering earlier nodes.", "supported"),
        ("sc7", "cppcheck_sarif", "kernel/futex.c", 263, 320, "ignoredParameter", "futex_cmp_requeue never dereferences or compares expected_val against the user futex word before waking/requeuing waiters.", "supported"),
        # 4 Realistic Noisy Static-Analyzer False Positives!
        ("freertos", "cppcheck_sarif", "queue.c", 2803, 2819, "wrongErrorCode", "xQueueCRReceive returns errQUEUE_FULL instead of errQUEUE_EMPTY when queue is empty, causing callers checking return codes to take wrong branch.", "contradicted"),
        ("freertos", "cppcheck_sarif", "portable/MemMang/heap_4.c", 362, 402, "doubleFreeRisk", "vPortFree lacks runtime double-free guard and relies solely on compile-time configASSERT.", "contradicted"),
        ("sc7", "cppcheck_sarif", "kernel/spinlock.c", 104, 126, "irqStateLeak", "push_off/pop_off immediately toggles interrupts without nesting depth counter, prematurely enabling interrupts on inner unlock.", "contradicted"),
        ("mossos", "clippy_sarif", "kernel/src/swap_stub.rs", 10, 30, "unimplementedStub", "swap backend functions unconditionally return false/None/OperationNotSupported leaving swap completely unimplemented.", "contradicted"),
    ]

    fam_scopes: dict[str, list[str]] = {
        "sc7": ["kernel/socket.c", "kernel/slab_common.c", "kernel/futex.c", "kernel/spinlock.c", "include/kernel/slab.h", "include/kernel/spinlock.h", "include/kernel/futex.h"],
        "mossos": ["kernel/src/mm/access.rs", "kernel/src/swap_stub.rs", "kernel/src/swap.rs", "kernel/src/lib.rs"],
        "freertos": ["queue.c", "portable/MemMang/heap_4.c", "croutine.c", "include/projdefs.h", "include/FreeRTOS.h", "include/queue.h"],
    }

    repos_by_fam: dict[str, Path] = {}
    graphs_by_fam: dict[str, dict[str, Any]] = {}
    s2_inputs: list[dict[str, Any]] = []
    gold_by_id: dict[str, str] = {}
    sarif_files: dict[str, str] = {}
    builtin_hits_by_fam: dict[str, int] = {}

    for fam in ("sc7", "mossos", "freertos"):
        rp = REPOS[fam]
        repos_by_fam[fam] = rp
        sc = [f for f in fam_scopes[fam] if (rp / f).is_file()]
        graphs_by_fam[fam] = build_audit_symbol_graph(rp, scope_files=sc)

        fam_entries = [x for x in sarif_specs if x[0] == fam]
        sarif_doc = {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": fam_entries[0][1]}},
                "results": [
                    {
                        "ruleId": rule_id,
                        "level": "error",
                        "message": {"text": msg},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": lo, "endLine": hi},
                        }}],
                    }
                    for (_, _, uri, lo, hi, rule_id, msg, _) in fam_entries
                ],
            }],
        }
        sp_path = out_dir / f"{fam}_external.sarif.json"
        _write_json(sp_path, sarif_doc)
        sarif_files[fam] = str(sp_path)

        # Run BOTH BuiltInS2S3StaticPlugin AND SarifExternalPlugin through PluginRegistry!
        reg = PluginRegistry()
        reg.register(BuiltInS2S3StaticPlugin())
        reg.register(SarifExternalPlugin(sp_path, tool_label=fam_entries[0][1]))
        raw_cands, counts = reg.run_all(rp, graphs_by_fam[fam], scope_files=sc)
        builtin_hits_by_fam[fam] = counts.get("builtin_s2_s3_static", 0)
        # Filter to the SARIF candidates (merged with any overlapping built-in static hit to prove deduplication!)
        sarif_only = [c for c in raw_cands if c.get("source_name") == fam_entries[0][1]]
        for idx, (cand, spec) in enumerate(zip(sarif_only, fam_entries), 1):
            iid = f"plg-{fam}-{idx:02d}"
            cand["candidate_id"] = iid
            sbundle = build_reserved_quota_slices(rp, graphs_by_fam[fam], cand, item_id=iid, max_lines_per_item=420)
            s2_inputs.append({
                "item_id": iid,
                "family": fam,
                "language": "rust" if fam == "mossos" else "c",
                "track": FAMILY_META[fam]["track"] if fam in FAMILY_META else "Track B (Embedded RTOS)",
                "candidate": cand,
                "host_supplied_source_slices": sbundle,
            })
            gold_by_id[iid] = spec[7]

    s2_res = run_stage2_adjudication(
        s2_inputs, repos_by_fam,
        out_dir=out_dir / "stage2_plugin_gate",
        upstream=upstream, api_key=api_key, model=model,
        k_votes=k_votes, batch_size=1, temperature=0.35,
        include_guides=True, legacy_finding_mode=False,
        aggregation_policy="majority",
        extra_body=extra_body, guides=guides,
    )
    eval_maj = evaluate_fixed_pool_adjudication(s2_res["items"], gold_by_id, policy="majority")
    eval_k1 = evaluate_fixed_pool_adjudication(s2_res["items"], gold_by_id, policy="k1_first")

    summary = {
        "experiment": "exp5_pluggable_s2s3_sarif_gate",
        "model": model,
        "raw_plugin_items": len(s2_inputs),
        "raw_plugin_precision": 0.5,
        "builtin_static_s2s3_hits_by_family": builtin_hits_by_fam,
        "sarif_files": sarif_files,
        "post_stage2_majority": eval_maj,
        "post_stage2_k1": eval_k1,
        "per_item": [
            {
                "item_id": it["item_id"],
                "family": it["family"],
                "location": it["candidate"]["location"],
                "gold": gold_by_id[it["item_id"]],
                "vote_counts": it["vote_counts"],
                "majority": it["policy_aggregations"]["majority"]["effective_verdict"],
                "reason": it["reason"][:140],
            }
            for it in s2_res["items"]
        ],
        "total_usd": s2_res["egress"]["usd"],
    }
    _write_json(out_dir / "exp5_summary.json", summary)
    return summary


# =============================================================================
# Zero-API-Cost Localhost Scripted Rehearsal Server
# =============================================================================

class _ScriptedModelServer:
    """Zero-cost deterministic localhost OpenAI-compatible mock server for rehearsal."""

    def __init__(self) -> None:
        self.calls = 0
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
                parent.calls += 1
                msgs = body.get("messages") or []
                user_txt = "\n".join(str(m.get("content") or "") for m in msgs if m.get("role") == "user")
                sys_txt = "\n".join(str(m.get("content") or "") for m in msgs if m.get("role") == "system")

                if "================ ITEM " in user_txt:
                    # Stage 2 adjudication mock: parse item IDs and first slice range for grounded spans!
                    import re
                    blocks = re.split(r"================ ITEM ([^\s=]+) ================", user_txt)
                    reviews = []
                    for idx in range(1, len(blocks), 2):
                        iid = blocks[idx].strip()
                        blk = blocks[idx + 1]
                        m_sl = re.search(r"--- ([^\s:]+):(\d+)-(\d+) \[", blk)
                        sp = f"{m_sl.group(1)}:{m_sl.group(2)}-{min(int(m_sl.group(3)), int(m_sl.group(2)) + 10)}" if m_sl else "unknown:1-1"
                        verdict = "contradicted" if ("n-" in iid or "plg-03" in iid) else ("insufficient" if "ins-" in iid else "supported")
                        reviews.append({
                            "item_id": iid,
                            "verdict": verdict,
                            "calibrated_class": "S1",
                            "reason": f"Scripted rehearsal verdict={verdict} grounded at {sp}.",
                            "evidence_spans": [sp] if verdict == "supported" else [],
                            "counterevidence_spans": [sp] if verdict == "contradicted" else [],
                        })
                    reply_obj = {"reviews": reviews}
                else:
                    # Stage 1 shard mock: emit 1 synthetic candidate grounded in first chunk of shard
                    import re
                    m_ch = re.search(r"=== ([^\s:]+):(\d+)-(\d+) \(", user_txt)
                    cands = []
                    if m_ch:
                        rel, lo, hi = m_ch.group(1), int(m_ch.group(2)), int(m_ch.group(3))
                        loc = f"{rel}:{lo}-{min(hi, lo + 12)}"
                        cands.append({
                            "taxonomy_class": "S1" if ("bpf" in rel or "loop" in rel) else "M1",
                            "subtype": "S1-B" if ("bpf" in rel or "loop" in rel) else "M1-B",
                            "location": loc,
                            "title": f"演练候选条目 ({rel})",
                            "description": f"免费脚本演练在 {loc} 生成的覆盖验证候选。",
                            "capability": "演练能力" if not ("bpf" in rel or "loop" in rel) else "",
                            "baseline_exceeded": "超越 Tier-0 演练基线" if not ("bpf" in rel or "loop" in rel) else "",
                            "harvester_confidence": "uncertain" if "Recall-First" in sys_txt else "confident",
                            "doubt_note": "演练待核实问题",
                            "evidence_spans": [loc],
                        })
                    reply_obj = {"candidates": cands}

                resp = {
                    "id": f"mock-{parent.calls}",
                    "choices": [{"message": {"role": "assistant", "content": json.dumps(reply_obj, ensure_ascii=False)}}],
                    "usage": {"prompt_tokens": 500, "completion_tokens": 120, "prompt_cache_hit_tokens": 200, "prompt_cache_miss_tokens": 300},
                }
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        return Handler

    def __enter__(self) -> "_ScriptedModelServer":
        self._thread.start()
        return self

    def __exit__(self, *args) -> None:
        self._server.shutdown()
        self._server.server_close()


def run_rehearsal(out_dir: Path) -> dict[str, Any]:
    """Zero-API-cost end-to-end rehearsal exercising Exp1, Exp2, Exp2b, Exp3, Exp4, and Exp5."""
    with _ScriptedModelServer() as srv:
        e1 = run_exp1(out_dir / "rehearsal_exp1", upstream=srv.url, api_key="mock", model="mock-model", k_votes=3, freertos_trials=2)
        e2 = run_exp2(out_dir / "rehearsal_exp2", upstream=srv.url, api_key="mock", model="mock-model", trials=2, k_votes=3)
        e2b = run_exp2b(out_dir / "rehearsal_exp2b", upstream=srv.url, api_key="mock", model="mock-model", k_votes=3)
        e3 = run_exp3(out_dir / "rehearsal_exp3", upstream=srv.url, api_key="mock", model="mock-model", families=("sc7", "threadx"), repetitions=2, k_votes=3)
        e4 = run_exp4(out_dir / "rehearsal_exp4", upstream=srv.url, api_key="mock", model="mock-model", families=("threadx",), repetitions=2, stage1_passes=3, k_votes=3)
        e5 = run_exp5(out_dir / "rehearsal_exp5", upstream=srv.url, api_key="mock", model="mock-model", k_votes=3)
        res = {
            "rehearsal_verified": True,
            "mock_calls": srv.calls,
            "exp1_dev12_exact": e1["dev12"]["evaluations"]["majority"]["exact_accuracy"],
            "exp2_sc3_exact": e2["arm_withguide_sc3_majority"]["mean_across_trials"]["exact_accuracy"],
            "exp2b_items": e2b["total_items"],
            "exp3_sc7_exposure": e3["families"]["sc7"]["exposure_audit"]["impl_file_exposure_recall"],
            "exp4_threadx_exposure": e4["families"]["threadx"]["exposure_audit"]["impl_file_exposure_recall"],
            "exp5_items": e5["raw_plugin_items"],
        }
        _write_json(out_dir / "rehearsal_summary.json", res)
        return res


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run S1/M1 + Self-Consistency Stability Experiments.")
    parser.add_argument("cmd", choices=("rehearse", "exp1", "exp2", "exp2b", "exp3", "exp4", "exp5"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--config", type=Path, default=PROJECT_ROOT / "config.toml")
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--stage1-passes", type=int, default=3)
    parser.add_argument("--k-votes", type=int, default=3)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--reps", type=int, default=5)
    parser.add_argument("--families", default="sc7,mossos,threadx")
    args = parser.parse_args(argv)

    if args.cmd == "rehearse":
        res = run_rehearsal(args.out)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    upstream, api_key = _load_api_config(args.config)
    extra = {"thinking": {"type": "disabled"}}
    if args.cmd == "exp1":
        res = run_exp1(args.out, upstream=upstream, api_key=api_key, model=args.model, k_votes=args.k_votes, freertos_trials=args.trials, extra_body=extra)
    elif args.cmd == "exp2":
        res = run_exp2(args.out, upstream=upstream, api_key=api_key, model=args.model, trials=args.trials, k_votes=args.k_votes, extra_body=extra)
    elif args.cmd == "exp2b":
        res = run_exp2b(args.out, upstream=upstream, api_key=api_key, model=args.model, k_votes=args.k_votes, extra_body=extra)
    elif args.cmd == "exp3":
        fams = tuple(x.strip() for x in args.families.split(",") if x.strip())
        res = run_exp3(args.out, upstream=upstream, api_key=api_key, model=args.model, families=fams, repetitions=args.reps, k_votes=args.k_votes, extra_body=extra)
    elif args.cmd == "exp4":
        fams = tuple(x.strip() for x in args.families.split(",") if x.strip())
        res = run_exp4(args.out, upstream=upstream, api_key=api_key, model=args.model, families=fams, repetitions=args.reps, stage1_passes=args.stage1_passes, k_votes=args.k_votes, extra_body=extra)
    else:
        res = run_exp5(args.out, upstream=upstream, api_key=api_key, model=args.model, k_votes=args.k_votes, extra_body=extra)
    print(json.dumps({"cmd": args.cmd, "total_usd": res.get("total_usd"), "out": str(args.out)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
