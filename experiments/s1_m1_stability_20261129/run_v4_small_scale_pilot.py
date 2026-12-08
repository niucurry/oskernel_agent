"""Small-scale live validation runner for v4.0 on Alibaba Cloud Bailian (`deepseek-v4.1-flash`).

Strictly isolated from frozen historical artifacts:
- Writes all new raw outputs under `benchmarks/results/s1-m1-stability-20261129/phase6_v4_pilot_bailian_20261208/`
- Never modifies any historical `20261129` or `phase5_v3_validation` files
- Never calls `api.deepseek.com` (uses only `agent/config.toml` Bailian endpoint)

Subcommands:
  - `pilot_a`: Paired live A/B Stage-2 causal verification on 6 verbatim archived hard cases
               comparing `baseline_v2_slicer_selective_k2` vs `v40_gapverify_msprt` on
               the exact same live `deepseek-v4.1-flash` model.
  - `inspect_pilot_b`: Summarizes telemetry, ledger reconciliation, and aligns all blind-audit
                       clusters from Pilot B (`gate_s2_sc7_6files`) against the pre-sealed
                       `sc7-rc-01..38` historical blind glossary so every emitted defect can
                       be strictly verified against SC7 C source code.
"""
from __future__ import annotations

import argparse
import json
import sys
import tomllib
from collections import defaultdict
from pathlib import Path
from typing import Any

AGENT_DIR = Path(__file__).resolve().parents[2]
WORKSPACE_ROOT = AGENT_DIR.parent
KERNELS_ROOT = WORKSPACE_ROOT / "benchmarks" / "kernels"
RESULTS_ROOT = WORKSPACE_ROOT / "benchmarks" / "results" / "s1-m1-stability-20261129"
DEFAULT_OUT_ROOT = RESULTS_ROOT / "phase6_v4_pilot_bailian_20261208"

SRC_DIR = AGENT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
EXP_DIR = Path(__file__).resolve().parent
if str(EXP_DIR) not in sys.path:
    sys.path.insert(0, str(EXP_DIR))

from oskernel_agent.audit.adjudicator import run_stage2_adjudication
from oskernel_agent.audit.free_agent import DollarBudget
from oskernel_agent.audit.guides_loader import load_guides
from oskernel_agent.audit.repo_index import FrozenRepoIndex, build_obligation_gap_slice
from oskernel_agent.audit.sharding import build_coverage_shards
from oskernel_agent.audit.slicer import build_reserved_quota_slices


def _load_api_config(config_path: Path | None = None) -> tuple[str, str]:
    p = config_path or (AGENT_DIR / "config.toml")
    cfg = tomllib.loads(p.read_text(encoding="utf-8"))
    api = cfg["api"]
    base_url = str(api["base_url"]).rstrip("/")
    api_key = str(api["key"]).strip()
    if "api.deepseek.com" in base_url.lower():
        raise RuntimeError(f"Refusing to run Bailian pilot against DeepSeek endpoint: {base_url}")
    return base_url, api_key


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
    tty = sorted(str(p.relative_to(ms_repo)) for p in (ms_repo / "kernel/src/pseudofs/dev/tty").rglob("*.rs"))
    return sorted(base + tty)


def _sc7_14_manifest() -> list[str]:
    return sorted([
        "kernel/fs/file.c", "kernel/fs/fs.c", "kernel/fs/inode.c", "kernel/fs/vfs_ext4.c",
        "kernel/fs/vfs_vfat.c", "kernel/fs/fifo.c", "kernel/fs/pipe.c", "kernel/fs/bio.c",
        "kernel/fs/blockdev.c", "kernel/procfs.c", "kernel/signal.c", "kernel/namespace.c",
        "kernel/thread.c", "kernel/console.c",
    ])


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def run_pilot_a(*, out_root: Path, model: str, max_workers: int, config_path: Path | None = None) -> dict[str, Any]:
    base_url, api_key = _load_api_config(config_path)
    ms = KERNELS_ROOT / "mossos"
    sc7 = KERNELS_ROOT / "sc7"
    idx_ms = FrozenRepoIndex(ms)
    idx_sc7 = FrozenRepoIndex(sc7)
    sh_ms = build_coverage_shards(ms, scope_files=_mossos_18_manifest(ms))
    sh_sc7 = build_coverage_shards(sc7, scope_files=_sc7_14_manifest())
    guides = load_guides()

    p5_root = RESULTS_ROOT / "phase5_v3_validation"
    l1_mv = {
        it["item_id"]: it
        for it in json.loads(
            (p5_root / "large_l1_mossos_18files/pair1_v34/multiview_v34/stage2/stage2_result.json").read_text(encoding="utf-8")
        )["items"]
    }
    l2_mv = {
        it["item_id"]: it
        for it in json.loads(
            (p5_root / "large_l2_sc7_14files/pair1_v34/multiview_v34/stage2/stage2_result.json").read_text(encoding="utf-8")
        )["items"]
    }
    l2_hz = {
        it["item_id"]: it
        for it in json.loads(
            (p5_root / "large_l2_sc7_14files/pair1_v34/horizontal_flat_v31/stage2/stage2_result.json").read_text(encoding="utf-8")
        )["items"]
    }

    cases = [
        {
            "case_id": "rc07_mknodat",
            "family": "mossos",
            "language": "rust",
            "track": "Track A",
            "repo": ms,
            "idx": idx_ms,
            "graph": sh_ms["graph"],
            "source_archive": "L-1/multiview_v34/cand-019",
            "expected_ground_truth": "valid_defect",
            "historical_v34_votes": [v.get("verdict") for v in (l1_mv["cand-019"].get("votes") or [])],
            "candidate": dict(l1_mv["cand-019"]["candidate"]),
        },
        {
            "case_id": "rc07b_table_cleanup",
            "family": "mossos",
            "language": "rust",
            "track": "Track A",
            "repo": ms,
            "idx": idx_ms,
            "graph": sh_ms["graph"],
            "source_archive": "L-1/multiview_v34/cand-038",
            "expected_ground_truth": "valid_defect",
            "historical_v34_votes": [v.get("verdict") for v in (l1_mv["cand-038"].get("votes") or [])],
            "candidate": dict(l1_mv["cand-038"]["candidate"]),
        },
        {
            "case_id": "rc11_o_append_write",
            "family": "mossos",
            "language": "rust",
            "track": "Track A",
            "repo": ms,
            "idx": idx_ms,
            "graph": sh_ms["graph"],
            "source_archive": "L-1/multiview_v34/cand-046",
            "expected_ground_truth": "contradicted_on_open_write_or_scoped_to_setfl",
            "historical_v34_votes": [v.get("verdict") for v in (l1_mv["cand-046"].get("votes") or [])],
            "candidate": dict(l1_mv["cand-046"]["candidate"]),
        },
        {
            "case_id": "rc19_tty_ioctl_spinlock_vmio",
            "family": "mossos",
            "language": "rust",
            "track": "Track A",
            "repo": ms,
            "idx": idx_ms,
            "graph": sh_ms["graph"],
            "source_archive": "L-1/multiview_v34/cand-027",
            "expected_ground_truth": "valid_defect",
            "historical_v34_votes": [v.get("verdict") for v in (l1_mv["cand-027"].get("votes") or [])],
            "candidate": dict(l1_mv["cand-027"]["candidate"]),
        },
        {
            "case_id": "l2b029_emitted_fp",
            "family": "sc7",
            "language": "c",
            "track": "Track B",
            "repo": sc7,
            "idx": idx_sc7,
            "graph": sh_sc7["graph"],
            "source_archive": "L-2/horizontal_flat_v31/cand-181",
            "expected_ground_truth": "invalid_dead_code_fp",
            "historical_v34_votes": [v.get("verdict") for v in (l2_hz["cand-181"].get("votes") or [])],
            "candidate": dict(l2_hz["cand-181"]["candidate"]),
        },
        {
            "case_id": "l2_cand213_dead_code",
            "family": "sc7",
            "language": "c",
            "track": "Track B",
            "repo": sc7,
            "idx": idx_sc7,
            "graph": sh_sc7["graph"],
            "source_archive": "L-2/multiview_v34/cand-213",
            "expected_ground_truth": "invalid_dead_code_fp",
            "historical_v34_votes": [v.get("verdict") for v in (l2_mv["cand-213"].get("votes") or [])],
            "candidate": dict(l2_mv["cand-213"]["candidate"]),
        },
    ]

    baseline_items: list[dict[str, Any]] = []
    v4_items: list[dict[str, Any]] = []
    for c in cases:
        sb_base = build_reserved_quota_slices(
            c["repo"],
            c["graph"],
            c["candidate"],
            item_id=c["case_id"],
            max_lines_per_item=340,
        )
        sb_v4 = build_obligation_gap_slice(
            c["repo"],
            c["candidate"],
            scope_graph=c["graph"],
            repo_index=c["idx"],
            base_max_lines=340,
            extra_budget_lines=180,
        )
        baseline_items.append({
            "item_id": c["case_id"],
            "family": c["family"],
            "language": c["language"],
            "track": c["track"],
            "candidate": c["candidate"],
            "host_supplied_source_slices": sb_base,
        })
        v4_items.append({
            "item_id": c["case_id"],
            "family": c["family"],
            "language": c["language"],
            "track": c["track"],
            "candidate": c["candidate"],
            "host_supplied_source_slices": sb_v4,
        })

    pilot_dir = out_root / "pilot_a_paired_hard_cases"
    repos_by_family = {"mossos": ms, "sc7": sc7}
    extra_body = {"thinking": {"type": "disabled"}}

    print(f">>> [Pilot A] Running baseline_v2_slicer_selective_k2 on {model} ({base_url}) ...", flush=True)
    res_base = run_stage2_adjudication(
        baseline_items,
        repos_by_family,
        out_dir=pilot_dir / "baseline_v2_slicer_selective_k2",
        upstream=base_url,
        api_key=api_key,
        model=model,
        k_votes=3,
        batch_size=1,
        temperature=0.35,
        aggregation_policy="selective_k2",
        selective_k2=True,
        msprt_early_stop=False,
        repo_index_by_family=None,
        dollar_budget=DollarBudget(max_usd=1.0, model=model),
        extra_body=extra_body,
        max_workers=max_workers,
        guides=guides,
    )

    print(f">>> [Pilot A] Running v40_gapverify_msprt on {model} ({base_url}) ...", flush=True)
    res_v4 = run_stage2_adjudication(
        v4_items,
        repos_by_family,
        out_dir=pilot_dir / "v40_gapverify_msprt",
        upstream=base_url,
        api_key=api_key,
        model=model,
        k_votes=3,
        batch_size=1,
        temperature=0.35,
        aggregation_policy="msprt",
        selective_k2=False,
        msprt_early_stop=True,
        repo_index_by_family={"mossos": idx_ms, "sc7": idx_sc7},
        dollar_budget=DollarBudget(max_usd=1.0, model=model),
        extra_body=extra_body,
        max_workers=max_workers,
        guides=guides,
    )

    base_by_id = {it["item_id"]: it for it in res_base["items"]}
    v4_by_id = {it["item_id"]: it for it in res_v4["items"]}

    comparison: list[dict[str, Any]] = []
    for c in cases:
        cid = c["case_id"]
        bi = base_by_id[cid]
        vi = v4_by_id[cid]
        b_pol = bi["policy_aggregations"]["selective_k2"]
        v_pol = vi["policy_aggregations"]["msprt"]
        comparison.append({
            "case_id": cid,
            "source_archive": c["source_archive"],
            "location": c["candidate"]["location"],
            "title": c["candidate"]["title"],
            "expected_ground_truth": c["expected_ground_truth"],
            "historical_v34_votes": c["historical_v34_votes"],
            "baseline_v2_selective_k2": {
                "final_decision": b_pol["final_decision"],
                "effective_verdict": b_pol["effective_verdict"],
                "votes": [v["verdict"] for v in bi["votes"]],
                "reason": b_pol["reason"],
                "verified_spans": [s["ref"] for s in b_pol.get("verified_spans") or []],
                "verified_counterevidence_spans": [s["ref"] for s in b_pol.get("verified_counterevidence_spans") or []],
            },
            "v40_gapverify_msprt": {
                "final_decision": v_pol["final_decision"],
                "effective_verdict": v_pol["effective_verdict"],
                "posterior_p_valid": v_pol.get("posterior_p_valid"),
                "stop_hypothesis": v_pol.get("stop_hypothesis"),
                "votes": [v["verdict"] for v in vi["votes"]],
                "rescue_used": any(bool(v.get("rescue_performed")) for v in vi["votes"]),
                "reason": v_pol["reason"],
                "verified_spans": [s["ref"] for s in v_pol.get("verified_spans") or []],
                "verified_counterevidence_spans": [s["ref"] for s in v_pol.get("verified_counterevidence_spans") or []],
            },
        })

    summary = {
        "pilot": "pilot_a_paired_hard_cases",
        "provider_base_url": base_url,
        "model": model,
        "baseline_arm_metrics": {
            "all_batches_completed": res_base["all_batches_completed"],
            "incomplete_items_count": res_base["incomplete_items_count"],
            "ledger_reconciled": res_base["egress_reconciliation"]["ledger_reconciled"],
            "requests": res_base["egress"]["requests"],
            "prompt_tokens_total": res_base["egress"]["prompt_tokens_total"],
            "prompt_cache_hit_tokens": res_base["egress"]["prompt_cache_hit_tokens"],
            "completion_tokens_total": res_base["egress"]["completion_tokens_total"],
            "formula_usd": res_base["egress"]["usd"],
            "saved_votes": res_base.get("saved_votes_k2", 0),
            "rescue_calls": res_base.get("rescue_calls", 0),
        },
        "v40_arm_metrics": {
            "all_batches_completed": res_v4["all_batches_completed"],
            "incomplete_items_count": res_v4["incomplete_items_count"],
            "ledger_reconciled": res_v4["egress_reconciliation"]["ledger_reconciled"],
            "requests": res_v4["egress"]["requests"],
            "prompt_tokens_total": res_v4["egress"]["prompt_tokens_total"],
            "prompt_cache_hit_tokens": res_v4["egress"]["prompt_cache_hit_tokens"],
            "completion_tokens_total": res_v4["egress"]["completion_tokens_total"],
            "formula_usd": res_v4["egress"]["usd"],
            "saved_votes": res_v4.get("saved_votes_k2", 0),
            "rescue_calls": res_v4.get("rescue_calls", 0),
        },
        "cases": comparison,
    }
    _write_json(pilot_dir / "pilot_a_summary.json", summary)
    return summary


def run_pilot_a_hop3_recheck(*, out_root: Path, model: str, max_workers: int, config_path: Path | None = None) -> dict[str, Any]:
    """Re-run ONLY the post-fix v4.0 arm (`hop_depth <= 3` + same-file callee priority) and build complete 3-way Pilot A summary."""
    base_url, api_key = _load_api_config(config_path)
    ms = KERNELS_ROOT / "mossos"
    sc7 = KERNELS_ROOT / "sc7"
    idx_ms = FrozenRepoIndex(ms)
    idx_sc7 = FrozenRepoIndex(sc7)
    sh_ms = build_coverage_shards(ms, scope_files=_mossos_18_manifest(ms))
    sh_sc7 = build_coverage_shards(sc7, scope_files=_sc7_14_manifest())
    guides = load_guides()

    p5_root = RESULTS_ROOT / "phase5_v3_validation"
    l1_mv = {
        it["item_id"]: it
        for it in json.loads(
            (p5_root / "large_l1_mossos_18files/pair1_v34/multiview_v34/stage2/stage2_result.json").read_text(encoding="utf-8")
        )["items"]
    }
    l2_mv = {
        it["item_id"]: it
        for it in json.loads(
            (p5_root / "large_l2_sc7_14files/pair1_v34/multiview_v34/stage2/stage2_result.json").read_text(encoding="utf-8")
        )["items"]
    }
    l2_hz = {
        it["item_id"]: it
        for it in json.loads(
            (p5_root / "large_l2_sc7_14files/pair1_v34/horizontal_flat_v31/stage2/stage2_result.json").read_text(encoding="utf-8")
        )["items"]
    }
    cases = [
        ("rc07_mknodat", "mossos", "rust", "Track A", ms, idx_ms, sh_ms["graph"], "L-1/multiview_v34/cand-019", "valid_defect", l1_mv["cand-019"]),
        ("rc07b_table_cleanup", "mossos", "rust", "Track A", ms, idx_ms, sh_ms["graph"], "L-1/multiview_v34/cand-038", "valid_defect", l1_mv["cand-038"]),
        ("rc11_o_append_write", "mossos", "rust", "Track A", ms, idx_ms, sh_ms["graph"], "L-1/multiview_v34/cand-046", "contradicted_on_open_write_or_scoped_to_setfl", l1_mv["cand-046"]),
        ("rc19_tty_ioctl_spinlock_vmio", "mossos", "rust", "Track A", ms, idx_ms, sh_ms["graph"], "L-1/multiview_v34/cand-027", "valid_defect", l1_mv["cand-027"]),
        ("l2b029_emitted_fp", "sc7", "c", "Track B", sc7, idx_sc7, sh_sc7["graph"], "L-2/horizontal_flat_v31/cand-181", "invalid_dead_code_fp", l2_hz["cand-181"]),
        ("l2_cand213_dead_code", "sc7", "c", "Track B", sc7, idx_sc7, sh_sc7["graph"], "L-2/multiview_v34/cand-213", "invalid_dead_code_fp", l2_mv["cand-213"]),
    ]

    v4_fix_items = []
    for cid, fam, lang, track, repo, idx, gr, _src, _gt, arch in cases:
        cand = dict(arch["candidate"])
        sb_v4 = build_obligation_gap_slice(repo, cand, scope_graph=gr, repo_index=idx, base_max_lines=340, extra_budget_lines=180)
        v4_fix_items.append({
            "item_id": cid, "family": fam, "language": lang, "track": track,
            "candidate": cand, "host_supplied_source_slices": sb_v4,
        })

    pilot_dir = out_root / "pilot_a_paired_hard_cases"
    print(f">>> [Pilot A Post-Fix] Running v40_gapverify_msprt_hop3_fix on {model} ({base_url}) ...", flush=True)
    res_fix = run_stage2_adjudication(
        v4_fix_items,
        {"mossos": ms, "sc7": sc7},
        out_dir=pilot_dir / "v40_gapverify_msprt_hop3_fix",
        upstream=base_url,
        api_key=api_key,
        model=model,
        k_votes=3,
        batch_size=1,
        temperature=0.35,
        aggregation_policy="msprt",
        selective_k2=False,
        msprt_early_stop=True,
        repo_index_by_family={"mossos": idx_ms, "sc7": idx_sc7},
        dollar_budget=DollarBudget(max_usd=1.0, model=model),
        extra_body={"thinking": {"type": "disabled"}},
        max_workers=max_workers,
        guides=guides,
    )

    res_base = json.loads((pilot_dir / "baseline_v2_slicer_selective_k2/stage2_result.json").read_text(encoding="utf-8"))
    res_pre = json.loads((pilot_dir / "v40_gapverify_msprt/stage2_result.json").read_text(encoding="utf-8"))
    b_map = {it["item_id"]: it for it in res_base["items"]}
    p_map = {it["item_id"]: it for it in res_pre["items"]}
    f_map = {it["item_id"]: it for it in res_fix["items"]}

    def _arm_m(r: dict[str, Any]) -> dict[str, Any]:
        eg = r["egress"]
        pt = int(eg["prompt_tokens_total"])
        ht = int(eg["prompt_cache_hit_tokens"])
        return {
            "all_batches_completed": r["all_batches_completed"],
            "incomplete_items_count": r["incomplete_items_count"],
            "ledger_reconciled": r["egress_reconciliation"]["ledger_reconciled"],
            "requests": eg["requests"],
            "prompt_tokens_total": pt,
            "prompt_cache_hit_tokens": ht,
            "cache_hit_rate_pct": round(100.0 * ht / max(1, pt), 1),
            "completion_tokens_total": eg["completion_tokens_total"],
            "formula_usd": eg["usd"],
            "saved_votes": r.get("saved_votes_k2", 0),
            "rescue_calls": r.get("rescue_calls", 0),
        }

    def _item_m(it: dict[str, Any], pol_key: str) -> dict[str, Any]:
        pol = it["policy_aggregations"][pol_key]
        return {
            "final_decision": pol["final_decision"],
            "effective_verdict": pol["effective_verdict"],
            "posterior_p_valid": pol.get("posterior_p_valid"),
            "stop_hypothesis": pol.get("stop_hypothesis"),
            "votes": [v["verdict"] for v in it["votes"]],
            "verified_spans": [s["ref"] for s in pol.get("verified_spans") or []],
            "verified_counterevidence_spans": [s["ref"] for s in pol.get("verified_counterevidence_spans") or []],
            "reason": pol["reason"],
        }

    comp = []
    for cid, _fam, _lang, _track, _repo, _idx, _gr, src, gt, arch in cases:
        comp.append({
            "case_id": cid,
            "source_archive": src,
            "location": arch["candidate"]["location"],
            "title": arch["candidate"]["title"],
            "expected_ground_truth": gt,
            "historical_v34_votes": [v.get("verdict") for v in (arch.get("votes") or [])],
            "baseline_v2_selective_k2": _item_m(b_map[cid], "selective_k2"),
            "v40_pre_fix_hop2": _item_m(p_map[cid], "msprt"),
            "v40_post_fix_hop3": _item_m(f_map[cid], "msprt"),
        })

    summary = {
        "pilot": "pilot_a_paired_hard_cases_with_hop3_fix",
        "provider_base_url": base_url,
        "model": model,
        "arms": {
            "baseline_v2_selective_k2": _arm_m(res_base),
            "v40_pre_fix_hop2": _arm_m(res_pre),
            "v40_post_fix_hop3": _arm_m(res_fix),
        },
        "cases": comp,
    }
    _write_json(pilot_dir / "pilot_a_summary.json", summary)
    return summary


def inspect_pilot_b(*, out_root: Path, suite: str, tag: str, packet_tag: str) -> dict[str, Any]:
    suite_dir = out_root / suite
    sum_doc = json.loads((suite_dir / tag / "suite_summary.json").read_text(encoding="utf-8"))
    blind_dir = suite_dir / packet_tag
    pkt = json.loads((blind_dir / "blind_packet.json").read_text(encoding="utf-8"))
    priv = json.loads((blind_dir / "private_key_DO_NOT_COMMIT.json").read_text(encoding="utf-8"))

    # Load historical pre-sealed glossary + judgments for reference matching
    hist_dir = RESULTS_ROOT / "phase5_v3_validation" / "gate_s2_sc7_6files" / "blind_audit"
    glossary: dict[str, str] = {}
    for fname in (
        "blind_labels_isolated_judge.json",
        "blind_labels_rep3_delta_isolated_judge.json",
        "blind_labels_rep4_delta_isolated_judge.json",
    ):
        fp = hist_dir / fname
        if fp.exists():
            d = json.loads(fp.read_text(encoding="utf-8"))
            for rc in d.get("root_causes_glossary") or d.get("new_root_causes") or []:
                glossary[rc["rc_id"]] = rc["summary"]

    out = {
        "suite": suite,
        "tag": tag,
        "model": sum_doc["model"],
        "arms": {},
        "blind_packet_total": len(pkt["items"]),
        "historical_glossary_count": len(glossary),
        "blind_items_brief": [],
    }
    for arm, meta in sum_doc["arms"].items():
        s1_cost = meta.get("stage1_usage_cost") or {}
        s2_cost = meta.get("stage2_usage_cost") or {}
        if arm == "strong_single_agent":
            pt = int(meta.get("total_prompt_tokens") or 0)
            hit = int(meta.get("total_cache_hit_tokens") or 0)
            out["arms"][arm] = {
                "arm_completed_cleanly": meta.get("arm_completed_cleanly"),
                "ledger_reconciled": (meta.get("egress_reconciliation") or {}).get("ledger_reconciled"),
                "emitted_defects": meta.get("emitted_defects"),
                "emitted_merits": meta.get("emitted_merits"),
                "turns_used": meta.get("turns_used"),
                "prompt_tokens": pt,
                "cache_hit_tokens": hit,
                "cache_hit_rate_pct": round(100.0 * hit / max(1, pt), 1),
                "formula_usd": meta.get("formula_usd"),
            }
        else:
            pt = int(s1_cost.get("prompt_tokens_total") or 0) + int(s2_cost.get("prompt_tokens_total") or 0)
            hit = int(s1_cost.get("prompt_cache_hit_tokens") or 0) + int(s2_cost.get("prompt_cache_hit_tokens") or 0)
            out["arms"][arm] = {
                "arm_completed_cleanly": meta.get("arm_completed_cleanly"),
                "s1_reconciled": (meta.get("stage1_reconciliation") or {}).get("ledger_reconciled"),
                "s2_reconciled": (meta.get("stage2_reconciliation") or {}).get("ledger_reconciled"),
                "stage1_units": meta.get("stage1_units"),
                "stage1_raw": meta.get("stage1_raw_candidates"),
                "stage1_dropped_oos": meta.get("stage1_dropped_out_of_shard"),
                "merged_candidates": meta.get("merged_candidates"),
                "emitted_defects": meta.get("emitted_defects"),
                "emitted_merits": meta.get("emitted_merits"),
                "s1_requests": s1_cost.get("requests"),
                "s2_requests": s2_cost.get("requests"),
                "s2_saved_votes": meta.get("stage2_saved_votes"),
                "s2_rescue_calls": meta.get("stage2_rescue_calls"),
                "prompt_tokens": pt,
                "cache_hit_tokens": hit,
                "cache_hit_rate_pct": round(100.0 * hit / max(1, pt), 1),
                "formula_usd": meta.get("formula_usd"),
            }

    key_map = priv["audit_id_to_members"]
    for it in pkt["items"]:
        aid = it["audit_id"]
        if it.get("taxonomy_class") == "M1":
            continue
        arms_hit = sorted({m["source"].split(":")[1] for m in key_map[aid]})
        out["blind_items_brief"].append({
            "audit_id": aid,
            "taxonomy_class": it["taxonomy_class"],
            "location": it["primary_location"],
            "title": it["title"],
            "description": it["description"],
            "arms": arms_hit,
        })
    return out


def main() -> None:
    p = argparse.ArgumentParser(description="v4.0 Small-Scale Live Validation on Alibaba Cloud Bailian.")
    p.add_argument("--out-dir", default=str(DEFAULT_OUT_ROOT))
    sub = p.add_subparsers(dest="cmd", required=True)

    pa = sub.add_parser("pilot_a")
    pa.add_argument("--model", default="deepseek-v4.1-flash")
    pa.add_argument("--max-workers", type=int, default=2)
    pa.add_argument("--config", default=None)

    ph = sub.add_parser("pilot_a_hop3_recheck")
    ph.add_argument("--model", default="deepseek-v4.1-flash")
    ph.add_argument("--max-workers", type=int, default=2)
    ph.add_argument("--config", default=None)

    ib = sub.add_parser("inspect_pilot_b")
    ib.add_argument("--suite", default="gate_s2_sc7_6files")
    ib.add_argument("--tag", default="bailian_v41flash_pilot1")
    ib.add_argument("--packet-tag", default="blind_audit_pilot1")

    args = p.parse_args()
    if args.cmd == "pilot_a":
        res = run_pilot_a(
            out_root=Path(args.out_dir),
            model=args.model,
            max_workers=args.max_workers,
            config_path=Path(args.config) if args.config else None,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
    elif args.cmd == "pilot_a_hop3_recheck":
        res = run_pilot_a_hop3_recheck(
            out_root=Path(args.out_dir),
            model=args.model,
            max_workers=args.max_workers,
            config_path=Path(args.config) if args.config else None,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
    elif args.cmd == "inspect_pilot_b":
        res = inspect_pilot_b(
            out_root=Path(args.out_dir),
            suite=args.suite,
            tag=args.tag,
            packet_tag=args.packet_tag,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
