"""Phase-5 Multi-View v3.1 Iterative Small-to-Large Validation Runner.

Enforces strict Small-Scale -> Large-Scale gated scientific methodology:
  1. `gate_s2`: Small-Scale End-to-End 3-Arm Controlled Test on 100% Unseen C Subsystem
     (`SC7` 6 unseen C files, 2,217 LOC: `file.c`, `fifo.c`, `pipe.c`, `vfs_vfat.c`,
     `namespace.c`, `thread.c`) comparing:
       - `strong_single_agent` (Unconstrained natural completion + shared relational index + draft store)
       - `horizontal_flat_v31` (Flat coverage shards M=1 + GapVerify v3.1 + Census + Selective-K2)
       - `multiview_v31` (HostCartographer v3 Multi-View M=1 + GapVerify v3.1 + Census + Selective-K2)
  2. `large_l1_mossos`: Large-Scale Multi-Layer Rust Validation (`MossOS` 18 files, 5,792 LOC,
     counterbalanced paired runs + `horizontal_flat_v31` control).
  3. `large_l2_sc7`: Large-Scale Multi-Layer C Monolithic Kernel Validation (`SC7` 14 unseen C files,
     7,487 LOC across VFS/FS/Pipe/FIFO/Procfs/Signal/Namespace/Thread/Console, 3-arm comparison).
  4. `build_blind_packet --suite <name>`: Physically isolated shuffled blind packet builder.
"""
from __future__ import annotations

import argparse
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
from oskernel_agent.audit.free_agent import run_strong_single_agent
from oskernel_agent.audit.guides_loader import load_guides
from oskernel_agent.audit.harvester import run_stage1_harvest
from oskernel_agent.audit.metrics import items_match_canonically, parse_span
from oskernel_agent.audit.plugins import default_s1_registry
from oskernel_agent.audit.repo_index import FrozenRepoIndex, build_obligation_gap_slice
from oskernel_agent.audit.schema import canonical_merge_candidates
from oskernel_agent.audit.sharding import build_coverage_shards
import catalog

DEFAULT_MODEL = "deepseek-flash"
DEFAULT_EXTRA_BODY = {"thinking": {"type": "disabled"}, "response_format": {"type": "json_object"}}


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


def run_v31_pipeline_arm(
    *,
    run_dir: Path,
    suite_cfg: dict[str, Any],
    repo: Path,
    repo_idx: FrozenRepoIndex,
    cart: HostCartographer,
    manifest: list[str],
    base_url: str,
    api_key: str,
    guides: dict[str, Any],
    use_flat_shards: bool,
) -> dict[str, Any]:
    run_dir.mkdir(parents=True, exist_ok=True)
    fam = suite_cfg["family"]
    lang = suite_cfg["language"]
    track = suite_cfg["track"]
    btext = str((guides.get("baseline") or {}).get("text") or "")
    flat_sb = build_coverage_shards(repo, scope_files=manifest, max_lines_per_shard=suite_cfg["max_lines_per_unit"])
    scope_graph = flat_sb["graph"]

    if use_flat_shards:
        harvest_bundle = flat_sb
        arm_label = "horizontal_flat_v31"
    else:
        mv = cart.build_multi_view_units(
            max_lines_per_unit=suite_cfg["max_lines_per_unit"],
            max_vertical_units=suite_cfg.get("max_vertical_units", 6),
            max_peer_units=suite_cfg.get("max_peer_units", 4),
            max_lifecycle_units=suite_cfg.get("max_lifecycle_units", 3),
            clean_base_shards=flat_sb["shards"],
        )
        for u in mv["shards"]:
            u["_repo_index"] = repo_idx
        harvest_bundle = {"shards": mv["shards"], "graph": scope_graph, "meta": {k: v for k, v in mv.items() if k != "shards"}}
        arm_label = "multiview_v34"

    s1 = run_stage1_harvest(
        repo, harvest_bundle,
        kernel_name=suite_cfg["kernel_name"], track=track, domain_note=suite_cfg["domain_note"],
        out_dir=run_dir / "stage1", upstream=base_url, api_key=api_key, model=DEFAULT_MODEL,
        mode="recall_first_doubt_store", stage1_passes=1, temperature=0.0,
        include_guides=True, include_s2s3=True, max_completion_tokens=4096,
        extra_body=DEFAULT_EXTRA_BODY, timeout=75, max_workers=4, guides=guides,
    )
    if not use_flat_shards:
        for u in harvest_bundle["shards"]:
            u.pop("_repo_index", None)
        _write_json(run_dir / "multiview_units_meta.json", harvest_bundle["meta"])

    plug_reg = default_s1_registry(include_builtin_s2s3=True)
    plug_cands, _ = plug_reg.run_all(repo, scope_graph, scope_files=manifest)
    merged_pool = canonical_merge_candidates(list(s1["candidates"]) + list(plug_cands), graph=scope_graph, total_stage1_passes=1)
    _write_json(run_dir / "stage1_merged_pool.json", merged_pool)

    s2_items = []
    for idx_i, c in enumerate(merged_pool, start=1):
        iid = str(c.get("candidate_id") or f"cand-{idx_i:03d}")
        sl = build_obligation_gap_slice(
            repo, c, scope_graph=scope_graph, repo_index=repo_idx,
            baseline_guide_text=btext, track=track, base_max_lines=320, extra_budget_lines=260,
        )
        s2_items.append({
            "item_id": iid,
            "family": fam,
            "language": lang,
            "track": track,
            "candidate": c,
            "host_supplied_source_slices": sl,
        })

    s2 = run_stage2_adjudication(
        s2_items, {fam: repo},
        out_dir=run_dir / "stage2", upstream=base_url, api_key=api_key, model=DEFAULT_MODEL,
        k_votes=3, batch_size=1, temperature=0.35, include_guides=True,
        aggregation_policy="majority", selective_k2=True, repo_index_by_family={fam: repo_idx},
        max_completion_tokens=950, extra_body=DEFAULT_EXTRA_BODY, timeout=60, max_workers=4, guides=guides,
    )

    emitted_all = []
    for it in s2["items"]:
        if it["effective_verdict"] == "supported":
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
        "saved_votes_selective_k2": s2["saved_votes_k2"],
        "emitted_total": len(emitted_all),
        "emitted_defects_s1s2s3": len(emitted_defects),
        "emitted_merits_m1": len(emitted_merits),
        "stage1_egress": s1["egress"],
        "stage2_egress": s2["egress"],
        "peak_formula_usd": peak_usd,
        "wall_seconds": round(s1["wall_seconds"] + s2["wall_seconds"], 2),
    }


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
) -> dict[str, Any]:
    run_dir.mkdir(parents=True, exist_ok=True)
    flat_sb = build_coverage_shards(repo, scope_files=manifest, max_lines_per_shard=suite_cfg["max_lines_per_unit"])
    plug_reg = default_s1_registry(include_builtin_s2s3=True)
    plug_cands, _ = plug_reg.run_all(repo, flat_sb["graph"], scope_files=manifest)

    res = run_strong_single_agent(
        repo_root=repo, repo_index=repo_idx, cartographer=cart, manifest_files=manifest,
        family=suite_cfg["family"], track=suite_cfg["track"], domain_note=suite_cfg["domain_note"],
        base_url=base_url, api_key=api_key, model=DEFAULT_MODEL, temperature=0.0,
        safety_fuse_usd=0.28, max_turns=suite_cfg["max_turns_single"], max_completion_tokens=2800,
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
        "arm": "strong_single_agent",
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


def cmd_run_suite(args: argparse.Namespace) -> None:
    base_url, api_key = _load_api_config()
    suite_cfg = SUITES[args.suite]
    out_dir = Path(args.out_dir) / args.suite / args.tag
    out_dir.mkdir(parents=True, exist_ok=True)

    repo = catalog.REPOS[suite_cfg["family"]]
    manifest = suite_cfg["manifest_fn"](repo)
    repo_idx = FrozenRepoIndex(repo)
    cart = HostCartographer(repo_idx, manifest)
    guides = load_guides()

    arms = [x.strip() for x in args.arms.split(",") if x.strip()]
    summary_path = out_dir / "suite_summary.json"
    existing_arms = {}
    if args.resume and summary_path.exists():
        existing_arms = json.loads(summary_path.read_text(encoding="utf-8")).get("arms") or {}

    summary: dict[str, Any] = {
        "suite": args.suite,
        "tag": args.tag,
        "family": suite_cfg["family"],
        "language": suite_cfg["language"],
        "manifest_files_count": len(manifest),
        "manifest_total_lines": sum(len(repo_idx.files[f]) for f in manifest),
        "arm_order": arms,
        "arms": dict(existing_arms),
    }

    for arm in arms:
        if args.resume and arm in summary["arms"]:
            prev = summary["arms"][arm]
            if prev.get("submitted_cleanly") or prev.get("all_stage2_completed"):
                print(f">>> [{args.suite}:{args.tag}] Reusing completed {arm}", flush=True)
                continue
        cny_b = _query_cny_balance(api_key)
        print(f"\n>>> [{args.suite}:{args.tag}] Running {arm} (CNY before={cny_b}) ...", flush=True)
        if arm == "strong_single_agent":
            res = run_strong_agent_arm(
                run_dir=out_dir / arm, suite_cfg=suite_cfg, repo=repo, repo_idx=repo_idx,
                cart=cart, manifest=manifest, base_url=base_url, api_key=api_key,
            )
        elif arm == "horizontal_flat_v31":
            res = run_v31_pipeline_arm(
                run_dir=out_dir / arm, suite_cfg=suite_cfg, repo=repo, repo_idx=repo_idx,
                cart=cart, manifest=manifest, base_url=base_url, api_key=api_key, guides=guides, use_flat_shards=True,
            )
        elif arm in ("multiview_v31", "multiview_v32", "multiview_v33", "multiview_v34"):
            res = run_v31_pipeline_arm(
                run_dir=out_dir / arm, suite_cfg=suite_cfg, repo=repo, repo_idx=repo_idx,
                cart=cart, manifest=manifest, base_url=base_url, api_key=api_key, guides=guides, use_flat_shards=False,
            )
        else:
            raise ValueError(f"Unknown arm: {arm}")
        cny_a = _query_cny_balance(api_key)
        res["cny_before"] = cny_b
        res["cny_after"] = cny_a
        res["actual_billed_cny"] = round(cny_b - cny_a, 4) if (cny_b is not None and cny_a is not None) else None
        summary["arms"][arm] = res
        _write_json(summary_path, summary)

    print(json.dumps(summary, ensure_ascii=False, indent=2))


def cmd_build_blind(args: argparse.Namespace) -> None:
    suite_cfg = SUITES[args.suite]
    repo = catalog.REPOS[suite_cfg["family"]]
    repo_idx = FrozenRepoIndex(repo)
    suite_root = Path(args.out_dir) / args.suite

    sources: list[tuple[str, Path]] = []
    for tag_dir in sorted(p for p in suite_root.iterdir() if p.is_dir() and p.name != "blind_audit"):
        for arm_dir in sorted(p for p in tag_dir.iterdir() if p.is_dir()):
            dp = arm_dir / "emitted_defects.json"
            if dp.exists():
                sources.append((f"{tag_dir.name}:{arm_dir.name}:defects", dp))
            mp = arm_dir / "emitted_merits.json"
            if mp.exists():
                sources.append((f"{tag_dir.name}:{arm_dir.name}:merits", mp))

    entries: list[dict[str, Any]] = []
    for src_tag, path in sources:
        items = json.loads(path.read_text(encoding="utf-8"))
        for idx_i, it in enumerate(items):
            matched = None
            p1 = parse_span(str(it.get("location") or ""))
            for ent in entries:
                if ent["taxonomy_class"] != it.get("taxonomy_class"):
                    continue
                p2 = parse_span(str(ent.get("location") or ""))
                if p1 and p2 and p1[0] == p2[0] and abs(p1[1] - p2[1]) <= 4 and abs(p1[2] - p2[2]) <= 4:
                    ok, sc = items_match_canonically(it, ent["sample"])
                    if ok and sc >= 0.80:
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

    rng = random.Random(20261202)
    order = list(range(len(entries)))
    rng.shuffle(order)
    blind_items = []
    priv_key: dict[str, Any] = {"suite": args.suite, "total_entries": len(entries), "key": {}}
    for seq, idx_e in enumerate(order, start=1):
        eid = f"b-{seq:03d}"
        ent = entries[idx_e]
        s = ent["sample"]
        p_sp = parse_span(str(s.get("location") or ""))
        excerpt = ""
        if p_sp and p_sp[0] in repo_idx.files:
            excerpt, _, _, _ = repo_idx.read_excerpt(
                p_sp[0], max(1, p_sp[1] - 10), min(len(repo_idx.files[p_sp[0]]), p_sp[2] + 10)
            )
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

    bdir = suite_root / "blind_audit"
    _write_json(bdir / "blind_packet.json", {"suite": args.suite, "items": blind_items})
    _write_json(Path(args.private_key_out), priv_key)
    print(json.dumps({"blind_packet": str(bdir / "blind_packet.json"), "total": len(blind_items)}, indent=2))


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--out-dir", default=str(RESULTS_ROOT / "phase5_v3_validation"))
    sub = p.add_subparsers(dest="cmd", required=True)
    rs = sub.add_parser("run_suite")
    rs.add_argument("--suite", choices=sorted(SUITES.keys()), required=True)
    rs.add_argument("--tag", default="run1")
    rs.add_argument("--arms", default="strong_single_agent,horizontal_flat_v31,multiview_v31")
    rs.add_argument("--resume", action="store_true")

    bb = sub.add_parser("build_blind")
    bb.add_argument("--suite", choices=sorted(SUITES.keys()), required=True)
    bb.add_argument("--private-key-out", required=True)

    args = p.parse_args()
    {"run_suite": cmd_run_suite, "build_blind": cmd_build_blind}[args.cmd](args)


if __name__ == "__main__":
    main()
