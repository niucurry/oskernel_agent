"""Offline zero-cost unit tests for `run_paper_benchmark_v42.py` and Phase 0 guardrails."""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

import pytest

AGENT_DIR = Path(__file__).resolve().parents[1]
EXP_DIR = AGENT_DIR / "experiments" / "s1_m1_stability_20261129"
SRC_DIR = AGENT_DIR / "src"
for p in (str(SRC_DIR), str(EXP_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import run_paper_benchmark_v42 as bench  # noqa: E402
from oskernel_agent.audit.pipeline import build_discovery_bundle  # noqa: E402
from oskernel_agent.audit.repo_index import FrozenRepoIndex  # noqa: E402


def test_six_arms_have_distinct_config_sha256() -> None:
    cfgs = {arm: bench.get_arm_config(arm) for arm in bench.ALL_ARMS}
    hashes = [c["arm_config_sha256"] for c in cfgs.values()]
    assert len(hashes) == 6
    assert len(set(hashes)) == 6
    assert cfgs["v42_full"]["pipeline_config"]["discovery_mode"] == "multiview_submodular"
    assert cfgs["v42_full"]["pipeline_config"]["slicing_mode"] == "gapverify"
    assert cfgs["v42_full"]["pipeline_config"]["enable_symbol_rescue"] is True
    assert cfgs["v42_ablation_no_gapverify"]["pipeline_config"]["discovery_mode"] == "flat"
    assert cfgs["v42_ablation_no_gapverify"]["pipeline_config"]["slicing_mode"] == "reserved_quota"
    assert cfgs["v42_ablation_no_gapverify"]["pipeline_config"]["enable_symbol_rescue"] is False
    assert cfgs["v42_ablation_no_gapverify"]["pipeline_config"]["gapverify_extra_lines"] == 0
    assert cfgs["claudecode_native"]["bare_flag_forbidden"] is True
    assert cfgs["opencode_mcp_nav8"]["mcp_env"]["OSKERNEL_MCP_NAVIGATION_ONLY"] == "1"


def test_ablation_real_structural_divergence_on_c2_rust_alpha() -> None:
    """Prove `v42_full` vs `v42_ablation_no_gapverify` produce genuinely different shards, slices, and census."""
    spec = bench.SNAPSHOT_SPECS["C2_rust_alpha"]
    cfg_full = bench.build_pipeline_config_for_arm("v42_full")
    cfg_abl = bench.build_pipeline_config_for_arm("v42_ablation_no_gapverify")

    with bench.isolated_snapshot_sandbox("C2_rust_alpha") as (sb, _h):
        idx_full = FrozenRepoIndex(sb)
        bundle_full, idx_full, _ = build_discovery_bundle(sb, scope_files=spec["manifest"], config=cfg_full, repo_index=idx_full)
        bundle_abl, idx_abl, _ = build_discovery_bundle(sb, scope_files=spec["manifest"], config=cfg_abl, repo_index=None)

        assert idx_abl is None
        assert bundle_full.get("multiview_meta") is not None
        assert bundle_abl.get("multiview_meta") is None

        # Candidate referencing global LINEAR_REGIONS table in linear.rs (SEED-R06)
        cand = {
            "candidate_id": "cand-test-001",
            "taxonomy_class": "S3",
            "subtype": "S3-Leak",
            "location": "kernel/src/mm/aspace/backend/linear.rs:35-44",
            "title": "LINEAR_REGIONS 全局表仅插入未清理",
            "description": "LinearBackend::map 向 LINEAR_REGIONS 插入条目后在 unmap 中未移除，且 map_region 失败未回滚。",
            "doubt_note": "核对全仓 LINEAR_REGIONS 移除调用。",
        }
        s2_full, tele_full = bench.build_stage2_inputs_for_arm(
            arm="v42_full",
            cfg=cfg_full,
            sandbox=sb,
            spec=spec,
            defect_pool=[cand],
            scope_graph=bundle_full["graph"],
            repo_idx=idx_full,
            baseline_guide_text="",
        )
        s2_abl, tele_abl = bench.build_stage2_inputs_for_arm(
            arm="v42_ablation_no_gapverify",
            cfg=cfg_abl,
            sandbox=sb,
            spec=spec,
            defect_pool=[cand],
            scope_graph=bundle_abl["graph"],
            repo_idx=None,
            baseline_guide_text="",
        )
        assert tele_full["slicing_retrieval_modes_observed"] == ["gapverify_obligation"]
        assert tele_full["census_certificates_attached"] == 1
        assert tele_abl["slicing_retrieval_modes_observed"] == ["reserved_quota"]
        assert tele_abl["census_certificates_attached"] == 0
        assert "whole_repo_census_certificate" in s2_full[0]["host_supplied_source_slices"]
        assert "whole_repo_census_certificate" not in s2_abl[0]["host_supplied_source_slices"]


def test_no_candidate_pool_truncation_above_30() -> None:
    """Guardrail #1: >30 candidates must ALL be converted into Stage-2 inputs without `[:30]` truncation."""
    spec = bench.SNAPSHOT_SPECS["B4_alpha"]
    cfg_abl = bench.build_pipeline_config_for_arm("v42_ablation_no_gapverify")
    with bench.isolated_snapshot_sandbox("B4_alpha") as (sb, _h):
        bundle, _, _ = build_discovery_bundle(sb, scope_files=spec["manifest"], config=cfg_abl, repo_index=None)
        pool = [
            {
                "candidate_id": f"cand-{i:03d}",
                "taxonomy_class": "S2",
                "subtype": "S2-Race",
                "location": "os/rt/src/chmsg.c:80-95",
                "title": f"Synthetic candidate {i}",
                "description": "Synthetic test entry.",
            }
            for i in range(1, 38)
        ]
        s2_items, _tele = bench.build_stage2_inputs_for_arm(
            arm="v42_ablation_no_gapverify",
            cfg=cfg_abl,
            sandbox=sb,
            spec=spec,
            defect_pool=pool,
            scope_graph=bundle["graph"],
            repo_idx=None,
            baseline_guide_text="",
        )
        assert len(s2_items) == 37


def test_strict_completion_status_classification() -> None:
    """Guardrail #2: verify strict mutually-exclusive statuses for v42 and external CLIs."""
    assert bench.classify_v42_cell_status(
        s1={"all_shards_completed": True},
        s2={"all_batches_completed": True, "items": [{"execution_incomplete": False}]},
        proxy_summary={"refused_requests": 0},
        planned_shards=2,
        completed_shards=2,
        deferred_candidates=0,
    ) == "completed"
    assert bench.classify_v42_cell_status(
        s1={"all_shards_completed": False},
        s2={"all_batches_completed": True, "items": []},
        proxy_summary={"refused_requests": 0},
        planned_shards=2,
        completed_shards=1,
        deferred_candidates=0,
    ) == "partial_shard_failure"
    assert bench.classify_v42_cell_status(
        s1={"all_shards_completed": True},
        s2={"all_batches_completed": True, "items": []},
        proxy_summary={"refused_requests": 1},
        planned_shards=2,
        completed_shards=2,
        deferred_candidates=0,
    ) == "capped"
    assert bench.classify_v42_cell_status(
        s1={"all_shards_completed": True},
        s2={"all_batches_completed": True, "items": []},
        proxy_summary={"refused_requests": 0},
        planned_shards=2,
        completed_shards=2,
        deferred_candidates=2,
    ) == "partial_stage2_failure"

    assert bench.classify_cli_cell_status(rc=0, timed_out=False, parsed_ok=True, proxy_summary={"refused_requests": 0}) == "completed"
    assert bench.classify_cli_cell_status(rc=0, timed_out=False, parsed_ok=False, proxy_summary={"refused_requests": 0}) == "parse_failed"
    assert bench.classify_cli_cell_status(rc=0, timed_out=False, parsed_ok=True, proxy_summary={"refused_requests": 1}) == "capped"
    assert bench.classify_cli_cell_status(rc=1, timed_out=True, parsed_ok=False, proxy_summary={"refused_requests": 0}) == "timeout"


def test_single_snapshot_isolation_and_cleanup() -> None:
    """Guardrail #3: isolated `/tmp/` contains only 1 snapshot, catches post-mutation, and wipes on exit."""
    captured_parent: Path | None = None
    with bench.isolated_snapshot_sandbox("B0_alpha") as (sb, hashes):
        captured_parent = sb.parent
        assert list(captured_parent.iterdir()) == [sb]
        assert sb.name == "snap_b0_alpha"
        assert not (sb / ".git").exists()
        assert "os/net/ipv6/tcpip.c" in hashes
    assert captured_parent is not None and not captured_parent.exists()

    # Verify post-run mutation detection raises RuntimeError and still cleans up
    mutated_parent: Path | None = None
    with pytest.raises(RuntimeError, match="Post-run manifest mutation"):
        with bench.isolated_snapshot_sandbox("B0_alpha") as (sb, _h):
            mutated_parent = sb.parent
            target = sb / "os/net/ipv6/tcpip.c"
            target.write_text(target.read_text(encoding="utf-8") + "\n/* mutated */\n", encoding="utf-8")
    assert mutated_parent is not None and not mutated_parent.exists()


def test_double_blind_packet_stripping_and_seal_before_unblind(tmp_path: Path) -> None:
    """Guardrail #4 & #5: strip arm/model fingerprints, isolate unblind key 0600, enforce verdict seal."""
    cdir1 = tmp_path / "cells" / "C1_c_beta__deepseek-v4.1-flash__v42_full"
    cdir2 = tmp_path / "cells" / "C1_c_beta__deepseek-v4.1-flash__opencode_native"
    cdir1.mkdir(parents=True)
    cdir2.mkdir(parents=True)
    (cdir1 / "cell_result.json").write_text(
        json.dumps({
            "cell_id": "C1_c_beta__deepseek-v4.1-flash__v42_full",
            "snapshot_id": "C1_c_beta",
            "model": "deepseek-v4.1-flash",
            "arm": "v42_full",
            "findings": [{
                "file": "common/src/tx_semaphore_ceiling_put.c",
                "in_manifest": True,
                "start_line": 121,
                "end_line": 121,
                "severity": "high",
                "category": "S2-Input",
                "title": "信号量上限判断差一错误",
                "description": "使用 > ceiling 导致计数可超过 ceiling。",
                "fix_suggestion": "",
                "v4_taxonomy": "S2",
                "v4_posterior": 0.98,
                "v4_effective_k": 2,
            }],
        }),
        encoding="utf-8",
    )
    (cdir2 / "cell_result.json").write_text(
        json.dumps({
            "cell_id": "C1_c_beta__deepseek-v4.1-flash__opencode_native",
            "snapshot_id": "C1_c_beta",
            "model": "deepseek-v4.1-flash",
            "arm": "opencode_native",
            "findings": [{
                "file": "common/src/tx_semaphore_ceiling_put.c",
                "in_manifest": True,
                "start_line": 121,
                "end_line": 121,
                "severity": "medium",
                "category": "bounds_check",
                "title": "信号量上限越界检查缺陷",
                "description": "比较符号为大于号。",
                "fix_suggestion": "改为 >=",
            }],
        }),
        encoding="utf-8",
    )

    info = bench.build_blind_packet(tmp_path, phase_tag="phase1", seed=42)
    assert info["total_blind_items"] == 2
    pkt = json.loads(Path(info["packet_path"]).read_text(encoding="utf-8"))
    key_mode = stat.S_IMODE(os.stat(info["key_path"]).st_mode)
    assert key_mode == 0o600
    for it in pkt["items"]:
        for forbidden in ("arm", "model", "cell_id", "fix_suggestion", "severity", "category", "v4_taxonomy", "v4_posterior", "v4_effective_k"):
            assert forbidden not in it

    verdicts_path = tmp_path / "blind_verdicts.json"
    verdicts_path.write_text(
        json.dumps({
            "verdicts": [
                {
                    "blind_id": it["blind_id"],
                    "verdict": "TP",
                    "root_cause_id": "seed_c02_tx_sem_ceiling_off_by_one",
                    "matched_seed_id": "SEED-C02",
                    "proof": "Verified at line 121.",
                }
                for it in pkt["items"]
            ]
        }),
        encoding="utf-8",
    )
    scored = bench.seal_and_unblind_verdicts(tmp_path, phase_tag="phase1", verdicts_path=verdicts_path)
    assert (tmp_path / "blind_audit" / "phase1" / "adjudication_seal.json").exists()
    assert scored["arm_model_aggregates"]["v42_full__deepseek-v4.1-flash"]["per_cell_unique_tp_sum"] == 1
    assert scored["arm_model_aggregates"]["v42_full__deepseek-v4.1-flash"]["distinct_repo_root_tp_count"] == 1
    assert scored["arm_model_aggregates"]["opencode_native__deepseek-v4.1-flash"]["matched_seed_count"] == 1


def test_proxy_forbids_deepseek_direct_and_redacts_secret(tmp_path: Path) -> None:
    """Verify hard block on api.deepseek.com and zero key leakage in logs + phase RMB cap fuse."""
    ledger = bench.GlobalRmbLedger(tmp_path / "ledger.json", global_cap_rmb=10.0, phase_name="phase0", phase_cap_rmb=0.0)
    with pytest.raises(RuntimeError, match="DeepSeek direct endpoint"):
        bench.BailianRmbMeteringProxy(
            api_key="dummy-fake-secret-test-key",
            model="deepseek-v4.1-flash",
            cell_id="test",
            log_dir=tmp_path / "logs",
            global_ledger=ledger,
            openai_upstream="https://api.deepseek.com/v1",
        )

    fake_secret = "dummy-SUPERSECRET-99999"
    with bench.BailianRmbMeteringProxy(
        api_key=fake_secret,
        model="deepseek-v4.1-flash",
        cell_id="test_cap",
        log_dir=tmp_path / "logs_cap",
        global_ledger=ledger,
        cell_cap_rmb=1.0,
    ) as proxy:
        # Phase cap is 0.0 RMB, so even first request MUST be refused locally with HTTP 402!
        req = urllib.request.Request(
            proxy.openai_base_url + "/chat/completions",
            data=json.dumps({"model": "deepseek-v4.1-flash", "messages": [{"role": "user", "content": "hi"}]}).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req, timeout=10)
        assert exc_info.value.code == 402
        assert proxy.forwarded_requests == 0
        assert proxy.refused_requests == 1
        assert "phase_rmb_cap_reached" in proxy.refusal_reasons[0]

    log_txt = (tmp_path / "logs_cap" / "proxy_requests.jsonl").read_text(encoding="utf-8")
    assert fake_secret not in log_txt


def test_phase0_cli_blocks_dynamic_run(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="zero-cost"):
        bench.main(["run", "--phase", "phase0", "--out-root", str(tmp_path)])


def test_extract_findings_rejects_malformed_items() -> None:
    """Malformed finding entries (`[null]`, `[{}]`) must classify as parse_failed while `[]` stays valid."""
    assert bench._extract_findings_from_text('{"findings": []}', ["main.c"]) == ([], True)
    assert bench._extract_findings_from_text('{"findings": [null]}', ["main.c"]) == ([], False)
    assert bench._extract_findings_from_text('{"findings": [{}]}', ["main.c"]) == ([], False)


def test_track_b_b2_strips_10_duplicate_pairs_and_other_pairs_have_no_mirrors() -> None:
    """Pre-Phase-2 Erratum: B2 strips all 10 duplicate secure_context.{c,h} pairs; B0/B1/B3/B4 have unique manifest files."""
    pub = json.loads(
        (bench.DEFAULT_OUT_ROOT / "sealed_manifests" / "public_snapshots_manifest.json").read_text(encoding="utf-8")
    )
    expected = {sid: info["manifest_sha256"] for sid, info in pub["snapshots"].items()}

    b2_hashes: dict[str, dict[str, str]] = {}
    for sid in ("B2_alpha", "B2_beta"):
        with bench.isolated_snapshot_sandbox(sid, expected_manifest_sha256=expected[sid]) as (sb, hashes):
            b2_hashes[sid] = hashes
            assert len(bench.B2_DUPLICATE_SECURE_CONTEXT_PATHS) == 20
            for pruned_rel in bench.B2_DUPLICATE_SECURE_CONTEXT_PATHS:
                assert not (sb / pruned_rel).exists(), f"Duplicate leaked into {sid}: {pruned_rel}"
            assert sorted(str(p.relative_to(sb)) for p in sb.rglob("secure_context.c")) == [
                "portable/ARMv8M/secure/context/secure_context.c"
            ]
            assert sorted(str(p.relative_to(sb)) for p in sb.rglob("secure_context.h")) == [
                "portable/ARMv8M/secure/context/secure_context.h"
            ]
    assert b2_hashes["B2_alpha"] != b2_hashes["B2_beta"]

    # Confirm B0, B1, B3, B4 sandboxes contain no duplicate filename copies of their manifest targets
    for sid in ("B0_alpha", "B1_alpha", "B3_alpha", "B4_alpha"):
        spec = bench.SNAPSHOT_SPECS[sid]
        with bench.isolated_snapshot_sandbox(sid, expected_manifest_sha256=expected[sid]) as (sb, _h):
            for rel in spec["manifest"]:
                matches = sorted(str(p.relative_to(sb)) for p in sb.rglob(Path(rel).name))
                assert matches == [rel], f"Unexpected sibling copy for {sid}:{rel} -> {matches}"


def test_stage2_telemetry_separates_msprt_human_review_from_runtime_errors() -> None:
    """Normal MSPRT H_0 abstention must count under msprt_needs_human_review_count (completed), not runtime error."""
    base_cand = {
        "taxonomy_class": "S2",
        "subtype": "S2-Bounds",
        "location": "os/rt/src/chmsg.c:95-100",
        "title": "Sample candidate",
        "description": "Sample description",
    }
    # Case 1: Normal 3-state MSPRT H_0 abstain (execution_incomplete=False)
    s2_ok = {
        "all_batches_completed": True,
        "batch_logs": [{"status": "ok"}, {"status": "early_stopped_msprt"}],
        "items": [
            {
                "decision": "needs_human_review",
                "execution_incomplete": False,
                "candidate": base_cand,
                "posterior_p_valid": 0.42,
                "effective_k": 3,
            }
        ],
    }
    sum_ok = bench.summarize_stage2_outcomes(
        s2=s2_ok, eligible_candidates=1, s1_aborted=False, manifest=["os/rt/src/chmsg.c"]
    )
    assert sum_ok["msprt_needs_human_review_count"] == 1
    assert sum_ok["stage2_runtime_error_count"] == 0
    assert sum_ok["stage2_failed_vote_batches_count"] == 0
    assert sum_ok["deferred_candidates"] == 0
    assert sum_ok["needs_human_review"][0]["triage_source"] == "msprt_h0_abstain"
    assert (
        bench.classify_v42_cell_status(
            s1={"all_shards_completed": True},
            s2=s2_ok,
            proxy_summary={"refused_requests": 0},
            planned_shards=1,
            completed_shards=1,
            deferred_candidates=sum_ok["deferred_candidates"],
        )
        == "completed"
    )

    # Case 2: Actual Stage-2 runtime error leaving item incomplete (execution_incomplete=True)
    s2_err = {
        "all_batches_completed": False,
        "batch_logs": [{"status": "ok"}, {"status": "ok"}, {"status": "error"}],
        "items": [
            {
                "decision": "needs_human_review",
                "execution_incomplete": True,
                "candidate": base_cand,
                "posterior_p_valid": 0.39,
                "effective_k": 2,
            }
        ],
    }
    sum_err = bench.summarize_stage2_outcomes(
        s2=s2_err, eligible_candidates=1, s1_aborted=False, manifest=["os/rt/src/chmsg.c"]
    )
    assert sum_err["msprt_needs_human_review_count"] == 0
    assert sum_err["stage2_runtime_error_count"] == 1
    assert sum_err["stage2_failed_vote_batches_count"] == 1
    assert sum_err["deferred_candidates"] == 1
    assert sum_err["needs_human_review"][0]["triage_source"] == "stage2_runtime_incomplete"
    assert (
        bench.classify_v42_cell_status(
            s1={"all_shards_completed": True},
            s2=s2_err,
            proxy_summary={"refused_requests": 0},
            planned_shards=1,
            completed_shards=1,
            deferred_candidates=sum_err["deferred_candidates"],
        )
        == "partial_stage2_failure"
    )


def test_arm_config_sha256_matches_phase0_master_seal() -> None:
    """Ensure zero drift in all 6 sealed `arm_config_sha256` hashes."""
    seal = json.loads(
        (bench.DEFAULT_OUT_ROOT / "sealed_manifests" / "phase0_master_seal.json").read_text(encoding="utf-8")
    )
    current = {arm: bench.get_arm_config(arm)["arm_config_sha256"] for arm in bench.ALL_ARMS}
    assert current == seal["arm_config_sha256_table"]


def test_run_subprocess_clean_replaces_truncated_utf8_bytes(tmp_path: Path) -> None:
    """Subprocess stdout/stderr with truncated multi-byte UTF-8 must decode via errors='replace', not crash."""
    cmd = [
        str(bench.PYVENV_PYTHON),
        "-c",
        "import sys; sys.stdout.buffer.write(b'ok\\n\\xe4\\xb8'); sys.stderr.buffer.write(b'err\\n\\xe4\\xb8')",
    ]
    rc, stdout, stderr, timed_out = bench._run_subprocess_clean(cmd, cwd=tmp_path, env=dict(os.environ), timeout_s=15)
    assert rc == 0
    assert timed_out is False
    assert "ok\n" in stdout
    assert "\ufffd" in stdout
    assert "\ufffd" in stderr



