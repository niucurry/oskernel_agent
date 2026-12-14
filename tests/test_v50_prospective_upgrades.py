"""Offline Benign Synthetic Fixture Unit Tests for v5.0 Upgrades (U1-U7).

Covers every offline unit-test acceptance criterion registered in `v50_change_register.json`
using 100% generic synthetic C/Rust fixtures (zero benchmark paths or repo-specific symbols).
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from oskernel_agent.audit.adjudicator import (
    aggregate_msprt_votes,
    build_stage2_batch_prompt,
    msprt_should_stop,
    run_stage2_adjudication,
    validate_and_ground_vote,
)
from oskernel_agent.audit.cartographer import HostCartographer
from oskernel_agent.audit.harvester import (
    _evidence_span_in_shard_or_readonly,
    _location_in_shard,
    build_stage1_user_prompt,
)
from oskernel_agent.audit.pipeline import (
    AuditPipelineConfig,
    semantic_pipeline_config_diff,
    sort_candidates_by_corroboration_priority,
)
from oskernel_agent.audit.repo_index import (
    FrozenRepoIndex,
    augment_slice_for_missing_symbol,
    build_obligation_gap_slice,
)
from oskernel_agent.audit.report import build_delivery_report
from oskernel_agent.audit.sharding import build_coverage_shards
from oskernel_agent.audit.slicer import build_reserved_quota_slices, check_slice_span

import run_paper_benchmark_v50 as bench_v50


# ---------------------------------------------------------------------------
# U1: Header First-Class Sharding, 200-Line Multiline Macros & Read-Only Appendix
# ---------------------------------------------------------------------------


def test_u1_multiline_65_line_statement_macro_with_semicolons_indexed(tmp_path: Path) -> None:
    hdr_lines = ["#ifndef GUARD_H", "#define GUARD_H", "int guard_helper(int v);", "#define VERIFY_BLOCK(x) do { \\"]
    for idx in range(60):
        hdr_lines.append(f"    if ((x) == {idx}) {{ int tmp_{idx} = (x) + 1; (void)tmp_{idx}; }} \\")
    hdr_lines.append("    if ((x) < 0 && guard_helper(x) != 0) { return -1; } \\")
    hdr_lines.append("} while (0)")
    hdr_lines.append("#endif")
    (tmp_path / "check.h").write_text("\n".join(hdr_lines) + "\n", encoding="utf-8")
    (tmp_path / "helper.c").write_text(
        '#include "check.h"\nint guard_helper(int v) { return v < -10; }\nint entry_api(int a) { VERIFY_BLOCK(a); return 0; }\n',
        encoding="utf-8",
    )

    idx = FrozenRepoIndex(tmp_path)
    macro_defs = [d for d in idx.definitions["VERIFY_BLOCK"] if d["kind"] == "macro"]
    assert len(macro_defs) == 1
    span_len = macro_defs[0]["end_line"] - macro_defs[0]["start_line"] + 1
    assert span_len >= 63
    assert "guard_helper" in idx.macro_fn_targets["VERIFY_BLOCK"]
    caller_files = {c["file"] for c in idx.callers["guard_helper"]}
    assert "check.h" in caller_files or "helper.c" in caller_files


def test_u1_executable_vs_decl_only_header_sharding_and_empty_scope(tmp_path: Path) -> None:
    (tmp_path / "decl_only.h").write_text(
        "#define CONST_LIMIT 32\nstruct BoxItem { int count; };\nint work_run(int x);\n",
        encoding="utf-8",
    )
    (tmp_path / "exec_logic.h").write_text(
        "#define VALIDATE_PTR(p, sz) (((p) != 0) && ((sz) <= 128))\n"
        "static inline int clamp_val(int x) { if (x < 0) return 0; return x; }\n",
        encoding="utf-8",
    )
    (tmp_path / "work.c").write_text(
        '#include "decl_only.h"\n#include "exec_logic.h"\n'
        "int work_run(int x) { return VALIDATE_PTR(&x, sizeof(x)) ? clamp_val(x) : -1; }\n",
        encoding="utf-8",
    )

    sh = build_coverage_shards(tmp_path, enable_header_sharding=True, attach_local_header_appendix=True)
    assert sh["exposure_audit"]["evidence_source"] == "host_deterministic_coverage_shards_v5"
    assert sh["exposure_audit"]["empty_scope"] is False
    assert sh["exposure_audit"]["target_executable_or_scoped_header_files"] == 1
    assert "work.c" in sh["manifest_files"]
    assert "exec_logic.h" in sh["manifest_files"]
    assert "decl_only.h" not in sh["manifest_files"]

    exec_shards = [s for s in sh["shards"] if any(c["path"] == "exec_logic.h" for c in s["chunks"])]
    assert len(exec_shards) == 1
    assert _location_in_shard("exec_logic.h:1-2", exec_shards[0]) is True

    empty_sh = build_coverage_shards(
        tmp_path,
        scope_files=["nonexistent_dir/missing.c"],
        enable_header_sharding=True,
    )
    assert empty_sh["exposure_audit"]["empty_scope"] is True
    assert empty_sh["exposure_audit"]["impl_line_exposure_recall"] is None


def test_u1_c_shard_readonly_local_header_appendix_rejects_primary_location(tmp_path: Path) -> None:
    (tmp_path / "types.h").write_text(
        "#define BUF_MAX_CAP 64\n"
        "struct PacketHdr {\n    unsigned int len;\n    unsigned int flags;\n};\n",
        encoding="utf-8",
    )
    (tmp_path / "pkt.c").write_text(
        '#include "types.h"\n'
        "int parse_pkt(struct PacketHdr *h) {\n"
        "    if (h->len > BUF_MAX_CAP) return -1;\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )

    sh = build_coverage_shards(
        tmp_path,
        scope_files=["pkt.c"],
        enable_header_sharding=True,
        attach_local_header_appendix=True,
    )
    assert sh["manifest_files"] == ["pkt.c"]
    shard0 = sh["shards"][0]
    appendix = shard0.get("readonly_header_appendix") or []
    assert any(a["path"] == "types.h" for a in appendix)
    assert sum(a["end_line"] - a["start_line"] + 1 for a in appendix) <= 60

    prompt = build_stage1_user_prompt(
        tmp_path, shard0, kernel_name="synth", track="Track B", domain_note="synthetic"
    )
    assert "READ-ONLY LOCAL HEADER APPENDIX" in prompt
    assert "BUF_MAX_CAP" in prompt
    assert _location_in_shard("pkt.c:2-4", shard0) is True
    assert _location_in_shard("types.h:1-2", shard0) is False
    assert _evidence_span_in_shard_or_readonly("types.h:1-1", shard0) is True


# ---------------------------------------------------------------------------
# U2: Cross-Language Cartographer Parity, Lifecycle Stems & 1-Hop Read-Only Context
# ---------------------------------------------------------------------------


def test_u2_non_sys_rust_vertical_chain_parity_with_c(tmp_path: Path) -> None:
    (tmp_path / "dispatcher.rs").write_text(
        "pub fn route_frame(len: usize) -> Result<usize, i32> {\n"
        "    if len == 0 { return Err(-22); }\n"
        "    commit_frame(len)\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "backend.rs").write_text(
        "pub fn commit_frame(len: usize) -> Result<usize, i32> {\n"
        "    Ok(len)\n"
        "}\n",
        encoding="utf-8",
    )
    idx = FrozenRepoIndex(tmp_path)
    cart = HostCartographer(idx, ["dispatcher.rs", "backend.rs"])
    assert len(cart.vertical_chains) >= 1
    chain_fns = {
        vc["entry"]["name"] for vc in cart.vertical_chains
    } | {
        h["name"] for vc in cart.vertical_chains for h in vc["hop1_forwarders"]
    }
    assert {"route_frame", "commit_frame"}.issubset(chain_fns)


def test_u2_expanded_lifecycle_stems_allocate_delete_and_setup_teardown(tmp_path: Path) -> None:
    (tmp_path / "chan.c").write_text(
        "struct Chan { int active_state; int endpoint_ref; };\n"
        "int allocate_channel(struct Chan *c) { c->active_state = 1; c->endpoint_ref = 1; return 0; }\n"
        "void delete_channel(struct Chan *c) { c->active_state = 0; }\n"
        "int setup_endpoint(struct Chan *c) { c->endpoint_ref++; return 0; }\n"
        "void teardown_endpoint(struct Chan *c) { c->endpoint_ref--; }\n",
        encoding="utf-8",
    )
    idx = FrozenRepoIndex(tmp_path)
    cart = HostCartographer(idx, ["chan.c"])
    paired_names = {
        (lp["acquire"]["name"], lp["release"]["name"])
        for lp in cart.lifecycle_pairs
    }
    assert ("allocate_channel", "delete_channel") in paired_names
    assert ("setup_endpoint", "teardown_endpoint") in paired_names


def test_u2_1hop_out_of_manifest_readonly_context_and_anchoring_firewall(tmp_path: Path) -> None:
    (tmp_path / "api.c").write_text(
        "int external_helper(int v);\n"
        "int public_op(int v) {\n"
        "    if (v < 0) return -1;\n"
        "    return external_helper(v);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "helper.c").write_text(
        "int external_helper(int v) {\n"
        "    return v * 2;\n"
        "}\n",
        encoding="utf-8",
    )
    idx = FrozenRepoIndex(tmp_path)
    sh = build_coverage_shards(tmp_path, scope_files=["api.c"], enable_header_sharding=True)
    cart = HostCartographer(idx, ["api.c"], enable_1hop_readonly_context=True)
    mv = cart.build_multi_view_units(clean_base_shards=sh["shards"])
    vert_units = [u for u in mv["shards"] if u.get("view_kind") == "vertical_contract"]
    assert len(vert_units) >= 1
    u0 = vert_units[0]
    assert any(r["path"] == "helper.c" for r in (u0.get("readonly_context_ranges") or []))
    assert all(fr["path"] == "api.c" for fr in u0["file_ranges"])

    prompt = build_stage1_user_prompt(
        tmp_path, u0, kernel_name="synth", track="Track A", domain_note="synthetic", repo_index=idx
    )
    assert "[READ-ONLY REPO CONTEXT — primary location must remain in manifest]" in prompt
    assert _location_in_shard("api.c:2-4", u0) is True
    assert _location_in_shard("helper.c:1-3", u0) is False
    assert _evidence_span_in_shard_or_readonly("helper.c:1-2", u0) is True


def test_u2_neutral_lock_across_copy_verification_obligation(tmp_path: Path) -> None:
    (tmp_path / "io.rs").write_text(
        "pub fn write_user_buf(dst: usize) {\n"
        "    let _g = table_lock.lock();\n"
        "    copy_to_user(dst);\n"
        "}\n",
        encoding="utf-8",
    )
    idx = FrozenRepoIndex(tmp_path)
    cart = HostCartographer(idx, ["io.rs"])
    assert len(cart.atomic_hazards) == 1
    note = cart.atomic_hazards[0]["note"]
    assert "核实" in note
    assert "死锁！" not in note


# ---------------------------------------------------------------------------
# U3: Shallow-Dir 3-Hop Unfolding, Same-File Lifecycle Helpers & Rust Re-Exports
# ---------------------------------------------------------------------------


def test_u3_shallow_1level_dir_3hop_thin_wrapper_unfolding(tmp_path: Path) -> None:
    kern = tmp_path / "kern"
    kern.mkdir()
    (kern / "caller.c").write_text(
        "int step1_wrap(int x);\n"
        "int entry_call(int x) {\n"
        "    return step1_wrap(x);\n"
        "}\n",
        encoding="utf-8",
    )
    pad_lines = "\n".join(f"    int local_v{i} = x + {i}; (void)local_v{i};" for i in range(22))
    (kern / "wrap.c").write_text(
        "int step2_lock_wrap(int x);\n"
        "int step1_wrap(int x) {\n"
        f"{pad_lines}\n"
        "    return step2_lock_wrap(x);\n"
        "}\n",
        encoding="utf-8",
    )
    (kern / "sync_wrap.c").write_text(
        "int leaf_primitive(int x);\n"
        "int step2_lock_wrap(int x) {\n"
        "    int irq_state = 0;\n"
        "    (void)irq_state;\n"
        "    return leaf_primitive(x);\n"
        "}\n",
        encoding="utf-8",
    )
    (kern / "prim.c").write_text(
        "int leaf_primitive(int x) {\n"
        "    if (x == 0) return -1;\n"
        "    return x;\n"
        "}\n",
        encoding="utf-8",
    )

    idx = FrozenRepoIndex(tmp_path)
    sh = build_coverage_shards(tmp_path, scope_files=["kern/caller.c"])
    cand = {
        "candidate_id": "c-u3-1",
        "taxonomy_class": "S2",
        "subtype": "S2",
        "location": "kern/caller.c:2-4",
        "title": "entry_call delegates unchecked argument through step1_wrap",
        "description": "step1_wrap forwards argument into underlying synchronization primitive",
    }
    sb = build_obligation_gap_slice(tmp_path, cand, scope_graph=sh["graph"], repo_index=idx)
    sliced_files = {s["path"] for s in sb["slices"]}
    assert "kern/wrap.c" in sliced_files
    assert "kern/sync_wrap.c" in sliced_files
    assert "kern/prim.c" in sliced_files


def test_u3_obligation4_same_file_lifecycle_helper_and_memset_deprioritization(tmp_path: Path) -> None:
    (tmp_path / "util.c").write_text(
        "void *memset(void *s, int c, unsigned long n) { (void)c; (void)n; return s; }\n",
        encoding="utf-8",
    )
    filler = "\n".join(f"// spacer line {i}" for i in range(90))
    (tmp_path / "pool.c").write_text(
        "void *memset(void *s, int c, unsigned long n);\n"
        "struct Node { int used; int link; };\n"
        "static void unlink_registry_node(struct Node *n) {\n"
        "    n->link = -1;\n"
        "}\n"
        f"{filler}\n"
        "int allocate_item(struct Node *n) {\n"
        "    n->used = 1;\n"
        "    n->link = 1;\n"
        "    return 0;\n"
        "}\n"
        "void delete_item(struct Node *n) {\n"
        "    memset(n, 0, sizeof(*n));\n"
        "    unlink_registry_node(n);\n"
        "}\n",
        encoding="utf-8",
    )

    idx = FrozenRepoIndex(tmp_path)
    sh = build_coverage_shards(tmp_path, scope_files=["pool.c"])
    cand = {
        "candidate_id": "c-u3-2",
        "taxonomy_class": "S3",
        "subtype": "S3",
        "location": "pool.c:96-100",
        "title": "allocate_item registry link state mismatch with delete_item",
        "description": "allocate_item sets link while delete_item resets node before unlinking",
    }
    sb = build_obligation_gap_slice(tmp_path, cand, scope_graph=sh["graph"], repo_index=idx)
    ob4 = [o for o in sb["obligation_trace"]["obligations"] if o["obligation"] == "s1_paired_2hop_callee"]
    assert len(ob4) == 1
    assert any(
        s["path"] == "pool.c" and s["start_line"] <= 4 <= s["end_line"]
        for s in sb["slices"]
    )
    assert all(s["path"] != "util.c" for s in sb["slices"])


def test_u3_rust_pub_use_as_reexport_and_bare_qualified_path(tmp_path: Path) -> None:
    (tmp_path / "inner.rs").write_text(
        "pub fn real_operation(v: usize) -> usize {\n    v + 1\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "submod.rs").write_text(
        "pub fn target_callback(v: usize) -> usize {\n    v * 3\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "facade.rs").write_text(
        "pub use crate::inner::real_operation as aliased_op;\n"
        "pub fn apply_ops(x: Option<usize>) -> Option<usize> {\n"
        "    let y = aliased_op(x?);\n"
        "    Some(y).map(submod::target_callback)\n"
        "}\n",
        encoding="utf-8",
    )

    idx = FrozenRepoIndex(tmp_path)
    assert any(d["file"] == "inner.rs" for d in idx.definitions["aliased_op"])
    assert any(d["file"] == "submod.rs" for d in idx.qual_definitions["submod::target_callback"])

    sh = build_coverage_shards(tmp_path, scope_files=["facade.rs"])
    cand = {
        "candidate_id": "c-u3-3",
        "taxonomy_class": "S1",
        "subtype": "S1-C",
        "location": "facade.rs:2-5",
        "title": "apply_ops delegates to aliased_op and submod::target_callback",
        "description": "contract mismatch across aliased_op and submod::target_callback",
    }
    sb = build_obligation_gap_slice(tmp_path, cand, scope_graph=sh["graph"], repo_index=idx)
    paths = {s["path"] for s in sb["slices"]}
    assert "inner.rs" in paths
    assert "submod.rs" in paths


# ---------------------------------------------------------------------------
# U4: Disjoint Dual-Window (Head 60% + Tail 40%) Slicing & Call-Site Rescue
# ---------------------------------------------------------------------------


def test_u4_disjoint_dual_window_head60_tail40_and_check_slice_span(tmp_path: Path) -> None:
    callee_lines = ["int long_callee(int x) {"]
    for i in range(2, 138):
        callee_lines.append(f"    int step_{i} = x + {i}; x = step_{i};")
    callee_lines.append("    if (x < 0) return -22;")
    callee_lines.append("    return x;")
    callee_lines.append("}")
    raw_140 = "\n".join(callee_lines) + "\n"
    lines_check = raw_140.splitlines()
    assert len(lines_check) == 140
    (tmp_path / "callee.c").write_text(raw_140, encoding="utf-8")
    (tmp_path / "caller.c").write_text(
        "int long_callee(int x);\nint invoke(int v) {\n    return long_callee(v);\n}\n",
        encoding="utf-8",
    )

    idx = FrozenRepoIndex(tmp_path)
    sh = build_coverage_shards(tmp_path, scope_files=["caller.c"])
    cand = {
        "candidate_id": "c-u4-1",
        "taxonomy_class": "S3",
        "subtype": "S3",
        "location": "caller.c:2-4",
        "title": "invoke ignores negative error return from long_callee",
        "description": "long_callee returns -22 at tail exit commit",
    }
    sb = build_obligation_gap_slice(
        tmp_path,
        cand,
        scope_graph=sh["graph"],
        repo_index=idx,
        enable_dual_window_slicing=True,
    )
    callee_slices = [s for s in sb["slices"] if s["path"] == "callee.c"]
    assert len(callee_slices) == 2
    assert (callee_slices[0]["start_line"], callee_slices[0]["end_line"]) == (1, 30)
    assert (callee_slices[1]["start_line"], callee_slices[1]["end_line"]) == (121, 140)
    assert len(sb.get("dual_window_truncations") or []) >= 1
    assert any("首尾双窗" in n for n in (sb.get("context_truncation_notes") or []))

    # Citations inside Head (1-30) or Tail (121-140) succeed; spanning omitted middle (31-120) is strictly rejected!
    sp_head, err_h = check_slice_span(tmp_path, sb, "callee.c:1-12")
    assert sp_head is not None and err_h is None
    sp_tail, err_t = check_slice_span(tmp_path, sb, "callee.c:135-140")
    assert sp_tail is not None and err_t is None
    sp_mid, err_m = check_slice_span(tmp_path, sb, "callee.c:25-35")
    assert sp_mid is None and err_m is not None and "lines_outside_host_supplied_slices" in err_m


def test_u4_rescued_oversized_caller_centers_around_call_site(tmp_path: Path) -> None:
    (tmp_path / "leaf.c").write_text(
        "int leaf_op(int *p) {\n    return *p;\n}\n",
        encoding="utf-8",
    )
    caller_lines = ["int leaf_op(int *p);", "int huge_caller(int *arg) {"]
    for ln in range(3, 160):
        if ln == 115:
            caller_lines.append("    int rc = leaf_op(arg);")
        else:
            caller_lines.append(f"    int pad_{ln} = {ln}; (void)pad_{ln};")
    caller_lines.append("    return 0;\n}")
    raw_160 = "\n".join(caller_lines[:-1]) + "\n    return 0;\n}\n"
    assert len(raw_160.splitlines()) == 161
    (tmp_path / "big_caller.c").write_text(raw_160, encoding="utf-8")

    idx = FrozenRepoIndex(tmp_path)
    sh = build_coverage_shards(tmp_path, scope_files=["leaf.c"])
    base_sb = build_reserved_quota_slices(
        tmp_path,
        sh["graph"],
        {"candidate_id": "c-u4-2", "taxonomy_class": "S2", "location": "leaf.c:1-3", "title": "null deref"},
        item_id="c-u4-2",
    )
    rescued_sb, added = augment_slice_for_missing_symbol(
        tmp_path, base_sb, idx, "huge_caller", enable_dual_window_slicing=True
    )
    assert len(added) >= 1
    c_slices = [s for s in rescued_sb["slices"] if s["path"] == "big_caller.c"]
    assert any(s["start_line"] <= 115 <= s["end_line"] for s in c_slices)


# ---------------------------------------------------------------------------
# U5: Transitive Entry Reachability & Exported Library Scope-Role Classifier
# ---------------------------------------------------------------------------


def test_u5_monolithic_kernel_transitively_unreachable_dead_selftest_chain(tmp_path: Path) -> None:
    (tmp_path / "main.c").write_text(
        "int live_worker(int x);\n"
        "int sys_open_entry(int x) { return live_worker(x); }\n"
        "int main(void) { return sys_open_entry(1); }\n",
        encoding="utf-8",
    )
    (tmp_path / "subsys.c").write_text(
        "int live_worker(int x) { return x + 1; }\n"
        "int dead_leaf(int *p) { return *p; }\n"
        "void unregistered_selftest_suite(void) { (void)dead_leaf(0); }\n",
        encoding="utf-8",
    )

    idx = FrozenRepoIndex(tmp_path)
    assert idx.has_monolithic_entry_roots is True
    sh = build_coverage_shards(tmp_path, scope_files=["subsys.c"])

    cand_dead = {
        "candidate_id": "c-dead",
        "taxonomy_class": "S2",
        "subtype": "S2",
        "location": "subsys.c:2-2",
        "title": "dead_leaf dereferences null pointer",
        "description": "unregistered_selftest_suite passes 0 to dead_leaf",
    }
    sb_dead = build_obligation_gap_slice(tmp_path, cand_dead, scope_graph=sh["graph"], repo_index=idx)
    reach = sb_dead["enclosing_reachability_census"]
    assert reach["status"] == "transitively_unreachable_from_entry_roots"
    assert reach["analysis_scope"] == "indexed_c_rust_sources_excluding_asm_linker_scripts"
    assert any("unregistered_selftest_suite" in step for step in reach["dead_caller_chain"])

    # Disabling enable_reachability_census (RQ3-A ablation) attaches zero census certificates!
    sb_no_census = build_obligation_gap_slice(
        tmp_path,
        cand_dead,
        scope_graph=sh["graph"],
        repo_index=idx,
        enable_reachability_census=False,
    )
    assert sb_no_census["whole_repo_census_certificate"] == []
    assert "enclosing_reachability_census" not in sb_no_census


def test_u5_modular_rtos_library_exported_public_api_never_labeled_dead_code(tmp_path: Path) -> None:
    inc = tmp_path / "include"
    src = tmp_path / "src"
    inc.mkdir()
    src.mkdir()
    (inc / "sem_api.h").write_text("int rtos_sem_give(int sem_id);\n", encoding="utf-8")
    (src / "sem_api.c").write_text(
        '#include "../include/sem_api.h"\n'
        "static int orphaned_private_helper(int v) { return v - 1; }\n"
        "int rtos_sem_give(int sem_id) { return sem_id >= 0 ? 0 : -1; }\n",
        encoding="utf-8",
    )

    idx = FrozenRepoIndex(tmp_path)
    assert idx.has_monolithic_entry_roots is False
    sh = build_coverage_shards(tmp_path, scope_files=["src/sem_api.c"])

    sb_pub = build_obligation_gap_slice(
        tmp_path,
        {
            "candidate_id": "c-pub",
            "taxonomy_class": "S1",
            "location": "src/sem_api.c:3-3",
            "title": "rtos_sem_give upper bound",
            "description": "missing upper bound check",
        },
        scope_graph=sh["graph"],
        repo_index=idx,
    )
    assert sb_pub["enclosing_reachability_census"]["status"] == "exported_public_api_no_intree_caller"

    sb_priv = build_obligation_gap_slice(
        tmp_path,
        {
            "candidate_id": "c-priv",
            "taxonomy_class": "S1",
            "location": "src/sem_api.c:2-2",
            "title": "orphaned_private_helper underflow",
            "description": "unused private static helper",
        },
        scope_graph=sh["graph"],
        repo_index=idx,
    )
    assert sb_priv["enclosing_reachability_census"]["status"] == "no_observed_reference_in_indexed_sources"


def test_u5_rtos_library_ignores_port_example_main_and_arch_sys_ctrl_driver(tmp_path: Path) -> None:
    inc = tmp_path / "include"
    src = tmp_path / "src"
    ex_dir = tmp_path / "ports" / "arm" / "example_build"
    arch_dir = tmp_path / "arch" / "cpu" / "dev"
    for d in (inc, src, ex_dir, arch_dir):
        d.mkdir(parents=True)
    (ex_dir / "sample_app.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    (arch_dir / "sys_ctrl.c").write_text("void sys_ctrl_init(void) {}\n", encoding="utf-8")
    (inc / "rtos_obj.h").write_text("int rtos_obj_check(void *obj, unsigned int size);\n", encoding="utf-8")
    (src / "rtos_obj.c").write_text(
        '#include "../include/rtos_obj.h"\n'
        "int rtos_obj_check(void *obj, unsigned int size) {\n"
        "    return (obj != 0 && size > 0) ? 0 : -1;\n"
        "}\n"
        "#ifdef TEST\n"
        "int main(void) { return 0; }\n"
        "#endif\n",
        encoding="utf-8",
    )

    idx = FrozenRepoIndex(tmp_path)
    assert idx.has_monolithic_entry_roots is False
    sh = build_coverage_shards(tmp_path, scope_files=["src/rtos_obj.c"])
    sb = build_obligation_gap_slice(
        tmp_path,
        {
            "candidate_id": "c-rtos-pub",
            "taxonomy_class": "S1",
            "location": "src/rtos_obj.c:2-4",
            "title": "rtos_obj_check arithmetic overflow",
            "description": "missing integer wraparound check in public RTOS API",
        },
        scope_graph=sh["graph"],
        repo_index=idx,
    )
    assert sb["enclosing_reachability_census"]["status"] == "exported_public_api_no_intree_caller"


def test_u1_u3_header_macro_candidate_acquires_cross_file_macro_callers(tmp_path: Path) -> None:
    inc = tmp_path / "include"
    src = tmp_path / "src"
    inc.mkdir()
    src.mkdir()
    (inc / "util.h").write_text(
        "#define CHECK_BOUNDS_MACRO(p, n) \\\n"
        "    (((p) == 0) || \\\n"
        "     ((n) == 0) || \\\n"
        "     ((n) > 1024))\n",
        encoding="utf-8",
    )
    (src / "validator.c").write_text(
        '#include "../include/util.h"\n'
        "int validate_request(void *ptr, unsigned int len) {\n"
        "    if (CHECK_BOUNDS_MACRO(ptr, len)) {\n"
        "        return -1;\n"
        "    }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )

    idx = FrozenRepoIndex(tmp_path)
    enc_m = idx.find_enclosing_macro("include/util.h", 1, 4)
    assert enc_m is not None and enc_m["name"] == "CHECK_BOUNDS_MACRO"

    sh = build_coverage_shards(tmp_path, scope_files=["include/util.h"], enable_header_sharding=True)
    sb = build_obligation_gap_slice(
        tmp_path,
        {
            "candidate_id": "c-macro-1",
            "taxonomy_class": "S1",
            "location": "include/util.h:1-4",
            "title": "CHECK_BOUNDS_MACRO boolean logic flaw",
            "description": "macro return polarity check for bounds validation",
        },
        scope_graph=sh["graph"],
        repo_index=idx,
    )
    obs = sb["obligation_trace"]["obligations"]
    caller_ob = next((o for o in obs if o.get("obligation") == "s1_caller_precondition"), None)
    assert caller_ob is not None
    assert caller_ob["target_symbol"] == "CHECK_BOUNDS_MACRO"
    assert caller_ob["cross_file_callers_found"] >= 1
    assert any(s["path"] == "src/validator.c" and s["start_line"] <= 3 <= s["end_line"] for s in sb["slices"])
    assert sb["enclosing_reachability_census"]["kind"] == "macro"
    assert sb["enclosing_reachability_census"]["status"] == "observed_reference"


# ---------------------------------------------------------------------------
# U6: Symmetric Multi-Vote MSPRT, Reasoning-First Schema, Clean Retry & Comment Gate
# ---------------------------------------------------------------------------


def _mk_grounded_vote(idx: int, verdict: str, cal_cls: str = "S3") -> dict[str, Any]:
    sp = [{"ref": "mod.c:10-14", "path": "mod.c", "start_line": 10, "end_line": 14}]
    return {
        "vote_index": idx,
        "verdict": verdict,
        "calibrated_class": cal_cls,
        "reason": "verified trace",
        "verified_spans": sp if verdict == "supported" else [],
        "verified_counterevidence_spans": sp if verdict == "contradicted" else [],
        "demoted_for_ungrounded_spans": False,
    }


def test_u6_symmetric_msprt_blocks_k1_single_vote_kill_and_recovers_confirmed() -> None:
    single_pass_cand = {
        "stage1_distinct_views_count": 1,
        "stage1_pass_hits": 1,
        "has_plugin_corroboration": False,
    }
    # Legacy v4.2 default stops at K=1 on single contradicted vote (backward test compatibility)
    stop_legacy, st_legacy = msprt_should_stop(
        [_mk_grounded_vote(1, "contradicted")], candidate=single_pass_cand, scheduled_k=3
    )
    assert stop_legacy is True and st_legacy["final_decision"] == "refuted"

    # v5.0 symmetric MSPRT (`min_refute_votes=2`, `single_pass_prior=0.50`) blocks K=1 single-vote kill!
    stop_v5_k1, st_v5_k1 = msprt_should_stop(
        [_mk_grounded_vote(1, "contradicted")],
        candidate=single_pass_cand,
        scheduled_k=3,
        min_refute_votes=2,
        single_pass_prior=0.50,
    )
    assert stop_v5_k1 is False
    assert st_v5_k1["stop_hypothesis"] == "none"

    # Two consistent contradicted votes early-stop cleanly at K=2
    stop_v5_k2, st_v5_k2 = msprt_should_stop(
        [_mk_grounded_vote(1, "contradicted"), _mk_grounded_vote(2, "contradicted")],
        candidate=single_pass_cand,
        scheduled_k=3,
        min_refute_votes=2,
        single_pass_prior=0.50,
    )
    assert stop_v5_k2 is True and st_v5_k2["final_decision"] == "refuted" and st_v5_k2["effective_k"] == 2

    # If Votes #2 and #3 vote `supported`, the true defect recovers `confirmed`!
    recovered = aggregate_msprt_votes(
        [
            _mk_grounded_vote(1, "contradicted"),
            _mk_grounded_vote(2, "supported", cal_cls="S3"),
            _mk_grounded_vote(3, "supported", cal_cls="S3"),
        ],
        candidate=single_pass_cand,
        expected_k=3,
        min_refute_votes=2,
        single_pass_prior=0.50,
    )
    assert recovered["final_decision"] == "confirmed"
    assert recovered["calibrated_class"] == "S3"


def test_u6_reasoning_first_schema_and_comment_only_evidence_gate(tmp_path: Path) -> None:
    (tmp_path / "drv.c").write_text(
        "void write_reg(int *ptr) {\n"
        "    /*\n"
        "     * Comment block inside function\n"
        "     */\n"
        "    // pure line comment\n"
        "\n"
        "    *ptr = 0;\n"
        "}\n",
        encoding="utf-8",
    )
    sh = build_coverage_shards(tmp_path, scope_files=["drv.c"])
    cand = {
        "candidate_id": "cand-001",
        "taxonomy_class": "S1",
        "subtype": "S1-C",
        "location": "drv.c:1-8",
        "title": "write_reg unchecked dereference",
        "description": "missing null check before pointer store",
    }
    sbundle = build_reserved_quota_slices(tmp_path, sh["graph"], cand, item_id="cand-001")
    batch = [
        {
            "item_id": "cand-001",
            "family": "synth",
            "language": "c",
            "track": "Track A",
            "candidate": cand,
            "host_supplied_source_slices": sbundle,
        }
    ]

    prompt_v5 = build_stage2_batch_prompt(
        batch, {"synth": tmp_path}, stage2_schema_mode="v5_reasoning_first"
    )
    assert prompt_v5.index('"trace_summary"') < prompt_v5.index('"evidence_spans"') < prompt_v5.index('"verdict"')

    # 1. Comment/blank-only span inside delivered slice (lines 2-6) MUST be deterministically demoted!
    comment_vote = {
        "reviews": [
            {
                "item_id": "cand-001",
                "trace_summary": "cited only interior comment and blank lines",
                "evidence_spans": ["drv.c:2-6"],
                "counterevidence_spans": [],
                "verdict": "supported",
                "calibrated_class": "S2",
                "missing_symbol": "",
            }
        ]
    }
    rows_demoted, err1 = validate_and_ground_vote(
        comment_vote, batch, {"synth": tmp_path}, enforce_non_comment_evidence=True
    )
    assert err1 is None and rows_demoted is not None
    assert rows_demoted[0]["verdict"] == "insufficient"
    assert rows_demoted[0]["demoted_for_comment_only_spans"] is True

    # 2. Real pointer dereference `*ptr = 0;` (line 7) MUST NOT be mistaken for a block-comment `*` line!
    code_vote = {
        "reviews": [
            {
                "item_id": "cand-001",
                "trace_summary": "line 7 dereferences ptr without guard",
                "evidence_spans": ["drv.c:7-8"],
                "counterevidence_spans": [],
                "verdict": "supported",
                "calibrated_class": "S2",
                "missing_symbol": "",
            }
        ]
    }
    rows_ok, err2 = validate_and_ground_vote(
        code_vote, batch, {"synth": tmp_path}, enforce_non_comment_evidence=True
    )
    assert err2 is None and rows_ok is not None
    assert rows_ok[0]["verdict"] == "supported"
    assert rows_ok[0]["calibrated_class"] == "S2"
    assert rows_ok[0]["reason"] == "line 7 dereferences ptr without guard"

    # Verify calibrated_class routes S1 -> S2 in delivery report without dropping the finding
    agg = aggregate_msprt_votes(
        [{**rows_ok[0], "vote_index": 1}, {**rows_ok[0], "vote_index": 2}],
        expected_k=3,
        min_refute_votes=2,
        single_pass_prior=0.50,
    )
    rep = build_delivery_report(
        kernel_name="synth",
        family_id="synth",
        track="Track A",
        guides_sha={},
        exposure_audit=sh["exposure_audit"],
        plugin_counts={},
        merged_candidates=[cand],
        stage2_result={
            "items": [
                {
                    "item_id": "cand-001",
                    "candidate": cand,
                    "votes": [{**rows_ok[0], "vote_index": 1}, {**rows_ok[0], "vote_index": 2}],
                    "scheduled_k": 3,
                    "completed_k": 2,
                    "effective_k": 2,
                    "execution_incomplete": False,
                    "stopped_early": True,
                    "decision": agg["final_decision"],
                    "effective_verdict": agg["effective_verdict"],
                    "calibrated_class": agg["calibrated_class"],
                    "posterior_p_valid": agg["posterior_p_valid"],
                    "vote_counts": agg["vote_counts"],
                    "unanimous": agg["unanimous"],
                    "reason": agg["reason"],
                    "verified_spans": agg["verified_spans"],
                    "verified_counterevidence_spans": [],
                    "policy_aggregations": {"msprt": agg},
                }
            ]
        },
        policy="msprt",
    )
    assert rep["summary_counts"]["confirmed_s2s3_auxiliary"] == 1
    assert rep["confirmed_s2s3"][0]["original_taxonomy_class"] == "S1"
    assert rep["confirmed_s2s3"][0]["calibrated_class"] == "S2"


def test_u6_clean_truncation_retry_omits_broken_assistant_context(tmp_path: Path) -> None:
    (tmp_path / "m.c").write_text("int f(int *p) { return *p; }\n", encoding="utf-8")
    sh = build_coverage_shards(tmp_path, scope_files=["m.c"])
    cand = {
        "candidate_id": "cand-r1",
        "taxonomy_class": "S2",
        "subtype": "S2",
        "location": "m.c:1-1",
        "title": "null deref",
        "description": "deref p",
    }
    sb = build_reserved_quota_slices(tmp_path, sh["graph"], cand, item_id="cand-r1")
    items = [
        {
            "item_id": "cand-r1",
            "family": "synth",
            "language": "c",
            "track": "Track A",
            "candidate": cand,
            "host_supplied_source_slices": sb,
        }
    ]

    recorded_requests: list[dict[str, Any]] = []
    call_counter = {"n": 0}

    class MockLLMHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(ln).decode("utf-8"))
            recorded_requests.append(body)
            call_counter["n"] += 1
            if call_counter["n"] == 1:
                content = '{"reviews": [{"item_id": "cand-r1", "trace_summary": "TRUNCATED_BROKEN_OUTPUT...'
            else:
                content = json.dumps({
                    "reviews": [
                        {
                            "item_id": "cand-r1",
                            "trace_summary": "clean retry verified null deref",
                            "evidence_spans": ["m.c:1-1"],
                            "counterevidence_spans": [],
                            "verdict": "supported",
                            "calibrated_class": "S2",
                            "missing_symbol": "",
                        }
                    ]
                })
            resp = json.dumps({
                "id": f"cmpl-{call_counter['n']}",
                "choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 40, "total_tokens": 140},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockLLMHandler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        res = run_stage2_adjudication(
            items,
            {"synth": tmp_path},
            out_dir=tmp_path / "s2_out",
            upstream=f"http://127.0.0.1:{srv.server_port}/v1",
            api_key="placeholder",
            model="deepseek-v4.1-flash",
            k_votes=1,
            aggregation_policy="k1_first",
            stage2_schema_mode="v5_reasoning_first",
            stage2_clean_retry=True,
            stage2_comment_gate_and_calibration=True,
        )
    finally:
        srv.shutdown()
        srv.server_close()

    assert len(recorded_requests) == 2
    retry_messages = recorded_requests[1]["messages"]
    assert all(m["role"] != "assistant" for m in retry_messages)
    assert all("TRUNCATED_BROKEN_OUTPUT" not in m["content"] for m in retry_messages)
    assert res["batch_logs"][0]["physical_attempts"] == 2
    assert res["items"][0]["completed_k"] == 1
    assert res["items"][0]["decision"] == "confirmed"


# ---------------------------------------------------------------------------
# U7: Equal-Budget Proxy Reservation, Corrupt Ledger Guard & v42 Worktree Isolation
# ---------------------------------------------------------------------------


def test_u7_arm_hashes_and_semantic_treatment_orthogonality() -> None:
    rep = bench_v50.verify_arm_treatment_orthogonality()
    assert len(set(rep["arm_config_sha256_table"].values())) == 8
    assert rep["uniform_envelope"]["max_requests"] == 64
    assert set(rep["rq3a_pillar_b_diff"].keys()) == {
        "enable_dual_window_slicing",
        "enable_reachability_census",
        "enable_symbol_rescue",
        "gapverify_extra_lines",
        "slicing_mode",
    }
    assert set(rep["rq3b_pillar_c_diff"].keys()) == {
        "msprt_min_refute_votes",
        "msprt_single_pass_prior",
        "stage2_clean_retry",
        "stage2_comment_gate_and_calibration",
        "stage2_schema_mode",
    }
    # Verify exact McNemar helper
    mc = bench_v50.exact_mcnemar_test(6, 0)
    assert mc["p_value_two_sided"] == pytest.approx(0.03125, abs=1e-5)


def test_u7_metering_proxy_inflight_reservation_missing_usage_and_402_separation(tmp_path: Path) -> None:
    # 1. Corrupt existing ledger file MUST raise RuntimeError instead of resetting to 0.0!
    bad_ledger_path = tmp_path / "corrupt_ledger.json"
    bad_ledger_path.write_text("{corrupt_json!!!", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Corrupt existing GlobalRmbLedger"):
        bench_v50.GlobalRmbLedger(bad_ledger_path)

    # Start local mock upstream server supporting slow requests, missing usage, and upstream HTTP 402
    mode_box = {"mode": "normal"}

    class MockUpstream(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(ln)
            m = mode_box["mode"]
            if m == "slow_concurrent":
                time.sleep(0.18)
                payload = {
                    "choices": [{"message": {"role": "assistant", "content": "{}"}}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50},
                }
                code = 200
            elif m == "missing_usage_200":
                payload = {"choices": [{"message": {"role": "assistant", "content": "{}"}}]}
                code = 200
            elif m == "upstream_402":
                payload = {"error": {"message": "insufficient_balance_upstream"}}
                code = 402
            else:
                payload = {
                    "choices": [{"message": {"role": "assistant", "content": "{}"}}],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                }
                code = 200
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    up_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockUpstream)
    threading.Thread(target=up_srv.serve_forever, daemon=True).start()
    up_url = f"http://127.0.0.1:{up_srv.server_port}/v1"

    def _post_json(url: str, max_tok: int = 1000) -> int:
        req = urllib.request.Request(
            f"{url}/chat/completions",
            data=json.dumps({"model": "qwen3.8-max", "messages": [{"role": "user", "content": "hi"}], "max_tokens": max_tok}).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                _ = r.read()
                return int(r.status)
        except urllib.error.HTTPError as e:
            _ = e.read()
            return int(e.code)

    try:
        ledger = bench_v50.GlobalRmbLedger(tmp_path / "ledger.json", global_cap_rmb=100.0, phase_name="test")

        # 2. Oversized Request #1 MUST be refused pre-admission (`forwarded_requests == 0`, NO Request #1 exemption!)
        with bench_v50.BailianRmbMeteringProxy(
            api_key="test-secret-not-logged",
            model="qwen3.8-max",
            cell_id="c_req1",
            log_dir=tmp_path / "p_req1",
            global_ledger=ledger,
            cell_cap_rmb=0.01,  # 6000 out tokens on qwen3.8-max reserves > 0.21 RMB > 0.01 cap
            max_requests=64,
            openai_upstream=up_url,
            anthropic_upstream=up_url,
        ) as p1:
            code1 = _post_json(p1.openai_base_url, max_tok=6000)
        s1 = p1.summary()
        assert code1 == 402
        assert s1["forwarded_requests"] == 0
        assert s1["refusal_codes"] == ["capped_rmb"]

        # 3. Concurrent workers cannot overshoot `cell_cap_rmb` due to atomic in-flight reservation!
        # For qwen3.8-max with max_tokens=2000, worst_case_rmb is ~0.074 RMB; cap=0.16 RMB admits at most 2 concurrent requests!
        mode_box["mode"] = "slow_concurrent"
        with bench_v50.BailianRmbMeteringProxy(
            api_key="test-secret-not-logged",
            model="qwen3.8-max",
            cell_id="c_conc",
            log_dir=tmp_path / "p_conc",
            global_ledger=ledger,
            cell_cap_rmb=0.16,
            max_requests=64,
            openai_upstream=up_url,
            anthropic_upstream=up_url,
        ) as p2:
            with ThreadPoolExecutor(max_workers=5) as pool:
                codes = list(pool.map(lambda _: _post_json(p2.openai_base_url, max_tok=2000), range(5)))
        s2 = p2.summary()
        assert codes.count(200) == 2
        assert codes.count(402) == 3
        assert s2["forwarded_requests"] == 2
        assert s2["active_handlers_at_summary"] == 0
        assert s2["inflight_reserved_rmb_at_summary"] == 0.0
        assert s2["cell_rmb"] <= 0.16

        # 4. Missing usage on HTTP 200 retains 100% of `worst_case_rmb`!
        mode_box["mode"] = "missing_usage_200"
        with bench_v50.BailianRmbMeteringProxy(
            api_key="test-secret-not-logged",
            model="qwen3.8-max",
            cell_id="c_nou",
            log_dir=tmp_path / "p_nou",
            global_ledger=ledger,
            cell_cap_rmb=1.0,
            max_requests=64,
            openai_upstream=up_url,
            anthropic_upstream=up_url,
        ) as p3:
            code3 = _post_json(p3.openai_base_url, max_tok=1000)
        s3 = p3.summary()
        assert code3 == 200
        assert s3["unresolved_usage_retained_count"] == 1
        assert s3["out_tokens"] == 1000
        assert s3["cell_rmb"] >= 0.036

        # 5. Upstream HTTP 402 maps deterministically to `provider_billing_error` (never `capped_rmb`!)
        mode_box["mode"] = "upstream_402"
        with bench_v50.BailianRmbMeteringProxy(
            api_key="test-secret-not-logged",
            model="qwen3.8-max",
            cell_id="c_402",
            log_dir=tmp_path / "p_402",
            global_ledger=ledger,
            cell_cap_rmb=1.0,
            max_requests=64,
            openai_upstream=up_url,
            anthropic_upstream=up_url,
        ) as p4:
            code4 = _post_json(p4.openai_base_url, max_tok=500)
        s4 = p4.summary()
        assert code4 == 402
        assert s4["provider_billing_402_count"] == 1
        assert bench_v50.classify_cli_cell_status(rc=1, timed_out=False, parsed_ok=False, proxy_summary=s4) == "provider_billing_error"
    finally:
        up_srv.shutdown()
        up_srv.server_close()


def test_u7_v42_readonly_worktree_subprocess_module_provenance() -> None:
    wt = bench_v50.ensure_readonly_v42_worktree()
    wt_src = (wt / "src").resolve()
    env = {"PYTHONPATH": str(wt_src), "PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin"}
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import json, oskernel_agent; "
                "from oskernel_agent.audit.pipeline import AuditPipelineConfig; "
                "print(json.dumps({'file': oskernel_agent.__file__, 'sha': AuditPipelineConfig.v4_default().config_sha256()}))"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    info = json.loads(proc.stdout.strip())
    assert Path(info["file"]).resolve().is_relative_to(wt_src)
    assert info["sha"] == "a82f2b4eeb784e555b5142271a427bfa87ff96453503e136556f47e2f709b9e7"


def test_u7_stage2_corroboration_priority_ordering_preserves_full_pool() -> None:
    pool = [
        {"candidate_id": "cand-001", "source_kind": "llm_stage1", "harvester_confidence": "uncertain", "stage1_distinct_views_count": 1, "stage1_pass_hits": 1},
        {"candidate_id": "cand-002", "source_kind": "llm_stage1", "harvester_confidence": "confident", "stage1_distinct_views_count": 1, "stage1_pass_hits": 1},
        {"candidate_id": "cand-003", "source_kind": "llm_stage1", "harvester_confidence": "confident", "stage1_distinct_views_count": 3, "stage1_pass_hits": 1},
        {"candidate_id": "cand-004", "source_kind": "hybrid_plugin_and_llm", "harvester_confidence": "confident", "stage1_distinct_views_count": 2, "stage1_pass_hits": 1},
        {"candidate_id": "cand-005", "source_kind": "llm_stage1", "harvester_confidence": "uncertain", "stage1_distinct_views_count": 2, "stage1_pass_hits": 1},
    ]
    ordered = sort_candidates_by_corroboration_priority(pool)
    assert len(ordered) == len(pool)
    assert [c["candidate_id"] for c in ordered] == ["cand-004", "cand-003", "cand-002", "cand-005", "cand-001"]
    assert [c["candidate_id"] for c in sorted(pool, key=bench_v50._stage2_corroboration_priority_key)] == [
        "cand-004", "cand-003", "cand-002", "cand-005", "cand-001"
    ]


# ---------------------------------------------------------------------------
# Codex 6.3 Phase-1 Code-Freeze Audit Regression & Zero-Cost Rehearsal Tests
# (G2-01..G2-04, G3-01..G3-06, G4-01)
# ---------------------------------------------------------------------------


def test_codex_g2_01_nested_pp_guards_forward_decl_and_rust_lib_start(tmp_path: Path) -> None:
    # 1. C library with `#if 0` and `#ifdef TEST` separated from `main` by 6 intervening comment lines
    #    plus a C forward prototype `static int private_helper(int v);` that MUST NOT become an entry root!
    c_repo = tmp_path / "c_lib"
    (c_repo / "include").mkdir(parents=True)
    (c_repo / "src").mkdir(parents=True)
    (c_repo / "include" / "api.h").write_text("int public_lib_op(int x);\n", encoding="utf-8")
    (c_repo / "src" / "api.c").write_text(
        '#include "../include/api.h"\n'
        "static int private_helper(int v);\n"
        "static int private_helper(int v) { return v + 1; }\n"
        "int public_lib_op(int x) { return x > 0 ? x : -1; }\n"
        "#if 0\n"
        "/* comment 1 */\n/* comment 2 */\n/* comment 3 */\n"
        "/* comment 4 */\n/* comment 5 */\n/* comment 6 */\n"
        "int main(void) { return public_lib_op(1); }\n"
        "#endif\n"
        "#ifdef TEST\n"
        "/* c1 */\n/* c2 */\n/* c3 */\n/* c4 */\n/* c5 */\n/* c6 */\n"
        "int main(void) { return 0; }\n"
        "#endif\n",
        encoding="utf-8",
    )
    c_idx = FrozenRepoIndex(c_repo)
    assert c_idx.has_monolithic_entry_roots is False
    # Forward prototype MUST NOT create a top-level caller or entry root for `private_helper`!
    assert len(c_idx.callers.get("private_helper", [])) == 0
    assert not any(n[1] == "private_helper" for n in c_idx.entry_root_fns)

    c_sh = build_coverage_shards(c_repo, scope_files=["src/api.c"])
    sb_pub = build_obligation_gap_slice(
        c_repo,
        {
            "candidate_id": "g2-01-pub",
            "taxonomy_class": "S1",
            "location": "src/api.c:4-4",
            "title": "public_lib_op boundary check",
            "description": "public library API check",
        },
        scope_graph=c_sh["graph"],
        repo_index=c_idx,
    )
    assert sb_pub["enclosing_reachability_census"]["status"] == "exported_public_api_no_intree_caller"

    sb_priv = build_obligation_gap_slice(
        c_repo,
        {
            "candidate_id": "g2-01-priv",
            "taxonomy_class": "S1",
            "location": "src/api.c:3-3",
            "title": "private_helper check",
            "description": "unreferenced static helper",
        },
        scope_graph=c_sh["graph"],
        repo_index=c_idx,
    )
    assert sb_priv["enclosing_reachability_census"]["status"] == "no_observed_reference_in_indexed_sources"

    # 2. Pure Rust library crate (`src/lib.rs`) with ordinary `pub fn start()` and `pub fn exported_op()`
    rs_repo = tmp_path / "rs_lib"
    (rs_repo / "src").mkdir(parents=True)
    (rs_repo / "src" / "lib.rs").write_text(
        "pub fn start() -> i32 { 0 }\n"
        "pub fn exported_op(x: i32) -> i32 { x + 1 }\n",
        encoding="utf-8",
    )
    rs_idx = FrozenRepoIndex(rs_repo)
    assert rs_idx.has_monolithic_entry_roots is False
    rs_sh = build_coverage_shards(rs_repo, scope_files=["src/lib.rs"])
    sb_rs = build_obligation_gap_slice(
        rs_repo,
        {
            "candidate_id": "g2-01-rs",
            "taxonomy_class": "S1",
            "location": "src/lib.rs:2-2",
            "title": "exported_op overflow",
            "description": "Rust library public API",
        },
        scope_graph=rs_sh["graph"],
        repo_index=rs_idx,
    )
    assert sb_rs["enclosing_reachability_census"]["status"] == "exported_public_api_no_intree_caller"


def test_codex_g2_02_dual_window_66_and_67_line_callees_stay_disjoint(tmp_path: Path) -> None:
    for callee_lines in (66, 67):
        repo = tmp_path / f"repo_{callee_lines}"
        repo.mkdir()
        body_lines = [f"    acc += {i};" for i in range(1, callee_lines - 2)]
        (repo / "callee.c").write_text(
            "int target_callee(int acc) {\n" + "\n".join(body_lines) + "\n    return acc;\n}\n",
            encoding="utf-8",
        )
        (repo / "caller.c").write_text(
            "int target_callee(int acc);\n"
            "int entry_fn(int v) {\n"
            "    return target_callee(v);\n"
            "}\n",
            encoding="utf-8",
        )
        sh = build_coverage_shards(repo, scope_files=["caller.c", "callee.c"])
        sb = build_reserved_quota_slices(
            repo,
            sh["graph"],
            {
                "candidate_id": f"c-dw-{callee_lines}",
                "taxonomy_class": "S2",
                "location": "caller.c:2-4",
                "title": "entry_fn calls target_callee",
                "description": "verify target_callee behavior",
            },
            item_id=f"c-dw-{callee_lines}",
            enable_dual_window_slicing=True,
        )
        c_slices = sorted(
            [(s["start_line"], s["end_line"]) for s in sb["slices"] if s["path"] == "callee.c"]
        )
        expected_tail_lo = callee_lines - 26 + 1
        assert c_slices == [(1, 39), (expected_tail_lo, callee_lines)]
        assert sum(hi - lo + 1 for lo, hi in c_slices) == 65
        # Citation spanning omitted line(s) 40 (or 40..41) MUST be rejected by check_slice_span!
        sp_gap, err_gap = check_slice_span(repo, sb, "callee.c:39-42")
        assert sp_gap is None and err_gap is not None
        sp_hd, err_hd = check_slice_span(repo, sb, "callee.c:1-5")
        assert sp_hd is not None and err_hd is None
        sp_tl, err_tl = check_slice_span(repo, sb, f"callee.c:{expected_tail_lo}-{callee_lines}")
        assert sp_tl is not None and err_tl is None


def test_codex_g2_03_pointer_arith_macro_200_bound_3hop_cap_bare_abc_and_nested_rust_comments(tmp_path: Path) -> None:
    from oskernel_agent.analysis.repo_coverage import header_has_executable_logic
    from oskernel_agent.audit.adjudicator import _span_has_executable_code_line

    # 1. Pointer-arithmetic function-like macro recognized as executable header logic
    assert header_has_executable_logic("#define ADVANCE(p,n) ((p)+(n))\n", function_count=0) is True
    assert header_has_executable_logic("#define PLAIN_CONST (64 + 16)\n", function_count=0) is False

    # 2. Inclusive 200-line multiline macro bound (never 201 lines!)
    r_mac = tmp_path / "mac200"
    r_mac.mkdir()
    m_lines = ["#define HUGE_MACRO(x) ( \\"] + [f"    ((x) + {i}) + \\" for i in range(240)] + ["    0)"]
    (r_mac / "big.h").write_text("\n".join(m_lines) + "\n", encoding="utf-8")
    idx_m = FrozenRepoIndex(r_mac)
    mdef = idx_m.definitions["HUGE_MACRO"][0]
    assert (mdef["end_line"] - mdef["start_line"] + 1) == 200

    # 3. Direct linear call chain f0 -> f1 -> f2 -> f3 -> f4 stops at <= 3 edges (excludes f4!)
    r_hop = tmp_path / "hop3"
    (r_hop / "kern").mkdir(parents=True)
    (r_hop / "kern" / "f0.c").write_text("int fn_hop1(int x);\nint fn_root(int x) { return fn_hop1(x); }\n", encoding="utf-8")
    (r_hop / "kern" / "f1.c").write_text("int fn_hop2(int x);\nint fn_hop1(int x) { return fn_hop2(x); }\n", encoding="utf-8")
    (r_hop / "kern" / "f2.c").write_text("int fn_hop3(int x);\nint fn_hop2(int x) { return fn_hop3(x); }\n", encoding="utf-8")
    (r_hop / "kern" / "f3.c").write_text("int fn_hop4(int x);\nint fn_hop3(int x) { return fn_hop4(x); }\n", encoding="utf-8")
    (r_hop / "kern" / "f4.c").write_text("int fn_hop4(int x) { return x * 7; }\n", encoding="utf-8")
    idx_h = FrozenRepoIndex(r_hop)
    sh_h = build_coverage_shards(r_hop, scope_files=["kern/f0.c"])
    sb_h = build_obligation_gap_slice(
        r_hop,
        {
            "candidate_id": "c-hop3",
            "taxonomy_class": "S2",
            "location": "kern/f0.c:2-2",
            "title": "fn_root delegates through fn_hop1",
            "description": "fn_hop1 delegates into underlying wrapper chain",
        },
        scope_graph=sh_h["graph"],
        repo_index=idx_h,
    )
    sliced_h = {s["path"] for s in sb_h["slices"]}
    assert {"kern/f1.c", "kern/f2.c", "kern/f3.c"}.issubset(sliced_h)
    assert "kern/f4.c" not in sliced_h

    # 4. Bare 1-character Rust qualified path `a::b::c` resolves cleanly
    r_abc = tmp_path / "abc_rs"
    (r_abc / "a").mkdir(parents=True)
    (r_abc / "a" / "b.rs").write_text("pub fn c(x: usize) -> usize { x + 1 }\n", encoding="utf-8")
    (r_abc / "entry.rs").write_text(
        "pub fn register_cb() -> fn(usize) -> usize {\n"
        "    a::b::c\n"
        "}\n",
        encoding="utf-8",
    )
    idx_abc = FrozenRepoIndex(r_abc)
    assert any(d["file"] == "a/b.rs" for d in idx_abc.qual_definitions.get("a::b::c", []))
    assert any(r["file"] == "entry.rs" for r in idx_abc.address_taken_refs.get("c", []))
    sh_abc = build_coverage_shards(r_abc, scope_files=["entry.rs"])
    sb_abc = build_obligation_gap_slice(
        r_abc,
        {
            "candidate_id": "c-abc",
            "taxonomy_class": "S2",
            "location": "entry.rs:1-3",
            "title": "register_cb exposes a::b::c",
            "description": "inspect bare qualified path a::b::c",
        },
        scope_graph=sh_abc["graph"],
        repo_index=idx_abc,
    )
    assert any(s["path"] == "a/b.rs" for s in sb_abc["slices"])

    # 5. Nested Rust block comments `/* outer /* inner */ STILL COMMENT */` rejected by non-comment gate
    r_nc = tmp_path / "nested_rs"
    r_nc.mkdir()
    (r_nc / "nested.rs").write_text(
        "/* outer comment\n"
        "   /* inner comment */\n"
        "   still_inside_outer_comment();\n"
        "*/\n"
        "pub fn real_code() -> i32 { 1 }\n",
        encoding="utf-8",
    )
    assert _span_has_executable_code_line(r_nc, {"path": "nested.rs", "start_line": 3, "end_line": 3}) is False
    assert _span_has_executable_code_line(r_nc, {"path": "nested.rs", "start_line": 5, "end_line": 5}) is True


def test_codex_g2_04_readonly_vertical_and_lifecycle_codelivery_telemetry(tmp_path: Path) -> None:
    (tmp_path / "in_scope.c").write_text(
        "struct Res { int state_flag; int ref_count; };\n"
        "int ext_backend_op(int v);\n"
        "int entry_dispatch(int v) { return ext_backend_op(v); }\n"
        "int allocate_res(struct Res *r) { r->state_flag = 1; r->ref_count = 1; return 0; }\n",
        encoding="utf-8",
    )
    (tmp_path / "out_scope.c").write_text(
        "struct Res { int state_flag; int ref_count; };\n"
        "int ext_backend_op(int v) { return v + 2; }\n"
        "void delete_res(struct Res *r) { r->state_flag = 0; r->ref_count = 0; }\n",
        encoding="utf-8",
    )
    idx = FrozenRepoIndex(tmp_path)
    sh = build_coverage_shards(tmp_path, scope_files=["in_scope.c"], enable_header_sharding=True)
    cart = HostCartographer(idx, ["in_scope.c"], enable_1hop_readonly_context=True)

    # Lifecycle pair MUST record true external release endpoint (not duplicate primary endpoint!)
    ro_lps = [lp for lp in cart.lifecycle_pairs if lp.get("readonly_counterpart")]
    assert len(ro_lps) == 1
    assert ro_lps[0]["acquire"]["file"] == "in_scope.c"
    assert ro_lps[0]["release"]["file"] == "out_scope.c"

    # Base shards alone (no readonly_context_ranges) MUST get 0 co-delivery credit for external relations!
    base_cov = cart.evaluate_relation_codelivery(sh["shards"])
    assert base_cov["cross_file_lifecycle_codelivered"] == 0
    assert base_cov["vertical_chains_codelivered"] == 0

    # Multi-view units delivering readonly_context_ranges get accurate read-only co-delivery credit!
    mv = cart.build_multi_view_units(clean_base_shards=sh["shards"])
    mv_cov = mv["relation_codelivery"]
    assert mv_cov["vertical_readonly_external_codelivered"] == 1
    assert mv_cov["vertical_chains_codelivered"] == 1
    assert mv_cov["cross_file_lifecycle_readonly_codelivered"] == 1
    assert mv_cov["cross_file_lifecycle_codelivered"] == 1


def test_codex_g3_01_real_internal_worker_subprocess_and_v42_full_zero_cost_rehearsal(tmp_path: Path) -> None:
    """Zero-cost local-HTTP rehearsal executing actual `internal_worker` subprocess for BOTH `v42_full` and `v50_full`."""
    sb = tmp_path / "synth_sandbox"
    sb.mkdir()
    (sb / "mod.c").write_text(
        "int check_len(int n) {\n"
        "    if (n < 0) return -1;\n"
        "    return n;\n"
        "}\n",
        encoding="utf-8",
    )
    spec = {
        "sandbox_name": "synth_rehearsal",
        "track": "Track C",
        "track_code": "C",
        "language": "c",
        "source_kernel": "synth",
        "domain_note": "synthetic zero-cost rehearsal",
        "manifest": ["mod.c"],
    }

    class MockOpenAIHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            raw_len = int(self.headers.get("Content-Length") or 0)
            req_body = self.rfile.read(raw_len).decode("utf-8", errors="replace")
            # Return empty candidate array for Stage-1 so execution completes cleanly in 1-2 requests!
            content = json.dumps({"candidates": []})
            if '"reviews"' in req_body or "reviews" in req_body:
                content = json.dumps({"reviews": []})
            resp = json.dumps({
                "id": "mock-rehearsal",
                "object": "chat.completion",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 12, "total_tokens": 132},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockOpenAIHandler)
    t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
    t_srv.start()
    mock_up = f"http://127.0.0.1:{srv.server_port}"

    try:
        ledger = bench_v50.GlobalRmbLedger(tmp_path / "ledger.json", global_cap_rmb=10.0, phase_name="rehearsal")
        wt_src = (bench_v50.ensure_readonly_v42_worktree() / "src").resolve()
        v5_src = (bench_v50.AGENT_DIR / "src").resolve()

        r42 = bench_v50.run_arm_internal_pipeline(
            snapshot_id="SYNTH_1",
            spec=spec,
            model="deepseek-v4.1-flash",
            arm="v42_full",
            sandbox=sb,
            cell_dir=tmp_path / "cell_v42",
            api_key="dummy-key",
            global_ledger=ledger,
            cell_cap_rmb=5.0,
            max_requests=64,
            timeout_s=120,
            openai_upstream=mock_up,
            anthropic_upstream=mock_up,
        )
        assert r42["returncode"] == 0, f"v42_full worker failed: {(tmp_path / 'cell_v42' / 'worker_stderr.txt').read_text() if (tmp_path / 'cell_v42' / 'worker_stderr.txt').exists() else r42}"
        assert r42["status"] == "completed"
        assert Path(r42["resolved_oskernel_agent_file"]).resolve().is_relative_to(wt_src)

        r50 = bench_v50.run_arm_internal_pipeline(
            snapshot_id="SYNTH_1",
            spec=spec,
            model="deepseek-v4.1-flash",
            arm="v50_full",
            sandbox=sb,
            cell_dir=tmp_path / "cell_v50",
            api_key="dummy-key",
            global_ledger=ledger,
            cell_cap_rmb=5.0,
            max_requests=64,
            timeout_s=120,
            openai_upstream=mock_up,
            anthropic_upstream=mock_up,
        )
        assert r50["returncode"] == 0
        assert r50["status"] == "completed"
        assert Path(r50["resolved_oskernel_agent_file"]).resolve().is_relative_to(v5_src)
    finally:
        srv.shutdown()
        srv.server_close()


def test_codex_g3_02_g3_03_strict_usage_settlement_402_incomplete_sse_and_undrained_handler(tmp_path: Path) -> None:
    mode_box = {"mode": "partial_openai"}
    release_slow = threading.Event()

    class ProbeUpstream(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            raw_len = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(raw_len)
            m = mode_box["mode"]
            if m == "partial_openai":
                body = json.dumps({"choices": [], "usage": {"prompt_tokens": 100}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif m == "malformed_usage":
                body = json.dumps({"choices": [], "usage": {"prompt_tokens": "bad", "completion_tokens": None}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif m == "http_402_no_usage":
                body = json.dumps({"error": {"message": "insufficient_balance"}}).encode("utf-8")
                self.send_response(402)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif m == "incomplete_anthropic_sse":
                sse = (
                    "event: message_start\n"
                    'data: {"type":"message_start","message":{"usage":{"input_tokens":50,"output_tokens":0}}}\n\n'
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(sse)))
                self.end_headers()
                self.wfile.write(sse)
            elif m == "slow_hang":
                release_slow.wait(timeout=3.0)
                body = json.dumps({"choices": [], "usage": {"prompt_tokens": 50, "completion_tokens": 10}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), ProbeUpstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    up_url = f"http://127.0.0.1:{srv.server_port}"

    def _post(url: str, body: dict[str, Any]) -> int:
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                _ = r.read()
                return int(r.status)
        except urllib.error.HTTPError as exc:
            _ = exc.read()
            return int(exc.code)

    try:
        ledger = bench_v50.GlobalRmbLedger(tmp_path / "g3_ledger.json", global_cap_rmb=10.0, phase_name="g3_test")
        for mname, path_suffix, extra_body, expected_code in (
            ("partial_openai", "/v1/chat/completions", {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000}, 200),
            ("malformed_usage", "/v1/chat/completions", {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000}, 200),
            ("http_402_no_usage", "/v1/chat/completions", {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000}, 402),
            ("incomplete_anthropic_sse", "/v1/messages", {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000, "stream": True}, 200),
        ):
            mode_box["mode"] = mname
            with bench_v50.BailianRmbMeteringProxy(
                api_key="dummy-secret",
                model="qwen3.8-max",
                cell_id=f"cell_{mname}",
                log_dir=tmp_path / f"log_{mname}",
                global_ledger=ledger,
                cell_cap_rmb=5.0,
                max_requests=64,
                openai_upstream=up_url,
                anthropic_upstream=up_url,
            ) as prx:
                code = _post(prx.base_url + path_suffix, extra_body)
            sm = prx.summary()
            assert code == expected_code
            assert sm["unresolved_usage_retained_count"] == 1, f"{mname} failed conservative retention: {sm}"
            assert sm["inflight_reserved_rmb_at_summary"] == 0.0
            assert sm["cell_rmb"] >= 0.036, f"{mname} released output liability: {sm}"
            if mname == "http_402_no_usage":
                assert sm["provider_billing_402_count"] == 1

        # G3-03: Undrained handler exceeding drain_timeout_s is force-settled cleanly without stranding inflight_reserved_rmb!
        mode_box["mode"] = "slow_hang"
        prx_slow = bench_v50.BailianRmbMeteringProxy(
            api_key="dummy-secret",
            model="qwen3.8-max",
            cell_id="cell_slow",
            log_dir=tmp_path / "log_slow",
            global_ledger=ledger,
            cell_cap_rmb=5.0,
            max_requests=64,
            openai_upstream=up_url,
            anthropic_upstream=up_url,
        )
        prx_slow.__enter__()
        client_t = threading.Thread(
            target=lambda: _post(
                prx_slow.openai_base_url + "/chat/completions",
                {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000},
            ),
            daemon=True,
        )
        client_t.start()
        time.sleep(0.15)
        prx_slow.close_and_drain(drain_timeout_s=0.15)
        sm_slow = prx_slow.summary()
        assert sm_slow["force_settled_undrained_count"] == 1
        assert sm_slow["inflight_reserved_rmb_at_summary"] == 0.0
        assert ledger.inflight_reserved_rmb == 0.0
        assert sm_slow["cell_rmb"] >= 0.036
        release_slow.set()
        client_t.join(timeout=3.0)
        # After late handler wakes up, liability must NOT double-charge!
        sm_after = prx_slow.summary()
        assert sm_after["cell_rmb"] == sm_slow["cell_rmb"]
    finally:
        release_slow.set()
        srv.shutdown()
        srv.server_close()


def _mk_canonical_22_holdout_docs() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[str]]:
    snaps: dict[str, dict[str, Any]] = {}
    pub_snaps: dict[str, dict[str, Any]] = {}
    tb_pairs: dict[str, dict[str, str]] = {}
    core10_ids: list[str] = []
    for sid, lang, role in (
        ("C3_c_alpha", "c", "clean_control"),
        ("C3_c_beta", "c", "seeded"),
        ("C4_rust_alpha", "rust", "seeded"),
        ("C4_rust_beta", "rust", "clean_control"),
    ):
        fname = f"{sid}.c" if lang == "c" else f"{sid}.rs"
        snaps[sid] = {
            "sandbox_name": sid.lower(), "track": "Track C", "track_code": "C",
            "language": lang, "source_kernel": "synth", "domain_note": "d",
            "manifest": [fname], "pair_role": role, "in_phase4_core10": True,
        }
        pub_snaps[sid] = {"manifest_sha256": {fname: "a" * 64}}
        core10_ids.append(sid)
    for idx_b in range(5, 11):
        pid = f"B{idx_b}_pair"
        pre_sid, post_sid = f"B{idx_b}_alpha", f"B{idx_b}_beta"
        tb_pairs[pid] = {"pair_id": pid, "prefix_snapshot_id": pre_sid, "postfix_snapshot_id": post_sid}
        in_core = idx_b in (5, 6)
        for sid, role in ((pre_sid, "pre_fix"), (post_sid, "post_fix")):
            snaps[sid] = {
                "sandbox_name": sid.lower(), "track": "Track B", "track_code": "B",
                "language": "c", "source_kernel": "synth", "domain_note": "d",
                "manifest": [f"{sid}.c"], "pair_role": role, "pair_id": pid, "in_phase4_core10": in_core,
            }
            pub_snaps[sid] = {"manifest_sha256": {f"{sid}.c": "b" * 64}}
            if in_core:
                core10_ids.append(sid)
    for idx_a, lang in ((7, "rust"), (8, "rust"), (9, "rust"), (10, "c"), (11, "c"), (12, "c")):
        sid = f"A{idx_a}_{lang}"
        fname = f"{sid}.c" if lang == "c" else f"{sid}.rs"
        in_core = idx_a in (7, 10)
        snaps[sid] = {
            "sandbox_name": sid.lower(), "track": "Track A", "track_code": "A",
            "language": lang, "source_kernel": "synth", "domain_note": "d",
            "manifest": [fname], "pair_role": "open_ended", "in_phase4_core10": in_core,
        }
        pub_snaps[sid] = {"manifest_sha256": {fname: "c" * 64}}
        if in_core:
            core10_ids.append(sid)
    return {"snapshots": snaps, "phase4_core10_snapshot_ids": core10_ids}, {"snapshots": pub_snaps}, {"pairs": tb_pairs}, core10_ids


def test_codex_g3_04_g3_05_g3_06_temporal_seal_override_hash_and_itt_denominator(tmp_path: Path) -> None:
    # 1. G3-04: Reject empty freeze doc, missing specs_sha256, and post-seal spec tamper!
    out_root = tmp_path / "p9"
    sealed = out_root / "sealed_manifests"
    sealed.mkdir(parents=True)
    freeze_p = out_root / "v50_code_freeze_seal.json"
    specs_p = sealed / "fresh_holdout_v5_specs.json"
    pub_p = sealed / "public_snapshots_manifest.json"
    master_p = sealed / "fresh_holdout_v5_master_seal.json"

    # Empty freeze doc must be rejected even if master seal embeds its SHA-256!
    freeze_p.write_text("{}\n", encoding="utf-8")
    specs_doc, pub_doc, _tb_doc, _c10 = _mk_canonical_22_holdout_docs()
    specs_p.write_text(json.dumps(specs_doc), encoding="utf-8")
    pub_p.write_text(json.dumps(pub_doc), encoding="utf-8")
    master_p.write_text(
        json.dumps({
            "v50_code_freeze_seal_sha256": bench_v50._sha256_file(freeze_p),
            "sealed_at_epoch_s": 1_800_000_100.0,
            "manifest_files_sha256": {
                "fresh_holdout_v5_specs.json": bench_v50._sha256_file(specs_p),
                "public_snapshots_manifest.json": bench_v50._sha256_file(pub_p),
            },
        }),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="frozen_v50_commit_sha"):
        bench_v50.load_tier_registry(out_root, "fresh_holdout_v5", verify_git_head=False)

    # Valid freeze doc -> missing specs_sha256 must fail!
    freeze_p.write_text(
        json.dumps({"frozen_v50_commit_sha": "1" * 40, "sealed_at_epoch_s": 1_800_000_000.0}),
        encoding="utf-8",
    )
    master_p.write_text(
        json.dumps({
            "v50_code_freeze_seal_sha256": bench_v50._sha256_file(freeze_p),
            "sealed_at_epoch_s": 1_800_000_100.0,
            "manifest_files_sha256": {"public_snapshots_manifest.json": bench_v50._sha256_file(pub_p)},
        }),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="fresh_holdout_v5_specs.json"):
        bench_v50.load_tier_registry(out_root, "fresh_holdout_v5", verify_git_head=False)

    # Complete valid seals succeed when verify_git_head=False, and fail on post-seal spec tamper!
    master_p.write_text(
        json.dumps({
            "v50_code_freeze_seal_sha256": bench_v50._sha256_file(freeze_p),
            "sealed_at_epoch_s": 1_800_000_100.0,
            "manifest_files_sha256": {
                "fresh_holdout_v5_specs.json": bench_v50._sha256_file(specs_p),
                "public_snapshots_manifest.json": bench_v50._sha256_file(pub_p),
            },
        }),
        encoding="utf-8",
    )
    reg = bench_v50.load_tier_registry(out_root, "fresh_holdout_v5", verify_git_head=False)
    assert len(reg["specs"]) == 22
    # Post-seal tamper detected immediately:
    specs_p.write_text(json.dumps({"snapshots": {"C3_c_alpha": specs_doc["snapshots"]["C3_c_alpha"]}}), encoding="utf-8")
    with pytest.raises(RuntimeError, match="SHA-256 drift"):
        bench_v50.load_tier_registry(out_root, "fresh_holdout_v5", verify_git_head=False)
    specs_p.write_text(json.dumps(specs_doc), encoding="utf-8")

    # 2. G3-05: Runtime budget override MUST produce a distinct arm_config_sha256 and be marked non-canonical!
    canon = bench_v50.get_arm_config("v50_full")
    overridden = bench_v50.get_arm_config("v50_full", max_requests=32)
    assert canon["is_canonical_envelope"] is True
    assert overridden["is_canonical_envelope"] is False
    assert overridden["arm_config_sha256"] != canon["arm_config_sha256"]
    assert bench_v50.is_confirmatory_phase("phase3_confirmatory") is True
    assert bench_v50.is_confirmatory_phase("phase4_core10_qwen38_max") is True
    assert bench_v50.is_confirmatory_phase("dev_calibration") is False

    # 3. G3-06: Prespecified ITT denominator preserves unstarted cells and restricts clean_zero_fp to clean controls!
    cells_dir = out_root / "cells"
    # Only write C3_c_beta completed with 0 findings (NOT a clean control!) and leave all other 21 snapshots unstarted!
    c_seed = cells_dir / "C3_c_beta__deepseek-v4.1-flash__v50_full"
    c_seed.mkdir(parents=True)
    (c_seed / "cell_result.json").write_text(
        json.dumps({
            "cell_id": "C3_c_beta__deepseek-v4.1-flash__v50_full",
            "snapshot_id": "C3_c_beta",
            "model": "deepseek-v4.1-flash",
            "arm": "v50_full",
            "status": "completed",
            "execution_wall_time_s": 10.0,
            "findings": [],
            "proxy": {"cell_rmb": 0.1, "forwarded_requests": 10},
        }),
        encoding="utf-8",
    )
    bench_v50.build_blind_packet_v50(out_root, tier="fresh_holdout_v5", phase_tag="phase3_confirmatory", verify_git_head=False)
    verdicts_p = out_root / "blind_audit" / "phase3_confirmatory" / "verdicts.json"
    verdicts_p.write_text(json.dumps({"verdicts": []}), encoding="utf-8")
    scored = bench_v50.seal_and_unblind_verdicts_v50(
        out_root,
        tier="fresh_holdout_v5",
        phase_tag="phase3_confirmatory",
        verdicts_path=verdicts_p,
        scheduled_models=["deepseek-v4.1-flash"],
        verify_git_head=False,
    )
    agg = scored["arm_model_aggregates"]["v50_full__deepseek-v4.1-flash"]
    assert scored["prespecified_schedule_cells"] == 148
    assert agg["scheduled_cells_total"] == 22
    assert agg["scheduled_cells_observed"] == 1
    assert agg["unstarted_or_missing_cells"] == 21
    assert agg["eligible_clean_control_cells"] == 8
    # C3_c_beta has 0 FP and completed, but is NOT a clean control -> clean_zero_fp_completed_cells MUST be 0!
    assert agg["clean_zero_fp_completed_cells"] == 0
    assert agg["all_completed_zero_fp_cells"] == 1
    assert scored["per_cell"]["C3_c_alpha__deepseek-v4.1-flash__v50_full"]["status"] == "not_started"


def test_codex_g4_01_pillar_c_ablation_disables_class_reclassification_and_isolates_same_line_candidates() -> None:
    # Two distinct candidates sharing the exact same (file, start_line) with different calibrated classes!
    v_s3 = [_mk_grounded_vote(1, "supported", cal_cls="S3"), _mk_grounded_vote(2, "supported", cal_cls="S3")]
    v_s2 = [_mk_grounded_vote(1, "supported", cal_cls="S2"), _mk_grounded_vote(2, "supported", cal_cls="S2")]

    # 1. Under v50_full (`enable_class_calibration=True`), S1 calibrates to S3/S2 cleanly
    m_on = aggregate_msprt_votes(v_s3, expected_k=3, min_refute_votes=2, single_pass_prior=0.50, enable_class_calibration=True)
    assert m_on["calibrated_class"] == "S3"
    assert m_on["raw_calibrated_class"] == "S3"

    # 2. Under RQ3-B ablation (`enable_class_calibration=False`), effective calibrated_class is disabled while raw is preserved
    m_off = aggregate_msprt_votes(v_s3, expected_k=3, min_refute_votes=1, single_pass_prior=0.45, enable_class_calibration=False)
    assert m_off["calibrated_class"] == ""
    assert m_off["raw_calibrated_class"] == "S3"

    # 3. `build_delivery_report` and `_summarize_stage2_outcomes_v5` preserve original taxonomy in ablation
    #    and isolate two distinct candidates at the exact same `(file, start_line)` by `item_id`!
    cand_a = {"candidate_id": "cand-a", "taxonomy_class": "S1", "subtype": "S1-B", "location": "mod.c:10-14", "title": "bug A", "description": "desc A"}
    cand_b = {"candidate_id": "cand-b", "taxonomy_class": "S1", "subtype": "S1-C", "location": "mod.c:10-14", "title": "bug B", "description": "desc B"}
    s2_full = {
        "stage2_comment_gate_and_calibration": True,
        "items": [
            {"item_id": "cand-a", "candidate": cand_a, "decision": "confirmed", "effective_verdict": "supported", "votes": v_s3, "scheduled_k": 3, "completed_k": 2, "effective_k": 2, "execution_incomplete": False, "unanimous": True, "reason": "r1", "vote_counts": {"supported": 2, "contradicted": 0, "insufficient": 0}, "calibrated_class": "S3", "raw_calibrated_class": "S3", "verified_spans": v_s3[0]["verified_spans"], "verified_counterevidence_spans": []},
            {"item_id": "cand-b", "candidate": cand_b, "decision": "confirmed", "effective_verdict": "supported", "votes": v_s2, "scheduled_k": 3, "completed_k": 2, "effective_k": 2, "execution_incomplete": False, "unanimous": True, "reason": "r2", "vote_counts": {"supported": 2, "contradicted": 0, "insufficient": 0}, "calibrated_class": "S2", "raw_calibrated_class": "S2", "verified_spans": v_s2[0]["verified_spans"], "verified_counterevidence_spans": []},
        ],
    }
    rep_full = build_delivery_report(
        kernel_name="k",
        family_id="k",
        track="Track C",
        guides_sha={},
        exposure_audit={},
        plugin_counts={},
        merged_candidates=[cand_a, cand_b],
        stage2_result=s2_full,
        policy="majority",
    )
    assert len(rep_full["confirmed_s1"]) == 0
    assert len(rep_full["confirmed_s2s3"]) == 2
    by_id_rep_full = {r["item_id"]: r for r in (rep_full["confirmed_s1"] + rep_full["confirmed_s2s3"])}
    assert by_id_rep_full["cand-a"]["taxonomy_class"] == "S3"
    assert by_id_rep_full["cand-b"]["taxonomy_class"] == "S2"

    sum_full = bench_v50._summarize_stage2_outcomes_v5(
        s2=s2_full, eligible_candidates=2, s1_aborted=False, manifest=["mod.c"], enable_class_calibration=True
    )
    by_id_sum_full = {f["item_id"]: f for f in sum_full["findings"]}
    assert by_id_sum_full["cand-a"]["v4_taxonomy"] == "S3"
    assert by_id_sum_full["cand-b"]["v4_taxonomy"] == "S2"

    s2_ablation = {**s2_full, "stage2_comment_gate_and_calibration": False}
    rep_abl = build_delivery_report(
        kernel_name="k",
        family_id="k",
        track="Track C",
        guides_sha={},
        exposure_audit={},
        plugin_counts={},
        merged_candidates=[cand_a, cand_b],
        stage2_result=s2_ablation,
        policy="majority",
    )
    assert len(rep_abl["confirmed_s1"]) == 2
    assert len(rep_abl["confirmed_s2s3"]) == 0
    by_id_rep_abl = {r["item_id"]: r for r in (rep_abl["confirmed_s1"] + rep_abl["confirmed_s2s3"])}
    assert by_id_rep_abl["cand-a"]["taxonomy_class"] == "S1"
    assert by_id_rep_abl["cand-a"]["calibrated_class"] == ""
    assert by_id_rep_abl["cand-a"]["raw_calibrated_class"] == "S3"

    sum_abl = bench_v50._summarize_stage2_outcomes_v5(
        s2=s2_ablation, eligible_candidates=2, s1_aborted=False, manifest=["mod.c"], enable_class_calibration=False
    )
    by_id_sum_abl = {f["item_id"]: f for f in sum_abl["findings"]}
    assert by_id_sum_abl["cand-a"]["v4_taxonomy"] == "S1"
    assert by_id_sum_abl["cand-a"]["calibrated_class"] == ""
    assert by_id_sum_abl["cand-b"]["v4_taxonomy"] == "S1"
    assert by_id_sum_abl["cand-b"]["calibrated_class"] == ""


# ---------------------------------------------------------------------------
# Codex 6.3 Round-2 Code-Freeze Regression Tests (G2-01, G3-02..G3-06)
# ---------------------------------------------------------------------------


def test_codex_round2_g2_01_c_branch_selection_and_rust_cfg_test_block_comments_and_ext_mod(tmp_path: Path) -> None:
    # 1. C library with structurally eligible boot filename `src/init.c`:
    #    both `#if 0 -> #elif 1 -> #else main` AND `#ifndef TEST -> #else main` MUST be disabled!
    c_repo = tmp_path / "c_boot_lib"
    (c_repo / "include").mkdir(parents=True)
    (c_repo / "src").mkdir(parents=True)
    (c_repo / "include" / "api.h").write_text("int public_lib_op(int x);\n", encoding="utf-8")
    (c_repo / "src" / "init.c").write_text(
        '#include "../include/api.h"\n'
        "int public_lib_op(int x) { return x + 1; }\n"
        "#if 0\n"
        "int dead_branch_a(void) { return 0; }\n"
        "#elif 1\n"
        "static int active_init_helper(void) { return 1; }\n"
        "#else\n"
        "int main(void) { return public_lib_op(0); }\n"
        "#endif\n"
        "#ifndef TEST\n"
        "static int prod_mode_only(void) { return active_init_helper(); }\n"
        "#else\n"
        "int main(void) { return prod_mode_only(); }\n"
        "#endif\n",
        encoding="utf-8",
    )
    c_idx = FrozenRepoIndex(c_repo)
    assert c_idx.has_monolithic_entry_roots is False
    c_sh = build_coverage_shards(c_repo, scope_files=["src/init.c"])
    sb_c = build_obligation_gap_slice(
        c_repo,
        {
            "candidate_id": "r2-g2-01-c",
            "taxonomy_class": "S1",
            "location": "src/init.c:2-2",
            "title": "public_lib_op overflow",
            "description": "library public API check",
        },
        scope_graph=c_sh["graph"],
        repo_index=c_idx,
    )
    assert sb_c["enclosing_reachability_census"]["status"] == "exported_public_api_no_intree_caller"

    # 2. Rust crate with structurally eligible boot filename `src/boot.rs`:
    #    - `#[cfg(test)]` followed by two block-comment lines before `fn main()` -> disabled!
    #    - `#[cfg(not(test))] pub fn active_api()` -> stays active!
    #    - `#[cfg(test)] mod tests;` with `pub fn kernel_main()` in `src/tests.rs` -> whole `src/tests.rs` disabled!
    rs_repo = tmp_path / "rs_boot_lib"
    (rs_repo / "src").mkdir(parents=True)
    (rs_repo / "src" / "lib.rs").write_text(
        "pub mod boot;\n",
        encoding="utf-8",
    )
    (rs_repo / "src" / "boot.rs").write_text(
        "#[cfg(not(test))]\n"
        "pub fn active_api(x: i32) -> i32 { x + 2 }\n"
        "#[cfg(test)]\n"
        "/* block comment line 1\n"
        "   /* nested inner */ block comment line 2 */\n"
        "fn main() {\n"
        "    let _ = active_api(1);\n"
        "}\n"
        "#[cfg(test)]\n"
        "mod tests;\n",
        encoding="utf-8",
    )
    (rs_repo / "src" / "tests.rs").write_text(
        "pub fn kernel_main() {\n"
        "    let _ = 42;\n"
        "}\n",
        encoding="utf-8",
    )
    rs_idx = FrozenRepoIndex(rs_repo)
    assert rs_idx.has_monolithic_entry_roots is False
    assert "src/tests.rs" in rs_idx.disabled_rust_module_files
    rs_sh = build_coverage_shards(rs_repo, scope_files=["src/boot.rs"])
    sb_rs = build_obligation_gap_slice(
        rs_repo,
        {
            "candidate_id": "r2-g2-01-rs",
            "taxonomy_class": "S1",
            "location": "src/boot.rs:2-2",
            "title": "active_api overflow",
            "description": "active public library API",
        },
        scope_graph=rs_sh["graph"],
        repo_index=rs_idx,
    )
    assert sb_rs["enclosing_reachability_census"]["status"] == "exported_public_api_no_intree_caller"

    # 3. Standalone Rust crate WITHOUT `lib.rs` (only `boot.rs` + `#[cfg(test)] mod tests;` -> `tests.rs` with `kernel_main`):
    rs_nolib = tmp_path / "rs_standalone_boot"
    rs_nolib.mkdir()
    (rs_nolib / "boot.rs").write_text(
        "pub fn helper_op(v: u32) -> u32 { v }\n"
        "#[cfg(test)]\n"
        "/* comment 1 */\n"
        "/* comment 2 */\n"
        "fn main() {}\n"
        "#[cfg(test)]\n"
        "mod tests;\n",
        encoding="utf-8",
    )
    (rs_nolib / "tests.rs").write_text("pub fn kernel_main() {}\n", encoding="utf-8")
    rs_nolib_idx = FrozenRepoIndex(rs_nolib)
    assert rs_nolib_idx.has_monolithic_entry_roots is False
    assert "tests.rs" in rs_nolib_idx.disabled_rust_module_files


def test_codex_round2_g3_02_g3_03_all_error_statuses_incomplete_stop_header_bool_cache_and_post_drain_admission(
    tmp_path: Path,
) -> None:
    import socket

    mode_box: dict[str, Any] = {"mode": "status", "code": 400}

    class Round2Upstream(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            raw_len = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(raw_len)
            m = mode_box["mode"]
            if m == "status":
                code = int(mode_box["code"])
                body = json.dumps({"error": {"message": f"upstream_err_{code}"}}).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif m == "dangling_stop_sse":
                sse = (
                    "event: message_start\n"
                    'data: {"type":"message_start","message":{"usage":{"input_tokens":50,"output_tokens":0}}}\n\n'
                    "event: message_delta\n"
                    'data: {"type":"message_delta","usage":{"output_tokens":12}}\n\n'
                    "event: message_stop\n"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(sse)))
                self.end_headers()
                self.wfile.write(sse)
            elif m == "bool_cache_anthropic":
                body = json.dumps({
                    "type": "message",
                    "usage": {
                        "input_tokens": 50,
                        "output_tokens": 12,
                        "cache_read_input_tokens": False,
                        "cache_creation_input_tokens": True,
                    },
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif m == "bool_cache_openai":
                body = json.dumps({
                    "choices": [],
                    "usage": {
                        "prompt_tokens": 50,
                        "completion_tokens": 12,
                        "prompt_tokens_details": {"cached_tokens": False},
                    },
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = json.dumps({"choices": [], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Round2Upstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    up_url = f"http://127.0.0.1:{srv.server_port}"

    def _post(url: str, body: dict[str, Any]) -> int:
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                _ = r.read()
                return int(r.status)
        except urllib.error.HTTPError as exc:
            _ = exc.read()
            return int(exc.code)

    try:
        # 1. Direct parser unit checks for G3-02
        dangling_sse = (
            b"event: message_start\n"
            b'data: {"type":"message_start","message":{"usage":{"input_tokens":50,"output_tokens":0}}}\n\n'
            b"event: message_delta\n"
            b'data: {"type":"message_delta","usage":{"output_tokens":12}}\n\n'
            b"event: message_stop\n"
        )
        assert bench_v50._parse_anthropic_usage_strict_v5(dangling_sse, is_sse=True) is None
        complete_sse = dangling_sse + b'data: {"type":"message_stop"}\n\n'
        assert bench_v50._parse_anthropic_usage_strict_v5(complete_sse, is_sse=True) == {
            "uncached_in": 50,
            "cached_in": 0,
            "out": 12,
        }
        assert bench_v50._parse_anthropic_usage_strict_v5(
            json.dumps({"type": "message", "usage": {"input_tokens": 50, "output_tokens": 10, "cache_read_input_tokens": False}}).encode(),
            is_sse=False,
        ) is None
        assert bench_v50._parse_openai_usage_strict_v5(
            json.dumps({"choices": [], "usage": {"prompt_tokens": 50, "completion_tokens": 10, "prompt_tokens_details": {"cached_tokens": False}}}).encode(),
            is_sse=False,
        ) is None

        ledger = bench_v50.GlobalRmbLedger(tmp_path / "r2_ledger.json", global_cap_rmb=20.0, phase_name="r2_test")
        # 2. EVERY upstream error status without usage (400/401/402/403/404/422/429/500) MUST retain 100% of worst_case_rmb!
        mode_box["mode"] = "status"
        for err_code in (400, 401, 402, 403, 404, 422, 429, 500):
            mode_box["code"] = err_code
            with bench_v50.BailianRmbMeteringProxy(
                api_key="dummy-key",
                model="qwen3.8-max",
                cell_id=f"c_err_{err_code}",
                log_dir=tmp_path / f"log_err_{err_code}",
                global_ledger=ledger,
                cell_cap_rmb=5.0,
                max_requests=64,
                openai_upstream=up_url,
                anthropic_upstream=up_url,
            ) as prx:
                got_code = _post(prx.openai_base_url + "/chat/completions", {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000})
            sm = prx.summary()
            assert got_code == err_code
            assert sm["unresolved_usage_retained_count"] == 1, f"HTTP {err_code} exempted unexpectedly: {sm}"
            assert sm["cell_rmb"] >= 0.036, f"HTTP {err_code} released reservation: {sm}"
            assert sm["inflight_reserved_rmb_at_summary"] == 0.0

        # 3. Incomplete `event: message_stop` SSE & malformed boolean cache tokens retain 100% worst_case_rmb!
        for mname, suffix, req_body in (
            ("dangling_stop_sse", "/v1/messages", {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000, "stream": True}),
            ("bool_cache_anthropic", "/v1/messages", {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000}),
            ("bool_cache_openai", "/v1/chat/completions", {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000}),
        ):
            mode_box["mode"] = mname
            with bench_v50.BailianRmbMeteringProxy(
                api_key="dummy-key",
                model="qwen3.8-max",
                cell_id=f"c_{mname}",
                log_dir=tmp_path / f"log_{mname}",
                global_ledger=ledger,
                cell_cap_rmb=5.0,
                max_requests=64,
                openai_upstream=up_url,
                anthropic_upstream=up_url,
            ) as prx:
                _ = _post(prx.base_url + suffix, req_body)
            sm = prx.summary()
            assert sm["unresolved_usage_retained_count"] == 1, f"{mname} failed conservative retention: {sm}"
            assert sm["cell_rmb"] >= 0.036

        # 4. G3-03: Pre-admission handler paused reading request body across `close_and_drain()` MUST be rejected (HTTP 503)
        #    with ZERO post-drain mutation to forwarded_requests, cell_rmb, or global_ledger!
        mode_box["mode"] = "ok"
        prx_race = bench_v50.BailianRmbMeteringProxy(
            api_key="dummy-key",
            model="qwen3.8-max",
            cell_id="c_pre_admit_race",
            log_dir=tmp_path / "log_pre_admit",
            global_ledger=ledger,
            cell_cap_rmb=5.0,
            max_requests=64,
            openai_upstream=up_url,
            anthropic_upstream=up_url,
        )
        prx_race.__enter__()
        port = prx_race._server.server_port  # type: ignore[union-attr]
        payload_bytes = json.dumps({"messages": [{"role": "user", "content": "delayed"}], "max_tokens": 1000}).encode("utf-8")
        raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        hdrs = (
            f"POST /v1/chat/completions HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(payload_bytes)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        # Send headers + first byte only, pausing handler inside `self.rfile.read(raw_len)` BEFORE admission!
        raw_sock.sendall(hdrs + payload_bytes[:1])
        # Wait until handler enters `do_POST` (`_active_handlers == 1`)
        t_wait = time.monotonic() + 2.0
        while time.monotonic() < t_wait:
            with prx_race._lock:
                if prx_race._active_handlers >= 1:
                    break
            time.sleep(0.02)
        assert prx_race._active_handlers == 1

        global_before_drain = ledger.total_rmb()
        prx_race.close_and_drain(drain_timeout_s=0.1)
        sm_drain = prx_race.summary()
        assert sm_drain["forwarded_requests"] == 0
        assert sm_drain["cell_rmb"] == 0.0

        # Now release the paused handler by sending the rest of the body AFTER `close_and_drain()` returned!
        raw_sock.sendall(payload_bytes[1:])
        raw_resp = b""
        while True:
            chunk = raw_sock.recv(4096)
            if not chunk:
                break
            raw_resp += chunk
        raw_sock.close()
        assert b"503" in raw_resp.splitlines()[0], f"Expected 503 proxy_closed, got: {raw_resp[:200]!r}"

        # Wait briefly for handler `finally:` to decrement `_active_handlers` to 0
        t_done = time.monotonic() + 2.0
        while time.monotonic() < t_done:
            with prx_race._lock:
                if prx_race._active_handlers == 0:
                    break
            time.sleep(0.02)
        sm_after = prx_race.summary()
        assert sm_after["active_handlers_at_summary"] == 0
        assert sm_after["forwarded_requests"] == 0
        assert sm_after["refused_requests"] == 0
        assert sm_after["cell_rmb"] == 0.0
        assert ledger.total_rmb() == global_before_drain
    finally:
        srv.shutdown()
        srv.server_close()


def test_codex_round2_g3_04_g3_05_g3_06_nan_provenance_resume_retry_and_authoritative_itt(tmp_path: Path) -> None:
    # 1. G3-04: Reject "NaN" / NaN / Inf timestamps AND empty snapshot manifests!
    out_root = tmp_path / "p9_r2"
    sealed = out_root / "sealed_manifests"
    sealed.mkdir(parents=True)
    freeze_p = out_root / "v50_code_freeze_seal.json"
    specs_p = sealed / "fresh_holdout_v5_specs.json"
    pub_p = sealed / "public_snapshots_manifest.json"
    master_p = sealed / "fresh_holdout_v5_master_seal.json"

    valid_specs, valid_pub, _valid_tb, _valid_c10 = _mk_canonical_22_holdout_docs()

    def _write_seals(freeze_obj: dict[str, Any], master_ts: Any, specs_obj: dict[str, Any], pub_obj: dict[str, Any]) -> None:
        freeze_p.write_text(json.dumps(freeze_obj), encoding="utf-8")
        specs_p.write_text(json.dumps(specs_obj), encoding="utf-8")
        pub_p.write_text(json.dumps(pub_obj), encoding="utf-8")
        master_p.write_text(
            json.dumps({
                "v50_code_freeze_seal_sha256": bench_v50._sha256_file(freeze_p),
                "sealed_at_epoch_s": master_ts,
                "manifest_files_sha256": {
                    "fresh_holdout_v5_specs.json": bench_v50._sha256_file(specs_p),
                    "public_snapshots_manifest.json": bench_v50._sha256_file(pub_p),
                },
            }),
            encoding="utf-8",
        )

    for bad_ts in ("NaN", float("nan"), float("inf")):
        _write_seals({"frozen_v50_commit_sha": "1" * 40, "sealed_at_epoch_s": bad_ts}, 1_800_000_100.0, valid_specs, valid_pub)
        with pytest.raises(RuntimeError, match="timestamp"):
            bench_v50.load_tier_registry(out_root, "fresh_holdout_v5", verify_git_head=False)
        _write_seals({"frozen_v50_commit_sha": "1" * 40, "sealed_at_epoch_s": 1_800_000_000.0}, bad_ts, valid_specs, valid_pub)
        with pytest.raises(RuntimeError, match="timestamp"):
            bench_v50.load_tier_registry(out_root, "fresh_holdout_v5", verify_git_head=False)

    empty_specs = {
        "snapshots": {
            "S_EMPTY": {"sandbox_name": "s_empty", "track": "Track A", "track_code": "A", "language": "c", "source_kernel": "synth", "domain_note": "d", "manifest": []}
        }
    }
    empty_pub = {"snapshots": {"S_EMPTY": {"manifest_sha256": {}}}}
    _write_seals({"frozen_v50_commit_sha": "1" * 40, "sealed_at_epoch_s": 1_800_000_000.0}, 1_800_000_100.0, empty_specs, empty_pub)
    with pytest.raises(RuntimeError, match="empty"):
        bench_v50.load_tier_registry(out_root, "fresh_holdout_v5", verify_git_head=False)

    # Restore valid seals for G3-06 test below
    _write_seals({"frozen_v50_commit_sha": "1" * 40, "sealed_at_epoch_s": 1_800_000_000.0}, 1_800_000_100.0, valid_specs, valid_pub)

    # 2. G3-05: Reject non-finite caps (`nan`/`inf`), validate ALL resume fields, and cleanly retry in same `cell_dir`!
    for bad_cap in (float("nan"), float("inf"), -1.0, 0.0):
        with pytest.raises(ValueError, match="cell_cap_rmb"):
            bench_v50.get_arm_config("v50_full", cell_cap_rmb=bad_cap, model="deepseek-v4.1-flash")
        with pytest.raises(ValueError, match="global_cap_rmb"):
            bench_v50.GlobalRmbLedger(tmp_path / "bad_ledger.json", global_cap_rmb=bad_cap)

    arm_meta = bench_v50.get_arm_config("v50_full", model="deepseek-v4.1-flash")
    good_prev: dict[str, Any] = {
        "cell_id": "S_CLEAN__deepseek-v4.1-flash__v50_full",
        "snapshot_id": "S_CLEAN",
        "model": "deepseek-v4.1-flash",
        "arm": "v50_full",
        "status": "completed",
        "arm_config_sha256": arm_meta["arm_config_sha256"],
        "is_canonical_envelope": True,
        "manifest_sha256": {"a.c": "a" * 64},
        "effective_envelope": {
            "max_requests": 64,
            "timeout_s": 540,
            "cell_cap_rmb": 5.0,
            "max_output_tokens_cap": 6144,
            "disable_thinking": True,
        },
        "proxy": {
            "model": "deepseek-v4.1-flash",
            "max_requests_cap": 64,
            "cell_cap_rmb": 5.0,
            "max_output_tokens_cap": 6144,
            "disable_thinking": True,
            "forwarded_requests": 10,
            "refused_requests": 0,
            "cell_rmb": 0.12,
            "inflight_reserved_rmb_at_summary": 0.0,
        },
    }
    kw_res = dict(
        expected_cell_id="S_CLEAN__deepseek-v4.1-flash__v50_full",
        expected_snapshot_id="S_CLEAN",
        expected_model="deepseek-v4.1-flash",
        expected_arm="v50_full",
        expected_arm_meta=arm_meta,
        expected_max_requests=64,
        expected_timeout_s=540,
        expected_cell_cap_rmb=5.0,
        expected_manifest_sha={"a.c": "a" * 64},
        confirmatory=True,
    )
    bench_v50.validate_resumed_cell_record(good_prev, **kw_res)

    tampered_cases = [
        {k: v for k, v in good_prev.items() if k != "effective_envelope"},
        {**good_prev, "is_canonical_envelope": False},
        {**good_prev, "effective_envelope": {**good_prev["effective_envelope"], "max_output_tokens_cap": 12}},
        {**good_prev, "effective_envelope": {**good_prev["effective_envelope"], "disable_thinking": False}},
        {**good_prev, "effective_envelope": {**good_prev["effective_envelope"], "max_requests": 32}},
        {**good_prev, "proxy": {**good_prev["proxy"], "cell_cap_rmb": 1.0}},
    ]
    for bad_rec in tampered_cases:
        with pytest.raises(RuntimeError):
            bench_v50.validate_resumed_cell_record(bad_rec, **kw_res)

    # Retry rehearsal in the SAME `cell_dir` for BOTH `v42_full` and `v50_full` (NO `RequestBudget` `FileExistsError`!)
    sb = tmp_path / "retry_sb"
    sb.mkdir()
    (sb / "mod.c").write_text("int ok_fn(int v) { return v + 1; }\n", encoding="utf-8")
    spec_r = {
        "sandbox_name": "retry_synth",
        "track": "Track C",
        "track_code": "C",
        "language": "c",
        "source_kernel": "synth",
        "domain_note": "retry rehearsal",
        "manifest": ["mod.c"],
    }

    class RetryMockHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            raw_len = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(raw_len)
            resp = json.dumps({
                "id": "mock-retry",
                "object": "chat.completion",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": json.dumps({"candidates": []})}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 80, "completion_tokens": 10, "total_tokens": 90},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv_r = ThreadingHTTPServer(("127.0.0.1", 0), RetryMockHandler)
    threading.Thread(target=srv_r.serve_forever, daemon=True).start()
    mock_r_url = f"http://127.0.0.1:{srv_r.server_port}"
    try:
        r_ledger = bench_v50.GlobalRmbLedger(tmp_path / "retry_ledger.json", global_cap_rmb=10.0, phase_name="retry_test")
        for retry_arm in ("v42_full", "v50_full"):
            cdir_retry = tmp_path / f"same_cell_{retry_arm}"
            r1 = bench_v50.run_arm_internal_pipeline(
                snapshot_id="SYNTH_R",
                spec=spec_r,
                model="deepseek-v4.1-flash",
                arm=retry_arm,
                sandbox=sb,
                cell_dir=cdir_retry,
                api_key="dummy-key",
                global_ledger=r_ledger,
                cell_cap_rmb=5.0,
                max_requests=64,
                timeout_s=120,
                openai_upstream=mock_r_url,
                anthropic_upstream=mock_r_url,
            )
            assert r1["returncode"] == 0 and r1["status"] == "completed" and r1["prior_attempts_archived"] == 0
            assert (cdir_retry / "stage1" / "budget.jsonl").exists()
            # Second execution in the EXACT same `cell_dir` MUST archive Attempt 1 and succeed with ZERO `FileExistsError`!
            r2 = bench_v50.run_arm_internal_pipeline(
                snapshot_id="SYNTH_R",
                spec=spec_r,
                model="deepseek-v4.1-flash",
                arm=retry_arm,
                sandbox=sb,
                cell_dir=cdir_retry,
                api_key="dummy-key",
                global_ledger=r_ledger,
                cell_cap_rmb=5.0,
                max_requests=64,
                timeout_s=120,
                openai_upstream=mock_r_url,
                anthropic_upstream=mock_r_url,
            )
            assert r2["returncode"] == 0 and r2["status"] == "completed" and r2["prior_attempts_archived"] == 1
            archived_dirs = list((cdir_retry / "prior_attempts").iterdir())
            assert len(archived_dirs) == 1
            assert (archived_dirs[0] / "stage1" / "budget.jsonl").exists()
    finally:
        srv_r.shutdown()
        srv_r.server_close()

    # 3. G3-06: Authoritative Dev-20 control roles match sealed historical Track B & Track C ground truth 100%!
    dev20_reg = bench_v50.load_tier_registry(out_root, "dev20")
    dev20_clean_ids = {sid for sid, sp in dev20_reg["specs"].items() if bench_v50._is_clean_control_snapshot(sid, sp)}
    assert dev20_clean_ids == {"C1_c_alpha", "C2_rust_beta", "B0_beta", "B1_alpha", "B2_beta", "B3_alpha", "B4_beta"}

    # 4. G3-06: Extra unscheduled observed cells (different model OR different snapshot) MUST NOT expand primary ITT denominator,
    #    and confirmatory phases reject partial `requested_snapshots` overrides that would shrink the ITT denominator!
    cells_dir = out_root / "cells"
    for cid_w, sid_w, mod_w in (
        ("C3_c_alpha__deepseek-v4.1-flash__v50_full", "C3_c_alpha", "deepseek-v4.1-flash"),
        ("C3_c_beta__deepseek-v4.1-flash__v50_full", "C3_c_beta", "deepseek-v4.1-flash"),
        ("C3_c_alpha__qwen3.8-max__v50_full", "C3_c_alpha", "qwen3.8-max"),
        ("S_UNSCHED__deepseek-v4.1-flash__v50_full", "S_UNSCHED", "deepseek-v4.1-flash"),
    ):
        cd = cells_dir / cid_w
        cd.mkdir(parents=True, exist_ok=True)
        (cd / "cell_result.json").write_text(
            json.dumps({
                "cell_id": cid_w,
                "snapshot_id": sid_w,
                "model": mod_w,
                "arm": "v50_full",
                "status": "completed",
                "execution_wall_time_s": 5.0,
                "findings": [],
                "proxy": {"cell_rmb": 0.05, "forwarded_requests": 5},
            }),
            encoding="utf-8",
        )
    bench_v50.build_blind_packet_v50(out_root, tier="fresh_holdout_v5", phase_tag="phase3_confirmatory", verify_git_head=False)
    vp = out_root / "blind_audit" / "phase3_confirmatory" / "verdicts.json"
    vp.write_text(json.dumps({"verdicts": []}), encoding="utf-8")

    # 4a. Confirmatory phase refuses partial `requested_snapshots` shrinking, while non-confirmatory subset scheduling works!
    with pytest.raises(ValueError, match="complete prespecified cohort"):
        bench_v50.seal_and_unblind_verdicts_v50(
            out_root,
            tier="fresh_holdout_v5",
            phase_tag="phase3_confirmatory",
            verdicts_path=vp,
            scheduled_models=None,
            requested_arms=["v50_full"],
            requested_snapshots=["C3_c_alpha"],
            verify_git_head=False,
        )
    bench_v50.build_blind_packet_v50(out_root, tier="fresh_holdout_v5", phase_tag="dev_exploratory_subset", verify_git_head=False)
    vp_exp = out_root / "blind_audit" / "dev_exploratory_subset" / "verdicts.json"
    vp_exp.write_text(json.dumps({"verdicts": []}), encoding="utf-8")
    sc1 = bench_v50.seal_and_unblind_verdicts_v50(
        out_root,
        tier="fresh_holdout_v5",
        phase_tag="dev_exploratory_subset",
        verdicts_path=vp_exp,
        scheduled_models=["deepseek-v4.1-flash"],
        requested_arms=["v50_full"],
        requested_snapshots=["C3_c_alpha"],
        verify_git_head=False,
    )
    assert sc1["prespecified_schedule_cells"] == 1
    assert set(sc1["arm_model_aggregates"].keys()) == {"v50_full__deepseek-v4.1-flash"}
    assert sc1["arm_model_aggregates"]["v50_full__deepseek-v4.1-flash"]["scheduled_cells_total"] == 1
    assert sc1["arm_model_aggregates"]["v50_full__deepseek-v4.1-flash"]["clean_zero_fp_completed_cells"] == 1
    assert sc1["unscheduled_observations_count"] == 3
    assert set(sc1["unscheduled_per_cell"].keys()) == {
        "C3_c_beta__deepseek-v4.1-flash__v50_full",
        "C3_c_alpha__qwen3.8-max__v50_full",
        "S_UNSCHED__deepseek-v4.1-flash__v50_full",
    }

    # 4b. Confirmatory phase refuses partial `requested_arms=["v50_full"]` WITHOUT leaving an adjudication_seal.json,
    #     while full prespecified 22-snapshot confirmatory schedule (148 cells) isolates BOTH
    #     unscheduled `qwen3.8-max` AND unscheduled `S_UNSCHED` without expanding primary ITT denominator!
    seal_p3 = out_root / "blind_audit" / "phase3_confirmatory" / "adjudication_seal.json"
    if seal_p3.exists():
        seal_p3.unlink()
    with pytest.raises(ValueError, match="registered arm matrix"):
        bench_v50.seal_and_unblind_verdicts_v50(
            out_root,
            tier="fresh_holdout_v5",
            phase_tag="phase3_confirmatory",
            verdicts_path=vp,
            scheduled_models=None,
            requested_arms=["v50_full"],
            verify_git_head=False,
        )
    assert not seal_p3.exists()

    sc2 = bench_v50.seal_and_unblind_verdicts_v50(
        out_root,
        tier="fresh_holdout_v5",
        phase_tag="phase3_confirmatory",
        verdicts_path=vp,
        scheduled_models=None,
        verify_git_head=False,
    )
    assert sc2["prespecified_schedule_cells"] == 148
    assert len(sc2["arm_model_aggregates"]) == 7
    assert sc2["arm_model_aggregates"]["v50_full__deepseek-v4.1-flash"]["scheduled_cells_total"] == 22
    assert sc2["unscheduled_observations_count"] == 2
    assert set(sc2["unscheduled_per_cell"].keys()) == {
        "C3_c_alpha__qwen3.8-max__v50_full",
        "S_UNSCHED__deepseek-v4.1-flash__v50_full",
    }


# ---------------------------------------------------------------------------
# Codex 6.3 Round-3 Code-Freeze Regression Tests (G2-01, G3-02, G3-06)
# ---------------------------------------------------------------------------


def test_codex_round3_g2_01_g3_02_g3_06_sameline_mod_c_int_eq_null_usage_multi_msg_and_phase4_core10(
    tmp_path: Path,
) -> None:
    # 1. G2-01A: Same-line `#[cfg(test)] mod tests;` (both WITHOUT `lib.rs` and WITH `lib.rs`),
    #    same-line `#[cfg(test)] #[path = "..."] mod tests;`, and `mod active; #[cfg(test)] mod tests;`!
    r_nolib = tmp_path / "rs_sameline_nolib"
    r_nolib.mkdir()
    (r_nolib / "boot.rs").write_text(
        "pub fn helper_op() {}\n"
        "#[cfg(test)] mod tests;\n",
        encoding="utf-8",
    )
    (r_nolib / "tests.rs").write_text("pub fn kernel_main() {}\n", encoding="utf-8")
    idx_nolib = FrozenRepoIndex(r_nolib)
    assert "tests.rs" in idx_nolib.disabled_rust_module_files
    assert idx_nolib.has_monolithic_entry_roots is False
    assert not any(n[1] == "kernel_main" for n in idx_nolib.entry_root_fns)

    r_withlib = tmp_path / "rs_sameline_withlib"
    (r_withlib / "src").mkdir(parents=True)
    (r_withlib / "src" / "lib.rs").write_text(
        "pub mod active_mod; #[cfg(test)] #[path = \"custom_harness.rs\"] mod tests;\n",
        encoding="utf-8",
    )
    (r_withlib / "src" / "active_mod.rs").write_text("pub fn api_op(v: u32) -> u32 { v + 1 }\n", encoding="utf-8")
    (r_withlib / "src" / "custom_harness.rs").write_text("pub fn kernel_main() {}\n", encoding="utf-8")
    idx_withlib = FrozenRepoIndex(r_withlib)
    assert "src/custom_harness.rs" in idx_withlib.disabled_rust_module_files
    assert "src/active_mod.rs" not in idx_withlib.disabled_rust_module_files
    assert idx_withlib.has_monolithic_entry_roots is False
    assert not any(n[1] == "kernel_main" for n in idx_withlib.entry_root_fns)

    # 2. G2-01B: C preprocessor preserves integer operands through `==`/`!=` (2==3 disabled, 2!=3 & 2==2 active!)
    for expr, expected_mono in (("2 == 3", False), ("2 != 3", True), ("2 == 2", True), ("1 + 1 == 3", False)):
        c_dir = tmp_path / f"c_cmp_{expr.replace(' ', '_').replace('!', 'n').replace('=', 'e').replace('+', 'p')}"
        (c_dir / "src").mkdir(parents=True)
        (c_dir / "src" / "init.c").write_text(
            "int lib_helper(int x) { return x; }\n"
            f"#if {expr}\n"
            "int main(void) { return lib_helper(0); }\n"
            "#endif\n",
            encoding="utf-8",
        )
        c_idx = FrozenRepoIndex(c_dir)
        assert c_idx.has_monolithic_entry_roots is expected_mono, f"#if {expr} gave {c_idx.has_monolithic_entry_roots}"

    # 3. G3-02: Explicit null optional fields, OpenAI total_tokens inconsistency, and post-stop second Anthropic message
    #    MUST all return None and retain 100% of worst_case_rmb!
    assert bench_v50._parse_openai_usage_strict_v5(
        json.dumps({"choices": [], "usage": {"prompt_tokens": 10, "completion_tokens": 5, "prompt_tokens_details": {"cached_tokens": None}}}).encode(),
        is_sse=False,
    ) is None
    assert bench_v50._parse_openai_usage_strict_v5(
        json.dumps({"choices": [], "usage": {"prompt_tokens": 10, "completion_tokens": 5, "prompt_tokens_details": None}}).encode(),
        is_sse=False,
    ) is None
    assert bench_v50._parse_openai_usage_strict_v5(
        json.dumps({"choices": [], "usage": {"prompt_tokens": 6, "completion_tokens": 2, "total_tokens": 800}}).encode(),
        is_sse=False,
    ) is None
    assert bench_v50._parse_openai_usage_strict_v5(
        json.dumps({"choices": [], "usage": {"prompt_tokens": 6, "completion_tokens": 2, "total_tokens": 8}}).encode(),
        is_sse=False,
    ) == {"uncached_in": 6, "cached_in": 0, "out": 2}

    assert bench_v50._parse_anthropic_usage_strict_v5(
        json.dumps({"type": "message", "usage": {"input_tokens": 10, "output_tokens": 5, "cache_creation_input_tokens": None}}).encode(),
        is_sse=False,
    ) is None
    assert bench_v50._parse_anthropic_usage_strict_v5(
        json.dumps({"type": "message", "usage": {"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": None}}).encode(),
        is_sse=False,
    ) is None

    # Completed Anthropic SSE followed by a second incomplete `message_start` MUST be rejected!
    double_msg_sse = (
        b"event: message_start\n"
        b'data: {"type":"message_start","message":{"usage":{"input_tokens":50,"output_tokens":0}}}\n\n'
        b"event: message_delta\n"
        b'data: {"type":"message_delta","usage":{"output_tokens":12}}\n\n'
        b"event: message_stop\n"
        b'data: {"type":"message_stop"}\n\n'
        b"event: message_start\n"
        b'data: {"type":"message_start","message":{"usage":{"input_tokens":30,"output_tokens":0}}}\n\n'
    )
    assert bench_v50._parse_anthropic_usage_strict_v5(double_msg_sse, is_sse=True) is None

    # Contradictory Anthropic `message_delta` input_tokens vs `message_start` MUST be rejected!
    contradictory_delta_sse = (
        b"event: message_start\n"
        b'data: {"type":"message_start","message":{"usage":{"input_tokens":50,"output_tokens":0}}}\n\n'
        b"event: message_delta\n"
        b'data: {"type":"message_delta","usage":{"input_tokens":5,"output_tokens":12}}\n\n'
        b"event: message_stop\n"
        b'data: {"type":"message_stop"}\n\n'
    )
    assert bench_v50._parse_anthropic_usage_strict_v5(contradictory_delta_sse, is_sse=True) is None

    # OpenAI SSE completed `[DONE]` followed by trailing incomplete chunk MUST be rejected!
    double_oai_sse = (
        b'data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":null}\n\n'
        b'data: {"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}\n\n'
        b"data: [DONE]\n\n"
        b'data: {"choices":[{"index":0,"delta":{"content":"more"},"finish_reason":null}]}\n\n'
    )
    assert bench_v50._parse_openai_usage_strict_v5(double_oai_sse, is_sse=True) is None

    # 4. G3-06: Phase 4 core10 schedule validation — balanced 10-snapshot selection gives 60/model (180 total),
    #    while omitted or unbalanced `in_phase4_core10` MUST raise ValueError (NEVER fall back to 132/model = 396)!
    def _mk_22_specs(*, mark_core10: bool, unbalance_core10: bool = False) -> dict[str, dict[str, Any]]:
        sp: dict[str, dict[str, Any]] = {}
        for sid, lang, role in (
            ("C3_c_alpha", "c", "clean_control"),
            ("C3_c_beta", "c", "seeded"),
            ("C4_rust_alpha", "rust", "seeded"),
            ("C4_rust_beta", "rust", "clean_control"),
        ):
            rec: dict[str, Any] = {
                "sandbox_name": sid.lower(), "track": "Track C", "track_code": "C",
                "language": lang, "source_kernel": "synth", "domain_note": "d",
                "manifest": [f"{sid}.c" if lang == "c" else f"{sid}.rs"], "pair_role": role,
            }
            if mark_core10:
                rec["in_phase4_core10"] = True
            sp[sid] = rec
        for idx_b in range(5, 11):
            pid = f"B{idx_b}_pair"
            for suf, role in (("alpha", "pre_fix"), ("beta", "post_fix")):
                sid = f"B{idx_b}_{suf}"
                rec = {
                    "sandbox_name": sid.lower(), "track": "Track B", "track_code": "B",
                    "language": "c", "source_kernel": "synth", "domain_note": "d",
                    "manifest": [f"{sid}.c"], "pair_role": role, "pair_id": pid,
                }
                if mark_core10:
                    rec["in_phase4_core10"] = (idx_b in (5, 6))
                sp[sid] = rec
        for idx_a, lang in ((7, "rust"), (8, "rust"), (9, "rust"), (10, "c"), (11, "c"), (12, "c")):
            sid = f"A{idx_a}_{lang}"
            rec = {
                "sandbox_name": sid.lower(), "track": "Track A", "track_code": "A",
                "language": lang, "source_kernel": "synth", "domain_note": "d",
                "manifest": [f"{sid}.c" if lang == "c" else f"{sid}.rs"], "pair_role": "open_ended",
            }
            if mark_core10:
                if unbalance_core10:
                    rec["in_phase4_core10"] = (idx_a in (7, 8))  # 2 Rust, 0 C -> unbalanced!
                else:
                    rec["in_phase4_core10"] = (idx_a in (7, 10))  # 1 Rust + 1 C -> balanced!
            sp[sid] = rec
        return sp

    bal_specs = _mk_22_specs(mark_core10=True)
    sched_p3 = bench_v50.build_prespecified_cell_schedule("phase3_confirmatory", bal_specs, ["deepseek-v4.1-flash"])
    assert len(sched_p3) == 148
    sched_p4_single = bench_v50.build_prespecified_cell_schedule("phase4_core10_qwen38_max", bal_specs, ["qwen3.8-max"])
    assert len(sched_p4_single) == 60
    sched_p4_all = bench_v50.build_prespecified_cell_schedule(
        "phase4_core10", bal_specs, bench_v50.prespecified_models_for_phase("phase4_core10")
    )
    assert len(sched_p4_all) == 180

    omitted_specs = _mk_22_specs(mark_core10=False)
    assert len(bench_v50.build_prespecified_cell_schedule("phase3_confirmatory", omitted_specs, ["deepseek-v4.1-flash"])) == 148
    with pytest.raises(ValueError, match="exactly 10"):
        bench_v50.default_snapshots_for_phase("phase4_core10", omitted_specs)
    with pytest.raises(ValueError, match="exactly 10"):
        bench_v50.build_prespecified_cell_schedule("phase4_core10", omitted_specs, ["qwen3.8-max"])

    unbal_specs = _mk_22_specs(mark_core10=True, unbalance_core10=True)
    with pytest.raises(ValueError, match="Track A"):
        bench_v50.default_snapshots_for_phase("phase4_core10", unbal_specs)


# ---------------------------------------------------------------------------
# Codex 6.3 Round-4 Code-Freeze Regression Tests (G2-01B, G3-02, G3-06)
# ---------------------------------------------------------------------------


def test_codex_round4_g2_01b_unsigned_64bit_div_g3_02_cache_choices_dangling_total_and_g3_06_pair_ids(
    tmp_path: Path,
) -> None:
    # 1. G2-01B: C99/C11 64-bit unsigned promotions & exact integer division toward zero (NO float precision loss!):
    #    - `#if -1 < 1U` -> unsigned comparison (0xFFFFFFFFFFFFFFFF < 1) -> False (disabled!)
    #    - `#if ~0U < 0` -> unsigned complement (0xFFFFFFFFFFFFFFFF < 0) -> False (disabled!)
    #    - `#if 9007199254740993LL / 1 == 9007199254740992LL` -> exact int div (2^53+1 != 2^53) -> False (disabled!)
    #    - `#if -7 / 2 == -3 && -7 % 2 == -1` -> C99 truncating division toward zero -> True (active!)
    for idx_case, (expr, expected_mono) in enumerate(
        (
            ("-1 < 1U", False),
            ("~0U < 0", False),
            ("9007199254740993LL / 1 == 9007199254740992LL", False),
            ("0U - 1 < 0", False),
            ("(1 ? -1 : 1U) < 0", False),
            ("~0 < 0", True),
            ("-7 / 2 == -3 && -7 % 2 == -1", True),
            ("18446744073709551615ULL / 2 == 9223372036854775807ULL", True),
        )
    ):
        c_dir = tmp_path / f"c_r4_case_{idx_case}"
        (c_dir / "include").mkdir(parents=True)
        (c_dir / "src").mkdir(parents=True)
        (c_dir / "include" / "api.h").write_text("int public_lib_op(int x);\n", encoding="utf-8")
        (c_dir / "src" / "init.c").write_text(
            '#include "../include/api.h"\n'
            "int public_lib_op(int x) { return x + 1; }\n"
            f"#if {expr}\n"
            "int main(void) { return public_lib_op(0); }\n"
            "#endif\n",
            encoding="utf-8",
        )
        c_idx = FrozenRepoIndex(c_dir)
        assert c_idx.has_monolithic_entry_roots is expected_mono, f"#if {expr} gave {c_idx.has_monolithic_entry_roots}"
        if not expected_mono:
            c_sh = build_coverage_shards(c_dir, scope_files=["src/init.c"])
            sb = build_obligation_gap_slice(
                c_dir,
                {
                    "candidate_id": f"r4-g2-01b-{idx_case}",
                    "taxonomy_class": "S1",
                    "location": "src/init.c:2-2",
                    "title": "public_lib_op check",
                    "description": "library exported API",
                },
                scope_graph=c_sh["graph"],
                repo_index=c_idx,
            )
            assert sb["enclosing_reachability_census"]["status"] == "exported_public_api_no_intree_caller"

    # 2. G3-02: Direct parser & full `BailianRmbMeteringProxy` checks for:
    #    (a) OpenAI `prompt_cache_hit_tokens: 800` > `prompt_tokens: 6` (without `prompt_tokens_details`)
    #    (b) OpenAI SSE with finished choice 0 + unfinished choice 1
    #    (c) OpenAI SSE ending with dangling `event: message\n`
    #    (d) Anthropic SSE `message_delta` with impossible `total_tokens: 800`
    bad_oai_cache_json = json.dumps({
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 6, "completion_tokens": 2, "total_tokens": 8, "prompt_cache_hit_tokens": 800},
    }).encode("utf-8")
    assert bench_v50._parse_openai_usage_strict_v5(bad_oai_cache_json, is_sse=False) is None

    # Valid DeepSeek-style `prompt_cache_hit_tokens <= prompt_tokens` without `prompt_tokens_details` still parses!
    good_oai_cache_json = json.dumps({
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 6, "completion_tokens": 2, "total_tokens": 8, "prompt_cache_hit_tokens": 4},
    }).encode("utf-8")
    assert bench_v50._parse_openai_usage_strict_v5(good_oai_cache_json, is_sse=False) == {
        "uncached_in": 2,
        "cached_in": 4,
        "out": 2,
    }

    bad_oai_unfinished_ch1_sse = (
        b'data: {"choices":[{"index":0,"delta":{"content":"a"},"finish_reason":"stop"},{"index":1,"delta":{"content":"b"},"finish_reason":null}],"usage":null}\n\n'
        b'data: {"choices":[],"usage":{"prompt_tokens":6,"completion_tokens":2,"total_tokens":8}}\n\n'
        b"data: [DONE]\n\n"
    )
    assert bench_v50._parse_openai_usage_strict_v5(bad_oai_unfinished_ch1_sse, is_sse=True) is None

    bad_oai_dangling_ev_sse = (
        b'data: {"choices":[{"index":0,"delta":{"content":"a"},"finish_reason":"stop"}],"usage":null}\n\n'
        b'data: {"choices":[],"usage":{"prompt_tokens":6,"completion_tokens":2,"total_tokens":8}}\n\n'
        b"event: message\n"
    )
    assert bench_v50._parse_openai_usage_strict_v5(bad_oai_dangling_ev_sse, is_sse=True) is None

    bad_anth_delta_tot_sse = (
        b"event: message_start\n"
        b'data: {"type":"message_start","message":{"usage":{"input_tokens":50,"output_tokens":0}}}\n\n'
        b"event: message_delta\n"
        b'data: {"type":"message_delta","usage":{"output_tokens":12,"total_tokens":800}}\n\n'
        b"event: message_stop\n"
        b'data: {"type":"message_stop"}\n\n'
    )
    assert bench_v50._parse_anthropic_usage_strict_v5(bad_anth_delta_tot_sse, is_sse=True) is None

    # End-to-end verification through `BailianRmbMeteringProxy`: all 4 retain 100% of `worst_case_rmb`!
    r4_mode: dict[str, str] = {"mode": "bad_oai_cache"}

    class Round4BillingUpstream(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            raw_len = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(raw_len)
            m = r4_mode["mode"]
            if m == "bad_oai_cache":
                ctype, payload = "application/json", bad_oai_cache_json
            elif m == "bad_oai_unfinished_ch1":
                ctype, payload = "text/event-stream", bad_oai_unfinished_ch1_sse
            elif m == "bad_oai_dangling_ev":
                ctype, payload = "text/event-stream", bad_oai_dangling_ev_sse
            else:
                ctype, payload = "text/event-stream", bad_anth_delta_tot_sse
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv_r4 = ThreadingHTTPServer(("127.0.0.1", 0), Round4BillingUpstream)
    threading.Thread(target=srv_r4.serve_forever, daemon=True).start()
    up_r4_url = f"http://127.0.0.1:{srv_r4.server_port}"
    try:
        ledger_r4 = bench_v50.GlobalRmbLedger(tmp_path / "r4_ledger.json", global_cap_rmb=20.0, phase_name="r4_test")
        for mname, suffix, body in (
            ("bad_oai_cache", "/v1/chat/completions", {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000}),
            ("bad_oai_unfinished_ch1", "/v1/chat/completions", {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000, "stream": True}),
            ("bad_oai_dangling_ev", "/v1/chat/completions", {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000, "stream": True}),
            ("bad_anth_delta_tot", "/v1/messages", {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000, "stream": True}),
        ):
            r4_mode["mode"] = mname
            with bench_v50.BailianRmbMeteringProxy(
                api_key="dummy-key",
                model="qwen3.8-max",
                cell_id=f"c_r4_{mname}",
                log_dir=tmp_path / f"log_r4_{mname}",
                global_ledger=ledger_r4,
                cell_cap_rmb=5.0,
                max_requests=64,
                openai_upstream=up_r4_url,
                anthropic_upstream=up_r4_url,
            ) as prx:
                req = urllib.request.Request(
                    prx.base_url + suffix,
                    data=json.dumps(body).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    _ = resp.read()
            sm = prx.summary()
            assert sm["unresolved_usage_retained_count"] == 1, f"{mname} failed conservative retention: {sm}"
            assert sm["cell_rmb"] >= 0.036, f"{mname} under-retained worst_case_rmb: {sm}"
            assert sm["inflight_reserved_rmb_at_summary"] == 0.0
    finally:
        srv_r4.shutdown()
        srv_r4.server_close()

    # 3. G3-06: Authoritative Track B `pair_id` propagation from sealed `track_b_v5_gt_manifest.json`,
    #    unconditional refusal of omitted/unmatched Track B pairs, AND refusal of balanced post-hoc substitutions (`B6/B7`, `A8/A10`)!
    def _build_22_registry(
        root_dir: Path,
        *,
        core_b_sids: set[str],
        core_a_sids: set[str],
        include_pair_id_in_specs: bool = False,
        write_tb_manifest: bool = True,
        sealed_core10_ids: list[str] | None = None,
    ) -> dict[str, dict[str, Any]]:
        sealed_d = root_dir / "sealed_manifests"
        sealed_d.mkdir(parents=True, exist_ok=True)
        snaps: dict[str, dict[str, Any]] = {}
        pub_snaps: dict[str, dict[str, Any]] = {}
        tb_pairs: dict[str, dict[str, str]] = {}

        for sid, lang, role in (
            ("C3_c_alpha", "c", "clean_control"),
            ("C3_c_beta", "c", "seeded"),
            ("C4_rust_alpha", "rust", "seeded"),
            ("C4_rust_beta", "rust", "clean_control"),
        ):
            fname = f"{sid}.c" if lang == "c" else f"{sid}.rs"
            snaps[sid] = {
                "sandbox_name": sid.lower(), "track": "Track C", "track_code": "C",
                "language": lang, "source_kernel": "synth", "domain_note": "d",
                "manifest": [fname], "pair_role": role, "in_phase4_core10": True,
            }
            pub_snaps[sid] = {"manifest_sha256": {fname: "a" * 64}}

        for idx_b in range(5, 11):
            pid = f"B{idx_b}_pair"
            pre_sid, post_sid = f"B{idx_b}_alpha", f"B{idx_b}_beta"
            tb_pairs[pid] = {"pair_id": pid, "prefix_snapshot_id": pre_sid, "postfix_snapshot_id": post_sid}
            for sid, role in ((pre_sid, "pre_fix"), (post_sid, "post_fix")):
                rec: dict[str, Any] = {
                    "sandbox_name": sid.lower(), "track": "Track B", "track_code": "B",
                    "language": "c", "source_kernel": "synth", "domain_note": "d",
                    "manifest": [f"{sid}.c"], "pair_role": role, "in_phase4_core10": sid in core_b_sids,
                }
                if include_pair_id_in_specs:
                    rec["pair_id"] = pid
                snaps[sid] = rec
                pub_snaps[sid] = {"manifest_sha256": {f"{sid}.c": "b" * 64}}

        for idx_a, lang in ((7, "rust"), (8, "rust"), (9, "rust"), (10, "c"), (11, "c"), (12, "c")):
            sid = f"A{idx_a}_{lang}"
            fname = f"{sid}.c" if lang == "c" else f"{sid}.rs"
            snaps[sid] = {
                "sandbox_name": sid.lower(), "track": "Track A", "track_code": "A",
                "language": lang, "source_kernel": "synth", "domain_note": "d",
                "manifest": [fname], "pair_role": "open_ended", "in_phase4_core10": sid in core_a_sids,
            }
            pub_snaps[sid] = {"manifest_sha256": {fname: "c" * 64}}

        freeze_p = root_dir / "v50_code_freeze_seal.json"
        specs_p = sealed_d / "fresh_holdout_v5_specs.json"
        pub_p = sealed_d / "public_snapshots_manifest.json"
        tb_p = sealed_d / "track_b_v5_gt_manifest.json"
        master_p = sealed_d / "fresh_holdout_v5_master_seal.json"

        freeze_p.write_text(json.dumps({"frozen_v50_commit_sha": "2" * 40, "sealed_at_epoch_s": 1_800_000_000.0}), encoding="utf-8")
        specs_p.write_text(json.dumps({"snapshots": snaps}), encoding="utf-8")
        pub_p.write_text(json.dumps({"snapshots": pub_snaps}), encoding="utf-8")
        mf_shas = {
            "fresh_holdout_v5_specs.json": bench_v50._sha256_file(specs_p),
            "public_snapshots_manifest.json": bench_v50._sha256_file(pub_p),
        }
        if write_tb_manifest:
            tb_p.write_text(json.dumps({"pairs": tb_pairs}), encoding="utf-8")
            mf_shas["track_b_v5_gt_manifest.json"] = bench_v50._sha256_file(tb_p)
        master_obj: dict[str, Any] = {
            "v50_code_freeze_seal_sha256": bench_v50._sha256_file(freeze_p),
            "sealed_at_epoch_s": 1_800_000_200.0,
            "manifest_files_sha256": mf_shas,
        }
        if sealed_core10_ids is not None:
            master_obj["phase4_core10_snapshot_ids"] = sealed_core10_ids
        master_p.write_text(json.dumps(master_obj), encoding="utf-8")
        return snaps

    # 3a. Valid prespecified cohort (`C3_c`, `C4_rust`, `B5/B6`, `A7_rust/A10_c`) with `pair_id` omitted in specs
    #     succeeds when `track_b_v5_gt_manifest.json` supplies authoritative `pair_id`s and propagates them!
    r_ok = tmp_path / "g3_06_ok"
    prespec_ids = [
        "C3_c_alpha", "C3_c_beta", "C4_rust_alpha", "C4_rust_beta",
        "B5_alpha", "B5_beta", "B6_alpha", "B6_beta",
        "A7_rust", "A10_c",
    ]
    _build_22_registry(
        r_ok,
        core_b_sids={"B5_alpha", "B5_beta", "B6_alpha", "B6_beta"},
        core_a_sids={"A7_rust", "A10_c"},
        include_pair_id_in_specs=False,
        write_tb_manifest=True,
        sealed_core10_ids=prespec_ids,
    )
    reg_ok = bench_v50.load_tier_registry(r_ok, "fresh_holdout_v5", verify_git_head=False)
    assert reg_ok["specs"]["B5_alpha"]["pair_id"] == "B5_pair"
    assert reg_ok["specs"]["B6_beta"]["pair_id"] == "B6_pair"
    assert set(bench_v50.default_snapshots_for_phase("phase4_core10", reg_ok["specs"])) == set(prespec_ids)

    # 3b. Unmatched Track B snapshots (`B5_alpha, B6_alpha, B7_beta, B8_beta`) MUST fail BOTH with `track_b_v5_gt_manifest.json`
    #     AND when `pair_id` is omitted everywhere without `track_b_v5_gt_manifest.json`!
    r_unmatched_tb = tmp_path / "g3_06_unmatched_tb"
    _build_22_registry(
        r_unmatched_tb,
        core_b_sids={"B5_alpha", "B6_alpha", "B7_beta", "B8_beta"},
        core_a_sids={"A7_rust", "A10_c"},
        include_pair_id_in_specs=False,
        write_tb_manifest=True,
    )
    with pytest.raises(RuntimeError, match="complete matched pairs"):
        bench_v50.load_tier_registry(r_unmatched_tb, "fresh_holdout_v5", verify_git_head=False)

    r_no_pid = tmp_path / "g3_06_missing_pid"
    snaps_no_pid = _build_22_registry(
        r_no_pid,
        core_b_sids={"B5_alpha", "B6_alpha", "B7_beta", "B8_beta"},
        core_a_sids={"A7_rust", "A10_c"},
        include_pair_id_in_specs=False,
        write_tb_manifest=False,
    )
    with pytest.raises(ValueError, match="missing authoritative `pair_id`"):
        bench_v50.validate_phase4_core10_selection(snaps_no_pid)
    with pytest.raises(RuntimeError, match="missing authoritative `pair_id`"):
        bench_v50.load_tier_registry(r_no_pid, "fresh_holdout_v5", verify_git_head=False)

    # 3c. Balanced post-hoc substitution (`B6/B7` instead of `B5/B6`, or `A8_rust` instead of `A7_rust`) MUST fail!
    r_sub_b = tmp_path / "g3_06_sub_b"
    _build_22_registry(
        r_sub_b,
        core_b_sids={"B6_alpha", "B6_beta", "B7_alpha", "B7_beta"},
        core_a_sids={"A7_rust", "A10_c"},
        include_pair_id_in_specs=True,
        write_tb_manifest=True,
    )
    with pytest.raises(RuntimeError, match="deviates from registered prespecified cohort"):
        bench_v50.load_tier_registry(r_sub_b, "fresh_holdout_v5", verify_git_head=False)

    r_sub_a = tmp_path / "g3_06_sub_a"
    _build_22_registry(
        r_sub_a,
        core_b_sids={"B5_alpha", "B5_beta", "B6_alpha", "B6_beta"},
        core_a_sids={"A8_rust", "A10_c"},
        include_pair_id_in_specs=True,
        write_tb_manifest=True,
    )
    with pytest.raises(RuntimeError, match="deviates from registered prespecified cohort"):
        bench_v50.load_tier_registry(r_sub_a, "fresh_holdout_v5", verify_git_head=False)


# ---------------------------------------------------------------------------
# Codex 6.3 Round-5 Code-Freeze Regression Tests (G2-01B, G3-02, G3-06)
# ---------------------------------------------------------------------------


def test_codex_round5_g2_01b_ternary_types_oversized_dec_g3_02_blocks_buckets_postfinish_and_g3_06_overrides(
    tmp_path: Path,
) -> None:
    # 1. G2-01B: Static C99/C11 signedness preservation across ternary unselected branches
    #    & rejection of oversized decimal literals lacking `U` suffix!
    tmac = frozenset({"TEST"})
    assert FrozenRepoIndex._eval_c_preproc_cond_3val("-1 < (1 ? 1 : (CFG + 1U))", tmac) is False
    assert FrozenRepoIndex._eval_c_preproc_cond_3val("-1 < (1 ? 1 : (1U / 0))", tmac) is False
    assert FrozenRepoIndex._eval_c_preproc_cond_3val("-1 < (0 ? (CFG + 1U) : 1)", tmac) is False
    assert FrozenRepoIndex._eval_c_preproc_cond_3val("-1 < (1 ? 1 : CFG)", tmac) is None
    assert FrozenRepoIndex._eval_c_preproc_cond_3val("-1 < (0 ? CFG : 1)", tmac) is None
    assert FrozenRepoIndex._eval_c_preproc_cond_3val("9223372036854775808LL", tmac) is None
    assert FrozenRepoIndex._eval_c_preproc_cond_3val("9223372036854775808", tmac) is None
    assert FrozenRepoIndex._eval_c_preproc_cond_3val("9223372036854775808ULL", tmac) is True
    assert FrozenRepoIndex._eval_c_preproc_cond_3val("0x8000000000000000LL > 0", tmac) is True
    assert FrozenRepoIndex._eval_c_preproc_cond_3val("01000000000000000000000LL > 0", tmac) is True
    assert FrozenRepoIndex._eval_c_preproc_cond_3val("-1 < (1 << 2U)", tmac) is True
    assert FrozenRepoIndex._eval_c_preproc_cond_3val("-1 < (1 ? 1 : (1 / 0))", tmac) is True

    # Downstream FrozenRepoIndex + U5 reachability proof for `-1 < (1 ? 1 : (CFG + 1U))` and `-1 < (1 ? 1 : (1U / 0))`
    for idx_g, guard_expr in enumerate(("-1 < (1 ? 1 : (CFG + 1U))", "-1 < (1 ? 1 : (1U / 0))")):
        c_dir = tmp_path / f"r5_g2_01b_dis_{idx_g}"
        (c_dir / "include").mkdir(parents=True)
        (c_dir / "src").mkdir(parents=True)
        (c_dir / "include" / "api.h").write_text("int public_lib_op(int x);\n", encoding="utf-8")
        (c_dir / "src" / "init.c").write_text(
            '#include "../include/api.h"\n'
            "int public_lib_op(int x) { return x + 1; }\n"
            f"#if {guard_expr}\n"
            "int main(void) { return public_lib_op(0); }\n"
            "#endif\n",
            encoding="utf-8",
        )
        c_idx = FrozenRepoIndex(c_dir)
        assert c_idx.has_monolithic_entry_roots is False
        c_sh = build_coverage_shards(c_dir, scope_files=["src/init.c"])
        sb = build_obligation_gap_slice(
            c_dir,
            {
                "candidate_id": f"r5-g2-01b-{idx_g}",
                "taxonomy_class": "S1",
                "location": "src/init.c:2-2",
                "title": "public_lib_op check",
                "description": "library exported API",
            },
            scope_graph=c_sh["graph"],
            repo_index=c_idx,
        )
        assert sb["enclosing_reachability_census"]["status"] == "exported_public_api_no_intree_caller"

    # Unknown `-1 < (1 ? 1 : CFG)` MUST NOT falsely mark `#else` branch disabled!
    c_unk = tmp_path / "r5_g2_01b_unk_else"
    (c_unk / "src").mkdir(parents=True)
    (c_unk / "src" / "init.c").write_text(
        "#if -1 < (1 ? 1 : CFG)\n"
        "int helper_a(void) { return 1; }\n"
        "#else\n"
        "int main(void) { return 0; }\n"
        "#endif\n",
        encoding="utf-8",
    )
    assert FrozenRepoIndex(c_unk).has_monolithic_entry_roots is True

    # 2. G3-02: All 6 Round-5 malformed streams retain 100% of conservative liability through proxy + global ledger!
    anth_unindexed_start = (
        b"event: message_start\n"
        b'data: {"type":"message_start","message":{"usage":{"input_tokens":50,"output_tokens":0}}}\n\n'
        b"event: content_block_start\n"
        b'data: {"type":"content_block_start","content_block":{"type":"text","text":""}}\n\n'
        b"event: message_delta\n"
        b'data: {"type":"message_delta","usage":{"output_tokens":12}}\n\n'
        b"event: message_stop\n"
        b'data: {"type":"message_stop"}\n\n'
    )
    anth_unindexed_stop = (
        b"event: message_start\n"
        b'data: {"type":"message_start","message":{"usage":{"input_tokens":50,"output_tokens":0}}}\n\n'
        b"event: content_block_stop\n"
        b'data: {"type":"content_block_stop"}\n\n'
        b"event: message_delta\n"
        b'data: {"type":"message_delta","usage":{"output_tokens":12}}\n\n'
        b"event: message_stop\n"
        b'data: {"type":"message_stop"}\n\n'
    )
    anth_reused_block = (
        b"event: message_start\n"
        b'data: {"type":"message_start","message":{"usage":{"input_tokens":50,"output_tokens":0}}}\n\n'
        b"event: content_block_start\n"
        b'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n'
        b"event: content_block_stop\n"
        b'data: {"type":"content_block_stop","index":0}\n\n'
        b"event: content_block_start\n"
        b'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n'
        b"event: content_block_stop\n"
        b'data: {"type":"content_block_stop","index":0}\n\n'
        b"event: message_delta\n"
        b'data: {"type":"message_delta","usage":{"output_tokens":12}}\n\n'
        b"event: message_stop\n"
        b'data: {"type":"message_stop"}\n\n'
    )
    anth_bad_cc_buckets = json.dumps({
        "type": "message",
        "stop_reason": "end_turn",
        "usage": {
            "input_tokens": 50,
            "output_tokens": 12,
            "cache_creation_input_tokens": 4,
            "cache_creation": {"ephemeral_5m_input_tokens": 4, "ephemeral_1h_input_tokens": 4},
        },
    }).encode("utf-8")
    anth_good_indexed_sse = (
        b"event: message_start\n"
        b'data: {"type":"message_start","message":{"usage":{"input_tokens":50,"output_tokens":0,"cache_creation_input_tokens":4,"cache_creation":{"ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":2}}}}\n\n'
        b"event: content_block_start\n"
        b'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n'
        b"event: content_block_delta\n"
        b'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}\n\n'
        b"event: content_block_stop\n"
        b'data: {"type":"content_block_stop","index":0}\n\n'
        b"event: message_delta\n"
        b'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":12}}\n\n'
        b"event: message_stop\n"
        b'data: {"type":"message_stop"}\n\n'
    )
    oai_choice_after_usage = (
        b'data: {"choices":[{"index":0,"delta":{"content":"a"},"finish_reason":"stop"}],"usage":null}\n\n'
        b'data: {"choices":[],"usage":{"prompt_tokens":6,"completion_tokens":2,"total_tokens":8}}\n\n'
        b'data: {"choices":[{"index":1,"delta":{"content":"extra"},"finish_reason":"stop"}]}\n\n'
        b"data: [DONE]\n\n"
    )
    oai_repeated_finished_choice = (
        b'data: {"choices":[{"index":0,"delta":{"content":"a"},"finish_reason":"stop"}],"usage":null}\n\n'
        b'data: {"choices":[{"index":0,"delta":{"content":"more"},"finish_reason":"stop"}],"usage":null}\n\n'
        b'data: {"choices":[],"usage":{"prompt_tokens":6,"completion_tokens":2,"total_tokens":8}}\n\n'
        b"data: [DONE]\n\n"
    )

    assert bench_v50._parse_anthropic_usage_strict_v5(anth_unindexed_start, is_sse=True) is None
    assert bench_v50._parse_anthropic_usage_strict_v5(anth_unindexed_stop, is_sse=True) is None
    assert bench_v50._parse_anthropic_usage_strict_v5(anth_reused_block, is_sse=True) is None
    assert bench_v50._parse_anthropic_usage_strict_v5(anth_bad_cc_buckets, is_sse=False) is None
    assert bench_v50._parse_anthropic_usage_strict_v5(anth_good_indexed_sse, is_sse=True) == {
        "uncached_in": 54,
        "cached_in": 0,
        "out": 12,
    }
    assert bench_v50._parse_openai_usage_strict_v5(oai_choice_after_usage, is_sse=True) is None
    assert bench_v50._parse_openai_usage_strict_v5(oai_repeated_finished_choice, is_sse=True) is None

    r5_payloads: dict[str, tuple[str, bytes]] = {
        "anth_unindexed_start": ("text/event-stream", anth_unindexed_start),
        "anth_unindexed_stop": ("text/event-stream", anth_unindexed_stop),
        "anth_reused_block": ("text/event-stream", anth_reused_block),
        "anth_bad_cc_buckets": ("application/json", anth_bad_cc_buckets),
        "anth_good_indexed_sse": ("text/event-stream", anth_good_indexed_sse),
        "oai_choice_after_usage": ("text/event-stream", oai_choice_after_usage),
        "oai_repeated_finished_choice": ("text/event-stream", oai_repeated_finished_choice),
    }
    r5_mode: dict[str, str] = {"mode": "anth_unindexed_start"}

    class Round5BillingUpstream(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            raw_len = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(raw_len)
            ctype, payload = r5_payloads[r5_mode["mode"]]
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv_r5 = ThreadingHTTPServer(("127.0.0.1", 0), Round5BillingUpstream)
    threading.Thread(target=srv_r5.serve_forever, daemon=True).start()
    up_r5_url = f"http://127.0.0.1:{srv_r5.server_port}"
    try:
        ledger_r5 = bench_v50.GlobalRmbLedger(tmp_path / "r5_ledger.json", global_cap_rmb=20.0, phase_name="r5_test")
        for mname, suffix, stream_flag, expect_retained in (
            ("anth_unindexed_start", "/v1/messages", True, True),
            ("anth_unindexed_stop", "/v1/messages", True, True),
            ("anth_reused_block", "/v1/messages", True, True),
            ("anth_bad_cc_buckets", "/v1/messages", False, True),
            ("oai_choice_after_usage", "/v1/chat/completions", True, True),
            ("oai_repeated_finished_choice", "/v1/chat/completions", True, True),
            ("anth_good_indexed_sse", "/v1/messages", True, False),
        ):
            r5_mode["mode"] = mname
            before_tot = ledger_r5.total_rmb()
            with bench_v50.BailianRmbMeteringProxy(
                api_key="dummy-key",
                model="qwen3.8-max",
                cell_id=f"c_r5_{mname}",
                log_dir=tmp_path / f"log_r5_{mname}",
                global_ledger=ledger_r5,
                cell_cap_rmb=5.0,
                max_requests=64,
                openai_upstream=up_r5_url,
                anthropic_upstream=up_r5_url,
            ) as prx:
                body_d: dict[str, Any] = {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000}
                if stream_flag:
                    body_d["stream"] = True
                req = urllib.request.Request(
                    prx.base_url + suffix,
                    data=json.dumps(body_d).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    _ = resp.read()
            sm = prx.summary()
            delta_ledger = round(ledger_r5.total_rmb() - before_tot, 6)
            assert abs(delta_ledger - sm["cell_rmb"]) < 1e-5
            if expect_retained:
                assert sm["unresolved_usage_retained_count"] == 1, f"{mname} failed conservative retention: {sm}"
                assert sm["cell_rmb"] >= 0.036, f"{mname} under-retained worst_case_rmb: {sm}"
            else:
                assert sm["unresolved_usage_retained_count"] == 0, f"{mname} rejected valid indexed SSE: {sm}"
                assert 0.0 < sm["cell_rmb"] < 0.005
    finally:
        srv_r5.shutdown()
        srv_r5.server_close()

    # 3. G3-06A & G3-06B: Zero positional fallback on renamed/substituted registries, agreement between
    #    master & specs `phase4_core10_snapshot_ids`, AND cohort enforcement across scheduling, blind-packet,
    #    scoring, and operational recovery execution!
    def _write_r5_registry(
        root_dir: Path,
        *,
        rename_map: dict[str, str] | None = None,
        master_c10: list[str] | None = None,
        specs_c10: list[str] | None = None,
    ) -> list[str]:
        rmap = rename_map or {}
        sealed_d = root_dir / "sealed_manifests"
        sealed_d.mkdir(parents=True, exist_ok=True)
        snaps: dict[str, dict[str, Any]] = {}
        pub_snaps: dict[str, dict[str, Any]] = {}
        tb_pairs: dict[str, dict[str, str]] = {}
        core_ids: list[str] = []

        for raw_sid, lang, role in (
            ("C3_c_alpha", "c", "clean_control"),
            ("C3_c_beta", "c", "seeded"),
            ("C4_rust_alpha", "rust", "seeded"),
            ("C4_rust_beta", "rust", "clean_control"),
        ):
            sid = rmap.get(raw_sid, raw_sid)
            fname = f"{sid}.c" if lang == "c" else f"{sid}.rs"
            snaps[sid] = {
                "sandbox_name": sid.lower(), "track": "Track C", "track_code": "C",
                "language": lang, "source_kernel": "synth", "domain_note": "d",
                "manifest": [fname], "pair_role": role, "in_phase4_core10": True,
            }
            pub_snaps[sid] = {"manifest_sha256": {fname: "a" * 64}}
            core_ids.append(sid)

        for idx_b in range(5, 11):
            pid = f"B{idx_b}_pair"
            raw_pre, raw_post = f"B{idx_b}_alpha", f"B{idx_b}_beta"
            pre_sid, post_sid = rmap.get(raw_pre, raw_pre), rmap.get(raw_post, raw_post)
            tb_pairs[pid] = {"pair_id": pid, "prefix_snapshot_id": pre_sid, "postfix_snapshot_id": post_sid}
            in_core = idx_b in (5, 6)
            for sid, role in ((pre_sid, "pre_fix"), (post_sid, "post_fix")):
                snaps[sid] = {
                    "sandbox_name": sid.lower(), "track": "Track B", "track_code": "B",
                    "language": "c", "source_kernel": "synth", "domain_note": "d",
                    "manifest": [f"{sid}.c"], "pair_role": role, "pair_id": pid, "in_phase4_core10": in_core,
                }
                pub_snaps[sid] = {"manifest_sha256": {f"{sid}.c": "b" * 64}}
                if in_core:
                    core_ids.append(sid)

        for idx_a, lang in ((7, "rust"), (8, "rust"), (9, "rust"), (10, "c"), (11, "c"), (12, "c")):
            raw_sid = f"A{idx_a}_{lang}"
            sid = rmap.get(raw_sid, raw_sid)
            fname = f"{sid}.c" if lang == "c" else f"{sid}.rs"
            in_core = idx_a in (7, 10)
            snaps[sid] = {
                "sandbox_name": sid.lower(), "track": "Track A", "track_code": "A",
                "language": lang, "source_kernel": "synth", "domain_note": "d",
                "manifest": [fname], "pair_role": "open_ended", "in_phase4_core10": in_core,
            }
            pub_snaps[sid] = {"manifest_sha256": {fname: "c" * 64}}
            if in_core:
                core_ids.append(sid)

        freeze_p = root_dir / "v50_code_freeze_seal.json"
        specs_p = sealed_d / "fresh_holdout_v5_specs.json"
        pub_p = sealed_d / "public_snapshots_manifest.json"
        tb_p = sealed_d / "track_b_v5_gt_manifest.json"
        master_p = sealed_d / "fresh_holdout_v5_master_seal.json"

        freeze_p.write_text(json.dumps({"frozen_v50_commit_sha": "3" * 40, "sealed_at_epoch_s": 1_800_000_000.0}), encoding="utf-8")
        specs_doc: dict[str, Any] = {"snapshots": snaps}
        if specs_c10 is not None:
            specs_doc["phase4_core10_snapshot_ids"] = specs_c10
        specs_p.write_text(json.dumps(specs_doc), encoding="utf-8")
        pub_p.write_text(json.dumps({"snapshots": pub_snaps}), encoding="utf-8")
        tb_p.write_text(json.dumps({"pairs": tb_pairs}), encoding="utf-8")
        master_doc: dict[str, Any] = {
            "v50_code_freeze_seal_sha256": bench_v50._sha256_file(freeze_p),
            "sealed_at_epoch_s": 1_800_000_200.0,
            "manifest_files_sha256": {
                "fresh_holdout_v5_specs.json": bench_v50._sha256_file(specs_p),
                "public_snapshots_manifest.json": bench_v50._sha256_file(pub_p),
                "track_b_v5_gt_manifest.json": bench_v50._sha256_file(tb_p),
            },
        }
        if master_c10 is not None:
            master_doc["phase4_core10_snapshot_ids"] = master_c10
        master_p.write_text(json.dumps(master_doc), encoding="utf-8")
        return core_ids

    # 3a. G3-06A: Replacement registries missing A7, B5, or C3 MUST be rejected (NO positional fallback!)
    for tag, rmap in (
        ("no_a7", {"A7_rust": "A13_rust"}),
        ("no_b5", {"B5_alpha": "B11_alpha", "B5_beta": "B11_beta"}),
        ("no_c3", {"C3_c_alpha": "C9_c_alpha", "C3_c_beta": "C9_c_beta"}),
    ):
        d_sub = tmp_path / f"r5_g3_06a_{tag}"
        sub_core = _write_r5_registry(d_sub, rename_map=rmap)
        _write_r5_registry(d_sub, rename_map=rmap, master_c10=sub_core)
        with pytest.raises(RuntimeError, match="refusing positional fallback"):
            bench_v50.load_tier_registry(d_sub, "fresh_holdout_v5", verify_git_head=False)

    # 3b. G3-06A: Contradictory `phase4_core10_snapshot_ids` in specs vs master MUST be rejected!
    d_contra = tmp_path / "r5_g3_06a_contra"
    canon_core = _write_r5_registry(d_contra)
    bad_specs_core = [sid if sid != "A7_rust" else "A8_rust" for sid in canon_core]
    _write_r5_registry(d_contra, master_c10=canon_core, specs_c10=bad_specs_core)
    with pytest.raises(RuntimeError, match="Contradictory `phase4_core10_snapshot_ids`"):
        bench_v50.load_tier_registry(d_contra, "fresh_holdout_v5", verify_git_head=False)

    # 3c. G3-06B: Valid canonical 22-snapshot registry rejects explicit out-of-cohort & partial overrides
    #     across scheduling, blind-packet construction, AND ITT scoring — while permitting operational
    #     recovery subset execution inside the registered cohort and preserving the 180/60-cell ITT denominator!
    d_canon = tmp_path / "r5_g3_06b_canon"
    canon_core = _write_r5_registry(d_canon)
    _write_r5_registry(d_canon, master_c10=canon_core, specs_c10=canon_core)
    reg_c = bench_v50.load_tier_registry(d_canon, "fresh_holdout_v5", verify_git_head=False)
    specs_c = reg_c["specs"]

    sub_b6b7_a8 = [
        "C3_c_alpha", "C3_c_beta", "C4_rust_alpha", "C4_rust_beta",
        "B6_alpha", "B6_beta", "B7_alpha", "B7_beta",
        "A8_rust", "A10_c",
    ]
    unmatched_b5678 = [
        "C3_c_alpha", "C3_c_beta", "C4_rust_alpha", "C4_rust_beta",
        "B5_alpha", "B6_alpha", "B7_beta", "B8_beta",
        "A7_rust", "A10_c",
    ]
    partial_in_cohort = ["C3_c_alpha", "B5_alpha"]

    bench_v50.build_blind_packet_v50(d_canon, tier="fresh_holdout_v5", phase_tag="phase4_core10", verify_git_head=False)
    vp_p4 = d_canon / "blind_audit" / "phase4_core10" / "verdicts.json"
    vp_p4.write_text(json.dumps({"verdicts": []}), encoding="utf-8")

    for bad_override in (sub_b6b7_a8, unmatched_b5678, partial_in_cohort):
        with pytest.raises(ValueError):
            bench_v50.build_prespecified_cell_schedule(
                "phase4_core10",
                specs_c,
                bench_v50.prespecified_models_for_phase("phase4_core10"),
                requested_snapshots=bad_override,
            )
        with pytest.raises(ValueError):
            bench_v50.build_blind_packet_v50(
                d_canon,
                tier="fresh_holdout_v5",
                phase_tag="phase4_core10",
                snapshot_ids=set(bad_override),
                verify_git_head=False,
            )
        with pytest.raises(ValueError):
            bench_v50.seal_and_unblind_verdicts_v50(
                d_canon,
                tier="fresh_holdout_v5",
                phase_tag="phase4_core10",
                verdicts_path=vp_p4,
                requested_snapshots=bad_override,
                verify_git_head=False,
            )

    # Operational execution recovery allows in-cohort subset, rejects out-of-cohort snapshot,
    # and scoring preserves the full 180-cell prespecified ITT denominator!
    assert bench_v50.resolve_phase_snapshots(
        "phase4_core10_qwen38_max", specs_c, partial_in_cohort, allow_recovery_subset=True
    ) == ["C3_c_alpha", "B5_alpha"]
    with pytest.raises(ValueError, match="out-of-cohort"):
        bench_v50.resolve_phase_snapshots(
            "phase4_core10_qwen38_max", specs_c, ["C3_c_alpha", "B7_alpha"], allow_recovery_subset=True
        )
    scored_p4 = bench_v50.seal_and_unblind_verdicts_v50(
        d_canon,
        tier="fresh_holdout_v5",
        phase_tag="phase4_core10",
        verdicts_path=vp_p4,
        verify_git_head=False,
    )
    assert scored_p4["prespecified_schedule_cells"] == 180


# ---------------------------------------------------------------------------
# Codex 6.3 Round-6 Code-Freeze Regression Tests (G3-02 & G3-06A/B/C)
# ---------------------------------------------------------------------------


def test_codex_round6_g3_02_rejected_prediction_sum_and_g3_06_tier_arm_matrix_blind_packet_preseal(
    tmp_path: Path,
) -> None:
    # 1. G3-02: OpenAI `completion_tokens_details` mutually exclusive aggregate bounds including
    #    `rejected_prediction_tokens` (both direct parser AND full proxy + GlobalRmbLedger SSE settlement)!
    def _mk_oai_sse(cdet: dict[str, int]) -> bytes:
        usage_chunk = json.dumps({
            "choices": [],
            "usage": {
                "prompt_tokens": 6,
                "completion_tokens": 2,
                "total_tokens": 8,
                "completion_tokens_details": cdet,
            },
        })
        return (
            b'data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}],"usage":null}\n\n'
            + f"data: {usage_chunk}\n\n".encode("utf-8")
            + b"data: [DONE]\n\n"
        )

    sse_acc_rej_4 = _mk_oai_sse({"accepted_prediction_tokens": 2, "rejected_prediction_tokens": 2})
    sse_reas_rej_4 = _mk_oai_sse({"reasoning_tokens": 2, "rejected_prediction_tokens": 2})
    sse_reas_aud_4 = _mk_oai_sse({"reasoning_tokens": 2, "audio_tokens": 2})
    sse_acc_rej_ok = _mk_oai_sse({"accepted_prediction_tokens": 1, "rejected_prediction_tokens": 1})
    sse_txt_acc_ok = _mk_oai_sse({"text_tokens": 1, "accepted_prediction_tokens": 1, "rejected_prediction_tokens": 1})
    sse_txt_acc_bad = _mk_oai_sse({"text_tokens": 1, "accepted_prediction_tokens": 2})

    assert bench_v50._parse_openai_usage_strict_v5(sse_acc_rej_4, is_sse=True) is None
    assert bench_v50._parse_openai_usage_strict_v5(sse_reas_rej_4, is_sse=True) is None
    assert bench_v50._parse_openai_usage_strict_v5(sse_reas_aud_4, is_sse=True) is None
    assert bench_v50._parse_openai_usage_strict_v5(sse_txt_acc_bad, is_sse=True) is None
    assert bench_v50._parse_openai_usage_strict_v5(sse_acc_rej_ok, is_sse=True) == {"uncached_in": 6, "cached_in": 0, "out": 2}
    assert bench_v50._parse_openai_usage_strict_v5(sse_txt_acc_ok, is_sse=True) == {"uncached_in": 6, "cached_in": 0, "out": 2}

    r6_payloads: dict[str, bytes] = {
        "acc_rej_4": sse_acc_rej_4,
        "reas_rej_4": sse_reas_rej_4,
        "acc_rej_ok": sse_acc_rej_ok,
    }
    r6_mode: dict[str, str] = {"mode": "acc_rej_4"}

    class Round6BillingUpstream(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            raw_len = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(raw_len)
            payload = r6_payloads[r6_mode["mode"]]
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv_r6 = ThreadingHTTPServer(("127.0.0.1", 0), Round6BillingUpstream)
    threading.Thread(target=srv_r6.serve_forever, daemon=True).start()
    up_r6_url = f"http://127.0.0.1:{srv_r6.server_port}"
    try:
        ledger_r6 = bench_v50.GlobalRmbLedger(tmp_path / "r6_ledger.json", global_cap_rmb=20.0, phase_name="r6_test")
        for mname, expect_retained in (("acc_rej_4", True), ("reas_rej_4", True), ("acc_rej_ok", False)):
            r6_mode["mode"] = mname
            before_tot = ledger_r6.total_rmb()
            with bench_v50.BailianRmbMeteringProxy(
                api_key="dummy-key",
                model="qwen3.8-max",
                cell_id=f"c_r6_{mname}",
                log_dir=tmp_path / f"log_r6_{mname}",
                global_ledger=ledger_r6,
                cell_cap_rmb=5.0,
                max_requests=64,
                openai_upstream=up_r6_url,
                anthropic_upstream=up_r6_url,
            ) as prx:
                req = urllib.request.Request(
                    prx.openai_base_url + "/chat/completions",
                    data=json.dumps({"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000, "stream": True}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    _ = resp.read()
            sm = prx.summary()
            delta_ledger = round(ledger_r6.total_rmb() - before_tot, 6)
            assert abs(delta_ledger - sm["cell_rmb"]) < 1e-5
            if expect_retained:
                assert sm["unresolved_usage_retained_count"] == 1, f"{mname} failed conservative retention: {sm}"
                assert sm["cell_rmb"] >= 0.036, f"{mname} under-retained worst_case_rmb: {sm}"
            else:
                assert sm["unresolved_usage_retained_count"] == 0, f"{mname} rejected valid completion_tokens_details: {sm}"
                assert 0.0 < sm["cell_rmb"] < 0.005
    finally:
        srv_r6.shutdown()
        srv_r6.server_close()

    # 2. G3-06A/B/C: Build a canonical 22-snapshot `fresh_holdout_v5` registry and verify:
    #    - Phase-tier binding (`phase3_confirmatory`/`phase4_core10*` -> `fresh_holdout_v5` only; `dev_calibration`/`phase4_dev20_longitudinal` -> `dev20` only)
    #    - Complete per-track Phase-3 arm matrix (148 cells; rejecting `--arms v50_full` [22], 6 primary arms [132], and 7 dynamic arms [154])
    #    - Default blind-packet construction filters BOTH dynamic AND static findings to resolved Phase-4 snapshots + registered models + registered arms
    #    - ZERO stale `adjudication_seal.json` left on disk when ANY scoring validation fails!
    root_r6 = tmp_path / "r6_canon_22"
    sealed_d = root_r6 / "sealed_manifests"
    sealed_d.mkdir(parents=True)
    snaps: dict[str, dict[str, Any]] = {}
    pub_snaps: dict[str, dict[str, Any]] = {}
    tb_pairs: dict[str, dict[str, str]] = {}
    core10_ids: list[str] = []

    for sid, lang, role in (
        ("C3_c_alpha", "c", "clean_control"),
        ("C3_c_beta", "c", "seeded"),
        ("C4_rust_alpha", "rust", "seeded"),
        ("C4_rust_beta", "rust", "clean_control"),
    ):
        fname = f"{sid}.c" if lang == "c" else f"{sid}.rs"
        snaps[sid] = {
            "sandbox_name": sid.lower(), "track": "Track C", "track_code": "C",
            "language": lang, "source_kernel": "synth", "domain_note": "d",
            "manifest": [fname], "pair_role": role, "in_phase4_core10": True,
        }
        pub_snaps[sid] = {"manifest_sha256": {fname: "a" * 64}}
        core10_ids.append(sid)

    for idx_b in range(5, 11):
        pid = f"B{idx_b}_pair"
        pre_sid, post_sid = f"B{idx_b}_alpha", f"B{idx_b}_beta"
        tb_pairs[pid] = {"pair_id": pid, "prefix_snapshot_id": pre_sid, "postfix_snapshot_id": post_sid}
        in_core = idx_b in (5, 6)
        for sid, role in ((pre_sid, "pre_fix"), (post_sid, "post_fix")):
            snaps[sid] = {
                "sandbox_name": sid.lower(), "track": "Track B", "track_code": "B",
                "language": "c", "source_kernel": "synth", "domain_note": "d",
                "manifest": [f"{sid}.c"], "pair_role": role, "pair_id": pid, "in_phase4_core10": in_core,
            }
            pub_snaps[sid] = {"manifest_sha256": {f"{sid}.c": "b" * 64}}
            if in_core:
                core10_ids.append(sid)

    for idx_a, lang in ((7, "rust"), (8, "rust"), (9, "rust"), (10, "c"), (11, "c"), (12, "c")):
        sid = f"A{idx_a}_{lang}"
        fname = f"{sid}.c" if lang == "c" else f"{sid}.rs"
        in_core = idx_a in (7, 10)
        snaps[sid] = {
            "sandbox_name": sid.lower(), "track": "Track A", "track_code": "A",
            "language": lang, "source_kernel": "synth", "domain_note": "d",
            "manifest": [fname], "pair_role": "open_ended", "in_phase4_core10": in_core,
        }
        pub_snaps[sid] = {"manifest_sha256": {fname: "c" * 64}}
        if in_core:
            core10_ids.append(sid)

    freeze_p = root_r6 / "v50_code_freeze_seal.json"
    specs_p = sealed_d / "fresh_holdout_v5_specs.json"
    pub_p = sealed_d / "public_snapshots_manifest.json"
    tb_p = sealed_d / "track_b_v5_gt_manifest.json"
    master_p = sealed_d / "fresh_holdout_v5_master_seal.json"

    freeze_p.write_text(json.dumps({"frozen_v50_commit_sha": "4" * 40, "sealed_at_epoch_s": 1_800_000_000.0}), encoding="utf-8")
    specs_p.write_text(json.dumps({"snapshots": snaps, "phase4_core10_snapshot_ids": core10_ids}), encoding="utf-8")
    pub_p.write_text(json.dumps({"snapshots": pub_snaps}), encoding="utf-8")
    tb_p.write_text(json.dumps({"pairs": tb_pairs}), encoding="utf-8")
    master_p.write_text(
        json.dumps({
            "v50_code_freeze_seal_sha256": bench_v50._sha256_file(freeze_p),
            "sealed_at_epoch_s": 1_800_000_200.0,
            "phase4_core10_snapshot_ids": core10_ids,
            "manifest_files_sha256": {
                "fresh_holdout_v5_specs.json": bench_v50._sha256_file(specs_p),
                "public_snapshots_manifest.json": bench_v50._sha256_file(pub_p),
                "track_b_v5_gt_manifest.json": bench_v50._sha256_file(tb_p),
            },
        }),
        encoding="utf-8",
    )

    # 2a. G3-06B: Populate mixed dynamic + static cells and verify default Phase-4 blind packet keeps ONLY registered cohort!
    cells_d = root_r6 / "cells"
    mixed_dyn = [
        ("B5_alpha", "qwen3.8-max", "v50_full", "registered_p4_finding"),
        ("B7_alpha", "deepseek-v4.1-flash", "v50_full", "out_of_cohort_p3_finding"),
        ("A8_rust", "qwen3.8-max", "v50_full", "out_of_cohort_a8_finding"),
        ("A7_rust", "deepseek-v4.1-flash", "v50_full", "unregistered_model_on_a7"),
        ("A7_rust", "qwen3.8-max", "v50_ablation_unsym_stage2", "unregistered_arm_on_a7"),
    ]
    for sid_m, mod_m, arm_m, title_m in mixed_dyn:
        cid_m = f"{sid_m}__{mod_m}__{arm_m}"
        cd_m = cells_d / cid_m
        cd_m.mkdir(parents=True, exist_ok=True)
        (cd_m / "cell_result.json").write_text(
            json.dumps({
                "cell_id": cid_m,
                "snapshot_id": sid_m,
                "model": mod_m,
                "arm": arm_m,
                "status": "completed",
                "execution_wall_time_s": 5.0,
                "findings": [{"file": snaps[sid_m]["manifest"][0], "in_manifest": True, "start_line": 1, "end_line": 2, "title": title_m, "description": title_m}],
                "proxy": {"cell_rmb": 0.05, "forwarded_requests": 5},
            }),
            encoding="utf-8",
        )
    static_d = root_r6 / "static_zero_cost"
    static_d.mkdir(parents=True)
    (static_d / "static_results_fresh_holdout_v5.json").write_text(
        json.dumps({
            "cells": {
                "A8_rust__static__cargo_clippy": {
                    "cell_id": "A8_rust__static__cargo_clippy",
                    "snapshot_id": "A8_rust",
                    "arm": "static_cargo_clippy",
                    "status": "completed",
                    "findings": [{"file": "A8_rust.rs", "in_manifest": True, "start_line": 3, "end_line": 4, "title": "static_a8_out", "description": "static_a8_out"}],
                },
                "A7_rust__static__cargo_clippy": {
                    "cell_id": "A7_rust__static__cargo_clippy",
                    "snapshot_id": "A7_rust",
                    "arm": "static_cargo_clippy",
                    "status": "completed",
                    "findings": [{"file": "A7_rust.rs", "in_manifest": True, "start_line": 3, "end_line": 4, "title": "static_a7_in", "description": "static_a7_in"}],
                },
                "C3_c_alpha__static__gcc_fanalyzer": {
                    "cell_id": "C3_c_alpha__static__gcc_fanalyzer",
                    "snapshot_id": "C3_c_alpha",
                    "arm": "static_gcc_fanalyzer",
                    "status": "completed",
                    "findings": [{"file": "C3_c_alpha.c", "in_manifest": True, "start_line": 5, "end_line": 6, "title": "static_c3_gcc", "description": "[-Wanalyzer-null-dereference] static_c3_gcc"}],
                },
            }
        }),
        encoding="utf-8",
    )

    pkt_info = bench_v50.build_blind_packet_v50(
        root_r6,
        tier="fresh_holdout_v5",
        phase_tag="phase4_core10",
        include_static=True,
        verify_git_head=False,
    )
    assert pkt_info["total_blind_items"] == 3
    pkt_doc = json.loads((root_r6 / "blind_audit" / "phase4_core10" / "blind_findings_packet.json").read_text(encoding="utf-8"))
    assert {it["title"] for it in pkt_doc["items"]} == {"registered_p4_finding", "static_a7_in", "static_c3_gcc"}

    # 2b. G3-06A & G3-06C: Tier binding, Phase-3 full per-track arm matrix, AND zero stale `adjudication_seal.json` on failure!
    for bad_phase, bad_tier in (
        ("phase3_confirmatory", "dev20"),
        ("phase4_core10", "dev20"),
        ("phase4_core10_qwen38_max", "dev20"),
        ("phase4_dev20_longitudinal", "fresh_holdout_v5"),
        ("dev_calibration", "fresh_holdout_v5"),
    ):
        with pytest.raises(ValueError, match="strictly bound to tier"):
            bench_v50.validate_phase_tier_binding(bad_phase, bad_tier)
        with pytest.raises(ValueError, match="strictly bound to tier"):
            bench_v50.build_blind_packet_v50(root_r6, tier=bad_tier, phase_tag=bad_phase, verify_git_head=False)

    bench_v50.build_blind_packet_v50(root_r6, tier="fresh_holdout_v5", phase_tag="phase3_confirmatory", verify_git_head=False)
    pkt_p3 = json.loads((root_r6 / "blind_audit" / "phase3_confirmatory" / "blind_findings_packet.json").read_text(encoding="utf-8"))
    vp_p3 = root_r6 / "blind_audit" / "phase3_confirmatory" / "verdicts.json"
    vp_p3.write_text(json.dumps({"verdicts": [{"blind_id": it["blind_id"], "verdict": "FP"} for it in pkt_p3["items"]]}), encoding="utf-8")
    seal_p3_p = root_r6 / "blind_audit" / "phase3_confirmatory" / "adjudication_seal.json"

    for bad_p3_kwargs in (
        {"tier": "dev20"},
        {"requested_arms": ["v50_full"]},
        {"requested_arms": list(bench_v50.PRIMARY_6_DYNAMIC_ARMS)},
        {"requested_arms": list(bench_v50.ALL_DYNAMIC_ARMS)},
        {"requested_snapshots": ["C3_c_alpha"]},
    ):
        kw = dict(
            tier="fresh_holdout_v5",
            phase_tag="phase3_confirmatory",
            verdicts_path=vp_p3,
            verify_git_head=False,
        )
        kw.update(bad_p3_kwargs)
        with pytest.raises(ValueError):
            bench_v50.seal_and_unblind_verdicts_v50(root_r6, **kw)
        assert not seal_p3_p.exists(), f"Stale adjudication_seal.json written for invalid Phase-3 override {bad_p3_kwargs}!"

    # Default Phase-3 confirmatory scoring succeeds with exact 148-cell denominator!
    scored_p3 = bench_v50.seal_and_unblind_verdicts_v50(
        root_r6,
        tier="fresh_holdout_v5",
        phase_tag="phase3_confirmatory",
        verdicts_path=vp_p3,
        verify_git_head=False,
    )
    assert scored_p3["prespecified_schedule_cells"] == 148
    assert seal_p3_p.exists()

    # Phase-4 invalid overrides (single model, single arm, partial snapshots, dev20 tier) MUST leave ZERO `adjudication_seal.json`!
    vp_p4_r6 = root_r6 / "blind_audit" / "phase4_core10" / "verdicts.json"
    vp_p4_r6.write_text(json.dumps({"verdicts": [{"blind_id": it["blind_id"], "verdict": "FP"} for it in pkt_doc["items"]]}), encoding="utf-8")
    seal_p4_p = root_r6 / "blind_audit" / "phase4_core10" / "adjudication_seal.json"
    for bad_p4_kwargs in (
        {"scheduled_models": ["qwen3.8-max"]},
        {"requested_arms": ["v50_full"]},
        {"requested_snapshots": ["C3_c_alpha"]},
        {"tier": "dev20"},
    ):
        kw = dict(
            tier="fresh_holdout_v5",
            phase_tag="phase4_core10",
            verdicts_path=vp_p4_r6,
            verify_git_head=False,
        )
        kw.update(bad_p4_kwargs)
        with pytest.raises(ValueError):
            bench_v50.seal_and_unblind_verdicts_v50(root_r6, **kw)
        assert not seal_p4_p.exists(), f"Stale adjudication_seal.json written for invalid Phase-4 override {bad_p4_kwargs}!"

    scored_p4_r6 = bench_v50.seal_and_unblind_verdicts_v50(
        root_r6,
        tier="fresh_holdout_v5",
        phase_tag="phase4_core10",
        verdicts_path=vp_p4_r6,
        verify_git_head=False,
    )
    assert scored_p4_r6["prespecified_schedule_cells"] == 180
    assert seal_p4_p.exists()


# ---------------------------------------------------------------------------
# Codex 6.3 Round-7 Code-Freeze Regression Tests (G3-02, G3-06A, G3-06C)
# ---------------------------------------------------------------------------


def test_codex_round7_g3_02_cache_contradictions_and_g3_06_norm_composition_digests_reconciliation(
    tmp_path: Path,
) -> None:
    # 1. G3-02: Contradictory top-level vs detailed prompt-cache representations MUST return None
    #    and retain 100% conservative liability through proxy + GlobalRmbLedger!
    def _mk_cache_json(extra_u: dict[str, Any]) -> bytes:
        u = {"prompt_tokens": 6, "completion_tokens": 2, "total_tokens": 8, **extra_u}
        return json.dumps({
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": u,
        }).encode("utf-8")

    bad_hit_vs_unc = _mk_cache_json({"prompt_cache_hit_tokens": 6, "prompt_tokens_details": {"uncached_tokens": 6}})
    bad_top_vs_unc = _mk_cache_json({"cached_tokens": 6, "prompt_tokens_details": {"uncached_tokens": 6}})
    bad_pcm_vs_unc = _mk_cache_json({"prompt_cache_miss_tokens": 0, "prompt_tokens_details": {"uncached_tokens": 6}})
    bad_pcm_no_hit = _mk_cache_json({"prompt_cache_miss_tokens": 0})
    good_consistent = _mk_cache_json({
        "prompt_cache_hit_tokens": 4,
        "prompt_cache_miss_tokens": 2,
        "prompt_tokens_details": {"cached_tokens": 4, "uncached_tokens": 2},
    })

    assert bench_v50._parse_openai_usage_strict_v5(bad_hit_vs_unc, is_sse=False) is None
    assert bench_v50._parse_openai_usage_strict_v5(bad_top_vs_unc, is_sse=False) is None
    assert bench_v50._parse_openai_usage_strict_v5(bad_pcm_vs_unc, is_sse=False) is None
    assert bench_v50._parse_openai_usage_strict_v5(bad_pcm_no_hit, is_sse=False) is None
    assert bench_v50._parse_openai_usage_strict_v5(good_consistent, is_sse=False) == {
        "uncached_in": 2,
        "cached_in": 4,
        "out": 2,
    }

    r7_payloads = {
        "bad_hit_vs_unc": bad_hit_vs_unc,
        "bad_top_vs_unc": bad_top_vs_unc,
        "bad_pcm_vs_unc": bad_pcm_vs_unc,
        "good_consistent": good_consistent,
    }
    r7_mode: dict[str, str] = {"mode": "bad_hit_vs_unc"}

    class Round7BillingUpstream(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            raw_len = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(raw_len)
            payload = r7_payloads[r7_mode["mode"]]
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv_r7 = ThreadingHTTPServer(("127.0.0.1", 0), Round7BillingUpstream)
    threading.Thread(target=srv_r7.serve_forever, daemon=True).start()
    up_r7_url = f"http://127.0.0.1:{srv_r7.server_port}"
    try:
        ledger_r7 = bench_v50.GlobalRmbLedger(tmp_path / "r7_ledger.json", global_cap_rmb=20.0, phase_name="r7_test")
        for mname, expect_retained in (
            ("bad_hit_vs_unc", True),
            ("bad_top_vs_unc", True),
            ("bad_pcm_vs_unc", True),
            ("good_consistent", False),
        ):
            r7_mode["mode"] = mname
            before_tot = ledger_r7.total_rmb()
            with bench_v50.BailianRmbMeteringProxy(
                api_key="dummy-key",
                model="qwen3.8-max",
                cell_id=f"c_r7_{mname}",
                log_dir=tmp_path / f"log_r7_{mname}",
                global_ledger=ledger_r7,
                cell_cap_rmb=5.0,
                max_requests=64,
                openai_upstream=up_r7_url,
                anthropic_upstream=up_r7_url,
            ) as prx:
                req = urllib.request.Request(
                    prx.openai_base_url + "/chat/completions",
                    data=json.dumps({"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    _ = resp.read()
            sm = prx.summary()
            assert abs(round(ledger_r7.total_rmb() - before_tot, 6) - sm["cell_rmb"]) < 1e-5
            if expect_retained:
                assert sm["unresolved_usage_retained_count"] == 1, f"{mname} failed conservative retention: {sm}"
                assert sm["cell_rmb"] >= 0.036
            else:
                assert sm["unresolved_usage_retained_count"] == 0
                assert 0.0 < sm["cell_rmb"] < 0.005
    finally:
        srv_r7.shutdown()
        srv_r7.server_close()

    # 2. G3-06A: Track-code normalization (`b` -> `B` = 148 cells), 21-snapshot rejection (`A12_c` omitted),
    #    canonical path enforcement (`./kernel/slab_common.c` rejected), AND 49 historical digest exclusion!
    def _seal_docs(rdir: Path, specs_doc: dict[str, Any], pub_doc: dict[str, Any], tb_doc: dict[str, Any], c10: list[str]) -> None:
        sd = rdir / "sealed_manifests"
        sd.mkdir(parents=True, exist_ok=True)
        fp = rdir / "v50_code_freeze_seal.json"
        sp = sd / "fresh_holdout_v5_specs.json"
        pp = sd / "public_snapshots_manifest.json"
        tp = sd / "track_b_v5_gt_manifest.json"
        mp = sd / "fresh_holdout_v5_master_seal.json"
        fp.write_text(json.dumps({"frozen_v50_commit_sha": "5" * 40, "sealed_at_epoch_s": 1_800_000_000.0}), encoding="utf-8")
        sp.write_text(json.dumps(specs_doc), encoding="utf-8")
        pp.write_text(json.dumps(pub_doc), encoding="utf-8")
        tp.write_text(json.dumps(tb_doc), encoding="utf-8")
        mp.write_text(
            json.dumps({
                "v50_code_freeze_seal_sha256": bench_v50._sha256_file(fp),
                "sealed_at_epoch_s": 1_800_000_200.0,
                "phase4_core10_snapshot_ids": c10,
                "manifest_files_sha256": {
                    "fresh_holdout_v5_specs.json": bench_v50._sha256_file(sp),
                    "public_snapshots_manifest.json": bench_v50._sha256_file(pp),
                    "track_b_v5_gt_manifest.json": bench_v50._sha256_file(tp),
                },
            }),
            encoding="utf-8",
        )

    # 2a. Lowercase `"b"` normalizes to `"B"` -> schedules full 148 Phase-3 cells!
    d_lower = tmp_path / "r7_lower_b"
    sd_l, pd_l, tb_l, c10_l = _mk_canonical_22_holdout_docs()
    sd_l["snapshots"]["B7_alpha"]["track_code"] = "b"
    _seal_docs(d_lower, sd_l, pd_l, tb_l, c10_l)
    reg_l = bench_v50.load_tier_registry(d_lower, "fresh_holdout_v5", verify_git_head=False)
    assert reg_l["specs"]["B7_alpha"]["track_code"] == "B"
    assert len(bench_v50.build_prespecified_cell_schedule("phase3_confirmatory", reg_l["specs"], ["deepseek-v4.1-flash"])) == 148

    # 2b. Omitting non-core `A12_c` (21 snapshots) MUST be rejected!
    d_21 = tmp_path / "r7_omit_a12"
    sd_21, pd_21, tb_21, c10_21 = _mk_canonical_22_holdout_docs()
    del sd_21["snapshots"]["A12_c"]
    del pd_21["snapshots"]["A12_c"]
    _seal_docs(d_21, sd_21, pd_21, tb_21, c10_21)
    with pytest.raises(RuntimeError, match="exactly 22"):
        bench_v50.load_tier_registry(d_21, "fresh_holdout_v5", verify_git_head=False)
    with pytest.raises(ValueError, match="exactly 22"):
        bench_v50.default_snapshots_for_phase("phase3_confirmatory", sd_21["snapshots"])

    # 2c. Non-canonical `./kernel/slab_common.c` AND renamed path carrying real Dev-20 historical SHA-256 digest MUST fail!
    d_dot = tmp_path / "r7_dotslash"
    sd_dot, pd_dot, tb_dot, c10_dot = _mk_canonical_22_holdout_docs()
    sd_dot["snapshots"]["A10_c"]["source_kernel"] = "sc7"
    sd_dot["snapshots"]["A10_c"]["manifest"] = ["./kernel/slab_common.c"]
    pd_dot["snapshots"]["A10_c"]["manifest_sha256"] = {"./kernel/slab_common.c": "c" * 64}
    _seal_docs(d_dot, sd_dot, pd_dot, tb_dot, c10_dot)
    with pytest.raises(RuntimeError, match="non-canonical"):
        bench_v50.load_tier_registry(d_dot, "fresh_holdout_v5", verify_git_head=False)

    _, _, dev20_digests = bench_v50._load_dev20_excluded_paths_and_digests()
    assert len(dev20_digests) == 49
    hist_digest = sorted(dev20_digests)[0]
    d_dig = tmp_path / "r7_hist_digest"
    sd_dig, pd_dig, tb_dig, c10_dig = _mk_canonical_22_holdout_docs()
    sd_dig["snapshots"]["A10_c"]["manifest"] = ["fresh/renamed_copy.c"]
    pd_dig["snapshots"]["A10_c"]["manifest_sha256"] = {"fresh/renamed_copy.c": hist_digest}
    _seal_docs(d_dig, sd_dig, pd_dig, tb_dig, c10_dig)
    with pytest.raises(RuntimeError, match="excluded Tier-1 Dev-20 content SHA-256"):
        bench_v50.load_tier_registry(d_dig, "fresh_holdout_v5", verify_git_head=False)

    # 3. G3-06C: All 6 reconciliation/tamper/Codex-verdict failure modes MUST raise AND leave ZERO `adjudication_seal.json`!
    d_rec = tmp_path / "r7_reconcile"
    sd_r, pd_r, tb_r, c10_r = _mk_canonical_22_holdout_docs()
    _seal_docs(d_rec, sd_r, pd_r, tb_r, c10_r)
    cells_r = d_rec / "cells"
    a7_cid = "A7_rust__qwen3.8-max__v50_full"
    a7_dir = cells_r / a7_cid
    a7_dir.mkdir(parents=True)
    a7_cell_doc = {
        "cell_id": a7_cid,
        "snapshot_id": "A7_rust",
        "model": "qwen3.8-max",
        "arm": "v50_full",
        "status": "completed",
        "execution_wall_time_s": 5.0,
        "findings": [
            {"file": "A7_rust.rs", "in_manifest": True, "start_line": 10, "end_line": 12, "title": "bug1", "description": "d1"},
            {"file": "A7_rust.rs", "in_manifest": True, "start_line": 20, "end_line": 22, "title": "bug2", "description": "d2"},
        ],
        "proxy": {"cell_rmb": 0.05, "forwarded_requests": 5},
    }
    (a7_dir / "cell_result.json").write_text(json.dumps(a7_cell_doc), encoding="utf-8")

    bench_v50.build_blind_packet_v50(d_rec, tier="fresh_holdout_v5", phase_tag="phase4_core10", verify_git_head=False)
    bdir = d_rec / "blind_audit" / "phase4_core10"
    vdir = d_rec / "blind_audit_vault" / "phase4_core10"
    pkt_orig = json.loads((bdir / "blind_findings_packet.json").read_text(encoding="utf-8"))
    key_orig = json.loads((vdir / "unblind_key.json").read_text(encoding="utf-8"))
    bids = [it["blind_id"] for it in pkt_orig["items"]]
    assert len(bids) == 2
    vp_r = bdir / "verdicts.json"
    vp_r.write_text(json.dumps({"verdicts": [{"blind_id": b, "verdict": "FP"} for b in bids]}), encoding="utf-8")
    seal_r = bdir / "adjudication_seal.json"

    def _restore_valid() -> None:
        (bdir / "blind_findings_packet.json").write_text(json.dumps(pkt_orig), encoding="utf-8")
        (vdir / "unblind_key.json").write_text(json.dumps(key_orig), encoding="utf-8")
        (a7_dir / "cell_result.json").write_text(json.dumps(a7_cell_doc), encoding="utf-8")
        if seal_r.exists():
            seal_r.unlink()

    # 3a. Extra unblind-key entry -> rejected, no seal!
    _restore_valid()
    k_extra = dict(key_orig)
    k_extra["phase4_core10-bf-9999"] = dict(key_orig[bids[0]])
    (vdir / "unblind_key.json").write_text(json.dumps(k_extra), encoding="utf-8")
    with pytest.raises(ValueError, match="Unblind-key coverage mismatch"):
        bench_v50.seal_and_unblind_verdicts_v50(d_rec, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_r, verify_git_head=False)
    assert not seal_r.exists()

    # 3b. Missing unblind-key entry -> rejected (ZERO silent verdict loss!), no seal!
    _restore_valid()
    k_miss = {bids[0]: key_orig[bids[0]]}
    (vdir / "unblind_key.json").write_text(json.dumps(k_miss), encoding="utf-8")
    with pytest.raises(ValueError, match="Unblind-key coverage mismatch"):
        bench_v50.seal_and_unblind_verdicts_v50(d_rec, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_r, verify_git_head=False)
    assert not seal_r.exists()

    # 3c. Duplicate blind_id in packet -> rejected, no seal!
    _restore_valid()
    pkt_dup = dict(pkt_orig)
    pkt_dup["items"] = [pkt_orig["items"][0], dict(pkt_orig["items"][0])]
    (bdir / "blind_findings_packet.json").write_text(json.dumps(pkt_dup), encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate blind_id"):
        bench_v50.seal_and_unblind_verdicts_v50(d_rec, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_r, verify_git_head=False)
    assert not seal_r.exists()

    # 3d. Observed scheduled-cell identity mismatch -> rejected, no seal!
    _restore_valid()
    bad_cell = dict(a7_cell_doc, snapshot_id="C3_c_alpha")
    (a7_dir / "cell_result.json").write_text(json.dumps(bad_cell), encoding="utf-8")
    with pytest.raises(RuntimeError, match="identity mismatch"):
        bench_v50.seal_and_unblind_verdicts_v50(d_rec, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_r, verify_git_head=False)
    assert not seal_r.exists()

    # 3e. Unblind key misattributing A7's finding to `not_started` C3_c_alpha -> rejected, no seal!
    _restore_valid()
    k_mis = {k: dict(v) for k, v in key_orig.items()}
    k_mis[bids[0]]["cell_id"] = "C3_c_alpha__qwen3.8-max__v50_full"
    k_mis[bids[0]]["snapshot_id"] = "C3_c_alpha"
    k_mis[bids[0]]["sandbox_name"] = "c3_c_alpha"
    k_mis[bids[0]]["track_code"] = "C"
    (vdir / "unblind_key.json").write_text(json.dumps(k_mis), encoding="utf-8")
    with pytest.raises(ValueError):
        bench_v50.seal_and_unblind_verdicts_v50(d_rec, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_r, verify_git_head=False)
    assert not seal_r.exists()

    # 3f. Codex review quoting approval marker while ending with `VERDICT: REVISIONS_REQUIRED` -> rejected, no seal!
    _restore_valid()
    bad_rev = bdir / "codex_bad_review.txt"
    bad_rev.write_text(
        "The packet requested `VERDICT: BLIND_VERDICTS_VERIFIED`, but unresolved defects remain.\n\n"
        "VERDICT: REVISIONS_REQUIRED\n",
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="non-unanimous"):
        bench_v50.seal_and_unblind_verdicts_v50(
            d_rec, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_r, codex_review_path=bad_rev, verify_git_head=False
        )
    assert not seal_r.exists()

    # 3g. Clean affirmative terminal `VERDICT: BLIND_VERDICTS_VERIFIED` succeeds and reconciles both FPs onto A7!
    good_rev = bdir / "codex_good_review.txt"
    good_rev.write_text("Independent blind verification complete.\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n", encoding="utf-8")
    scored_ok = bench_v50.seal_and_unblind_verdicts_v50(
        d_rec, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_r, codex_review_path=good_rev, verify_git_head=False
    )
    assert scored_ok["prespecified_schedule_cells"] == 180
    assert scored_ok["per_cell"][a7_cid]["fp"] == 2
    assert scored_ok["per_cell"]["C3_c_alpha__qwen3.8-max__v50_full"]["fp"] == 0
    assert seal_r.exists()


# ---------------------------------------------------------------------------
# Codex 6.3 Round-8 Code-Freeze Regression Tests (G3-02, G3-06C A/B/C/D)
# ---------------------------------------------------------------------------


def test_codex_round8_pure_5880_cache_pairs_and_unquoted_unfenced_terminal_verdict() -> None:
    """Pure in-memory regression (no tmp_path): exhaustive 5,880 cache-counter pairs + strict terminal verdict parser."""
    from itertools import combinations

    # 1. Exhaustive 5,880-pair matrix: C(16, 2) = 120 slot pairs x 7 x 7 values (prompt_tokens=6).
    #    Every slot is (level: "top"|"det", role: "hit"|"cc"|"pcm"|"unc", key: str).
    slots: list[tuple[str, str, str]] = []
    for level in ("top", "det"):
        for k in ("prompt_cache_hit_tokens", "cached_tokens", "cache_read_tokens", "cache_read_input_tokens"):
            slots.append((level, "hit", k))
        for k in ("cache_creation_tokens", "cache_creation_input_tokens"):
            slots.append((level, "cc", k))
        slots.append((level, "pcm", "prompt_cache_miss_tokens"))
        slots.append((level, "unc", "uncached_tokens"))
    assert len(slots) == 16

    prompt_tok = 6
    comp_tok = 2
    checked = 0
    for (lvl1, role1, k1), (lvl2, role2, k2) in combinations(slots, 2):
        for v1 in range(prompt_tok + 1):
            for v2 in range(prompt_tok + 1):
                checked += 1
                u: dict[str, Any] = {
                    "prompt_tokens": prompt_tok,
                    "completion_tokens": comp_tok,
                    "total_tokens": prompt_tok + comp_tok,
                }
                det: dict[str, int] = {}
                for lvl, k, v in ((lvl1, k1, v1), (lvl2, k2, v2)):
                    if lvl == "top":
                        u[k] = v
                    else:
                        det[k] = v
                if det:
                    u["prompt_tokens_details"] = det

                # Exact conservative mathematical oracle
                by_role: dict[str, list[int]] = {"hit": [], "cc": [], "pcm": [], "unc": []}
                by_role[role1].append(v1)
                by_role[role2].append(v2)
                valid = True
                for vals in by_role.values():
                    if len(set(vals)) > 1:
                        valid = False
                cached_exp = by_role["hit"][0] if by_role["hit"] else 0
                cc_exp = by_role["cc"][0] if by_role["cc"] else 0
                if cached_exp + cc_exp > prompt_tok:
                    valid = False
                if by_role["pcm"] and cached_exp + by_role["pcm"][0] != prompt_tok:
                    valid = False
                if by_role["unc"] and cached_exp + cc_exp + by_role["unc"][0] != prompt_tok:
                    valid = False

                got = bench_v50._validate_openai_usage_dict(u)
                if not valid:
                    assert got is None, f"Contradictory cache payload accepted: {u} -> {got}"
                else:
                    assert got == {
                        "uncached_in": prompt_tok - cached_exp,
                        "cached_in": cached_exp,
                        "out": comp_tok,
                    }, f"Valid cache payload mismatch: {u} -> {got}"
    assert checked == 5880

    # Explicit Round-8 counterexample: top-level `cached_tokens=6` vs nested `cache_read_input_tokens=0` -> None!
    assert bench_v50._validate_openai_usage_dict({
        "prompt_tokens": 6,
        "completion_tokens": 2,
        "total_tokens": 8,
        "cached_tokens": 6,
        "prompt_tokens_details": {"cache_read_input_tokens": 0},
    }) is None
    assert bench_v50._validate_openai_usage_dict({
        "prompt_tokens": 6,
        "completion_tokens": 2,
        "total_tokens": 8,
        "prompt_tokens_details": {"cache_read_input_tokens": 4, "uncached_tokens": 2},
    }) == {"uncached_in": 2, "cached_in": 4, "out": 2}

    # 2. G3-06C-C: Strict unquoted, unfenced, unindented standalone terminal approval!
    fake_p = Path("codex_review_test.txt")
    rejected_reviews = [
        "All checks complete.\n\n`VERDICT: BLIND_VERDICTS_VERIFIED`\n",
        "All checks complete.\n\n```text\nVERDICT: BLIND_VERDICTS_VERIFIED\n```\n",
        "All checks complete.\n\n~~~\nVERDICT: BLIND_VERDICTS_VERIFIED\n~~~\n",
        "All checks complete.\n\n```text\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "All checks complete.\n\n    VERDICT: BLIND_VERDICTS_VERIFIED\n",
        "All checks complete.\n\n\tVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "All checks complete.\n\n  VERDICT: BLIND_VERDICTS_VERIFIED\n",
        "All checks complete.\n\n> VERDICT: BLIND_VERDICTS_VERIFIED\n",
        'All checks complete.\n\n"VERDICT: BLIND_VERDICTS_VERIFIED"\n',
        "All checks complete.\n\n**VERDICT: BLIND_VERDICTS_VERIFIED**\n",
        "All checks complete.\n\nVERDICT: BLIND_VERDICTS_VERIFIED (draft)\n",
        "VERDICT: REVISIONS_REQUIRED\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        # Round-9 residual edge cases: CommonMark lazy blockquote/list continuation & formatted rejection directives!
        "> Example only, pending independent review:\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "- Example pending review:\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "Example prose without blank line:\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "VERDICT: **REVISIONS_REQUIRED**\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "VERDICT: `REVISIONS_REQUIRED`\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "**VERDICT**: **REVISIONS_REQUIRED**\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "VERDICT:\nREVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "<!--\nDraft template:\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "<pre>\nDraft template:\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        # Round-10 MD4C CommonMark counterexamples: underscore/HTML formatted rejections, U+00A0 lazy blockquote,
        # HTML-block + fence interactions, unclosed CDATA / PI / raw HTML blocks!
        "__VERDICT__: **REVISIONS_REQUIRED**\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "<strong>VERDICT</strong>: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "<span>VER</span><span>DICT</span>: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "&#86;ERDICT: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "> Draft only\n\u00a0\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "- Draft only\n\u00a0\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "<div>\n~~~\n\n~~~\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "<div>\n```\n\n```\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "<![CDATA[\nDraft:\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "<?xml\nDraft:\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "<blockquote>\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "<p>VERDICT: BLIND_VERDICTS_VERIFIED</p>\n",
        "Done.\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n\u00a0\n",
        # Round-11 counterexamples: mixed-case rejections (plain, comment, PI, HTML) & multiple directives on one line!
        "Verdict: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "Verdict: __REVISIONS_REQUIRED__\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "<strong>Verdict</strong>: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "<!-- Verdict: REVISIONS_REQUIRED -->\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "<?xml Verdict: REVISIONS_REQUIRED ?>\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "VERDICT: BLIND_VERDICTS_VERIFIED | VERDICT: DENIED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "VERDICT: BLIND_VERDICTS_VERIFIED | Verdict: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "VERDICT: BLIND_VERDICTS_VERIFIED | __REVISIONS_REQUIRED__\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        # Round-12 counterexamples: angle-bracketed directive, adjacent HTML attribute, DOCTYPE declaration, nested directive!
        "<Verdict: REVISIONS_REQUIRED>Verdict: TP\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        '<span title="Verdict: REVISIONS_REQUIRED">Verdict: TP</span>\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n',
        '<!DOCTYPE html PUBLIC "Verdict: REVISIONS_REQUIRED">Verdict: TP\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n',
        "Verdict<Verdict: REVISIONS_REQUIRED>: TP\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        # Round-13 counterexamples: Unicode/entity/soft-break whitespace before directive colon!
        "VERDICT\n: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "VERDICT\u00a0: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "VERDICT\u202f: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        "VERDICT&nbsp;: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
    ]
    for bad_txt in rejected_reviews:
        with pytest.raises(RuntimeError):
            bench_v50.verify_codex_blind_review_signoff(bad_txt, fake_p)

    # Clean standalone unquoted unfenced blank-line-separated (or single-line / rich Markdown + item TP/FP) MUST pass!
    bench_v50.verify_codex_blind_review_signoff(
        "Independent source verification complete.\n\n- bf-0001 Verdict: TP\n- bf-0002 Verdict: FP\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        fake_p,
    )
    bench_v50.verify_codex_blind_review_signoff(
        "# Blind Audit\n\n- Checked `a < b` and **100%** of items\n\n---\n\n```c\nint x = 0;\n```\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n",
        fake_p,
    )
    bench_v50.verify_codex_blind_review_signoff("VERDICT: BLIND_VERDICTS_VERIFIED\n", fake_p)


def test_codex_round8_proxy_nested_cache_read_static_identities_not_started_and_atomic_seal_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. G3-02: End-to-end proxy + GlobalRmbLedger retains conservative reservation on nested `cache_read_input_tokens=0`!
    bad_payload = json.dumps({
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
        "usage": {
            "prompt_tokens": 6,
            "completion_tokens": 2,
            "total_tokens": 8,
            "cached_tokens": 6,
            "prompt_tokens_details": {"cache_read_input_tokens": 0},
        },
    }).encode("utf-8")

    class _Round8BillingUpstream(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            raw_len = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(raw_len)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(bad_payload)))
            self.end_headers()
            self.wfile.write(bad_payload)

    srv_r8 = ThreadingHTTPServer(("127.0.0.1", 0), _Round8BillingUpstream)
    threading.Thread(target=srv_r8.serve_forever, daemon=True).start()
    up_r8_url = f"http://127.0.0.1:{srv_r8.server_port}"
    try:
        ledger = bench_v50.GlobalRmbLedger(tmp_path / "ledger_r8.json", global_cap_rmb=10.0, phase_name="r8_test")
        with bench_v50.BailianRmbMeteringProxy(
            api_key="test-placeholder-key",
            model="qwen3.8-max",
            cell_id="r8_cache_read_cell",
            log_dir=tmp_path / "log_r8_cache_read",
            global_ledger=ledger,
            cell_cap_rmb=5.0,
            max_requests=4,
            openai_upstream=up_r8_url,
            anthropic_upstream=up_r8_url,
        ) as proxy:
            req = urllib.request.Request(
                proxy.openai_base_url + "/chat/completions",
                data=json.dumps({"model": "qwen3.8-max", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 1000}).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": "Bearer test"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                assert r.status == 200
                _ = r.read()
        sm = proxy.summary()
        assert sm["unresolved_usage_retained_count"] == 1
        assert sm["cell_rmb"] >= 0.036
        assert abs(round(sm["cell_rmb"], 6) - round(ledger.total_rmb(), 6)) < 1e-5
    finally:
        srv_r8.shutdown()
        srv_r8.server_close()

    # Build sealed canonical 22-snapshot workspace for G3-06C A, B, C, D checks
    def _seal_docs(rdir: Path) -> None:
        specs_doc, pub_doc, tb_doc, c10 = _mk_canonical_22_holdout_docs()
        sd = rdir / "sealed_manifests"
        sd.mkdir(parents=True, exist_ok=True)
        fp = rdir / "v50_code_freeze_seal.json"
        sp = sd / "fresh_holdout_v5_specs.json"
        pp = sd / "public_snapshots_manifest.json"
        tp = sd / "track_b_v5_gt_manifest.json"
        mp = sd / "fresh_holdout_v5_master_seal.json"
        fp.write_text(json.dumps({"frozen_v50_commit_sha": "6" * 40, "sealed_at_epoch_s": 1_800_000_000.0}), encoding="utf-8")
        sp.write_text(json.dumps(specs_doc), encoding="utf-8")
        pp.write_text(json.dumps(pub_doc), encoding="utf-8")
        tp.write_text(json.dumps(tb_doc), encoding="utf-8")
        mp.write_text(
            json.dumps({
                "v50_code_freeze_seal_sha256": bench_v50._sha256_file(fp),
                "sealed_at_epoch_s": 1_800_000_200.0,
                "phase4_core10_snapshot_ids": c10,
                "manifest_files_sha256": {
                    "fresh_holdout_v5_specs.json": bench_v50._sha256_file(sp),
                    "public_snapshots_manifest.json": bench_v50._sha256_file(pp),
                    "track_b_v5_gt_manifest.json": bench_v50._sha256_file(tp),
                },
            }),
            encoding="utf-8",
        )

    # 2. G3-06C-A: Real production GCC (`__static__gcc_fanalyzer`) & Clippy (`__static__cargo_clippy`) work end-to-end!
    d_st = tmp_path / "r8_static_prod"
    _seal_docs(d_st)
    static_d = d_st / "static_zero_cost"
    static_d.mkdir(parents=True)
    static_doc_ok = {
        "cells": {
            "C3_c_alpha__static__gcc_fanalyzer": {
                "cell_id": "C3_c_alpha__static__gcc_fanalyzer",
                "snapshot_id": "C3_c_alpha",
                "arm": "static_gcc_fanalyzer",
                "status": "completed",
                "findings": [
                    {
                        "file": "C3_c_alpha.c",
                        "in_manifest": True,
                        "start_line": 12,
                        "end_line": 14,
                        "title": "null deref",
                        "description": "[-Wanalyzer-null-dereference] deref of NULL",
                    }
                ],
            },
            "C4_rust_alpha__static__cargo_clippy": {
                "cell_id": "C4_rust_alpha__static__cargo_clippy",
                "snapshot_id": "C4_rust_alpha",
                "arm": "static_cargo_clippy",
                "status": "completed",
                "findings": [
                    {
                        "file": "C4_rust_alpha.rs",
                        "in_manifest": True,
                        "start_line": 22,
                        "end_line": 24,
                        "title": "clippy warn",
                        "description": "suspicious arithmetic",
                    }
                ],
            },
        }
    }
    (static_d / "static_results_fresh_holdout_v5.json").write_text(json.dumps(static_doc_ok), encoding="utf-8")
    pkt_st = bench_v50.build_blind_packet_v50(
        d_st, tier="fresh_holdout_v5", phase_tag="phase3_confirmatory", include_static=True, verify_git_head=False
    )
    assert pkt_st["total_blind_items"] == 2
    bdir_st = d_st / "blind_audit" / "phase3_confirmatory"
    pkt_st_doc = json.loads((bdir_st / "blind_findings_packet.json").read_text(encoding="utf-8"))
    vp_st = bdir_st / "verdicts.json"
    vp_st.write_text(
        json.dumps({"verdicts": [{"blind_id": it["blind_id"], "verdict": "TP"} for it in pkt_st_doc["items"]]}),
        encoding="utf-8",
    )
    good_rev_st = bdir_st / "codex_review.txt"
    good_rev_st.write_text("Blind review verified.\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n", encoding="utf-8")
    scored_st = bench_v50.seal_and_unblind_verdicts_v50(
        d_st,
        tier="fresh_holdout_v5",
        phase_tag="phase3_confirmatory",
        verdicts_path=vp_st,
        codex_review_path=good_rev_st,
        verify_git_head=False,
    )
    assert scored_st["prespecified_schedule_cells"] == 148
    assert scored_st["unscheduled_per_cell"]["C3_c_alpha__static__gcc_fanalyzer"]["tp"] == 1
    assert scored_st["unscheduled_per_cell"]["C4_rust_alpha__static__cargo_clippy"]["tp"] == 1
    assert (bdir_st / "adjudication_seal.json").exists()
    assert (bdir_st / "unblinded_scores.json").exists()

    # Cross-language static comparator (`static_gcc_fanalyzer` on Rust snapshot) MUST fail!
    d_st_bad = tmp_path / "r8_static_bad_lang"
    _seal_docs(d_st_bad)
    (d_st_bad / "static_zero_cost").mkdir(parents=True)
    (d_st_bad / "static_zero_cost" / "static_results_fresh_holdout_v5.json").write_text(
        json.dumps({
            "cells": {
                "C4_rust_alpha__static__gcc_fanalyzer": {
                    "cell_id": "C4_rust_alpha__static__gcc_fanalyzer",
                    "snapshot_id": "C4_rust_alpha",
                    "arm": "static_gcc_fanalyzer",
                    "status": "completed",
                    "findings": [{"file": "C4_rust_alpha.rs", "in_manifest": True, "start_line": 1, "end_line": 2, "title": "x", "description": "x"}],
                }
            }
        }),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Malformed static comparator"):
        bench_v50.build_blind_packet_v50(
            d_st_bad, tier="fresh_holdout_v5", phase_tag="phase3_confirmatory", include_static=True, verify_git_head=False
        )

    # 3. G3-06C-B: Explicit `status == "not_started"` records MUST NEVER carry findings or receive verdicts!
    d_ns = tmp_path / "r8_not_started"
    _seal_docs(d_ns)
    ns_cid = "A7_rust__qwen3.8-max__v50_full"
    ns_dir = d_ns / "cells" / ns_cid
    ns_dir.mkdir(parents=True)
    ns_findings = [
        {"file": "A7_rust.rs", "in_manifest": True, "start_line": 10, "end_line": 12, "title": "f1", "description": "d1"},
        {"file": "A7_rust.rs", "in_manifest": True, "start_line": 20, "end_line": 22, "title": "f2", "description": "d2"},
    ]
    ns_doc = {
        "cell_id": ns_cid,
        "snapshot_id": "A7_rust",
        "model": "qwen3.8-max",
        "arm": "v50_full",
        "status": "not_started",
        "execution_wall_time_s": 0.0,
        "findings": ns_findings,
        "proxy": {"cell_rmb": 0.0, "forwarded_requests": 0},
    }
    (ns_dir / "cell_result.json").write_text(json.dumps(ns_doc), encoding="utf-8")
    with pytest.raises(ValueError, match="not_started"):
        bench_v50.build_blind_packet_v50(d_ns, tier="fresh_holdout_v5", phase_tag="phase4_core10", verify_git_head=False)

    # Even if packet was built while `"completed"` and cell_result.json is later `"not_started"`, scoring MUST fail with ZERO seal!
    ok_doc = dict(ns_doc, status="completed", execution_wall_time_s=4.0, proxy={"cell_rmb": 0.05, "forwarded_requests": 3})
    (ns_dir / "cell_result.json").write_text(json.dumps(ok_doc), encoding="utf-8")
    bench_v50.build_blind_packet_v50(d_ns, tier="fresh_holdout_v5", phase_tag="phase4_core10", verify_git_head=False)
    bdir_ns = d_ns / "blind_audit" / "phase4_core10"
    pkt_ns = json.loads((bdir_ns / "blind_findings_packet.json").read_text(encoding="utf-8"))
    vp_ns = bdir_ns / "verdicts.json"
    vp_ns.write_text(
        json.dumps({"verdicts": [{"blind_id": it["blind_id"], "verdict": "FP"} for it in pkt_ns["items"]]}),
        encoding="utf-8",
    )
    seal_ns = bdir_ns / "adjudication_seal.json"
    (ns_dir / "cell_result.json").write_text(json.dumps(ns_doc), encoding="utf-8")
    with pytest.raises(ValueError, match="not_started"):
        bench_v50.seal_and_unblind_verdicts_v50(
            d_ns, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_ns, verify_git_head=False
        )
    assert not seal_ns.exists()

    # 4. G3-06C-D: Failed `unblinded_scores.json` publication MUST neither create a new seal nor overwrite an existing seal!
    (ns_dir / "cell_result.json").write_text(json.dumps(ok_doc), encoding="utf-8")
    orig_write_json = bench_v50._write_json

    def _fail_scores_write(path: Path, data: Any, *, mode: int | None = None) -> None:
        if path.name == "unblinded_scores.json":
            raise OSError("injected unblinded_scores write failure")
        orig_write_json(path, data, mode=mode)

    # 4a. No pre-existing seal -> exception raised AND zero seal created!
    monkeypatch.setattr(bench_v50, "_write_json", _fail_scores_write)
    with pytest.raises(OSError, match="injected unblinded_scores"):
        bench_v50.seal_and_unblind_verdicts_v50(
            d_ns, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_ns, verify_git_head=False
        )
    assert not seal_ns.exists()

    # 4b. Pre-existing seal -> exception raised AND previous seal bytes preserved 100% intact!
    sentinel_seal = '{"sentinel": "prior_seal_must_stay_intact"}\n'
    seal_ns.write_text(sentinel_seal, encoding="utf-8")
    with pytest.raises(OSError, match="injected unblinded_scores"):
        bench_v50.seal_and_unblind_verdicts_v50(
            d_ns, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_ns, verify_git_head=False
        )
    assert seal_ns.read_text(encoding="utf-8") == sentinel_seal

    # 4c. Injected seal-write failure rolls back `unblinded_scores.json`!
    seal_ns.unlink()
    scores_ns = bdir_ns / "unblinded_scores.json"
    if scores_ns.exists():
        scores_ns.unlink()

    def _fail_seal_write(path: Path, data: Any, *, mode: int | None = None) -> None:
        if path.name == "adjudication_seal.json":
            raise OSError("injected adjudication_seal write failure")
        orig_write_json(path, data, mode=mode)

    monkeypatch.setattr(bench_v50, "_write_json", _fail_seal_write)
    with pytest.raises(OSError, match="injected adjudication_seal"):
        bench_v50.seal_and_unblind_verdicts_v50(
            d_ns, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_ns, verify_git_head=False
        )
    assert not seal_ns.exists()
    assert not scores_ns.exists()

    # Restore `_write_json` and verify normal success publishes BOTH files cleanly!
    monkeypatch.setattr(bench_v50, "_write_json", orig_write_json)
    scored_ns = bench_v50.seal_and_unblind_verdicts_v50(
        d_ns, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_ns, verify_git_head=False
    )
    assert scored_ns["per_cell"][ns_cid]["fp"] == 2
    assert scores_ns.exists()
    assert seal_ns.exists()

    # 5. Round-9 residual gaps (G3-06C-A non-bool `include_static`, G3-06C-B `not_started` nonzero wall time / RMB):
    # 5a. Non-bool `include_static` (`"false"`, `1`, `"true"`, `None`) MUST raise TypeError in `build_blind_packet_v50`!
    for bad_inc in ("false", 1, "true", None, 0):
        with pytest.raises(TypeError, match="literal bool"):
            bench_v50.build_blind_packet_v50(
                d_st,
                tier="fresh_holdout_v5",
                phase_tag="phase3_confirmatory",
                include_static=bad_inc,  # type: ignore[arg-type]
                verify_git_head=False,
            )

    # 5b. Explicit `not_started` dynamic record with 4s execution_wall_time_s (0 findings, 0 reqs) MUST be rejected!
    d_act = tmp_path / "r9_unstarted_activity"
    _seal_docs(d_act)
    act_cid = "A7_rust__qwen3.8-max__v50_full"
    act_dir = d_act / "cells" / act_cid
    act_dir.mkdir(parents=True)
    dyn_ns_time = {
        "cell_id": act_cid,
        "snapshot_id": "A7_rust",
        "model": "qwen3.8-max",
        "arm": "v50_full",
        "status": "not_started",
        "execution_wall_time_s": 4.0,
        "findings": [],
        "proxy": {"cell_rmb": 0.0, "forwarded_requests": 0},
    }
    (act_dir / "cell_result.json").write_text(json.dumps(dyn_ns_time), encoding="utf-8")
    with pytest.raises(ValueError, match="zero activity"):
        bench_v50.build_blind_packet_v50(d_act, tier="fresh_holdout_v5", phase_tag="phase4_core10", verify_git_head=False)

    # Even if packet was built with clean zero-activity placeholder, tampering `execution_wall_time_s=4.0` before scoring MUST fail with ZERO seal!
    dyn_ns_clean = dict(dyn_ns_time, execution_wall_time_s=0.0)
    (act_dir / "cell_result.json").write_text(json.dumps(dyn_ns_clean), encoding="utf-8")
    bench_v50.build_blind_packet_v50(d_act, tier="fresh_holdout_v5", phase_tag="phase4_core10", verify_git_head=False)
    bdir_act = d_act / "blind_audit" / "phase4_core10"
    vp_act = bdir_act / "verdicts.json"
    vp_act.write_text(json.dumps({"verdicts": []}), encoding="utf-8")
    seal_act = bdir_act / "adjudication_seal.json"
    (act_dir / "cell_result.json").write_text(json.dumps(dyn_ns_time), encoding="utf-8")
    with pytest.raises(ValueError, match="zero activity"):
        bench_v50.seal_and_unblind_verdicts_v50(
            d_act, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_act, verify_git_head=False
        )
    assert not seal_act.exists()

    # 5c. Explicit `not_started` static record with `wall_time_s=4.0` OR `rmb=0.1` MUST be rejected at packet build & scoring with ZERO seal!
    (act_dir / "cell_result.json").write_text(json.dumps(dyn_ns_clean), encoding="utf-8")
    st_dir_act = d_act / "static_zero_cost"
    st_dir_act.mkdir(parents=True)
    for bad_static_field, bad_static_val in (("wall_time_s", 4.0), ("rmb", 0.1), ("compiled_cleanly", True)):
        bad_st_cell = {
            "cell_id": "C3_c_alpha__static__gcc_fanalyzer",
            "snapshot_id": "C3_c_alpha",
            "arm": "static_gcc_fanalyzer",
            "status": "not_started",
            "findings": [],
            bad_static_field: bad_static_val,
        }
        (st_dir_act / "static_results_fresh_holdout_v5.json").write_text(
            json.dumps({"cells": {"C3_c_alpha__static__gcc_fanalyzer": bad_st_cell}}), encoding="utf-8"
        )
        with pytest.raises(ValueError, match="explicit unstarted status"):
            bench_v50.build_blind_packet_v50(
                d_act, tier="fresh_holdout_v5", phase_tag="phase4_core10", include_static=True, verify_git_head=False
            )
        # Also verify scorer rejects when static file is tampered after clean packet creation!
        clean_st_cell = {
            "cell_id": "C3_c_alpha__static__gcc_fanalyzer",
            "snapshot_id": "C3_c_alpha",
            "arm": "static_gcc_fanalyzer",
            "status": "not_started",
            "findings": [],
            "wall_time_s": 0.0,
            "rmb": 0.0,
        }
        (st_dir_act / "static_results_fresh_holdout_v5.json").write_text(
            json.dumps({"cells": {"C3_c_alpha__static__gcc_fanalyzer": clean_st_cell}}), encoding="utf-8"
        )
        bench_v50.build_blind_packet_v50(
            d_act, tier="fresh_holdout_v5", phase_tag="phase4_core10", include_static=True, verify_git_head=False
        )
        (st_dir_act / "static_results_fresh_holdout_v5.json").write_text(
            json.dumps({"cells": {"C3_c_alpha__static__gcc_fanalyzer": bad_st_cell}}), encoding="utf-8"
        )
        with pytest.raises(ValueError, match="explicit unstarted status"):
            bench_v50.seal_and_unblind_verdicts_v50(
                d_act, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_act, verify_git_head=False
            )
        assert not seal_act.exists()

    # 5d. Round-10 G3-06C-B: All 4 production `BailianRmbMeteringProxy.summary()` token counters
    #     (`uncached_in_tokens`, `cached_in_tokens`, `total_in_tokens`, `out_tokens`) individually and combined
    #     MUST be rejected on BOTH dynamic and static `not_started` records at packet build & scoring with ZERO seal!
    prod_tok_cases = [
        {"uncached_in_tokens": 12},
        {"cached_in_tokens": 8},
        {"total_in_tokens": 20},
        {"out_tokens": 5},
        {"uncached_in_tokens": 12, "cached_in_tokens": 8, "total_in_tokens": 20, "out_tokens": 5},
    ]
    clean_st_doc_r10 = {
        "cells": {
            "C3_c_alpha__static__gcc_fanalyzer": {
                "cell_id": "C3_c_alpha__static__gcc_fanalyzer",
                "snapshot_id": "C3_c_alpha",
                "arm": "static_gcc_fanalyzer",
                "status": "not_started",
                "findings": [],
                "wall_time_s": 0.0,
                "rmb": 0.0,
            }
        }
    }
    for tok_patch in prod_tok_cases:
        # Dynamic `not_started` with production proxy token counters
        (st_dir_act / "static_results_fresh_holdout_v5.json").write_text(json.dumps(clean_st_doc_r10), encoding="utf-8")
        bad_dyn = dict(
            dyn_ns_clean,
            proxy={"cell_rmb": 0.0, "forwarded_requests": 0, **tok_patch},
        )
        (act_dir / "cell_result.json").write_text(json.dumps(bad_dyn), encoding="utf-8")
        with pytest.raises(ValueError, match="zero activity"):
            bench_v50.build_blind_packet_v50(
                d_act, tier="fresh_holdout_v5", phase_tag="phase4_core10", include_static=True, verify_git_head=False
            )
        # Clean packet -> tamper dynamic proxy token counters -> scorer MUST reject with ZERO seal!
        (act_dir / "cell_result.json").write_text(json.dumps(dyn_ns_clean), encoding="utf-8")
        bench_v50.build_blind_packet_v50(
            d_act, tier="fresh_holdout_v5", phase_tag="phase4_core10", include_static=True, verify_git_head=False
        )
        (act_dir / "cell_result.json").write_text(json.dumps(bad_dyn), encoding="utf-8")
        with pytest.raises(ValueError, match="zero activity"):
            bench_v50.seal_and_unblind_verdicts_v50(
                d_act, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_act, verify_git_head=False
            )
        assert not seal_act.exists()

        # Static `not_started` with production proxy token counters
        (act_dir / "cell_result.json").write_text(json.dumps(dyn_ns_clean), encoding="utf-8")
        bad_st_tok = {
            "cells": {
                "C3_c_alpha__static__gcc_fanalyzer": {
                    "cell_id": "C3_c_alpha__static__gcc_fanalyzer",
                    "snapshot_id": "C3_c_alpha",
                    "arm": "static_gcc_fanalyzer",
                    "status": "not_started",
                    "findings": [],
                    "wall_time_s": 0.0,
                    "rmb": 0.0,
                    "proxy": dict(tok_patch),
                }
            }
        }
        (st_dir_act / "static_results_fresh_holdout_v5.json").write_text(json.dumps(bad_st_tok), encoding="utf-8")
        with pytest.raises(ValueError, match="zero activity"):
            bench_v50.build_blind_packet_v50(
                d_act, tier="fresh_holdout_v5", phase_tag="phase4_core10", include_static=True, verify_git_head=False
            )
        (st_dir_act / "static_results_fresh_holdout_v5.json").write_text(json.dumps(clean_st_doc_r10), encoding="utf-8")
        bench_v50.build_blind_packet_v50(
            d_act, tier="fresh_holdout_v5", phase_tag="phase4_core10", include_static=True, verify_git_head=False
        )
        (st_dir_act / "static_results_fresh_holdout_v5.json").write_text(json.dumps(bad_st_tok), encoding="utf-8")
        with pytest.raises(ValueError, match="zero activity"):
            bench_v50.seal_and_unblind_verdicts_v50(
                d_act, tier="fresh_holdout_v5", phase_tag="phase4_core10", verdicts_path=vp_act, verify_git_head=False
            )
        assert not seal_act.exists()

    # 5e. Round-11 G3-06C-C end-to-end: mixed-case rejections & same-line multi-directives MUST publish ZERO score & ZERO seal!
    (act_dir / "cell_result.json").write_text(json.dumps(dyn_ns_clean), encoding="utf-8")
    (st_dir_act / "static_results_fresh_holdout_v5.json").write_text(json.dumps(clean_st_doc_r10), encoding="utf-8")
    bench_v50.build_blind_packet_v50(
        d_act, tier="fresh_holdout_v5", phase_tag="phase4_core10", include_static=True, verify_git_head=False
    )
    scores_act = bdir_act / "unblinded_scores.json"
    if scores_act.exists():
        scores_act.unlink()
    if seal_act.exists():
        seal_act.unlink()
    for bad_nm, bad_body in (
        ("mixed_case.txt", "Verdict: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n"),
        ("comment_mixed.txt", "<!-- Verdict: REVISIONS_REQUIRED -->\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n"),
        ("multi_line.txt", "VERDICT: BLIND_VERDICTS_VERIFIED | VERDICT: DENIED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n"),
        ("angle_bracket.txt", "<Verdict: REVISIONS_REQUIRED>Verdict: TP\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n"),
        ("html_attr.txt", '<span title="Verdict: REVISIONS_REQUIRED">Verdict: TP</span>\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n'),
        ("doctype_decl.txt", '<!DOCTYPE html PUBLIC "Verdict: REVISIONS_REQUIRED">Verdict: TP\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n'),
        ("soft_break_colon.txt", "VERDICT\n: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n"),
        ("nbsp_u00a0_colon.txt", "VERDICT\u00a0: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n"),
        ("nnbsp_u202f_colon.txt", "VERDICT\u202f: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n"),
        ("nbsp_entity_colon.txt", "VERDICT&nbsp;: REVISIONS_REQUIRED\n\nVERDICT: BLIND_VERDICTS_VERIFIED\n"),
    ):
        rp_bad = bdir_act / bad_nm
        rp_bad.write_text(bad_body, encoding="utf-8")
        with pytest.raises(RuntimeError, match="non-unanimous"):
            bench_v50.seal_and_unblind_verdicts_v50(
                d_act,
                tier="fresh_holdout_v5",
                phase_tag="phase4_core10",
                verdicts_path=vp_act,
                codex_review_path=rp_bad,
                verify_git_head=False,
            )
        assert not scores_act.exists()
        assert not seal_act.exists()
