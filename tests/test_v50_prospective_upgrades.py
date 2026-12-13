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
