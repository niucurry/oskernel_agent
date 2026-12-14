"""Formal Prospective Two-Tier Paper Benchmark Runner for OS Kernel Static Defect Audit (v5.0).

Implements the Codex 6.3 (`gpt-6.3-astra`) locked evaluation protocol across:
  - Tier-1 (`dev20`): Historical 20-snapshot longitudinal & calibration baseline (100% read-only archive preserved).
  - Tier-2 (`fresh_holdout_v5`): 22 unseen target-disjoint snapshots constructed and SHA-256-sealed strictly
    AFTER Phase 1 code freeze (`v50_code_freeze_seal.json`), loaded dynamically from
    `<out_root>/sealed_manifests/fresh_holdout_v5_specs.json` so zero code edits occur post-freeze.

Seven Dynamic Arms (under an identical outer resource envelope: `max_requests=64`, `timeout_s=540`,
`max_output_tokens_cap=6144`, `disable_thinking=True`, `cell_cap_rmb=5.00` [flash] / `15.00` [flagship])
+ Zero-Cost Static Comparators:
  1. `v50_full`: Canonical `AuditPipelineConfig.v5_default()` (Pillars A + B + C enabled).
  2. `v42_full`: Frozen `v4.2` library baseline executed in an isolated child Python subprocess importing
     `oskernel_agent` strictly from a read-only git worktree @ `7493d7f7e66b324ec30662dfa536d042f20fd5c5`.
  3. `v50_ablation_no_gapverify_reach`: RQ3-A Pillar B ablation (Pillars A & C identical to `v50_full`).
  4. `v50_ablation_unsym_stage2`: RQ3-B Pillar C package ablation (Pillars A & B identical to `v50_full`).
  5. `claudecode_native`: Claude Code 2.1.337 safe-mode restricted read-only (`Read,Grep,Glob`, no `--bare`).
  6. `opencode_mcp_nav8`: OpenCode 1.14.48 + 8 read-only navigation MCP tools (`OSKERNEL_MCP_NAVIGATION_ONLY=1`).
  7. `opencode_native`: OpenCode 1.14.48 native read-only baseline.
  8. `static_baselines`: Zero-cost GCC 16 `-fanalyzer` (C) & Cargo Clippy (Rust), plus `RepoAudit` status.
"""
from __future__ import annotations

import argparse
import contextlib
import dataclasses
import hashlib
import html.parser
import json
import math
import os
import posixpath
import random
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

AGENT_DIR = Path(__file__).resolve().parents[2]
WORKSPACE_ROOT = AGENT_DIR.parent
KERNELS_ROOT = WORKSPACE_ROOT / "benchmarks" / "kernels"
RESULTS_ROOT = WORKSPACE_ROOT / "benchmarks" / "results" / "s1-m1-stability-20261129"
HISTORICAL_DEV20_ROOT = RESULTS_ROOT / "phase8_paper_benchmark_20261210"
DEFAULT_OUT_ROOT = RESULTS_ROOT / "phase9_paper_benchmark_v50_20261213"
DEFAULT_V42_WORKTREE_DIR = RESULTS_ROOT / "_v42_frozen_worktree_7493d7f7"

PYVENV_PYTHON = Path("/home/niu/.cache/oskernel_pilot_env/pyvenv/bin/python")
OPENCODE_BIN = Path("/home/niu/.cache/oskernel_pilot_env/npm/node_modules/.bin/opencode")
CLAUDE_BIN = Path("/home/niu/.cache/oskernel_pilot_env/npm/node_modules/.bin/claude")
CARGO_BIN = Path.home() / ".cargo" / "bin" / "cargo"

SRC_DIR = AGENT_DIR / "src"
EXP_DIR = Path(__file__).resolve().parent

_HOST_IMPORTS_CACHE: dict[str, Any] = {}


def _get_host_pipeline_symbols() -> tuple[Any, Any]:
    """Lazily import v5.0 `AuditPipelineConfig` and `semantic_pipeline_config_diff` for host-process orchestration only.

    NEVER called inside `internal_worker` subprocesses so `v42_full` can bind `sys.path[0]` strictly
    to the frozen read-only v4.2 worktree before any `oskernel_agent` module is imported (G3-01).
    """
    if "AuditPipelineConfig" not in _HOST_IMPORTS_CACHE:
        if str(SRC_DIR) not in sys.path:
            sys.path.insert(0, str(SRC_DIR))
        from oskernel_agent.audit.pipeline import AuditPipelineConfig, semantic_pipeline_config_diff

        _HOST_IMPORTS_CACHE["AuditPipelineConfig"] = AuditPipelineConfig
        _HOST_IMPORTS_CACHE["semantic_pipeline_config_diff"] = semantic_pipeline_config_diff
    return _HOST_IMPORTS_CACHE["AuditPipelineConfig"], _HOST_IMPORTS_CACHE["semantic_pipeline_config_diff"]


def _get_legacy_v42() -> Any:
    """Lazily import historical `run_paper_benchmark_v42` helper utilities for host-process orchestration only."""
    if "legacy_v42" not in _HOST_IMPORTS_CACHE:
        if str(SRC_DIR) not in sys.path:
            sys.path.insert(0, str(SRC_DIR))
        if str(EXP_DIR) not in sys.path:
            sys.path.insert(0, str(EXP_DIR))
        import run_paper_benchmark_v42 as legacy_v42_mod

        _HOST_IMPORTS_CACHE["legacy_v42"] = legacy_v42_mod
    return _HOST_IMPORTS_CACHE["legacy_v42"]

# Conservative upper-bound Bailian RMB tariffs (RMB per 1M tokens, strictly >= pay-as-you-go rates).
BAILIAN_CONSERVATIVE_RMB_PER_M: dict[str, dict[str, float]] = {
    "deepseek-v4.1-flash": {"uncached_in": 2.00, "cached_in": 0.40, "out": 8.00},
    "qwen3.8-flash": {"uncached_in": 1.20, "cached_in": 0.25, "out": 4.80},
    "qwen3.7-plus": {"uncached_in": 2.40, "cached_in": 0.48, "out": 9.60},
    "deepseek-v4-pro": {"uncached_in": 12.00, "cached_in": 2.40, "out": 24.00},
    "qwen4-max": {"uncached_in": 10.00, "cached_in": 2.00, "out": 30.00},
    "qwen3.8-max": {"uncached_in": 12.00, "cached_in": 2.40, "out": 36.00},
}

DEFAULT_GLOBAL_CAP_RMB = 600.0
FLASH_CELL_CAP_RMB = 5.00
FLAGSHIP_CELL_CAP_RMB = 15.00
UNIFORM_MAX_REQUESTS = 64
UNIFORM_MAX_OUTPUT_TOKENS = 6144
INTERNAL_STAGE2_MAX_COMPLETION_TOKENS = 2048
UNIFORM_CELL_WALL_TIMEOUT_S = 540
PROXY_UPSTREAM_SOCKET_TIMEOUT_S = 210

BAILIAN_OPENAI_UPSTREAM = "https://dashscope.aliyuncs.com/compatible-mode/v1"
BAILIAN_ANTHROPIC_UPSTREAM = "https://dashscope.aliyuncs.com/apps/anthropic/v1"

FROZEN_V42_GIT_COMMIT = "7493d7f7e66b324ec30662dfa536d042f20fd5c5"
FORBIDDEN_HINT_TOKENS = ("SEED", "BUG", "TODO", "FIXME", "INJECT", "CVE")

CANONICAL_CELL_STATUSES: frozenset[str] = frozenset({
    "completed",
    "capped_requests",
    "capped_rmb",
    "timeout",
    "parse_failed",
    "cli_error",
    "partial_shard_failure",
    "partial_stage2_failure",
    "provider_billing_error",
    "compile_unavailable",
})

REPOAUDIT_STATUS = {
    "status": "environment_incompatible_py314_treesitter_pin",
    "reason": (
        "PurCL/RepoAudit pins `tree-sitter>=0.20.0,<0.22.0` in requirements.txt and calls removed "
        "`Language.build_library` in lib/build.py:54, plus requires `torch` and `transformers`. "
        "Host environment has Python 3.14.10 only; legacy tree-sitter<0.22 has no cp314 wheel."
    ),
}
SKIP_DIR_NAMES = frozenset({
    ".git",
    ".github",
    "target",
    "build",
    "tests",
    "examples",
    "doc",
    "docs",
    "regression-tests",
    "tools",
    "History.txt",
    "CHANGELOG.md",
    "user",
})

ALL_DYNAMIC_ARMS: tuple[str, ...] = (
    "v50_full",
    "v42_full",
    "v50_ablation_no_gapverify_reach",
    "v50_ablation_unsym_stage2",
    "claudecode_native",
    "opencode_mcp_nav8",
    "opencode_native",
)
PRIMARY_6_DYNAMIC_ARMS: tuple[str, ...] = (
    "v50_full",
    "v42_full",
    "v50_ablation_no_gapverify_reach",
    "claudecode_native",
    "opencode_mcp_nav8",
    "opencode_native",
)
ALL_ARMS: tuple[str, ...] = ALL_DYNAMIC_ARMS + ("static_baselines",)
INTERNAL_PIPELINE_ARMS: tuple[str, ...] = (
    "v50_full",
    "v42_full",
    "v50_ablation_no_gapverify_reach",
    "v50_ablation_unsym_stage2",
)

DEV20_CALIBRATION_5_SNAPSHOTS: tuple[str, ...] = (
    "C1_c_beta",
    "C2_rust_alpha",
    "B3_beta",
    "B3_alpha",
    "A5_sc7_slab_loop",
)


# ---------------------------------------------------------------------------
# Low-level IO, Hashing & Zero-Secret Bailian Config Utilities
# ---------------------------------------------------------------------------


def _write_json(path: Path, data: Any, *, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    tmp = path.with_suffix(f"{path.suffix}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        tmp.write_text(payload, encoding="utf-8")
        if mode is not None:
            try:
                tmp.chmod(mode)
            except OSError:
                pass
        tmp.replace(path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _canonical_json_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return _sha256_bytes(raw)


def _append_jsonl(path: Path, lock: threading.Lock, record: dict[str, Any], secret: str = "") -> None:
    text = json.dumps(record, ensure_ascii=False)
    if secret:
        text = text.replace(secret, "[REDACTED]")
    with lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        fresh = not path.exists()
        with path.open("a", encoding="utf-8") as f:
            f.write(text + "\n")
        if fresh:
            try:
                path.chmod(0o600)
            except OSError:
                pass


def _is_allowed_bailian_url(url: str) -> bool:
    low = url.lower()
    return (
        ("dashscope.aliyuncs.com" in low or "maas.aliyuncs.com" in low)
        and "api.deepseek.com" not in low
    )


def _load_bailian_upstreams(config_path: Path | None = None) -> tuple[str, str]:
    p = config_path or (AGENT_DIR / "config.toml")
    if not p.exists():
        return BAILIAN_OPENAI_UPSTREAM, BAILIAN_ANTHROPIC_UPSTREAM
    cfg = tomllib.loads(p.read_text(encoding="utf-8"))
    api = cfg.get("api") or {}
    base_url = str(api.get("base_url") or BAILIAN_OPENAI_UPSTREAM).strip().rstrip("/")
    if not _is_allowed_bailian_url(base_url):
        raise RuntimeError(f"Refusing non-Bailian endpoint: {base_url}")
    parsed = urllib.parse.urlsplit(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return base_url, f"{origin}/apps/anthropic/v1"


def _load_bailian_key_and_channel(config_path: Path | None = None) -> tuple[str, str]:
    """Load Bailian key & sanitized billing channel label (`bailian_token_plan` or `bailian_payg`)."""
    p = config_path or (AGENT_DIR / "config.toml")
    cfg = tomllib.loads(p.read_text(encoding="utf-8"))
    api = cfg["api"]
    base_url = str(api.get("base_url") or "")
    key = str(api.get("key") or "").strip()
    if not _is_allowed_bailian_url(base_url):
        raise RuntimeError(f"Refusing non-Bailian endpoint: {base_url}")
    if not key:
        raise RuntimeError(f"Missing Bailian API credential in {p}")
    # Classify channel without ever logging or storing any credential substring/prefix.
    channel = "bailian_token_plan" if "coding" in base_url.lower() or len(key) >= 24 else "bailian_payg"
    return key, channel


def default_cell_cap_rmb_for_model(model: str) -> float:
    return FLASH_CELL_CAP_RMB if "flash" in model.lower() else FLAGSHIP_CELL_CAP_RMB


def _rmb_cost_for_tokens(model: str, uncached_in: int, cached_in: int, out_tokens: int) -> float:
    rates = BAILIAN_CONSERVATIVE_RMB_PER_M.get(
        model, {"uncached_in": 12.00, "cached_in": 2.40, "out": 36.00}
    )
    return (
        max(0, uncached_in) * rates["uncached_in"] / 1_000_000.0
        + max(0, cached_in) * rates["cached_in"] / 1_000_000.0
        + max(0, out_tokens) * rates["out"] / 1_000_000.0
    )


# ---------------------------------------------------------------------------
# Fail-Fast GlobalRmbLedger & In-Flight Reservation BailianRmbMeteringProxy (U7)
# ---------------------------------------------------------------------------


def _strict_nonneg_int(val: Any) -> int | None:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        return None
    return int(val)


def _strict_optional_nonneg_int(mapping: dict[str, Any], key: str) -> int | None:
    """Return 0 ONLY when `key` is omitted; reject explicit `null`/bool/float/str/negatives (G3-02)."""
    if key not in mapping:
        return 0
    return _strict_nonneg_int(mapping[key])


def _validate_positive_finite_rmb(val: Any, name: str) -> float:
    """Reject booleans, non-numeric values, NaN/Inf, and non-positive RMB caps (G3-05)."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be a positive finite number, got {val!r}")
    fval = float(val)
    if not math.isfinite(fval) or fval <= 0.0:
        raise ValueError(f"{name} must be a positive finite number, got {val!r}")
    return fval


def _validate_positive_int(val: Any, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
        raise ValueError(f"{name} must be a positive integer >= 1, got {val!r}")
    return int(val)


def _finite_floats_match(a: Any, b: Any, tol: float = 1e-6) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return False
    if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
        return False
    fa, fb = float(a), float(b)
    if not (math.isfinite(fa) and math.isfinite(fb)):
        return False
    return abs(fa - fb) <= tol


def _strict_finite_epoch_s(val: Any, *, field_name: str) -> float:
    """Require a finite numeric UNIX timestamp within valid temporal bounds (rejecting NaN/Inf/str/bool, G3-04)."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise RuntimeError(f"Invalid or missing numeric timestamp `{field_name}`: {val!r}")
    fval = float(val)
    if not math.isfinite(fval) or not (1_700_000_000.0 < fval < 4_102_444_800.0):
        raise RuntimeError(f"Non-finite or out-of-range timestamp `{field_name}`: {val!r}")
    return fval


class GlobalRmbLedger:
    """Thread-safe persistent global and per-phase RMB spend & reservation tracker (single-process only)."""

    def __init__(
        self,
        path: Path,
        *,
        global_cap_rmb: float = DEFAULT_GLOBAL_CAP_RMB,
        phase_name: str = "dev_calibration",
        phase_cap_rmb: float | None = None,
        billing_channel: str = "bailian_token_plan",
    ) -> None:
        self.path = path
        self.global_cap_rmb = _validate_positive_finite_rmb(global_cap_rmb, "global_cap_rmb")
        self.phase_name = str(phase_name)
        self.phase_cap_rmb = (
            _validate_positive_finite_rmb(phase_cap_rmb, "phase_cap_rmb")
            if phase_cap_rmb is not None
            else None
        )
        self.billing_channel = str(billing_channel)
        self._lock = threading.Lock()
        self.inflight_reserved_rmb: float = 0.0
        self.data = self._load()

    def _load(self) -> dict[str, Any]:
        if self.path.exists():
            try:
                raw_txt = self.path.read_text(encoding="utf-8")
                d = json.loads(raw_txt)
            except Exception as exc:
                raise RuntimeError(
                    f"Corrupt existing GlobalRmbLedger JSON at {self.path}; refusing silent reset to 0.0: {exc}"
                ) from exc
            if not isinstance(d, dict):
                raise RuntimeError(
                    f"Corrupt existing GlobalRmbLedger root type at {self.path}: expected dict, got {type(d).__name__}"
                )
            d.setdefault("billing_channel", self.billing_channel)
            d.setdefault("global_cap_rmb", self.global_cap_rmb)
            d.setdefault("phase_caps_rmb", {})
            d.setdefault("total_rmb", 0.0)
            d.setdefault("phase_totals_rmb", {})
            d.setdefault("cells", {})
            d.setdefault("events", [])
            return d
        return {
            "billing_channel": self.billing_channel,
            "global_cap_rmb": self.global_cap_rmb,
            "phase_caps_rmb": {},
            "total_rmb": 0.0,
            "phase_totals_rmb": {},
            "cells": {},
            "events": [],
        }

    def _total_rmb_unlocked(self) -> float:
        return float(self.data.get("total_rmb") or 0.0)

    def _phase_rmb_unlocked(self, phase_name: str | None = None) -> float:
        pname = phase_name or self.phase_name
        return float((self.data.get("phase_totals_rmb") or {}).get(pname) or 0.0)

    def total_rmb(self) -> float:
        with self._lock:
            return self._total_rmb_unlocked()

    def phase_rmb(self, phase_name: str | None = None) -> float:
        with self._lock:
            return self._phase_rmb_unlocked(phase_name)

    def remaining_rmb(self) -> float:
        with self._lock:
            rem_global = max(0.0, self.global_cap_rmb - self._total_rmb_unlocked() - self.inflight_reserved_rmb)
            if self.phase_cap_rmb is not None:
                rem_phase = max(0.0, self.phase_cap_rmb - self._phase_rmb_unlocked() - self.inflight_reserved_rmb)
                return min(rem_global, rem_phase)
            return rem_global

    def _record_spend_unlocked(
        self,
        cell_id: str,
        model: str,
        uncached_in: int,
        cached_in: int,
        out_tokens: int,
        rmb: float,
        *,
        usage_unresolved: bool = False,
        settlement_overrun_rmb: float = 0.0,
    ) -> float:
        self.data["billing_channel"] = self.billing_channel
        self.data["global_cap_rmb"] = self.global_cap_rmb
        if self.phase_cap_rmb is not None:
            self.data.setdefault("phase_caps_rmb", {})[self.phase_name] = self.phase_cap_rmb
        self.data["total_rmb"] = round(self._total_rmb_unlocked() + float(rmb), 6)
        ptot = self.data.setdefault("phase_totals_rmb", {})
        ptot[self.phase_name] = round(float(ptot.get(self.phase_name) or 0.0) + float(rmb), 6)
        c = self.data["cells"].setdefault(
            cell_id,
            {
                "phase": self.phase_name,
                "model": model,
                "requests": 0,
                "uncached_in": 0,
                "cached_in": 0,
                "out_tokens": 0,
                "rmb": 0.0,
                "unresolved_usage_requests": 0,
                "settlement_overrun_rmb": 0.0,
            },
        )
        c["requests"] += 1
        c["uncached_in"] += int(uncached_in)
        c["cached_in"] += int(cached_in)
        c["out_tokens"] += int(out_tokens)
        c["rmb"] = round(float(c["rmb"]) + float(rmb), 6)
        if usage_unresolved:
            c["unresolved_usage_requests"] = int(c.get("unresolved_usage_requests") or 0) + 1
        if settlement_overrun_rmb > 0.0:
            c["settlement_overrun_rmb"] = round(
                float(c.get("settlement_overrun_rmb") or 0.0) + float(settlement_overrun_rmb), 6
            )
        _write_json(self.path, self.data)
        return float(self.data["total_rmb"])

    def record_spend(
        self,
        cell_id: str,
        model: str,
        uncached_in: int,
        cached_in: int,
        out_tokens: int,
        rmb: float,
        *,
        usage_unresolved: bool = False,
        settlement_overrun_rmb: float = 0.0,
    ) -> float:
        with self._lock:
            return self._record_spend_unlocked(
                cell_id,
                model,
                uncached_in,
                cached_in,
                out_tokens,
                rmb,
                usage_unresolved=usage_unresolved,
                settlement_overrun_rmb=settlement_overrun_rmb,
            )


_OPENAI_CACHE_HIT_KEYS: tuple[str, ...] = (
    "prompt_cache_hit_tokens",
    "cached_tokens",
    "cache_read_tokens",
    "cache_read_input_tokens",
)
_OPENAI_CACHE_CREATION_KEYS: tuple[str, ...] = (
    "cache_creation_tokens",
    "cache_creation_input_tokens",
)
_OPENAI_CACHE_MISS_KEYS: tuple[str, ...] = ("prompt_cache_miss_tokens",)
_OPENAI_UNCACHED_KEYS: tuple[str, ...] = ("uncached_tokens",)


def _validate_openai_usage_dict(u: Any) -> dict[str, int] | None:
    """Strictly validate an OpenAI `usage` dictionary (no null/impossible counts, exact totals & cache bounds, G3-02)."""
    if not isinstance(u, dict):
        return None
    prompt_tok = _strict_nonneg_int(u.get("prompt_tokens"))
    comp_tok = _strict_nonneg_int(u.get("completion_tokens"))
    if prompt_tok is None or comp_tok is None:
        return None
    total_expected = prompt_tok + comp_tok
    if "total_tokens" in u:
        tot_tok = _strict_nonneg_int(u["total_tokens"])
        if tot_tok is None or tot_tok != total_expected:
            return None

    present_cache_vals: list[int] = []
    present_cc_vals: list[int] = []
    present_pcm_vals: list[int] = []
    present_uncached_vals: list[int] = []

    if "prompt_tokens_details" in u:
        details = u["prompt_tokens_details"]
        if not isinstance(details, dict):
            return None
        for dk, dv in details.items():
            dv_i = _strict_nonneg_int(dv)
            if dv_i is None or dv_i > prompt_tok:
                return None
        prompt_mod_sum = sum(
            int(details[k]) for k in ("audio_tokens", "text_tokens", "image_tokens") if k in details
        )
        if prompt_mod_sum > prompt_tok:
            return None
        for ck in _OPENAI_CACHE_HIT_KEYS:
            if ck in details:
                present_cache_vals.append(int(details[ck]))
        for cck in _OPENAI_CACHE_CREATION_KEYS:
            if cck in details:
                present_cc_vals.append(int(details[cck]))
        for mk in _OPENAI_CACHE_MISS_KEYS:
            if mk in details:
                present_pcm_vals.append(int(details[mk]))
        for uk in _OPENAI_UNCACHED_KEYS:
            if uk in details:
                present_uncached_vals.append(int(details[uk]))

    for ck in _OPENAI_CACHE_HIT_KEYS:
        if ck in u:
            v_c = _strict_nonneg_int(u[ck])
            if v_c is None or v_c > prompt_tok:
                return None
            present_cache_vals.append(v_c)

    for cck in _OPENAI_CACHE_CREATION_KEYS:
        if cck in u:
            v_cc = _strict_nonneg_int(u[cck])
            if v_cc is None or v_cc > prompt_tok:
                return None
            present_cc_vals.append(v_cc)

    for mk in _OPENAI_CACHE_MISS_KEYS:
        if mk in u:
            pcm_top = _strict_nonneg_int(u[mk])
            if pcm_top is None or pcm_top > prompt_tok:
                return None
            present_pcm_vals.append(pcm_top)

    for uk in _OPENAI_UNCACHED_KEYS:
        if uk in u:
            unc_top = _strict_nonneg_int(u[uk])
            if unc_top is None or unc_top > prompt_tok:
                return None
            present_uncached_vals.append(unc_top)

    if len(set(present_cache_vals)) > 1 or len(set(present_cc_vals)) > 1:
        return None
    if len(set(present_pcm_vals)) > 1 or len(set(present_uncached_vals)) > 1:
        return None

    # Conservative rule (G3-02): NEVER infer a cache-hit discount without an explicit cache-hit counter!
    cached_tok = present_cache_vals[0] if present_cache_vals else 0
    cc_tok = present_cc_vals[0] if present_cc_vals else 0
    if cached_tok + cc_tok > prompt_tok:
        return None
    if present_pcm_vals:
        pcm = present_pcm_vals[0]
        if cached_tok + pcm != prompt_tok:
            return None
    if present_uncached_vals:
        unc_v = present_uncached_vals[0]
        if cached_tok + cc_tok + unc_v != prompt_tok:
            return None

    if "completion_tokens_details" in u:
        cdet = u["completion_tokens_details"]
        if not isinstance(cdet, dict):
            return None
        for ck, cv in cdet.items():
            cv_i = _strict_nonneg_int(cv)
            if cv_i is None or cv_i > comp_tok:
                return None
        if (
            "text_tokens" in cdet
            and "accepted_prediction_tokens" in cdet
            and int(cdet["accepted_prediction_tokens"]) > int(cdet["text_tokens"])
        ):
            return None
        visible_text_lb = max(
            int(cdet.get("text_tokens", 0)),
            int(cdet.get("accepted_prediction_tokens", 0)),
        )
        comp_disjoint_sum = (
            visible_text_lb
            + int(cdet.get("rejected_prediction_tokens", 0))
            + int(cdet.get("reasoning_tokens", 0))
            + int(cdet.get("audio_tokens", 0))
        )
        if comp_disjoint_sum > comp_tok:
            return None

    for uk, uv in u.items():
        if str(uk).endswith("_tokens"):
            uv_i = _strict_nonneg_int(uv)
            if uv_i is None:
                return None
            if uk == "input_tokens" and uv_i != prompt_tok:
                return None
            if uk == "output_tokens" and uv_i != comp_tok:
                return None
            if uv_i > total_expected:
                return None

    if cached_tok > prompt_tok:
        return None
    return {
        "uncached_in": prompt_tok - cached_tok,
        "cached_in": cached_tok,
        "out": comp_tok,
    }


def _parse_openai_usage_strict_v5(resp_bytes: bytes, is_sse: bool) -> dict[str, int] | None:
    """Strictly validate complete OpenAI usage (cache bounds, all-choice completion, dangling headers, G3-02)."""
    try:
        text = resp_bytes.decode("utf-8", errors="replace").strip()
        if not text:
            return None
        if is_sse:
            saw_finish = False
            saw_done = False
            observed_choices: set[int] = set()
            finished_choices: set[int] = set()
            parsed_u: dict[str, int] | None = None
            pending_event: str | None = None
            for raw_ln in text.splitlines():
                ln = raw_ln.strip()
                if not ln:
                    if pending_event is not None:
                        return None
                    continue
                if ln.startswith(":"):
                    continue
                if ln.startswith(("id:", "retry:")):
                    if saw_done:
                        return None
                    continue
                if ln.startswith("event:"):
                    if saw_done or pending_event is not None:
                        return None
                    ev_nm = ln[6:].strip()
                    if not ev_nm or ev_nm == "error":
                        return None
                    pending_event = ev_nm
                    continue
                if not ln.startswith("data:"):
                    return None
                if saw_done:
                    return None
                pending_event = None
                payload_s = ln[5:].strip()
                if payload_s == "[DONE]":
                    if not (bool(observed_choices) and observed_choices == finished_choices and parsed_u is not None):
                        return None
                    saw_done = True
                    continue
                try:
                    chunk = json.loads(payload_s)
                except ValueError:
                    return None
                if not isinstance(chunk, dict) or chunk.get("error") is not None:
                    return None
                if "choices" in chunk:
                    choices = chunk["choices"]
                    if not isinstance(choices, list):
                        return None
                    # Reject ANY choice chunk arriving after terminal `usage` was already reported!
                    if parsed_u is not None and len(choices) > 0:
                        return None
                    for ch in choices:
                        if not isinstance(ch, dict):
                            return None
                        cidx = ch.get("index", 0)
                        if isinstance(cidx, bool) or not isinstance(cidx, int) or cidx < 0:
                            return None
                        if "delta" in ch and ch["delta"] is not None and not isinstance(ch["delta"], dict):
                            return None
                        fr = ch.get("finish_reason")
                        if cidx in finished_choices:
                            # Finished choice MUST NEVER emit another finish_reason OR any post-finish content!
                            if fr is not None:
                                return None
                            delta = ch.get("delta")
                            if delta is not None and bool(delta):
                                return None
                            if ch.get("message") is not None or ch.get("text") is not None or ch.get("logprobs") is not None:
                                return None
                        observed_choices.add(cidx)
                        if fr is not None:
                            if not isinstance(fr, str) or not fr.strip():
                                return None
                            finished_choices.add(cidx)
                            saw_finish = True
                if "usage" in chunk:
                    if chunk["usage"] is None:
                        if parsed_u is not None:
                            return None
                    else:
                        cand_u = _validate_openai_usage_dict(chunk["usage"])
                        if cand_u is None:
                            return None
                        if parsed_u is not None and cand_u != parsed_u:
                            return None
                        parsed_u = cand_u
            if pending_event is not None:
                return None
            if not (saw_done and saw_finish and bool(observed_choices) and observed_choices == finished_choices and parsed_u is not None):
                return None
            return parsed_u

        obj = json.loads(text)
        if not isinstance(obj, dict) or obj.get("error") is not None:
            return None
        if "choices" in obj:
            choices_j = obj["choices"]
            if not isinstance(choices_j, list):
                return None
            for ch in choices_j:
                if not isinstance(ch, dict):
                    return None
                fr_j = ch.get("finish_reason")
                if not isinstance(fr_j, str) or not fr_j.strip():
                    return None
        return _validate_openai_usage_dict(obj.get("usage"))
    except Exception:
        return None


def _validate_anthropic_extra_usage_fields(
    u: dict[str, Any],
    *,
    expected_in: int,
    expected_cc: int,
    expected_cr: int,
    expected_out: int,
) -> bool:
    """Validate optional `total_tokens`, `*_tokens`, `output_tokens_details`, and `cache_creation` consistency (G3-02)."""
    expected_total = expected_in + expected_cc + expected_cr + expected_out
    if "total_tokens" in u:
        tot_a = _strict_nonneg_int(u["total_tokens"])
        if tot_a is None or tot_a != expected_total:
            return False
    for uk, uv in u.items():
        if str(uk).endswith("_tokens"):
            uv_i = _strict_nonneg_int(uv)
            if uv_i is None or uv_i > expected_total:
                return False
    if "output_tokens_details" in u:
        odet = u["output_tokens_details"]
        if not isinstance(odet, dict):
            return False
        out_det_sum = 0
        for ok, ov in odet.items():
            ov_i = _strict_nonneg_int(ov)
            if ov_i is None or ov_i > expected_out:
                return False
            out_det_sum += ov_i
        if out_det_sum > expected_out:
            return False
    if "cache_creation" in u:
        cc_det = u["cache_creation"]
        if not isinstance(cc_det, dict):
            return False
        cc_bucket_sum = 0
        for ck, cv in cc_det.items():
            cv_i = _strict_nonneg_int(cv)
            if cv_i is None or cv_i > expected_cc:
                return False
            cc_bucket_sum += cv_i
        if cc_bucket_sum != expected_cc:
            return False
    return True


def _parse_anthropic_usage_strict_v5(resp_bytes: bytes, is_sse: bool) -> dict[str, int] | None:
    """Strictly validate single-message Anthropic usage (strict SSE lifecycle, totals & blocks, no null counts, G3-02)."""
    try:
        text = resp_bytes.decode("utf-8", errors="replace").strip()
        if not text:
            return None
        if is_sse:
            saw_start = False
            saw_delta_out = False
            saw_stop = False
            start_base_in = 0
            start_cc_in = 0
            start_cr_in = 0
            start_init_out = 0
            in_tok: int | None = None
            cached_tok = 0
            out_tok: int | None = None
            pending_event: str | None = None
            open_content_blocks: set[int] = set()
            closed_content_blocks: set[int] = set()
            for raw_ln in text.splitlines():
                ln = raw_ln.strip()
                if not ln:
                    if pending_event is not None:
                        return None
                    continue
                if ln.startswith(":"):
                    continue
                if ln.startswith(("id:", "retry:")):
                    if saw_stop:
                        return None
                    continue
                if ln.startswith("event:"):
                    if pending_event is not None:
                        return None
                    pending_event = ln[6:].strip()
                    if not pending_event or pending_event == "error":
                        return None
                    if saw_stop and pending_event != "ping":
                        return None
                    continue
                if not ln.startswith("data:"):
                    return None
                payload_s = ln[5:].strip()
                try:
                    ev = json.loads(payload_s)
                except ValueError:
                    return None
                if not isinstance(ev, dict):
                    return None
                ev_type = ev.get("type")
                if not isinstance(ev_type, str) or not ev_type or ev_type == "error":
                    return None
                if pending_event is not None and pending_event != ev_type:
                    return None
                pending_event = None
                if ev_type == "ping":
                    continue
                if saw_stop:
                    return None
                if ev_type == "message_start":
                    if saw_start or saw_delta_out:
                        return None
                    msg = ev.get("message")
                    if not isinstance(msg, dict):
                        return None
                    if "type" in msg and msg["type"] != "message":
                        return None
                    u = msg.get("usage")
                    if not isinstance(u, dict):
                        return None
                    base_in = _strict_nonneg_int(u.get("input_tokens"))
                    cc_in = _strict_optional_nonneg_int(u, "cache_creation_input_tokens")
                    cr_in = _strict_optional_nonneg_int(u, "cache_read_input_tokens")
                    init_out = _strict_optional_nonneg_int(u, "output_tokens")
                    if base_in is None or cc_in is None or cr_in is None or init_out is None:
                        return None
                    if not _validate_anthropic_extra_usage_fields(
                        u,
                        expected_in=base_in,
                        expected_cc=cc_in,
                        expected_cr=cr_in,
                        expected_out=init_out,
                    ):
                        return None
                    start_base_in = base_in
                    start_cc_in = cc_in
                    start_cr_in = cr_in
                    start_init_out = init_out
                    in_tok = base_in + cc_in
                    cached_tok = cr_in
                    saw_start = True
                elif ev_type == "content_block_start":
                    if not saw_start or saw_delta_out:
                        return None
                    if "index" not in ev:
                        return None
                    bidx = _strict_nonneg_int(ev["index"])
                    if bidx is None or bidx in open_content_blocks or bidx in closed_content_blocks:
                        return None
                    if "content_block" in ev and not isinstance(ev["content_block"], dict):
                        return None
                    open_content_blocks.add(bidx)
                elif ev_type == "content_block_delta":
                    if not saw_start or saw_delta_out:
                        return None
                    if "index" not in ev:
                        return None
                    bidx = _strict_nonneg_int(ev["index"])
                    if bidx is None or bidx not in open_content_blocks:
                        return None
                    if "delta" in ev and not isinstance(ev["delta"], dict):
                        return None
                elif ev_type == "content_block_stop":
                    if not saw_start or saw_delta_out:
                        return None
                    if "index" not in ev:
                        return None
                    bidx = _strict_nonneg_int(ev["index"])
                    if bidx is None or bidx not in open_content_blocks:
                        return None
                    open_content_blocks.remove(bidx)
                    closed_content_blocks.add(bidx)
                elif ev_type == "message_delta":
                    if not saw_start or saw_delta_out or open_content_blocks:
                        return None
                    if "delta" in ev:
                        delta_obj = ev["delta"]
                        if not isinstance(delta_obj, dict):
                            return None
                        if "stop_reason" in delta_obj and (
                            not isinstance(delta_obj["stop_reason"], str) or not delta_obj["stop_reason"].strip()
                        ):
                            return None
                    u = ev.get("usage")
                    if not isinstance(u, dict):
                        return None
                    ot = _strict_nonneg_int(u.get("output_tokens"))
                    if ot is None or ot < start_init_out:
                        return None
                    if "input_tokens" in u:
                        d_in = _strict_nonneg_int(u["input_tokens"])
                        if d_in is None or d_in != start_base_in:
                            return None
                    if "cache_creation_input_tokens" in u:
                        d_cc = _strict_nonneg_int(u["cache_creation_input_tokens"])
                        if d_cc is None or d_cc != start_cc_in:
                            return None
                    if "cache_read_input_tokens" in u:
                        d_cr = _strict_nonneg_int(u["cache_read_input_tokens"])
                        if d_cr is None or d_cr != start_cr_in:
                            return None
                    if not _validate_anthropic_extra_usage_fields(
                        u,
                        expected_in=start_base_in,
                        expected_cc=start_cc_in,
                        expected_cr=start_cr_in,
                        expected_out=ot,
                    ):
                        return None
                    out_tok = ot
                    saw_delta_out = True
                elif ev_type == "message_stop":
                    if not (saw_start and saw_delta_out) or open_content_blocks:
                        return None
                    saw_stop = True
                else:
                    return None
            if pending_event is not None or open_content_blocks:
                return None
            if not (saw_start and saw_delta_out and saw_stop and in_tok is not None and out_tok is not None):
                return None
            return {"uncached_in": in_tok, "cached_in": cached_tok, "out": out_tok}

        obj = json.loads(text)
        if not isinstance(obj, dict) or obj.get("type") == "error" or obj.get("error") is not None:
            return None
        if "type" in obj and obj["type"] != "message":
            return None
        if "stop_reason" in obj and (not isinstance(obj["stop_reason"], str) or not obj["stop_reason"].strip()):
            return None
        if "content" in obj and (
            not isinstance(obj["content"], list) or any(not isinstance(b, dict) for b in obj["content"])
        ):
            return None
        u = obj.get("usage")
        if not isinstance(u, dict):
            return None
        base_in = _strict_nonneg_int(u.get("input_tokens"))
        out_tok = _strict_nonneg_int(u.get("output_tokens"))
        cc_in = _strict_optional_nonneg_int(u, "cache_creation_input_tokens")
        cr_in = _strict_optional_nonneg_int(u, "cache_read_input_tokens")
        if base_in is None or out_tok is None or cc_in is None or cr_in is None:
            return None
        if not _validate_anthropic_extra_usage_fields(
            u,
            expected_in=base_in,
            expected_cc=cc_in,
            expected_cr=cr_in,
            expected_out=out_tok,
        ):
            return None
        return {"uncached_in": base_in + cc_in, "cached_in": cr_in, "out": out_tok}
    except Exception:
        return None


_parse_openai_usage_from_body = _parse_openai_usage_strict_v5
_parse_anthropic_usage_from_body = _parse_anthropic_usage_strict_v5


class BailianRmbMeteringProxy:
    """Authoritative equal-budget dual-protocol proxy with atomic pre-admission RMB reservation (U7)."""

    def __init__(
        self,
        *,
        api_key: str,
        model: str,
        cell_id: str,
        log_dir: Path,
        global_ledger: GlobalRmbLedger,
        cell_cap_rmb: float | None = None,
        max_requests: int = UNIFORM_MAX_REQUESTS,
        max_output_tokens_cap: int = UNIFORM_MAX_OUTPUT_TOKENS,
        timeout_s: int = PROXY_UPSTREAM_SOCKET_TIMEOUT_S,
        disable_thinking: bool = True,
        openai_upstream: str | None = None,
        anthropic_upstream: str | None = None,
    ) -> None:
        default_oai, default_ant = _load_bailian_upstreams()
        eff_oai = openai_upstream if openai_upstream is not None else default_oai
        eff_ant = anthropic_upstream if anthropic_upstream is not None else default_ant
        if "api.deepseek.com" in eff_oai.lower() or "api.deepseek.com" in eff_ant.lower():
            raise RuntimeError("DeepSeek direct endpoint is strictly forbidden.")
        self.api_key = api_key
        self.model = model
        self.cell_id = cell_id
        self.log_dir = log_dir
        self.global_ledger = global_ledger
        self.cell_cap_rmb = _validate_positive_finite_rmb(
            cell_cap_rmb if cell_cap_rmb is not None else default_cell_cap_rmb_for_model(model),
            "cell_cap_rmb",
        )
        self._max_requests = _validate_positive_int(max_requests, "max_requests")
        self.max_output_tokens_cap = _validate_positive_int(max_output_tokens_cap, "max_output_tokens_cap")
        self.timeout_s = _validate_positive_int(timeout_s, "timeout_s")
        self.disable_thinking = bool(disable_thinking)
        self.openai_upstream = eff_oai.rstrip("/")
        self.anthropic_upstream = eff_ant.rstrip("/")

        self.requests_log = log_dir / "proxy_requests.jsonl"
        self.responses_log = log_dir / "proxy_responses.jsonl"
        self._drain_lock = threading.Lock()
        self._lock = threading.Lock()
        self._handler_cv = threading.Condition(self._lock)
        self._active_handlers = 0
        self._seq = 0
        self.forwarded_requests = 0
        self.refused_requests = 0
        self.refusal_reasons: list[str] = []
        self.refusal_codes: list[str] = []
        self.provider_billing_402_count = 0
        self.unresolved_usage_retained_count = 0
        self.force_settled_undrained_count = 0
        self.settlement_overrun_rmb = 0.0
        self.inflight_reserved_rmb = 0.0
        self._inflight_map: dict[int, dict[str, Any]] = {}
        self.cell_spent_rmb = 0.0
        self.uncached_in_tokens = 0
        self.cached_in_tokens = 0
        self.out_tokens = 0
        self.observed_tool_names: list[str] = []
        self.invoked_tool_names: list[str] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._closed = False
        self._finalized = False
        self.base_url = ""
        self.openai_base_url = ""

    @property
    def max_requests(self) -> int:
        return self._max_requests

    def compute_worst_case_reservation(self, req_bytes_len: int, eff_max_out: int) -> tuple[int, float]:
        worst_in = max(64, int(math.ceil(max(1, req_bytes_len) * 1.15)))
        worst_rmb = _rmb_cost_for_tokens(self.model, worst_in, 0, max(1, eff_max_out))
        return worst_in, worst_rmb

    def __enter__(self) -> "BailianRmbMeteringProxy":
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                pass

            def _send_json(self, code: int, obj: dict[str, Any]) -> None:
                raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass

            def do_GET(self) -> None:
                with proxy._lock:
                    if proxy._closed:
                        self._send_json(
                            503,
                            {"type": "error", "error": {"type": "local_proxy_closed", "code": "proxy_closed", "message": "local_metering_proxy_closed"}},
                        )
                        return
                p = urllib.parse.urlsplit(self.path).path
                if p.endswith("/models"):
                    self._send_json(200, {"object": "list", "data": [{"id": proxy.model, "object": "model"}]})
                    return
                self._send_json(200, {"status": "ok"})

            def do_POST(self) -> None:
                with proxy._lock:
                    if proxy._closed:
                        self._send_json(
                            503,
                            {
                                "type": "error",
                                "error": {
                                    "type": "local_proxy_closed",
                                    "code": "proxy_closed",
                                    "message": "local_metering_proxy_closed",
                                },
                            },
                        )
                        return
                    proxy._active_handlers += 1
                try:
                    self._handle_post_inner()
                finally:
                    with proxy._handler_cv:
                        proxy._active_handlers = max(0, proxy._active_handlers - 1)
                        if proxy._active_handlers == 0:
                            proxy._handler_cv.notify_all()

            def _handle_post_inner(self) -> None:
                url_path = urllib.parse.urlsplit(self.path).path
                raw_len = int(self.headers.get("Content-Length") or 0)
                if raw_len > 0:
                    body_bytes = self.rfile.read(raw_len)
                elif (self.headers.get("Transfer-Encoding") or "").lower() == "chunked":
                    chunks = []
                    while True:
                        line = self.rfile.readline().strip()
                        if not line:
                            break
                        sz = int(line.split(b";")[0], 16)
                        if sz == 0:
                            self.rfile.readline()
                            break
                        chunks.append(self.rfile.read(sz))
                        self.rfile.readline()
                    body_bytes = b"".join(chunks)
                else:
                    body_bytes = b""

                if url_path.endswith("/count_tokens"):
                    self._send_json(200, {"input_tokens": max(1, len(body_bytes) // 3)})
                    return
                if "/event_logging" in url_path or "/telemetry" in url_path:
                    self._send_json(200, {"ok": True})
                    return

                is_anthropic = url_path.endswith("/messages")
                is_openai = url_path.endswith("/chat/completions")
                if not (is_anthropic or is_openai):
                    self._send_json(404, {"error": {"type": "not_found", "message": f"Unsupported path: {url_path}"}})
                    return

                try:
                    payload = json.loads(body_bytes.decode("utf-8"))
                except Exception:
                    self._send_json(400, {"error": {"type": "invalid_request_error", "message": "Invalid JSON body"}})
                    return

                tools = payload.get("tools") or []
                t_names: list[str] = []
                for t in tools:
                    if isinstance(t, dict):
                        if isinstance(t.get("function"), dict) and t["function"].get("name"):
                            t_names.append(str(t["function"]["name"]))
                        elif t.get("name"):
                            t_names.append(str(t["name"]))

                payload["model"] = proxy.model
                if proxy.disable_thinking:
                    payload["thinking"] = {"type": "disabled"}
                    if is_openai:
                        payload["enable_thinking"] = False
                if is_openai:
                    if payload.get("stream"):
                        payload["stream_options"] = {"include_usage": True}
                    cur_max_raw = payload.get("max_completion_tokens") or payload.get("max_tokens")
                    eff_max_out = min(
                        proxy.max_output_tokens_cap,
                        int(cur_max_raw) if cur_max_raw is not None else proxy.max_output_tokens_cap,
                    )
                    if "max_completion_tokens" in payload:
                        payload["max_completion_tokens"] = eff_max_out
                    else:
                        payload["max_tokens"] = eff_max_out
                else:
                    cur_max = int(payload.get("max_tokens") or 4096)
                    eff_max_out = min(cur_max, proxy.max_output_tokens_cap)
                    payload["max_tokens"] = eff_max_out
                    payload.pop("context_management", None)

                out_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                worst_case_in_tok, worst_case_rmb = proxy.compute_worst_case_reservation(len(out_bytes), eff_max_out)

                refusal_code: str | None = None
                refusal_reason: str | None = None
                closed_rejected = False
                seq = 0
                # Fixed lock order: global_ledger._lock -> proxy._lock (atomic closed-gate + check + reservation, G3-03!)
                with proxy.global_ledger._lock:
                    with proxy._lock:
                        if proxy._closed:
                            closed_rejected = True
                        else:
                            proxy._seq += 1
                            seq = proxy._seq
                            for tn in t_names:
                                if tn not in proxy.observed_tool_names:
                                    proxy.observed_tool_names.append(tn)

                            if proxy.forwarded_requests >= proxy.max_requests:
                                refusal_code = "capped_requests"
                                refusal_reason = (
                                    f"local_request_budget_refused:local_proxy_budget_exceeded:"
                                    f"cell_max_requests_reached({proxy.forwarded_requests}/{proxy.max_requests})"
                                )
                            elif proxy.cell_spent_rmb + proxy.inflight_reserved_rmb + worst_case_rmb > proxy.cell_cap_rmb + 1e-9:
                                refusal_code = "capped_rmb"
                                refusal_reason = (
                                    f"local_request_budget_refused:local_proxy_budget_exceeded:"
                                    f"cell_rmb_cap_reached(spent={proxy.cell_spent_rmb:.6f},"
                                    f"inflight={proxy.inflight_reserved_rmb:.6f},"
                                    f"reserve={worst_case_rmb:.6f},cap={proxy.cell_cap_rmb:.2f})"
                                )
                            elif (
                                proxy.global_ledger.phase_cap_rmb is not None
                                and (
                                    proxy.global_ledger._phase_rmb_unlocked()
                                    + proxy.global_ledger.inflight_reserved_rmb
                                    + worst_case_rmb
                                    > proxy.global_ledger.phase_cap_rmb + 1e-9
                                )
                            ):
                                refusal_code = "capped_rmb"
                                refusal_reason = (
                                    f"local_request_budget_refused:local_proxy_budget_exceeded:"
                                    f"phase_rmb_cap_reached(phase={proxy.global_ledger.phase_name},"
                                    f"spent={proxy.global_ledger._phase_rmb_unlocked():.6f},"
                                    f"inflight={proxy.global_ledger.inflight_reserved_rmb:.6f},"
                                    f"reserve={worst_case_rmb:.6f},cap={proxy.global_ledger.phase_cap_rmb:.2f})"
                                )
                            elif (
                                proxy.global_ledger._total_rmb_unlocked()
                                + proxy.global_ledger.inflight_reserved_rmb
                                + worst_case_rmb
                                > proxy.global_ledger.global_cap_rmb + 1e-9
                            ):
                                refusal_code = "capped_rmb"
                                refusal_reason = (
                                    f"local_request_budget_refused:local_proxy_budget_exceeded:"
                                    f"global_rmb_cap_reached(global={proxy.global_ledger._total_rmb_unlocked():.6f},"
                                    f"inflight={proxy.global_ledger.inflight_reserved_rmb:.6f},"
                                    f"reserve={worst_case_rmb:.6f},cap={proxy.global_ledger.global_cap_rmb:.2f})"
                                )

                            if refusal_reason is not None and refusal_code is not None:
                                proxy.refused_requests += 1
                                proxy.refusal_reasons.append(refusal_reason)
                                proxy.refusal_codes.append(refusal_code)
                            else:
                                proxy.forwarded_requests += 1
                                proxy.inflight_reserved_rmb = round(proxy.inflight_reserved_rmb + worst_case_rmb, 6)
                                proxy.global_ledger.inflight_reserved_rmb = round(
                                    proxy.global_ledger.inflight_reserved_rmb + worst_case_rmb, 6
                                )
                                proxy._inflight_map[seq] = {
                                    "worst_in": worst_case_in_tok,
                                    "max_out": eff_max_out,
                                    "worst_rmb": worst_case_rmb,
                                }

                if closed_rejected:
                    self._send_json(
                        503,
                        {
                            "type": "error",
                            "error": {
                                "type": "local_proxy_closed",
                                "code": "proxy_closed",
                                "message": "local_metering_proxy_closed_before_admission",
                            },
                        },
                    )
                    return

                _append_jsonl(
                    proxy.requests_log,
                    proxy._lock,
                    {
                        "seq": seq,
                        "time": time.time(),
                        "protocol": "anthropic" if is_anthropic else "openai",
                        "model": proxy.model,
                        "stream": bool(payload.get("stream")),
                        "tools_count": len(t_names),
                        "tools": t_names,
                        "req_bytes": len(out_bytes),
                        "eff_max_output_tokens": eff_max_out,
                        "worst_case_reserved_rmb": round(worst_case_rmb, 6) if refusal_reason is None else 0.0,
                        "refused": refusal_reason,
                        "refusal_code": refusal_code,
                    },
                    secret=proxy.api_key,
                )

                if refusal_reason is not None:
                    self._send_json(
                        402,
                        {
                            "type": "error",
                            "error": {
                                "type": "local_proxy_budget_exceeded",
                                "code": refusal_code,
                                "message": refusal_reason,
                            },
                        },
                    )
                    return

                # Guaranteed settlement of `worst_case_rmb` reservation in `finally`!
                status = 502
                resp_ctype = "application/json"
                resp_bytes = b""
                err_msg = ""
                t0 = time.perf_counter()
                try:
                    upstream_url = (
                        proxy.anthropic_upstream + "/messages"
                        if is_anthropic
                        else proxy.openai_upstream + "/chat/completions"
                    )
                    if "api.deepseek.com" in upstream_url.lower():
                        status = 403
                        err_msg = "DeepSeek direct endpoint forbidden"
                        self._send_json(403, {"error": {"message": err_msg}})
                        return

                    headers = {"Content-Type": "application/json", "Accept": self.headers.get("Accept") or "*/*"}
                    if is_anthropic:
                        headers["x-api-key"] = proxy.api_key
                        headers["anthropic-version"] = self.headers.get("anthropic-version") or "2023-06-01"
                    else:
                        headers["Authorization"] = f"Bearer {proxy.api_key}"

                    req = urllib.request.Request(upstream_url, data=out_bytes, method="POST", headers=headers)
                    try:
                        with urllib.request.urlopen(req, timeout=proxy.timeout_s) as resp:
                            status = int(resp.status)
                            resp_ctype = resp.headers.get("Content-Type") or "application/json"
                            is_sse = "text/event-stream" in resp_ctype.lower() or bool(payload.get("stream"))
                            if is_sse:
                                try:
                                    self.send_response(status)
                                    self.send_header("Content-Type", resp_ctype)
                                    self.send_header("Cache-Control", "no-cache")
                                    self.send_header("Connection", "close")
                                    self.end_headers()
                                except (BrokenPipeError, ConnectionResetError, OSError):
                                    pass
                                buf = bytearray()
                                while True:
                                    chunk = resp.read(4096)
                                    if not chunk:
                                        break
                                    buf.extend(chunk)
                                    try:
                                        self.wfile.write(chunk)
                                        self.wfile.flush()
                                    except (BrokenPipeError, ConnectionResetError, OSError):
                                        # Keep draining upstream stream so authoritative usage trailer is captured if sent!
                                        continue
                                resp_bytes = bytes(buf)
                            else:
                                resp_bytes = resp.read()
                                try:
                                    self.send_response(status)
                                    self.send_header("Content-Type", resp_ctype)
                                    self.send_header("Content-Length", str(len(resp_bytes)))
                                    self.send_header("Connection", "close")
                                    self.end_headers()
                                    self.wfile.write(resp_bytes)
                                except (BrokenPipeError, ConnectionResetError, OSError):
                                    pass
                    except urllib.error.HTTPError as exc:
                        status = int(exc.code)
                        resp_bytes = exc.read()
                        err_msg = resp_bytes[:400].decode("utf-8", errors="replace")
                        if status == 402:
                            err_msg = f"provider_billing_402: HTTP 402 {err_msg}"
                        try:
                            self.send_response(status)
                            self.send_header("Content-Type", exc.headers.get("Content-Type") or "application/json")
                            self.send_header("Content-Length", str(len(resp_bytes)))
                            self.send_header("Connection", "close")
                            self.end_headers()
                            self.wfile.write(resp_bytes)
                        except (BrokenPipeError, ConnectionResetError, OSError):
                            pass
                    except Exception as exc:
                        err_msg = f"{type(exc).__name__}: {exc}"
                        self._send_json(502, {"type": "error", "error": {"type": "upstream_error", "message": err_msg}})
                finally:
                    usage_unresolved_retained = False
                    parsed_usage: dict[str, int] | None = None
                    matched_tools: list[str] = []
                    try:
                        is_sse = "text/event-stream" in resp_ctype.lower() or bool(payload.get("stream"))
                        parsed_usage = (
                            _parse_anthropic_usage_strict_v5(resp_bytes, is_sse)
                            if is_anthropic
                            else _parse_openai_usage_strict_v5(resp_bytes, is_sse)
                        )
                        resp_txt_preview = resp_bytes.decode("utf-8", errors="replace")
                        matched_tools = [
                            m.group(1) for m in re.finditer(r'"name"\s*:\s*"([A-Za-z0-9_\-]+)"', resp_txt_preview)
                        ]
                    except Exception:
                        parsed_usage = None
                        matched_tools = []

                    try:
                        if 200 <= status < 300 and parsed_usage is not None:
                            settled_usage = parsed_usage
                            settled_rmb = _rmb_cost_for_tokens(
                                proxy.model,
                                settled_usage["uncached_in"],
                                settled_usage["cached_in"],
                                settled_usage["out"],
                            )
                        else:
                            # U7 / G3-02 Unconditional Conservative Accounting (ZERO undocumented exemptions!):
                            # EVERY forwarded request lacking authoritative complete provider usage (including HTTP
                            # 400/401/402/403/404/422/429/5xx, partial/malformed usage, incomplete SSE, or timeout)
                            # retains 100% of `worst_case_rmb`!
                            usage_unresolved_retained = True
                            settled_usage = {
                                "uncached_in": worst_case_in_tok,
                                "cached_in": 0,
                                "out": eff_max_out,
                            }
                            settled_rmb = worst_case_rmb
                    except Exception:
                        usage_unresolved_retained = True
                        settled_usage = {
                            "uncached_in": worst_case_in_tok,
                            "cached_in": 0,
                            "out": eff_max_out,
                        }
                        settled_rmb = worst_case_rmb

                    overrun_rmb = max(0.0, settled_rmb - worst_case_rmb)

                    # Fixed lock order everywhere: global_ledger._lock -> proxy._lock (G3-03).
                    with proxy.global_ledger._lock:
                        with proxy._lock:
                            inflight_entry = proxy._inflight_map.pop(seq, None)
                            if status == 402:
                                proxy.provider_billing_402_count += 1
                            for tn in matched_tools:
                                if tn in proxy.observed_tool_names:
                                    proxy.invoked_tool_names.append(tn)

                            if inflight_entry is not None:
                                proxy.inflight_reserved_rmb = max(
                                    0.0, round(proxy.inflight_reserved_rmb - worst_case_rmb, 6)
                                )
                                proxy.global_ledger.inflight_reserved_rmb = max(
                                    0.0, round(proxy.global_ledger.inflight_reserved_rmb - worst_case_rmb, 6)
                                )
                                if usage_unresolved_retained:
                                    proxy.unresolved_usage_retained_count += 1
                                if overrun_rmb > 0.0:
                                    proxy.settlement_overrun_rmb = round(proxy.settlement_overrun_rmb + overrun_rmb, 6)

                                proxy.uncached_in_tokens += int(settled_usage["uncached_in"])
                                proxy.cached_in_tokens += int(settled_usage["cached_in"])
                                proxy.out_tokens += int(settled_usage["out"])
                                proxy.cell_spent_rmb = round(proxy.cell_spent_rmb + settled_rmb, 6)
                                if settled_rmb > 0.0 or status == 200 or usage_unresolved_retained:
                                    proxy.global_ledger._record_spend_unlocked(
                                        proxy.cell_id,
                                        proxy.model,
                                        int(settled_usage["uncached_in"]),
                                        int(settled_usage["cached_in"]),
                                        int(settled_usage["out"]),
                                        settled_rmb,
                                        usage_unresolved=usage_unresolved_retained,
                                        settlement_overrun_rmb=overrun_rmb,
                                    )
                            elif overrun_rmb > 0.0:
                                # Already force-settled at `worst_case_rmb` during close_and_drain; record only overrun delta!
                                proxy.settlement_overrun_rmb = round(proxy.settlement_overrun_rmb + overrun_rmb, 6)
                                proxy.cell_spent_rmb = round(proxy.cell_spent_rmb + overrun_rmb, 6)
                                proxy.global_ledger._record_spend_unlocked(
                                    proxy.cell_id,
                                    proxy.model,
                                    0,
                                    0,
                                    0,
                                    overrun_rmb,
                                    usage_unresolved=False,
                                    settlement_overrun_rmb=overrun_rmb,
                                )
                            cell_cum = proxy.cell_spent_rmb
                            glob_cum = proxy.global_ledger._total_rmb_unlocked()

                    _append_jsonl(
                        proxy.responses_log,
                        proxy._lock,
                        {
                            "seq": seq,
                            "status": status,
                            "elapsed_s": round(time.perf_counter() - t0, 3),
                            "usage": settled_usage,
                            "usage_unresolved_retained_liability": usage_unresolved_retained,
                            "worst_case_reserved_rmb": round(worst_case_rmb, 6),
                            "settlement_overrun_rmb": round(overrun_rmb, 6),
                            "rmb": round(settled_rmb, 6),
                            "cell_rmb_cum": cell_cum,
                            "global_rmb_cum": glob_cum,
                            "provider_billing_402": status == 402,
                            "error": err_msg[:300] if err_msg else "",
                        },
                        secret=proxy.api_key,
                    )

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        port = self._server.server_port
        self.base_url = f"http://127.0.0.1:{port}"
        self.openai_base_url = f"http://127.0.0.1:{port}/v1"
        return self

    def close_and_drain(self, drain_timeout_s: float = 15.0) -> None:
        with self._drain_lock:
            # G3-03: Atomically close admission under fixed lock order (`global_ledger._lock -> proxy._lock`)
            # BEFORE server shutdown, drainage wait, and force-settlement so no paused pre-admission handler
            # can ever create a reservation or forward upstream after the drainage boundary!
            with self.global_ledger._lock:
                with self._lock:
                    if self._closed and self._finalized:
                        return
                    self._closed = True
            if self._server is not None:
                self._server.shutdown()
                self._server.server_close()
            if self._thread is not None:
                self._thread.join(timeout=5.0)
            deadline = time.monotonic() + max(0.05, float(drain_timeout_s))
            with self._handler_cv:
                while self._active_handlers > 0:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    self._handler_cv.wait(timeout=rem)
            # Conservatively force-settle any remaining undrained in-flight liabilities under fixed lock order
            # (`global_ledger._lock -> proxy._lock`) so `summary()` NEVER observes unsettled reservations!
            with self.global_ledger._lock:
                with self._lock:
                    for seq_k in list(self._inflight_map.keys()):
                        info = self._inflight_map.pop(seq_k)
                        w_rmb = float(info["worst_rmb"])
                        w_in = int(info["worst_in"])
                        w_out = int(info["max_out"])
                        self.inflight_reserved_rmb = max(0.0, round(self.inflight_reserved_rmb - w_rmb, 6))
                        self.global_ledger.inflight_reserved_rmb = max(
                            0.0, round(self.global_ledger.inflight_reserved_rmb - w_rmb, 6)
                        )
                        self.unresolved_usage_retained_count += 1
                        self.force_settled_undrained_count += 1
                        self.uncached_in_tokens += w_in
                        self.out_tokens += w_out
                        self.cell_spent_rmb = round(self.cell_spent_rmb + w_rmb, 6)
                        self.global_ledger._record_spend_unlocked(
                            self.cell_id,
                            self.model,
                            w_in,
                            0,
                            w_out,
                            w_rmb,
                            usage_unresolved=True,
                            settlement_overrun_rmb=0.0,
                        )
                    self._finalized = True

    def __exit__(self, *args: Any) -> None:
        self.close_and_drain()

    def summary(self) -> dict[str, Any]:
        # Fixed lock order: global_ledger._lock -> proxy._lock (matches admission & settlement, G3-03).
        with self.global_ledger._lock:
            with self._lock:
                active = self._active_handlers
                inflight = self.inflight_reserved_rmb
                global_rmb_after = self.global_ledger._total_rmb_unlocked()
                return {
                    "model": self.model,
                    "max_requests_cap": self.max_requests,
                    "cell_cap_rmb": self.cell_cap_rmb,
                    "max_output_tokens_cap": self.max_output_tokens_cap,
                    "disable_thinking": self.disable_thinking,
                    "forwarded_requests": self.forwarded_requests,
                    "refused_requests": self.refused_requests,
                    "refusal_codes": list(self.refusal_codes),
                    "refusal_reasons": list(self.refusal_reasons),
                    "provider_billing_402_count": self.provider_billing_402_count,
                    "unresolved_usage_retained_count": self.unresolved_usage_retained_count,
                    "force_settled_undrained_count": self.force_settled_undrained_count,
                    "settlement_overrun_rmb": round(self.settlement_overrun_rmb, 6),
                    "active_handlers_at_summary": active,
                    "inflight_reserved_rmb_at_summary": round(inflight, 6),
                    "uncached_in_tokens": self.uncached_in_tokens,
                    "cached_in_tokens": self.cached_in_tokens,
                    "total_in_tokens": self.uncached_in_tokens + self.cached_in_tokens,
                    "out_tokens": self.out_tokens,
                    "cell_rmb": round(self.cell_spent_rmb, 6),
                    "global_rmb_after": round(global_rmb_after, 6),
                    "observed_tool_names": list(self.observed_tool_names),
                    "invoked_tool_counts": {
                        k: self.invoked_tool_names.count(k) for k in sorted(set(self.invoked_tool_names))
                    },
                }


# ---------------------------------------------------------------------------
# Arm Configurations, Orthogonality Verifier & Read-Only v4.2 Worktree Manager
# ---------------------------------------------------------------------------


def build_pipeline_config_for_arm(arm: str) -> Any:
    AuditPipelineConfig, _ = _get_host_pipeline_symbols()
    if arm == "v50_full":
        return AuditPipelineConfig.v5_default()
    if arm == "v42_full":
        return AuditPipelineConfig.v4_default()
    if arm == "v50_ablation_no_gapverify_reach":
        return AuditPipelineConfig.v5_ablation_no_gapverify_reach()
    if arm == "v50_ablation_unsym_stage2":
        return AuditPipelineConfig.v5_ablation_unsym_stage2()
    raise ValueError(f"Not an internal pipeline arm: {arm}")


REGISTERED_CONFIRMATORY_PHASES: frozenset[str] = frozenset({
    "phase3_confirmatory",
    "phase4_core10",
    "phase4_core10_qwen38_max",
    "phase4_core10_deepseek_v4_pro",
    "phase4_core10_qwen38_flash",
    "phase4_dev20_longitudinal",
})


def is_confirmatory_phase(phase: str) -> bool:
    return phase == "phase3_confirmatory" or phase.startswith("phase4_")


def validate_phase_tier_binding(phase_tag: str, tier: str) -> None:
    """Strictly bind registered phases to their authorized benchmark tier (G3-06A)."""
    if is_confirmatory_phase(phase_tag) and phase_tag not in REGISTERED_CONFIRMATORY_PHASES:
        raise ValueError(f"Unrecognized confirmatory phase_tag: {phase_tag!r}")
    if phase_tag == "phase3_confirmatory" or phase_tag.startswith("phase4_core10"):
        if tier != "fresh_holdout_v5":
            raise ValueError(
                f"Confirmatory phase {phase_tag!r} is strictly bound to tier 'fresh_holdout_v5', got tier={tier!r}!"
            )
    elif phase_tag in ("dev_calibration", "phase4_dev20_longitudinal"):
        if tier != "dev20":
            raise ValueError(
                f"Phase {phase_tag!r} is strictly bound to tier 'dev20', got tier={tier!r}!"
            )


def get_arm_config(
    arm: str,
    *,
    max_requests: int = UNIFORM_MAX_REQUESTS,
    timeout_s: int = UNIFORM_CELL_WALL_TIMEOUT_S,
    cell_cap_rmb: float | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    """Return canonical v5.0 experimental arm dictionary + verifiable `arm_config_sha256`.

    Any runtime override differing from the registered uniform envelope is hashed and labeled
    separately under `effective_budget_override` (`is_canonical_envelope=False`, G3-05).
    """
    if arm in INTERNAL_PIPELINE_ARMS:
        pcfg = build_pipeline_config_for_arm(arm)
        is_v42 = arm == "v42_full"
        cfg: dict[str, Any] = {
            "arm": arm,
            "codebase_origin": (
                f"readonly_git_worktree@{FROZEN_V42_GIT_COMMIT}" if is_v42 else "v50_prospective_frozen_branch"
            ),
            "pipeline_config": dataclasses.asdict(pcfg),
            "pipeline_config_sha256": pcfg.config_sha256(),
            "stage1_passes": 1,
            "stage1_temperature": 0.0,
            "stage1_max_completion_tokens": UNIFORM_MAX_OUTPUT_TOKENS,
            "stage2_k_votes": 3,
            "stage2_temperature": 0.35,
            "stage2_batch_size": 1,
            "stage2_max_completion_tokens": INTERNAL_STAGE2_MAX_COMPLETION_TOKENS,
            "use_plugins": True,
            "include_builtin_s2s3": True,
            "candidate_pool_truncation": None,
            "max_requests": UNIFORM_MAX_REQUESTS,
            "cell_wall_timeout_s": UNIFORM_CELL_WALL_TIMEOUT_S,
            "max_output_tokens_cap": UNIFORM_MAX_OUTPUT_TOKENS,
            "disable_thinking": True,
        }
    elif arm == "opencode_native":
        cfg = {
            "arm": arm,
            "cli_binary": "opencode",
            "cli_version": "1.14.48",
            "cli_flags": ["run", "--pure", "--dir", "<sandbox>", "--agent", "audit", "--format", "json"],
            "permissions": {"*": "deny", "read": "allow", "grep": "allow", "glob": "allow", "list": "allow"},
            "mcp_enabled": False,
            "max_requests": UNIFORM_MAX_REQUESTS,
            "cell_wall_timeout_s": UNIFORM_CELL_WALL_TIMEOUT_S,
            "max_output_tokens_cap": UNIFORM_MAX_OUTPUT_TOKENS,
            "output_language": "zh-CN",
            "disable_thinking": True,
        }
    elif arm == "opencode_mcp_nav8":
        cfg = {
            "arm": arm,
            "cli_binary": "opencode",
            "cli_version": "1.14.48",
            "cli_flags": ["run", "--pure", "--dir", "<sandbox>", "--agent", "audit", "--format", "json"],
            "permissions": {
                "*": "deny",
                "read": "allow",
                "grep": "allow",
                "glob": "allow",
                "list": "allow",
                "os-kernel-tools_*": "allow",
            },
            "mcp_enabled": True,
            "mcp_server": "oskernel_agent.cli.mcp_server",
            "mcp_max_steps": 20,
            "mcp_env": {"OSKERNEL_MCP_NAVIGATION_ONLY": "1"},
            "mcp_nav8_tools": [
                "read_file",
                "search_code",
                "find_symbol_definition",
                "find_symbol_references",
                "find_entry_symbol",
                "expand_callees",
                "get_subsystem_call_chain",
                "analyze_subtree",
            ],
            "max_requests": UNIFORM_MAX_REQUESTS,
            "cell_wall_timeout_s": UNIFORM_CELL_WALL_TIMEOUT_S,
            "max_output_tokens_cap": UNIFORM_MAX_OUTPUT_TOKENS,
            "output_language": "zh-CN",
            "disable_thinking": True,
        }
    elif arm == "claudecode_native":
        cfg = {
            "arm": arm,
            "cli_binary": "claude",
            "cli_version": "2.1.337",
            "cli_flags": [
                "--safe-mode",
                "--restricted",
                "--strict-mcp-config",
                "--tools",
                "Read,Grep,Glob",
                "--allowedTools",
                "Read,Grep,Glob",
                "--disallowedTools",
                "Bash,Edit,Write,WebFetch,WebSearch,NotebookEdit",
                "--permission-mode",
                "dontAsk",
                "--no-session-persistence",
                "--output-format",
                "json",
            ],
            "bare_flag_forbidden": True,
            "protocol": "anthropic_messages",
            "max_requests": UNIFORM_MAX_REQUESTS,
            "cell_wall_timeout_s": UNIFORM_CELL_WALL_TIMEOUT_S,
            "max_output_tokens_cap": UNIFORM_MAX_OUTPUT_TOKENS,
            "output_language": "zh-CN",
            "disable_thinking": True,
        }
    elif arm == "static_baselines":
        cfg = {
            "arm": arm,
            "c_analyzer": "gcc -c -o /dev/null -fanalyzer -Wall -Wextra -fdiagnostics-format=sarif-stderr",
            "syntax_only_forbidden": True,
            "rust_analyzer": "cargo clippy --offline --message-format=json",
            "repoaudit_status": REPOAUDIT_STATUS["status"],
            "api_cost_rmb": 0.0,
        }
    else:
        raise ValueError(f"Unknown arm: {arm}")

    is_canonical = True
    if arm in ALL_DYNAMIC_ARMS:
        val_max_req = _validate_positive_int(max_requests, "max_requests")
        val_timeout = _validate_positive_int(timeout_s, "timeout_s")
        val_cap = _validate_positive_finite_rmb(cell_cap_rmb, "cell_cap_rmb") if cell_cap_rmb is not None else None
        expected_cap = default_cell_cap_rmb_for_model(model) if model is not None else None
        has_cap_override = (
            val_cap is not None
            and expected_cap is not None
            and not _finite_floats_match(val_cap, expected_cap)
        )
        if val_max_req != UNIFORM_MAX_REQUESTS or val_timeout != UNIFORM_CELL_WALL_TIMEOUT_S or has_cap_override:
            is_canonical = False
            cfg["is_canonical_envelope"] = False
            cfg["effective_budget_override"] = {
                "max_requests": val_max_req,
                "cell_wall_timeout_s": val_timeout,
                "cell_cap_rmb": val_cap if val_cap is not None else expected_cap,
            }

    sha = _canonical_json_sha256(cfg)
    return {**cfg, "is_canonical_envelope": is_canonical, "arm_config_sha256": sha}


def verify_arm_treatment_orthogonality() -> dict[str, Any]:
    """Deterministically verify unique `arm_config_sha256`, equal 64-req envelope, and unconfounded RQ3-A/RQ3-B diffs."""
    arm_configs = {a: get_arm_config(a) for a in ALL_ARMS}
    hashes = {a: c["arm_config_sha256"] for a, c in arm_configs.items()}
    if len(set(hashes.values())) != len(ALL_ARMS):
        raise AssertionError(f"Duplicate arm_config_sha256 detected: {hashes}")

    for dyn_arm in ALL_DYNAMIC_ARMS:
        dc = arm_configs[dyn_arm]
        if dc.get("max_requests") != UNIFORM_MAX_REQUESTS:
            raise AssertionError(f"{dyn_arm} max_requests={dc.get('max_requests')} != {UNIFORM_MAX_REQUESTS}")
        if dc.get("cell_wall_timeout_s") != UNIFORM_CELL_WALL_TIMEOUT_S:
            raise AssertionError(f"{dyn_arm} cell_wall_timeout_s != {UNIFORM_CELL_WALL_TIMEOUT_S}")
        if dc.get("max_output_tokens_cap") != UNIFORM_MAX_OUTPUT_TOKENS:
            raise AssertionError(f"{dyn_arm} max_output_tokens_cap != {UNIFORM_MAX_OUTPUT_TOKENS}")
        if dc.get("disable_thinking") is not True:
            raise AssertionError(f"{dyn_arm} disable_thinking must be True")

    _, semantic_pipeline_config_diff = _get_host_pipeline_symbols()
    c_full = build_pipeline_config_for_arm("v50_full")
    c_rq3a = build_pipeline_config_for_arm("v50_ablation_no_gapverify_reach")
    c_rq3b = build_pipeline_config_for_arm("v50_ablation_unsym_stage2")

    diff_rq3a = semantic_pipeline_config_diff(c_full, c_rq3a)
    expected_rq3a_keys = {
        "enable_dual_window_slicing",
        "enable_reachability_census",
        "enable_symbol_rescue",
        "gapverify_extra_lines",
        "slicing_mode",
    }
    if set(diff_rq3a.keys()) != expected_rq3a_keys:
        raise AssertionError(f"RQ3-A semantic config diff mismatch: got {set(diff_rq3a.keys())} != {expected_rq3a_keys}")

    diff_rq3b = semantic_pipeline_config_diff(c_full, c_rq3b)
    expected_rq3b_keys = {
        "msprt_min_refute_votes",
        "msprt_single_pass_prior",
        "stage2_clean_retry",
        "stage2_comment_gate_and_calibration",
        "stage2_schema_mode",
    }
    if set(diff_rq3b.keys()) != expected_rq3b_keys:
        raise AssertionError(f"RQ3-B semantic config diff mismatch: got {set(diff_rq3b.keys())} != {expected_rq3b_keys}")

    # Preserve historical v4.0 pipeline config hash invariant on v42_full
    v42_pcfg = build_pipeline_config_for_arm("v42_full")
    if v42_pcfg.config_sha256() != "a82f2b4eeb784e555b5142271a427bfa87ff96453503e136556f47e2f709b9e7":
        raise AssertionError(f"Historical v4.0 pipeline_config_sha256 drifted: {v42_pcfg.config_sha256()}")

    return {
        "arm_config_sha256_table": hashes,
        "uniform_envelope": {
            "max_requests": UNIFORM_MAX_REQUESTS,
            "cell_wall_timeout_s": UNIFORM_CELL_WALL_TIMEOUT_S,
            "max_output_tokens_cap": UNIFORM_MAX_OUTPUT_TOKENS,
            "flash_cell_cap_rmb": FLASH_CELL_CAP_RMB,
            "flagship_cell_cap_rmb": FLAGSHIP_CELL_CAP_RMB,
            "disable_thinking": True,
        },
        "rq3a_pillar_b_diff": {k: list(v) for k, v in diff_rq3a.items()},
        "rq3b_pillar_c_diff": {k: list(v) for k, v in diff_rq3b.items()},
    }


def ensure_readonly_v42_worktree(worktree_dir: Path = DEFAULT_V42_WORKTREE_DIR) -> Path:
    """Mount and verify a clean read-only git worktree @ `7493d7f7e66b324ec30662dfa536d042f20fd5c5`."""
    wt = worktree_dir.resolve()
    need_create = not (wt / "src" / "oskernel_agent").is_dir()
    if not need_create:
        chk = subprocess.run(
            ["git", "-C", str(wt), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if chk.returncode != 0 or chk.stdout.strip() != FROZEN_V42_GIT_COMMIT:
            need_create = True

    if need_create:
        if wt.exists():
            # Restore write perms before removal if an incomplete directory exists
            for p in wt.rglob("*"):
                with contextlib.suppress(OSError):
                    p.chmod(0o700 if p.is_dir() else 0o600)
            shutil.rmtree(wt, ignore_errors=True)
        subprocess.run(["git", "-C", str(AGENT_DIR), "worktree", "prune"], check=False, capture_output=True)
        wt.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "-C", str(AGENT_DIR), "worktree", "add", "--detach", str(wt), FROZEN_V42_GIT_COMMIT],
            check=True,
            capture_output=True,
            text=True,
        )

    head = subprocess.run(
        ["git", "-C", str(wt), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if head != FROZEN_V42_GIT_COMMIT:
        raise RuntimeError(f"v42 worktree HEAD mismatch: {head} != {FROZEN_V42_GIT_COMMIT}")
    status_out = subprocess.run(
        ["git", "-C", str(wt), "status", "--porcelain"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if status_out:
        # Restore write bits if a prior chmod altered +x filemode, reset cleanly to HEAD, and re-verify
        wt_src_fix = wt / "src"
        for p in wt_src_fix.rglob("*"):
            with contextlib.suppress(OSError):
                p.chmod(p.stat().st_mode | 0o200)
        with contextlib.suppress(OSError):
            wt_src_fix.chmod(wt_src_fix.stat().st_mode | 0o200)
        subprocess.run(["git", "-C", str(wt), "checkout", "--", "."], check=True, capture_output=True)
        status_out = subprocess.run(
            ["git", "-C", str(wt), "status", "--porcelain"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        if status_out:
            raise RuntimeError(f"v42 worktree is dirty: {status_out}")

    # Enforce read-only permissions on `src/` by stripping ONLY write bits (`~0o222`),
    # preserving git-tracked executable bits (`+x`) so `git status --porcelain` stays 100% clean!
    wt_src = wt / "src"
    for p in sorted(wt_src.rglob("*"), reverse=True):
        with contextlib.suppress(OSError):
            p.chmod(p.stat().st_mode & ~0o222)
    with contextlib.suppress(OSError):
        wt_src.chmod(wt_src.stat().st_mode & ~0o222)
    return wt


def counterbalanced_arms_for_snapshot(arms: list[str], snapshot_index: int) -> list[str]:
    """Deterministically rotate dynamic arm order across snapshots to prevent ordering bias."""
    if len(arms) <= 1:
        return list(arms)
    offset = int(snapshot_index) % len(arms)
    return list(arms[offset:]) + list(arms[:offset])


# ---------------------------------------------------------------------------
# Snapshot Registry Loader (`dev20` vs Post-Freeze `fresh_holdout_v5`) & Sandbox Isolation
# ---------------------------------------------------------------------------


def _verify_frozen_git_revision(expected_commit_sha: str) -> None:
    """Verify the executing repository HEAD matches the frozen commit and `src/` + runner are clean (G3-04)."""
    head_cp = subprocess.run(
        ["git", "-C", str(AGENT_DIR), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    )
    head_sha = head_cp.stdout.strip().lower()
    if head_sha != expected_commit_sha.lower():
        raise RuntimeError(
            f"Frozen code revision mismatch: executing HEAD={head_sha} != freeze seal commit={expected_commit_sha}"
        )
    st_cp = subprocess.run(
        [
            "git",
            "-C",
            str(AGENT_DIR),
            "status",
            "--porcelain",
            "--",
            "src/",
            "experiments/s1_m1_stability_20261129/run_paper_benchmark_v50.py",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    if st_cp.stdout.strip():
        raise RuntimeError(
            f"Post-freeze working-tree modifications detected in frozen production code:\n{st_cp.stdout.strip()}"
        )


_DEV20_CONTROL_ROLES_CACHE: dict[str, dict[str, Any]] | None = None


def _load_authoritative_dev20_control_roles() -> dict[str, dict[str, Any]]:
    """Derive Dev-20 control eligibility strictly from authoritative sealed pair/seed records (G3-06)."""
    global _DEV20_CONTROL_ROLES_CACHE
    if _DEV20_CONTROL_ROLES_CACHE is not None:
        return {sid: dict(info) for sid, info in _DEV20_CONTROL_ROLES_CACHE.items()}

    legacy_v42 = _get_legacy_v42()
    roles: dict[str, dict[str, Any]] = {}

    # 1. Track B authoritative pre-fix / post-fix assignments from sealed historical pair metadata
    for pair in legacy_v42.TRACK_B_PAIRS_META:
        pid = str(pair["pair_id"])
        pre_sid = str(pair["prefix_snapshot_id"])
        post_sid = str(pair["postfix_snapshot_id"])
        roles[pre_sid] = {"is_clean_control": False, "pair_role": "pre_fix", "pair_id": pid}
        roles[post_sid] = {"is_clean_control": True, "pair_role": "post_fix", "pair_id": pid}

    # 2. Track C authoritative seeded vs clean-control assignments from sealed seed metadata
    seeded_c_sids = {str(s["snapshot_id"]) for s in legacy_v42.TRACK_C_SEEDS_META}
    for sid, sp in legacy_v42.SNAPSHOT_SPECS.items():
        tc = str(sp.get("track_code") or "")
        if tc == "C":
            if sid in seeded_c_sids:
                roles[sid] = {"is_clean_control": False, "pair_role": "seeded"}
            else:
                if legacy_v42.SNAPSHOT_PATCHES.get(sid):
                    raise RuntimeError(f"Contradictory Dev-20 Track C snapshot {sid}: patches present without seeds")
                roles[sid] = {"is_clean_control": True, "pair_role": "clean_control"}
        elif tc == "A":
            roles[sid] = {"is_clean_control": False, "pair_role": "open_ended"}

    # 3. Cross-verify against sealed historical JSON manifests on disk whenever available
    tb_sealed = HISTORICAL_DEV20_ROOT / "sealed_manifests" / "track_b_gt_manifest.json"
    if tb_sealed.exists():
        tb_doc = json.loads(tb_sealed.read_text(encoding="utf-8"))
        for pid, pinfo in (tb_doc.get("pairs") or {}).items():
            pre_sid = str(pinfo["prefix_snapshot_id"])
            post_sid = str(pinfo["postfix_snapshot_id"])
            if roles.get(pre_sid, {}).get("is_clean_control") is not False:
                raise RuntimeError(f"Sealed track_b_gt_manifest mismatch for pre-fix {pre_sid} ({pid})")
            if roles.get(post_sid, {}).get("is_clean_control") is not True:
                raise RuntimeError(f"Sealed track_b_gt_manifest mismatch for post-fix {post_sid} ({pid})")

    tc_sealed = HISTORICAL_DEV20_ROOT / "sealed_manifests" / "track_c_seed_manifest.json"
    if tc_sealed.exists():
        tc_doc = json.loads(tc_sealed.read_text(encoding="utf-8"))
        for sid, sinfo in (tc_doc.get("snapshot_roles") or {}).items():
            r_str = str(sinfo.get("role") or "").strip().lower()
            expected_clean = r_str in {"clean", "clean_control"}
            if roles.get(sid, {}).get("is_clean_control") is not expected_clean:
                raise RuntimeError(f"Sealed track_c_seed_manifest mismatch for {sid}: role={r_str!r}")

    if set(roles.keys()) != set(legacy_v42.SNAPSHOT_SPECS.keys()):
        missing = sorted(set(legacy_v42.SNAPSHOT_SPECS.keys()) - set(roles.keys()))
        raise RuntimeError(f"Incomplete Dev-20 authoritative control roles: missing={missing}")

    _DEV20_CONTROL_ROLES_CACHE = roles
    return {sid: dict(info) for sid, info in roles.items()}


def _resolve_control_role_from_spec(
    snapshot_id: str,
    spec: dict[str, Any],
    *,
    sealed_pair_roles: dict[str, tuple[bool, str]] | None = None,
) -> tuple[bool, str]:
    """Resolve authoritative `(is_clean_control, pair_role)` for a snapshot, forbidding undocumented fallbacks (G3-06)."""
    tc = str(spec.get("track_code") or "").strip().upper()
    role_raw = str(spec.get("pair_role") or spec.get("control_role") or "").strip().lower()
    explicit_bool = spec.get("is_clean_control")
    if explicit_bool is not None and not isinstance(explicit_bool, bool):
        raise RuntimeError(f"Invalid non-boolean `is_clean_control` on snapshot {snapshot_id}: {explicit_bool!r}")

    derived_from_role: bool | None = None
    norm_role = ""
    if role_raw in {"clean", "clean_control"}:
        derived_from_role, norm_role = True, "clean_control"
    elif role_raw in {"post_fix", "postfix"}:
        derived_from_role, norm_role = True, "post_fix"
    elif role_raw == "seeded":
        derived_from_role, norm_role = False, "seeded"
    elif role_raw in {"pre_fix", "prefix"}:
        derived_from_role, norm_role = False, "pre_fix"
    elif role_raw in {"open_ended", "natural"}:
        derived_from_role, norm_role = False, "open_ended"
    elif role_raw:
        raise RuntimeError(f"Unrecognized control/pair_role on snapshot {snapshot_id}: {role_raw!r}")

    if explicit_bool is not None and derived_from_role is not None and explicit_bool != derived_from_role:
        raise RuntimeError(
            f"Contradictory `is_clean_control`={explicit_bool} vs `pair_role`={role_raw!r} on snapshot {snapshot_id}"
        )

    sealed_val = sealed_pair_roles.get(snapshot_id) if sealed_pair_roles else None
    if sealed_val is not None:
        s_clean, s_role = sealed_val
        if explicit_bool is not None and explicit_bool != s_clean:
            raise RuntimeError(f"Sealed pair manifest contradicts `is_clean_control` on {snapshot_id}")
        if derived_from_role is not None and derived_from_role != s_clean:
            raise RuntimeError(f"Sealed pair manifest contradicts `pair_role` on {snapshot_id}")
        return s_clean, (norm_role or s_role)

    if tc == "A":
        if explicit_bool is True or derived_from_role is True:
            raise RuntimeError(f"Track A snapshot {snapshot_id} cannot be marked as clean control")
        return False, (norm_role or "open_ended")

    if explicit_bool is not None:
        default_r = ("clean_control" if tc == "C" else "post_fix") if explicit_bool else ("seeded" if tc == "C" else "pre_fix")
        return explicit_bool, (norm_role or default_r)
    if derived_from_role is not None:
        return derived_from_role, norm_role

    raise RuntimeError(
        f"Snapshot {snapshot_id} (track={tc or 'unknown'}) lacks authoritative `is_clean_control`/`pair_role` metadata!"
    )


_DEV20_EXCLUDED_CACHE: tuple[set[tuple[str, str]], set[str], set[str]] | None = None


def _load_dev20_excluded_paths_and_digests() -> tuple[set[tuple[str, str]], set[str], set[str]]:
    """Return cached Dev-20 `(kernel, norm_path)` pairs, 32 canonical target paths, and 49 content SHA-256 digests (G3-06A)."""
    global _DEV20_EXCLUDED_CACHE
    if _DEV20_EXCLUDED_CACHE is not None:
        kp, ap, dg = _DEV20_EXCLUDED_CACHE
        return set(kp), set(ap), set(dg)
    dev20_specs = _get_legacy_v42().SNAPSHOT_SPECS
    kernel_paths: set[tuple[str, str]] = set()
    all_paths: set[str] = set()
    for dsp in dev20_specs.values():
        sk = str(dsp.get("source_kernel") or "").strip().lower()
        for mf in dsp.get("manifest") or []:
            np = posixpath.normpath(str(mf).strip().replace("\\", "/"))
            kernel_paths.add((sk, np))
            all_paths.add(np)
    digests: set[str] = set()
    pub8 = HISTORICAL_DEV20_ROOT / "sealed_manifests" / "public_snapshots_manifest.json"
    if pub8.exists():
        pub8_doc = json.loads(pub8.read_text(encoding="utf-8"))
        for sp_info in (pub8_doc.get("snapshots") or {}).values():
            for digest in (sp_info.get("manifest_sha256") or {}).values():
                if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest.strip().lower()):
                    digests.add(digest.strip().lower())
    inv_p = DEFAULT_OUT_ROOT / "dev20_historical_inventory.json"
    if inv_p.exists():
        inv_doc = json.loads(inv_p.read_text(encoding="utf-8"))
        for digest in inv_doc.get("dev20_target_file_content_sha256_exclusion_set") or []:
            if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest.strip().lower()):
                digests.add(digest.strip().lower())
    _DEV20_EXCLUDED_CACHE = (kernel_paths, all_paths, digests)
    return set(kernel_paths), set(all_paths), set(digests)


def _canonicalize_rel_manifest_path(raw_path: Any, snapshot_id: str) -> str:
    """Enforce strictly canonical relative POSIX manifest paths (rejecting `./`, `//`, `..`, backslashes, G3-06A)."""
    if not isinstance(raw_path, str) or not raw_path.strip() or raw_path != raw_path.strip():
        raise RuntimeError(f"Snapshot {snapshot_id} contains invalid manifest path entry: {raw_path!r}")
    if "\\" in raw_path or raw_path.startswith("/") or raw_path.endswith("/"):
        raise RuntimeError(f"Snapshot {snapshot_id} contains non-canonical or absolute manifest path: {raw_path!r}")
    norm_p = posixpath.normpath(raw_path)
    if norm_p in ("", ".", "..") or norm_p.startswith("../") or "/../" in norm_p:
        raise RuntimeError(f"Snapshot {snapshot_id} contains illegal non-relative manifest path: {raw_path!r}")
    if raw_path != norm_p:
        raise RuntimeError(
            f"Snapshot {snapshot_id} contains non-canonical manifest path {raw_path!r} (canonical={norm_p!r})"
        )
    return norm_p


def load_tier_registry(out_root: Path, tier: str, *, verify_git_head: bool = True) -> dict[str, Any]:
    """Load snapshot specs, patches, and duplicate-prune rules for `dev20` or `fresh_holdout_v5`."""
    if tier == "dev20":
        legacy_v42 = _get_legacy_v42()
        dev20_roles = _load_authoritative_dev20_control_roles()
        pub_path = HISTORICAL_DEV20_ROOT / "sealed_manifests" / "public_snapshots_manifest.json"
        expected_hashes: dict[str, dict[str, str]] = {}
        if pub_path.exists():
            pub = json.loads(pub_path.read_text(encoding="utf-8"))
            for sid, info in (pub.get("snapshots") or {}).items():
                expected_hashes[sid] = dict(info["manifest_sha256"])
        enriched_specs: dict[str, dict[str, Any]] = {}
        for sid, sp in legacy_v42.SNAPSHOT_SPECS.items():
            sp_copy = dict(sp)
            role_info = dev20_roles[sid]
            sp_copy["is_clean_control"] = bool(role_info["is_clean_control"])
            sp_copy["pair_role"] = str(role_info["pair_role"])
            if "pair_id" in role_info and "pair_id" not in sp_copy:
                sp_copy["pair_id"] = str(role_info["pair_id"])
            enriched_specs[sid] = sp_copy
        return {
            "tier": "dev20",
            "specs": enriched_specs,
            "patches": {
                sid: [list(h) for h in hunks] for sid, hunks in legacy_v42.SNAPSHOT_PATCHES.items()
            },
            "prune_paths": {
                sid: list(paths) for sid, paths in legacy_v42.SNAPSHOT_SANDBOX_PRUNE_PATHS.items()
            },
            "auto_prune_duplicate_basenames": False,
            "expected_manifest_sha256": expected_hashes,
        }

    if tier == "fresh_holdout_v5":
        sealed_dir = out_root / "sealed_manifests"
        specs_path = sealed_dir / "fresh_holdout_v5_specs.json"
        master_path = sealed_dir / "fresh_holdout_v5_master_seal.json"
        pub_path = sealed_dir / "public_snapshots_manifest.json"
        freeze_path = out_root / "v50_code_freeze_seal.json"
        if not freeze_path.exists():
            raise RuntimeError(
                f"Temporal gate violation: v50_code_freeze_seal.json missing at {freeze_path}"
            )
        if not specs_path.exists() or not master_path.exists() or not pub_path.exists():
            raise RuntimeError(
                f"Fresh-Holdout-v5 sealed manifests incomplete in {sealed_dir}; "
                "require fresh_holdout_v5_specs.json, fresh_holdout_v5_master_seal.json, and public_snapshots_manifest.json."
            )
        freeze_sha = _sha256_file(freeze_path)
        freeze_doc = json.loads(freeze_path.read_text(encoding="utf-8"))
        master_doc = json.loads(master_path.read_text(encoding="utf-8"))
        if not isinstance(freeze_doc, dict) or not isinstance(master_doc, dict):
            raise RuntimeError("Malformed freeze seal or master seal JSON (expected object).")

        frozen_commit = str(freeze_doc.get("frozen_v50_commit_sha") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{40}", frozen_commit):
            raise RuntimeError(
                f"Invalid or missing frozen_v50_commit_sha in {freeze_path}: {frozen_commit!r}"
            )
        raw_freeze_epoch = freeze_doc.get("sealed_at_epoch_s")
        if raw_freeze_epoch is None:
            raw_freeze_epoch = freeze_doc.get("frozen_at_epoch")
        freeze_epoch = _strict_finite_epoch_s(raw_freeze_epoch, field_name="v50_code_freeze_seal.sealed_at_epoch_s")
        if verify_git_head:
            _verify_frozen_git_revision(frozen_commit)

        embedded_freeze_sha = str(master_doc.get("v50_code_freeze_seal_sha256") or "").strip().lower()
        if embedded_freeze_sha != freeze_sha:
            raise RuntimeError(
                "Temporal provenance mismatch: fresh_holdout_v5_master_seal.json does not embed current v50_code_freeze_seal_sha256!"
            )
        raw_master_epoch = master_doc.get("sealed_at_epoch_s")
        if raw_master_epoch is None:
            raw_master_epoch = master_doc.get("sealed_at_epoch")
        master_epoch = _strict_finite_epoch_s(raw_master_epoch, field_name="fresh_holdout_v5_master_seal.sealed_at_epoch_s")
        if not (master_epoch > freeze_epoch):
            raise RuntimeError(
                "Temporal ordering violation: fresh_holdout_v5_master_seal.json timestamp must be strictly after v50_code_freeze_seal.json!"
            )

        manifest_shas = master_doc.get("manifest_files_sha256")
        if not isinstance(manifest_shas, dict):
            raise RuntimeError("Missing mandatory `manifest_files_sha256` dictionary in fresh_holdout_v5_master_seal.json!")
        expected_specs_sha = str(manifest_shas.get("fresh_holdout_v5_specs.json") or "").strip().lower()
        expected_pub_sha = str(manifest_shas.get("public_snapshots_manifest.json") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", expected_specs_sha):
            raise RuntimeError("Missing or invalid mandatory SHA-256 for fresh_holdout_v5_specs.json in master seal!")
        if not re.fullmatch(r"[0-9a-f]{64}", expected_pub_sha):
            raise RuntimeError("Missing or invalid mandatory SHA-256 for public_snapshots_manifest.json in master seal!")
        if _sha256_file(specs_path) != expected_specs_sha:
            raise RuntimeError("SHA-256 drift detected on fresh_holdout_v5_specs.json!")
        if _sha256_file(pub_path) != expected_pub_sha:
            raise RuntimeError("SHA-256 drift detected on public_snapshots_manifest.json!")

        raw_specs = json.loads(specs_path.read_text(encoding="utf-8"))
        snaps_dict = raw_specs.get("snapshots") if isinstance(raw_specs, dict) else None
        if not isinstance(snaps_dict, dict) or not snaps_dict:
            raise RuntimeError("fresh_holdout_v5_specs.json contains no snapshots!")

        pub = json.loads(pub_path.read_text(encoding="utf-8"))
        pub_snaps = pub.get("snapshots") if isinstance(pub, dict) else None
        if not isinstance(pub_snaps, dict) or set(pub_snaps.keys()) != set(snaps_dict.keys()):
            raise RuntimeError("public_snapshots_manifest.json `snapshots` keys do not exactly match fresh_holdout_v5_specs.json!")

        # Cross-verify sealed Track B / Track C pair/role & pair_id manifests when present or hashed in master seal (G3-06)
        sealed_pair_roles: dict[str, tuple[bool, str]] = {}
        sealed_pair_ids: dict[str, str] = {}
        tb_v5 = sealed_dir / "track_b_v5_gt_manifest.json"
        if "track_b_v5_gt_manifest.json" in manifest_shas:
            exp_tb_sha = str(manifest_shas["track_b_v5_gt_manifest.json"] or "").strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", exp_tb_sha) or not tb_v5.exists() or _sha256_file(tb_v5) != exp_tb_sha:
                raise RuntimeError("Missing or SHA-256 drifted track_b_v5_gt_manifest.json!")
        if tb_v5.exists():
            tb_doc = json.loads(tb_v5.read_text(encoding="utf-8"))
            pairs_obj = tb_doc.get("pairs") if isinstance(tb_doc, dict) else None
            pairs_items: list[tuple[str, Any]] = (
                list(pairs_obj.items())
                if isinstance(pairs_obj, dict)
                else ([(str(p.get("pair_id") or ""), p) for p in pairs_obj] if isinstance(pairs_obj, list) else [])
            )
            seen_tb_pids: set[str] = set()
            for k_pid, pinfo in pairs_items:
                if not isinstance(pinfo, dict):
                    raise RuntimeError("Malformed pair entry in track_b_v5_gt_manifest.json!")
                pid = str(pinfo.get("pair_id") or k_pid).strip()
                pre_s = str(pinfo.get("prefix_snapshot_id") or "").strip()
                post_s = str(pinfo.get("postfix_snapshot_id") or "").strip()
                if not pid or not pre_s or not post_s or pre_s == post_s:
                    raise RuntimeError(
                        f"Incomplete Track B pair record in track_b_v5_gt_manifest.json: pair_id={pid!r}, pre={pre_s!r}, post={post_s!r}"
                    )
                if pid in seen_tb_pids:
                    raise RuntimeError(f"Duplicate Track B pair_id {pid!r} in track_b_v5_gt_manifest.json!")
                seen_tb_pids.add(pid)
                if pre_s in sealed_pair_ids or post_s in sealed_pair_ids:
                    raise RuntimeError(f"Duplicate Track B snapshot assignment in track_b_v5_gt_manifest.json for {pid!r}!")
                sealed_pair_roles[pre_s] = (False, "pre_fix")
                sealed_pair_roles[post_s] = (True, "post_fix")
                sealed_pair_ids[pre_s] = pid
                sealed_pair_ids[post_s] = pid

        tc_v5 = sealed_dir / "track_c_v5_seed_manifest.json"
        if "track_c_v5_seed_manifest.json" in manifest_shas:
            exp_tc_sha = str(manifest_shas["track_c_v5_seed_manifest.json"] or "").strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", exp_tc_sha) or not tc_v5.exists() or _sha256_file(tc_v5) != exp_tc_sha:
                raise RuntimeError("Missing or SHA-256 drifted track_c_v5_seed_manifest.json!")
        if tc_v5.exists():
            tc_doc = json.loads(tc_v5.read_text(encoding="utf-8"))
            sroles = tc_doc.get("snapshot_roles") if isinstance(tc_doc, dict) else None
            if isinstance(sroles, dict):
                for r_sid, r_info in sroles.items():
                    r_val = str((r_info or {}).get("role") or "").strip().lower()
                    if r_val in {"clean", "clean_control"}:
                        sealed_pair_roles[str(r_sid)] = (True, "clean_control")
                    elif r_val == "seeded":
                        sealed_pair_roles[str(r_sid)] = (False, "seeded")

        dev20_specs = _get_legacy_v42().SNAPSHOT_SPECS
        overlap_dev20_ids = sorted(set(snaps_dict.keys()) & set(dev20_specs.keys()))
        if overlap_dev20_ids:
            raise RuntimeError(
                f"fresh_holdout_v5_specs.json overlaps Tier-1 Dev-20 snapshot ID(s): {overlap_dev20_ids}"
            )
        dev20_kernel_paths, dev20_all_rel_paths, dev20_excluded_digests = _load_dev20_excluded_paths_and_digests()
        expected_hashes: dict[str, dict[str, str]] = {}
        validated_specs: dict[str, dict[str, Any]] = {}
        for sid, sp in snaps_dict.items():
            if not isinstance(sp, dict):
                raise RuntimeError(f"Malformed snapshot spec for {sid}: expected object")
            for req_str_k in ("sandbox_name", "track", "track_code", "language", "source_kernel", "domain_note"):
                v_s = sp.get(req_str_k)
                if not isinstance(v_s, str) or not v_s.strip():
                    raise RuntimeError(f"Snapshot {sid} missing mandatory non-empty string field `{req_str_k}`!")
            norm_tc = str(sp["track_code"]).strip().upper()
            norm_lang = str(sp["language"]).strip().lower()
            if norm_tc not in ("A", "B", "C"):
                raise RuntimeError(f"Snapshot {sid} has invalid track_code={sp['track_code']!r}")
            if norm_lang not in ("c", "rust"):
                raise RuntimeError(f"Snapshot {sid} has invalid language={sp['language']!r}")
            raw_manifest = sp.get("manifest")
            if not isinstance(raw_manifest, list) or len(raw_manifest) == 0:
                raise RuntimeError(f"Snapshot {sid} has empty or missing mandatory `manifest` list!")
            req_files_list: list[str] = []
            for m_item in raw_manifest:
                canon_m = _canonicalize_rel_manifest_path(m_item, sid)
                req_files_list.append(canon_m)
            if len(set(req_files_list)) != len(req_files_list):
                raise RuntimeError(f"Snapshot {sid} contains duplicate entries in `manifest`!")
            sk_norm = str(sp["source_kernel"]).strip().lower()
            overlap_targets = [
                f for f in req_files_list if (sk_norm, f) in dev20_kernel_paths or f in dev20_all_rel_paths
            ]
            if overlap_targets:
                raise RuntimeError(
                    f"fresh_holdout_v5 snapshot {sid} overlaps excluded Tier-1 Dev-20 target path(s) in {sk_norm}: {overlap_targets}"
                )

            pinfo = pub_snaps.get(sid)
            if not isinstance(pinfo, dict) or not isinstance(pinfo.get("manifest_sha256"), dict) or not pinfo["manifest_sha256"]:
                raise RuntimeError(f"Missing or empty sealed per-snapshot manifest_sha256 for {sid} in public_snapshots_manifest.json!")
            m_map: dict[str, str] = {}
            for k_f, v_h in pinfo["manifest_sha256"].items():
                canon_kf = _canonicalize_rel_manifest_path(k_f, sid)
                if not isinstance(v_h, str) or not re.fullmatch(r"[0-9a-f]{64}", v_h.lower()):
                    raise RuntimeError(f"Invalid per-file SHA-256 entry for snapshot {sid}: {k_f!r} -> {v_h!r}")
                norm_vh = v_h.lower()
                if norm_vh in dev20_excluded_digests:
                    raise RuntimeError(
                        f"fresh_holdout_v5 snapshot {sid} file {canon_kf!r} matches excluded Tier-1 Dev-20 content SHA-256 digest ({norm_vh})!"
                    )
                if canon_kf in m_map:
                    raise RuntimeError(f"Duplicate canonical path {canon_kf!r} in manifest_sha256 for {sid}!")
                m_map[canon_kf] = norm_vh
            if set(m_map.keys()) != set(req_files_list):
                raise RuntimeError(f"Incomplete or mismatched per-file SHA-256 digests for snapshot {sid}!")
            expected_hashes[sid] = m_map

            is_clean, norm_role = _resolve_control_role_from_spec(sid, sp, sealed_pair_roles=sealed_pair_roles)
            sp_copy = dict(sp)
            sp_copy["track_code"] = norm_tc
            sp_copy["language"] = norm_lang
            sp_copy["manifest"] = list(req_files_list)
            if "in_phase4_core10" in sp_copy and not isinstance(sp_copy["in_phase4_core10"], bool):
                raise RuntimeError(
                    f"Snapshot {sid} has non-boolean `in_phase4_core10`: {sp_copy['in_phase4_core10']!r}"
                )
            # Propagate & cross-verify authoritative Track B pair_id from sealed `track_b_v5_gt_manifest.json` (G3-06)!
            if norm_tc == "B" and tb_v5.exists():
                if sid not in sealed_pair_ids:
                    raise RuntimeError(f"Track B snapshot {sid} missing from sealed track_b_v5_gt_manifest.json!")
                raw_pid = sp_copy.get("pair_id")
                if raw_pid is not None and str(raw_pid).strip() and str(raw_pid).strip() != sealed_pair_ids[sid]:
                    raise RuntimeError(
                        f"Track B pair_id mismatch for {sid}: spec={raw_pid!r} != sealed={sealed_pair_ids[sid]!r}"
                    )
                sp_copy["pair_id"] = sealed_pair_ids[sid]
            sp_copy["is_clean_control"] = is_clean
            sp_copy["pair_role"] = norm_role
            validated_specs[sid] = sp_copy

        try:
            validate_phase3_confirmatory_composition(validated_specs)
        except ValueError as exc:
            raise RuntimeError(f"Invalid Fresh-Holdout-v5 4/12/6 cohort composition: {exc}") from exc

        def _validate_sealed_core10_ids_decl(raw_val: Any, source_name: str) -> list[str]:
            if (
                not isinstance(raw_val, list)
                or len(raw_val) != 10
                or not all(isinstance(x, str) and bool(x.strip()) for x in raw_val)
                or len(set(raw_val)) != 10
            ):
                raise RuntimeError(
                    f"Malformed `phase4_core10_snapshot_ids` in {source_name} (expected 10 unique non-empty strings)!"
                )
            return list(raw_val)

        master_c10: list[str] | None = None
        if "phase4_core10_snapshot_ids" in master_doc:
            master_c10 = _validate_sealed_core10_ids_decl(
                master_doc["phase4_core10_snapshot_ids"], "fresh_holdout_v5_master_seal.json"
            )
        specs_c10: list[str] | None = None
        if "phase4_core10_snapshot_ids" in raw_specs:
            specs_c10 = _validate_sealed_core10_ids_decl(
                raw_specs["phase4_core10_snapshot_ids"], "fresh_holdout_v5_specs.json"
            )
        if master_c10 is not None and specs_c10 is not None and set(master_c10) != set(specs_c10):
            raise RuntimeError(
                f"Contradictory `phase4_core10_snapshot_ids` across sealed manifests: "
                f"master={sorted(master_c10)} != specs={sorted(specs_c10)}"
            )
        sealed_core10_ids_raw = master_c10 if master_c10 is not None else specs_c10

        if sealed_core10_ids_raw is not None or any(sp.get("in_phase4_core10") is True for sp in validated_specs.values()):
            try:
                validate_phase4_core10_selection(validated_specs, sealed_core10_ids=sealed_core10_ids_raw)
            except ValueError as exc:
                raise RuntimeError(f"Invalid Phase 4 core10 membership in fresh_holdout_v5_specs.json: {exc}") from exc

        return {
            "tier": "fresh_holdout_v5",
            "frozen_v50_commit_sha": frozen_commit,
            "v50_code_freeze_seal_sha256": freeze_sha,
            "specs": validated_specs,
            "patches": dict(raw_specs.get("patches") or {}),
            "prune_paths": dict(raw_specs.get("prune_paths") or {}),
            "auto_prune_duplicate_basenames": True,
            "expected_manifest_sha256": expected_hashes,
            "phase4_core10_snapshot_ids": list(sealed_core10_ids_raw) if sealed_core10_ids_raw is not None else None,
        }

    raise ValueError(f"Unsupported tier: {tier!r}")


_GENERIC_NON_PRUNABLE_BASENAMES = frozenset({"mod.rs", "lib.rs", "main.rs"})


def _apply_patches_and_prune_sandbox(
    snapshot_id: str,
    sandbox: Path,
    *,
    spec: dict[str, Any],
    patches: list[list[str] | tuple[str, str, str]],
    explicit_prune_paths: list[str],
    auto_prune_duplicate_basenames: bool,
) -> dict[str, Any]:
    """Apply deterministic patches (checking zero hint tokens) and strip cross-port duplicate copies."""
    applied: list[dict[str, Any]] = []
    for rel, old, new in patches:
        fp = sandbox / rel
        if not fp.exists():
            raise FileNotFoundError(f"Patch target missing in sandbox: {fp}")
        txt = fp.read_text(encoding="utf-8")
        cnt = txt.count(old)
        if cnt != 1:
            raise AssertionError(
                f"Expected exact single match for patch on {snapshot_id}:{rel}, found {cnt}"
            )
        old_lines = set(old.splitlines())
        for ln in new.splitlines():
            if ln in old_lines:
                continue
            upper = ln.upper()
            for tok in FORBIDDEN_HINT_TOKENS:
                if re.search(rf"\b{re.escape(tok)}\b", upper):
                    raise AssertionError(
                        f"Forbidden hint token `{tok}` detected in patch for {snapshot_id}:{rel}: {ln!r}"
                    )
        fp.write_text(txt.replace(old, new, 1), encoding="utf-8")
        applied.append({"file": rel, "old_len": len(old), "new_len": len(new)})

    pruned: list[str] = []
    for rel in explicit_prune_paths:
        fp = sandbox / rel
        if not fp.exists():
            raise FileNotFoundError(f"Expected duplicate copy to prune is missing for {snapshot_id}: {rel}")
        fp.unlink()
        pruned.append(rel)

    if auto_prune_duplicate_basenames:
        manifest_set = {str(m).replace("\\", "/").lstrip("./") for m in spec["manifest"]}
        target_basenames = {
            Path(m).name for m in manifest_set if Path(m).name not in _GENERIC_NON_PRUNABLE_BASENAMES
        }
        if target_basenames:
            for cand_fp in sorted(sandbox.rglob("*")):
                if not cand_fp.is_file():
                    continue
                rel_cand = cand_fp.relative_to(sandbox).as_posix()
                if rel_cand in manifest_set or rel_cand.startswith("vendor/"):
                    continue
                if cand_fp.name in target_basenames:
                    cand_fp.unlink()
                    pruned.append(rel_cand)

    return {"applied_patches": applied, "pruned_duplicates": pruned}


@contextlib.contextmanager
def isolated_snapshot_sandbox(
    snapshot_id: str,
    *,
    registry: dict[str, Any],
    tmp_base: Path | None = None,
) -> Iterator[tuple[Path, dict[str, str], dict[str, Any]]]:
    """Materialize one anonymous snapshot in `/tmp/`, strip duplicate mirrors, verify SHA-256 pre/post, and wipe."""
    spec = registry["specs"][snapshot_id]
    if not isinstance(spec.get("manifest"), list) or len(spec["manifest"]) == 0:
        raise RuntimeError(f"Refusing to materialize snapshot {snapshot_id} with empty manifest!")
    src_kernel = KERNELS_ROOT / spec["source_kernel"]
    if not src_kernel.exists():
        raise FileNotFoundError(f"Frozen source kernel missing: {src_kernel}")

    iso_parent = Path(
        tempfile.mkdtemp(
            prefix=f"oskernel_v50_iso_{os.getpid()}_{secrets.token_hex(4)}_",
            dir=str(tmp_base) if tmp_base is not None else "/tmp",
        )
    )
    sandbox = iso_parent / spec["sandbox_name"]
    try:
        legacy_v42 = _get_legacy_v42()
        legacy_v42._copy_kernel_clean(src_kernel, sandbox)
        mat_meta = _apply_patches_and_prune_sandbox(
            snapshot_id,
            sandbox,
            spec=spec,
            patches=registry["patches"].get(snapshot_id, []),
            explicit_prune_paths=registry["prune_paths"].get(snapshot_id, []),
            auto_prune_duplicate_basenames=bool(registry.get("auto_prune_duplicate_basenames", False)),
        )

        subdirs = list(iso_parent.iterdir())
        assert len(subdirs) == 1 and subdirs[0] == sandbox, f"Isolation breach in {iso_parent}: {subdirs}"
        assert not (sandbox / ".git").exists(), f".git leaked into {sandbox}"
        assert not any(sandbox.glob("*.pdf")), f"PDF leaked into {sandbox}"
        assert not (sandbox / "seed_manifest.json").exists(), "seed_manifest leaked into sandbox"
        if spec["source_kernel"] == "mossos":
            assert (sandbox / "vendor").is_dir(), "mossos/vendor/ must remain intact!"

        pre_hashes = legacy_v42._hash_manifest_files(sandbox, spec["manifest"])
        if registry.get("tier") == "fresh_holdout_v5":
            _, _, dev20_digests = _load_dev20_excluded_paths_and_digests()
            bad_digests = {f: h for f, h in pre_hashes.items() if h.lower() in dev20_digests}
            if bad_digests:
                raise RuntimeError(
                    f"Materialized fresh_holdout_v5 snapshot {snapshot_id} matches excluded Tier-1 Dev-20 content SHA-256: {bad_digests}"
                )
        expected_sha = (registry.get("expected_manifest_sha256") or {}).get(snapshot_id)
        if registry.get("tier") == "fresh_holdout_v5" and expected_sha is None:
            raise RuntimeError(
                f"Missing mandatory sealed manifest_sha256 for confirmatory snapshot {snapshot_id}!"
            )
        if expected_sha is not None and pre_hashes != expected_sha:
            raise RuntimeError(
                f"Pre-run manifest SHA-256 mismatch for {snapshot_id}: got {pre_hashes} != expected {expected_sha}"
            )
        yield sandbox, pre_hashes, mat_meta

        post_hashes = legacy_v42._hash_manifest_files(sandbox, spec["manifest"])
        if post_hashes != pre_hashes:
            raise RuntimeError(
                f"Post-run manifest mutation detected in read-only sandbox for {snapshot_id}: {post_hashes} != {pre_hashes}"
            )
    finally:
        shutil.rmtree(iso_parent, ignore_errors=True)


def _gcc_flags_for_spec(spec: dict[str, Any], sandbox: Path) -> list[str]:
    if spec.get("gcc_flags"):
        return [str(f).replace("{sandbox}", str(sandbox)) for f in spec["gcc_flags"]]
    k = spec["source_kernel"]
    manifest_join = " ".join(spec.get("manifest") or [])
    if k == "threadx":
        if "module_manager" in manifest_join or "common_modules" in manifest_join:
            return [
                f"-I{sandbox / 'common/inc'}",
                f"-I{sandbox / 'common_modules/inc'}",
                f"-I{sandbox / 'common_modules/module_manager/inc'}",
                f"-I{sandbox / 'ports/linux/gnu/inc'}",
                f"-I{sandbox / 'ports_module/cortex_a35_smp/gnu/inc'}",
            ]
        return [
            f"-I{sandbox / 'common/inc'}",
            f"-I{sandbox / 'ports/linux/gnu/inc'}",
        ]
    if k == "contiki_ng":
        return [
            "-DCONTIKI=1",
            "-DCONTIKI_TARGET_NATIVE=1",
            "-DNETSTACK_CONF_WITH_IPV6=1",
            "-DROUTING_CONF_RPL_LITE=1",
            "-DMAC_CONF_WITH_CSMA=1",
            "-DUIP_CONF_TCP=1",
            "-DUIP_CONF_TAG_TC_WITH_VARIABLE_RETRANSMISSIONS=1",
            f"-I{sandbox / 'os'}",
            f"-I{sandbox / 'os/sys'}",
            f"-I{sandbox / 'os/lib'}",
            f"-I{sandbox / 'os/net'}",
            f"-I{sandbox / 'os/net/ipv6'}",
            f"-I{sandbox / 'os/net/routing'}",
            f"-I{sandbox / 'os/net/routing/rpl-lite'}",
            f"-I{sandbox / 'os/net/mac'}",
            f"-I{sandbox / 'os/net/mac/csma'}",
            f"-I{sandbox / 'arch/platform/native'}",
            f"-I{sandbox / 'arch/cpu/native'}",
        ]
    if k == "freertos":
        flags = [
            f"-I{sandbox / 'include'}",
            f"-I{sandbox / 'portable/ThirdParty/GCC/Posix'}",
            f"-I{sandbox / 'portable/ThirdParty/GCC/Posix/utils'}",
        ]
        if "ARMv8M/secure" in manifest_join:
            flags = [
                "-DconfigENABLE_MPU=1",
                "-DconfigENABLE_TRUSTZONE=1",
                f"-I{sandbox / 'include'}",
                f"-I{sandbox / 'portable/ARMv8M/secure/context'}",
                f"-I{sandbox / 'portable/ARMv8M/secure/heap'}",
                f"-I{sandbox / 'portable/ARMv8M/secure/macros'}",
            ]
        return flags
    if k == "chibios":
        return [
            "-DCH_CFG_USE_MESSAGES=TRUE",
            "-DCH_CFG_USE_MAILBOXES=TRUE",
            "-DCH_CFG_USE_SEMAPHORES=TRUE",
            "-DCH_CFG_USE_MUTEXES=TRUE",
            "-DCH_CFG_USE_CONDVARS=TRUE",
            "-DCH_CFG_USE_EVENTS=TRUE",
            "-DCH_CFG_USE_MEMCORE=TRUE",
            "-DCH_CFG_USE_HEAP=TRUE",
            "-DCH_CFG_USE_MEMPOOLS=TRUE",
            "-DCH_CFG_USE_DYNAMIC=TRUE",
            f"-I{sandbox / 'os/rt/include'}",
            f"-I{sandbox / 'os/oslib/include'}",
            f"-I{sandbox / 'os/common/portability/GCC'}",
            f"-I{sandbox / 'os/common/ports/SIMIA32'}",
        ]
    if k == "sc7":
        return [
            "-ffreestanding",
            "-DNUMCPU=1",
            "-DDEBUG=0",
            "-DRISCV=1",
            f"-I{sandbox / 'include'}",
            f"-I{sandbox / 'include/kernel'}",
            f"-I{sandbox / 'include/kernel/fs'}",
            f"-I{sandbox / 'include/hsai'}",
            f"-I{sandbox / 'include/hal/riscv'}",
            f"-I{sandbox / 'include/hal/loongarch'}",
            f"-I{sandbox / 'kernel'}",
        ]
    return []


# ---------------------------------------------------------------------------
# Canonical Cell Status Classifiers (U7)
# ---------------------------------------------------------------------------


def classify_internal_cell_status(
    *,
    timed_out: bool,
    worker_rc: int,
    worker_payload: dict[str, Any] | None,
    proxy_summary: dict[str, Any],
) -> str:
    if timed_out:
        return "timeout"
    if int(proxy_summary.get("provider_billing_402_count") or 0) > 0:
        return "provider_billing_error"
    ref_codes = list(proxy_summary.get("refusal_codes") or [])
    if "capped_rmb" in ref_codes:
        return "capped_rmb"
    if "capped_requests" in ref_codes or int(proxy_summary.get("refused_requests") or 0) > 0:
        return "capped_requests"
    if worker_payload is None or worker_rc != 0:
        return "cli_error"
    if bool(worker_payload.get("s1_aborted_on_billing_error")) or bool(worker_payload.get("s2_aborted_on_billing_error")):
        return "provider_billing_error"
    if bool(worker_payload.get("s1_aborted_on_dollar_cap")) or bool(worker_payload.get("s2_aborted_on_dollar_cap")):
        return "capped_rmb"
    if bool(worker_payload.get("s1_aborted_on_request_budget")) or bool(worker_payload.get("s2_aborted_on_request_budget")):
        return "capped_requests"
    planned_shards = int(worker_payload.get("planned_shards") or 0)
    completed_shards = int(worker_payload.get("completed_shards") or 0)
    if (not bool(worker_payload.get("s1_all_shards_completed"))) or completed_shards < planned_shards:
        return "partial_shard_failure"
    deferred_candidates = int(worker_payload.get("deferred_candidates") or 0)
    if (
        (not bool(worker_payload.get("s2_all_batches_completed")))
        or deferred_candidates > 0
        or int(worker_payload.get("stage2_incomplete_items_count") or 0) > 0
    ):
        return "partial_stage2_failure"
    return "completed"


def classify_cli_cell_status(
    *,
    rc: int,
    timed_out: bool,
    parsed_ok: bool,
    proxy_summary: dict[str, Any],
) -> str:
    if timed_out:
        return "timeout"
    if int(proxy_summary.get("provider_billing_402_count") or 0) > 0:
        return "provider_billing_error"
    ref_codes = list(proxy_summary.get("refusal_codes") or [])
    if "capped_rmb" in ref_codes:
        return "capped_rmb"
    if "capped_requests" in ref_codes or int(proxy_summary.get("refused_requests") or 0) > 0:
        return "capped_requests"
    if not parsed_ok:
        return "parse_failed"
    if rc != 0:
        return "cli_error"
    return "completed"


# ---------------------------------------------------------------------------
# Subprocess Worker for Internal Pipeline Arms (`v50_*` & Frozen `v42_full` Worktree)
# ---------------------------------------------------------------------------


def _stage2_corroboration_priority_key(c: dict[str, Any]) -> tuple[int, int, int, int, str]:
    sk = str(c.get("source_kind") or "")
    src_rank = 0 if sk == "hybrid_plugin_and_llm" else (1 if bool(c.get("has_plugin_corroboration")) else 2)
    conf_rank = 0 if str(c.get("harvester_confidence") or "") == "confident" else 1
    views = int(c.get("stage1_distinct_views_count") or len(c.get("stage1_view_kinds_seen") or []) or 1)
    hits = int(c.get("stage1_pass_hits") or 1)
    return (src_rank, conf_rank, -views, -hits, str(c.get("candidate_id") or ""))


def _summarize_stage2_outcomes_v5(
    *,
    s2: dict[str, Any],
    eligible_candidates: int,
    s1_aborted: bool,
    manifest: list[str],
    enable_class_calibration: bool = True,
) -> dict[str, Any]:
    """Standalone Stage-2 summary propagating classes strictly by stable `item_id` and gating reclassification (G3-01, G4-01)."""
    s2_items_out = list(s2.get("items") or [])
    manifest_set = set(manifest)

    adjudicated_candidates = sum(
        1 for it in s2_items_out if not bool(it.get("execution_incomplete"))
    )
    deferred_candidates = max(0, eligible_candidates - adjudicated_candidates)

    findings: list[dict[str, Any]] = []
    needs_review: list[dict[str, Any]] = []
    refuted_count = 0
    msprt_needs_human_review_count = 0
    incomplete_items_count = 0

    for idx_i, it in enumerate(s2_items_out, start=1):
        dec = str(it.get("decision") or it.get("final_decision") or "")
        exec_inc = bool(it.get("execution_incomplete"))
        if exec_inc:
            incomplete_items_count += 1
        cand = it.get("candidate") or {}
        iid = str(it.get("item_id") or cand.get("candidate_id") or f"cand-{idx_i:03d}")
        loc = str(cand.get("location") or "")
        f_path = loc.split(":", 1)[0] if ":" in loc else loc
        sl_n = el_n = 0
        m = re.search(r":(\d+)(?:-(\d+))?$", loc)
        if m:
            sl_n = int(m.group(1))
            el_n = int(m.group(2) or sl_n)

        orig_tax = str(cand.get("taxonomy_class") or "").upper()
        orig_cat = str(cand.get("subtype") or orig_tax or "defect")
        raw_cal = str(it.get("raw_calibrated_class") or it.get("calibrated_class") or "").upper()
        eff_cal = str(it.get("calibrated_class") or "").upper() if enable_class_calibration else ""
        if enable_class_calibration and orig_tax in {"S1", "S2", "S3"} and eff_cal in {"S1", "S2", "S3"}:
            delivered_tax = eff_cal
            delivered_cat = eff_cal
        else:
            delivered_tax = orig_tax
            delivered_cat = orig_cat
            eff_cal = ""

        row = {
            "item_id": iid,
            "file": f_path,
            "in_manifest": f_path in manifest_set,
            "start_line": sl_n,
            "end_line": max(sl_n, el_n),
            "severity": "high" if delivered_tax == "S1" else "medium",
            "category": delivered_cat,
            "title": str(cand.get("title") or "").strip(),
            "description": str(cand.get("description") or "").strip(),
            "fix_suggestion": "",
            "v4_taxonomy": delivered_tax,
            "original_taxonomy": orig_tax,
            "calibrated_class": eff_cal,
            "raw_calibrated_class": raw_cal,
            "v4_posterior": it.get("posterior_p_valid") if it.get("posterior_p_valid") is not None else it.get("msprt_posterior"),
            "v4_effective_k": it.get("effective_k"),
        }
        if dec == "confirmed":
            findings.append(row)
        elif dec == "needs_human_review":
            needs_review.append({
                **row,
                "execution_incomplete": exec_inc,
                "triage_source": "stage2_runtime_incomplete" if exec_inc else "msprt_h0_abstain",
            })
            if not exec_inc:
                msprt_needs_human_review_count += 1
        else:
            refuted_count += 1

    missing_items = max(0, eligible_candidates - len(s2_items_out)) if not s1_aborted else 0
    stage2_runtime_error_count = incomplete_items_count + missing_items
    stage2_failed_vote_batches_count = sum(
        1
        for b in (s2.get("batch_logs") or [])
        if str(b.get("status") or "") not in ("ok", "early_stopped_k2", "early_stopped_msprt")
    )
    return {
        "adjudicated_candidates": adjudicated_candidates,
        "deferred_candidates": deferred_candidates,
        "stage2_confirmed_count": len(findings),
        "stage2_needs_review_count": len(needs_review),
        "msprt_needs_human_review_count": msprt_needs_human_review_count,
        "stage2_runtime_error_count": stage2_runtime_error_count,
        "stage2_failed_vote_batches_count": stage2_failed_vote_batches_count,
        "stage2_refuted_count": refuted_count,
        "findings": findings,
        "needs_human_review": needs_review,
    }


def _execute_internal_pipeline_worker(job_path: Path) -> int:
    """Isolated child process executing `(FrozenRepoIndex + Stage-0 + Stage-1 + Stage-1.5 + Stage-2)`.

    Selects `expected_src_root` (`<AGENT_DIR>/src` for `v50_*` or `<READONLY_V42_WORKTREE>/src` for `v42_full`)
    BEFORE importing any `oskernel_agent` module, NEVER importing `run_paper_benchmark_v42` (G3-01).
    """
    job = json.loads(job_path.read_text(encoding="utf-8"))
    expected_src_root = Path(job["expected_src_root"]).resolve()
    candidate_src_root = SRC_DIR.resolve()

    cleaned_path: list[str] = []
    for p in sys.path:
        try:
            rp = Path(p).resolve()
        except OSError:
            cleaned_path.append(p)
            continue
        if rp == candidate_src_root and expected_src_root != candidate_src_root:
            continue
        if rp == expected_src_root:
            continue
        cleaned_path.append(p)
    sys.path[:] = [str(expected_src_root)] + cleaned_path

    if "oskernel_agent" in sys.modules:
        loaded_mod = sys.modules["oskernel_agent"]
        loaded_path = Path(getattr(loaded_mod, "__file__", "")).resolve()
        if not loaded_path.is_relative_to(expected_src_root):
            raise RuntimeError(
                f"Module provenance breach: oskernel_agent preloaded from {loaded_path}, expected inside {expected_src_root}"
            )

    import oskernel_agent
    from oskernel_agent.audit.adjudicator import run_stage2_adjudication
    from oskernel_agent.audit.free_agent import DollarBudget
    from oskernel_agent.audit.guides_loader import load_guides
    from oskernel_agent.audit.harvester import run_stage1_harvest
    from oskernel_agent.audit.pipeline import AuditPipelineConfig as WorkerPipelineConfig, build_discovery_bundle
    from oskernel_agent.audit.plugins import default_s1_registry
    from oskernel_agent.audit.repo_index import FrozenRepoIndex, build_obligation_gap_slice
    from oskernel_agent.audit.schema import canonical_merge_candidates
    from oskernel_agent.audit.slicer import build_reserved_quota_slices

    mod_file = Path(oskernel_agent.__file__).resolve()
    if not mod_file.is_relative_to(expected_src_root):
        raise RuntimeError(
            f"Module provenance breach: oskernel_agent loaded from {mod_file}, expected inside {expected_src_root}"
        )

    arm = str(job["arm"])
    sandbox = Path(job["sandbox"]).resolve()
    cell_dir = Path(job["cell_dir"]).resolve()
    spec = dict(job["spec"])
    manifest = list(spec["manifest"])
    model = str(job["model"])
    openai_base_url = str(job["openai_base_url"])
    cell_cap_rmb = float(job["cell_cap_rmb"])

    if arm == "v42_full":
        cfg = WorkerPipelineConfig.v4_default()
        is_v5_codebase = False
    elif arm == "v50_full":
        cfg = WorkerPipelineConfig.v5_default()
        is_v5_codebase = True
    elif arm == "v50_ablation_no_gapverify_reach":
        cfg = WorkerPipelineConfig.v5_ablation_no_gapverify_reach()
        is_v5_codebase = True
    elif arm == "v50_ablation_unsym_stage2":
        cfg = WorkerPipelineConfig.v5_ablation_unsym_stage2()
        is_v5_codebase = True
    else:
        raise ValueError(f"Unsupported internal worker arm: {arm}")

    guides = load_guides()
    btext = str((guides.get("baseline") or {}).get("text") or "")

    need_repo_idx = (
        cfg.discovery_mode.startswith("multiview")
        or cfg.slicing_mode == "gapverify"
        or cfg.enable_symbol_rescue
    )
    repo_idx = FrozenRepoIndex(sandbox) if need_repo_idx else None

    harvest_bundle, repo_idx, _cart = build_discovery_bundle(
        sandbox,
        scope_files=manifest,
        config=cfg,
        repo_index=repo_idx,
    )
    if harvest_bundle.get("multiview_meta"):
        _write_json(cell_dir / "multiview_units_meta.json", harvest_bundle["multiview_meta"])
    scope_graph = harvest_bundle["graph"]
    planned_shards = len(harvest_bundle["shards"])

    # Non-binding generous inner Stage-1/2 RequestBudget & DollarBudget;
    # authoritative equal-budget enforcement (`64` requests / `cell_cap_rmb`) lives in outer BailianRmbMeteringProxy!
    non_binding_inner_usd = max(50.0, cell_cap_rmb * 10.0)
    dollar_fuse = DollarBudget(max_usd=non_binding_inner_usd, model=model)

    s1_kwargs: dict[str, Any] = {
        "kernel_name": spec["sandbox_name"],
        "track": spec["track"],
        "domain_note": spec["domain_note"],
        "out_dir": cell_dir / "stage1",
        "upstream": openai_base_url,
        "api_key": "placeholder",
        "model": model,
        "mode": "recall_first_doubt_store",
        "stage1_passes": 1,
        "temperature": 0.0,
        "include_guides": True,
        "include_s2s3": True,
        "max_requests": 256,
        "max_completion_tokens": UNIFORM_MAX_OUTPUT_TOKENS,
        "extra_body": {"thinking": {"type": "disabled"}},
        "timeout": 180,
        "max_workers": 2,
        "guides": guides,
        "dollar_budget": dollar_fuse,
        "repo_index": repo_idx,
    }
    if is_v5_codebase:
        s1_kwargs["clean_truncation_retry"] = True

    s1 = run_stage1_harvest(sandbox, harvest_bundle, **s1_kwargs)

    plug_reg = default_s1_registry(include_builtin_s2s3=True)
    plug_cands, _plug_counts = plug_reg.run_all(
        sandbox, scope_graph, scope_files=harvest_bundle["manifest_files"]
    )
    merged_all = canonical_merge_candidates(
        list(s1["candidates"]) + list(plug_cands),
        graph=scope_graph,
        total_stage1_passes=1,
        clustering_mode=cfg.clustering_mode,
    )
    _write_json(cell_dir / "stage1_merged_pool_all.json", merged_all)

    defect_pool = [
        c for c in merged_all if str(c.get("taxonomy_class") or "").upper() in ("S1", "S2", "S3")
    ]
    if is_v5_codebase:
        # Host-only corroboration priority ordering for v5.0 (zero truncation; never exposed in Stage-2 prompts)
        defect_pool.sort(key=_stage2_corroboration_priority_key)
    _write_json(cell_dir / "stage1_defect_pool.json", defect_pool)
    eligible_candidates = len(defect_pool)

    s1_aborted = bool(
        s1.get("aborted_on_billing_error")
        or s1.get("aborted_on_dollar_cap")
        or s1.get("aborted_on_request_budget")
        or not s1.get("all_shards_completed")
    )

    retrieval_modes: set[str] = set()
    census_attached = 0
    dual_window_count = 0

    if not s1_aborted and eligible_candidates > 0:
        s2_items: list[dict[str, Any]] = []
        for idx_i, c in enumerate(defect_pool, start=1):
            iid = str(c.get("candidate_id") or f"cand-{idx_i:03d}")
            if cfg.slicing_mode == "gapverify":
                assert repo_idx is not None
                gap_kw: dict[str, Any] = {
                    "scope_graph": scope_graph,
                    "repo_index": repo_idx,
                    "baseline_guide_text": btext,
                    "track": spec["track"],
                    "base_max_lines": cfg.max_lines_per_slice,
                    "extra_budget_lines": cfg.gapverify_extra_lines,
                }
                if is_v5_codebase:
                    gap_kw["enable_dual_window_slicing"] = bool(cfg.enable_dual_window_slicing)
                    gap_kw["enable_reachability_census"] = bool(cfg.enable_reachability_census)
                sl = build_obligation_gap_slice(sandbox, c, **gap_kw)
            else:
                rq_kw: dict[str, Any] = {
                    "item_id": iid,
                    "max_lines_per_item": cfg.max_lines_per_slice,
                }
                if is_v5_codebase:
                    rq_kw["enable_dual_window_slicing"] = bool(cfg.enable_dual_window_slicing)
                sl = build_reserved_quota_slices(sandbox, scope_graph, c, **rq_kw)

            retrieval_modes.add(str(sl.get("retrieval_mode") or "reserved_quota"))
            if sl.get("whole_repo_census_certificate"):
                census_attached += 1
            dual_window_count += len(sl.get("dual_window_truncations") or [])
            s2_items.append({
                "item_id": iid,
                "family": spec["sandbox_name"],
                "language": spec["language"],
                "track": spec["track"],
                "candidate": c,
                "host_supplied_source_slices": sl,
            })

        s2_kwargs: dict[str, Any] = {
            "out_dir": cell_dir / "stage2",
            "upstream": openai_base_url,
            "api_key": "placeholder",
            "model": model,
            "k_votes": 3,
            "batch_size": 1,
            "temperature": 0.35,
            "include_guides": True,
            "aggregation_policy": cfg.aggregation_policy,
            "selective_k2": False,
            "msprt_early_stop": (cfg.aggregation_policy == "msprt"),
            "msprt_alpha_fp": cfg.msprt_alpha_fp,
            "msprt_beta_fn": cfg.msprt_beta_fn,
            "repo_index_by_family": (
                {spec["sandbox_name"]: repo_idx} if (cfg.enable_symbol_rescue and repo_idx is not None) else None
            ),
            "dollar_budget": dollar_fuse,
            "max_requests": 256,
            "max_completion_tokens": INTERNAL_STAGE2_MAX_COMPLETION_TOKENS,
            "extra_body": {"thinking": {"type": "disabled"}},
            "timeout": 180,
            "max_workers": 2,
            "guides": guides,
        }
        if is_v5_codebase:
            s2_kwargs.update({
                "msprt_min_refute_votes": cfg.msprt_min_refute_votes,
                "msprt_single_pass_prior": cfg.msprt_single_pass_prior,
                "stage2_schema_mode": cfg.stage2_schema_mode,
                "stage2_clean_retry": cfg.stage2_clean_retry,
                "stage2_comment_gate_and_calibration": cfg.stage2_comment_gate_and_calibration,
                "enable_dual_window_slicing": cfg.enable_dual_window_slicing,
            })
        s2 = run_stage2_adjudication(s2_items, {spec["sandbox_name"]: sandbox}, **s2_kwargs)
    else:
        s2 = {"items": [], "batch_logs": [], "all_batches_completed": not s1_aborted}

    slice_telemetry = {
        "arm": arm,
        "slicing_mode": cfg.slicing_mode,
        "discovery_mode": cfg.discovery_mode,
        "enable_symbol_rescue": cfg.enable_symbol_rescue,
        "slicing_retrieval_modes_observed": sorted(retrieval_modes),
        "census_certificates_attached": census_attached,
        "dual_window_truncations_count": dual_window_count,
    }
    completed_shards = int(s1.get("shards_completed") or 0)
    cal_reclass_enabled = bool(is_v5_codebase and getattr(cfg, "stage2_comment_gate_and_calibration", False))
    s2_summary = _summarize_stage2_outcomes_v5(
        s2=s2,
        eligible_candidates=eligible_candidates,
        s1_aborted=s1_aborted,
        manifest=manifest,
        enable_class_calibration=cal_reclass_enabled,
    )

    worker_out = {
        "resolved_oskernel_agent_file": str(mod_file),
        "pipeline_config_sha256": cfg.config_sha256(),
        "exposure_audit": harvest_bundle.get("exposure_audit"),
        "planned_shards": planned_shards,
        "completed_shards": completed_shards,
        "s1_all_shards_completed": bool(s1.get("all_shards_completed")),
        "s1_aborted_on_billing_error": bool(s1.get("aborted_on_billing_error")),
        "s1_aborted_on_dollar_cap": bool(s1.get("aborted_on_dollar_cap")),
        "s1_aborted_on_request_budget": bool(s1.get("aborted_on_request_budget")),
        "s2_all_batches_completed": bool(s2.get("all_batches_completed")),
        "s2_aborted_on_billing_error": bool(s2.get("aborted_on_billing_error")),
        "s2_aborted_on_dollar_cap": bool(s2.get("aborted_on_dollar_cap")),
        "s2_aborted_on_request_budget": bool(s2.get("aborted_on_request_budget")),
        "stage1_candidates_all": len(merged_all),
        "eligible_candidates": eligible_candidates,
        "adjudicated_candidates": s2_summary["adjudicated_candidates"],
        "deferred_candidates": s2_summary["deferred_candidates"],
        "stage2_incomplete_items_count": sum(
            1 for it in (s2.get("items") or []) if bool(it.get("execution_incomplete"))
        ),
        "stage2_confirmed_count": s2_summary["stage2_confirmed_count"],
        "stage2_needs_review_count": s2_summary["stage2_needs_review_count"],
        "msprt_needs_human_review_count": s2_summary["msprt_needs_human_review_count"],
        "stage2_runtime_error_count": s2_summary["stage2_runtime_error_count"],
        "stage2_failed_vote_batches_count": s2_summary["stage2_failed_vote_batches_count"],
        "stage2_refuted_count": s2_summary["stage2_refuted_count"],
        "stage2_rescue_calls": int(s2.get("rescue_calls") or 0),
        "stage2_early_stopped_items": int(s2.get("early_stopped_k2_items") or 0),
        "slice_telemetry": slice_telemetry,
        "findings": s2_summary["findings"],
        "needs_human_review": s2_summary["needs_human_review"],
    }
    _write_json(Path(job["worker_output_path"]), worker_out)
    return 0


# ---------------------------------------------------------------------------
# Dynamic Arm Runners (All 7 Arms Under Identical 64-Req / RMB / 540s Envelope)
# ---------------------------------------------------------------------------


def _archive_prior_cell_attempt_if_present(cell_dir: Path) -> int:
    """Preserve any prior incomplete attempt inside `cell_dir/prior_attempts/` before retrying (G3-05).

    Prevents `RequestBudget.create()` `O_CREAT | O_EXCL` `FileExistsError` on `stage1/budget.jsonl` &
    `stage2/budget.jsonl` across BOTH `v42_full` and `v50_*` without deleting prior audit evidence!
    """
    attempts_root = cell_dir / "prior_attempts"
    if cell_dir.exists():
        existing_entries = [p for p in sorted(cell_dir.iterdir()) if p.name != "prior_attempts"]
        if existing_entries:
            attempts_root.mkdir(parents=True, exist_ok=True)
            next_idx = 1
            while True:
                cand = attempts_root / f"attempt_{next_idx:03d}_{int(time.time() * 1000)}"
                if not cand.exists():
                    break
                next_idx += 1
            cand.mkdir(parents=True, exist_ok=False)
            for entry in existing_entries:
                shutil.move(str(entry), str(cand / entry.name))
    if attempts_root.is_dir():
        return sum(1 for p in attempts_root.iterdir() if p.is_dir())
    return 0


def run_arm_internal_pipeline(
    *,
    snapshot_id: str,
    spec: dict[str, Any],
    model: str,
    arm: str,
    sandbox: Path,
    cell_dir: Path,
    api_key: str,
    global_ledger: GlobalRmbLedger,
    cell_cap_rmb: float,
    max_requests: int = UNIFORM_MAX_REQUESTS,
    timeout_s: int = UNIFORM_CELL_WALL_TIMEOUT_S,
    v42_worktree_dir: Path = DEFAULT_V42_WORKTREE_DIR,
    arm_order_index: int = 0,
    manifest_sha256: dict[str, str] | None = None,
    openai_upstream: str | None = None,
    anthropic_upstream: str | None = None,
) -> dict[str, Any]:
    legacy_v42 = _get_legacy_v42()
    arm_cfg_meta = get_arm_config(
        arm,
        max_requests=max_requests,
        timeout_s=timeout_s,
        cell_cap_rmb=cell_cap_rmb,
        model=model,
    )
    cell_id = f"{snapshot_id}__{model}__{arm}"
    prior_attempts_archived = _archive_prior_cell_attempt_if_present(cell_dir)
    cell_dir.mkdir(parents=True, exist_ok=True)

    if arm == "v42_full":
        wt_root = ensure_readonly_v42_worktree(v42_worktree_dir)
        target_src_root = (wt_root / "src").resolve()
    else:
        target_src_root = (AGENT_DIR / "src").resolve()

    worker_job_tmp = Path(tempfile.mkdtemp(prefix=f"v50_worker_{arm}_"))
    job_path = worker_job_tmp / "worker_job.json"
    worker_out_path = cell_dir / "internal_worker_summary.json"
    if worker_out_path.exists():
        worker_out_path.unlink()

    rc = -1
    stdout = ""
    stderr = ""
    timed_out = False
    t_exec_start = 0.0
    execution_wall_time_s = 0.0
    t_cleanup_start = 0.0

    try:
        proxy = BailianRmbMeteringProxy(
            api_key=api_key,
            model=model,
            cell_id=cell_id,
            log_dir=cell_dir / "proxy",
            global_ledger=global_ledger,
            cell_cap_rmb=cell_cap_rmb,
            max_requests=max_requests,
            max_output_tokens_cap=UNIFORM_MAX_OUTPUT_TOKENS,
            timeout_s=PROXY_UPSTREAM_SOCKET_TIMEOUT_S,
            disable_thinking=True,
            openai_upstream=openai_upstream,
            anthropic_upstream=anthropic_upstream,
        )
        with proxy:
            _write_json(
                job_path,
                {
                    "arm": arm,
                    "snapshot_id": snapshot_id,
                    "spec": spec,
                    "model": model,
                    "sandbox": str(sandbox),
                    "cell_dir": str(cell_dir),
                    "openai_base_url": proxy.openai_base_url,
                    "cell_cap_rmb": cell_cap_rmb,
                    "expected_src_root": str(target_src_root),
                    "worker_output_path": str(worker_out_path),
                },
            )
            env = dict(os.environ)
            env["PYTHONPATH"] = f"{target_src_root}:{EXP_DIR}"
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            cmd = [
                str(PYVENV_PYTHON),
                str(Path(__file__).resolve()),
                "internal_worker",
                "--worker-job",
                str(job_path),
            ]
            # Start execution wall-clock timer BEFORE spawning worker (includes FrozenRepoIndex + Stage 0/1/1.5/2)
            t_exec_start = time.perf_counter()
            rc, stdout, stderr, timed_out = legacy_v42._run_subprocess_clean(
                cmd, cwd=sandbox, env=env, timeout_s=timeout_s
            )
            execution_wall_time_s = round(time.perf_counter() - t_exec_start, 3)
            t_cleanup_start = time.perf_counter()
        # Capture proxy summary strictly AFTER `with proxy:` exits (server shutdown + active handler settlement join)!
        proxy_summary = proxy.summary()
    finally:
        shutil.rmtree(worker_job_tmp, ignore_errors=True)

    accounting_and_cleanup_time_s = round(time.perf_counter() - t_cleanup_start, 3) if t_cleanup_start else 0.0
    if stdout:
        (cell_dir / "worker_stdout.txt").write_text(stdout, encoding="utf-8")
    if stderr:
        (cell_dir / "worker_stderr.txt").write_text(stderr, encoding="utf-8")

    worker_payload: dict[str, Any] | None = None
    if worker_out_path.exists():
        with contextlib.suppress(Exception):
            worker_payload = json.loads(worker_out_path.read_text(encoding="utf-8"))

    status = classify_internal_cell_status(
        timed_out=timed_out,
        worker_rc=rc,
        worker_payload=worker_payload,
        proxy_summary=proxy_summary,
    )
    wp = worker_payload or {}
    res = {
        "cell_id": cell_id,
        "snapshot_id": snapshot_id,
        "sandbox_name": spec["sandbox_name"],
        "track_code": spec["track_code"],
        "model": model,
        "arm": arm,
        "arm_execution_order_index": arm_order_index,
        "arm_config_sha256": arm_cfg_meta["arm_config_sha256"],
        "is_canonical_envelope": bool(arm_cfg_meta.get("is_canonical_envelope", True)),
        "effective_envelope": {
            "max_requests": int(max_requests),
            "timeout_s": int(timeout_s),
            "cell_cap_rmb": float(cell_cap_rmb),
            "max_output_tokens_cap": UNIFORM_MAX_OUTPUT_TOKENS,
            "disable_thinking": True,
        },
        "manifest_sha256": dict(manifest_sha256) if manifest_sha256 is not None else None,
        "prior_attempts_archived": prior_attempts_archived,
        "resolved_oskernel_agent_file": wp.get("resolved_oskernel_agent_file", ""),
        "status": status,
        "returncode": rc,
        "timed_out": timed_out,
        "execution_wall_time_s": execution_wall_time_s,
        "accounting_and_cleanup_time_s": accounting_and_cleanup_time_s,
        "total_wall_time_s": round(execution_wall_time_s + accounting_and_cleanup_time_s, 3),
        "wall_time_s": execution_wall_time_s,
        "planned_shards": int(wp.get("planned_shards") or 0),
        "completed_shards": int(wp.get("completed_shards") or 0),
        "eligible_candidates": int(wp.get("eligible_candidates") or 0),
        "adjudicated_candidates": int(wp.get("adjudicated_candidates") or 0),
        "deferred_candidates": int(wp.get("deferred_candidates") or 0),
        "stage1_candidates_all": int(wp.get("stage1_candidates_all") or 0),
        "stage2_confirmed_count": int(wp.get("stage2_confirmed_count") or 0),
        "stage2_needs_review_count": int(wp.get("stage2_needs_review_count") or 0),
        "msprt_needs_human_review_count": int(wp.get("msprt_needs_human_review_count") or 0),
        "stage2_runtime_error_count": int(wp.get("stage2_runtime_error_count") or 0),
        "stage2_failed_vote_batches_count": int(wp.get("stage2_failed_vote_batches_count") or 0),
        "stage2_refuted_count": int(wp.get("stage2_refuted_count") or 0),
        "stage2_rescue_calls": int(wp.get("stage2_rescue_calls") or 0),
        "exposure_audit": wp.get("exposure_audit"),
        "slice_telemetry": wp.get("slice_telemetry"),
        "findings": list(wp.get("findings") or []),
        "needs_human_review": list(wp.get("needs_human_review") or []),
        "proxy": proxy_summary,
    }
    _write_json(cell_dir / "cell_result.json", res)
    return res


def _build_external_prompts_for_spec(spec: dict[str, Any], sandbox: Path, *, with_mcp_nav: bool) -> tuple[str, str]:
    manifest = list(spec["manifest"])
    manifest_lines = "\n".join(
        f"- `{rel}` ({len((sandbox / rel).read_text(encoding='utf-8', errors='replace').splitlines())} lines)"
        for rel in manifest
    )
    tool_hint = (
        "你同时拥有内置文件只读工具与 8 个内核源码导航 MCP 工具（`os-kernel-tools_*`：`read_file`、"
        "`search_code`、`find_symbol_definition`、`find_symbol_references`、`find_entry_symbol`、"
        "`expand_callees`、`get_subsystem_call_chain`、`analyze_subtree`）。请在确认任何缺陷前，"
        "使用工具核对跨文件定义、宏、调用方/被调函数与锁/资源生命周期。"
        if with_mcp_nav
        else "请使用只读文件/检索工具（`Read`/`read`、`Grep`/`grep`、`Glob`/`glob`）完整阅读全部目标清单文件，"
        "并在仓库内核查相关跨文件头文件、宏、调用方与被调函数后再输出结论。"
    )
    system_prompt = (
        "你是一名资深操作系统内核静态源码缺陷审计员，执行防御性静态代码质量与缺陷诊断。\n"
        "严格规则：\n"
        "1. 仅做防御性静态缺陷诊断（定位代码行、触发机理与修复方向）；严禁编写任何攻击利用载荷或 PoC。\n"
        "2. 仅报告根源位于目标清单文件内的真实具体缺陷（输入边界/长度与跨层前置校验缺失、整数溢出/越界读写、"
        "并发同步/自旋锁/关中断与休眠违背、跨文件资源/全局表/句柄错误路径泄漏、状态机/返回值契约失配或未初始化分支、"
        "权限校验缺失或空桩伪实现）。\n"
        "3. 严禁报告纯代码风格建议、注释拼写、无源码依据的臆测或缺失的可选特性。\n"
        "4. 报告任何缺陷前必须在仓库源码中核实跨文件宏定义、调用方守卫与数据结构不变式以避免误报；"
        "若经充分核验后目标文件确实无真实缺陷，必须返回空数组 `{\"findings\": []}`。\n"
        "5. 最终回复必须以 `{` 开头、以 `}` 结尾（严禁输出 markdown 代码块围栏或额外长篇散文），"
        "`title` 与 `description` 统一使用简洁准确的简体中文，严格匹配如下 JSON Schema：\n"
        "{\n"
        '  "findings": [\n'
        "    {\n"
        '      "file": "<清单中的相对路径>",\n'
        '      "start_line": <int>,\n'
        '      "end_line": <int>,\n'
        '      "severity": "high" | "medium" | "low",\n'
        '      "category": "<bounds_check | locking_concurrency | resource_leak | null_deref | state_contract | permission_check | stub_defect>",\n'
        '      "title": "<15-45字简体中文缺陷标题>",\n'
        '      "description": "<40-150字简体中文源码依据、跨文件符号与触发机理说明>",\n'
        '      "fix_suggestion": "<简洁防御性修复方向>"\n'
        "    }\n"
        "  ]\n"
        "}\n"
    )
    user_prompt = (
        f"请审计当前工作目录下的操作系统内核源码快照。\n"
        f"语言：{spec['language'].upper()} | 领域上下文：{spec['domain_note']}\n"
        f"目标清单文件（每条报告缺陷必须锚定在以下文件之一）：\n"
        f"{manifest_lines}\n\n"
        f"{tool_hint}\n"
        f"请完整通读目标清单文件并核验关键跨文件定义/宏/调用链（单格总请求硬上限为 64 次，建议合理规划检索轮次并预留收束输出空间），"
        f"最终仅输出上述 JSON 对象（含简体中文 `title` 与 `description`）。"
    )
    return system_prompt, user_prompt


def run_arm_opencode(
    *,
    snapshot_id: str,
    spec: dict[str, Any],
    model: str,
    with_mcp_nav: bool,
    sandbox: Path,
    cell_dir: Path,
    api_key: str,
    global_ledger: GlobalRmbLedger,
    cell_cap_rmb: float,
    max_requests: int = UNIFORM_MAX_REQUESTS,
    timeout_s: int = UNIFORM_CELL_WALL_TIMEOUT_S,
    arm_order_index: int = 0,
    manifest_sha256: dict[str, str] | None = None,
) -> dict[str, Any]:
    legacy_v42 = _get_legacy_v42()
    arm_name = "opencode_mcp_nav8" if with_mcp_nav else "opencode_native"
    arm_cfg_meta = get_arm_config(
        arm_name,
        max_requests=max_requests,
        timeout_s=timeout_s,
        cell_cap_rmb=cell_cap_rmb,
        model=model,
    )
    cell_id = f"{snapshot_id}__{model}__{arm_name}"
    prior_attempts_archived = _archive_prior_cell_attempt_if_present(cell_dir)
    manifest = list(spec["manifest"])
    sys_prompt, user_prompt = _build_external_prompts_for_spec(spec, sandbox, with_mcp_nav=with_mcp_nav)

    oc_tmp = Path(tempfile.mkdtemp(prefix=f"oc_{arm_name}_"))
    t_exec_start = 0.0
    execution_wall_time_s = 0.0
    t_cleanup_start = 0.0
    rc = -1
    stdout = ""
    stderr = ""
    timed_out = False

    try:
        proxy = BailianRmbMeteringProxy(
            api_key=api_key,
            model=model,
            cell_id=cell_id,
            log_dir=cell_dir / "proxy",
            global_ledger=global_ledger,
            cell_cap_rmb=cell_cap_rmb,
            max_requests=max_requests,
            max_output_tokens_cap=UNIFORM_MAX_OUTPUT_TOKENS,
            timeout_s=PROXY_UPSTREAM_SOCKET_TIMEOUT_S,
            disable_thinking=True,
        )
        with proxy:
            perms: dict[str, Any] = {
                "*": "deny",
                "read": "allow",
                "grep": "allow",
                "glob": "allow",
                "list": "allow",
                "external_directory": {str(sandbox): "allow", str(sandbox / "*"): "allow"},
            }
            config: dict[str, Any] = {
                "model": f"bailian/{model}",
                "small_model": f"bailian/{model}",
                "share": "disabled",
                "provider": {
                    "bailian": {
                        "npm": "@ai-sdk/openai-compatible",
                        "name": "Bailian Local Metering Proxy",
                        "options": {"baseURL": proxy.openai_base_url, "apiKey": "placeholder"},
                        "models": {
                            model: {
                                "name": model,
                                "limit": {"context": 65536, "output": UNIFORM_MAX_OUTPUT_TOKENS},
                            }
                        },
                    }
                },
                "agent": {
                    "audit": {
                        "mode": "primary",
                        "prompt": sys_prompt,
                        "permission": perms,
                    }
                },
            }
            if with_mcp_nav:
                perms["os-kernel-tools_*"] = "allow"
                config["mcp"] = {
                    "os-kernel-tools": {
                        "type": "local",
                        "command": [
                            str(PYVENV_PYTHON),
                            "-m",
                            "oskernel_agent.cli.mcp_server",
                            "--max-steps",
                            "20",
                        ],
                        "enabled": True,
                        "environment": {
                            "PYTHONPATH": str(AGENT_DIR / "src"),
                            "OSKERNEL_MCP_NAVIGATION_ONLY": "1",
                            "OSKERNEL_AGENT_REPO_PATH": str(sandbox),
                            "PYTHONDONTWRITEBYTECODE": "1",
                        },
                    }
                }

            env = dict(os.environ)
            for k in list(env):
                if k.startswith("OPENCODE_") or k.startswith("AGENT_OPENCODE_"):
                    env.pop(k)
            for env_k, sub in [
                ("XDG_CONFIG_HOME", "config"),
                ("XDG_DATA_HOME", "data"),
                ("XDG_STATE_HOME", "state"),
                ("XDG_CACHE_HOME", "cache"),
                ("TMPDIR", "tmp"),
            ]:
                p = oc_tmp / sub
                p.mkdir(parents=True, exist_ok=True)
                env[env_k] = str(p)
            env.update({
                "PWD": str(sandbox),
                "OPENCODE_CONFIG_CONTENT": json.dumps(config, ensure_ascii=False),
                "OPENCODE_DISABLE_DEFAULT_PLUGINS": "true",
                "OPENCODE_DISABLE_AUTOUPDATE": "true",
                "OPENCODE_DISABLE_PROJECT_CONFIG": "true",
                "OPENCODE_DISABLE_EXTERNAL_SKILLS": "true",
                "OPENCODE_DISABLE_MODELS_FETCH": "true",
                "OPENCODE_DISABLE_LSP_DOWNLOAD": "true",
            })

            # Strict OpenCode CLI invocation: `--pure --dir <sandbox> --agent audit --format json`, NEVER `--fork`!
            cmd = [
                str(OPENCODE_BIN),
                "run",
                "--pure",
                "--dir",
                str(sandbox),
                "--agent",
                "audit",
                "--format",
                "json",
                user_prompt,
            ]
            t_exec_start = time.perf_counter()
            rc, stdout, stderr, timed_out = legacy_v42._run_subprocess_clean(
                cmd, cwd=sandbox, env=env, timeout_s=timeout_s
            )
            execution_wall_time_s = round(time.perf_counter() - t_exec_start, 3)
            t_cleanup_start = time.perf_counter()
        proxy_summary = proxy.summary()
    finally:
        # Immediately delete per-cell XDG/TMPDIR and ~60MB node_modules
        shutil.rmtree(oc_tmp, ignore_errors=True)

    accounting_and_cleanup_time_s = round(time.perf_counter() - t_cleanup_start, 3) if t_cleanup_start else 0.0
    cell_dir.mkdir(parents=True, exist_ok=True)
    (cell_dir / "stdout.jsonl").write_text(stdout, encoding="utf-8")
    (cell_dir / "stderr.txt").write_text(stderr, encoding="utf-8")

    final_text, tools_used = legacy_v42._parse_opencode_json_stdout(stdout)
    findings, parsed_ok = legacy_v42._extract_findings_from_text(final_text, manifest)
    status = classify_cli_cell_status(
        rc=rc, timed_out=timed_out, parsed_ok=parsed_ok, proxy_summary=proxy_summary
    )
    res = {
        "cell_id": cell_id,
        "snapshot_id": snapshot_id,
        "sandbox_name": spec["sandbox_name"],
        "track_code": spec["track_code"],
        "model": model,
        "arm": arm_name,
        "arm_execution_order_index": arm_order_index,
        "arm_config_sha256": arm_cfg_meta["arm_config_sha256"],
        "is_canonical_envelope": bool(arm_cfg_meta.get("is_canonical_envelope", True)),
        "effective_envelope": {
            "max_requests": int(max_requests),
            "timeout_s": int(timeout_s),
            "cell_cap_rmb": float(cell_cap_rmb),
            "max_output_tokens_cap": UNIFORM_MAX_OUTPUT_TOKENS,
            "disable_thinking": True,
        },
        "manifest_sha256": dict(manifest_sha256) if manifest_sha256 is not None else None,
        "prior_attempts_archived": prior_attempts_archived,
        "status": status,
        "returncode": rc,
        "timed_out": timed_out,
        "parsed_json_ok": parsed_ok,
        "execution_wall_time_s": execution_wall_time_s,
        "accounting_and_cleanup_time_s": accounting_and_cleanup_time_s,
        "total_wall_time_s": round(execution_wall_time_s + accounting_and_cleanup_time_s, 3),
        "wall_time_s": execution_wall_time_s,
        "planned_shards": 1,
        "completed_shards": 1 if status == "completed" else 0,
        "eligible_candidates": len(findings),
        "adjudicated_candidates": len(findings) if status == "completed" else 0,
        "deferred_candidates": 0,
        "tools_used_cli": tools_used,
        "final_text_preview": final_text[:1500],
        "findings": findings,
        "proxy": proxy_summary,
    }
    _write_json(cell_dir / "cell_result.json", res)
    return res


def run_arm_claudecode(
    *,
    snapshot_id: str,
    spec: dict[str, Any],
    model: str,
    sandbox: Path,
    cell_dir: Path,
    api_key: str,
    global_ledger: GlobalRmbLedger,
    cell_cap_rmb: float,
    max_requests: int = UNIFORM_MAX_REQUESTS,
    timeout_s: int = UNIFORM_CELL_WALL_TIMEOUT_S,
    arm_order_index: int = 0,
    manifest_sha256: dict[str, str] | None = None,
) -> dict[str, Any]:
    legacy_v42 = _get_legacy_v42()
    arm_name = "claudecode_native"
    arm_cfg_meta = get_arm_config(
        arm_name,
        max_requests=max_requests,
        timeout_s=timeout_s,
        cell_cap_rmb=cell_cap_rmb,
        model=model,
    )
    cell_id = f"{snapshot_id}__{model}__{arm_name}"
    prior_attempts_archived = _archive_prior_cell_attempt_if_present(cell_dir)
    manifest = list(spec["manifest"])
    sys_prompt, user_prompt = _build_external_prompts_for_spec(spec, sandbox, with_mcp_nav=False)

    cc_tmp = Path(tempfile.mkdtemp(prefix="cc_native_"))
    t_exec_start = 0.0
    execution_wall_time_s = 0.0
    t_cleanup_start = 0.0
    rc = -1
    stdout = ""
    stderr = ""
    timed_out = False

    try:
        proxy = BailianRmbMeteringProxy(
            api_key=api_key,
            model=model,
            cell_id=cell_id,
            log_dir=cell_dir / "proxy",
            global_ledger=global_ledger,
            cell_cap_rmb=cell_cap_rmb,
            max_requests=max_requests,
            max_output_tokens_cap=UNIFORM_MAX_OUTPUT_TOKENS,
            timeout_s=PROXY_UPSTREAM_SOCKET_TIMEOUT_S,
            disable_thinking=True,
        )
        with proxy:
            env = dict(os.environ)
            for k in list(env):
                if k.startswith("ANTHROPIC_") or k.startswith("CLAUDE_"):
                    env.pop(k)
            env.update({
                "PWD": str(sandbox),
                "ANTHROPIC_BASE_URL": proxy.base_url,
                "ANTHROPIC_API_KEY": "placeholder-local-proxy",
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                "DISABLE_TELEMETRY": "1",
                "DISABLE_ERROR_REPORTING": "1",
                "DISABLE_AUTOUPDATER": "1",
                "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1",
                "HOME": str(cc_tmp),
                "TMPDIR": str(cc_tmp),
            })
            # NEVER pass `--bare`!
            cmd = [
                str(CLAUDE_BIN),
                "--safe-mode",
                "--restricted",
                "--strict-mcp-config",
                "-p",
                user_prompt,
                "--append-system-prompt",
                sys_prompt,
                "--tools",
                "Read,Grep,Glob",
                "--allowedTools",
                "Read,Grep,Glob",
                "--disallowedTools",
                "Bash,Edit,Write,WebFetch,WebSearch,NotebookEdit",
                "--permission-mode",
                "dontAsk",
                "--no-session-persistence",
                "--output-format",
                "json",
                "--model",
                model,
            ]
            t_exec_start = time.perf_counter()
            rc, stdout, stderr, timed_out = legacy_v42._run_subprocess_clean(
                cmd, cwd=sandbox, env=env, timeout_s=timeout_s
            )
            execution_wall_time_s = round(time.perf_counter() - t_exec_start, 3)
            t_cleanup_start = time.perf_counter()
        proxy_summary = proxy.summary()
    finally:
        shutil.rmtree(cc_tmp, ignore_errors=True)

    accounting_and_cleanup_time_s = round(time.perf_counter() - t_cleanup_start, 3) if t_cleanup_start else 0.0
    cell_dir.mkdir(parents=True, exist_ok=True)
    (cell_dir / "stdout.json").write_text(stdout, encoding="utf-8")
    (cell_dir / "stderr.txt").write_text(stderr, encoding="utf-8")

    final_text = ""
    cli_meta: dict[str, Any] = {}
    try:
        obj = json.loads(stdout)
        if isinstance(obj, dict):
            final_text = str(obj.get("result") or "")
            cli_meta = {
                "num_turns": obj.get("num_turns"),
                "is_error": obj.get("is_error"),
                "subtype": obj.get("subtype"),
            }
    except ValueError:
        final_text = stdout

    findings, parsed_ok = legacy_v42._extract_findings_from_text(final_text, manifest)
    status = classify_cli_cell_status(
        rc=rc, timed_out=timed_out, parsed_ok=parsed_ok, proxy_summary=proxy_summary
    )
    res = {
        "cell_id": cell_id,
        "snapshot_id": snapshot_id,
        "sandbox_name": spec["sandbox_name"],
        "track_code": spec["track_code"],
        "model": model,
        "arm": arm_name,
        "arm_execution_order_index": arm_order_index,
        "arm_config_sha256": arm_cfg_meta["arm_config_sha256"],
        "is_canonical_envelope": bool(arm_cfg_meta.get("is_canonical_envelope", True)),
        "effective_envelope": {
            "max_requests": int(max_requests),
            "timeout_s": int(timeout_s),
            "cell_cap_rmb": float(cell_cap_rmb),
            "max_output_tokens_cap": UNIFORM_MAX_OUTPUT_TOKENS,
            "disable_thinking": True,
        },
        "manifest_sha256": dict(manifest_sha256) if manifest_sha256 is not None else None,
        "prior_attempts_archived": prior_attempts_archived,
        "status": status,
        "returncode": rc,
        "timed_out": timed_out,
        "parsed_json_ok": parsed_ok,
        "execution_wall_time_s": execution_wall_time_s,
        "accounting_and_cleanup_time_s": accounting_and_cleanup_time_s,
        "total_wall_time_s": round(execution_wall_time_s + accounting_and_cleanup_time_s, 3),
        "wall_time_s": execution_wall_time_s,
        "planned_shards": 1,
        "completed_shards": 1 if status == "completed" else 0,
        "eligible_candidates": len(findings),
        "adjudicated_candidates": len(findings) if status == "completed" else 0,
        "deferred_candidates": 0,
        "cli_meta": cli_meta,
        "final_text_preview": final_text[:1500],
        "findings": findings,
        "proxy": proxy_summary,
    }
    _write_json(cell_dir / "cell_result.json", res)
    return res


# ---------------------------------------------------------------------------
# Zero-Cost Static Baselines (GCC 16 `-fanalyzer` & Cargo Clippy)
# ---------------------------------------------------------------------------


def run_static_baselines_for_tier(
    out_root: Path,
    *,
    tier: str = "fresh_holdout_v5",
    snapshot_filter: list[str] | None = None,
) -> dict[str, Any]:
    """Run GCC 16 `-fanalyzer` (no `-fsyntax-only`!) & Cargo Clippy across target snapshots (`¥0.00`)."""
    legacy_v42 = _get_legacy_v42()
    registry = load_tier_registry(out_root, tier)
    static_dir = out_root / "static_zero_cost"
    static_dir.mkdir(parents=True, exist_ok=True)
    arm_cfg_meta = get_arm_config("static_baselines")
    gcc_bin = shutil.which("gcc") or "gcc"
    cargo_bin = shutil.which("cargo") or str(CARGO_BIN)
    env_rust = dict(os.environ)
    env_rust["PATH"] = f"{Path.home() / '.cargo/bin'}:{env_rust.get('PATH', '')}"

    results: dict[str, Any] = {}
    for snap_id, spec in registry["specs"].items():
        if snapshot_filter and snap_id not in snapshot_filter:
            continue
        t0 = time.perf_counter()
        with isolated_snapshot_sandbox(snap_id, registry=registry) as (sb, _h, _m):
            manifest_set = set(spec["manifest"])
            if spec["language"] == "c":
                cflags = _gcc_flags_for_spec(spec, sb)
                c_files = [rel for rel in spec["manifest"] if rel.endswith(".c")]
                findings: list[dict[str, Any]] = []
                rcs: dict[str, int] = {}
                err_tails: list[str] = []
                timed_out_any = False
                for rel in c_files:
                    cmd = [
                        gcc_bin,
                        "-c",
                        "-o",
                        "/dev/null",
                        "-fanalyzer",
                        "-Wall",
                        "-Wextra",
                        "-fdiagnostics-format=sarif-stderr",
                        *cflags,
                        str(sb / rel),
                    ]
                    rc, out, err, to = legacy_v42._run_subprocess_clean(
                        cmd, cwd=sb, env=dict(os.environ), timeout_s=90
                    )
                    rcs[rel] = rc
                    timed_out_any = timed_out_any or to
                    raw_diag = err or out
                    if rc == 0:
                        findings.extend(legacy_v42._parse_gcc_sarif_diags(raw_diag, sb, manifest_set))
                    else:
                        err_tails.append(f"{rel}(rc={rc}): {raw_diag[-500:]}")
                all_ok = bool(c_files) and all(v == 0 for v in rcs.values()) and not timed_out_any
                status = "completed" if all_ok else ("timeout" if timed_out_any else "compile_unavailable")
                results[f"{snap_id}__static__gcc_fanalyzer"] = {
                    "cell_id": f"{snap_id}__static__gcc_fanalyzer",
                    "snapshot_id": snap_id,
                    "sandbox_name": spec["sandbox_name"],
                    "track_code": spec["track_code"],
                    "language": "c",
                    "arm": "static_gcc_fanalyzer",
                    "arm_config_sha256": arm_cfg_meta["arm_config_sha256"],
                    "status": status,
                    "compiled_cleanly": all_ok,
                    "returncodes": rcs,
                    "wall_time_s": round(time.perf_counter() - t0, 3),
                    "rmb": 0.0,
                    "findings": findings,
                    "stderr_tail": "\n---\n".join(err_tails)[:1500],
                }
            else:
                if Path(cargo_bin).exists():
                    rc, out, err, to = legacy_v42._run_subprocess_clean(
                        [
                            cargo_bin,
                            "clippy",
                            "--offline",
                            "--message-format=json",
                            "--manifest-path",
                            str(sb / "Cargo.toml"),
                        ],
                        cwd=sb,
                        env=env_rust,
                        timeout_s=120,
                    )
                else:
                    rc, out, err, to = 127, "", "cargo not found", False
                diags: list[dict[str, Any]] = []
                if rc == 0:
                    for line in out.splitlines():
                        try:
                            obj = json.loads(line)
                        except ValueError:
                            continue
                        if obj.get("reason") != "compiler-message":
                            continue
                        msg = obj.get("message") or {}
                        if msg.get("level") not in ("warning", "error"):
                            continue
                        for sp in msg.get("spans") or []:
                            fname = str(sp.get("file_name") or "")
                            if fname in manifest_set:
                                diags.append({
                                    "file": fname,
                                    "in_manifest": True,
                                    "start_line": int(sp.get("line_start") or 0),
                                    "end_line": int(sp.get("line_end") or 0),
                                    "severity": msg.get("level"),
                                    "category": (msg.get("code") or {}).get("code") or "clippy",
                                    "title": str(msg.get("message") or ""),
                                    "description": str(msg.get("rendered") or msg.get("message") or "")[:600],
                                    "fix_suggestion": "",
                                })
                status = "completed" if (rc == 0 and not to) else ("timeout" if to else "compile_unavailable")
                results[f"{snap_id}__static__cargo_clippy"] = {
                    "cell_id": f"{snap_id}__static__cargo_clippy",
                    "snapshot_id": snap_id,
                    "sandbox_name": spec["sandbox_name"],
                    "track_code": spec["track_code"],
                    "language": "rust",
                    "arm": "static_cargo_clippy",
                    "arm_config_sha256": arm_cfg_meta["arm_config_sha256"],
                    "status": status,
                    "compiled_cleanly": rc == 0 and not to,
                    "returncode": rc,
                    "wall_time_s": round(time.perf_counter() - t0, 3),
                    "rmb": 0.0,
                    "findings": diags,
                    "stderr_tail": (err or out)[-1000:],
                }

    out_file = static_dir / f"static_results_{tier}.json"
    _write_json(out_file, {"repoaudit": REPOAUDIT_STATUS, "cells": results})
    return results


# ---------------------------------------------------------------------------
# Double-Blind Packet Generation, Exact McNemar Test & Intention-to-Treat Unblinding
# ---------------------------------------------------------------------------


def exact_mcnemar_test(b_only_a: int, c_only_b: int) -> dict[str, Any]:
    """Exact two-sided binomial McNemar test on discordant pairs `(b_only_a, c_only_b)`."""
    b = max(0, int(b_only_a))
    c = max(0, int(c_only_b))
    n = b + c
    if n == 0:
        return {"discordant_a_only": 0, "discordant_b_only": 0, "n_discordant": 0, "p_value_two_sided": 1.0}
    k = min(b, c)
    tail_prob = sum(math.comb(n, i) for i in range(0, k + 1)) / (2.0 ** n)
    p_val = min(1.0, 2.0 * tail_prob)
    return {
        "discordant_a_only": b,
        "discordant_b_only": c,
        "n_discordant": n,
        "p_value_two_sided": round(p_val, 6),
    }


STATIC_COMPARATOR_ARMS: dict[str, tuple[str, frozenset[str]]] = {
    "static_gcc_fanalyzer": ("gcc_fanalyzer", frozenset({"c"})),
    "static_cargo_clippy": ("cargo_clippy", frozenset({"rust"})),
    "static_baselines": ("static_baselines", frozenset({"c", "rust"})),
}


def _expected_static_cell_id(snapshot_id: str, arm: str, language: str | None = None) -> str | None:
    """Return canonical static comparator `cell_id` for `(snapshot_id, arm, language)`, or None if invalid (G3-06C)."""
    entry = STATIC_COMPARATOR_ARMS.get(arm)
    if entry is None:
        return None
    suffix, allowed_langs = entry
    if language is not None and language.strip().lower() not in allowed_langs:
        return None
    return f"{snapshot_id}__static__{suffix}"


def _is_unstarted_cell_status(status: Any) -> bool:
    """Return True for empty or explicit `not_started` cell records that MUST NEVER carry findings or activity (G3-06C)."""
    return str(status or "").strip().lower() in ("", "not_started")


_UNSTARTED_INERT_RECORD_KEYS: frozenset[str] = frozenset({
    "cell_id",
    "snapshot_id",
    "sandbox_name",
    "track_code",
    "language",
    "model",
    "arm",
    "arm_config_sha256",
    "arm_order_index",
    "status",
    "proxy",
    "manifest_sha256",
    "pre_manifest_sha256",
    "post_manifest_sha256",
    "schema_version",
    "tier",
    "phase_tag",
    "source_kernel",
    "pair_id",
    "pair_role",
    "is_clean_control",
    "notes",
})
_UNSTARTED_INERT_PROXY_KEYS: frozenset[str] = frozenset({
    "model",
    "max_requests_cap",
    "cell_cap_rmb",
    "max_output_tokens_cap",
    "disable_thinking",
    "global_rmb_after",
})


def _is_zero_or_empty_activity_value(val: Any) -> bool:
    """Return True strictly when an activity/telemetry metric value represents zero activity (G3-06C)."""
    if val is None:
        return True
    if isinstance(val, bool):
        return val is False
    if isinstance(val, (int, float)):
        fval = float(val)
        return math.isfinite(fval) and fval == 0.0
    if isinstance(val, str):
        return val.strip() == ""
    if isinstance(val, (list, tuple, set)):
        return len(val) == 0
    if isinstance(val, dict):
        return len(val) == 0
    return False


def _assert_unstarted_record_has_zero_activity(
    cid: str,
    record: dict[str, Any],
    *,
    is_static: bool = False,
) -> None:
    """Reject any explicit `not_started` dynamic or static record carrying ANY non-zero activity/telemetry field (G3-06C).

    Uses an explicit inert-metadata whitelist so every production proxy counter (`uncached_in_tokens`,
    `cached_in_tokens`, `total_in_tokens`, `out_tokens`, `cell_rmb`, `forwarded_requests`, tool counts,
    refusals, etc.) and every top-level timing/spend/finding/compiler-output field is enforced with zero gaps.
    """
    kind = "Static" if is_static else "Dynamic"
    if "returncode" in record and record["returncode"] is not None:
        raise ValueError(
            f"{kind} cell {cid!r} has explicit unstarted status={record.get('status')!r} with returncode={record['returncode']!r}!"
        )
    for k, v in record.items():
        if k in _UNSTARTED_INERT_RECORD_KEYS:
            continue
        if not _is_zero_or_empty_activity_value(v):
            raise ValueError(
                f"{kind} cell {cid!r} has explicit unstarted status={record.get('status')!r} with non-zero "
                f"activity field {k}={v!r}; explicit not_started cells must have zero activity!"
            )
    proxy_obj = record.get("proxy")
    if proxy_obj is not None:
        if not isinstance(proxy_obj, dict):
            raise ValueError(
                f"{kind} cell {cid!r} has explicit unstarted status with malformed proxy payload: {proxy_obj!r}"
            )
        for pk, pv in proxy_obj.items():
            if pk in _UNSTARTED_INERT_PROXY_KEYS:
                continue
            if not _is_zero_or_empty_activity_value(pv):
                raise ValueError(
                    f"{kind} cell {cid!r} has explicit unstarted status={record.get('status')!r} with non-zero "
                    f"proxy.{pk}={pv!r}; explicit not_started cells must have zero activity!"
                )


def build_blind_packet_v50(
    out_root: Path,
    *,
    tier: str,
    phase_tag: str,
    cells_subdir: str = "cells",
    seed: int = 20261213,
    include_static: bool = False,
    snapshot_ids: set[str] | None = None,
    model_filter: set[str] | None = None,
    verify_git_head: bool = True,
) -> dict[str, Any]:
    """Pool findings, strip all arm/model/schema fingerprints, shuffle with fixed seed, isolate `0600` unblind key."""
    if not isinstance(include_static, bool):
        raise TypeError(f"`include_static` must be a literal bool (True or False), got {include_static!r}")
    validate_phase_tier_binding(phase_tag, tier)
    registry = load_tier_registry(out_root, tier, verify_git_head=verify_git_head)
    specs = registry["specs"]

    resolved_sids: set[str] | None = None
    effective_models: set[str] | None = None
    allowed_arms_by_sid: dict[str, set[str]] | None = None
    if is_confirmatory_phase(phase_tag):
        resolved_sids = set(
            resolve_phase_snapshots(
                phase_tag,
                specs,
                snapshot_ids,
                allow_recovery_subset=False,
                sealed_core10_ids=registry.get("phase4_core10_snapshot_ids"),
            )
        )
        reg_models = set(prespecified_models_for_phase(phase_tag))
        if model_filter is not None:
            if not model_filter or set(model_filter) != reg_models:
                raise ValueError(
                    f"Confirmatory blind packet for {phase_tag!r} requires exact registered model set "
                    f"{sorted(reg_models)}, got {sorted(model_filter)}"
                )
        effective_models = reg_models
        allowed_arms_by_sid = {
            sid: set(default_arms_for_snapshot(phase_tag, specs[sid], None))
            for sid in resolved_sids
        }
    else:
        if snapshot_ids is not None:
            resolved_sids = set(resolve_phase_snapshots(phase_tag, specs, snapshot_ids, allow_recovery_subset=True))
        elif phase_tag == "dev_calibration":
            resolved_sids = set(default_snapshots_for_phase(phase_tag, specs))
        if model_filter is not None:
            if not model_filter:
                raise ValueError("Explicit model_filter cannot be empty.")
            effective_models = set(model_filter)

    blind_dir = out_root / "blind_audit" / phase_tag
    vault_dir = out_root / "blind_audit_vault" / phase_tag
    blind_dir.mkdir(parents=True, exist_ok=True)
    vault_dir.mkdir(parents=True, exist_ok=True)

    raw_records: list[dict[str, Any]] = []
    cells_dir = out_root / cells_subdir
    if cells_dir.exists():
        for res_path in sorted(cells_dir.glob("*/cell_result.json")):
            d = json.loads(res_path.read_text(encoding="utf-8"))
            sid = str(d["snapshot_id"])
            if sid not in specs:
                continue
            if resolved_sids is not None and sid not in resolved_sids:
                continue
            model_s = str(d.get("model") or "")
            arm_s = str(d.get("arm") or "")
            if effective_models is not None and model_s not in effective_models:
                continue
            if allowed_arms_by_sid is not None and arm_s not in allowed_arms_by_sid[sid]:
                continue
            cell_status_s = str(d.get("status") or "").strip()
            cell_findings = list(d.get("findings") or [])
            if _is_unstarted_cell_status(cell_status_s):
                _assert_unstarted_record_has_zero_activity(str(d.get("cell_id") or res_path.parent.name), d, is_static=False)
                continue
            spec = specs[sid]
            for idx, f in enumerate(cell_findings, start=1):
                raw_records.append({
                    "cell_id": d["cell_id"],
                    "cell_status": cell_status_s,
                    "snapshot_id": sid,
                    "sandbox_name": spec["sandbox_name"],
                    "track_code": spec["track_code"],
                    "language": spec["language"],
                    "model": model_s,
                    "arm": arm_s,
                    "orig_index": idx,
                    "finding": {
                        "file": str(f.get("file") or ""),
                        "in_manifest": bool(f.get("in_manifest", False)),
                        "start_line": int(f.get("start_line") or 0),
                        "end_line": int(f.get("end_line") or 0),
                        "title": str(f.get("title") or "").strip(),
                        "description": str(f.get("description") or "").strip(),
                    },
                })

    if include_static is True:
        sp = out_root / "static_zero_cost" / f"static_results_{tier}.json"
        if sp.exists():
            sd_doc = json.loads(sp.read_text(encoding="utf-8"))
            sd = sd_doc.get("cells") if isinstance(sd_doc.get("cells"), dict) else sd_doc
            for cid, d in sorted(sd.items()):
                if not isinstance(d, dict):
                    continue
                sid = str(d.get("snapshot_id") or "")
                if sid not in specs or (resolved_sids is not None and sid not in resolved_sids):
                    continue
                spec = specs[sid]
                st_arm = str(d.get("arm") or "")
                exp_st_cid = _expected_static_cell_id(sid, st_arm, spec["language"])
                if (
                    exp_st_cid is None
                    or str(cid) != exp_st_cid
                    or (d.get("cell_id") is not None and str(d.get("cell_id")) != exp_st_cid)
                ):
                    raise ValueError(
                        f"Malformed static comparator record {cid!r} for snapshot {sid!r} "
                        f"(arm={st_arm!r}, lang={spec['language']!r}); expected cell_id={exp_st_cid!r}"
                    )
                st_status = str(d.get("status") or "").strip()
                st_findings = list(d.get("findings") or [])
                if _is_unstarted_cell_status(st_status):
                    _assert_unstarted_record_has_zero_activity(str(cid), d, is_static=True)
                    continue
                for idx, f in enumerate(st_findings, start=1):
                    raw_records.append({
                        "cell_id": str(cid),
                        "cell_status": st_status,
                        "snapshot_id": sid,
                        "sandbox_name": spec["sandbox_name"],
                        "track_code": spec["track_code"],
                        "language": spec["language"],
                        "model": "static",
                        "arm": st_arm,
                        "orig_index": idx,
                        "finding": {
                            "file": str(f.get("file") or ""),
                            "in_manifest": bool(f.get("in_manifest", False)),
                            "start_line": int(f.get("start_line") or 0),
                            "end_line": int(f.get("end_line") or 0),
                            "title": str(f.get("title") or "").strip(),
                            "description": re.sub(r"^\[-W[^\]]+\]\s*", "", str(f.get("description") or "").strip()),
                        },
                    })

    rng = random.Random(seed)
    order = list(range(len(raw_records)))
    rng.shuffle(order)

    blind_items: list[dict[str, Any]] = []
    unblind_key: dict[str, Any] = {}
    for b_idx, r_idx in enumerate(order, start=1):
        bid = f"{phase_tag}-bf-{b_idx:04d}"
        rec = raw_records[r_idx]
        blind_items.append({
            "blind_id": bid,
            "snapshot_name": rec["sandbox_name"],
            "track_code": rec["track_code"],
            "language": rec["language"],
            **rec["finding"],
        })
        unblind_key[bid] = {
            "cell_id": rec["cell_id"],
            "cell_status": rec["cell_status"],
            "snapshot_id": rec["snapshot_id"],
            "sandbox_name": rec["sandbox_name"],
            "track_code": rec["track_code"],
            "model": rec["model"],
            "arm": rec["arm"],
            "orig_index": rec["orig_index"],
            "file": rec["finding"]["file"],
            "start_line": rec["finding"]["start_line"],
            "end_line": rec["finding"]["end_line"],
        }

    packet_path = blind_dir / "blind_findings_packet.json"
    key_path = vault_dir / "unblind_key.json"
    packet = {
        "schema_version": "v50-blind-packet-v1",
        "tier": tier,
        "phase_tag": phase_tag,
        "seed": seed,
        "include_static": include_static,
        "total_blind_items": len(blind_items),
        "stripped_fields": [
            "arm",
            "model",
            "cell_id",
            "cell_status",
            "fix_suggestion",
            "severity",
            "category",
            "calibrated_class",
            "v4_taxonomy",
            "v4_posterior",
            "v4_effective_k",
        ],
        "items": blind_items,
    }
    _write_json(packet_path, packet)
    _write_json(key_path, unblind_key, mode=0o600)
    return {
        "tier": tier,
        "phase_tag": phase_tag,
        "total_blind_items": len(blind_items),
        "packet_path": str(packet_path),
        "packet_sha256": _sha256_file(packet_path),
        "key_path": str(key_path),
    }


def _is_clean_control_snapshot(snapshot_id: str, spec: dict[str, Any]) -> bool:
    """Return True strictly for authoritative clean-control (Track C clean) or post-fix (Track B post-fix) snapshots (G3-06)."""
    if spec.get("is_clean_control") is True:
        return True
    if spec.get("is_clean_control") is False:
        return False
    role = str(spec.get("pair_role") or spec.get("control_role") or "").strip().lower()
    if role in {"clean", "clean_control", "post_fix", "postfix"}:
        return True
    if role in {"seeded", "pre_fix", "prefix", "open_ended", "natural"}:
        return False
    if str(spec.get("track_code") or "").strip().upper() == "A":
        return False
    # Authoritative derivation from sealed Dev-20 pair/seed records (NEVER hardcoded guesses!)
    dev20_roles = _load_authoritative_dev20_control_roles()
    if snapshot_id in dev20_roles:
        return bool(dev20_roles[snapshot_id]["is_clean_control"])
    raise ValueError(
        f"Cannot determine clean-control eligibility for snapshot {snapshot_id!r}: "
        "missing authoritative `is_clean_control`/`pair_role` or sealed pair record."
    )


def prespecified_models_for_phase(phase_tag: str) -> list[str]:
    """Return the prespecified model list for a registered phase tag, strictly independent of observed files (G3-06)."""
    if phase_tag in ("dev_calibration", "phase3_confirmatory", "phase4_dev20_longitudinal"):
        return ["deepseek-v4.1-flash"]
    if phase_tag == "phase4_core10":
        return ["qwen3.8-max", "deepseek-v4-pro", "qwen3.8-flash"]
    if phase_tag == "phase4_core10_qwen38_max":
        return ["qwen3.8-max"]
    if phase_tag == "phase4_core10_deepseek_v4_pro":
        return ["deepseek-v4-pro"]
    if phase_tag == "phase4_core10_qwen38_flash":
        return ["qwen3.8-flash"]
    raise ValueError(
        f"Unrecognized phase_tag {phase_tag!r} without explicit `scheduled_models`; "
        "refusing to infer prespecified ITT models from observed files."
    )


def build_prespecified_cell_schedule(
    phase_tag: str,
    specs: dict[str, Any],
    models: list[str],
    *,
    requested_arms: list[str] | None = None,
    requested_snapshots: list[str] | None = None,
    sealed_core10_ids: list[str] | None = None,
    tier: str | None = None,
) -> list[dict[str, Any]]:
    """Construct the exact prespecified Intention-to-Treat schedule independent of observed result files (G3-06)."""
    if tier is not None:
        validate_phase_tier_binding(phase_tag, tier)
    if not models:
        raise ValueError("Prespecified `models` list must be non-empty.")
    if is_confirmatory_phase(phase_tag) and phase_tag not in REGISTERED_CONFIRMATORY_PHASES:
        raise ValueError(f"Unrecognized confirmatory phase_tag: {phase_tag!r}")
    sids = resolve_phase_snapshots(
        phase_tag,
        specs,
        requested_snapshots,
        allow_recovery_subset=False,
        sealed_core10_ids=sealed_core10_ids,
    )
    if is_confirmatory_phase(phase_tag):
        prespec_models = prespecified_models_for_phase(phase_tag)
        if set(models) != set(prespec_models):
            raise ValueError(
                f"Confirmatory phase {phase_tag!r} requires exact prespecified model cohort "
                f"{prespec_models}, got {models}"
            )
    if requested_arms is not None:
        if not requested_arms:
            raise ValueError("Explicit requested_arms cannot be empty.")
        unknown_arms = [a for a in requested_arms if a not in ALL_ARMS]
        if unknown_arms:
            raise ValueError(f"Unknown requested_arms: {unknown_arms}")
    schedule: list[dict[str, Any]] = []
    seen_cids: set[str] = set()
    for model in dict.fromkeys(models):
        for sid in sids:
            sp = specs[sid]
            if is_confirmatory_phase(phase_tag):
                registered_arms = default_arms_for_snapshot(phase_tag, sp, None)
                if requested_arms is not None and set(requested_arms) != set(registered_arms):
                    raise ValueError(
                        f"Confirmatory phase {phase_tag!r} snapshot {sid} (Track {sp.get('track_code')}) "
                        f"requires exact registered arm matrix {registered_arms} to preserve the ITT denominator; "
                        f"explicit arm override {requested_arms} is permitted only for operational recovery (`run`), "
                        f"never in ITT scheduling or scoring!"
                    )
                arms = registered_arms
            else:
                arms = default_arms_for_snapshot(phase_tag, sp, requested_arms)
            for arm in dict.fromkeys(arms):
                cid = f"{sid}__{model}__{arm}"
                if cid in seen_cids:
                    continue
                seen_cids.add(cid)
                schedule.append({
                    "cell_id": cid,
                    "snapshot_id": sid,
                    "track_code": sp["track_code"],
                    "model": model,
                    "arm": arm,
                    "is_clean_control": _is_clean_control_snapshot(sid, sp),
                })
    return schedule


_HTML5_VOID_TAGS: frozenset[str] = frozenset({
    "area",
    "base",
    "br",
    "col",
    "embed",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "param",
    "source",
    "track",
    "wbr",
})
_HTML_BLOCK_BREAK_TAGS: frozenset[str] = frozenset({
    "p",
    "div",
    "blockquote",
    "pre",
    "ul",
    "ol",
    "li",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "table",
    "thead",
    "tbody",
    "tr",
    "th",
    "td",
    "hr",
    "br",
    "section",
    "article",
    "aside",
    "header",
    "footer",
    "nav",
    "main",
    "details",
    "summary",
    "figure",
    "figcaption",
    "dl",
    "dt",
    "dd",
})


class _CommonMarkReviewInspector(html.parser.HTMLParser):
    """Inspect MD4C CommonMark HTML output for top-level block structure, balanced containers, and plain text (G3-06C)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.open_tags: list[str] = []
        self.unbalanced: bool = False
        self.top_blocks: list[dict[str, Any]] = []
        self.text_chunks: list[str] = []
        self.extra_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in _HTML_BLOCK_BREAK_TAGS:
            self.text_chunks.append("\n")
        for ak, av in attrs:
            if av is not None:
                self.extra_chunks.append(f"{ak}={av}")
        if not self.open_tags:
            self.top_blocks.append({"tag": t, "has_child_tags": False, "text": []})
        else:
            self.top_blocks[-1]["has_child_tags"] = True
        if t not in _HTML5_VOID_TAGS:
            self.open_tags.append(t)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in _HTML_BLOCK_BREAK_TAGS:
            self.text_chunks.append("\n")
        for ak, av in attrs:
            if av is not None:
                self.extra_chunks.append(f"{ak}={av}")
        if not self.open_tags:
            self.top_blocks.append({"tag": t, "has_child_tags": False, "text": []})
        else:
            self.top_blocks[-1]["has_child_tags"] = True

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _HTML_BLOCK_BREAK_TAGS:
            self.text_chunks.append("\n")
        if t in _HTML5_VOID_TAGS:
            return
        if not self.open_tags or self.open_tags[-1] != t:
            self.unbalanced = True
            return
        self.open_tags.pop()

    def handle_data(self, data: str) -> None:
        self.text_chunks.append(data)
        if not self.open_tags:
            if data.strip():
                self.top_blocks.append({"tag": "#text", "has_child_tags": False, "text": [data]})
        else:
            self.top_blocks[-1]["text"].append(data)

    def handle_comment(self, data: str) -> None:
        self.extra_chunks.append(data)
        if not self.open_tags:
            self.top_blocks.append({"tag": "#comment", "has_child_tags": False, "text": [data]})
        else:
            self.top_blocks[-1]["has_child_tags"] = True

    def handle_pi(self, data: str) -> None:
        self.extra_chunks.append(data)
        self.top_blocks.append({"tag": "#pi", "has_child_tags": False, "text": [data]})

    def handle_decl(self, decl: str) -> None:
        self.extra_chunks.append(decl)
        self.top_blocks.append({"tag": "#doctype", "has_child_tags": False, "text": [decl]})

    def unknown_decl(self, data: str) -> None:
        self.extra_chunks.append(data)
        self.top_blocks.append({"tag": "#decl", "has_child_tags": False, "text": [data]})


def _render_commonmark_md4c(txt: str) -> str:
    md2html_bin = shutil.which("md2html") or ("/usr/bin/md2html" if Path("/usr/bin/md2html").is_file() else None)
    if not md2html_bin:
        raise RuntimeError(
            "Refusing to unblind: CommonMark reference renderer `md2html` (MD4C) is unavailable for sign-off verification!"
        )
    proc = subprocess.run(
        [md2html_bin],
        input=txt,
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Refusing to unblind: `md2html` failed with rc={proc.returncode}: {proc.stderr[:200]}")
    return proc.stdout


def verify_codex_blind_review_signoff(txt: str, review_path: Path) -> None:
    """Require an unambiguous, unquoted, unfenced, CommonMark top-level standalone terminal `VERDICT: BLIND_VERDICTS_VERIFIED` sign-off (G3-06C)."""
    if not txt or not txt.strip():
        raise RuntimeError(f"Refusing to unblind: Codex 6.3 review at {review_path} is empty!")

    # 1. Render with MD4C (`md2html`) + HTMLParser first so formatted/escaped directives and block nesting are resolved.
    html_out = _render_commonmark_md4c(txt)
    inspector = _CommonMarkReviewInspector()
    inspector.feed(html_out)
    inspector.close()

    # 2. Verify unanimous affirmative verdict directives across BOTH MD4C-rendered plain text (resolves `__VERDICT__`,
    #    `<strong>Verdict</strong>`, `<span>VER</span><span>DICT</span>`, HTML entities, etc.) AND raw/comment/PI/decl/attr text!
    #    Match directive heads with ZERO leading consumption and simple attribute-free trailing tags ONLY so one
    #    directive head can NEVER swallow an earlier angle-bracketed directive, attribute, or DOCTYPE declaration.
    rendered_text = "".join(inspector.text_chunks)
    extra_text = "\n".join(inspector.extra_chunks)
    directive_head_re = re.compile(
        r"(?i)(?<![A-Za-z0-9])(verdict)(?:[_*`\"')\]}]|</?[A-Za-z][A-Za-z0-9-]*[ \t]*>)*[ \t]*:"
    )
    negation_re = re.compile(
        r"(?i)(?<![A-Za-z0-9_])("
        r"revisions_required|revision_required|revisions\s+required|revision\s+required|"
        r"not_verified|not\s+verified|not_approved|not\s+approved|not\s+yet|not\s+ready|"
        r"unverified|rejected|denied|refused|disapproved|invalid|fail|failed|blocked|pending|draft|revise|withheld"
        r")(?![A-Za-z0-9_])"
    )
    uppercase_verdict_seen = False
    for corpus_name, corpus in (("rendered", rendered_text), ("raw", txt), ("extra", extra_text)):
        matches = list(directive_head_re.finditer(corpus))
        for idx_m, m_v in enumerate(matches):
            label_raw = m_v.group(1)
            seg_start = m_v.end()
            eol_nl = corpus.find("\n", seg_start)
            eol_cr = corpus.find("\r", seg_start)
            cands = [len(corpus)]
            if eol_nl != -1:
                cands.append(eol_nl)
            if eol_cr != -1:
                cands.append(eol_cr)
            if idx_m + 1 < len(matches):
                cands.append(matches[idx_m + 1].start())
            seg_end = min(cands)
            seg_raw = corpus[seg_start:seg_end]

            # Strip inline HTML tags and edge underscores ONLY — preserve internal underscores in tokens!
            seg_no_html = re.sub(r"<[^>]+>", " ", seg_raw)
            seg_norm = re.sub(r"(?<![A-Za-z0-9])_+|_+(?![A-Za-z0-9])", " ", seg_no_html)
            seg_stripped = re.sub(r"^[\s\*_`\"'\[\(\{<~\\]+", "", seg_norm)
            m_tok = re.match(r"([A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*)", seg_stripped)
            tok = m_tok.group(1) if m_tok else ""

            if label_raw == "VERDICT":
                uppercase_verdict_seen = True
                if tok != "BLIND_VERDICTS_VERIFIED" or negation_re.search(seg_norm):
                    raise RuntimeError(
                        f"Refusing to unblind: Codex 6.3 review at {review_path} contains non-unanimous / non-affirmative "
                        f"or malformed verdict directive in {corpus_name} text: {(m_v.group(0) + seg_raw).strip()!r}"
                    )
            else:
                # Mixed-case/lowercase `Verdict:` / `verdict:` may only denote individual blind-item TP/FP verdicts
                # or affirmative `BLIND_VERDICTS_VERIFIED`; ANY other value (e.g. REVISIONS_REQUIRED, DENIED) is rejected!
                if tok.upper() not in ("BLIND_VERDICTS_VERIFIED", "TP", "FP") or negation_re.search(seg_norm):
                    raise RuntimeError(
                        f"Refusing to unblind: Codex 6.3 review at {review_path} contains non-unanimous / conflicting "
                        f"mixed-case verdict directive in {corpus_name} text: {(m_v.group(0) + seg_raw).strip()!r}"
                    )
    if not uppercase_verdict_seen:
        raise RuntimeError(f"Refusing to unblind: Codex 6.3 review at {review_path} has no `VERDICT:` directive!")

    # 3. Enforce exact CommonMark block structure & tag balance via MD4C AST (eliminates U+00A0 lazy blockquotes,
    #    HTML-block + fenced-code interactions, unclosed CDATA / PI / comments / raw HTML, inline formatting, Setext).
    if inspector.open_tags or inspector.unbalanced:
        raise RuntimeError(
            f"Refusing to unblind: Codex 6.3 review at {review_path} has unclosed or unbalanced HTML/CommonMark "
            f"structure (open_tags={inspector.open_tags}, unbalanced={inspector.unbalanced})!"
        )
    if not inspector.top_blocks:
        raise RuntimeError(f"Refusing to unblind: Codex 6.3 review at {review_path} produced no CommonMark blocks!")
    last_blk = inspector.top_blocks[-1]
    last_blk_text = "".join(last_blk["text"])
    if (
        last_blk["tag"] != "p"
        or last_blk["has_child_tags"]
        or not re.fullmatch(r"VERDICT:[ ]+BLIND_VERDICTS_VERIFIED", last_blk_text.rstrip(" \t"))
    ):
        raise RuntimeError(
            f"Refusing to unblind: Codex 6.3 review at {review_path} does not end with a standalone top-level "
            f"CommonMark paragraph `VERDICT: BLIND_VERDICTS_VERIFIED` (last block={last_blk!r})!"
        )

    # 4. Strict CommonMark raw line-ending (`\r\n|\r|\n`) & ASCII blank-line (`[ \t]*` only) check on terminal line.
    raw_lines = re.split(r"\r\n|\r|\n", txt)
    non_blank_indices = [i for i, ln in enumerate(raw_lines) if not re.fullmatch(r"[ \t]*", ln)]
    if not non_blank_indices:
        raise RuntimeError(f"Refusing to unblind: Codex 6.3 review at {review_path} has no terminal verdict line!")
    final_idx = non_blank_indices[-1]
    final_raw_ln = raw_lines[final_idx]
    preceded_by_cm_blank_or_bof = (final_idx == 0) or (re.fullmatch(r"[ \t]*", raw_lines[final_idx - 1]) is not None)
    if (
        not preceded_by_cm_blank_or_bof
        or final_raw_ln.startswith((" ", "\t"))
        or not re.fullmatch(r"VERDICT:[ ]+BLIND_VERDICTS_VERIFIED", final_raw_ln.rstrip(" \t"))
    ):
        raise RuntimeError(
            f"Refusing to unblind: Codex 6.3 review at {review_path} does not terminate with an unquoted, "
            f"unfenced, CommonMark blank-line-separated standalone `VERDICT: BLIND_VERDICTS_VERIFIED` line "
            f"(final line={final_raw_ln!r}, preceded_by_cm_blank_or_bof={preceded_by_cm_blank_or_bof})!"
        )


def seal_and_unblind_verdicts_v50(
    out_root: Path,
    *,
    tier: str,
    phase_tag: str,
    verdicts_path: Path,
    codex_review_path: Path | None = None,
    cells_subdir: str = "cells",
    scheduled_models: list[str] | None = None,
    requested_arms: list[str] | None = None,
    requested_snapshots: list[str] | None = None,
    verify_git_head: bool = True,
) -> dict[str, Any]:
    """Verify Codex 6.3 `BLIND_VERDICTS_VERIFIED` sign-off (when supplied), reconcile 1:1 with observed findings, seal SHA-256, and compute prespecified ITT metrics (G3-06)."""
    # G3-06A/C: Perform ALL validation, observed-cell reconciliation, unblind-key attribution verification,
    # and aggregate calculation STRICTLY IN MEMORY BEFORE writing `adjudication_seal.json` or `unblinded_scores.json`!
    validate_phase_tier_binding(phase_tag, tier)
    registry = load_tier_registry(out_root, tier, verify_git_head=verify_git_head)
    specs = registry["specs"]
    if scheduled_models is not None:
        if len(scheduled_models) == 0:
            raise ValueError("Explicit `scheduled_models` cannot be empty.")
        eff_models = list(scheduled_models)
    else:
        eff_models = prespecified_models_for_phase(phase_tag)
    schedule = build_prespecified_cell_schedule(
        phase_tag,
        specs,
        eff_models,
        requested_arms=requested_arms,
        requested_snapshots=requested_snapshots,
        sealed_core10_ids=registry.get("phase4_core10_snapshot_ids"),
        tier=tier,
    )
    scheduled_sids = {row["snapshot_id"] for row in schedule}

    blind_dir = out_root / "blind_audit" / phase_tag
    vault_dir = out_root / "blind_audit_vault" / phase_tag
    packet = json.loads((blind_dir / "blind_findings_packet.json").read_text(encoding="utf-8"))
    unblind_key = json.loads((vault_dir / "unblind_key.json").read_text(encoding="utf-8"))
    if not isinstance(packet, dict) or not isinstance(unblind_key, dict):
        raise ValueError("Malformed blind_findings_packet.json or unblind_key.json (expected JSON objects).")
    if packet.get("tier") != tier or packet.get("phase_tag") != phase_tag:
        raise ValueError(
            f"Blind packet provenance mismatch: packet=({packet.get('tier')!r}, {packet.get('phase_tag')!r}) "
            f"!= requested=({tier!r}, {phase_tag!r})"
        )
    packet_items = packet.get("items")
    if not isinstance(packet_items, list):
        raise ValueError("blind_findings_packet.json must contain an `items` list.")
    if "total_blind_items" in packet and packet["total_blind_items"] != len(packet_items):
        raise ValueError(
            f"blind_findings_packet.json total_blind_items={packet['total_blind_items']!r} != len(items)={len(packet_items)}"
        )
    packet_by_bid: dict[str, dict[str, Any]] = {}
    for it in packet_items:
        if not isinstance(it, dict):
            raise ValueError("blind_findings_packet.json contains non-object item.")
        bid_p = it.get("blind_id")
        if not isinstance(bid_p, str) or not bid_p.strip():
            raise ValueError(f"blind_findings_packet.json contains empty/invalid blind_id: {bid_p!r}")
        if bid_p in packet_by_bid:
            raise ValueError(f"Duplicate blind_id in blind_findings_packet.json: {bid_p!r}")
        packet_by_bid[bid_p] = it

    codex_verified = False
    codex_review_sha = ""
    if codex_review_path is not None:
        if not codex_review_path.exists():
            raise FileNotFoundError(f"Codex blind-review signoff file missing: {codex_review_path}")
        verify_codex_blind_review_signoff(codex_review_path.read_text(encoding="utf-8"), codex_review_path)
        codex_verified = True
        codex_review_sha = _sha256_file(codex_review_path)

    verdicts_raw = json.loads(verdicts_path.read_text(encoding="utf-8"))
    verdicts_list = verdicts_raw.get("verdicts") if isinstance(verdicts_raw, dict) else verdicts_raw
    if not isinstance(verdicts_list, list):
        raise ValueError("blind_verdicts.json must contain a `verdicts` list.")

    by_bid: dict[str, dict[str, Any]] = {}
    for v in verdicts_list:
        if not isinstance(v, dict):
            raise ValueError("blind_verdicts.json contains non-object verdict entry.")
        bid = str(v.get("blind_id") or "")
        verd = str(v.get("verdict") or "").upper()
        if not bid or verd not in ("TP", "FP"):
            raise ValueError(f"Invalid verdict for {bid!r}: {verd!r}")
        if bid in by_bid:
            raise ValueError(f"Duplicate verdict for {bid}")
        by_bid[bid] = v

    expected_bids = set(packet_by_bid.keys())
    if set(by_bid.keys()) != expected_bids:
        missing = sorted(expected_bids - set(by_bid.keys()))
        extra = sorted(set(by_bid.keys()) - expected_bids)
        raise ValueError(f"Verdict coverage mismatch: missing={missing[:5]}, extra={extra[:5]}")
    if set(unblind_key.keys()) != expected_bids:
        missing_k = sorted(expected_bids - set(unblind_key.keys()))
        extra_k = sorted(set(unblind_key.keys()) - expected_bids)
        raise ValueError(f"Unblind-key coverage mismatch: missing={missing_k[:5]}, extra={extra_k[:5]}")

    per_cell: dict[str, dict[str, Any]] = {}
    for row_s in schedule:
        cid = row_s["cell_id"]
        per_cell[cid] = {
            "cell_id": cid,
            "snapshot_id": row_s["snapshot_id"],
            "track_code": row_s["track_code"],
            "model": row_s["model"],
            "arm": row_s["arm"],
            "is_clean_control": bool(row_s["is_clean_control"]),
            "observed_result_file": False,
            "status": "not_started",
            "execution_wall_time_s": 0.0,
            "cell_rmb": 0.0,
            "forwarded_requests": 0,
            "tp": 0,
            "fp": 0,
            "unique_tp_root_causes": set(),
            "matched_seed_ids": set(),
            "matched_track_b_targets": set(),
            "items": [],
        }
    scheduled_cell_ids = set(per_cell.keys())
    unscheduled_extra_cells: dict[str, dict[str, Any]] = {}

    def _make_unscheduled_rec(cid: str, sid: str, model: str, arm: str, *, track_code: str, status: str) -> dict[str, Any]:
        is_clean = _is_clean_control_snapshot(sid, specs[sid]) if sid in specs else False
        return {
            "cell_id": cid,
            "snapshot_id": sid,
            "track_code": track_code,
            "model": model,
            "arm": arm,
            "is_clean_control": is_clean,
            "observed_result_file": True,
            "status": status,
            "execution_wall_time_s": 0.0,
            "cell_rmb": 0.0,
            "forwarded_requests": 0,
            "tp": 0,
            "fp": 0,
            "unique_tp_root_causes": set(),
            "matched_seed_ids": set(),
            "matched_track_b_targets": set(),
            "items": [],
        }

    # Reconcile observed `cell_result.json` files and static comparator records BEFORE attributing verdicts (G3-06C)!
    observed_dyn_findings: dict[str, list[dict[str, Any]]] = {}
    cells_dir = out_root / cells_subdir
    if cells_dir.exists():
        for res_path in sorted(cells_dir.glob("*/cell_result.json")):
            d = json.loads(res_path.read_text(encoding="utf-8"))
            sid = str(d.get("snapshot_id") or "")
            cid = str(d.get("cell_id") or "")
            model_s = str(d.get("model") or "")
            arm_s = str(d.get("arm") or "")
            raw_status = str(d.get("status") or "").strip()
            cell_findings = list(d.get("findings") or [])
            if cid in scheduled_cell_ids:
                c_rec = per_cell[cid]
                if (
                    res_path.parent.name != cid
                    or sid != c_rec["snapshot_id"]
                    or model_s != c_rec["model"]
                    or arm_s != c_rec["arm"]
                ):
                    raise RuntimeError(
                        f"Observed cell_result identity mismatch for {cid} (dir={res_path.parent.name}): "
                        f"got ({sid}, {model_s}, {arm_s}) != expected ({c_rec['snapshot_id']}, {c_rec['model']}, {c_rec['arm']})"
                    )
            if _is_unstarted_cell_status(raw_status):
                _assert_unstarted_record_has_zero_activity(cid or res_path.parent.name, d, is_static=False)
                continue
            exec_t = float(d.get("execution_wall_time_s") or d.get("wall_time_s") or 0.0)
            cell_rmb = float((d.get("proxy") or {}).get("cell_rmb") or 0.0)
            fwd_reqs = int((d.get("proxy") or {}).get("forwarded_requests") or 0)
            if cid in scheduled_cell_ids:
                c_rec = per_cell[cid]
                c_rec["observed_result_file"] = True
                c_rec["status"] = raw_status
                c_rec["execution_wall_time_s"] = exec_t
                c_rec["cell_rmb"] = cell_rmb
                c_rec["forwarded_requests"] = fwd_reqs
            else:
                tc_s = str(specs[sid]["track_code"]) if sid in specs else str(d.get("track_code") or "")
                u_rec = _make_unscheduled_rec(
                    cid, sid, model_s, arm_s, track_code=tc_s, status=raw_status
                )
                u_rec["execution_wall_time_s"] = exec_t
                u_rec["cell_rmb"] = cell_rmb
                u_rec["forwarded_requests"] = fwd_reqs
                unscheduled_extra_cells[cid] = u_rec
            observed_dyn_findings[cid] = cell_findings

    observed_static_findings: dict[str, tuple[str, str, str, list[dict[str, Any]]]] = {}
    static_p = out_root / "static_zero_cost" / f"static_results_{tier}.json"
    if static_p.exists():
        sd_doc = json.loads(static_p.read_text(encoding="utf-8"))
        sd_cells = sd_doc.get("cells") if isinstance(sd_doc.get("cells"), dict) else sd_doc
        if isinstance(sd_cells, dict):
            for s_cid, s_d in sd_cells.items():
                if not isinstance(s_d, dict):
                    continue
                s_cid_str = str(s_cid)
                s_sid = str(s_d.get("snapshot_id") or "")
                s_arm = str(s_d.get("arm") or "")
                s_status = str(s_d.get("status") or "").strip()
                s_findings = list(s_d.get("findings") or [])
                in_scope_static = packet.get("include_static") is True and s_sid in scheduled_sids
                if in_scope_static:
                    sp_st = specs.get(s_sid)
                    exp_st_cid = _expected_static_cell_id(s_sid, s_arm, sp_st["language"]) if sp_st else None
                    if (
                        exp_st_cid is None
                        or s_cid_str != exp_st_cid
                        or (s_d.get("cell_id") is not None and str(s_d.get("cell_id")) != exp_st_cid)
                    ):
                        raise ValueError(
                            f"Observed static cell {s_cid_str!r} disagrees with canonical comparator identity "
                            f"(snapshot={s_sid!r}, arm={s_arm!r}, expected={exp_st_cid!r})!"
                        )
                if _is_unstarted_cell_status(s_status):
                    if in_scope_static or packet.get("include_static") is True:
                        _assert_unstarted_record_has_zero_activity(s_cid_str, s_d, is_static=True)
                    continue
                observed_static_findings[s_cid_str] = (s_sid, s_arm, s_status, s_findings)

    seen_cell_finding_indices: dict[str, set[int]] = {}
    for bid, pkt_item in packet_by_bid.items():
        v = by_bid[bid]
        meta = unblind_key[bid]
        if not isinstance(meta, dict):
            raise ValueError(f"Malformed unblind_key entry for {bid!r}: expected object")
        cid = str(meta.get("cell_id") or "")
        sid = str(meta.get("snapshot_id") or "")
        model_m = str(meta.get("model") or "")
        arm_m = str(meta.get("arm") or "")
        tc_m = str(meta.get("track_code") or "").strip().upper()
        if _is_unstarted_cell_status(meta.get("cell_status")):
            raise ValueError(
                f"unblind_key[{bid!r}] attributes finding to cell {cid!r} with explicit unstarted cell_status={meta.get('cell_status')!r}!"
            )
        if sid not in specs:
            raise ValueError(f"unblind_key[{bid!r}] references unknown snapshot_id={sid!r}")
        sp_sid = specs[sid]
        exp_tc = str(sp_sid["track_code"]).strip().upper()
        exp_lang = str(sp_sid["language"]).strip().lower()
        if meta.get("sandbox_name") != sp_sid["sandbox_name"] or tc_m != exp_tc:
            raise ValueError(
                f"unblind_key[{bid!r}] metadata disagrees with snapshot spec {sid}: "
                f"got ({meta.get('sandbox_name')!r}, {tc_m!r}) != expected ({sp_sid['sandbox_name']!r}, {exp_tc!r})"
            )

        is_static_rec = model_m == "static" and arm_m in STATIC_COMPARATOR_ARMS
        if is_static_rec:
            if packet.get("include_static") is not True:
                raise ValueError(
                    f"unblind_key[{bid!r}] references static comparator {cid!r} while packet.include_static={packet.get('include_static')!r}!"
                )
            exp_static_cid = _expected_static_cell_id(sid, arm_m, exp_lang)
            if exp_static_cid is None or cid != exp_static_cid:
                raise ValueError(
                    f"unblind_key[{bid!r}] static cell_id {cid!r} disagrees with ({sid!r}, {arm_m!r}, lang={exp_lang!r}); "
                    f"expected {exp_static_cid!r}"
                )
        else:
            if model_m == "static" or arm_m in STATIC_COMPARATOR_ARMS or arm_m.startswith("static_"):
                raise ValueError(
                    f"unblind_key[{bid!r}] has malformed static/dynamic model-arm pair ({model_m!r}, {arm_m!r})"
                )
            if cid != f"{sid}__{model_m}__{arm_m}":
                raise ValueError(
                    f"unblind_key[{bid!r}] cell_id {cid!r} disagrees with ({sid!r}, {model_m!r}, {arm_m!r})"
                )
        if (
            str(pkt_item.get("snapshot_name") or "") != sp_sid["sandbox_name"]
            or str(pkt_item.get("track_code") or "").strip().upper() != exp_tc
            or str(pkt_item.get("language") or "").strip().lower() != exp_lang
            or str(pkt_item.get("file") or "") != str(meta.get("file") or "")
            or int(pkt_item.get("start_line") or 0) != int(meta.get("start_line") or 0)
            or int(pkt_item.get("end_line") or 0) != int(meta.get("end_line") or 0)
        ):
            raise ValueError(
                f"Packet item {bid!r} disagrees with unblind_key[{bid!r}] identity/location fields!"
            )

        if is_confirmatory_phase(phase_tag):
            if cid not in scheduled_cell_ids:
                if not (is_static_rec and sid in scheduled_sids and packet.get("include_static") is True):
                    raise ValueError(
                        f"Confirmatory unblind_key[{bid!r}] references unauthorized/unscheduled cell {cid!r}!"
                    )

        orig_idx = _strict_nonneg_int(meta.get("orig_index"))
        if orig_idx is None or orig_idx < 1:
            raise ValueError(f"unblind_key[{bid!r}] has invalid orig_index={meta.get('orig_index')!r}")
        cell_seen = seen_cell_finding_indices.setdefault(cid, set())
        if orig_idx in cell_seen:
            raise ValueError(f"Duplicate finding attribution for ({cid!r}, orig_index={orig_idx}) via {bid!r}!")
        cell_seen.add(orig_idx)

        if is_static_rec:
            if cid not in observed_static_findings:
                raise ValueError(f"unblind_key[{bid!r}] references missing or not_started static cell {cid!r}!")
            st_sid, st_arm, st_status, st_findings = observed_static_findings[cid]
            if _is_unstarted_cell_status(st_status) or st_sid != sid or st_arm != arm_m or orig_idx > len(st_findings):
                raise ValueError(
                    f"unblind_key[{bid!r}] static finding index/identity mismatch for {cid!r} (orig_index={orig_idx})!"
                )
            src_f = st_findings[orig_idx - 1]
            src_desc = re.sub(r"^\[-W[^\]]+\]\s*", "", str(src_f.get("description") or "").strip())
            if (
                str(src_f.get("file") or "") != str(pkt_item.get("file") or "")
                or bool(src_f.get("in_manifest", False)) != bool(pkt_item.get("in_manifest", False))
                or int(src_f.get("start_line") or 0) != int(pkt_item.get("start_line") or 0)
                or int(src_f.get("end_line") or 0) != int(pkt_item.get("end_line") or 0)
                or str(src_f.get("title") or "").strip() != str(pkt_item.get("title") or "").strip()
                or src_desc != str(pkt_item.get("description") or "").strip()
            ):
                raise ValueError(f"unblind_key[{bid!r}] does not match source static finding {cid}[{orig_idx}]!")
        else:
            if cid not in observed_dyn_findings:
                raise ValueError(
                    f"unblind_key[{bid!r}] attributes finding to unobserved/not_started cell {cid!r}!"
                )
            dyn_findings = observed_dyn_findings[cid]
            if orig_idx > len(dyn_findings):
                raise ValueError(
                    f"unblind_key[{bid!r}] orig_index={orig_idx} out of range for {cid!r} (len={len(dyn_findings)})!"
                )
            src_f = dyn_findings[orig_idx - 1]
            if (
                str(src_f.get("file") or "") != str(pkt_item.get("file") or "")
                or bool(src_f.get("in_manifest", False)) != bool(pkt_item.get("in_manifest", False))
                or int(src_f.get("start_line") or 0) != int(pkt_item.get("start_line") or 0)
                or int(src_f.get("end_line") or 0) != int(pkt_item.get("end_line") or 0)
                or str(src_f.get("title") or "").strip() != str(pkt_item.get("title") or "").strip()
                or str(src_f.get("description") or "").strip() != str(pkt_item.get("description") or "").strip()
            ):
                raise ValueError(f"unblind_key[{bid!r}] does not match source finding {cid}[{orig_idx}]!")

        if cid in scheduled_cell_ids:
            c = per_cell[cid]
        else:
            c = unscheduled_extra_cells.setdefault(
                cid,
                _make_unscheduled_rec(
                    cid,
                    sid,
                    model_m,
                    arm_m,
                    track_code=exp_tc,
                    status=str(meta.get("cell_status", "completed")),
                ),
            )
        verd = str(v["verdict"]).upper()
        rcid = str(v.get("root_cause_id") or "").strip()
        if verd == "TP":
            c["tp"] += 1
            if rcid:
                c["unique_tp_root_causes"].add(rcid)
            if v.get("matched_seed_id"):
                c["matched_seed_ids"].add(str(v["matched_seed_id"]))
            if v.get("matched_track_b_target"):
                c["matched_track_b_targets"].add(str(v["matched_track_b_target"]))
        else:
            c["fp"] += 1
        c["items"].append({"blind_id": bid, **v, "file": meta["file"], "start_line": meta["start_line"]})

    # Completeness reconciliation: ZERO lost findings on any observed scheduled cell (or included static cell)!
    for cid_s in sorted(scheduled_cell_ids):
        if cid_s in observed_dyn_findings:
            exp_idx_set = set(range(1, len(observed_dyn_findings[cid_s]) + 1))
            got_idx_set = seen_cell_finding_indices.get(cid_s, set())
            if got_idx_set != exp_idx_set:
                raise ValueError(
                    f"Incomplete finding reconciliation for scheduled cell {cid_s!r}: "
                    f"adjudicated indices={sorted(got_idx_set)} != observed indices={sorted(exp_idx_set)}"
                )
    if packet.get("include_static") is True:
        for s_cid, (s_sid, _s_arm, _s_status, s_findings) in sorted(observed_static_findings.items()):
            if s_sid in scheduled_sids:
                exp_idx_set = set(range(1, len(s_findings) + 1))
                got_idx_set = seen_cell_finding_indices.get(s_cid, set())
                if got_idx_set != exp_idx_set:
                    raise ValueError(
                        f"Incomplete finding reconciliation for static cell {s_cid!r}: "
                        f"adjudicated indices={sorted(got_idx_set)} != observed indices={sorted(exp_idx_set)}"
                    )

    # Invariant check: primary ITT `per_cell` keys MUST equal prespecified schedule exactly!
    assert set(per_cell.keys()) == scheduled_cell_ids

    arm_model_agg: dict[str, dict[str, Any]] = {}
    for cid, c in sorted(per_cell.items()):
        key = f"{c['arm']}__{c['model']}"
        agg = arm_model_agg.setdefault(
            key,
            {
                "arm": c["arm"],
                "model": c["model"],
                "scheduled_cells_total": 0,
                "scheduled_cells_observed": 0,
                "unstarted_or_missing_cells": 0,
                "completed_cells": 0,
                "status_breakdown": {},
                "cells_with_findings": 0,
                "eligible_clean_control_cells": 0,
                "clean_zero_fp_completed_cells": 0,
                "all_completed_zero_fp_cells": 0,
                "tp": 0,
                "fp": 0,
                "per_cell_unique_tp_sum": 0,
                "distinct_repo_root_tp_ids": set(),
                "matched_seed_ids": set(),
                "matched_track_b_targets": set(),
                "total_rmb": 0.0,
                "total_requests": 0,
                "total_execution_wall_time_s": 0.0,
            },
        )
        st = c["status"]
        agg["scheduled_cells_total"] += 1
        if c.get("observed_result_file"):
            agg["scheduled_cells_observed"] += 1
        else:
            agg["unstarted_or_missing_cells"] += 1
        agg["status_breakdown"][st] = agg["status_breakdown"].get(st, 0) + 1
        if c.get("is_clean_control"):
            agg["eligible_clean_control_cells"] += 1
        if st == "completed":
            agg["completed_cells"] += 1
            if c["fp"] == 0:
                agg["all_completed_zero_fp_cells"] += 1
                # Restrict clean-control 0-FP success strictly to eligible clean-control / post-fix snapshots (G3-06)!
                if c.get("is_clean_control"):
                    agg["clean_zero_fp_completed_cells"] += 1
        if (c["tp"] + c["fp"]) > 0:
            agg["cells_with_findings"] += 1
        agg["tp"] += c["tp"]
        agg["fp"] += c["fp"]
        agg["per_cell_unique_tp_sum"] += len(c["unique_tp_root_causes"])
        src_k = specs[c["snapshot_id"]]["source_kernel"]
        for rcid in c["unique_tp_root_causes"]:
            agg["distinct_repo_root_tp_ids"].add(f"{src_k}:{rcid}")
        agg["matched_seed_ids"].update(c["matched_seed_ids"])
        agg["matched_track_b_targets"].update(c["matched_track_b_targets"])
        agg["total_rmb"] = round(agg["total_rmb"] + c["cell_rmb"], 6)
        agg["total_requests"] += c["forwarded_requests"]
        agg["total_execution_wall_time_s"] = round(
            agg["total_execution_wall_time_s"] + c["execution_wall_time_s"], 3
        )

    def _serialize_cell_map(cmap: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        return {
            cid: {
                **{k: v for k, v in c.items() if not isinstance(v, set)},
                "unique_tp_count": len(c["unique_tp_root_causes"]),
                "unique_tp_root_causes": sorted(c["unique_tp_root_causes"]),
                "matched_seed_ids": sorted(c["matched_seed_ids"]),
                "matched_track_b_targets": sorted(c["matched_track_b_targets"]),
            }
            for cid, c in sorted(cmap.items())
        }

    out_cells = _serialize_cell_map(per_cell)
    out_unscheduled = _serialize_cell_map(unscheduled_extra_cells)
    out_agg = {}
    for key, agg in sorted(arm_model_agg.items()):
        denom = agg["tp"] + agg["fp"]
        out_agg[key] = {
            "arm": agg["arm"],
            "model": agg["model"],
            "scheduled_cells_total": agg["scheduled_cells_total"],
            "scheduled_cells_observed": agg["scheduled_cells_observed"],
            "unstarted_or_missing_cells": agg["unstarted_or_missing_cells"],
            "completed_cells": agg["completed_cells"],
            "status_breakdown": agg["status_breakdown"],
            "cells_with_findings": agg["cells_with_findings"],
            "eligible_clean_control_cells": agg["eligible_clean_control_cells"],
            "clean_zero_fp_completed_cells": agg["clean_zero_fp_completed_cells"],
            "all_completed_zero_fp_cells": agg["all_completed_zero_fp_cells"],
            "tp": agg["tp"],
            "fp": agg["fp"],
            "precision_num": agg["tp"],
            "precision_den": denom,
            "micro_precision": round(agg["tp"] / denom, 4) if denom else None,
            "per_cell_unique_tp_sum": agg["per_cell_unique_tp_sum"],
            "distinct_repo_root_tp_count": len(agg["distinct_repo_root_tp_ids"]),
            "distinct_repo_root_tp_ids": sorted(agg["distinct_repo_root_tp_ids"]),
            "matched_seed_count": len(agg["matched_seed_ids"]),
            "matched_seed_ids": sorted(agg["matched_seed_ids"]),
            "matched_track_b_target_count": len(agg["matched_track_b_targets"]),
            "matched_track_b_targets": sorted(agg["matched_track_b_targets"]),
            "total_rmb": round(agg["total_rmb"], 4),
            "total_requests": agg["total_requests"],
            "total_execution_wall_time_s": agg["total_execution_wall_time_s"],
        }

    assert sum(a["scheduled_cells_total"] for a in out_agg.values()) == len(schedule)

    seal = {
        "phase_tag": phase_tag,
        "tier": tier,
        "sealed_at_epoch": time.time(),
        "packet_sha256": _sha256_file(blind_dir / "blind_findings_packet.json"),
        "blind_verdicts_path": str(verdicts_path),
        "blind_verdicts_sha256": _sha256_file(verdicts_path),
        "codex_blind_review_verified": codex_verified,
        "codex_blind_review_sha256": codex_review_sha,
        "total_adjudicated_items": len(by_bid),
        "prespecified_schedule_cells": len(schedule),
    }
    scored = {
        "seal": seal,
        "prespecified_schedule_cells": len(schedule),
        "arm_model_aggregates": out_agg,
        "per_cell": out_cells,
        "unscheduled_observations_count": len(out_unscheduled),
        "unscheduled_per_cell": out_unscheduled,
    }
    # Publish `unblinded_scores.json` FIRST and `adjudication_seal.json` SECOND with rollback on seal failure (G3-06C)!
    scores_path = blind_dir / "unblinded_scores.json"
    seal_path = blind_dir / "adjudication_seal.json"
    prev_scores_bytes = scores_path.read_bytes() if scores_path.is_file() else None
    _write_json(scores_path, scored)
    try:
        _write_json(seal_path, seal)
    except Exception:
        try:
            if prev_scores_bytes is None:
                if scores_path.is_file():
                    scores_path.unlink()
            else:
                scores_path.write_bytes(prev_scores_bytes)
        except OSError:
            pass
        raise
    return scored


# ---------------------------------------------------------------------------
# Phase Matrix Helper & CLI Entrypoint
# ---------------------------------------------------------------------------


def derive_prespecified_phase4_core10_ids(specs: dict[str, Any]) -> list[str]:
    """Derive the exact prespecified 10-snapshot Phase 4 core cohort registered in `v50_change_register.json` (G3-06).

    Strictly enforces exact registered identities with ZERO positional dictionary-order fallback:
      - Track C: `C3_c_alpha`, `C3_c_beta`, `C4_rust_alpha`, `C4_rust_beta` (2 C + 2 Rust, each 1 seeded + 1 clean_control);
      - Track B: `B5_alpha`, `B5_beta`, `B6_alpha`, `B6_beta` (2 complete matched pairs verified via authoritative `pair_id`);
      - Track A: exact 1 Rust `A7`/`A7_*` snapshot + exact 1 C `A10`/`A10_*` snapshot.
    """
    # 1. Track C: exact registered IDs (ZERO positional fallback!)
    reg_c_ids = ["C3_c_alpha", "C3_c_beta", "C4_rust_alpha", "C4_rust_beta"]
    missing_c = [sid for sid in reg_c_ids if sid not in specs]
    if missing_c:
        raise ValueError(
            f"Registered Phase 4 core10 Track C snapshot(s) missing (refusing positional fallback): {missing_c}"
        )
    for sid in reg_c_ids:
        if str(specs[sid].get("track_code") or "").upper() != "C":
            raise ValueError(f"Registered Track C snapshot {sid!r} has wrong track_code={specs[sid].get('track_code')!r}")
    for lang, pair_sids in (("c", ("C3_c_alpha", "C3_c_beta")), ("rust", ("C4_rust_alpha", "C4_rust_beta"))):
        for sid in pair_sids:
            if str(specs[sid].get("language") or "").lower() != lang:
                raise ValueError(f"Registered Track C snapshot {sid!r} must have language={lang!r}")
        if sorted(_is_clean_control_snapshot(sid, specs[sid]) for sid in pair_sids) != [False, True]:
            raise ValueError(f"Registered Track C {lang} pair {pair_sids} must have 1 seeded + 1 clean_control")
    exp_c = list(reg_c_ids)

    # 2. Track B: require authoritative non-empty `pair_id` on EVERY Track B snapshot & exact registered `B5/B6` pairs!
    b_all = [sid for sid, sp in specs.items() if str(sp.get("track_code") or "").upper() == "B"]
    if len(b_all) < 4:
        raise ValueError(f"Cannot derive prespecified Phase 4 core10 Track B cohort: found only {len(b_all)} Track B snapshots.")
    pairs_map: dict[str, dict[str, list[str]]] = {}
    for sid in b_all:
        raw_pid = specs[sid].get("pair_id")
        if not isinstance(raw_pid, str) or not raw_pid.strip():
            raise ValueError(
                f"Track B snapshot {sid!r} lacks authoritative non-empty `pair_id`; cannot verify matched pairs!"
            )
        pid = raw_pid.strip()
        if pid not in pairs_map:
            pairs_map[pid] = {"pre": [], "post": []}
        role_k = "post" if _is_clean_control_snapshot(sid, specs[sid]) else "pre"
        pairs_map[pid][role_k].append(sid)

    for pid, grp in pairs_map.items():
        if len(grp["pre"]) != 1 or len(grp["post"]) != 1:
            raise ValueError(
                f"Track B pair {pid!r} is incomplete or duplicated: pre={grp['pre']}, post={grp['post']}"
            )

    reg_b_ids = ["B5_alpha", "B5_beta", "B6_alpha", "B6_beta"]
    missing_b = [sid for sid in reg_b_ids if sid not in specs]
    if missing_b:
        raise ValueError(
            f"Registered Phase 4 core10 Track B snapshot(s) missing (refusing positional fallback): {missing_b}"
        )
    for sid in reg_b_ids:
        if str(specs[sid].get("track_code") or "").upper() != "B":
            raise ValueError(f"Registered Track B snapshot {sid!r} has wrong track_code={specs[sid].get('track_code')!r}")
    b5_pids = {str(specs["B5_alpha"]["pair_id"]).strip(), str(specs["B5_beta"]["pair_id"]).strip()}
    b6_pids = {str(specs["B6_alpha"]["pair_id"]).strip(), str(specs["B6_beta"]["pair_id"]).strip()}
    if len(b5_pids) != 1 or len(b6_pids) != 1 or b5_pids == b6_pids:
        raise ValueError(
            f"Registered B5/B6 snapshots do not form two distinct matched pairs: B5={b5_pids}, B6={b6_pids}"
        )
    if sorted(_is_clean_control_snapshot(s, specs[s]) for s in ("B5_alpha", "B5_beta")) != [False, True]:
        raise ValueError("Registered B5 pair must contain 1 pre_fix and 1 post_fix snapshot")
    if sorted(_is_clean_control_snapshot(s, specs[s]) for s in ("B6_alpha", "B6_beta")) != [False, True]:
        raise ValueError("Registered B6 pair must contain 1 pre_fix and 1 post_fix snapshot")
    exp_b = list(reg_b_ids)

    # 3. Track A: exact registered first Rust (`A7`/`A7_*`) and first C (`A10`/`A10_*`) with ZERO positional fallback!
    a_all = [sid for sid, sp in specs.items() if str(sp.get("track_code") or "").upper() == "A"]
    all_a7 = [sid for sid in specs if sid == "A7" or sid.startswith("A7_")]
    all_a10 = [sid for sid in specs if sid == "A10" or sid.startswith("A10_")]
    a7_matches = [sid for sid in a_all if (sid == "A7" or sid.startswith("A7_")) and str(specs[sid].get("language") or "").lower() == "rust"]
    a10_matches = [sid for sid in a_all if (sid == "A10" or sid.startswith("A10_")) and str(specs[sid].get("language") or "").lower() == "c"]
    if len(a7_matches) != 1 or all_a7 != a7_matches or len(a10_matches) != 1 or all_a10 != a10_matches:
        raise ValueError(
            f"Registered Phase 4 core10 Track A snapshots missing or ambiguous (refusing positional fallback): "
            f"A7_rust={a7_matches} (all_A7={all_a7}), A10_c={a10_matches} (all_A10={all_a10})"
        )
    exp_a = [a7_matches[0], a10_matches[0]]

    return exp_c + exp_b + exp_a


def validate_phase4_core10_selection(
    specs: dict[str, Any],
    *,
    sealed_core10_ids: list[str] | None = None,
) -> list[str]:
    """Enforce exact registered 10-snapshot Phase 4 core cohort & authoritative matched Track B pair IDs (G3-06)."""
    for sid, sp in specs.items():
        if "in_phase4_core10" in sp and sp["in_phase4_core10"] is not None and not isinstance(sp["in_phase4_core10"], bool):
            raise ValueError(f"Snapshot {sid} has non-boolean `in_phase4_core10`: {sp['in_phase4_core10']!r}")

    core = [sid for sid, sp in specs.items() if sp.get("in_phase4_core10") is True]
    if len(core) != 10:
        raise ValueError(
            f"Phase 4 core10 confirmatory schedule requires exactly 10 balanced `in_phase4_core10=True` snapshots, "
            f"got {len(core)} (refusing silent fallback to all {len(specs)} snapshots)!"
        )

    c_sids = [sid for sid in core if str(specs[sid].get("track_code") or "").upper() == "C"]
    b_sids = [sid for sid in core if str(specs[sid].get("track_code") or "").upper() == "B"]
    a_sids = [sid for sid in core if str(specs[sid].get("track_code") or "").upper() == "A"]
    if len(c_sids) != 4 or len(b_sids) != 4 or len(a_sids) != 2:
        raise ValueError(
            f"Phase 4 core10 track composition imbalance: expected (C=4, B=4, A=2), "
            f"got (C={len(c_sids)}, B={len(b_sids)}, A={len(a_sids)})."
        )

    # Track C: 2 C (1 clean + 1 seeded) + 2 Rust (1 clean + 1 seeded)
    for lang in ("c", "rust"):
        lang_c = [sid for sid in c_sids if str(specs[sid].get("language") or "").lower() == lang]
        if len(lang_c) != 2:
            raise ValueError(f"Phase 4 core10 Track C requires 2 {lang} snapshots, got {len(lang_c)}: {lang_c}")
        c_roles = [_is_clean_control_snapshot(sid, specs[sid]) for sid in lang_c]
        if sorted(c_roles) != [False, True]:
            raise ValueError(f"Phase 4 core10 Track C {lang} must have 1 seeded + 1 clean_control, got {dict(zip(lang_c, c_roles))}")

    # Track B: UNCONDITIONALLY require authoritative non-empty `pair_id` on every Track B snapshot & 2 matched pairs!
    b_pre = [sid for sid in b_sids if not _is_clean_control_snapshot(sid, specs[sid])]
    b_post = [sid for sid in b_sids if _is_clean_control_snapshot(sid, specs[sid])]
    if len(b_pre) != 2 or len(b_post) != 2:
        raise ValueError(
            f"Phase 4 core10 Track B requires 2 pre-fix + 2 post-fix snapshots, got pre={b_pre}, post={b_post}"
        )
    missing_pids = [sid for sid in b_sids if not (isinstance(specs[sid].get("pair_id"), str) and specs[sid]["pair_id"].strip())]
    if missing_pids:
        raise ValueError(
            f"Phase 4 core10 Track B snapshots missing authoritative `pair_id` (refusing unmatched pair bypass): {missing_pids}"
        )
    pre_pids = {str(specs[sid]["pair_id"]).strip() for sid in b_pre}
    post_pids = {str(specs[sid]["pair_id"]).strip() for sid in b_post}
    if len(pre_pids) != 2 or pre_pids != post_pids:
        raise ValueError(
            f"Phase 4 core10 Track B must select 2 complete matched pairs, got pre_pairs={pre_pids}, post_pairs={post_pids}"
        )

    # Track A: 1 C + 1 Rust
    a_langs = sorted(str(specs[sid].get("language") or "").lower() for sid in a_sids)
    if a_langs != ["c", "rust"]:
        raise ValueError(f"Phase 4 core10 Track A requires 1 C + 1 Rust snapshot, got {a_langs}: {a_sids}")

    # Enforce exact prespecified registered cohort (`C3_c` + `C4_rust` + `B5/B6` + `A7/A10`, preventing post-hoc substitution!)
    prespecified = derive_prespecified_phase4_core10_ids(specs)
    if set(core) != set(prespecified):
        raise ValueError(
            f"Phase 4 core10 selection deviates from registered prespecified cohort: "
            f"got {sorted(core)} != prespecified {sorted(prespecified)}"
        )

    if sealed_core10_ids is not None:
        if len(sealed_core10_ids) != 10 or len(set(sealed_core10_ids)) != 10 or set(sealed_core10_ids) != set(core):
            raise ValueError(
                f"Sealed `phase4_core10_snapshot_ids` contradicts `in_phase4_core10` selection: "
                f"sealed={sealed_core10_ids} vs core={core}"
            )

    return core


def validate_phase3_confirmatory_composition(specs: dict[str, Any]) -> list[str]:
    """Enforce the complete registered 22-snapshot Fresh-Holdout-v5 4/12/6 composition (148 cells, G3-06A)."""
    if len(specs) != 22:
        raise ValueError(
            f"Fresh-Holdout-v5 confirmatory cohort requires exactly 22 snapshots (4 Track C + 12 Track B + 6 Track A), "
            f"got {len(specs)}!"
        )
    c_sids = [sid for sid, sp in specs.items() if str(sp.get("track_code") or "").strip().upper() == "C"]
    b_sids = [sid for sid, sp in specs.items() if str(sp.get("track_code") or "").strip().upper() == "B"]
    a_sids = [sid for sid, sp in specs.items() if str(sp.get("track_code") or "").strip().upper() == "A"]
    if len(c_sids) != 4 or len(b_sids) != 12 or len(a_sids) != 6:
        raise ValueError(
            f"Fresh-Holdout-v5 track composition imbalance: expected (C=4, B=12, A=6), "
            f"got (C={len(c_sids)}, B={len(b_sids)}, A={len(a_sids)})."
        )
    for lang in ("c", "rust"):
        lang_c = [sid for sid in c_sids if str(specs[sid].get("language") or "").strip().lower() == lang]
        if len(lang_c) != 2:
            raise ValueError(f"Fresh-Holdout-v5 Track C requires 2 {lang} snapshots, got {len(lang_c)}: {lang_c}")
        if sorted(_is_clean_control_snapshot(sid, specs[sid]) for sid in lang_c) != [False, True]:
            raise ValueError(f"Fresh-Holdout-v5 Track C {lang} must have 1 seeded + 1 clean_control: {lang_c}")
    missing_b_pids = [
        sid for sid in b_sids if not (isinstance(specs[sid].get("pair_id"), str) and specs[sid]["pair_id"].strip())
    ]
    if missing_b_pids:
        raise ValueError(
            f"Fresh-Holdout-v5 Track B snapshots missing authoritative `pair_id`: {missing_b_pids}"
        )
    b_pairs: dict[str, dict[str, list[str]]] = {}
    for sid in b_sids:
        pid = str(specs[sid]["pair_id"]).strip()
        grp = b_pairs.setdefault(pid, {"pre": [], "post": []})
        grp["post" if _is_clean_control_snapshot(sid, specs[sid]) else "pre"].append(sid)
    if len(b_pairs) != 6 or any(len(g["pre"]) != 1 or len(g["post"]) != 1 for g in b_pairs.values()):
        raise ValueError(
            f"Fresh-Holdout-v5 Track B requires 6 complete matched (pre_fix, post_fix) pairs, got {b_pairs}"
        )
    a_rust = [sid for sid in a_sids if str(specs[sid].get("language") or "").strip().lower() == "rust"]
    a_c = [sid for sid in a_sids if str(specs[sid].get("language") or "").strip().lower() == "c"]
    if len(a_rust) != 3 or len(a_c) != 3:
        raise ValueError(f"Fresh-Holdout-v5 Track A requires 3 Rust + 3 C snapshots, got rust={a_rust}, c={a_c}")
    if any(_is_clean_control_snapshot(sid, specs[sid]) for sid in a_sids):
        raise ValueError("Fresh-Holdout-v5 Track A snapshots cannot be clean controls.")
    return list(specs.keys())


def default_arms_for_snapshot(phase: str, spec: dict[str, Any], requested_arms: list[str] | None) -> list[str]:
    if requested_arms is not None:
        if len(requested_arms) == 0:
            raise ValueError("Explicit requested_arms cannot be empty.")
        return list(requested_arms)
    if phase == "dev_calibration" or phase == "phase4_dev20_longitudinal":
        return ["v50_full"]
    if phase == "phase3_confirmatory":
        # Track C (4 x 7 = 28) + Track B (12 x 7 = 84) + Track A (6 x 6 = 36, excluding unsym_stage2) = 148 cells
        if str(spec.get("track_code") or "").strip().upper() in ("C", "B"):
            return list(ALL_DYNAMIC_ARMS)
        return list(PRIMARY_6_DYNAMIC_ARMS)
    if phase.startswith("phase4_core10"):
        return list(PRIMARY_6_DYNAMIC_ARMS)
    raise ValueError(f"Unrecognized phase {phase!r} for default arm schedule; pass --arms explicitly.")


def default_snapshots_for_phase(
    phase: str,
    specs: dict[str, Any],
    *,
    sealed_core10_ids: list[str] | None = None,
) -> list[str]:
    if phase == "dev_calibration":
        missing = [sid for sid in DEV20_CALIBRATION_5_SNAPSHOTS if sid not in specs]
        if missing:
            raise ValueError(f"dev_calibration snapshots missing from tier registry: {missing}")
        return list(DEV20_CALIBRATION_5_SNAPSHOTS)
    if phase == "phase4_dev20_longitudinal":
        if len(specs) != 20:
            raise ValueError(f"phase4_dev20_longitudinal expects 20 Dev-20 snapshots, got {len(specs)}")
        return list(specs.keys())
    if phase == "phase3_confirmatory" or phase.startswith("phase4_core10"):
        dev20_overlap = sorted(set(specs.keys()) & set(_get_legacy_v42().SNAPSHOT_SPECS.keys()))
        if dev20_overlap:
            raise ValueError(
                f"Confirmatory fresh-holdout phase {phase!r} forbids Tier-1 Dev-20 snapshots: {dev20_overlap[:5]}"
            )
    if phase == "phase3_confirmatory":
        return validate_phase3_confirmatory_composition(specs)
    if phase.startswith("phase4_core10"):
        return validate_phase4_core10_selection(specs, sealed_core10_ids=sealed_core10_ids)
    raise ValueError(f"Unrecognized phase {phase!r} for default snapshot schedule; pass --snapshots explicitly.")


def resolve_phase_snapshots(
    phase_tag: str,
    specs: dict[str, Any],
    requested_snapshots: list[str] | set[str] | None = None,
    *,
    allow_recovery_subset: bool = False,
    sealed_core10_ids: list[str] | None = None,
) -> list[str]:
    """Validate and resolve snapshot selection across execution, blind-packet, and ITT scoring (G3-06B).

    For confirmatory phases:
      - Always validates the complete prespecified registered cohort first (even when explicit overrides are supplied).
      - Rejects ANY out-of-cohort snapshot substitution.
      - Permits partial subsets ONLY when `allow_recovery_subset=True` (operational cell execution recovery),
        never during blind-packet construction or ITT scoring (preserving the complete prespecified ITT denominator).
    """
    req_list: list[str] | None = None
    if requested_snapshots is not None:
        req_list = list(dict.fromkeys(str(sid) for sid in requested_snapshots))
        if not req_list:
            raise ValueError("Explicit requested_snapshots cannot be empty.")
        unknown_sids = [sid for sid in req_list if sid not in specs]
        if unknown_sids:
            raise ValueError(f"Unknown requested_snapshots not in tier specs: {unknown_sids}")

    if is_confirmatory_phase(phase_tag):
        registered_sids = default_snapshots_for_phase(
            phase_tag, specs, sealed_core10_ids=sealed_core10_ids
        )
        if req_list is None:
            return registered_sids
        reg_set = set(registered_sids)
        req_set = set(req_list)
        out_of_cohort = [sid for sid in req_list if sid not in reg_set]
        if out_of_cohort:
            raise ValueError(
                f"Confirmatory phase {phase_tag!r} rejects out-of-cohort snapshot(s) {out_of_cohort} "
                f"(registered cohort={sorted(reg_set)})"
            )
        if not allow_recovery_subset:
            if req_set != reg_set:
                raise ValueError(
                    f"Confirmatory phase {phase_tag!r} requires the complete prespecified cohort "
                    f"({len(reg_set)} snapshots) to preserve the ITT denominator; partial override "
                    f"({len(req_set)} snapshots: {req_list}) is permitted only for operational recovery execution."
                )
            return registered_sids
        return [sid for sid in registered_sids if sid in req_set]

    if req_list is not None:
        return req_list
    return default_snapshots_for_phase(phase_tag, specs, sealed_core10_ids=sealed_core10_ids)


def validate_resumed_cell_record(
    prev: dict[str, Any],
    *,
    expected_cell_id: str,
    expected_snapshot_id: str,
    expected_model: str,
    expected_arm: str,
    expected_arm_meta: dict[str, Any],
    expected_max_requests: int,
    expected_timeout_s: int,
    expected_cell_cap_rmb: float,
    expected_manifest_sha: dict[str, str] | None,
    confirmatory: bool,
) -> None:
    """Strictly validate every mandatory provenance, effective_envelope, and proxy field on `--resume` (G3-05)."""
    if not isinstance(prev, dict) or prev.get("status") != "completed":
        raise RuntimeError(f"Resume validation failed for {expected_cell_id}: record is not a completed dict")
    if (
        prev.get("cell_id") != expected_cell_id
        or prev.get("snapshot_id") != expected_snapshot_id
        or prev.get("model") != expected_model
        or prev.get("arm") != expected_arm
    ):
        raise RuntimeError(
            f"Resume identity mismatch for {expected_cell_id}: "
            f"got ({prev.get('cell_id')}, {prev.get('snapshot_id')}, {prev.get('model')}, {prev.get('arm')})"
        )
    if prev.get("arm_config_sha256") != expected_arm_meta["arm_config_sha256"]:
        raise RuntimeError(
            f"Resume provenance mismatch for {expected_cell_id}: arm_config_sha256 "
            f"{prev.get('arm_config_sha256')} != {expected_arm_meta['arm_config_sha256']}"
        )
    if "is_canonical_envelope" not in prev or not isinstance(prev["is_canonical_envelope"], bool):
        raise RuntimeError(
            f"Resume provenance mismatch for {expected_cell_id}: missing or non-boolean `is_canonical_envelope`"
        )
    if prev["is_canonical_envelope"] != bool(expected_arm_meta["is_canonical_envelope"]):
        raise RuntimeError(
            f"Resume canonical-envelope mismatch for {expected_cell_id}: "
            f"{prev['is_canonical_envelope']} != {expected_arm_meta['is_canonical_envelope']}"
        )
    if confirmatory and prev["is_canonical_envelope"] is not True:
        raise RuntimeError(f"Confirmatory resume forbids non-canonical cell {expected_cell_id}")

    prev_env = prev.get("effective_envelope")
    if not isinstance(prev_env, dict):
        raise RuntimeError(f"Resume envelope missing for {expected_cell_id}: `effective_envelope` must be an object")
    if _strict_nonneg_int(prev_env.get("max_requests")) != int(expected_max_requests):
        raise RuntimeError(
            f"Resume effective_envelope.max_requests mismatch for {expected_cell_id}: "
            f"{prev_env.get('max_requests')!r} != {expected_max_requests}"
        )
    if _strict_nonneg_int(prev_env.get("timeout_s")) != int(expected_timeout_s):
        raise RuntimeError(
            f"Resume effective_envelope.timeout_s mismatch for {expected_cell_id}: "
            f"{prev_env.get('timeout_s')!r} != {expected_timeout_s}"
        )
    if not _finite_floats_match(prev_env.get("cell_cap_rmb"), expected_cell_cap_rmb):
        raise RuntimeError(
            f"Resume effective_envelope.cell_cap_rmb mismatch for {expected_cell_id}: "
            f"{prev_env.get('cell_cap_rmb')!r} != {expected_cell_cap_rmb}"
        )
    if _strict_nonneg_int(prev_env.get("max_output_tokens_cap")) != UNIFORM_MAX_OUTPUT_TOKENS:
        raise RuntimeError(
            f"Resume effective_envelope.max_output_tokens_cap mismatch for {expected_cell_id}: "
            f"{prev_env.get('max_output_tokens_cap')!r} != {UNIFORM_MAX_OUTPUT_TOKENS}"
        )
    if prev_env.get("disable_thinking") is not True:
        raise RuntimeError(
            f"Resume effective_envelope.disable_thinking mismatch for {expected_cell_id}: "
            f"{prev_env.get('disable_thinking')!r} != True"
        )

    prev_proxy = prev.get("proxy")
    if not isinstance(prev_proxy, dict):
        raise RuntimeError(f"Resume proxy summary missing for {expected_cell_id}")
    if prev_proxy.get("model") != expected_model:
        raise RuntimeError(
            f"Resume proxy.model mismatch for {expected_cell_id}: {prev_proxy.get('model')!r} != {expected_model!r}"
        )
    if _strict_nonneg_int(prev_proxy.get("max_requests_cap")) != int(expected_max_requests):
        raise RuntimeError(
            f"Resume proxy.max_requests_cap mismatch for {expected_cell_id}: "
            f"{prev_proxy.get('max_requests_cap')!r} != {expected_max_requests}"
        )
    if not _finite_floats_match(prev_proxy.get("cell_cap_rmb"), expected_cell_cap_rmb):
        raise RuntimeError(
            f"Resume proxy.cell_cap_rmb mismatch for {expected_cell_id}: "
            f"{prev_proxy.get('cell_cap_rmb')!r} != {expected_cell_cap_rmb}"
        )
    if _strict_nonneg_int(prev_proxy.get("max_output_tokens_cap")) != UNIFORM_MAX_OUTPUT_TOKENS:
        raise RuntimeError(
            f"Resume proxy.max_output_tokens_cap mismatch for {expected_cell_id}: "
            f"{prev_proxy.get('max_output_tokens_cap')!r} != {UNIFORM_MAX_OUTPUT_TOKENS}"
        )
    if "disable_thinking" in prev_proxy and prev_proxy["disable_thinking"] is not True:
        raise RuntimeError(
            f"Resume proxy.disable_thinking mismatch for {expected_cell_id}: {prev_proxy['disable_thinking']!r}"
        )
    fwd_n = _strict_nonneg_int(prev_proxy.get("forwarded_requests"))
    ref_n = _strict_nonneg_int(prev_proxy.get("refused_requests"))
    if fwd_n is None or fwd_n > int(expected_max_requests) or ref_n != 0:
        raise RuntimeError(
            f"Resume proxy request counts invalid for completed cell {expected_cell_id}: fwd={fwd_n!r}, ref={ref_n!r}"
        )
    cell_rmb_val = prev_proxy.get("cell_rmb")
    if (
        isinstance(cell_rmb_val, bool)
        or not isinstance(cell_rmb_val, (int, float))
        or not math.isfinite(float(cell_rmb_val))
        or float(cell_rmb_val) < 0.0
    ):
        raise RuntimeError(f"Resume proxy.cell_rmb invalid for {expected_cell_id}: {cell_rmb_val!r}")
    inflight_val = prev_proxy.get("inflight_reserved_rmb_at_summary", 0.0)
    if not _finite_floats_match(inflight_val, 0.0, tol=1e-9):
        raise RuntimeError(
            f"Resume proxy.inflight_reserved_rmb_at_summary non-zero for {expected_cell_id}: {inflight_val!r}"
        )
    if expected_manifest_sha is not None and prev.get("manifest_sha256") != expected_manifest_sha:
        raise RuntimeError(
            f"Resume manifest SHA-256 mismatch for {expected_cell_id}: "
            f"{prev.get('manifest_sha256')} != {expected_manifest_sha}"
        )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Formal v5.0 prospective two-tier paper benchmark runner (equal 64-req envelope)."
    )
    ap.add_argument(
        "cmd",
        choices=[
            "verify_arms",
            "internal_worker",
            "static",
            "run",
            "build_blind_packet",
            "seal_and_unblind",
        ],
    )
    ap.add_argument("--out-root", type=Path, default=DEFAULT_OUT_ROOT)
    ap.add_argument("--tier", choices=["dev20", "fresh_holdout_v5"], default="fresh_holdout_v5")
    ap.add_argument("--phase", default="dev_calibration")
    ap.add_argument("--cells-subdir", default="cells")
    ap.add_argument("--model", default="deepseek-v4.1-flash")
    ap.add_argument("--arms", nargs="*", default=None)
    ap.add_argument("--snapshots", nargs="*", default=None)
    ap.add_argument("--global-cap-rmb", type=float, default=DEFAULT_GLOBAL_CAP_RMB)
    ap.add_argument("--phase-cap-rmb", type=float, default=None)
    ap.add_argument("--cell-cap-rmb", type=float, default=None)
    ap.add_argument("--max-requests", type=int, default=UNIFORM_MAX_REQUESTS)
    ap.add_argument("--timeout-s", type=int, default=UNIFORM_CELL_WALL_TIMEOUT_S)
    ap.add_argument("--v42-worktree", type=Path, default=DEFAULT_V42_WORKTREE_DIR)
    ap.add_argument("--worker-job", type=Path, default=None)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--verdicts", type=Path, default=None)
    ap.add_argument("--codex-review", type=Path, default=None)
    ap.add_argument("--scheduled-models", nargs="*", default=None)
    ap.add_argument("--include-static", action="store_true")
    args = ap.parse_args(argv)

    if args.cmd == "internal_worker":
        if args.worker_job is None:
            raise ValueError("--worker-job is required for internal_worker")
        return _execute_internal_pipeline_worker(args.worker_job)

    args.out_root.mkdir(parents=True, exist_ok=True)

    if args.cmd == "verify_arms":
        report = verify_arm_treatment_orthogonality()
        wt = ensure_readonly_v42_worktree(args.v42_worktree)
        report["v42_readonly_worktree"] = str(wt)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "static":
        res = run_static_baselines_for_tier(args.out_root, tier=args.tier, snapshot_filter=args.snapshots)
        for cid, v in res.items():
            print(f"[STATIC:{args.tier}] {cid}: status={v['status']} findings={len(v['findings'])} time={v['wall_time_s']}s")
        return 0

    if args.cmd == "run":
        if args.phase == "phase0":
            raise RuntimeError("Phase 0 does not run full benchmark cells.")
        validate_phase_tier_binding(args.phase, args.tier)
        verify_arm_treatment_orthogonality()
        registry = load_tier_registry(args.out_root, args.tier)
        specs = registry["specs"]

        api_key, channel = _load_bailian_key_and_channel()
        val_max_req = _validate_positive_int(args.max_requests, "--max-requests")
        val_timeout = _validate_positive_int(args.timeout_s, "--timeout-s")
        val_global_cap = _validate_positive_finite_rmb(args.global_cap_rmb, "--global-cap-rmb")
        val_phase_cap = (
            _validate_positive_finite_rmb(args.phase_cap_rmb, "--phase-cap-rmb")
            if args.phase_cap_rmb is not None
            else None
        )
        default_cap = default_cell_cap_rmb_for_model(args.model)
        eff_cell_cap = (
            _validate_positive_finite_rmb(args.cell_cap_rmb, "--cell-cap-rmb")
            if args.cell_cap_rmb is not None
            else default_cap
        )
        confirmatory = is_confirmatory_phase(args.phase)
        if confirmatory:
            # G3-05: Confirmatory phases strictly enforce the registered uniform envelope!
            if (
                val_max_req != UNIFORM_MAX_REQUESTS
                or val_timeout != UNIFORM_CELL_WALL_TIMEOUT_S
                or not _finite_floats_match(eff_cell_cap, default_cap)
            ):
                raise ValueError(
                    f"Confirmatory phase {args.phase!r} forbids budget overrides: "
                    f"got max_requests={val_max_req} (expected {UNIFORM_MAX_REQUESTS}), "
                    f"timeout_s={val_timeout} (expected {UNIFORM_CELL_WALL_TIMEOUT_S}), "
                    f"cell_cap_rmb={eff_cell_cap} (expected {default_cap})."
                )

        ledger = GlobalRmbLedger(
            args.out_root / "global_rmb_ledger.json",
            global_cap_rmb=val_global_cap,
            phase_name=args.phase,
            phase_cap_rmb=val_phase_cap,
            billing_channel=channel,
        )
        sealed_c10 = registry.get("phase4_core10_snapshot_ids")
        registered_sids = default_snapshots_for_phase(args.phase, specs, sealed_core10_ids=sealed_c10) if (confirmatory or not args.snapshots) else []
        sids = resolve_phase_snapshots(
            args.phase,
            specs,
            args.snapshots,
            allow_recovery_subset=True,
            sealed_core10_ids=sealed_c10,
        )
        if confirmatory:
            prespec_models = prespecified_models_for_phase(args.phase)
            if args.model not in prespec_models:
                raise ValueError(
                    f"Confirmatory phase {args.phase!r} rejects unregistered model {args.model!r} "
                    f"(registered={prespec_models})"
                )
            if args.arms is not None:
                if len(args.arms) == 0:
                    raise ValueError("Explicit --arms cannot be empty.")
                for sid in sids:
                    allowed_arms = set(default_arms_for_snapshot(args.phase, specs[sid], None))
                    bad_arms = [a for a in args.arms if a not in allowed_arms]
                    if bad_arms:
                        raise ValueError(
                            f"Confirmatory phase {args.phase!r} snapshot {sid} rejects out-of-design arm(s) {bad_arms}"
                        )
        cells_base = args.out_root / args.cells_subdir
        print(
            f"[RUN:{args.phase}|tier={args.tier}] snapshots={len(sids)} model={args.model} "
            f"max_req={val_max_req} cell_cap=¥{eff_cell_cap:.2f} "
            f"| start_global_rmb=¥{ledger.total_rmb():.4f} phase_rmb=¥{ledger.phase_rmb():.4f}",
            flush=True,
        )

        for snap_idx, sid in enumerate(sids):
            spec = specs[sid]
            snap_arms_base = default_arms_for_snapshot(args.phase, spec, args.arms)
            canon_snap_idx = registered_sids.index(sid) if sid in registered_sids else snap_idx
            ordered_arms = counterbalanced_arms_for_snapshot(snap_arms_base, canon_snap_idx)
            for arm_ord, arm in enumerate(ordered_arms):
                cid = f"{sid}__{args.model}__{arm}"
                cdir = cells_base / cid
                res_file = cdir / "cell_result.json"
                expected_arm_meta = get_arm_config(
                    arm,
                    max_requests=val_max_req,
                    timeout_s=val_timeout,
                    cell_cap_rmb=eff_cell_cap,
                    model=args.model,
                )
                expected_manifest_sha = (registry.get("expected_manifest_sha256") or {}).get(sid)
                if args.resume and res_file.exists():
                    prev = json.loads(res_file.read_text(encoding="utf-8"))
                    if prev.get("status") == "completed":
                        validate_resumed_cell_record(
                            prev,
                            expected_cell_id=cid,
                            expected_snapshot_id=sid,
                            expected_model=args.model,
                            expected_arm=arm,
                            expected_arm_meta=expected_arm_meta,
                            expected_max_requests=val_max_req,
                            expected_timeout_s=val_timeout,
                            expected_cell_cap_rmb=eff_cell_cap,
                            expected_manifest_sha=expected_manifest_sha,
                            confirmatory=confirmatory,
                        )
                        prev_proxy = prev["proxy"]
                        print(f"[SKIP] {cid} already completed & verified (rmb=¥{prev_proxy.get('cell_rmb', 0.0):.4f})", flush=True)
                        continue
                if ledger.remaining_rmb() < 0.05:
                    print(f"[STOP] Budget fuse reached (remaining=¥{ledger.remaining_rmb():.4f})", flush=True)
                    return 0

                print(f">>> Running {cid} [order={arm_ord}] (global=¥{ledger.total_rmb():.4f}) ...", flush=True)
                t_sb_exit_start = 0.0
                r: dict[str, Any] = {}
                with isolated_snapshot_sandbox(sid, registry=registry) as (sb, pre_hashes, _mat):
                    if arm in INTERNAL_PIPELINE_ARMS:
                        r = run_arm_internal_pipeline(
                            snapshot_id=sid,
                            spec=spec,
                            model=args.model,
                            arm=arm,
                            sandbox=sb,
                            cell_dir=cdir,
                            api_key=api_key,
                            global_ledger=ledger,
                            cell_cap_rmb=eff_cell_cap,
                            max_requests=args.max_requests,
                            timeout_s=args.timeout_s,
                            v42_worktree_dir=args.v42_worktree,
                            arm_order_index=arm_ord,
                            manifest_sha256=pre_hashes,
                        )
                    elif arm == "opencode_native":
                        r = run_arm_opencode(
                            snapshot_id=sid,
                            spec=spec,
                            model=args.model,
                            with_mcp_nav=False,
                            sandbox=sb,
                            cell_dir=cdir,
                            api_key=api_key,
                            global_ledger=ledger,
                            cell_cap_rmb=eff_cell_cap,
                            max_requests=args.max_requests,
                            timeout_s=args.timeout_s,
                            arm_order_index=arm_ord,
                            manifest_sha256=pre_hashes,
                        )
                    elif arm == "opencode_mcp_nav8":
                        r = run_arm_opencode(
                            snapshot_id=sid,
                            spec=spec,
                            model=args.model,
                            with_mcp_nav=True,
                            sandbox=sb,
                            cell_dir=cdir,
                            api_key=api_key,
                            global_ledger=ledger,
                            cell_cap_rmb=eff_cell_cap,
                            max_requests=args.max_requests,
                            timeout_s=args.timeout_s,
                            arm_order_index=arm_ord,
                            manifest_sha256=pre_hashes,
                        )
                    elif arm == "claudecode_native":
                        r = run_arm_claudecode(
                            snapshot_id=sid,
                            spec=spec,
                            model=args.model,
                            sandbox=sb,
                            cell_dir=cdir,
                            api_key=api_key,
                            global_ledger=ledger,
                            cell_cap_rmb=eff_cell_cap,
                            max_requests=args.max_requests,
                            timeout_s=args.timeout_s,
                            arm_order_index=arm_ord,
                            manifest_sha256=pre_hashes,
                        )
                    else:
                        raise ValueError(f"Unsupported dynamic arm: {arm}")
                    t_sb_exit_start = time.perf_counter()

                # G3-05: Include outer snapshot sandbox teardown in reported accounting_and_cleanup_time_s!
                sandbox_teardown_s = round(time.perf_counter() - t_sb_exit_start, 3) if t_sb_exit_start else 0.0
                r["sandbox_teardown_time_s"] = sandbox_teardown_s
                r["accounting_and_cleanup_time_s"] = round(
                    float(r.get("accounting_and_cleanup_time_s") or 0.0) + sandbox_teardown_s, 3
                )
                r["total_wall_time_s"] = round(
                    float(r.get("execution_wall_time_s") or 0.0) + float(r["accounting_and_cleanup_time_s"]), 3
                )
                _write_json(res_file, r)

                p = r["proxy"]
                print(
                    f"<<< Done {cid}: status={r['status']} findings={len(r['findings'])} "
                    f"reqs={p['forwarded_requests']}/{p['max_requests_cap']} refused={p['refused_requests']} "
                    f"cell_rmb=¥{p['cell_rmb']:.4f} global_rmb=¥{p['global_rmb_after']:.4f} "
                    f"exec_t={r['execution_wall_time_s']}s clean_t={r['accounting_and_cleanup_time_s']}s",
                    flush=True,
                )
        return 0

    if args.cmd == "build_blind_packet":
        sids_set = set(args.snapshots) if args.snapshots is not None else None
        mod_set = set(args.scheduled_models) if args.scheduled_models is not None else None
        info = build_blind_packet_v50(
            args.out_root,
            tier=args.tier,
            phase_tag=args.phase,
            cells_subdir=args.cells_subdir,
            include_static=args.include_static,
            snapshot_ids=sids_set,
            model_filter=mod_set,
        )
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "seal_and_unblind":
        if args.verdicts is None:
            raise ValueError("--verdicts is required for seal_and_unblind")
        if is_confirmatory_phase(args.phase) and args.codex_review is None:
            raise ValueError(
                f"--codex-review is mandatory when unblinding confirmatory phase {args.phase!r} via CLI!"
            )
        scored = seal_and_unblind_verdicts_v50(
            args.out_root,
            tier=args.tier,
            phase_tag=args.phase,
            verdicts_path=args.verdicts,
            codex_review_path=args.codex_review,
            cells_subdir=args.cells_subdir,
            scheduled_models=args.scheduled_models,
            requested_arms=args.arms,
            requested_snapshots=args.snapshots,
        )
        print(json.dumps(scored["arm_model_aggregates"], ensure_ascii=False, indent=2))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
