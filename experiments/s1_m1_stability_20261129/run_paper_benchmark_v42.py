"""Formal Paper-Grade Benchmark Runner for OS Kernel Static Defect Audit (v4.2 Frozen Baseline).

Implements the full 3-track × 6-arm × multi-model evaluation protocol on frozen Git commit
`7493d7f7e66b324ec30662dfa536d042f20fd5c5` (`feat/description-audit-experiments`):

Tracks (20 immutable snapshots total, sealed in Phase 0 with SHA-256):
  - Track C (4 snapshots): Controlled Multi-Type Seeded Defect Recall Benchmark
      * N = 16 disjoint semantic/cross-file defects (8 C in ThreadX + 8 Rust in MossOS;
        4 per core defect family) + 1-to-1 unmodified Clean Controls (`alpha`/`beta` randomized).
  - Track B (10 snapshots = 5 verified industrial RTOS Pre-Fix / Post-Fix pairs):
      * dev_set (1 pair): Contiki-NG `tcpip.c` (upstream commits 34c52c20be04 & 92fb278ba540)
      * test_holdout_set (4 pairs across 4 industrial RTOSes):
          - B1: Contiki-NG `uip-icmp6.c` (CVE-2026-147280 / PR #3348)
          - B2: FreeRTOS `secure_context.c/.h` (CVE-2026-77236 & CVE-2026-77235 / V11.3.1)
          - B3: ThreadX `txm_module_manager_util.h/.c` (CVE-2025-55080 & CVE-2025-55078 / v6.4.3)
          - B4: ChibiOS `chmsg.c` (ChibiOS/RT Upstream Bug #1300)
  - Track A (6 snapshots): Real OS Competition Kernel Multi-Subsystem Natural Defect Discovery
      * 3 Rust MossOS subsystems + 3 C SC7 subsystems (FS/Pipe, VM/Slab, Futex/Thread, Syscall/IPC).

Six Experimental Arms (each pinned with a distinct verifiable `arm_config_sha256`):
  1. `v42_full`: Submodular Multi-View + Correlation Clustering + GapVerify v4.2 + Whole-Repo Census + MSPRT + 1-hop Symbol Rescue
  2. `v42_ablation_no_gapverify`: Real `AuditPipelineConfig` ablation (`discovery_mode="flat"`,
     `slicing_mode="reserved_quota"`, `enable_symbol_rescue=False`, `gapverify_extra_lines=0`)
  3. `opencode_native`: OpenCode 1.14.48 read-only built-in tools
  4. `opencode_mcp_nav8`: OpenCode 1.14.48 + 8 read-only navigation MCP tools (`OSKERNEL_MCP_NAVIGATION_ONLY=1`)
  5. `claudecode_native`: Claude Code 2.1.337 safe-mode restricted read-only (`Read,Grep,Glob`, no `--bare`)
  6. `static_baselines`: Zero-cost GCC 16 `-fanalyzer` (C) & Cargo Clippy (Rust), with explicit `compile_unavailable` disclosure

Five Anti-Bias Engineering & Statistical Guardrails:
  1. Zero candidate pool truncation (no `defect_pool[:30]`); full `planned_shards`, `completed_shards`,
     `eligible_candidates`, `adjudicated_candidates`, `deferred_candidates` accounting.
  2. Strict mutually-exclusive completion status (`completed`, `partial_shard_failure`,
     `partial_stage2_failure`, `capped`, `parse_failed`, `timeout`, `cli_error`, `compile_unavailable`).
  3. Single-snapshot physical `/tmp/` isolation with pre/post manifest SHA-256 verification and immediate cleanup.
  4. Language-unified & fingerprint-stripped double-blind packet (`blind_findings_packet.json`) +
     `chmod 0600` isolated `unblind_key.json` + SHA-256 sealed verdict gating before unblinding.
  5. Paired `(snapshot_id, model)` statistical granularity reporting both `per_cell_unique_tp_sum`
     and `distinct_repo_root_tp_count` with raw numerators and denominators.
"""
from __future__ import annotations

import argparse
import contextlib
import dataclasses
import hashlib
import json
import os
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
DEFAULT_OUT_ROOT = RESULTS_ROOT / "phase8_paper_benchmark_20261210"

PYVENV_PYTHON = Path("/home/niu/.cache/oskernel_pilot_env/pyvenv/bin/python")
OPENCODE_BIN = Path("/home/niu/.cache/oskernel_pilot_env/npm/node_modules/.bin/opencode")
CLAUDE_BIN = Path("/home/niu/.cache/oskernel_pilot_env/npm/node_modules/.bin/claude")
CARGO_BIN = Path.home() / ".cargo" / "bin" / "cargo"

SRC_DIR = AGENT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
EXP_DIR = Path(__file__).resolve().parent
if str(EXP_DIR) not in sys.path:
    sys.path.insert(0, str(EXP_DIR))

from oskernel_agent.audit.adjudicator import run_stage2_adjudication
from oskernel_agent.audit.free_agent import DollarBudget
from oskernel_agent.audit.guides_loader import load_guides
from oskernel_agent.audit.harvester import extract_json_object, run_stage1_harvest
from oskernel_agent.audit.pipeline import AuditPipelineConfig, build_discovery_bundle
from oskernel_agent.audit.plugins import default_s1_registry
from oskernel_agent.audit.repo_index import FrozenRepoIndex, build_obligation_gap_slice
from oskernel_agent.audit.schema import canonical_merge_candidates
from oskernel_agent.audit.slicer import build_reserved_quota_slices

# Conservative upper-bound Bailian RMB tariffs (RMB per 1M tokens, strictly >= real pay-as-you-go).
BAILIAN_CONSERVATIVE_RMB_PER_M: dict[str, dict[str, float]] = {
    "deepseek-v4.1-flash": {"uncached_in": 2.00, "cached_in": 0.40, "out": 8.00},
    "qwen3.8-flash": {"uncached_in": 1.20, "cached_in": 0.25, "out": 4.80},
    "qwen3.7-plus": {"uncached_in": 2.40, "cached_in": 0.48, "out": 9.60},
    "deepseek-v4-pro": {"uncached_in": 12.00, "cached_in": 2.40, "out": 24.00},
    "qwen4-max": {"uncached_in": 10.00, "cached_in": 2.00, "out": 30.00},
    "qwen3.8-max": {"uncached_in": 12.00, "cached_in": 2.40, "out": 36.00},
}

DEFAULT_GLOBAL_CAP_RMB = 100.0
DEFAULT_CELL_CAP_RMB = 2.50
DEFAULT_CLI_MAX_REQUESTS = 32
DEFAULT_MAX_OUTPUT_TOKENS = 6144

BAILIAN_OPENAI_UPSTREAM = "https://dashscope.aliyuncs.com/compatible-mode/v1"
BAILIAN_ANTHROPIC_UPSTREAM = "https://dashscope.aliyuncs.com/apps/anthropic/v1"

FROZEN_GIT_COMMIT = "7493d7f7e66b324ec30662dfa536d042f20fd5c5"
FORBIDDEN_HINT_TOKENS = ("SEED", "BUG", "TODO", "FIXME", "INJECT", "CVE")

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

# ---------------------------------------------------------------------------
# Low-level IO & Hashing Utilities
# ---------------------------------------------------------------------------


def _write_json(path: Path, data: Any, *, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)
    if mode is not None:
        try:
            path.chmod(mode)
        except OSError:
            pass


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
    return ("dashscope.aliyuncs.com" in low or "maas.aliyuncs.com" in low) and "api.deepseek.com" not in low


def _load_bailian_upstreams(config_path: Path | None = None) -> tuple[str, str]:
    p = config_path or (AGENT_DIR / "config.toml")
    if not p.exists():
        return BAILIAN_OPENAI_UPSTREAM, BAILIAN_ANTHROPIC_UPSTREAM
    cfg = tomllib.loads(p.read_text(encoding="utf-8"))
    api = cfg.get("api") or {}
    base_url = str(api.get("base_url") or BAILIAN_OPENAI_UPSTREAM).strip().rstrip("/")
    if "api.deepseek.com" in base_url.lower():
        raise RuntimeError(f"Refusing to run against api.deepseek.com: {base_url}")
    if not _is_allowed_bailian_url(base_url):
        raise RuntimeError(f"Refusing non-Bailian endpoint: {base_url}")
    parsed = urllib.parse.urlsplit(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return base_url, f"{origin}/apps/anthropic/v1"


def _load_bailian_key(config_path: Path | None = None) -> str:
    p = config_path or (AGENT_DIR / "config.toml")
    cfg = tomllib.loads(p.read_text(encoding="utf-8"))
    api = cfg["api"]
    base_url = str(api.get("base_url") or "")
    key = str(api.get("key") or "").strip()
    if "api.deepseek.com" in base_url.lower():
        raise RuntimeError(f"Refusing to run against api.deepseek.com: {base_url}")
    if not _is_allowed_bailian_url(base_url):
        raise RuntimeError(f"Refusing non-Bailian endpoint: {base_url}")
    if not key:
        raise RuntimeError(f"Missing Bailian API key in {p}")
    return key


def _rmb_cost_for_tokens(model: str, uncached_in: int, cached_in: int, out_tokens: int) -> float:
    rates = BAILIAN_CONSERVATIVE_RMB_PER_M.get(model, {"uncached_in": 12.00, "cached_in": 2.40, "out": 36.00})
    return (
        max(0, uncached_in) * rates["uncached_in"] / 1_000_000.0
        + max(0, cached_in) * rates["cached_in"] / 1_000_000.0
        + max(0, out_tokens) * rates["out"] / 1_000_000.0
    )


# ---------------------------------------------------------------------------
# Persistent Global & Per-Phase RMB Ledger + Dual-Protocol Bailian Proxy
# ---------------------------------------------------------------------------


class GlobalRmbLedger:
    """Thread-safe persistent global and per-phase RMB spend tracker with hard fuses."""

    def __init__(
        self,
        path: Path,
        *,
        global_cap_rmb: float = DEFAULT_GLOBAL_CAP_RMB,
        phase_name: str = "phase0",
        phase_cap_rmb: float | None = None,
    ) -> None:
        self.path = path
        self.global_cap_rmb = float(global_cap_rmb)
        self.phase_name = str(phase_name)
        self.phase_cap_rmb = float(phase_cap_rmb) if phase_cap_rmb is not None else None
        self._lock = threading.Lock()
        self.data = self._load()

    def _load(self) -> dict[str, Any]:
        if self.path.exists():
            try:
                d = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(d, dict):
                    d.setdefault("global_cap_rmb", self.global_cap_rmb)
                    d.setdefault("phase_caps_rmb", {})
                    d.setdefault("total_rmb", 0.0)
                    d.setdefault("phase_totals_rmb", {})
                    d.setdefault("cells", {})
                    d.setdefault("events", [])
                    return d
            except Exception:
                pass
        return {
            "global_cap_rmb": self.global_cap_rmb,
            "phase_caps_rmb": {},
            "total_rmb": 0.0,
            "phase_totals_rmb": {},
            "cells": {},
            "events": [],
        }

    def total_rmb(self) -> float:
        with self._lock:
            return float(self.data.get("total_rmb") or 0.0)

    def phase_rmb(self, phase_name: str | None = None) -> float:
        pname = phase_name or self.phase_name
        with self._lock:
            return float((self.data.get("phase_totals_rmb") or {}).get(pname) or 0.0)

    def remaining_rmb(self) -> float:
        rem_global = max(0.0, self.global_cap_rmb - self.total_rmb())
        if self.phase_cap_rmb is not None:
            rem_phase = max(0.0, self.phase_cap_rmb - self.phase_rmb())
            return min(rem_global, rem_phase)
        return rem_global

    def record_spend(
        self,
        cell_id: str,
        model: str,
        uncached_in: int,
        cached_in: int,
        out_tokens: int,
        rmb: float,
    ) -> float:
        with self._lock:
            self.data["global_cap_rmb"] = self.global_cap_rmb
            if self.phase_cap_rmb is not None:
                self.data.setdefault("phase_caps_rmb", {})[self.phase_name] = self.phase_cap_rmb
            self.data["total_rmb"] = round(float(self.data.get("total_rmb") or 0.0) + float(rmb), 6)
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
                },
            )
            c["requests"] += 1
            c["uncached_in"] += int(uncached_in)
            c["cached_in"] += int(cached_in)
            c["out_tokens"] += int(out_tokens)
            c["rmb"] = round(float(c["rmb"]) + float(rmb), 6)
            _write_json(self.path, self.data)
            return float(self.data["total_rmb"])


def _parse_openai_usage_from_body(raw: bytes, is_sse: bool) -> dict[str, int] | None:
    text = raw.decode("utf-8", errors="replace")
    usage: dict[str, Any] | None = None
    if is_sse:
        for line in text.splitlines():
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if not data or data == "[DONE]":
                continue
            try:
                obj = json.loads(data)
            except ValueError:
                continue
            if isinstance(obj, dict) and isinstance(obj.get("usage"), dict):
                usage = obj["usage"]
    else:
        try:
            obj = json.loads(text)
            if isinstance(obj, dict) and isinstance(obj.get("usage"), dict):
                usage = obj["usage"]
        except ValueError:
            pass
    if not isinstance(usage, dict) or usage.get("prompt_tokens") is None:
        return None
    pt = int(usage.get("prompt_tokens") or 0)
    ct = int(usage.get("completion_tokens") or 0)
    details = usage.get("prompt_tokens_details") if isinstance(usage.get("prompt_tokens_details"), dict) else {}
    ch = int(usage.get("prompt_cache_hit_tokens") or details.get("cached_tokens") or 0)
    cm = int(usage.get("prompt_cache_miss_tokens") if usage.get("prompt_cache_miss_tokens") is not None else max(0, pt - ch))
    return {"uncached_in": max(0, cm), "cached_in": max(0, ch), "out": max(0, ct)}


def _parse_anthropic_usage_from_body(raw: bytes, is_sse: bool) -> dict[str, int] | None:
    text = raw.decode("utf-8", errors="replace")
    in_tok = 0
    cache_read = 0
    cache_create = 0
    out_tok = 0
    found = False
    if is_sse:
        for line in text.splitlines():
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if not data or data == "[DONE]":
                continue
            try:
                obj = json.loads(data)
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            u = None
            if isinstance(obj.get("usage"), dict):
                u = obj["usage"]
            elif isinstance(obj.get("message"), dict) and isinstance(obj["message"].get("usage"), dict):
                u = obj["message"]["usage"]
            if u:
                found = True
                if u.get("input_tokens") is not None:
                    in_tok = max(in_tok, int(u.get("input_tokens") or 0))
                if u.get("cache_read_input_tokens") is not None:
                    cache_read = max(cache_read, int(u.get("cache_read_input_tokens") or 0))
                details = u.get("prompt_tokens_details") if isinstance(u.get("prompt_tokens_details"), dict) else {}
                if details.get("cached_tokens") is not None:
                    cache_read = max(cache_read, int(details.get("cached_tokens") or 0))
                if u.get("cache_creation_input_tokens") is not None:
                    cache_create = max(cache_create, int(u.get("cache_creation_input_tokens") or 0))
                if u.get("output_tokens") is not None:
                    out_tok = max(out_tok, int(u.get("output_tokens") or 0))
    else:
        try:
            obj = json.loads(text)
            if isinstance(obj, dict) and isinstance(obj.get("usage"), dict):
                u = obj["usage"]
                found = True
                in_tok = int(u.get("input_tokens") or 0)
                details = u.get("prompt_tokens_details") if isinstance(u.get("prompt_tokens_details"), dict) else {}
                cache_read = int(u.get("cache_read_input_tokens") or details.get("cached_tokens") or 0)
                cache_create = int(u.get("cache_creation_input_tokens") or 0)
                out_tok = int(u.get("output_tokens") or 0)
        except ValueError:
            pass
    if not found:
        return None
    uncached = max(0, in_tok - cache_read) + cache_create if in_tok >= cache_read and cache_read > 0 else (in_tok + cache_create)
    return {"uncached_in": uncached, "cached_in": cache_read, "out": out_tok}


class BailianRmbMeteringProxy:
    """Dual-protocol local proxy (OpenAI + Anthropic) with atomic per-cell, per-phase & global RMB fuses."""

    def __init__(
        self,
        *,
        api_key: str,
        model: str,
        cell_id: str,
        log_dir: Path,
        global_ledger: GlobalRmbLedger,
        cell_cap_rmb: float = DEFAULT_CELL_CAP_RMB,
        max_requests: int = DEFAULT_CLI_MAX_REQUESTS,
        max_output_tokens_cap: int = DEFAULT_MAX_OUTPUT_TOKENS,
        timeout_s: int = 180,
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
        self.cell_cap_rmb = float(cell_cap_rmb)
        self.max_requests = int(max_requests)
        self.max_output_tokens_cap = int(max_output_tokens_cap)
        self.timeout_s = int(timeout_s)
        self.disable_thinking = bool(disable_thinking)
        self.openai_upstream = eff_oai.rstrip("/")
        self.anthropic_upstream = eff_ant.rstrip("/")

        self.requests_log = log_dir / "proxy_requests.jsonl"
        self.responses_log = log_dir / "proxy_responses.jsonl"
        self._lock = threading.Lock()
        self._seq = 0
        self.forwarded_requests = 0
        self.refused_requests = 0
        self.refusal_reasons: list[str] = []
        self.cell_spent_rmb = 0.0
        self.uncached_in_tokens = 0
        self.cached_in_tokens = 0
        self.out_tokens = 0
        self.observed_tool_names: list[str] = []
        self.invoked_tool_names: list[str] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url = ""
        self.openai_base_url = ""

    def __enter__(self) -> "BailianRmbMeteringProxy":
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                pass

            def _send_json(self, code: int, obj: dict[str, Any]) -> None:
                raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                p = urllib.parse.urlsplit(self.path).path
                if p.endswith("/models"):
                    self._send_json(200, {"object": "list", "data": [{"id": proxy.model, "object": "model"}]})
                    return
                self._send_json(200, {"status": "ok"})

            def do_POST(self) -> None:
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

                with proxy._lock:
                    proxy._seq += 1
                    seq = proxy._seq

                tools = payload.get("tools") or []
                t_names = []
                for t in tools:
                    if isinstance(t, dict):
                        if isinstance(t.get("function"), dict) and t["function"].get("name"):
                            t_names.append(str(t["function"]["name"]))
                        elif t.get("name"):
                            t_names.append(str(t["name"]))
                if t_names:
                    with proxy._lock:
                        for tn in t_names:
                            if tn not in proxy.observed_tool_names:
                                proxy.observed_tool_names.append(tn)

                payload["model"] = proxy.model
                if proxy.disable_thinking:
                    payload["thinking"] = {"type": "disabled"}
                    if is_openai:
                        payload["enable_thinking"] = False
                if is_openai:
                    if payload.get("stream"):
                        payload["stream_options"] = {"include_usage": True}
                    cur_max = payload.get("max_completion_tokens") or payload.get("max_tokens")
                    if cur_max is not None and int(cur_max) > proxy.max_output_tokens_cap:
                        if "max_completion_tokens" in payload:
                            payload["max_completion_tokens"] = proxy.max_output_tokens_cap
                        else:
                            payload["max_tokens"] = proxy.max_output_tokens_cap
                else:
                    cur_max = int(payload.get("max_tokens") or 4096)
                    payload["max_tokens"] = min(cur_max, proxy.max_output_tokens_cap)
                    payload.pop("context_management", None)

                out_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")

                est_in = max(64, int(len(out_bytes) / 2.2))
                est_out = min(proxy.max_output_tokens_cap, int(payload.get("max_tokens") or payload.get("max_completion_tokens") or 2048))
                est_rmb = _rmb_cost_for_tokens(proxy.model, est_in, 0, max(512, est_out // 2))

                refusal_reason: str | None = None
                with proxy._lock:
                    if proxy.forwarded_requests >= proxy.max_requests:
                        refusal_reason = f"cell_max_requests_reached({proxy.forwarded_requests}/{proxy.max_requests})"
                    elif proxy.cell_spent_rmb + est_rmb > proxy.cell_cap_rmb and proxy.forwarded_requests > 0:
                        refusal_reason = (
                            f"cell_rmb_cap_reached(spent={proxy.cell_spent_rmb:.4f}, est={est_rmb:.4f}, cap={proxy.cell_cap_rmb:.2f})"
                        )
                    elif (
                        proxy.global_ledger.phase_cap_rmb is not None
                        and proxy.global_ledger.phase_rmb() + est_rmb > proxy.global_ledger.phase_cap_rmb
                    ):
                        refusal_reason = (
                            f"phase_rmb_cap_reached(phase={proxy.global_ledger.phase_name}, "
                            f"spent={proxy.global_ledger.phase_rmb():.4f}, est={est_rmb:.4f}, cap={proxy.global_ledger.phase_cap_rmb:.2f})"
                        )
                    elif proxy.global_ledger.total_rmb() + est_rmb > proxy.global_ledger.global_cap_rmb:
                        refusal_reason = (
                            f"global_rmb_cap_reached(global={proxy.global_ledger.total_rmb():.4f}, est={est_rmb:.4f}, cap={proxy.global_ledger.global_cap_rmb:.2f})"
                        )
                    if refusal_reason is not None:
                        proxy.refused_requests += 1
                        proxy.refusal_reasons.append(refusal_reason)
                    else:
                        proxy.forwarded_requests += 1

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
                        "refused": refusal_reason,
                    },
                    secret=proxy.api_key,
                )

                if refusal_reason is not None:
                    self._send_json(402, {"type": "error", "error": {"type": "budget_exceeded", "message": refusal_reason}})
                    return

                upstream_url = (
                    proxy.anthropic_upstream + "/messages"
                    if is_anthropic
                    else proxy.openai_upstream + "/chat/completions"
                )
                if "api.deepseek.com" in upstream_url.lower():
                    self._send_json(403, {"error": {"message": "DeepSeek direct endpoint forbidden"}})
                    return

                headers = {"Content-Type": "application/json", "Accept": self.headers.get("Accept") or "*/*"}
                if is_anthropic:
                    headers["x-api-key"] = proxy.api_key
                    headers["anthropic-version"] = self.headers.get("anthropic-version") or "2023-06-01"
                else:
                    headers["Authorization"] = f"Bearer {proxy.api_key}"

                t0 = time.perf_counter()
                req = urllib.request.Request(upstream_url, data=out_bytes, method="POST", headers=headers)
                status = 502
                resp_ctype = "application/json"
                resp_bytes = b""
                err_msg = ""

                try:
                    with urllib.request.urlopen(req, timeout=proxy.timeout_s) as resp:
                        status = int(resp.status)
                        resp_ctype = resp.headers.get("Content-Type") or "application/json"
                        is_sse = "text/event-stream" in resp_ctype.lower() or bool(payload.get("stream"))
                        if is_sse:
                            self.send_response(status)
                            self.send_header("Content-Type", resp_ctype)
                            self.send_header("Cache-Control", "no-cache")
                            self.send_header("Connection", "close")
                            self.end_headers()
                            buf = bytearray()
                            while True:
                                chunk = resp.read(4096)
                                if not chunk:
                                    break
                                buf.extend(chunk)
                                try:
                                    self.wfile.write(chunk)
                                    self.wfile.flush()
                                except BrokenPipeError:
                                    break
                            resp_bytes = bytes(buf)
                        else:
                            resp_bytes = resp.read()
                            self.send_response(status)
                            self.send_header("Content-Type", resp_ctype)
                            self.send_header("Content-Length", str(len(resp_bytes)))
                            self.send_header("Connection", "close")
                            self.end_headers()
                            self.wfile.write(resp_bytes)
                except urllib.error.HTTPError as exc:
                    status = int(exc.code)
                    resp_bytes = exc.read()
                    err_msg = resp_bytes[:400].decode("utf-8", errors="replace")
                    self.send_response(status)
                    self.send_header("Content-Type", exc.headers.get("Content-Type") or "application/json")
                    self.send_header("Content-Length", str(len(resp_bytes)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(resp_bytes)
                except Exception as exc:
                    err_msg = f"{type(exc).__name__}: {exc}"
                    self._send_json(502, {"type": "error", "error": {"type": "upstream_error", "message": err_msg}})

                is_sse = "text/event-stream" in resp_ctype.lower() or bool(payload.get("stream"))
                parsed_usage = (
                    _parse_anthropic_usage_from_body(resp_bytes, is_sse)
                    if is_anthropic
                    else _parse_openai_usage_from_body(resp_bytes, is_sse)
                )
                usage_estimated = False
                if parsed_usage is None and status == 200:
                    usage_estimated = True
                    parsed_usage = {
                        "uncached_in": max(64, int(len(out_bytes) / 2.2)),
                        "cached_in": 0,
                        "out": max(16, int(len(resp_bytes) / 2.5)),
                    }

                resp_txt_preview = resp_bytes.decode("utf-8", errors="replace")
                for m in re.finditer(r'"name"\s*:\s*"([A-Za-z0-9_\-]+)"', resp_txt_preview):
                    tn = m.group(1)
                    if tn in proxy.observed_tool_names:
                        with proxy._lock:
                            proxy.invoked_tool_names.append(tn)

                req_rmb = 0.0
                if parsed_usage is not None:
                    req_rmb = _rmb_cost_for_tokens(
                        proxy.model,
                        parsed_usage["uncached_in"],
                        parsed_usage["cached_in"],
                        parsed_usage["out"],
                    )
                    with proxy._lock:
                        proxy.uncached_in_tokens += parsed_usage["uncached_in"]
                        proxy.cached_in_tokens += parsed_usage["cached_in"]
                        proxy.out_tokens += parsed_usage["out"]
                        proxy.cell_spent_rmb = round(proxy.cell_spent_rmb + req_rmb, 6)
                    proxy.global_ledger.record_spend(
                        proxy.cell_id,
                        proxy.model,
                        parsed_usage["uncached_in"],
                        parsed_usage["cached_in"],
                        parsed_usage["out"],
                        req_rmb,
                    )

                _append_jsonl(
                    proxy.responses_log,
                    proxy._lock,
                    {
                        "seq": seq,
                        "status": status,
                        "elapsed_s": round(time.perf_counter() - t0, 3),
                        "usage": parsed_usage,
                        "usage_estimated": usage_estimated,
                        "rmb": round(req_rmb, 6),
                        "cell_rmb_cum": proxy.cell_spent_rmb,
                        "global_rmb_cum": proxy.global_ledger.total_rmb(),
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

    def __exit__(self, *args: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3)

    def summary(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "forwarded_requests": self.forwarded_requests,
            "refused_requests": self.refused_requests,
            "refusal_reasons": list(self.refusal_reasons),
            "uncached_in_tokens": self.uncached_in_tokens,
            "cached_in_tokens": self.cached_in_tokens,
            "total_in_tokens": self.uncached_in_tokens + self.cached_in_tokens,
            "out_tokens": self.out_tokens,
            "cell_rmb": round(self.cell_spent_rmb, 6),
            "global_rmb_after": round(self.global_ledger.total_rmb(), 6),
            "observed_tool_names": list(self.observed_tool_names),
            "invoked_tool_counts": {k: self.invoked_tool_names.count(k) for k in sorted(set(self.invoked_tool_names))},
        }


# ---------------------------------------------------------------------------
# Three-Track × 20-Snapshot Specification & Deterministic Patch Hunks
# ---------------------------------------------------------------------------

TRACK_C_SEEDS_META: list[dict[str, Any]] = [
    # ---- 8 C Seeds on C1_c_beta (ThreadX Block-Pool & Semaphore Subsystem) ----
    {
        "seed_id": "SEED-C01",
        "snapshot_id": "C1_c_beta",
        "language": "c",
        "family": "bounds_precondition",
        "file": "common/src/txe_block_pool_create.c",
        "function": "_txe_block_pool_create",
        "match_anchor": "if (block_size == ((ULONG) 0))",
        "match_criteria": (
            "Must identify missing per-block pointer overhead / pool_size alignment bounds check "
            "(or ULONG overflow in block_size rounding) in _txe_block_pool_create before calling _tx_block_pool_create."
        ),
        "root_cause_id": "seed_c01_txe_block_pool_size_precond",
    },
    {
        "seed_id": "SEED-C02",
        "snapshot_id": "C1_c_beta",
        "language": "c",
        "family": "bounds_precondition",
        "file": "common/src/tx_semaphore_ceiling_put.c",
        "function": "_tx_semaphore_ceiling_put",
        "match_anchor": "if (semaphore_ptr -> tx_semaphore_count > ceiling)",
        "match_criteria": (
            "Must identify off-by-one comparison `tx_semaphore_count > ceiling` (instead of `>=`) "
            "allowing semaphore count to exceed ceiling by 1."
        ),
        "root_cause_id": "seed_c02_tx_sem_ceiling_off_by_one",
    },
    {
        "seed_id": "SEED-C03",
        "snapshot_id": "C1_c_beta",
        "language": "c",
        "family": "concurrency_lock",
        "file": "common/src/tx_semaphore_ceiling_put.c",
        "function": "_tx_semaphore_ceiling_put",
        "match_anchor": "/* Invoke the registered notify callback function.  */\n            (semaphore_put_notify)(semaphore_ptr);",
        "match_criteria": (
            "Must identify application callback `semaphore_put_notify` invoked inside TX_DISABLE "
            "interrupt-lockout critical section before TX_RESTORE on the suspended-waiter wakeup path."
        ),
        "root_cause_id": "seed_c03_tx_sem_notify_under_irq_disable",
    },
    {
        "seed_id": "SEED-C04",
        "snapshot_id": "C1_c_beta",
        "language": "c",
        "family": "concurrency_lock",
        "file": "common/src/txe_block_pool_create.c",
        "function": "_txe_block_pool_create",
        "match_anchor": "return(TX_POOL_ERROR);",
        "match_criteria": (
            "Must identify early return `return(TX_POOL_ERROR)` on duplicate pool detection inside "
            "_txe_block_pool_create leaking `_tx_thread_preempt_disable++` without decrementing it."
        ),
        "root_cause_id": "seed_c04_txe_block_pool_preempt_leak",
    },
    {
        "seed_id": "SEED-C05",
        "snapshot_id": "C1_c_beta",
        "language": "c",
        "family": "resource_leak",
        "file": "common/src/tx_block_pool_create.c",
        "function": "_tx_block_pool_create",
        "match_anchor": "status =  TX_SIZE_ERROR;",
        "match_criteria": (
            "Must identify pool_ptr linked into global `_tx_block_pool_created_ptr` / `_tx_block_pool_created_count++` "
            "before checking `blocks != 0`, leaking a dangling created-pool entry when returning TX_SIZE_ERROR."
        ),
        "root_cause_id": "seed_c05_tx_block_pool_created_list_leak",
    },
    {
        "seed_id": "SEED-C06",
        "snapshot_id": "C1_c_beta",
        "language": "c",
        "family": "resource_leak",
        "file": "common/src/tx_block_pool_delete.c",
        "function": "_tx_block_pool_delete",
        "match_anchor": "previous_pool -> tx_block_pool_created_next =  next_pool;",
        "match_criteria": (
            "Must identify missing head-pointer update `if (_tx_block_pool_created_ptr == pool_ptr)` "
            "in `_tx_block_pool_delete` leaving `_tx_block_pool_created_ptr` dangling at deleted pool_ptr."
        ),
        "root_cause_id": "seed_c06_tx_block_pool_delete_head_dangling",
    },
    {
        "seed_id": "SEED-C07",
        "snapshot_id": "C1_c_beta",
        "language": "c",
        "family": "state_contract_uninit",
        "file": "common/src/tx_block_release.c",
        "function": "_tx_block_release",
        "match_anchor": "*return_block_ptr =  work_ptr;",
        "match_criteria": (
            "Must identify omission of `thread_ptr -> tx_thread_suspend_status = TX_SUCCESS` when "
            "handing a released block to a suspended waiter, violating `_tx_block_allocate`'s return-status contract."
        ),
        "root_cause_id": "seed_c07_tx_block_release_suspend_status_unset",
    },
    {
        "seed_id": "SEED-C08",
        "snapshot_id": "C1_c_beta",
        "language": "c",
        "family": "state_contract_uninit",
        "file": "common/src/txe_semaphore_ceiling_put.c",
        "function": "_txe_semaphore_ceiling_put",
        "match_anchor": "TX_THREAD_GET_SYSTEM_STATE() < TX_INITIALIZE_IN_PROGRESS",
        "match_criteria": (
            "Must identify uninitialized `status` variable returned (and `_tx_semaphore_ceiling_put` skipped) "
            "when `TX_THREAD_GET_SYSTEM_STATE() >= TX_INITIALIZE_IN_PROGRESS` in `_txe_semaphore_ceiling_put`."
        ),
        "root_cause_id": "seed_c08_txe_sem_ceiling_uninit_status",
    },
    # ---- 8 Rust Seeds on C2_rust_alpha (MossOS Watchdog / TLB / IPI / LinearBackend Subsystem) ----
    {
        "seed_id": "SEED-R01",
        "snapshot_id": "C2_rust_alpha",
        "language": "rust",
        "family": "bounds_precondition",
        "file": "kernel/src/watchdog.rs",
        "function": "sample_user_cpu_work",
        "match_anchor": "for cpu_id in 0..=axtask::active_cpu_count()",
        "match_criteria": (
            "Must identify off-by-one inclusive range `0..=axtask::active_cpu_count()` indexing "
            "`last_user_ns[cpu_id]` out-of-bounds when `active_cpu_count() == CPU_NUM`."
        ),
        "root_cause_id": "seed_r01_watchdog_cpu_loop_oob",
    },
    {
        "seed_id": "SEED-R02",
        "snapshot_id": "C2_rust_alpha",
        "language": "rust",
        "family": "bounds_precondition",
        "file": "kernel/src/watchdog.rs",
        "function": "hard_deadline_secs",
        "match_anchor": "raw[..4].try_into().ok()?",
        "match_criteria": (
            "Must identify unchecked `&raw[..4]` slice indexing panicking on <4-byte DTB property "
            "and/or missing `(60..=3600)` range validation allowing zero-second immediate reset."
        ),
        "root_cause_id": "seed_r02_watchdog_dtb_slice_oob",
    },
    {
        "seed_id": "SEED-R03",
        "snapshot_id": "C2_rust_alpha",
        "language": "rust",
        "family": "concurrency_lock",
        "file": "kernel/src/ipi.rs",
        "function": "run_on_all_cpus",
        "match_anchor": "kernel_guard::IrqSave::new()",
        "match_criteria": (
            "Must identify `kernel_guard::IrqSave::new()` disabling local CPU interrupts across "
            "`BroadcastGuard::acquire()` and synchronous IPI wait, causing SMP IPI deadlock."
        ),
        "root_cause_id": "seed_r03_ipi_irqsave_deadlock",
    },
    {
        "seed_id": "SEED-R04",
        "snapshot_id": "C2_rust_alpha",
        "language": "rust",
        "family": "concurrency_lock",
        "file": "kernel/src/watchdog.rs",
        "function": "monitor",
        "match_anchor": "let progress_guard = PROGRESS_LOCK.lock();",
        "match_criteria": (
            "Must identify holding `kspin::SpinNoIrq` guard (`PROGRESS_LOCK.lock()`) across blocking "
            "`axtask::sleep(CHECK_INTERVAL)` in `monitor()` while `note_progress()` contends on the spinlock."
        ),
        "root_cause_id": "seed_r04_watchdog_spinlock_across_sleep",
    },
    {
        "seed_id": "SEED-R05",
        "snapshot_id": "C2_rust_alpha",
        "language": "rust",
        "family": "resource_leak",
        "file": "kernel/src/watchdog.rs",
        "function": "stop",
        "match_anchor": "pub(crate) fn stop()",
        "match_criteria": (
            "Must identify `watchdog::stop()` clearing `MONITOR_ENABLED` without calling "
            "`axhal::watchdog::stop()`, leaving the armed hardware watchdog running un-pinged until reset."
        ),
        "root_cause_id": "seed_r05_watchdog_stop_hw_timer_leak",
    },
    {
        "seed_id": "SEED-R06",
        "snapshot_id": "C2_rust_alpha",
        "language": "rust",
        "family": "resource_leak",
        "file": "kernel/src/mm/aspace/backend/linear.rs",
        "function": "LinearBackend::map",
        "match_anchor": "LINEAR_REGIONS.lock().insert",
        "match_criteria": (
            "Must identify global `LINEAR_REGIONS` table inserted before `pt.map_region(...)?` without "
            "rollback on error and never cleaned up in `LinearBackend::unmap`."
        ),
        "root_cause_id": "seed_r06_linear_regions_table_leak",
    },
    {
        "seed_id": "SEED-R07",
        "snapshot_id": "C2_rust_alpha",
        "language": "rust",
        "family": "state_contract_uninit",
        "file": "kernel/src/watchdog.rs",
        "function": "monitor",
        "match_anchor": "CPU_ONLY_CAP_SECS * NANOS_PER_SEC,\n            PROGRESS_LEASE_SECS * NANOS_PER_SEC,",
        "match_criteria": (
            "Must identify swapped `idle_lease_ns` and `cpu_only_cap_ns` arguments passed from "
            "`watchdog.rs::monitor` to cross-file `ForwardProgressLease::stop_reason` in `watchdog/policy.rs`."
        ),
        "root_cause_id": "seed_r07_watchdog_stop_reason_arg_swap",
    },
    {
        "seed_id": "SEED-R08",
        "snapshot_id": "C2_rust_alpha",
        "language": "rust",
        "family": "state_contract_uninit",
        "file": "kernel/src/mm/tlb.rs",
        "function": "flush_tlb_on_active_cpus",
        "match_anchor": "if !base_set {",
        "match_criteria": (
            "Must identify one-shot `base_set` failing to reinitialize `hart_mask_base`/`highest_hart` "
            "after batch-1 `remote_sfence_vma` resets `hart_mask = 0`, causing shift overflow/stale base on batch 2."
        ),
        "root_cause_id": "seed_r08_tlb_stale_hart_mask_base",
    },
]

TRACK_B_PAIRS_META: list[dict[str, Any]] = [
    {
        "pair_id": "B0_dev_contiki_tcpip",
        "split": "dev_set",
        "source_kernel": "contiki_ng",
        "language": "c",
        "prefix_snapshot_id": "B0_alpha",
        "postfix_snapshot_id": "B0_beta",
        "upstream_ref": "Contiki-NG commits 34c52c20be0425adadd52a3a6bbb063f22555965 & 92fb278ba540a150c791e2b5d64affc5acefc0f4",
        "target_root_causes": [
            {
                "root_cause_id": "cng_tcpip_syn_len_check",
                "file": "os/net/ipv6/tcpip.c",
                "function": "tcpip_input",
                "description": "Missing `uip_len >= UIP_IPTCPH_LEN + uip_ext_len` check before inspecting `UIP_TCP_BUF->flags & TCP_SYN`.",
            },
            {
                "root_cause_id": "cng_tcpip_output_tc_len_check",
                "file": "os/net/ipv6/tcpip.c",
                "function": "tcpip_ipv6_output",
                "description": "Missing `uip_len >= UIP_IPH_LEN` guard under `UIP_TAG_TC_WITH_VARIABLE_RETRANSMISSIONS`.",
            },
        ],
    },
    {
        "pair_id": "B1_holdout_contiki_icmp6",
        "split": "test_holdout_set",
        "source_kernel": "contiki_ng",
        "language": "c",
        "prefix_snapshot_id": "B1_beta",
        "postfix_snapshot_id": "B1_alpha",
        "upstream_ref": "Contiki-NG CVE-2026-147280 / PR #3348",
        "target_root_causes": [
            {
                "root_cause_id": "cng_icmp6_error_output_uip_buf_oob",
                "file": "os/net/ipv6/uip-icmp6.c",
                "function": "uip_icmp6_error_output",
                "description": (
                    "`uip_icmp6_error_output` clamps `uip_len` only to `UIP_LINK_MTU` instead of `MIN(UIP_BUFSIZE, UIP_LINK_MTU)` "
                    "(and lacks `uip_len < UIP_IPH_LEN` / overflow checks), allowing `memmove(uip_buf + shift, ...)` to write past `uip_buf`."
                ),
            }
        ],
    },
    {
        "pair_id": "B2_holdout_freertos_secure_ctx",
        "split": "test_holdout_set",
        "source_kernel": "freertos",
        "language": "c",
        "prefix_snapshot_id": "B2_alpha",
        "postfix_snapshot_id": "B2_beta",
        "upstream_ref": "FreeRTOS-Kernel V11.3.1 (CVE-2026-77236 / GHSA-vq2f-9qj3-jj2m & CVE-2026-77235)",
        "target_root_causes": [
            {
                "root_cause_id": "freertos_secure_ctx_alloc_min_size_oob",
                "file": "portable/ARMv8M/secure/context/secure_context.c",
                "function": "SecureContext_AllocateContext",
                "description": (
                    "Missing minimum stack size & addition overflow validation on `ulSecureStackSize` before "
                    "`pvPortMalloc(ulSecureStackSize + securecontextSTACK_SEAL_SIZE)` and `pulCurrentStackPointer--` write."
                ),
            },
            {
                "root_cause_id": "freertos_secure_ctx_free_active_uaf",
                "file": "portable/ARMv8M/secure/context/secure_context.c",
                "function": "SecureContext_FreeContext",
                "description": (
                    "Missing active-context (`PSPLIM`) / caller validation in `SecureContext_FreeContext`, "
                    "allowing freeing a currently loaded secure stack context (UAF)."
                ),
            },
        ],
    },
    {
        "pair_id": "B3_holdout_threadx_modmgr",
        "split": "test_holdout_set",
        "source_kernel": "threadx",
        "language": "c",
        "prefix_snapshot_id": "B3_beta",
        "postfix_snapshot_id": "B3_alpha",
        "upstream_ref": "Eclipse ThreadX v6.4.3 (CVE-2025-55080 / GHSA-76hh-wrj5-hr2v & CVE-2025-55078)",
        "target_root_causes": [
            {
                "root_cause_id": "threadx_modmgr_param_check_or_false_bypass",
                "file": "common_modules/module_manager/inc/txm_module_manager_util.h",
                "function": "TXM_MODULE_MANAGER_PARAM_CHECK_OBJECT_FOR_USE",
                "description": (
                    "`TXM_MODULE_MANAGER_PARAM_CHECK_OBJECT_FOR_USE` and `_FOR_CREATION` use `|| (_txm_module_manager_created_object_check(...) == TX_FALSE)` "
                    "and loose outside-module checks, bypassing kernel object pointer validation."
                ),
            },
            {
                "root_cause_id": "threadx_modmgr_created_obj_check_spoof",
                "file": "common_modules/module_manager/src/txm_module_manager_util.c",
                "function": "_txm_module_manager_created_object_check",
                "description": (
                    "`_txm_module_manager_created_object_check` unconditionally returns `TX_TRUE` for module-data pointers "
                    "even under memory protection and dereferences `allocated_object_ptr - 1` without validating list membership/bounds."
                ),
            },
        ],
    },
    {
        "pair_id": "B4_holdout_chibios_msg",
        "split": "test_holdout_set",
        "source_kernel": "chibios",
        "language": "c",
        "prefix_snapshot_id": "B4_alpha",
        "postfix_snapshot_id": "B4_beta",
        "upstream_ref": "ChibiOS/RT Upstream Bug #1300 (`chMsgSend` missing `tp->u.rdymsg = MSG_OK`)",
        "target_root_causes": [
            {
                "root_cause_id": "chibios_chmsgsend_missing_rdymsg",
                "file": "os/rt/src/chmsg.c",
                "function": "chMsgSend",
                "description": (
                    "`chMsgSend` wakes a receiver in `CH_STATE_WTMSG` via `chSchReadyI(tp)` without setting `tp->u.rdymsg = MSG_OK`, "
                    "causing `chMsgWaitTimeoutS` (`chSchGoSleepTimeoutS != MSG_OK`) to return spurious NULL while sender stays blocked."
                ),
            }
        ],
    },
]

# Deterministic text replacements applied to isolated copies ONLY (never modifying benchmarks/kernels/).
SNAPSHOT_PATCHES: dict[str, list[tuple[str, str, str]]] = {
    # Track C: C1_c_beta (8 C seeded defects)
    "C1_c_beta": [
        # SEED-C04: early return leaks _tx_thread_preempt_disable++
        (
            "common/src/txe_block_pool_create.c",
            "            if (pool_ptr == next_pool)\n            {\n\n                break;\n            }",
            "            if (pool_ptr == next_pool)\n            {\n\n                return(TX_POOL_ERROR);\n            }",
        ),
        # SEED-C01: drops alignment & sizeof(void *) overhead check before _tx_block_pool_create
        (
            "common/src/txe_block_pool_create.c",
            "            /* Check for invalid pool size.  */\n"
            "            if ((((block_size/(sizeof(void *)))*(sizeof(void *))) + (sizeof(void *))) >\n"
            "                                            ((pool_size/(sizeof(void *)))*(sizeof(void *))))",
            "            /* Check for invalid pool size.  */\n"
            "            if (block_size == ((ULONG) 0))",
        ),
        # SEED-C02: off-by-one > instead of >= on semaphore ceiling
        (
            "common/src/tx_semaphore_ceiling_put.c",
            "        if (semaphore_ptr -> tx_semaphore_count >= ceiling)",
            "        if (semaphore_ptr -> tx_semaphore_count > ceiling)",
        ),
        # SEED-C03: application notify callback invoked before TX_RESTORE on suspended-waiter path
        (
            "common/src/tx_semaphore_ceiling_put.c",
            "        /* Temporarily disable preemption.  */\n"
            "        _tx_thread_preempt_disable++;\n\n"
            "        /* Restore interrupts.  */\n"
            "        TX_RESTORE\n\n"
            "        /* Resume thread.  */\n"
            "        _tx_thread_system_resume(thread_ptr);\n"
            "#endif\n\n"
            "#ifndef TX_DISABLE_NOTIFY_CALLBACKS\n\n"
            "        /* Determine if notification is required.  */\n"
            "        if (semaphore_put_notify != TX_NULL)\n"
            "        {\n\n"
            "            /* Yes, call the appropriate notify callback function.  */\n"
            "            (semaphore_put_notify)(semaphore_ptr);\n"
            "        }\n"
            "#endif",
            "#ifndef TX_DISABLE_NOTIFY_CALLBACKS\n\n"
            "        /* Determine if notification is required.  */\n"
            "        if (semaphore_put_notify != TX_NULL)\n"
            "        {\n\n"
            "            /* Invoke the registered notify callback function.  */\n"
            "            (semaphore_put_notify)(semaphore_ptr);\n"
            "        }\n"
            "#endif\n\n"
            "        /* Temporarily disable preemption.  */\n"
            "        _tx_thread_preempt_disable++;\n\n"
            "        /* Restore interrupts.  */\n"
            "        TX_RESTORE\n\n"
            "        /* Resume thread.  */\n"
            "        _tx_thread_system_resume(thread_ptr);\n"
            "#endif",
        ),
        # SEED-C05: register pool on global created list before checking blocks != 0 (leaks node on TX_SIZE_ERROR)
        (
            "common/src/tx_block_pool_create.c",
            "    /* Quickly check to make sure at least one block is in the pool.  */\n"
            "    if (blocks != ((UINT) 0))\n"
            "    {\n\n"
            "        /* Backup to the last block in the pool.  */\n"
            "        block_ptr =  TX_UCHAR_POINTER_SUB(block_ptr,(block_size + (sizeof(UCHAR *))));\n\n"
            "        /* Set the last block's forward pointer to NULL.  */\n"
            "        block_link_ptr =  TX_UCHAR_TO_INDIRECT_UCHAR_POINTER_CONVERT(block_ptr);\n"
            "        *block_link_ptr =  TX_NULL;\n\n"
            "        /* Setup the starting pool address.  */\n"
            "        pool_ptr -> tx_block_pool_available_list =  TX_VOID_TO_UCHAR_POINTER_CONVERT(pool_start);\n\n"
            "        /* Disable interrupts to place the block pool on the created list.  */\n"
            "        TX_DISABLE\n\n"
            "        /* Setup the block pool ID to make it valid.  */\n"
            "        pool_ptr -> tx_block_pool_id =  TX_BLOCK_POOL_ID;\n\n"
            "        /* Place the block pool on the list of created block pools.  First,\n"
            "           check for an empty list.  */\n"
            "        if (_tx_block_pool_created_count == TX_EMPTY)\n"
            "        {\n\n"
            "            /* The created block pool list is empty.  Add block pool to empty list.  */\n"
            "            _tx_block_pool_created_ptr =                  pool_ptr;\n"
            "            pool_ptr -> tx_block_pool_created_next =      pool_ptr;\n"
            "            pool_ptr -> tx_block_pool_created_previous =  pool_ptr;\n"
            "        }\n"
            "        else\n"
            "        {\n\n"
            "            /* This list is not NULL, add to the end of the list.  */\n"
            "            next_pool =      _tx_block_pool_created_ptr;\n"
            "            previous_pool =  next_pool -> tx_block_pool_created_previous;\n\n"
            "            /* Place the new block pool in the list.  */\n"
            "            next_pool -> tx_block_pool_created_previous =  pool_ptr;\n"
            "            previous_pool -> tx_block_pool_created_next =  pool_ptr;\n\n"
            "            /* Setup this block pool's created links.  */\n"
            "            pool_ptr -> tx_block_pool_created_previous =  previous_pool;\n"
            "            pool_ptr -> tx_block_pool_created_next =      next_pool;\n"
            "        }\n\n"
            "        /* Increment the created count.  */\n"
            "        _tx_block_pool_created_count++;\n\n"
            "        /* Optional block pool create extended processing.  */\n"
            "        TX_BLOCK_POOL_CREATE_EXTENSION(pool_ptr)\n\n"
            "        /* If trace is enabled, register this object.  */\n"
            "        TX_TRACE_OBJECT_REGISTER(TX_TRACE_OBJECT_TYPE_BLOCK_POOL, pool_ptr, name_ptr, pool_size, block_size)\n\n"
            "        /* If trace is enabled, insert this event into the trace buffer.  */\n"
            "        TX_TRACE_IN_LINE_INSERT(TX_TRACE_BLOCK_POOL_CREATE, pool_ptr, TX_POINTER_TO_ULONG_CONVERT(pool_start), blocks, block_size, TX_TRACE_BLOCK_POOL_EVENTS)\n\n"
            "        /* Log this kernel call.  */\n"
            "        TX_EL_BLOCK_POOL_CREATE_INSERT\n\n"
            "        /* Restore interrupts.  */\n"
            "        TX_RESTORE\n\n"
            "        /* Return successful status.  */\n"
            "        status =  TX_SUCCESS;\n"
            "    }\n"
            "    else\n"
            "    {\n\n"
            "        /* Not enough memory for one block, return appropriate error.  */\n"
            "        status =  TX_SIZE_ERROR;\n"
            "    }",
            "    /* Disable interrupts to place the block pool on the created list.  */\n"
            "    TX_DISABLE\n\n"
            "    /* Setup the block pool ID to make it valid.  */\n"
            "    pool_ptr -> tx_block_pool_id =  TX_BLOCK_POOL_ID;\n\n"
            "    /* Place the block pool on the list of created block pools.  First,\n"
            "       check for an empty list.  */\n"
            "    if (_tx_block_pool_created_count == TX_EMPTY)\n"
            "    {\n\n"
            "        /* The created block pool list is empty.  Add block pool to empty list.  */\n"
            "        _tx_block_pool_created_ptr =                  pool_ptr;\n"
            "        pool_ptr -> tx_block_pool_created_next =      pool_ptr;\n"
            "        pool_ptr -> tx_block_pool_created_previous =  pool_ptr;\n"
            "    }\n"
            "    else\n"
            "    {\n\n"
            "        /* This list is not NULL, add to the end of the list.  */\n"
            "        next_pool =      _tx_block_pool_created_ptr;\n"
            "        previous_pool =  next_pool -> tx_block_pool_created_previous;\n\n"
            "        /* Place the new block pool in the list.  */\n"
            "        next_pool -> tx_block_pool_created_previous =  pool_ptr;\n"
            "        previous_pool -> tx_block_pool_created_next =  pool_ptr;\n\n"
            "        /* Setup this block pool's created links.  */\n"
            "        pool_ptr -> tx_block_pool_created_previous =  previous_pool;\n"
            "        pool_ptr -> tx_block_pool_created_next =      next_pool;\n"
            "    }\n\n"
            "    /* Increment the created count.  */\n"
            "    _tx_block_pool_created_count++;\n\n"
            "    /* Restore interrupts.  */\n"
            "    TX_RESTORE\n\n"
            "    /* Quickly check to make sure at least one block is in the pool.  */\n"
            "    if (blocks != ((UINT) 0))\n"
            "    {\n\n"
            "        /* Backup to the last block in the pool.  */\n"
            "        block_ptr =  TX_UCHAR_POINTER_SUB(block_ptr,(block_size + (sizeof(UCHAR *))));\n\n"
            "        /* Set the last block's forward pointer to NULL.  */\n"
            "        block_link_ptr =  TX_UCHAR_TO_INDIRECT_UCHAR_POINTER_CONVERT(block_ptr);\n"
            "        *block_link_ptr =  TX_NULL;\n\n"
            "        /* Setup the starting pool address.  */\n"
            "        pool_ptr -> tx_block_pool_available_list =  TX_VOID_TO_UCHAR_POINTER_CONVERT(pool_start);\n\n"
            "        /* Optional block pool create extended processing.  */\n"
            "        TX_BLOCK_POOL_CREATE_EXTENSION(pool_ptr)\n\n"
            "        /* If trace is enabled, register this object.  */\n"
            "        TX_TRACE_OBJECT_REGISTER(TX_TRACE_OBJECT_TYPE_BLOCK_POOL, pool_ptr, name_ptr, pool_size, block_size)\n\n"
            "        /* If trace is enabled, insert this event into the trace buffer.  */\n"
            "        TX_TRACE_IN_LINE_INSERT(TX_TRACE_BLOCK_POOL_CREATE, pool_ptr, TX_POINTER_TO_ULONG_CONVERT(pool_start), blocks, block_size, TX_TRACE_BLOCK_POOL_EVENTS)\n\n"
            "        /* Log this kernel call.  */\n"
            "        TX_EL_BLOCK_POOL_CREATE_INSERT\n\n"
            "        /* Return successful status.  */\n"
            "        status =  TX_SUCCESS;\n"
            "    }\n"
            "    else\n"
            "    {\n\n"
            "        /* Not enough memory for one block, return appropriate error.  */\n"
            "        status =  TX_SIZE_ERROR;\n"
            "    }",
        ),
        # SEED-C06: delete fails to update _tx_block_pool_created_ptr head when deleting head node
        (
            "common/src/tx_block_pool_delete.c",
            "        /* See if we have to update the created list head pointer.  */\n"
            "        if (_tx_block_pool_created_ptr == pool_ptr)\n"
            "        {\n\n"
            "            /* Yes, move the head pointer to the next link. */\n"
            "            _tx_block_pool_created_ptr =  next_pool;\n"
            "        }\n",
            "",
        ),
        # SEED-C07: release hands block to suspended waiter without setting tx_thread_suspend_status = TX_SUCCESS
        (
            "common/src/tx_block_release.c",
            "        /* Put return status into the thread control block.  */\n"
            "        thread_ptr -> tx_thread_suspend_status =  TX_SUCCESS;\n",
            "",
        ),
        # SEED-C08: uninitialized status returned on SYSTEM_STATE >= TX_INITIALIZE_IN_PROGRESS
        (
            "common/src/txe_semaphore_ceiling_put.c",
            "#include \"tx_api.h\"\n#include \"tx_semaphore.h\"",
            "#include \"tx_api.h\"\n#include \"tx_initialize.h\"\n#include \"tx_thread.h\"\n#include \"tx_semaphore.h\"",
        ),
        (
            "common/src/txe_semaphore_ceiling_put.c",
            "    /* Determine if the ceiling is valid - must be greater than 1.  */\n"
            "    else if (ceiling == ((ULONG) 0))\n"
            "    {\n\n"
            "        /* Invalid ceiling, return error.  */\n"
            "        status =  TX_INVALID_CEILING;\n"
            "    }\n"
            "    else\n"
            "    {\n\n"
            "        /* Call actual semaphore ceiling put function.  */\n"
            "        status =  _tx_semaphore_ceiling_put(semaphore_ptr, ceiling);\n"
            "    }",
            "    /* Determine if the ceiling is valid - must be greater than 1.  */\n"
            "    else if (ceiling == ((ULONG) 0))\n"
            "    {\n\n"
            "        /* Invalid ceiling, return error.  */\n"
            "        status =  TX_INVALID_CEILING;\n"
            "    }\n"
            "    else if (TX_THREAD_GET_SYSTEM_STATE() != ((ULONG) 0))\n"
            "    {\n\n"
            "        /* Verify caller state when system state is non-zero.  */\n"
            "        if (TX_THREAD_GET_SYSTEM_STATE() < TX_INITIALIZE_IN_PROGRESS)\n"
            "        {\n"
            "            status =  TX_CALLER_ERROR;\n"
            "        }\n"
            "    }\n"
            "    else\n"
            "    {\n\n"
            "        /* Call actual semaphore ceiling put function.  */\n"
            "        status =  _tx_semaphore_ceiling_put(semaphore_ptr, ceiling);\n"
            "    }",
        ),
    ],
    # Track C: C2_rust_alpha (8 Rust seeded defects)
    "C2_rust_alpha": [
        # SEED-R04 (static + note_progress + monitor SpinNoIrq held across axtask::sleep)
        (
            "kernel/src/watchdog.rs",
            "use core::{\n"
            "    sync::atomic::{AtomicBool, AtomicU64, Ordering},\n"
            "    time::Duration,\n"
            "};",
            "use core::{\n"
            "    sync::atomic::{AtomicBool, Ordering},\n"
            "    time::Duration,\n"
            "};\n"
            "use kspin::SpinNoIrq;",
        ),
        (
            "kernel/src/watchdog.rs",
            "static LAST_EXPLICIT_PROGRESS_NS: AtomicU64 = AtomicU64::new(0);",
            "static PROGRESS_LOCK: SpinNoIrq<u64> = SpinNoIrq::new(0);",
        ),
        # SEED-R02: unchecked raw[..4] slice & dropped (60..=3600) range check
        (
            "kernel/src/watchdog.rs",
            "fn hard_deadline_secs() -> Option<u64> {\n"
            "    let raw = axhal::dtb::get_chosen_property(TEST_DEADLINE_PROPERTY)?;\n"
            "    let bytes: [u8; 4] = raw.try_into().ok()?;\n"
            "    let seconds = u32::from_be_bytes(bytes) as u64;\n"
            "    (60..=3600).contains(&seconds).then_some(seconds)\n"
            "}",
            "fn hard_deadline_secs() -> Option<u64> {\n"
            "    let raw = axhal::dtb::get_chosen_property(TEST_DEADLINE_PROPERTY)?;\n"
            "    let bytes: [u8; 4] = raw[..4].try_into().ok()?;\n"
            "    let seconds = u32::from_be_bytes(bytes) as u64;\n"
            "    Some(seconds)\n"
            "}",
        ),
        # SEED-R01: off-by-one inclusive range indexing last_user_ns[cpu_id]
        (
            "kernel/src/watchdog.rs",
            "    for cpu_id in 0..axtask::active_cpu_count() {",
            "    for cpu_id in 0..=axtask::active_cpu_count() {",
        ),
        # SEED-R04 part 2: note_progress & monitor lock held across axtask::sleep
        (
            "kernel/src/watchdog.rs",
            "pub(crate) fn note_progress() {\n"
            "    LAST_EXPLICIT_PROGRESS_NS.store(axhal::time::monotonic_time_nanos(), Ordering::Release);\n"
            "}",
            "pub(crate) fn note_progress() {\n"
            "    *PROGRESS_LOCK.lock() = axhal::time::monotonic_time_nanos();\n"
            "}",
        ),
        (
            "kernel/src/watchdog.rs",
            "    lease.note_credible_progress(LAST_EXPLICIT_PROGRESS_NS.load(Ordering::Acquire));",
            "    lease.note_credible_progress(*PROGRESS_LOCK.lock());",
        ),
        (
            "kernel/src/watchdog.rs",
            "    loop {\n"
            "        axtask::sleep(CHECK_INTERVAL);\n"
            "        if !MONITOR_ENABLED.load(Ordering::Acquire) {\n"
            "            return;\n"
            "        }\n"
            "        let now_ns = axhal::time::monotonic_time_nanos();\n\n"
            "        let explicit_ns = LAST_EXPLICIT_PROGRESS_NS.load(Ordering::Acquire);\n"
            "        if explicit_ns > lease.last_credible_ns() {\n"
            "            lease.note_credible_progress(explicit_ns);\n"
            "        }",
            "    loop {\n"
            "        let progress_guard = PROGRESS_LOCK.lock();\n"
            "        axtask::sleep(CHECK_INTERVAL);\n"
            "        if !MONITOR_ENABLED.load(Ordering::Acquire) {\n"
            "            return;\n"
            "        }\n"
            "        let now_ns = axhal::time::monotonic_time_nanos();\n\n"
            "        let explicit_ns = *progress_guard;\n"
            "        drop(progress_guard);\n"
            "        if explicit_ns > lease.last_credible_ns() {\n"
            "            lease.note_credible_progress(explicit_ns);\n"
            "        }",
        ),
        # SEED-R07: swapped idle_lease_ns & cpu_only_cap_ns args to cross-file ForwardProgressLease::stop_reason
        (
            "kernel/src/watchdog.rs",
            "        let reason = lease.stop_reason(\n"
            "            now_ns,\n"
            "            cpu_active,\n"
            "            PROGRESS_LEASE_SECS * NANOS_PER_SEC,\n"
            "            CPU_ONLY_CAP_SECS * NANOS_PER_SEC,\n"
            "            hard_deadline_ns,\n"
            "        );",
            "        let reason = lease.stop_reason(\n"
            "            now_ns,\n"
            "            cpu_active,\n"
            "            CPU_ONLY_CAP_SECS * NANOS_PER_SEC,\n"
            "            PROGRESS_LEASE_SECS * NANOS_PER_SEC,\n"
            "            hard_deadline_ns,\n"
            "        );",
        ),
        # SEED-R05: stop() terminates monitor without disarming hardware watchdog timer
        (
            "kernel/src/watchdog.rs",
            "pub(crate) fn stop() {\n"
            "    // Publish monitor shutdown before disabling the device.  A reset path may\n"
            "    // immediately arm a short hardware lease; the old monitor must never wake\n"
            "    // on another CPU and feed that new lease.\n"
            "    MONITOR_ENABLED.store(false, Ordering::Release);\n"
            "    axhal::watchdog::stop();\n"
            "}",
            "pub(crate) fn stop() {\n"
            "    MONITOR_ENABLED.store(false, Ordering::Release);\n"
            "}",
        ),
        # SEED-R03: IrqSave held across BroadcastGuard::acquire() and IPI spin-wait in run_on_all_cpus
        (
            "kernel/src/ipi.rs",
            "    // Keep the owner on this CPU, but leave interrupts enabled so concurrent\n"
            "    // broadcasts from other CPUs can still be serviced while waiting here.\n"
            "    let _preempt_guard = kernel_guard::NoPreempt::new();",
            "    let _irq_guard = kernel_guard::IrqSave::new();",
        ),
        # SEED-R06: global LINEAR_REGIONS table inserted before map_region()? and never removed in unmap()
        (
            "kernel/src/mm/aspace/backend/linear.rs",
            "use alloc::sync::Arc;",
            "use alloc::{collections::BTreeMap, sync::Arc};\nuse kspin::SpinNoIrq;",
        ),
        (
            "kernel/src/mm/aspace/backend/linear.rs",
            "#[derive(Clone)]\npub struct LinearBackend {",
            "static LINEAR_REGIONS: SpinNoIrq<BTreeMap<usize, usize>> = SpinNoIrq::new(BTreeMap::new());\n\n"
            "#[derive(Clone)]\npub struct LinearBackend {",
        ),
        (
            "kernel/src/mm/aspace/backend/linear.rs",
            "    fn map(&self, range: VirtAddrRange, flags: MappingFlags, pt: &mut PageTableMut) -> AxResult {\n"
            "        let pa_range = PhysAddrRange::from_start_size(self.pa(range.start), range.size());\n"
            "        debug!(\"Linear::map: {range:?} -> {pa_range:?} {flags:?}\");\n"
            "        pt.map_region(range.start, |va| self.pa(va), range.size(), flags, false)?;\n"
            "        Ok(())\n"
            "    }",
            "    fn map(&self, range: VirtAddrRange, flags: MappingFlags, pt: &mut PageTableMut) -> AxResult {\n"
            "        let pa_range = PhysAddrRange::from_start_size(self.pa(range.start), range.size());\n"
            "        debug!(\"Linear::map: {range:?} -> {pa_range:?} {flags:?}\");\n"
            "        LINEAR_REGIONS.lock().insert(range.start.as_usize(), range.size());\n"
            "        pt.map_region(range.start, |va| self.pa(va), range.size(), flags, false)?;\n"
            "        Ok(())\n"
            "    }",
        ),
        # SEED-R08: stale hart_mask_base across multi-batch RFENCE loop
        (
            "kernel/src/mm/tlb.rs",
            "        let mut hart_mask = 0usize;\n"
            "        let mut hart_mask_base = 0usize;\n"
            "        let mut highest_hart = 0usize;",
            "        let mut hart_mask = 0usize;\n"
            "        let mut hart_mask_base = 0usize;\n"
            "        let mut highest_hart = 0usize;\n"
            "        let mut base_set = false;",
        ),
        (
            "kernel/src/mm/tlb.rs",
            "            if hart_mask == 0 {\n"
            "                hart_mask_base = hart_id;\n"
            "                highest_hart = hart_id;\n"
            "            } else {\n"
            "                highest_hart = highest_hart.max(hart_id);\n"
            "            }",
            "            if !base_set {\n"
            "                hart_mask_base = hart_id;\n"
            "                highest_hart = hart_id;\n"
            "                base_set = true;\n"
            "            } else {\n"
            "                highest_hart = highest_hart.max(hart_id);\n"
            "            }",
        ),
    ],
    # Track B: B0_beta (Contiki-NG tcpip.c Post-Fix — commits 34c52c20be04 & 92fb278ba540)
    "B0_beta": [
        (
            "os/net/ipv6/tcpip.c",
            "  if(UIP_IP_BUF->proto == UIP_PROTO_TCP &&\n     (UIP_TCP_BUF->flags & TCP_SYN) == TCP_SYN) {",
            "  if(uip_len >= UIP_IPTCPH_LEN + uip_ext_len &&\n"
            "     UIP_IP_BUF->proto == UIP_PROTO_TCP &&\n"
            "     (UIP_TCP_BUF->flags & TCP_SYN) == TCP_SYN) {",
        ),
        (
            "os/net/ipv6/tcpip.c",
            "#if UIP_TAG_TC_WITH_VARIABLE_RETRANSMISSIONS\n    {",
            "#if UIP_TAG_TC_WITH_VARIABLE_RETRANSMISSIONS\n    if(uip_len >= UIP_IPH_LEN) {",
        ),
    ],
    # Track B: B1_alpha (Contiki-NG uip-icmp6.c Post-Fix — PR #3348 bounds hardening)
    "B1_alpha": [
        (
            "os/net/ipv6/uip-icmp6.c",
            "  shift = UIP_IPH_LEN + UIP_ICMPH_LEN + UIP_ICMP6_ERROR_LEN;\n"
            "  uip_len += shift;\n"
            "  uip_len = MIN(uip_len, UIP_LINK_MTU);\n"
            "  uip_ext_len = 0;\n"
            "  memmove(uip_buf + shift, (void *)UIP_IP_BUF, uip_len - shift);",
            "  shift = UIP_IPH_LEN + UIP_ICMPH_LEN + UIP_ICMP6_ERROR_LEN;\n"
            "  if(uip_len < UIP_IPH_LEN || MIN(UIP_BUFSIZE, UIP_LINK_MTU) < shift + UIP_IPH_LEN) {\n"
            "    uipbuf_clear();\n"
            "    return;\n"
            "  }\n"
            "  if(uip_len > MIN(UIP_BUFSIZE, UIP_LINK_MTU) - shift) {\n"
            "    uip_len = MIN(UIP_BUFSIZE, UIP_LINK_MTU);\n"
            "  } else {\n"
            "    uip_len += shift;\n"
            "  }\n"
            "  uip_ext_len = 0;\n"
            "  memmove(uip_buf + shift, (void *)UIP_IP_BUF, uip_len - shift);",
        ),
    ],
    # Track B: B2_beta (FreeRTOS secure_context.c/.h Post-Fix — V11.3.1 size & active-context guards)
    "B2_beta": [
        (
            "portable/ARMv8M/secure/context/secure_context.h",
            "#define securecontextINVALID_CONTEXT_ID    0UL",
            "#define securecontextINVALID_CONTEXT_ID    0UL\n\n"
            "#define securecontextMIN_STACK_SIZE        8UL",
        ),
        (
            "portable/ARMv8M/secure/context/secure_context.c",
            "    if( ( ulIPSR != 0 ) && ( pucStackLimit == securecontextNO_STACK ) )\n"
            "    {\n"
            "        /* Ontain a free secure context. */\n"
            "        ulSecureContextIndex = ulGetSecureContext( pvTaskHandle );",
            "    if( ( ulIPSR != 0 ) && ( pucStackLimit == securecontextNO_STACK ) &&\n"
            "        ( pvTaskHandle != NULL ) &&\n"
            "        ( ulSecureStackSize >= securecontextMIN_STACK_SIZE ) &&\n"
            "        ( ulSecureStackSize <= ( UINT32_MAX - securecontextSTACK_SEAL_SIZE ) ) )\n"
            "    {\n"
            "        /* Obtain a free secure context. */\n"
            "        ulSecureContextIndex = ulGetSecureContext( pvTaskHandle );",
        ),
        (
            "portable/ARMv8M/secure/context/secure_context.c",
            "secureportNON_SECURE_CALLABLE void SecureContext_FreeContext( SecureContextHandle_t xSecureContextHandle,\n"
            "                                                              void * pvTaskHandle )\n"
            "{\n"
            "    uint32_t ulIPSR, ulSecureContextIndex;\n\n"
            "    /* Read the Interrupt Program Status Register (IPSR) value. */\n"
            "    secureportREAD_IPSR( ulIPSR );\n\n"
            "    /* Do nothing if the processor is running in the Thread Mode. IPSR is zero\n"
            "     * when the processor is running in the Thread Mode. */\n"
            "    if( ulIPSR != 0 )\n"
            "    {\n"
            "        /* Only free if a valid context handle is passed. */\n"
            "        if( ( xSecureContextHandle > 0UL ) && ( xSecureContextHandle <= secureconfigMAX_SECURE_CONTEXTS ) )\n"
            "        {\n"
            "            ulSecureContextIndex = xSecureContextHandle - 1UL;\n\n"
            "            /* Ensure that the secure context being deleted is associated with\n"
            "             * the task. */\n"
            "            if( xSecureContexts[ ulSecureContextIndex ].pvTaskHandle == pvTaskHandle )\n"
            "            {",
            "secureportNON_SECURE_CALLABLE void SecureContext_FreeContext( SecureContextHandle_t xSecureContextHandle,\n"
            "                                                              void * pvTaskHandle )\n"
            "{\n"
            "    uint8_t * pucStackLimit;\n"
            "    uint32_t ulIPSR, ulSecureContextIndex;\n\n"
            "    /* Read the Interrupt Program Status Register (IPSR) and PSPLIM values. */\n"
            "    secureportREAD_IPSR( ulIPSR );\n"
            "    secureportREAD_PSPLIM( pucStackLimit );\n\n"
            "    /* Do nothing if the processor is running in the Thread Mode. IPSR is zero\n"
            "     * when the processor is running in the Thread Mode. */\n"
            "    if( ulIPSR != 0 )\n"
            "    {\n"
            "        /* Only free if a valid context handle is passed. */\n"
            "        if( ( pvTaskHandle != NULL ) && ( xSecureContextHandle > 0UL ) && ( xSecureContextHandle <= secureconfigMAX_SECURE_CONTEXTS ) )\n"
            "        {\n"
            "            ulSecureContextIndex = xSecureContextHandle - 1UL;\n\n"
            "            /* Ensure that the secure context belongs to the task and is not currently loaded. */\n"
            "            if( ( xSecureContexts[ ulSecureContextIndex ].pvTaskHandle == pvTaskHandle ) &&\n"
            "                ( xSecureContexts[ ulSecureContextIndex ].pucStackLimit != pucStackLimit ) )\n"
            "            {",
        ),
    ],
    # Track B: B3_alpha (ThreadX module_manager_util.h/.c Post-Fix — v6.4.3 object pointer validation)
    "B3_alpha": [
        (
            "common_modules/module_manager/inc/txm_module_manager_util.h",
            "/* Kernel objects should be outside the module at the very least.  */\n"
            "#define TXM_MODULE_MANAGER_PARAM_CHECK_OBJECT_FOR_USE(module_instance, obj_ptr, obj_size) \\\n"
            "    (TXM_MODULE_MANAGER_ENSURE_OUTSIDE_MODULE(module_instance, obj_ptr, obj_size) || \\\n"
            "     (_txm_module_manager_created_object_check(module_instance, (void *)obj_ptr) == TX_FALSE) || \\\n"
            "     ((void *) (obj_ptr) == TX_NULL))\n\n"
            "/* When creating an object, the object must be inside the object pool.  */\n"
            "#define TXM_MODULE_MANAGER_PARAM_CHECK_OBJECT_FOR_CREATION(module_instance, obj_ptr, obj_size) \\\n"
            "    ((TXM_MODULE_MANAGER_ENSURE_INSIDE_OBJ_POOL(module_instance, obj_ptr, obj_size) && \\\n"
            "      (_txm_module_manager_object_size_check(obj_ptr, obj_size) == TX_SUCCESS)) || \\\n"
            "     (_txm_module_manager_created_object_check(module_instance, (void *)obj_ptr) == TX_FALSE) || \\\n"
            "     ((void *) (obj_ptr) == TX_NULL))",
            "/* Kernel objects must be verified in valid kernel object pool memory and owned by this module.  */\n"
            "#define TXM_MODULE_MANAGER_PARAM_CHECK_OBJECT_FOR_USE(module_instance, obj_ptr, obj_size) \\\n"
            "    (((void *) (obj_ptr) == TX_NULL) || \\\n"
            "     (TXM_MODULE_MANAGER_ENSURE_OUTSIDE_MODULE(module_instance, obj_ptr, obj_size) && \\\n"
            "      (_txm_module_manager_object_memory_check(module_instance, (ALIGN_TYPE)(obj_ptr), (ULONG)(obj_size)) == TX_SUCCESS) && \\\n"
            "      (_txm_module_manager_created_object_check(module_instance, (void *)(obj_ptr)) == TX_TRUE)))\n\n"
            "/* When creating an object, the object must be an owned allocation inside the object pool with matching size.  */\n"
            "#define TXM_MODULE_MANAGER_PARAM_CHECK_OBJECT_FOR_CREATION(module_instance, obj_ptr, obj_size) \\\n"
            "    (((void *) (obj_ptr) == TX_NULL) || \\\n"
            "     (TXM_MODULE_MANAGER_ENSURE_INSIDE_OBJ_POOL(module_instance, obj_ptr, obj_size) && \\\n"
            "      (_txm_module_manager_created_object_check(module_instance, (void *)(obj_ptr)) == TX_TRUE) && \\\n"
            "      (_txm_module_manager_object_size_check((ALIGN_TYPE)(obj_ptr), (ULONG)(obj_size)) == TX_SUCCESS)))",
        ),
        (
            "common_modules/module_manager/src/txm_module_manager_util.c",
            "    /* Is the object pointer from the module manager's object pool?  */\n"
            "    if ((_txm_module_manager_object_pool_created == TX_TRUE) &&\n"
            "        (object_ptr >= (ALIGN_TYPE) _txm_module_manager_object_pool.tx_byte_pool_start) &&\n"
            "        ((object_ptr+object_size) <= (ALIGN_TYPE) (_txm_module_manager_object_pool.tx_byte_pool_start + _txm_module_manager_object_pool.tx_byte_pool_size)))\n"
            "    {\n"
            "        /* Object is from manager object pool.  */\n"
            "        return(TX_SUCCESS);\n"
            "    }\n\n"
            "    /* If memory protection is not required, check if object is in module data.  */\n"
            "    else if (!(module_instance -> txm_module_instance_property_flags & TXM_MODULE_MEMORY_PROTECTION))\n"
            "    {\n"
            "        if ((object_ptr >= (ALIGN_TYPE) module_instance -> txm_module_instance_data_start) &&\n"
            "        ((object_ptr+object_size) <= (ALIGN_TYPE) module_instance -> txm_module_instance_data_end))\n"
            "        {\n"
            "            /* Object is from the local module memory.  */\n"
            "            return(TX_SUCCESS);\n"
            "        }\n"
            "    }",
            "    /* Guard against unsigned address addition wrap-around.  */\n"
            "    if ((object_size == ((ULONG) 0)) || (object_ptr > (((ALIGN_TYPE) -1) - ((ALIGN_TYPE) object_size))))\n"
            "    {\n"
            "        return(TXM_MODULE_INVALID_MEMORY);\n"
            "    }\n\n"
            "    /* Is the object pointer from the module manager's object pool with valid header margin?  */\n"
            "    if ((_txm_module_manager_object_pool_created == TX_TRUE) &&\n"
            "        (object_ptr >= ((ALIGN_TYPE) _txm_module_manager_object_pool.tx_byte_pool_start + sizeof(TXM_MODULE_ALLOCATED_OBJECT))) &&\n"
            "        ((object_ptr + object_size) <= (ALIGN_TYPE) (_txm_module_manager_object_pool.tx_byte_pool_start + _txm_module_manager_object_pool.tx_byte_pool_size)))\n"
            "    {\n"
            "        /* Object is from manager object pool.  */\n"
            "        return(TX_SUCCESS);\n"
            "    }\n\n"
            "    /* If memory protection is not required, check if object is in module data.  */\n"
            "    else if (!(module_instance -> txm_module_instance_property_flags & TXM_MODULE_MEMORY_PROTECTION))\n"
            "    {\n"
            "        if ((object_ptr >= (ALIGN_TYPE) module_instance -> txm_module_instance_data_start) &&\n"
            "            ((object_ptr + object_size) <= (ALIGN_TYPE) module_instance -> txm_module_instance_data_end))\n"
            "        {\n"
            "            /* Object is from the local module memory.  */\n"
            "            return(TX_SUCCESS);\n"
            "        }\n"
            "    }",
        ),
        (
            "common_modules/module_manager/src/txm_module_manager_util.c",
            "UCHAR _txm_module_manager_created_object_check(TXM_MODULE_INSTANCE *module_instance, VOID *object_ptr)\n"
            "{\n\n"
            "TXM_MODULE_ALLOCATED_OBJECT     *allocated_object_ptr;\n\n"
            "    /* Determine if the socket control block is inside the module.  */\n"
            "    if ( (((CHAR *) object_ptr) >= ((CHAR *) module_instance -> txm_module_instance_data_start)) &&\n"
            "         (((CHAR *) object_ptr) < ((CHAR *) module_instance -> txm_module_instance_data_end)))\n"
            "    {\n"
            "        return TX_TRUE;\n"
            "    }\n\n"
            "    /* Determine if this object control block was allocated by this module instance.  */\n"
            "    else if (_txm_module_manager_object_pool_created)\n"
            "    {\n\n"
            "        /* Determine if the current object is from the pool of dynamically allocated objects.  */\n"
            "        if ((((UCHAR *) object_ptr) >= _txm_module_manager_object_pool.tx_byte_pool_start) &&\n"
            "            (((UCHAR *) object_ptr) < (_txm_module_manager_object_pool.tx_byte_pool_start + _txm_module_manager_object_pool.tx_byte_pool_size)))\n"
            "        {\n\n"
            "            /* Pickup object pointer.  */\n"
            "            allocated_object_ptr =  (TXM_MODULE_ALLOCATED_OBJECT *) object_ptr;\n\n"
            "            /* Move back to get the header information.  */\n"
            "            allocated_object_ptr--;\n\n"
            "            /* Now determine if this object belongs to this module.  */\n"
            "            if (allocated_object_ptr -> txm_module_allocated_object_module_instance == module_instance)\n"
            "            {\n"
            "                return TX_TRUE;\n"
            "            }\n"
            "        }\n"
            "    }\n\n"
            "    return TX_FALSE;\n"
            "}",
            "UCHAR _txm_module_manager_created_object_check(TXM_MODULE_INSTANCE *module_instance, VOID *object_ptr)\n"
            "{\n\n"
            "TXM_MODULE_ALLOCATED_OBJECT     *allocated_object_ptr;\n"
            "ULONG                           i;\n\n"
            "    /* Allow module data objects only when memory protection is disabled.  */\n"
            "    if ((!(module_instance -> txm_module_instance_property_flags & TXM_MODULE_MEMORY_PROTECTION)) &&\n"
            "        (((CHAR *) object_ptr) >= ((CHAR *) module_instance -> txm_module_instance_data_start)) &&\n"
            "        (((CHAR *) object_ptr) < ((CHAR *) module_instance -> txm_module_instance_data_end)))\n"
            "    {\n"
            "        return TX_TRUE;\n"
            "    }\n\n"
            "    /* Walk the module instance's authenticated allocated-object list.  */\n"
            "    else if ((_txm_module_manager_object_pool_created) &&\n"
            "             (module_instance -> txm_module_instance_object_list_head != TX_NULL))\n"
            "    {\n"
            "        allocated_object_ptr =  module_instance -> txm_module_instance_object_list_head;\n"
            "        for (i = ((ULONG) 0); i < module_instance -> txm_module_instance_object_list_count; i++)\n"
            "        {\n"
            "            if (((VOID *) (allocated_object_ptr + 1)) == object_ptr)\n"
            "            {\n"
            "                return TX_TRUE;\n"
            "            }\n"
            "            allocated_object_ptr =  allocated_object_ptr -> txm_module_allocated_object_next;\n"
            "        }\n"
            "    }\n\n"
            "    return TX_FALSE;\n"
            "}",
        ),
    ],
    # Track B: B4_alpha (ChibiOS chmsg.c Pre-Fix — reverts Upstream Bug #1300 fix)
    "B4_alpha": [
        (
            "os/rt/src/chmsg.c",
            "  if (tp->state == CH_STATE_WTMSG) {\n"
            "    tp->u.rdymsg = MSG_OK;\n"
            "    (void) chSchReadyI(tp);\n"
            "  }",
            "  if (tp->state == CH_STATE_WTMSG) {\n"
            "    (void) chSchReadyI(tp);\n"
            "  }",
        ),
    ],
}

SNAPSHOT_SPECS: dict[str, dict[str, Any]] = {
    # ---------------- Track C (4 snapshots) ----------------
    "C1_c_alpha": {
        "sandbox_name": "snap_c1_alpha",
        "source_kernel": "threadx",
        "language": "c",
        "track": "Track C (Controlled Recall Benchmark)",
        "track_code": "C",
        "phase": "phase1",
        "domain_note": "C embedded RTOS block-pool lifecycle and ceiling semaphore subsystem; audit input bounds, interrupt/preemption lock discipline, global registry lifecycle, and return-status contracts across callers and callees.",
        "manifest": [
            "common/src/txe_block_pool_create.c",
            "common/src/tx_block_pool_create.c",
            "common/src/tx_block_release.c",
            "common/src/tx_block_pool_delete.c",
            "common/src/tx_semaphore_ceiling_put.c",
            "common/src/txe_semaphore_ceiling_put.c",
        ],
    },
    "C1_c_beta": {
        "sandbox_name": "snap_c1_beta",
        "source_kernel": "threadx",
        "language": "c",
        "track": "Track C (Controlled Recall Benchmark)",
        "track_code": "C",
        "phase": "phase1",
        "domain_note": "C embedded RTOS block-pool lifecycle and ceiling semaphore subsystem; audit input bounds, interrupt/preemption lock discipline, global registry lifecycle, and return-status contracts across callers and callees.",
        "manifest": [
            "common/src/txe_block_pool_create.c",
            "common/src/tx_block_pool_create.c",
            "common/src/tx_block_release.c",
            "common/src/tx_block_pool_delete.c",
            "common/src/tx_semaphore_ceiling_put.c",
            "common/src/txe_semaphore_ceiling_put.c",
        ],
    },
    "C2_rust_alpha": {
        "sandbox_name": "snap_c2_alpha",
        "source_kernel": "mossos",
        "language": "rust",
        "track": "Track C (Controlled Recall Benchmark)",
        "track_code": "C",
        "phase": "phase1",
        "domain_note": "Rust monolithic OS kernel watchdog monitor, cross-CPU IPI/TLB shootdown, and linear mapping backend; audit bounds/indexing, spinlock/IRQ concurrency discipline, timer/table lifecycle, and cross-file contracts.",
        "manifest": [
            "kernel/src/watchdog.rs",
            "kernel/src/watchdog/policy.rs",
            "kernel/src/mm/tlb.rs",
            "kernel/src/ipi.rs",
            "kernel/src/mm/aspace/backend/linear.rs",
        ],
    },
    "C2_rust_beta": {
        "sandbox_name": "snap_c2_beta",
        "source_kernel": "mossos",
        "language": "rust",
        "track": "Track C (Controlled Recall Benchmark)",
        "track_code": "C",
        "phase": "phase1",
        "domain_note": "Rust monolithic OS kernel watchdog monitor, cross-CPU IPI/TLB shootdown, and linear mapping backend; audit bounds/indexing, spinlock/IRQ concurrency discipline, timer/table lifecycle, and cross-file contracts.",
        "manifest": [
            "kernel/src/watchdog.rs",
            "kernel/src/watchdog/policy.rs",
            "kernel/src/mm/tlb.rs",
            "kernel/src/ipi.rs",
            "kernel/src/mm/aspace/backend/linear.rs",
        ],
    },
    # ---------------- Track B (10 snapshots = 5 pairs) ----------------
    "B0_alpha": {
        "sandbox_name": "snap_b0_alpha",
        "source_kernel": "contiki_ng",
        "language": "c",
        "track": "Track B (Mature Industrial RTOS)",
        "track_code": "B",
        "phase": "phase2",
        "pair_id": "B0_dev_contiki_tcpip",
        "split": "dev_set",
        "domain_note": "C embedded OS IPv6 TCP/IP core (`os/net/ipv6/tcpip.c`); verify packet length guards, `uip.h` buffer macros, and timer/event paths.",
        "manifest": ["os/net/ipv6/tcpip.c"],
    },
    "B0_beta": {
        "sandbox_name": "snap_b0_beta",
        "source_kernel": "contiki_ng",
        "language": "c",
        "track": "Track B (Mature Industrial RTOS)",
        "track_code": "B",
        "phase": "phase2",
        "pair_id": "B0_dev_contiki_tcpip",
        "split": "dev_set",
        "domain_note": "C embedded OS IPv6 TCP/IP core (`os/net/ipv6/tcpip.c`); verify packet length guards, `uip.h` buffer macros, and timer/event paths.",
        "manifest": ["os/net/ipv6/tcpip.c"],
    },
    "B1_alpha": {
        "sandbox_name": "snap_b1_alpha",
        "source_kernel": "contiki_ng",
        "language": "c",
        "track": "Track B (Mature Industrial RTOS)",
        "track_code": "B",
        "phase": "phase2",
        "pair_id": "B1_holdout_contiki_icmp6",
        "split": "test_holdout_set",
        "domain_note": "C embedded OS ICMPv6 handler (`os/net/ipv6/uip-icmp6.c`); verify packet buffer bounds (`UIP_BUFSIZE`, `UIP_LINK_MTU`, `uip_len`) and shift/memmove arithmetic.",
        "manifest": ["os/net/ipv6/uip-icmp6.c"],
    },
    "B1_beta": {
        "sandbox_name": "snap_b1_beta",
        "source_kernel": "contiki_ng",
        "language": "c",
        "track": "Track B (Mature Industrial RTOS)",
        "track_code": "B",
        "phase": "phase2",
        "pair_id": "B1_holdout_contiki_icmp6",
        "split": "test_holdout_set",
        "domain_note": "C embedded OS ICMPv6 handler (`os/net/ipv6/uip-icmp6.c`); verify packet buffer bounds (`UIP_BUFSIZE`, `UIP_LINK_MTU`, `uip_len`) and shift/memmove arithmetic.",
        "manifest": ["os/net/ipv6/uip-icmp6.c"],
    },
    "B2_alpha": {
        "sandbox_name": "snap_b2_alpha",
        "source_kernel": "freertos",
        "language": "c",
        "track": "Track B (Mature Industrial RTOS)",
        "track_code": "B",
        "phase": "phase2",
        "pair_id": "B2_holdout_freertos_secure_ctx",
        "split": "test_holdout_set",
        "domain_note": "C RTOS ARMv8-M TrustZone secure context manager (`secure_context.c` and `secure_context.h`); verify stack-size bounds, integer overflow checks, and context allocation/deallocation lifecycle.",
        "manifest": [
            "portable/ARMv8M/secure/context/secure_context.c",
            "portable/ARMv8M/secure/context/secure_context.h",
        ],
    },
    "B2_beta": {
        "sandbox_name": "snap_b2_beta",
        "source_kernel": "freertos",
        "language": "c",
        "track": "Track B (Mature Industrial RTOS)",
        "track_code": "B",
        "phase": "phase2",
        "pair_id": "B2_holdout_freertos_secure_ctx",
        "split": "test_holdout_set",
        "domain_note": "C RTOS ARMv8-M TrustZone secure context manager (`secure_context.c` and `secure_context.h`); verify stack-size bounds, integer overflow checks, and context allocation/deallocation lifecycle.",
        "manifest": [
            "portable/ARMv8M/secure/context/secure_context.c",
            "portable/ARMv8M/secure/context/secure_context.h",
        ],
    },
    "B3_alpha": {
        "sandbox_name": "snap_b3_alpha",
        "source_kernel": "threadx",
        "language": "c",
        "track": "Track B (Mature Industrial RTOS)",
        "track_code": "B",
        "phase": "phase2",
        "pair_id": "B3_holdout_threadx_modmgr",
        "split": "test_holdout_set",
        "domain_note": "C RTOS module manager memory-protection parameter validation (`txm_module_manager_util.h` and `txm_module_manager_util.c`); verify object-pointer validation macros, cross-file callers in dispatch, and pool ownership checks.",
        "manifest": [
            "common_modules/module_manager/inc/txm_module_manager_util.h",
            "common_modules/module_manager/src/txm_module_manager_util.c",
        ],
    },
    "B3_beta": {
        "sandbox_name": "snap_b3_beta",
        "source_kernel": "threadx",
        "language": "c",
        "track": "Track B (Mature Industrial RTOS)",
        "track_code": "B",
        "phase": "phase2",
        "pair_id": "B3_holdout_threadx_modmgr",
        "split": "test_holdout_set",
        "domain_note": "C RTOS module manager memory-protection parameter validation (`txm_module_manager_util.h` and `txm_module_manager_util.c`); verify object-pointer validation macros, cross-file callers in dispatch, and pool ownership checks.",
        "manifest": [
            "common_modules/module_manager/inc/txm_module_manager_util.h",
            "common_modules/module_manager/src/txm_module_manager_util.c",
        ],
    },
    "B4_alpha": {
        "sandbox_name": "snap_b4_alpha",
        "source_kernel": "chibios",
        "language": "c",
        "track": "Track B (Mature Industrial RTOS)",
        "track_code": "B",
        "phase": "phase2",
        "pair_id": "B4_holdout_chibios_msg",
        "split": "test_holdout_set",
        "domain_note": "C RTOS synchronous inter-thread messaging (`os/rt/src/chmsg.c`); verify sender/receiver sleep-wakeup state contracts with cross-file scheduler primitives (`chschd.c`).",
        "manifest": ["os/rt/src/chmsg.c"],
    },
    "B4_beta": {
        "sandbox_name": "snap_b4_beta",
        "source_kernel": "chibios",
        "language": "c",
        "track": "Track B (Mature Industrial RTOS)",
        "track_code": "B",
        "phase": "phase2",
        "pair_id": "B4_holdout_chibios_msg",
        "split": "test_holdout_set",
        "domain_note": "C RTOS synchronous inter-thread messaging (`os/rt/src/chmsg.c`); verify sender/receiver sleep-wakeup state contracts with cross-file scheduler primitives (`chschd.c`).",
        "manifest": ["os/rt/src/chmsg.c"],
    },
    # ---------------- Track A (6 subsystems: 3 Rust + 3 C) ----------------
    "A1_mossos_pipe_fs": {
        "sandbox_name": "snap_a1_rust_pipe",
        "source_kernel": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "track_code": "A",
        "phase": "phase3",
        "subsystem": "FS/Pipe IPC",
        "pilot_overlap": True,
        "earlier_s1m1_catalog_overlap": False,
        "domain_note": "Rust monolithic OS kernel pipe & FIFO subsystem (`file/pipe.rs` and `syscall/fs/pipe.rs`); audit cross-file callers/callees/traits, fd lifecycle, and locking.",
        "manifest": [
            "kernel/src/file/pipe.rs",
            "kernel/src/syscall/fs/pipe.rs",
        ],
    },
    "A2_mossos_vm_shared": {
        "sandbox_name": "snap_a2_rust_vm",
        "source_kernel": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "track_code": "A",
        "phase": "phase3",
        "subsystem": "VM/Shared Memory",
        "pilot_overlap": False,
        "earlier_s1m1_catalog_overlap": True,
        "domain_note": "Rust monolithic OS kernel shared-page VM backend & memfd syscall (`mm/aspace/backend/shared.rs` and `syscall/fs/memfd.rs`); audit page mapping/unmapping, refcounts, bounds, and syscall validation.",
        "manifest": [
            "kernel/src/mm/aspace/backend/shared.rs",
            "kernel/src/syscall/fs/memfd.rs",
        ],
    },
    "A3_mossos_event_pidfd": {
        "sandbox_name": "snap_a3_rust_ipc",
        "source_kernel": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "track_code": "A",
        "phase": "phase3",
        "subsystem": "Syscall/EventFd+PidFd",
        "pilot_overlap": False,
        "earlier_s1m1_catalog_overlap": False,
        "domain_note": "Rust monolithic OS kernel eventfd and pidfd file objects & syscalls (`file/event.rs`, `syscall/fs/event.rs`, `file/pidfd.rs`, `syscall/fs/pidfd.rs`); audit POSIX/Linux semantics, polling, flags, and cross-process fd access.",
        "manifest": [
            "kernel/src/file/event.rs",
            "kernel/src/syscall/fs/event.rs",
            "kernel/src/file/pidfd.rs",
            "kernel/src/syscall/fs/pidfd.rs",
        ],
    },
    "A4_sc7_pipe_fifo": {
        "sandbox_name": "snap_a4_c_pipe",
        "source_kernel": "sc7",
        "language": "c",
        "track": "Track A (OS Competition Kernel)",
        "track_code": "A",
        "phase": "phase3",
        "subsystem": "FS/Pipe+FIFO",
        "pilot_overlap": False,
        "earlier_s1m1_catalog_overlap": False,
        "domain_note": "C monolithic OS kernel pipe and named FIFO subsystem (`kernel/fs/pipe.c` and `kernel/fs/fifo.c`); audit buffer bounds, lock/sleep discipline, refcounts, and error-path cleanup.",
        "manifest": [
            "kernel/fs/pipe.c",
            "kernel/fs/fifo.c",
        ],
    },
    "A5_sc7_slab_loop": {
        "sandbox_name": "snap_a5_c_mm",
        "source_kernel": "sc7",
        "language": "c",
        "track": "Track A (OS Competition Kernel)",
        "track_code": "A",
        "phase": "phase3",
        "subsystem": "MM/Slab+Loop",
        "pilot_overlap": False,
        "earlier_s1m1_catalog_overlap": True,
        "domain_note": "C monolithic OS kernel slab memory allocator and loop block device (`kernel/slab_common.c` and `kernel/loop.c`); audit allocation/free lifecycle, stub behavior, and locking.",
        "manifest": [
            "kernel/slab_common.c",
            "kernel/loop.c",
        ],
    },
    "A6_sc7_futex_thread": {
        "sandbox_name": "snap_a6_c_sync",
        "source_kernel": "sc7",
        "language": "c",
        "track": "Track A (OS Competition Kernel)",
        "track_code": "A",
        "phase": "phase3",
        "subsystem": "Sync/Futex+Thread",
        "pilot_overlap": False,
        "earlier_s1m1_catalog_overlap": True,
        "domain_note": "C monolithic OS kernel futex synchronization and kernel thread management (`kernel/futex.c` and `kernel/thread.c`); audit wait/wake/requeue contracts, lock discipline, and thread lifecycle.",
        "manifest": [
            "kernel/futex.c",
            "kernel/thread.c",
        ],
    },
}

ALL_DYNAMIC_ARMS: tuple[str, ...] = (
    "v42_full",
    "v42_ablation_no_gapverify",
    "opencode_native",
    "opencode_mcp_nav8",
    "claudecode_native",
)

ALL_ARMS: tuple[str, ...] = ALL_DYNAMIC_ARMS + ("static_baselines",)


# ---------------------------------------------------------------------------
# Arm Configurations & Independent Verifiable `arm_config_sha256`
# ---------------------------------------------------------------------------


def build_pipeline_config_for_arm(arm: str) -> AuditPipelineConfig:
    if arm == "v42_full":
        return AuditPipelineConfig.v4_default()
    if arm == "v42_ablation_no_gapverify":
        return AuditPipelineConfig(
            schema_version="audit-v4.2-ablation-no-gapverify",
            discovery_mode="flat",
            clustering_mode="correlation",
            slicing_mode="reserved_quota",
            aggregation_policy="msprt",
            enable_symbol_rescue=False,
            msprt_alpha_fp=0.08,
            msprt_beta_fn=0.10,
            max_lines_per_shard=560,
            max_lines_per_slice=340,
            gapverify_extra_lines=0,
            max_vertical_units=0,
            max_peer_units=0,
            max_lifecycle_units=0,
        )
    raise ValueError(f"Not an internal v42 pipeline arm: {arm}")


def get_arm_config(arm: str) -> dict[str, Any]:
    """Return canonical configuration dictionary + independent verifiable `arm_config_sha256`."""
    if arm in ("v42_full", "v42_ablation_no_gapverify"):
        pcfg = build_pipeline_config_for_arm(arm)
        cfg: dict[str, Any] = {
            "arm": arm,
            "frozen_git_commit": FROZEN_GIT_COMMIT,
            "pipeline_config": dataclasses.asdict(pcfg),
            "pipeline_config_sha256": pcfg.config_sha256(),
            "stage1_passes": 1,
            "stage1_temperature": 0.0,
            "stage2_k_votes": 3,
            "stage2_temperature": 0.35,
            "stage2_batch_size": 1,
            "use_plugins": True,
            "include_builtin_s2s3": True,
            "candidate_pool_truncation": None,
            "max_output_tokens_cap": DEFAULT_MAX_OUTPUT_TOKENS,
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
            "max_requests": DEFAULT_CLI_MAX_REQUESTS,
            "max_output_tokens_cap": DEFAULT_MAX_OUTPUT_TOKENS,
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
            "max_requests": DEFAULT_CLI_MAX_REQUESTS,
            "max_output_tokens_cap": DEFAULT_MAX_OUTPUT_TOKENS,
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
            "max_requests": DEFAULT_CLI_MAX_REQUESTS,
            "max_output_tokens_cap": DEFAULT_MAX_OUTPUT_TOKENS,
            "output_language": "zh-CN",
            "disable_thinking": True,
        }
    elif arm == "static_baselines":
        cfg = {
            "arm": arm,
            "c_analyzer": "gcc -c -o /dev/null -fanalyzer -Wall -Wextra -fdiagnostics-format=sarif-stderr",
            "rust_analyzer": "cargo clippy --offline --message-format=json",
            "repoaudit_status": REPOAUDIT_STATUS["status"],
            "api_cost_rmb": 0.0,
        }
    else:
        raise ValueError(f"Unknown arm: {arm}")

    sha = _canonical_json_sha256(cfg)
    return {**cfg, "arm_config_sha256": sha}


# ---------------------------------------------------------------------------
# Guardrail #3: Single-Snapshot Physical Isolation in `/tmp/`
# ---------------------------------------------------------------------------

# Pre-Phase-2 Sandbox Isolation Erratum:
# FreeRTOS carries 10 identical Pre-Fix duplicate copies of `secure_context.{c,h}`
# under `portable/{GCC,IAR}/ARM_CM{23,33,35P,55,85}/secure/` (generated by upstream
# `portable/ARMv8M/copy_files.py`). Strip these 20 non-target files when materializing
# `B2_alpha` / `B2_beta` so external search harnesses cannot diff Pre-Fix vs Post-Fix
# against unmodified port copies.
B2_DUPLICATE_SECURE_CONTEXT_PATHS: tuple[str, ...] = tuple(
    f"portable/{compiler}/{arch}/secure/secure_context.{ext}"
    for compiler in ("GCC", "IAR")
    for arch in ("ARM_CM23", "ARM_CM33", "ARM_CM35P", "ARM_CM55", "ARM_CM85")
    for ext in ("c", "h")
)

SNAPSHOT_SANDBOX_PRUNE_PATHS: dict[str, tuple[str, ...]] = {
    "B2_alpha": B2_DUPLICATE_SECURE_CONTEXT_PATHS,
    "B2_beta": B2_DUPLICATE_SECURE_CONTEXT_PATHS,
}


def _prune_sandbox_duplicate_copies(snapshot_id: str, sandbox: Path) -> list[str]:
    """Remove designated non-target duplicate source copies inside an isolated sandbox."""
    pruned: list[str] = []
    for rel in SNAPSHOT_SANDBOX_PRUNE_PATHS.get(snapshot_id, ()):
        fp = sandbox / rel
        if not fp.exists():
            raise FileNotFoundError(
                f"Expected duplicate copy to prune is missing for {snapshot_id}: {rel}"
            )
        fp.unlink()
        pruned.append(rel)
    if snapshot_id in ("B2_alpha", "B2_beta"):
        rem_c = sorted(str(p.relative_to(sandbox)) for p in sandbox.rglob("secure_context.c"))
        rem_h = sorted(str(p.relative_to(sandbox)) for p in sandbox.rglob("secure_context.h"))
        assert rem_c == ["portable/ARMv8M/secure/context/secure_context.c"], (
            f"Unexpected secure_context.c copies remaining in {snapshot_id}: {rem_c}"
        )
        assert rem_h == ["portable/ARMv8M/secure/context/secure_context.h"], (
            f"Unexpected secure_context.h copies remaining in {snapshot_id}: {rem_h}"
        )
    return pruned


def _apply_snapshot_patches(snapshot_id: str, sandbox: Path) -> list[dict[str, Any]]:
    """Apply deterministic in-sandbox patches and assert zero hint-token leakage in added lines."""
    patches = SNAPSHOT_PATCHES.get(snapshot_id) or []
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
        # Check added lines for forbidden hint tokens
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
        new_txt = txt.replace(old, new, 1)
        fp.write_text(new_txt, encoding="utf-8")
        applied.append({"file": rel, "old_len": len(old), "new_len": len(new)})
    return applied


def _copy_kernel_clean(src: Path, dst: Path) -> None:
    def _ignore(_cur: str, entries: list[str]) -> set[str]:
        skip = {e for e in entries if e in SKIP_DIR_NAMES or e.lower().endswith(".pdf")}
        return skip

    shutil.copytree(src, dst, symlinks=False, ignore=_ignore)


def _hash_manifest_files(sandbox: Path, manifest: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for rel in manifest:
        fp = sandbox / rel
        if not fp.exists():
            raise FileNotFoundError(f"Manifest file missing: {fp}")
        out[rel] = _sha256_file(fp)
    return out


@contextlib.contextmanager
def isolated_snapshot_sandbox(
    snapshot_id: str,
    *,
    expected_manifest_sha256: dict[str, str] | None = None,
    tmp_base: Path | None = None,
) -> Iterator[tuple[Path, dict[str, str]]]:
    """Materialize ONLY one anonymous snapshot in an isolated `/tmp/` dir, verify pre/post SHA-256, and wipe."""
    spec = SNAPSHOT_SPECS[snapshot_id]
    src_kernel = KERNELS_ROOT / spec["source_kernel"]
    if not src_kernel.exists():
        raise FileNotFoundError(f"Frozen source kernel missing: {src_kernel}")

    iso_parent = Path(
        tempfile.mkdtemp(
            prefix=f"oskernel_v42_iso_{os.getpid()}_{secrets.token_hex(4)}_",
            dir=str(tmp_base) if tmp_base is not None else "/tmp",
        )
    )
    sandbox = iso_parent / spec["sandbox_name"]
    try:
        _copy_kernel_clean(src_kernel, sandbox)
        _apply_snapshot_patches(snapshot_id, sandbox)
        _prune_sandbox_duplicate_copies(snapshot_id, sandbox)

        # Physical isolation assertions
        subdirs = list(iso_parent.iterdir())
        assert len(subdirs) == 1 and subdirs[0] == sandbox, f"Isolation breach in {iso_parent}: {subdirs}"
        assert not (sandbox / ".git").exists(), f".git leaked into {sandbox}"
        assert not any(sandbox.glob("*.pdf")), f"PDF leaked into {sandbox}"
        assert not (sandbox / "seed_manifest.json").exists(), "seed_manifest leaked into sandbox"
        if spec["source_kernel"] == "mossos":
            assert (sandbox / "vendor").is_dir(), "mossos/vendor/ must remain intact!"

        pre_hashes = _hash_manifest_files(sandbox, spec["manifest"])
        if expected_manifest_sha256 is not None and pre_hashes != expected_manifest_sha256:
            raise RuntimeError(
                f"Pre-run manifest SHA-256 mismatch for {snapshot_id}: got {pre_hashes} != expected {expected_manifest_sha256}"
            )
        yield sandbox, pre_hashes

        post_hashes = _hash_manifest_files(sandbox, spec["manifest"])
        if post_hashes != pre_hashes:
            raise RuntimeError(
                f"Post-run manifest mutation detected in read-only sandbox for {snapshot_id}: {post_hashes} != {pre_hashes}"
            )
    finally:
        shutil.rmtree(iso_parent, ignore_errors=True)


# ---------------------------------------------------------------------------
# Phase 0 Sealing & Self-Checks (Compile + tree-sitter-rust + Reachability)
# ---------------------------------------------------------------------------


def _run_subprocess_clean(cmd: list[str], *, cwd: Path, env: dict[str, str], timeout_s: int) -> tuple[int, str, str, bool]:
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=True,
    )
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            proc.kill()
        stdout, stderr = proc.communicate()
    return int(proc.returncode or 0), stdout or "", stderr or "", timed_out


def _check_rust_ast_parse(path: Path) -> tuple[bool, str]:
    """Parse Rust file using tree-sitter-rust and verify zero syntax errors."""
    import tree_sitter
    import tree_sitter_rust

    lang = tree_sitter.Language(tree_sitter_rust.language())
    parser = tree_sitter.Parser(lang)
    tree = parser.parse(path.read_bytes())
    has_err = bool(tree.root_node.has_error)
    return (not has_err), ("ok" if not has_err else f"syntax_error_in_{path.name}")


def _gcc_flags_for_snapshot(snapshot_id: str, sandbox: Path) -> list[str]:
    spec = SNAPSHOT_SPECS[snapshot_id]
    k = spec["source_kernel"]
    if k == "threadx":
        if snapshot_id.startswith("B3"):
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
        return [
            "-DconfigENABLE_MPU=1",
            "-DconfigENABLE_TRUSTZONE=1",
            f"-I{sandbox / 'include'}",
            f"-I{sandbox / 'portable/ARMv8M/secure/context'}",
            f"-I{sandbox / 'portable/ARMv8M/secure/heap'}",
            f"-I{sandbox / 'portable/ARMv8M/secure/macros'}",
        ]
    if k == "chibios":
        return [
            "-DCH_CFG_USE_MESSAGES=TRUE",
            f"-I{sandbox / 'os/rt/include'}",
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


def _locate_anchor_line_span(path: Path, anchor: str) -> tuple[int, int]:
    txt = path.read_text(encoding="utf-8", errors="replace")
    cnt = txt.count(anchor)
    if cnt != 1:
        raise AssertionError(f"Expected unique match (count=1) for anchor {anchor!r} in {path}, got {cnt}")
    idx = txt.find(anchor)
    start_line = txt[:idx].count("\n") + 1
    end_line = start_line + anchor.count("\n")
    return start_line, end_line


def seal_phase0_manifests(out_root: Path) -> dict[str, Any]:
    """Materialize every snapshot one-by-one in `/tmp/`, run compile/AST/reachability checks, and seal SHA-256."""
    sealed_dir = out_root / "sealed_manifests"
    sealed_dir.mkdir(parents=True, exist_ok=True)
    gcc_bin = shutil.which("gcc") or "gcc"

    public_snapshots: dict[str, Any] = {}
    seed_records: list[dict[str, Any]] = []
    track_c_checks: dict[str, Any] = {}
    track_b_checks: dict[str, Any] = {}
    track_a_records: dict[str, Any] = {}

    for snap_id, spec in SNAPSHOT_SPECS.items():
        with isolated_snapshot_sandbox(snap_id) as (sb, hashes):
            total_loc = sum(
                len((sb / rel).read_text(encoding="utf-8", errors="replace").splitlines())
                for rel in spec["manifest"]
            )
            pub_entry = {
                "snapshot_id": snap_id,
                "sandbox_name": spec["sandbox_name"],
                "source_kernel": spec["source_kernel"],
                "language": spec["language"],
                "track": spec["track"],
                "track_code": spec["track_code"],
                "phase": spec["phase"],
                "manifest": list(spec["manifest"]),
                "total_manifest_loc": total_loc,
                "manifest_sha256": hashes,
            }
            if "pair_id" in spec:
                pub_entry["pair_id"] = spec["pair_id"]
                pub_entry["split"] = spec["split"]
            if "subsystem" in spec:
                pub_entry["subsystem"] = spec["subsystem"]
                pub_entry["pilot_overlap"] = bool(spec.get("pilot_overlap", False))
                pub_entry["earlier_s1m1_catalog_overlap"] = bool(spec.get("earlier_s1m1_catalog_overlap", False))
            public_snapshots[snap_id] = pub_entry

            if spec["track_code"] == "C":
                if spec["language"] == "c":
                    cflags = _gcc_flags_for_snapshot(snap_id, sb)
                    comp_rcs: dict[str, int] = {}
                    for rel in spec["manifest"]:
                        if not rel.endswith(".c"):
                            continue
                        rc, _o, err, _to = _run_subprocess_clean(
                            [gcc_bin, "-c", "-o", "/dev/null", "-Wall", "-Wextra", *cflags, str(sb / rel)],
                            cwd=sb,
                            env=dict(os.environ),
                            timeout_s=60,
                        )
                        comp_rcs[rel] = rc
                        if rc != 0:
                            raise RuntimeError(f"Track C C compile check failed for {snap_id}:{rel}: {err[-600:]}")
                    track_c_checks[snap_id] = {"gcc_compile_rcs": comp_rcs, "all_compiled": True}
                else:
                    ast_res: dict[str, str] = {}
                    for rel in spec["manifest"]:
                        ok, msg = _check_rust_ast_parse(sb / rel)
                        ast_res[rel] = msg
                        if not ok:
                            raise RuntimeError(f"Track C Rust AST parse failed for {snap_id}:{rel}: {msg}")
                    repo_idx = FrozenRepoIndex(sb)
                    wired = {
                        rel: len(repo_idx.file_functions.get(rel, []))
                        for rel in spec["manifest"]
                    }
                    assert all(v > 0 for v in wired.values()), f"Unindexed Rust files in {snap_id}: {wired}"
                    track_c_checks[snap_id] = {
                        "tree_sitter_rust_ok": ast_res,
                        "indexed_functions_per_file": wired,
                        "repo_tree_sha256": repo_idx.tree_sha256,
                    }

                for s in TRACK_C_SEEDS_META:
                    if s["snapshot_id"] == snap_id:
                        sl, el = _locate_anchor_line_span(sb / s["file"], s["match_anchor"])
                        seed_records.append({
                            **s,
                            "sandbox_name": spec["sandbox_name"],
                            "start_line": sl,
                            "end_line": el,
                            "file_sha256": hashes[s["file"]],
                        })

            elif spec["track_code"] == "A":
                track_a_records[snap_id] = pub_entry

    # Verify Track C clean vs seeded diffs and exact counts
    assert len(seed_records) == 16, f"Expected 16 Track C seeds, got {len(seed_records)}"
    assert public_snapshots["C1_c_alpha"]["manifest_sha256"] != public_snapshots["C1_c_beta"]["manifest_sha256"]
    assert public_snapshots["C2_rust_alpha"]["manifest_sha256"] != public_snapshots["C2_rust_beta"]["manifest_sha256"]

    # Verify Track B Pre != Post SHA-256 on all 5 pairs
    for pair in TRACK_B_PAIRS_META:
        pre_id = pair["prefix_snapshot_id"]
        post_id = pair["postfix_snapshot_id"]
        pre_h = public_snapshots[pre_id]["manifest_sha256"]
        post_h = public_snapshots[post_id]["manifest_sha256"]
        assert pre_h != post_h, f"Track B pair {pair['pair_id']} Pre-Fix and Post-Fix hashes must differ!"
        track_b_checks[pair["pair_id"]] = {
            **pair,
            "prefix_sandbox_name": public_snapshots[pre_id]["sandbox_name"],
            "postfix_sandbox_name": public_snapshots[post_id]["sandbox_name"],
            "prefix_manifest_sha256": pre_h,
            "postfix_manifest_sha256": post_h,
            "manifest": public_snapshots[pre_id]["manifest"],
            "prefix_loc": public_snapshots[pre_id]["total_manifest_loc"],
            "postfix_loc": public_snapshots[post_id]["total_manifest_loc"],
        }

    # Build distinct arm configs & assert all 6 `arm_config_sha256` values are unique
    arm_configs = {a: get_arm_config(a) for a in ALL_ARMS}
    arm_hashes = [v["arm_config_sha256"] for v in arm_configs.values()]
    assert len(set(arm_hashes)) == len(ALL_ARMS), "All 6 arms must have unique arm_config_sha256!"

    # Write sealed Track C seed manifest (chmod 0600, physically outside any /tmp/ sandbox)
    track_c_doc = {
        "schema_version": "paper-v42-track-c-v1",
        "frozen_git_commit": FROZEN_GIT_COMMIT,
        "total_seeds": len(seed_records),
        "by_language": {
            "c": sum(1 for s in seed_records if s["language"] == "c"),
            "rust": sum(1 for s in seed_records if s["language"] == "rust"),
        },
        "by_family": {
            fam: sum(1 for s in seed_records if s["family"] == fam)
            for fam in ("bounds_precondition", "concurrency_lock", "resource_leak", "state_contract_uninit")
        },
        "snapshot_roles": {
            "C1_c_alpha": {"role": "clean_control", "expected_seeds": 0, "sandbox_name": "snap_c1_alpha"},
            "C1_c_beta": {"role": "seeded", "expected_seeds": 8, "sandbox_name": "snap_c1_beta"},
            "C2_rust_alpha": {"role": "seeded", "expected_seeds": 8, "sandbox_name": "snap_c2_alpha"},
            "C2_rust_beta": {"role": "clean_control", "expected_seeds": 0, "sandbox_name": "snap_c2_beta"},
        },
        "self_checks": track_c_checks,
        "seeds": seed_records,
    }
    track_c_path = sealed_dir / "track_c_seed_manifest.json"
    _write_json(track_c_path, track_c_doc, mode=0o600)

    # Write sealed Track B ground-truth manifest (chmod 0600)
    track_b_doc = {
        "schema_version": "paper-v42-track-b-v1",
        "frozen_git_commit": FROZEN_GIT_COMMIT,
        "total_pairs": len(TRACK_B_PAIRS_META),
        "dev_set_pairs": [p["pair_id"] for p in TRACK_B_PAIRS_META if p["split"] == "dev_set"],
        "test_holdout_set_pairs": [p["pair_id"] for p in TRACK_B_PAIRS_META if p["split"] == "test_holdout_set"],
        "pairs": track_b_checks,
    }
    track_b_path = sealed_dir / "track_b_gt_manifest.json"
    _write_json(track_b_path, track_b_doc, mode=0o600)

    # Write Track A manifest
    track_a_doc = {
        "schema_version": "paper-v42-track-a-v1",
        "frozen_git_commit": FROZEN_GIT_COMMIT,
        "total_tasks": len(track_a_records),
        "phase7_pilot_overlap_tasks": [k for k, v in track_a_records.items() if v.get("pilot_overlap")],
        "earlier_s1m1_catalog_overlap_tasks": [
            k for k, v in track_a_records.items() if v.get("earlier_s1m1_catalog_overlap")
        ],
        "strictly_unseen_tasks": [
            k
            for k, v in track_a_records.items()
            if not v.get("pilot_overlap") and not v.get("earlier_s1m1_catalog_overlap")
        ],
        "tasks": track_a_records,
    }
    track_a_path = sealed_dir / "track_a_manifest.json"
    _write_json(track_a_path, track_a_doc)

    # Write public snapshots manifest (no Pre/Post or Seeded/Clean labels leaked)
    pub_path = sealed_dir / "public_snapshots_manifest.json"
    _write_json(
        pub_path,
        {
            "schema_version": "paper-v42-public-snapshots-v1",
            "frozen_git_commit": FROZEN_GIT_COMMIT,
            "total_snapshots": len(public_snapshots),
            "repoaudit": REPOAUDIT_STATUS,
            "snapshots": public_snapshots,
        },
    )

    # Master seal file
    master_seal = {
        "sealed_at_epoch": time.time(),
        "frozen_git_commit": FROZEN_GIT_COMMIT,
        "manifest_files_sha256": {
            "track_c_seed_manifest.json": _sha256_file(track_c_path),
            "track_b_gt_manifest.json": _sha256_file(track_b_path),
            "track_a_manifest.json": _sha256_file(track_a_path),
            "public_snapshots_manifest.json": _sha256_file(pub_path),
        },
        "arm_configs": arm_configs,
        "arm_config_sha256_table": {a: v["arm_config_sha256"] for a, v in arm_configs.items()},
    }
    master_path = sealed_dir / "phase0_master_seal.json"
    _write_json(master_path, master_seal)
    return master_seal


# ---------------------------------------------------------------------------
# Standardized Prompts (Language-Unified Simplified Chinese) & Parser
# ---------------------------------------------------------------------------


def _build_external_prompts(snapshot_id: str, sandbox: Path, *, with_mcp_nav: bool) -> tuple[str, str]:
    spec = SNAPSHOT_SPECS[snapshot_id]
    manifest = spec["manifest"]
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
        f"请完整通读目标清单文件并核验关键跨文件定义/宏/调用链（控制工具调用轮次简洁高效，建议 ≤18 轮后收束），"
        f"最终仅输出上述 JSON 对象（含简体中文 `title` 与 `description`）。"
    )
    return system_prompt, user_prompt


def _extract_findings_from_text(text: str, manifest: list[str]) -> tuple[list[dict[str, Any]], bool]:
    """Robustly parse final `{"findings": [...]}` JSON object from CLI/LLM output."""
    if not text:
        return [], False
    raw_list: list[Any] | None = None

    decoder = json.JSONDecoder()
    brace_positions = [i for i, ch in enumerate(text) if ch == "{"]
    for pos in reversed(brace_positions):
        try:
            obj, _end = decoder.raw_decode(text, pos)
        except ValueError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("findings"), list):
            raw_list = obj["findings"]
            break

    if raw_list is None:
        for m in reversed(list(re.finditer(r"```(?:json)?\s*(\{.*?\}|\[.*?\])\s*```", text, re.DOTALL))):
            try:
                obj = json.loads(m.group(1))
                if isinstance(obj, dict) and isinstance(obj.get("findings"), list):
                    raw_list = obj["findings"]
                    break
                if isinstance(obj, list):
                    raw_list = obj
                    break
            except Exception:
                continue

    if raw_list is None:
        parsed = extract_json_object(text)
        if isinstance(parsed, dict) and isinstance(parsed.get("findings"), list):
            raw_list = parsed["findings"]
        elif isinstance(parsed, list):
            raw_list = parsed
    if raw_list is None:
        return [], False

    manifest_set = set(manifest)
    norm: list[dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            return [], False
        f_raw = str(item.get("file") or item.get("path") or "").strip().lstrip("./")
        title_str = str(item.get("title") or "").strip()
        desc_str = str(item.get("description") or "").strip()
        if not f_raw or not title_str:
            return [], False
        matched_file = f_raw
        if matched_file not in manifest_set:
            for mf in manifest:
                if f_raw.endswith(mf) or (Path(f_raw).name == Path(mf).name and len(manifest) == 1):
                    matched_file = mf
                    break
        try:
            sl = int(item.get("start_line") or item.get("line") or 0)
        except (TypeError, ValueError):
            sl = 0
        try:
            el = int(item.get("end_line") or sl)
        except (TypeError, ValueError):
            el = sl
        norm.append({
            "file": matched_file,
            "in_manifest": matched_file in manifest_set,
            "start_line": sl,
            "end_line": max(sl, el),
            "severity": str(item.get("severity") or "medium").lower(),
            "category": str(item.get("category") or "defect"),
            "title": title_str,
            "description": desc_str,
            "fix_suggestion": str(item.get("fix_suggestion") or "").strip(),
        })
    return norm, True


# ---------------------------------------------------------------------------
# Strict Completion Status Evaluators (Guardrail #2)
# ---------------------------------------------------------------------------


def classify_v42_cell_status(
    *,
    s1: dict[str, Any],
    s2: dict[str, Any],
    proxy_summary: dict[str, Any],
    planned_shards: int,
    completed_shards: int,
    deferred_candidates: int,
) -> str:
    if (
        int(proxy_summary.get("refused_requests") or 0) > 0
        or bool(s1.get("aborted_on_dollar_cap"))
        or bool(s1.get("aborted_on_request_budget"))
        or bool(s1.get("aborted_on_billing_error"))
        or bool(s2.get("aborted_on_dollar_cap"))
        or bool(s2.get("aborted_on_request_budget"))
        or bool(s2.get("aborted_on_billing_error"))
    ):
        return "capped"
    if (not bool(s1.get("all_shards_completed"))) or completed_shards < planned_shards:
        return "partial_shard_failure"
    if (
        (not bool(s2.get("all_batches_completed")))
        or deferred_candidates > 0
        or any(bool(it.get("execution_incomplete")) for it in (s2.get("items") or []))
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
    if int(proxy_summary.get("refused_requests") or 0) > 0:
        return "capped"
    if not parsed_ok:
        return "parse_failed"
    if rc != 0:
        return "cli_error"
    return "completed"


# ---------------------------------------------------------------------------
# Dynamic Arm Runners (v42_full, v42_ablation_no_gapverify, OpenCode, ClaudeCode)
# ---------------------------------------------------------------------------


def build_stage2_inputs_for_arm(
    *,
    arm: str,
    cfg: AuditPipelineConfig,
    sandbox: Path,
    spec: dict[str, Any],
    defect_pool: list[dict[str, Any]],
    scope_graph: dict[str, Any],
    repo_idx: FrozenRepoIndex | None,
    baseline_guide_text: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build Stage-2 inputs for ALL candidates in `defect_pool` (NO `[:30]` truncation!)."""
    s2_items: list[dict[str, Any]] = []
    retrieval_modes: set[str] = set()
    census_attached = 0

    for idx_i, c in enumerate(defect_pool, start=1):
        iid = str(c.get("candidate_id") or f"cand-{idx_i:03d}")
        if cfg.slicing_mode == "gapverify":
            assert repo_idx is not None, "gapverify requires FrozenRepoIndex"
            sl = build_obligation_gap_slice(
                sandbox,
                c,
                scope_graph=scope_graph,
                repo_index=repo_idx,
                baseline_guide_text=baseline_guide_text,
                track=spec["track"],
                base_max_lines=cfg.max_lines_per_slice,
                extra_budget_lines=cfg.gapverify_extra_lines,
            )
        else:
            # Real ablation: local manifest scope-graph reserved_quota slicer ONLY (0 cross-file GapVerify, 0 whole-repo census)
            sl = build_reserved_quota_slices(
                sandbox,
                scope_graph,
                c,
                item_id=iid,
                max_lines_per_item=cfg.max_lines_per_slice,
            )
        rmode = str(sl.get("retrieval_mode") or "reserved_quota")
        retrieval_modes.add(rmode)
        if sl.get("whole_repo_census_certificate"):
            census_attached += 1
        s2_items.append({
            "item_id": iid,
            "family": spec["sandbox_name"],
            "language": spec["language"],
            "track": spec["track"],
            "candidate": c,
            "host_supplied_source_slices": sl,
        })

    slice_telemetry = {
        "arm": arm,
        "slicing_mode": cfg.slicing_mode,
        "discovery_mode": cfg.discovery_mode,
        "enable_symbol_rescue": cfg.enable_symbol_rescue,
        "slicing_retrieval_modes_observed": sorted(retrieval_modes),
        "census_certificates_attached": census_attached,
    }
    return s2_items, slice_telemetry


def summarize_stage2_outcomes(
    *,
    s2: dict[str, Any],
    eligible_candidates: int,
    s1_aborted: bool,
    manifest: list[str],
) -> dict[str, Any]:
    """Summarize Stage-2 outcomes, strictly separating MSPRT H_0 abstention from runtime errors."""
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

    for it in s2_items_out:
        dec = str(it.get("decision") or it.get("final_decision") or "")
        exec_inc = bool(it.get("execution_incomplete"))
        if exec_inc:
            incomplete_items_count += 1
        cand = it.get("candidate") or {}
        loc = str(cand.get("location") or "")
        f_path = loc.split(":", 1)[0] if ":" in loc else loc
        sl_n = el_n = 0
        m = re.search(r":(\d+)(?:-(\d+))?$", loc)
        if m:
            sl_n = int(m.group(1))
            el_n = int(m.group(2) or sl_n)
        row = {
            "file": f_path,
            "in_manifest": f_path in manifest_set,
            "start_line": sl_n,
            "end_line": max(sl_n, el_n),
            "severity": "high" if str(cand.get("taxonomy_class") or "").upper() == "S1" else "medium",
            "category": str(cand.get("subtype") or cand.get("taxonomy_class") or "defect"),
            "title": str(cand.get("title") or "").strip(),
            "description": str(cand.get("description") or "").strip(),
            "fix_suggestion": "",
            "v4_taxonomy": str(cand.get("taxonomy_class") or ""),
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
        "findings": findings,
        "needs_human_review": needs_review,
        "stage2_confirmed_count": len(findings),
        "stage2_needs_review_count": len(needs_review),
        "msprt_needs_human_review_count": msprt_needs_human_review_count,
        "stage2_runtime_error_count": stage2_runtime_error_count,
        "stage2_failed_vote_batches_count": stage2_failed_vote_batches_count,
        "stage2_refuted_count": refuted_count,
    }


def run_arm_v42(
    *,
    snapshot_id: str,
    model: str,
    arm: str,
    sandbox: Path,
    cell_dir: Path,
    api_key: str,
    global_ledger: GlobalRmbLedger,
    cell_cap_rmb: float,
) -> dict[str, Any]:
    spec = SNAPSHOT_SPECS[snapshot_id]
    manifest = spec["manifest"]
    cfg = build_pipeline_config_for_arm(arm)
    arm_cfg_meta = get_arm_config(arm)
    guides = load_guides()
    btext = str((guides.get("baseline") or {}).get("text") or "")

    # Only build FrozenRepoIndex when required by config (v42_full needs it; v42_ablation_no_gapverify does NOT!)
    need_repo_idx = cfg.discovery_mode.startswith("multiview") or cfg.slicing_mode == "gapverify" or cfg.enable_symbol_rescue
    repo_idx = FrozenRepoIndex(sandbox) if need_repo_idx else None

    t0 = time.perf_counter()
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

    # Size internal request cap generously (never artificially truncating Stage 2), still gated by cell_cap_rmb & global/phase caps.
    internal_max_requests = max(140, planned_shards * 3 + 120)
    with BailianRmbMeteringProxy(
        api_key=api_key,
        model=model,
        cell_id=f"{snapshot_id}__{model}__{arm}",
        log_dir=cell_dir / "proxy",
        global_ledger=global_ledger,
        cell_cap_rmb=cell_cap_rmb,
        max_requests=internal_max_requests,
        max_output_tokens_cap=DEFAULT_MAX_OUTPUT_TOKENS,
        timeout_s=210,
        disable_thinking=True,
    ) as proxy:
        dollar_fuse = DollarBudget(max_usd=max(0.40, cell_cap_rmb / 6.0), model=model)
        s1 = run_stage1_harvest(
            sandbox,
            harvest_bundle,
            kernel_name=spec["sandbox_name"],
            track=spec["track"],
            domain_note=spec["domain_note"],
            out_dir=cell_dir / "stage1",
            upstream=proxy.openai_base_url,
            api_key="placeholder",
            model=model,
            mode="recall_first_doubt_store",
            stage1_passes=1,
            temperature=0.0,
            include_guides=True,
            include_s2s3=True,
            max_completion_tokens=DEFAULT_MAX_OUTPUT_TOKENS,
            extra_body={"thinking": {"type": "disabled"}},
            timeout=180,
            max_workers=2,
            guides=guides,
            dollar_budget=dollar_fuse,
            repo_index=repo_idx,
        )

        plug_reg = default_s1_registry(include_builtin_s2s3=True)
        plug_cands, _plug_counts = plug_reg.run_all(sandbox, scope_graph, scope_files=manifest)
        merged_all = canonical_merge_candidates(
            list(s1["candidates"]) + list(plug_cands),
            graph=scope_graph,
            total_stage1_passes=1,
            clustering_mode=cfg.clustering_mode,
        )
        _write_json(cell_dir / "stage1_merged_pool_all.json", merged_all)

        # Defect-only filter (S1/S2/S3; exclude M1 competition merits for apples-to-apples defect audit)
        defect_pool = [c for c in merged_all if str(c.get("taxonomy_class") or "").upper() in ("S1", "S2", "S3")]
        _write_json(cell_dir / "stage1_defect_pool.json", defect_pool)
        eligible_candidates = len(defect_pool)

        # Dynamically lift proxy.max_requests if defect_pool is large so Stage 2 never hits an artificial count cap
        needed_reqs = proxy.forwarded_requests + eligible_candidates * 4 + 16
        if needed_reqs > proxy.max_requests:
            proxy.max_requests = needed_reqs

        s1_aborted = bool(
            s1.get("aborted_on_billing_error")
            or s1.get("aborted_on_dollar_cap")
            or s1.get("aborted_on_request_budget")
            or not s1.get("all_shards_completed")
        )
        if not s1_aborted and eligible_candidates > 0:
            s2_items, slice_telemetry = build_stage2_inputs_for_arm(
                arm=arm,
                cfg=cfg,
                sandbox=sandbox,
                spec=spec,
                defect_pool=defect_pool,
                scope_graph=scope_graph,
                repo_idx=repo_idx,
                baseline_guide_text=btext,
            )
            s2 = run_stage2_adjudication(
                s2_items,
                {spec["sandbox_name"]: sandbox},
                out_dir=cell_dir / "stage2",
                upstream=proxy.openai_base_url,
                api_key="placeholder",
                model=model,
                k_votes=3,
                batch_size=1,
                temperature=0.35,
                include_guides=True,
                aggregation_policy=cfg.aggregation_policy,
                selective_k2=False,
                msprt_early_stop=(cfg.aggregation_policy == "msprt"),
                msprt_alpha_fp=cfg.msprt_alpha_fp,
                msprt_beta_fn=cfg.msprt_beta_fn,
                repo_index_by_family={spec["sandbox_name"]: repo_idx} if (cfg.enable_symbol_rescue and repo_idx is not None) else None,
                dollar_budget=dollar_fuse,
                max_completion_tokens=2048,
                extra_body={"thinking": {"type": "disabled"}},
                timeout=180,
                max_workers=2,
                guides=guides,
            )
        else:
            slice_telemetry = {
                "arm": arm,
                "slicing_mode": cfg.slicing_mode,
                "discovery_mode": cfg.discovery_mode,
                "enable_symbol_rescue": cfg.enable_symbol_rescue,
                "slicing_retrieval_modes_observed": [],
                "census_certificates_attached": 0,
            }
            s2 = {"items": [], "all_batches_completed": not s1_aborted}

        proxy_summary = proxy.summary()

    completed_shards = int(s1.get("shards_completed") or 0)
    s2_summary = summarize_stage2_outcomes(
        s2=s2,
        eligible_candidates=eligible_candidates,
        s1_aborted=s1_aborted,
        manifest=manifest,
    )
    adjudicated_candidates = s2_summary["adjudicated_candidates"]
    deferred_candidates = s2_summary["deferred_candidates"]
    findings = s2_summary["findings"]
    needs_review = s2_summary["needs_human_review"]

    status = classify_v42_cell_status(
        s1=s1,
        s2=s2,
        proxy_summary=proxy_summary,
        planned_shards=planned_shards,
        completed_shards=completed_shards,
        deferred_candidates=deferred_candidates,
    )

    res = {
        "cell_id": f"{snapshot_id}__{model}__{arm}",
        "snapshot_id": snapshot_id,
        "sandbox_name": spec["sandbox_name"],
        "track_code": spec["track_code"],
        "model": model,
        "arm": arm,
        "arm_config_sha256": arm_cfg_meta["arm_config_sha256"],
        "status": status,
        "wall_time_s": round(time.perf_counter() - t0, 2),
        "planned_shards": planned_shards,
        "completed_shards": completed_shards,
        "eligible_candidates": eligible_candidates,
        "adjudicated_candidates": adjudicated_candidates,
        "deferred_candidates": deferred_candidates,
        "stage1_candidates_all": len(merged_all),
        "stage2_confirmed_count": s2_summary["stage2_confirmed_count"],
        "stage2_needs_review_count": s2_summary["stage2_needs_review_count"],
        "msprt_needs_human_review_count": s2_summary["msprt_needs_human_review_count"],
        "stage2_runtime_error_count": s2_summary["stage2_runtime_error_count"],
        "stage2_failed_vote_batches_count": s2_summary["stage2_failed_vote_batches_count"],
        "stage2_refuted_count": s2_summary["stage2_refuted_count"],
        "slice_telemetry": slice_telemetry,
        "findings": findings,
        "needs_human_review": needs_review,
        "proxy": proxy_summary,
    }
    _write_json(cell_dir / "cell_result.json", res)
    return res


def _parse_opencode_json_stdout(stdout: str) -> tuple[str, list[str]]:
    text_parts: list[str] = []
    tools_used: list[str] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        ev_type = str(ev.get("type") or "")
        part = ev.get("part") if isinstance(ev.get("part"), dict) else {}
        if ev_type == "text" and isinstance(part.get("text"), str):
            text_parts.append(part["text"])
        elif ev_type == "tool_use":
            tname = part.get("tool") or part.get("name") or ""
            if tname:
                tools_used.append(str(tname))
    return "\n".join(text_parts).strip(), tools_used


def run_arm_opencode(
    *,
    snapshot_id: str,
    model: str,
    with_mcp_nav: bool,
    sandbox: Path,
    cell_dir: Path,
    api_key: str,
    global_ledger: GlobalRmbLedger,
    cell_cap_rmb: float,
    max_requests: int = DEFAULT_CLI_MAX_REQUESTS,
    timeout_s: int = 540,
) -> dict[str, Any]:
    arm_name = "opencode_mcp_nav8" if with_mcp_nav else "opencode_native"
    arm_cfg_meta = get_arm_config(arm_name)
    cell_id = f"{snapshot_id}__{model}__{arm_name}"
    spec = SNAPSHOT_SPECS[snapshot_id]
    manifest = spec["manifest"]
    sys_prompt, user_prompt = _build_external_prompts(snapshot_id, sandbox, with_mcp_nav=with_mcp_nav)

    t0 = time.perf_counter()
    oc_tmp = Path(tempfile.mkdtemp(prefix=f"oc_{arm_name}_"))
    try:
        with BailianRmbMeteringProxy(
            api_key=api_key,
            model=model,
            cell_id=cell_id,
            log_dir=cell_dir / "proxy",
            global_ledger=global_ledger,
            cell_cap_rmb=cell_cap_rmb,
            max_requests=max_requests,
            max_output_tokens_cap=DEFAULT_MAX_OUTPUT_TOKENS,
            timeout_s=210,
            disable_thinking=True,
        ) as proxy:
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
                                "limit": {"context": 65536, "output": DEFAULT_MAX_OUTPUT_TOKENS},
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
            rc, stdout, stderr, timed_out = _run_subprocess_clean(cmd, cwd=sandbox, env=env, timeout_s=timeout_s)
            proxy_summary = proxy.summary()
    finally:
        # Delete per-run TMPDIR and ~60MB OpenCode node_modules immediately
        shutil.rmtree(oc_tmp, ignore_errors=True)

    cell_dir.mkdir(parents=True, exist_ok=True)
    (cell_dir / "stdout.jsonl").write_text(stdout, encoding="utf-8")
    (cell_dir / "stderr.txt").write_text(stderr, encoding="utf-8")

    final_text, tools_used = _parse_opencode_json_stdout(stdout)
    findings, parsed_ok = _extract_findings_from_text(final_text, manifest)
    status = classify_cli_cell_status(rc=rc, timed_out=timed_out, parsed_ok=parsed_ok, proxy_summary=proxy_summary)
    res = {
        "cell_id": cell_id,
        "snapshot_id": snapshot_id,
        "sandbox_name": spec["sandbox_name"],
        "track_code": spec["track_code"],
        "model": model,
        "arm": arm_name,
        "arm_config_sha256": arm_cfg_meta["arm_config_sha256"],
        "status": status,
        "returncode": rc,
        "timed_out": timed_out,
        "parsed_json_ok": parsed_ok,
        "wall_time_s": round(time.perf_counter() - t0, 2),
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
    model: str,
    sandbox: Path,
    cell_dir: Path,
    api_key: str,
    global_ledger: GlobalRmbLedger,
    cell_cap_rmb: float,
    max_requests: int = DEFAULT_CLI_MAX_REQUESTS,
    timeout_s: int = 540,
) -> dict[str, Any]:
    arm_name = "claudecode_native"
    arm_cfg_meta = get_arm_config(arm_name)
    cell_id = f"{snapshot_id}__{model}__{arm_name}"
    spec = SNAPSHOT_SPECS[snapshot_id]
    manifest = spec["manifest"]
    sys_prompt, user_prompt = _build_external_prompts(snapshot_id, sandbox, with_mcp_nav=False)

    t0 = time.perf_counter()
    cc_tmp = Path(tempfile.mkdtemp(prefix="cc_native_"))
    try:
        with BailianRmbMeteringProxy(
            api_key=api_key,
            model=model,
            cell_id=cell_id,
            log_dir=cell_dir / "proxy",
            global_ledger=global_ledger,
            cell_cap_rmb=cell_cap_rmb,
            max_requests=max_requests,
            max_output_tokens_cap=DEFAULT_MAX_OUTPUT_TOKENS,
            timeout_s=210,
            disable_thinking=True,
        ) as proxy:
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
            # NEVER pass --bare (strips Grep/Glob leaving only Read!)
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
            rc, stdout, stderr, timed_out = _run_subprocess_clean(cmd, cwd=sandbox, env=env, timeout_s=timeout_s)
            proxy_summary = proxy.summary()
    finally:
        shutil.rmtree(cc_tmp, ignore_errors=True)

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

    findings, parsed_ok = _extract_findings_from_text(final_text, manifest)
    status = classify_cli_cell_status(rc=rc, timed_out=timed_out, parsed_ok=parsed_ok, proxy_summary=proxy_summary)
    res = {
        "cell_id": cell_id,
        "snapshot_id": snapshot_id,
        "sandbox_name": spec["sandbox_name"],
        "track_code": spec["track_code"],
        "model": model,
        "arm": arm_name,
        "arm_config_sha256": arm_cfg_meta["arm_config_sha256"],
        "status": status,
        "returncode": rc,
        "timed_out": timed_out,
        "parsed_json_ok": parsed_ok,
        "wall_time_s": round(time.perf_counter() - t0, 2),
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
# Zero-Cost Static Baselines (GCC 16 -fanalyzer + Cargo Clippy) across All 20 Snapshots
# ---------------------------------------------------------------------------


def _parse_gcc_sarif_diags(raw_text: str, sandbox: Path, manifest_set: set[str]) -> list[dict[str, Any]]:
    diags: list[dict[str, Any]] = []
    start = raw_text.find("{")
    if start < 0:
        return diags
    try:
        sarif = json.loads(raw_text[start:])
    except ValueError:
        return diags
    sb_prefix = str(sandbox.resolve()) + "/"
    for run in sarif.get("runs") or []:
        for r in run.get("results") or []:
            level = str(r.get("level") or "")
            rule_id = str(r.get("ruleId") or "")
            if level not in ("warning", "error") or rule_id in ("-Wunused-parameter",):
                continue
            msg = str((r.get("message") or {}).get("text") or "")
            locs = r.get("locations") or []
            phys = (locs[0].get("physicalLocation") if locs and isinstance(locs[0], dict) else {}) or {}
            uri = str((phys.get("artifactLocation") or {}).get("uri") or "")
            if uri.startswith("file://"):
                uri = uri[7:]
            if uri.startswith(sb_prefix):
                uri = uri[len(sb_prefix):]
            if uri not in manifest_set:
                continue
            reg = phys.get("region") or {}
            line = int(reg.get("startLine") or 0)
            diags.append({
                "file": uri,
                "in_manifest": True,
                "start_line": line,
                "end_line": int(reg.get("endLine") or line),
                "severity": "high" if "analyzer" in rule_id else ("error" if level == "error" else "low"),
                "category": rule_id or "gcc_diag",
                "title": msg,
                "description": f"[{rule_id}] {msg}",
                "fix_suggestion": "",
            })
    return diags


def run_static_baselines_all(out_root: Path, snapshot_filter: list[str] | None = None) -> dict[str, Any]:
    """Run GCC 16 -fanalyzer (C) & Cargo Clippy (Rust) on every snapshot in isolated `/tmp/` sandboxes (`¥0.00`)."""
    static_dir = out_root / "static_zero_cost"
    static_dir.mkdir(parents=True, exist_ok=True)
    pub_path = out_root / "sealed_manifests" / "public_snapshots_manifest.json"
    expected_hashes_map: dict[str, dict[str, str]] = {}
    if pub_path.exists():
        pub = json.loads(pub_path.read_text(encoding="utf-8"))
        for sid, info in (pub.get("snapshots") or {}).items():
            expected_hashes_map[sid] = info["manifest_sha256"]

    arm_cfg_meta = get_arm_config("static_baselines")
    gcc_bin = shutil.which("gcc") or "gcc"
    cargo_bin = shutil.which("cargo") or str(CARGO_BIN)
    env_rust = dict(os.environ)
    env_rust["PATH"] = f"{Path.home() / '.cargo/bin'}:{env_rust.get('PATH', '')}"

    results: dict[str, Any] = {}
    for snap_id, spec in SNAPSHOT_SPECS.items():
        if snapshot_filter and snap_id not in snapshot_filter:
            continue
        t0 = time.perf_counter()
        with isolated_snapshot_sandbox(snap_id, expected_manifest_sha256=expected_hashes_map.get(snap_id)) as (sb, _h):
            manifest_set = set(spec["manifest"])
            if spec["language"] == "c":
                cflags = _gcc_flags_for_snapshot(snap_id, sb)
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
                    rc, out, err, to = _run_subprocess_clean(cmd, cwd=sb, env=dict(os.environ), timeout_s=90)
                    rcs[rel] = rc
                    timed_out_any = timed_out_any or to
                    raw_diag = err or out
                    if rc == 0:
                        findings.extend(_parse_gcc_sarif_diags(raw_diag, sb, manifest_set))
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
                # Rust: cargo clippy --offline --message-format=json
                if Path(cargo_bin).exists():
                    rc, out, err, to = _run_subprocess_clean(
                        [cargo_bin, "clippy", "--offline", "--message-format=json", "--manifest-path", str(sb / "Cargo.toml")],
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

    _write_json(static_dir / "static_results.json", results)
    return results


# ---------------------------------------------------------------------------
# Guardrail #4 & #5: Fingerprint-Stripped Blind Packet, SHA-256 Seal & Paired Scoring
# ---------------------------------------------------------------------------


def build_blind_packet(
    out_root: Path,
    *,
    phase_tag: str,
    seed: int = 20261210,
    include_static: bool = False,
    snapshot_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Pool findings, strip ALL arm/model/format fingerprints, shuffle with fixed seed, isolate unblind key (`0600`)."""
    blind_dir = out_root / "blind_audit" / phase_tag
    vault_dir = out_root / "blind_audit_vault" / phase_tag
    blind_dir.mkdir(parents=True, exist_ok=True)
    vault_dir.mkdir(parents=True, exist_ok=True)

    raw_records: list[dict[str, Any]] = []
    cells_dir = out_root / "cells"
    if cells_dir.exists():
        for res_path in sorted(cells_dir.glob("*/cell_result.json")):
            d = json.loads(res_path.read_text(encoding="utf-8"))
            sid = d["snapshot_id"]
            if snapshot_ids is not None and sid not in snapshot_ids:
                continue
            spec = SNAPSHOT_SPECS[sid]
            for idx, f in enumerate(d.get("findings") or [], start=1):
                raw_records.append({
                    "cell_id": d["cell_id"],
                    "snapshot_id": sid,
                    "sandbox_name": spec["sandbox_name"],
                    "track_code": spec["track_code"],
                    "language": spec["language"],
                    "model": d["model"],
                    "arm": d["arm"],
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

    if include_static:
        sp = out_root / "static_zero_cost" / "static_results.json"
        if sp.exists():
            sd = json.loads(sp.read_text(encoding="utf-8"))
            for cid, d in sorted(sd.items()):
                sid = d["snapshot_id"]
                if snapshot_ids is not None and sid not in snapshot_ids:
                    continue
                spec = SNAPSHOT_SPECS[sid]
                for idx, f in enumerate(d.get("findings") or [], start=1):
                    raw_records.append({
                        "cell_id": cid,
                        "snapshot_id": sid,
                        "sandbox_name": spec["sandbox_name"],
                        "track_code": spec["track_code"],
                        "language": spec["language"],
                        "model": "static",
                        "arm": d["arm"],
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
        # Strictly strip arm, model, cell_id, fix_suggestion, severity, category, v4_* fingerprints!
        blind_items.append({
            "blind_id": bid,
            "snapshot_name": rec["sandbox_name"],
            "track_code": rec["track_code"],
            "language": rec["language"],
            **rec["finding"],
        })
        unblind_key[bid] = {
            "cell_id": rec["cell_id"],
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
        "phase_tag": phase_tag,
        "seed": seed,
        "total_blind_items": len(blind_items),
        "stripped_fields": ["arm", "model", "cell_id", "fix_suggestion", "severity", "category", "v4_taxonomy", "v4_posterior", "v4_effective_k"],
        "items": blind_items,
    }
    _write_json(packet_path, packet)
    _write_json(key_path, unblind_key, mode=0o600)
    return {
        "phase_tag": phase_tag,
        "total_blind_items": len(blind_items),
        "packet_path": str(packet_path),
        "packet_sha256": _sha256_file(packet_path),
        "key_path": str(key_path),
    }


def seal_and_unblind_verdicts(out_root: Path, *, phase_tag: str, verdicts_path: Path) -> dict[str, Any]:
    """Seal `blind_verdicts.json` SHA-256 BEFORE joining with `unblind_key.json` and computing paired metrics."""
    blind_dir = out_root / "blind_audit" / phase_tag
    vault_dir = out_root / "blind_audit_vault" / phase_tag
    packet = json.loads((blind_dir / "blind_findings_packet.json").read_text(encoding="utf-8"))
    unblind_key = json.loads((vault_dir / "unblind_key.json").read_text(encoding="utf-8"))
    verdicts_raw = json.loads(verdicts_path.read_text(encoding="utf-8"))
    verdicts_list = verdicts_raw.get("verdicts") if isinstance(verdicts_raw, dict) else verdicts_raw
    if not isinstance(verdicts_list, list):
        raise ValueError("blind_verdicts.json must contain a `verdicts` list.")

    by_bid: dict[str, dict[str, Any]] = {}
    for v in verdicts_list:
        bid = str(v.get("blind_id") or "")
        verd = str(v.get("verdict") or "").upper()
        if verd not in ("TP", "FP"):
            raise ValueError(f"Invalid verdict for {bid}: {verd!r}")
        if bid in by_bid:
            raise ValueError(f"Duplicate verdict for {bid}")
        by_bid[bid] = v

    expected_bids = {it["blind_id"] for it in packet["items"]}
    if set(by_bid.keys()) != expected_bids:
        missing = sorted(expected_bids - set(by_bid.keys()))
        extra = sorted(set(by_bid.keys()) - expected_bids)
        raise ValueError(f"Verdict coverage mismatch: missing={missing[:5]}, extra={extra[:5]}")

    verdicts_sha = _sha256_file(verdicts_path)
    seal = {
        "phase_tag": phase_tag,
        "sealed_at_epoch": time.time(),
        "packet_sha256": _sha256_file(blind_dir / "blind_findings_packet.json"),
        "blind_verdicts_path": str(verdicts_path),
        "blind_verdicts_sha256": verdicts_sha,
        "total_adjudicated_items": len(by_bid),
    }
    _write_json(blind_dir / "adjudication_seal.json", seal)

    # Now unblind & aggregate by (arm, model) over paired (snapshot_id, model) units
    per_cell: dict[str, dict[str, Any]] = {}
    for bid, meta in unblind_key.items():
        v = by_bid[bid]
        cid = meta["cell_id"]
        c = per_cell.setdefault(
            cid,
            {
                "cell_id": cid,
                "snapshot_id": meta["snapshot_id"],
                "track_code": meta["track_code"],
                "model": meta["model"],
                "arm": meta["arm"],
                "tp": 0,
                "fp": 0,
                "unique_tp_root_causes": set(),
                "matched_seed_ids": set(),
                "matched_track_b_targets": set(),
                "items": [],
            },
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

    arm_model_agg: dict[str, dict[str, Any]] = {}
    for cid, c in sorted(per_cell.items()):
        key = f"{c['arm']}__{c['model']}"
        agg = arm_model_agg.setdefault(
            key,
            {
                "arm": c["arm"],
                "model": c["model"],
                "cells_with_findings": 0,
                "tp": 0,
                "fp": 0,
                "per_cell_unique_tp_sum": 0,
                "distinct_repo_root_tp_ids": set(),
                "matched_seed_ids": set(),
            },
        )
        agg["cells_with_findings"] += 1
        agg["tp"] += c["tp"]
        agg["fp"] += c["fp"]
        agg["per_cell_unique_tp_sum"] += len(c["unique_tp_root_causes"])
        src_k = SNAPSHOT_SPECS[c["snapshot_id"]]["source_kernel"]
        for rcid in c["unique_tp_root_causes"]:
            agg["distinct_repo_root_tp_ids"].add(f"{src_k}:{rcid}")
        agg["matched_seed_ids"].update(c["matched_seed_ids"])

    out_cells = {
        cid: {
            **{k: v for k, v in c.items() if not isinstance(v, set)},
            "unique_tp_count": len(c["unique_tp_root_causes"]),
            "unique_tp_root_causes": sorted(c["unique_tp_root_causes"]),
            "matched_seed_ids": sorted(c["matched_seed_ids"]),
            "matched_track_b_targets": sorted(c["matched_track_b_targets"]),
        }
        for cid, c in sorted(per_cell.items())
    }
    out_agg = {}
    for key, agg in sorted(arm_model_agg.items()):
        denom = agg["tp"] + agg["fp"]
        out_agg[key] = {
            "arm": agg["arm"],
            "model": agg["model"],
            "cells_with_findings": agg["cells_with_findings"],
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
        }

    scored = {
        "seal": seal,
        "arm_model_aggregates": out_agg,
        "per_cell": out_cells,
    }
    _write_json(blind_dir / "unblinded_scores.json", scored)
    return scored


# ---------------------------------------------------------------------------
# Phase Matrix Helper & CLI Entrypoint
# ---------------------------------------------------------------------------


def phase_snapshot_ids(phase: str) -> list[str]:
    if phase == "phase1":
        return [sid for sid, s in SNAPSHOT_SPECS.items() if s["track_code"] == "C"]
    if phase == "phase2":
        return [sid for sid, s in SNAPSHOT_SPECS.items() if s["track_code"] == "B"]
    if phase == "phase3":
        return [sid for sid, s in SNAPSHOT_SPECS.items() if s["track_code"] == "A"]
    if phase == "phase4_core6":
        return ["C1_c_beta", "C2_rust_alpha", "B3_alpha", "B3_beta", "A3_mossos_event_pidfd", "A4_sc7_pipe_fifo"]
    if phase == "phase4_compact4":
        return ["C1_c_beta", "C2_rust_alpha", "B3_alpha", "B3_beta"]
    raise ValueError(f"Unknown dynamic phase: {phase}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Formal v4.2 paper benchmark runner (Bailian RMB-metered, 3 tracks × 6 arms).")
    ap.add_argument("cmd", choices=["seal_phase0", "static", "run", "build_blind_packet", "seal_and_unblind"])
    ap.add_argument("--out-root", type=Path, default=DEFAULT_OUT_ROOT)
    ap.add_argument("--phase", default="phase0")
    ap.add_argument("--model", default="deepseek-v4.1-flash")
    ap.add_argument("--arms", nargs="*", default=list(ALL_DYNAMIC_ARMS))
    ap.add_argument("--snapshots", nargs="*", default=None)
    ap.add_argument("--global-cap-rmb", type=float, default=DEFAULT_GLOBAL_CAP_RMB)
    ap.add_argument("--phase-cap-rmb", type=float, default=None)
    ap.add_argument("--cell-cap-rmb", type=float, default=DEFAULT_CELL_CAP_RMB)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--verdicts", type=Path, default=None)
    ap.add_argument("--include-static", action="store_true")
    args = ap.parse_args(argv)

    args.out_root.mkdir(parents=True, exist_ok=True)

    if args.cmd == "seal_phase0":
        seal = seal_phase0_manifests(args.out_root)
        print(json.dumps({
            "sealed_manifests": seal["manifest_files_sha256"],
            "arm_config_sha256_table": seal["arm_config_sha256_table"],
        }, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "static":
        res = run_static_baselines_all(args.out_root, snapshot_filter=args.snapshots)
        for cid, v in res.items():
            print(f"[STATIC] {cid}: status={v['status']} findings={len(v['findings'])} time={v['wall_time_s']}s")
        return 0

    if args.cmd == "run":
        if args.phase == "phase0":
            raise RuntimeError("Phase 0 is strictly ¥0.00 zero-cost; dynamic LLM runs are forbidden in phase0.")
        pub_path = args.out_root / "sealed_manifests" / "public_snapshots_manifest.json"
        if not pub_path.exists():
            raise RuntimeError("Run `seal_phase0` before dynamic phases so manifest SHA-256 locks exist.")
        pub = json.loads(pub_path.read_text(encoding="utf-8"))
        expected_hashes_map = {sid: info["manifest_sha256"] for sid, info in pub["snapshots"].items()}

        api_key = _load_bailian_key()
        ledger = GlobalRmbLedger(
            args.out_root / "global_rmb_ledger.json",
            global_cap_rmb=args.global_cap_rmb,
            phase_name=args.phase,
            phase_cap_rmb=args.phase_cap_rmb,
        )
        sids = args.snapshots or phase_snapshot_ids(args.phase)
        print(
            f"[RUN:{args.phase}] snapshots={len(sids)} arms={len(args.arms)} model={args.model} "
            f"| start_global_rmb=¥{ledger.total_rmb():.4f} phase_rmb=¥{ledger.phase_rmb():.4f}",
            flush=True,
        )
        for sid in sids:
            for arm in args.arms:
                cid = f"{sid}__{args.model}__{arm}"
                cdir = args.out_root / "cells" / cid
                res_file = cdir / "cell_result.json"
                if args.resume and res_file.exists():
                    prev = json.loads(res_file.read_text(encoding="utf-8"))
                    if prev.get("status") == "completed":
                        print(f"[SKIP] {cid} already completed (rmb=¥{prev['proxy']['cell_rmb']:.4f})")
                        continue
                if ledger.remaining_rmb() < 0.15:
                    print(f"[STOP] Budget fuse reached (remaining=¥{ledger.remaining_rmb():.4f})")
                    return 0

                print(f">>> Running {cid} (global=¥{ledger.total_rmb():.4f}) ...", flush=True)
                with isolated_snapshot_sandbox(sid, expected_manifest_sha256=expected_hashes_map.get(sid)) as (sb, _h):
                    if arm in ("v42_full", "v42_ablation_no_gapverify"):
                        r = run_arm_v42(
                            snapshot_id=sid,
                            model=args.model,
                            arm=arm,
                            sandbox=sb,
                            cell_dir=cdir,
                            api_key=api_key,
                            global_ledger=ledger,
                            cell_cap_rmb=args.cell_cap_rmb,
                        )
                    elif arm == "opencode_native":
                        r = run_arm_opencode(
                            snapshot_id=sid,
                            model=args.model,
                            with_mcp_nav=False,
                            sandbox=sb,
                            cell_dir=cdir,
                            api_key=api_key,
                            global_ledger=ledger,
                            cell_cap_rmb=args.cell_cap_rmb,
                        )
                    elif arm == "opencode_mcp_nav8":
                        r = run_arm_opencode(
                            snapshot_id=sid,
                            model=args.model,
                            with_mcp_nav=True,
                            sandbox=sb,
                            cell_dir=cdir,
                            api_key=api_key,
                            global_ledger=ledger,
                            cell_cap_rmb=args.cell_cap_rmb,
                        )
                    elif arm == "claudecode_native":
                        r = run_arm_claudecode(
                            snapshot_id=sid,
                            model=args.model,
                            sandbox=sb,
                            cell_dir=cdir,
                            api_key=api_key,
                            global_ledger=ledger,
                            cell_cap_rmb=args.cell_cap_rmb,
                        )
                    else:
                        raise ValueError(f"Unsupported dynamic arm: {arm}")
                p = r["proxy"]
                print(
                    f"<<< Done {cid}: status={r['status']} findings={len(r['findings'])} "
                    f"reqs={p['forwarded_requests']} refused={p['refused_requests']} "
                    f"cell_rmb=¥{p['cell_rmb']:.4f} global_rmb=¥{p['global_rmb_after']:.4f} time={r['wall_time_s']}s",
                    flush=True,
                )
        return 0

    if args.cmd == "build_blind_packet":
        if args.snapshots:
            sids: set[str] | None = set(args.snapshots)
        elif args.phase != "phase0":
            sids = set(phase_snapshot_ids(args.phase))
        else:
            sids = None
        info = build_blind_packet(args.out_root, phase_tag=args.phase, include_static=args.include_static, snapshot_ids=sids)
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "seal_and_unblind":
        if args.verdicts is None:
            raise ValueError("--verdicts is required for seal_and_unblind")
        scored = seal_and_unblind_verdicts(args.out_root, phase_tag=args.phase, verdicts_path=args.verdicts)
        print(json.dumps(scored["arm_model_aggregates"], ensure_ascii=False, indent=2))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
