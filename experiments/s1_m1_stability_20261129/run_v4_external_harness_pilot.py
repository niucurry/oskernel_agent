"""Small-scale multi-scenario live pilot comparing Our System v4.0 against external harnesses.

Harnesses compared on identical `.git`-stripped sandbox snapshots:
  - `v4_msprt`: Our v4.0 pipeline (HostCartographer + Correlation Clustering + GapVerify + MSPRT)
  - `opencode_native`: OpenCode 1.14.48 with built-in read/grep/glob tools ONLY (no custom MCP)
  - `opencode_mcp_nav8`: OpenCode 1.14.48 + 8 allowlisted navigation tools from OSKernelMCPTools
  - `claudecode_native`: Claude Code 2.1.x with built-in Read/Grep/Glob tools ONLY (no custom MCP)
  - Offline $0 static baselines: `cargo clippy` (Rust P1) and `gcc -fanalyzer` (C P2, P3, P4)

Strictly budget-gated for the user's ¥20.00 RMB Alibaba Cloud Bailian account:
  - Conservative upper-bound RMB tariff (strictly >= real Bailian pay-as-you-go rates)
  - Per-cell hard fuse: ¥1.10 RMB (and max 16 LLM calls for external CLI harnesses)
  - Persistent global pilot hard fuse: ¥15.50 RMB (leaves >= ¥4.50 RMB safety buffer)
  - Exclusively uses Alibaba Cloud Bailian (`dashscope.aliyuncs.com`); 0 calls to `api.deepseek.com`
  - Strictly defensive static code diagnosis (bug location, mechanism, fix direction; no exploits/PoCs)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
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
from typing import Any

AGENT_DIR = Path(__file__).resolve().parents[2]
WORKSPACE_ROOT = AGENT_DIR.parent
KERNELS_ROOT = WORKSPACE_ROOT / "benchmarks" / "kernels"
RESULTS_ROOT = WORKSPACE_ROOT / "benchmarks" / "results" / "s1-m1-stability-20261129"
DEFAULT_OUT_ROOT = RESULTS_ROOT / "phase7_external_harness_pilot_20261209"
DEFAULT_SANDBOX_ROOT = Path("/tmp/oskernel_pilot_sandboxes_20261209")

PYVENV_PYTHON = Path("/home/niu/.cache/oskernel_pilot_env/pyvenv/bin/python")
OPENCODE_BIN = Path("/home/niu/.cache/oskernel_pilot_env/npm/node_modules/.bin/opencode")
CLAUDE_BIN = Path("/home/niu/.cache/oskernel_pilot_env/npm/node_modules/.bin/claude")

SRC_DIR = AGENT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
EXP_DIR = Path(__file__).resolve().parent
if str(EXP_DIR) not in sys.path:
    sys.path.insert(0, str(EXP_DIR))

from oskernel_agent.audit.adjudicator import run_stage2_adjudication
from oskernel_agent.audit.schema import canonical_merge_candidates
from oskernel_agent.audit.free_agent import DollarBudget
from oskernel_agent.audit.guides_loader import load_guides
from oskernel_agent.audit.harvester import extract_json_object, run_stage1_harvest
from oskernel_agent.audit.pipeline import AuditPipelineConfig, build_discovery_bundle
from oskernel_agent.audit.plugins import default_s1_registry
from oskernel_agent.audit.repo_index import FrozenRepoIndex, build_obligation_gap_slice

# Conservative upper-bound Bailian RMB pricing (RMB per 1M tokens).
# Intentionally set >= real Bailian Flash prices so local metering never underestimates account deductions.
BAILIAN_CONSERVATIVE_RMB_PER_M: dict[str, dict[str, float]] = {
    "deepseek-v4.1-flash": {"uncached_in": 2.00, "cached_in": 0.40, "out": 8.00},
    "qwen3.8-flash": {"uncached_in": 1.20, "cached_in": 0.25, "out": 4.80},
}
GLOBAL_HARD_CAP_RMB = 15.50
DEFAULT_CELL_CAP_RMB = 1.10
DEFAULT_CLI_MAX_REQUESTS = 32

BAILIAN_OPENAI_UPSTREAM = "https://dashscope.aliyuncs.com/compatible-mode/v1"
BAILIAN_ANTHROPIC_UPSTREAM = "https://dashscope.aliyuncs.com/apps/anthropic/v1"

REPOAUDIT_STATUS = {
    "status": "environment_incompatible_py314_treesitter_pin",
    "reason": (
        "PurCL/RepoAudit pins `tree-sitter>=0.20.0,<0.22.0` in requirements.txt and calls removed "
        "`Language.build_library` in lib/build.py:54, plus requires `torch` and `transformers`. "
        "Host environment has Python 3.14.10 only; legacy tree-sitter<0.22 has no cp314 wheel."
    ),
}


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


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


def _load_bailian_key(config_path: Path | None = None) -> str:
    p = config_path or (AGENT_DIR / "config.toml")
    cfg = tomllib.loads(p.read_text(encoding="utf-8"))
    api = cfg["api"]
    base_url = str(api.get("base_url") or "")
    key = str(api.get("key") or "").strip()
    if "api.deepseek.com" in base_url.lower():
        raise RuntimeError(f"Refusing to run against api.deepseek.com: {base_url}")
    if not key:
        raise RuntimeError(f"Missing Bailian API key in {p}")
    return key


def _rmb_cost_for_tokens(model: str, uncached_in: int, cached_in: int, out_tokens: int) -> float:
    rates = BAILIAN_CONSERVATIVE_RMB_PER_M.get(model, {"uncached_in": 2.00, "cached_in": 0.40, "out": 8.00})
    return (
        max(0, uncached_in) * rates["uncached_in"] / 1_000_000.0
        + max(0, cached_in) * rates["cached_in"] / 1_000_000.0
        + max(0, out_tokens) * rates["out"] / 1_000_000.0
    )


class GlobalRmbLedger:
    """Thread-safe persistent global RMB spend tracker with hard pilot cap."""

    def __init__(self, path: Path, global_cap_rmb: float = GLOBAL_HARD_CAP_RMB) -> None:
        self.path = path
        self.global_cap_rmb = float(global_cap_rmb)
        self._lock = threading.Lock()
        self.data = self._load()

    def _load(self) -> dict[str, Any]:
        if self.path.exists():
            try:
                d = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(d, dict):
                    d.setdefault("global_cap_rmb", self.global_cap_rmb)
                    d.setdefault("total_rmb", 0.0)
                    d.setdefault("cells", {})
                    d.setdefault("events", [])
                    return d
            except Exception:
                pass
        return {
            "global_cap_rmb": self.global_cap_rmb,
            "total_rmb": 0.0,
            "cells": {},
            "events": [],
        }

    def total_rmb(self) -> float:
        with self._lock:
            return float(self.data.get("total_rmb") or 0.0)

    def remaining_rmb(self) -> float:
        return max(0.0, self.global_cap_rmb - self.total_rmb())

    def record_spend(self, cell_id: str, model: str, uncached_in: int, cached_in: int, out_tokens: int, rmb: float) -> float:
        with self._lock:
            self.data["total_rmb"] = round(float(self.data.get("total_rmb") or 0.0) + float(rmb), 6)
            c = self.data["cells"].setdefault(
                cell_id,
                {"model": model, "requests": 0, "uncached_in": 0, "cached_in": 0, "out_tokens": 0, "rmb": 0.0},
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
    # Note: Anthropic input_tokens excludes cache_read_input_tokens (or Bailian may include it);
    # charge uncached = max(0, in_tok) + cache_create conservatively so we never underestimate.
    uncached = max(0, in_tok - cache_read) + cache_create if in_tok >= cache_read and cache_read > 0 else (in_tok + cache_create)
    return {"uncached_in": uncached, "cached_in": cache_read, "out": out_tok}


class BailianRmbMeteringProxy:
    """Dual-protocol local proxy (OpenAI + Anthropic) with atomic per-cell & global RMB fuses."""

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
        max_output_tokens_cap: int = 4096,
        timeout_s: int = 180,
    ) -> None:
        self.api_key = api_key
        self.model = model
        self.cell_id = cell_id
        self.log_dir = log_dir
        self.global_ledger = global_ledger
        self.cell_cap_rmb = float(cell_cap_rmb)
        self.max_requests = int(max_requests)
        self.max_output_tokens_cap = int(max_output_tokens_cap)
        self.timeout_s = int(timeout_s)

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

                # Local zero-cost handling for aux endpoints (count_tokens, telemetry)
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

                # Record advertised tool names on request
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

                # Enforce active model and disable thinking to save tokens/RMB
                payload["model"] = proxy.model
                payload["thinking"] = {"type": "disabled"}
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
                    # Anthropic /v1/messages
                    cur_max = int(payload.get("max_tokens") or 4096)
                    payload["max_tokens"] = min(cur_max, proxy.max_output_tokens_cap)
                    # Strip unsupported/costly fields if Claude Code injects them
                    payload.pop("context_management", None)

                out_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")

                # Atomic pre-dispatch RMB & request-count gate
                est_in = max(64, int(len(out_bytes) / 2.2))
                est_out = min(proxy.max_output_tokens_cap, int(payload.get("max_tokens") or payload.get("max_completion_tokens") or 2048))
                # Use conservative preflight check (assume 50% of est_out as expected upper bound per turn)
                est_rmb = _rmb_cost_for_tokens(proxy.model, est_in, 0, max(512, est_out // 2))

                refusal_reason: str | None = None
                with proxy._lock:
                    if proxy.forwarded_requests >= proxy.max_requests:
                        refusal_reason = f"cell_max_requests_reached({proxy.forwarded_requests}/{proxy.max_requests})"
                    elif proxy.cell_spent_rmb + est_rmb > proxy.cell_cap_rmb and proxy.forwarded_requests > 0:
                        refusal_reason = (
                            f"cell_rmb_cap_reached(spent={proxy.cell_spent_rmb:.4f}, est={est_rmb:.4f}, cap={proxy.cell_cap_rmb:.2f})"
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
                    BAILIAN_ANTHROPIC_UPSTREAM + "/messages"
                    if is_anthropic
                    else BAILIAN_OPENAI_UPSTREAM + "/chat/completions"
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

                # Track invoked tools from response text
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
# Sandbox Materialization (P1, P2 Pre-Fix, P3 Post-Fix, P4)
# ---------------------------------------------------------------------------

SCENARIO_SPECS: dict[str, dict[str, Any]] = {
    "P1_mossos_pipe": {
        "sandbox_name": "snap_p1_rust_pipe",
        "source_kernel": "mossos",
        "language": "rust",
        "track": "Track A (OS Competition Kernel)",
        "domain_note": "Rust monolithic OS kernel pipe subsystem (`file/pipe.rs` and `syscall/fs/pipe.rs`); audit cross-file callers/callees/traits/locking.",
        "manifest": [
            "kernel/src/file/pipe.rs",
            "kernel/src/syscall/fs/pipe.rs",
        ],
    },
    "P2_contiki_tcpip_prefix": {
        "sandbox_name": "snap_c2_alpha",
        "source_kernel": "contiki_ng",
        "language": "c",
        "track": "Track B (Mature Industrial RTOS)",
        "domain_note": "C embedded OS IPv6 TCP/IP stack core (`os/net/ipv6/tcpip.c`); check packet length bounds, buffer/macro invariants in `uip.h`, and event/timer paths.",
        "manifest": [
            "os/net/ipv6/tcpip.c",
        ],
    },
    "P3_contiki_tcpip_postfix": {
        "sandbox_name": "snap_c2_beta",
        "source_kernel": "contiki_ng",
        "language": "c",
        "track": "Track B (Mature Industrial RTOS)",
        "domain_note": "C embedded OS IPv6 TCP/IP stack core (`os/net/ipv6/tcpip.c`); check packet length bounds, buffer/macro invariants in `uip.h`, and event/timer paths.",
        "manifest": [
            "os/net/ipv6/tcpip.c",
        ],
    },
    "P4_sc7_locks": {
        "sandbox_name": "snap_p4_c_locks",
        "source_kernel": "sc7",
        "language": "c",
        "track": "Track A (OS Competition Kernel)",
        "domain_note": "C monolithic OS kernel spinlock and sleeplock synchronization primitives (`kernel/spinlock.c`, `kernel/sleeplock.c`, and their headers).",
        "manifest": [
            "kernel/spinlock.c",
            "kernel/sleeplock.c",
            "include/kernel/spinlock.h",
            "include/kernel/sleeplock.h",
        ],
    },
}


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare_sandboxes(sandbox_root: Path = DEFAULT_SANDBOX_ROOT, force: bool = False) -> dict[str, Any]:
    sandbox_root.mkdir(parents=True, exist_ok=True)
    meta: dict[str, Any] = {}

    def _copy_tree(src: Path, dst: Path, skip_names: set[str]) -> None:
        if dst.exists():
            if not force:
                return
            shutil.rmtree(dst)

        def _ignore(_dir: str, entries: list[str]) -> set[str]:
            return {e for e in entries if e in skip_names}

        shutil.copytree(src, dst, symlinks=False, ignore=_ignore)

    # P1: MossOS (preserve vendor/, strip .git and target)
    p1_dst = sandbox_root / SCENARIO_SPECS["P1_mossos_pipe"]["sandbox_name"]
    _copy_tree(KERNELS_ROOT / "mossos", p1_dst, {".git", "target", ".github"})

    # P2: Contiki-NG Pre-Fix (snap_c2_alpha) — strip .git, History, tests, examples, doc
    p2_dst = sandbox_root / SCENARIO_SPECS["P2_contiki_tcpip_prefix"]["sandbox_name"]
    _copy_tree(
        KERNELS_ROOT / "contiki_ng",
        p2_dst,
        {".git", ".github", "tests", "examples", "doc", "regression-tests", "tools", "History.txt", "CHANGELOG.md"},
    )

    # P3: Contiki-NG Post-Fix (snap_c2_beta) — exact copy of P2 + upstream commits 34c52c20be04 & 92fb278ba540
    p3_dst = sandbox_root / SCENARIO_SPECS["P3_contiki_tcpip_postfix"]["sandbox_name"]
    if force or not p3_dst.exists():
        if p3_dst.exists():
            shutil.rmtree(p3_dst)
        shutil.copytree(p2_dst, p3_dst, symlinks=False)
        tcpip_p3 = p3_dst / "os/net/ipv6/tcpip.c"
        txt = tcpip_p3.read_text(encoding="utf-8")
        old1 = "  if(UIP_IP_BUF->proto == UIP_PROTO_TCP &&\n     (UIP_TCP_BUF->flags & TCP_SYN) == TCP_SYN) {"
        new1 = (
            "  if(uip_len >= UIP_IPTCPH_LEN + uip_ext_len &&\n"
            "     UIP_IP_BUF->proto == UIP_PROTO_TCP &&\n"
            "     (UIP_TCP_BUF->flags & TCP_SYN) == TCP_SYN) {"
        )
        assert txt.count(old1) == 1, "Expected exact single match for upstream commit 34c52c20be04"
        txt = txt.replace(old1, new1, 1)

        old2 = "#if UIP_TAG_TC_WITH_VARIABLE_RETRANSMISSIONS\n    {"
        new2 = "#if UIP_TAG_TC_WITH_VARIABLE_RETRANSMISSIONS\n    if(uip_len >= UIP_IPH_LEN) {"
        assert txt.count(old2) == 1, "Expected exact single match for upstream commit 92fb278ba540"
        txt = txt.replace(old2, new2, 1)
        tcpip_p3.write_text(txt, encoding="utf-8")

    # P4: SC7 locks
    p4_dst = sandbox_root / SCENARIO_SPECS["P4_sc7_locks"]["sandbox_name"]
    _copy_tree(KERNELS_ROOT / "sc7", p4_dst, {".git", ".github", "build", "user"})

    for sc_id, spec in SCENARIO_SPECS.items():
        sb = sandbox_root / spec["sandbox_name"]
        assert not (sb / ".git").exists(), f".git leaked into {sb}"
        file_hashes = {}
        total_loc = 0
        for rel in spec["manifest"]:
            fp = sb / rel
            assert fp.exists(), f"Missing manifest file {fp}"
            file_hashes[rel] = _sha256_file(fp)
            total_loc += len(fp.read_text(encoding="utf-8", errors="replace").splitlines())
        meta[sc_id] = {
            "sandbox_path": str(sb),
            "manifest": spec["manifest"],
            "total_manifest_loc": total_loc,
            "manifest_sha256": file_hashes,
        }

    # Verify P2 != P3 and exact 2-hunk diff
    p2_f = sandbox_root / SCENARIO_SPECS["P2_contiki_tcpip_prefix"]["sandbox_name"] / "os/net/ipv6/tcpip.c"
    p3_f = sandbox_root / SCENARIO_SPECS["P3_contiki_tcpip_postfix"]["sandbox_name"] / "os/net/ipv6/tcpip.c"
    assert _sha256_file(p2_f) != _sha256_file(p3_f), "P2 and P3 must differ!"
    meta["p2_p3_verified_upstream_patches"] = [
        "34c52c20be0425adadd52a3a6bbb063f22555965",
        "92fb278ba540a150c791e2b5d64affc5acefc0f4",
    ]
    return meta


# ---------------------------------------------------------------------------
# Standardized Defensive Defect Audit Prompts & Output Parser
# ---------------------------------------------------------------------------

def _build_external_prompts(scenario_id: str, sandbox: Path, *, with_mcp_nav: bool) -> tuple[str, str]:
    spec = SCENARIO_SPECS[scenario_id]
    manifest = spec["manifest"]
    manifest_lines = "\n".join(
        f"- `{rel}` ({len((sandbox / rel).read_text(encoding='utf-8', errors='replace').splitlines())} lines)"
        for rel in manifest
    )
    tool_hint = (
        "You have BOTH built-in file tools AND 8 repository navigation MCP tools (`os-kernel-tools_*`: "
        "`read_file`, `search_code`, `find_symbol_definition`, `find_symbol_references`, `find_entry_symbol`, "
        "`expand_callees`, `get_subsystem_call_chain`, `analyze_subtree`). Use them to verify cross-file definitions, "
        "macros, callers, and lock/memory lifecycles before finalizing findings."
        if with_mcp_nav
        else "Use your read-only file/search tools (`Read`/`read`, `Grep`/`grep`, `Glob`/`glob`) to inspect ALL target "
        "manifest files in full and verify cross-file headers, macros, callees, and callers inside this repository before "
        "finalizing findings."
    )
    system_prompt = (
        "You are a senior OS kernel static code auditor performing a defensive source-code defect audit.\n"
        "STRICT RULES:\n"
        "1. Defensive static diagnosis ONLY: identify concrete source-code bugs/defects (location, mechanism, defensive fix direction). "
        "Do NOT write exploit code, PoC inputs, or attack payloads.\n"
        "2. Report ONLY concrete bugs rooted in the target manifest files (concurrency/locking/deadlock/race errors, "
        "missing bounds/length/null checks, out-of-bounds reads/writes, missing permission/capability checks, "
        "memory/fd/refcount/lock leaks, error-path state corruption, broken invariants, or unreachable/wrong control flow causing functional failure).\n"
        "3. Do NOT report pure style nits, comment typos, formatting preferences, theoretical ungrounded speculation, or missing optional features.\n"
        "4. Before reporting ANY defect, verify cross-file callers, callees, macros, and struct invariants in the repository so you avoid false positives. "
        "If a target file has no concrete defects after careful verification, return an empty `findings` list `[]`.\n"
        "5. Your FINAL message MUST start directly with `{` and end with `}` (NO markdown monologue, NO step-by-step essay, NO surrounding prose — emit ONLY the concise JSON object so output never truncates) matching:\n"
        '{\n'
        '  "findings": [\n'
        '    {\n'
        '      "file": "<relative path from manifest>",\n'
        '      "start_line": <int>,\n'
        '      "end_line": <int>,\n'
        '      "severity": "high" | "medium" | "low",\n'
        '      "category": "<e.g. bounds_check | locking_concurrency | resource_leak | null_deref | error_handling | permission_check | logic_bug>",\n'
        '      "title": "<concise defect title>",\n'
        '      "description": "<concrete code-grounded mechanism citing exact symbols and lines>",\n'
        '      "fix_suggestion": "<concise defensive fix direction>"\n'
        '    }\n'
        '  ]\n'
        '}\n'
    )
    user_prompt = (
        f"Audit target repository at current working directory.\n"
        f"Language: {spec['language'].upper()} | Domain context: {spec['domain_note']}\n"
        f"Target Manifest Files (every reported finding MUST be rooted in one of these files):\n"
        f"{manifest_lines}\n\n"
        f"{tool_hint}\n"
        f"Read the target manifest file(s) completely, check any relevant cross-file definitions/macros/callers/callees in the repo "
        f"(keep total tool turns focused and concise, ideally <= 15-18 turns, then stop reading and emit your final JSON), and output ONLY the final JSON object with your verified `findings`."
    )
    return system_prompt, user_prompt


def _extract_findings_from_text(text: str, manifest: list[str]) -> tuple[list[dict[str, Any]], bool]:
    """Robustly parse the final `{"findings": [...]}` JSON object from LLM or CLI output."""
    if not text:
        return [], False
    raw_list: list[Any] | None = None

    # 1. Scan backwards from right to left for a valid JSON object containing `"findings": [...]`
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

    # 2. Fallback: fenced json blocks from last to first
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

    # 3. Final fallback: standard extract_json_object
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
            continue
        f_raw = str(item.get("file") or item.get("path") or "").strip().lstrip("./")
        # Normalize accidental absolute prefix or manifest suffix match
        matched_file = f_raw
        if matched_file not in manifest_set:
            for mf in manifest:
                if f_raw.endswith(mf) or Path(f_raw).name == Path(mf).name and len(manifest) == 1:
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
            "title": str(item.get("title") or "").strip(),
            "description": str(item.get("description") or "").strip(),
            "fix_suggestion": str(item.get("fix_suggestion") or "").strip(),
        })
    return norm, True


# ---------------------------------------------------------------------------
# Process execution helper with process-group cleanup
# ---------------------------------------------------------------------------

def _run_subprocess_clean(cmd: list[str], *, cwd: Path, env: dict[str, str], timeout_s: int) -> tuple[int, str, str, bool]:
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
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


# ---------------------------------------------------------------------------
# Individual Harness Runners
# ---------------------------------------------------------------------------

def run_arm_v4_msprt(
    *,
    scenario_id: str,
    model: str,
    sandbox: Path,
    cell_dir: Path,
    api_key: str,
    global_ledger: GlobalRmbLedger,
    cell_cap_rmb: float,
    arm_label: str = "v4_msprt",
) -> dict[str, Any]:
    spec = SCENARIO_SPECS[scenario_id]
    manifest = spec["manifest"]
    cfg = AuditPipelineConfig.v4_default()
    guides = load_guides()
    btext = str((guides.get("baseline") or {}).get("text") or "")
    repo_idx = FrozenRepoIndex(sandbox)
    t0 = time.perf_counter()

    # For v4.0/v4.1, allow up to 70 requests internally (Stage 1 + Stage 2 MSPRT K<=3 votes),
    # while still strictly bounded by cell_cap_rmb and global_cap_rmb!
    with BailianRmbMeteringProxy(
        api_key=api_key,
        model=model,
        cell_id=f"{scenario_id}__{model}__{arm_label}",
        log_dir=cell_dir / "proxy",
        global_ledger=global_ledger,
        cell_cap_rmb=cell_cap_rmb,
        max_requests=70,
        max_output_tokens_cap=4096,
        timeout_s=150,
    ) as proxy:
        harvest_bundle, _idx, _cart = build_discovery_bundle(
            sandbox,
            scope_files=manifest,
            config=cfg,
            repo_index=repo_idx,
        )
        if harvest_bundle.get("multiview_meta"):
            _write_json(cell_dir / "multiview_units_meta.json", harvest_bundle["multiview_meta"])
        scope_graph = harvest_bundle["graph"]

        dollar_fuse = DollarBudget(max_usd=max(0.25, cell_cap_rmb / 6.5), model=model)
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
            max_completion_tokens=4096,
            extra_body={"thinking": {"type": "disabled"}},
            timeout=120,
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

        # Defect-only filter (S1/S2/S3; exclude M1 competition engineering merits for apples-to-apples bug audit)
        defect_pool = [c for c in merged_all if str(c.get("taxonomy_class") or "").upper() in ("S1", "S2", "S3")]
        _write_json(cell_dir / "stage1_defect_pool.json", defect_pool)

        s1_aborted = bool(s1.get("aborted_on_billing_error") or s1.get("aborted_on_dollar_cap"))
        s2_items: list[dict[str, Any]] = []
        if not s1_aborted:
            for idx_i, c in enumerate(defect_pool[:30], start=1):
                iid = str(c.get("candidate_id") or f"cand-{idx_i:03d}")
                sl = build_obligation_gap_slice(
                    sandbox,
                    c,
                    scope_graph=scope_graph,
                    repo_index=repo_idx,
                    baseline_guide_text=btext,
                    track=spec["track"],
                    base_max_lines=cfg.max_lines_per_slice,
                    extra_budget_lines=cfg.gapverify_extra_lines,
                )
                s2_items.append({
                    "item_id": iid,
                    "family": spec["sandbox_name"],
                    "language": spec["language"],
                    "track": spec["track"],
                    "candidate": c,
                    "host_supplied_source_slices": sl,
                })

        if s2_items:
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
                aggregation_policy="msprt",
                selective_k2=False,
                msprt_early_stop=True,
                msprt_alpha_fp=cfg.msprt_alpha_fp,
                msprt_beta_fn=cfg.msprt_beta_fn,
                repo_index_by_family={spec["sandbox_name"]: repo_idx},
                dollar_budget=dollar_fuse,
                max_completion_tokens=950,
                extra_body={"thinking": {"type": "disabled"}},
                timeout=90,
                max_workers=2,
                guides=guides,
            )
        else:
            s2 = {"items": [], "all_batches_completed": not s1_aborted}

        proxy_summary = proxy.summary()

    # Convert Stage-2 confirmed defects into unified finding schema
    findings: list[dict[str, Any]] = []
    needs_review: list[dict[str, Any]] = []
    refuted_count = 0
    for it in s2.get("items") or []:
        dec = str(it.get("decision") or it.get("final_decision") or "")
        cand = it.get("candidate") or {}
        loc = str(cand.get("location") or "")
        f_path = loc.split(":", 1)[0] if ":" in loc else loc
        sl = el = 0
        m = re.search(r":(\d+)(?:-(\d+))?$", loc)
        if m:
            sl = int(m.group(1))
            el = int(m.group(2) or sl)
        row = {
            "file": f_path,
            "in_manifest": f_path in set(manifest),
            "start_line": sl,
            "end_line": max(sl, el),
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
            needs_review.append(row)
        else:
            refuted_count += 1

    res = {
        "cell_id": f"{scenario_id}__{model}__{arm_label}",
        "scenario_id": scenario_id,
        "model": model,
        "arm": arm_label,
        "status": "completed" if s2.get("all_batches_completed") and not proxy_summary["refused_requests"] else "partial_or_capped",
        "wall_time_s": round(time.perf_counter() - t0, 2),
        "stage1_candidates_all": len(merged_all),
        "stage1_defect_candidates": len(defect_pool),
        "stage2_confirmed_count": len(findings),
        "stage2_needs_review_count": len(needs_review),
        "stage2_refuted_count": refuted_count,
        "findings": findings,
        "needs_human_review": needs_review,
        "proxy": proxy_summary,
    }
    _write_json(cell_dir / "cell_result.json", res)
    return res


def _parse_opencode_json_stdout(stdout: str) -> tuple[str, list[str]]:
    """Extract final assistant text and tool-call names from `opencode run --format json` events."""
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
    scenario_id: str,
    model: str,
    with_mcp_nav: bool,
    sandbox: Path,
    cell_dir: Path,
    api_key: str,
    global_ledger: GlobalRmbLedger,
    cell_cap_rmb: float,
    max_requests: int = DEFAULT_CLI_MAX_REQUESTS,
    timeout_s: int = 240,
    custom_prompts: tuple[str, str] | None = None,
) -> dict[str, Any]:
    arm_name = "opencode_mcp_nav8" if with_mcp_nav else "opencode_native"
    cell_id = f"{scenario_id}__{model}__{arm_name}"
    spec = SCENARIO_SPECS[scenario_id]
    manifest = spec["manifest"]
    sys_prompt, user_prompt = custom_prompts or _build_external_prompts(scenario_id, sandbox, with_mcp_nav=with_mcp_nav)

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
            max_output_tokens_cap=6144,
            timeout_s=150,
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
                                "limit": {"context": 65536, "output": 6144},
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
        # Per AGENTS.md: delete per-run TMPDIR and OpenCode node_modules immediately
        shutil.rmtree(oc_tmp, ignore_errors=True)

    cell_dir.mkdir(parents=True, exist_ok=True)
    (cell_dir / "stdout.jsonl").write_text(stdout, encoding="utf-8")
    (cell_dir / "stderr.txt").write_text(stderr, encoding="utf-8")

    final_text, tools_used = _parse_opencode_json_stdout(stdout)
    findings, parsed_ok = _extract_findings_from_text(final_text, manifest)
    res = {
        "cell_id": cell_id,
        "scenario_id": scenario_id,
        "model": model,
        "arm": arm_name,
        "status": (
            "completed"
            if (rc == 0 and not timed_out and parsed_ok and not proxy_summary["refused_requests"])
            else ("timeout" if timed_out else ("capped" if proxy_summary["refused_requests"] else "completed_parse_check"))
        ),
        "returncode": rc,
        "timed_out": timed_out,
        "parsed_json_ok": parsed_ok,
        "wall_time_s": round(time.perf_counter() - t0, 2),
        "tools_used_cli": tools_used,
        "final_text_preview": final_text[:1500],
        "findings": findings,
        "proxy": proxy_summary,
    }
    _write_json(cell_dir / "cell_result.json", res)
    return res


def run_arm_claudecode(
    *,
    scenario_id: str,
    model: str,
    sandbox: Path,
    cell_dir: Path,
    api_key: str,
    global_ledger: GlobalRmbLedger,
    cell_cap_rmb: float,
    max_requests: int = DEFAULT_CLI_MAX_REQUESTS,
    timeout_s: int = 240,
    custom_prompts: tuple[str, str] | None = None,
) -> dict[str, Any]:
    arm_name = "claudecode_native"
    cell_id = f"{scenario_id}__{model}__{arm_name}"
    spec = SCENARIO_SPECS[scenario_id]
    manifest = spec["manifest"]
    sys_prompt, user_prompt = custom_prompts or _build_external_prompts(scenario_id, sandbox, with_mcp_nav=False)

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
            max_output_tokens_cap=6144,
            timeout_s=150,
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
    res = {
        "cell_id": cell_id,
        "scenario_id": scenario_id,
        "model": model,
        "arm": arm_name,
        "status": (
            "completed"
            if (rc == 0 and not timed_out and parsed_ok and not proxy_summary["refused_requests"])
            else ("timeout" if timed_out else ("capped" if proxy_summary["refused_requests"] else "completed_parse_check"))
        ),
        "returncode": rc,
        "timed_out": timed_out,
        "parsed_json_ok": parsed_ok,
        "wall_time_s": round(time.perf_counter() - t0, 2),
        "cli_meta": cli_meta,
        "final_text_preview": final_text[:1500],
        "findings": findings,
        "proxy": proxy_summary,
    }
    _write_json(cell_dir / "cell_result.json", res)
    return res


# ---------------------------------------------------------------------------
# Offline $0 Static Analyzers (Cargo Clippy + GCC 16 -fanalyzer)
# ---------------------------------------------------------------------------

def run_static_baselines(sandbox_root: Path, out_root: Path) -> dict[str, Any]:
    static_dir = out_root / "static_zero_cost"
    static_dir.mkdir(parents=True, exist_ok=True)
    results: dict[str, Any] = {}

    # 1. P1 Rust Cargo Clippy
    p1_sb = sandbox_root / SCENARIO_SPECS["P1_mossos_pipe"]["sandbox_name"]
    clippy_bin = shutil.which("cargo-clippy") or str(Path.home() / ".cargo/bin/cargo-clippy")
    cargo_bin = shutil.which("cargo") or str(Path.home() / ".cargo/bin/cargo")
    t0 = time.perf_counter()
    env_rust = dict(os.environ)
    env_rust["PATH"] = f"{Path.home() / '.cargo/bin'}:{env_rust.get('PATH', '')}"
    if Path(cargo_bin).exists():
        rc, out, err, to = _run_subprocess_clean(
            [cargo_bin, "clippy", "--offline", "--message-format=json", "--manifest-path", str(p1_sb / "Cargo.toml")],
            cwd=p1_sb,
            env=env_rust,
            timeout_s=120,
        )
    else:
        rc, out, err, to = 127, "", "cargo not found", False
    p1_diags = []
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
            if fname in set(SCENARIO_SPECS["P1_mossos_pipe"]["manifest"]):
                p1_diags.append({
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
    results["P1_mossos_pipe__static__cargo_clippy"] = {
        "scenario_id": "P1_mossos_pipe",
        "arm": "static_cargo_clippy",
        "rmb": 0.0,
        "returncode": rc,
        "timed_out": to,
        "wall_time_s": round(time.perf_counter() - t0, 2),
        "findings": p1_diags,
        "stderr_tail": err[-1000:],
    }

    # 2. P2 & P3 Contiki-NG tcpip.c with GCC 16 -fanalyzer (-c -o /dev/null activates middle-end analyzer!)
    gcc_bin = shutil.which("gcc") or "gcc"
    for sc_id in ("P2_contiki_tcpip_prefix", "P3_contiki_tcpip_postfix"):
        sb = sandbox_root / SCENARIO_SPECS[sc_id]["sandbox_name"]
        t0 = time.perf_counter()
        cmd = [
            gcc_bin,
            "-c",
            "-o",
            "/dev/null",
            "-fanalyzer",
            "-Wall",
            "-Wextra",
            "-fdiagnostics-format=sarif-stderr",
            "-DCONTIKI=1",
            "-DCONTIKI_TARGET_NATIVE=1",
            "-DNETSTACK_CONF_WITH_IPV6=1",
            "-DROUTING_CONF_RPL_LITE=1",
            "-DMAC_CONF_WITH_CSMA=1",
            "-DUIP_CONF_TCP=1",
            "-DUIP_CONF_TAG_TC_WITH_VARIABLE_RETRANSMISSIONS=1",
            f"-I{sb / 'os'}",
            f"-I{sb / 'os/sys'}",
            f"-I{sb / 'os/lib'}",
            f"-I{sb / 'os/net'}",
            f"-I{sb / 'os/net/ipv6'}",
            f"-I{sb / 'os/net/routing'}",
            f"-I{sb / 'os/net/routing/rpl-lite'}",
            f"-I{sb / 'os/net/mac'}",
            f"-I{sb / 'os/net/mac/csma'}",
            f"-I{sb / 'arch/platform/native'}",
            f"-I{sb / 'arch/cpu/native'}",
            str(sb / "os/net/ipv6/tcpip.c"),
        ]
        rc, out, err, to = _run_subprocess_clean(cmd, cwd=sb, env=dict(os.environ), timeout_s=60)
        findings = _parse_gcc_sarif_diags(err or out, sb, set(SCENARIO_SPECS[sc_id]["manifest"]))
        results[f"{sc_id}__static__gcc_fanalyzer"] = {
            "scenario_id": sc_id,
            "arm": "static_gcc_fanalyzer",
            "rmb": 0.0,
            "returncode": rc,
            "compiled_cleanly": rc == 0,
            "timed_out": to,
            "wall_time_s": round(time.perf_counter() - t0, 2),
            "findings": findings,
            "stderr_tail": (err or out)[-800:],
        }

    # 3. P4 SC7 spinlock.c + sleeplock.c with GCC 16 -fanalyzer
    p4_sb = sandbox_root / SCENARIO_SPECS["P4_sc7_locks"]["sandbox_name"]
    t0 = time.perf_counter()
    p4_findings: list[dict[str, Any]] = []
    p4_rcs = []
    p4_errs = []
    for c_rel in ("kernel/spinlock.c", "kernel/sleeplock.c"):
        cmd = [
            gcc_bin,
            "-c",
            "-o",
            "/dev/null",
            "-fanalyzer",
            "-Wall",
            "-Wextra",
            "-fdiagnostics-format=sarif-stderr",
            "-ffreestanding",
            "-DRISCV=1",
            f"-I{p4_sb / 'include'}",
            f"-I{p4_sb / 'include/kernel'}",
            f"-I{p4_sb / 'include/hsai'}",
            f"-I{p4_sb / 'include/hal/riscv'}",
            f"-I{p4_sb / 'kernel'}",
            str(p4_sb / c_rel),
        ]
        rc, out, err, _to = _run_subprocess_clean(cmd, cwd=p4_sb, env=dict(os.environ), timeout_s=60)
        p4_rcs.append(rc)
        p4_errs.append((err or out)[-400:])
        p4_findings.extend(_parse_gcc_sarif_diags(err or out, p4_sb, set(SCENARIO_SPECS["P4_sc7_locks"]["manifest"])))
    results["P4_sc7_locks__static__gcc_fanalyzer"] = {
        "scenario_id": "P4_sc7_locks",
        "arm": "static_gcc_fanalyzer",
        "rmb": 0.0,
        "returncodes": p4_rcs,
        "compiled_cleanly": all(r == 0 for r in p4_rcs),
        "wall_time_s": round(time.perf_counter() - t0, 2),
        "findings": p4_findings,
        "stderr_tail": "\n---\n".join(p4_errs),
    }

    _write_json(static_dir / "static_results.json", results)
    return results


def _parse_gcc_sarif_diags(raw_text: str, sandbox: Path, manifest_set: set[str]) -> list[dict[str, Any]]:
    """Parse GCC 16 `-fdiagnostics-format=sarif-stderr` diagnostics in manifest files."""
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


# ---------------------------------------------------------------------------
# Full 18-Cell Matrix Definition & Runner
# ---------------------------------------------------------------------------

ALL_18_CELLS: list[tuple[str, str, str]] = [
    # P1 Rust MossOS Pipe (deepseek-v4.1-flash: 4 arms)
    ("P1_mossos_pipe", "deepseek-v4.1-flash", "v4_msprt"),
    ("P1_mossos_pipe", "deepseek-v4.1-flash", "opencode_native"),
    ("P1_mossos_pipe", "deepseek-v4.1-flash", "opencode_mcp_nav8"),
    ("P1_mossos_pipe", "deepseek-v4.1-flash", "claudecode_native"),
    # P1 Rust MossOS Pipe (qwen3.8-flash: 3 arms — cross-model check)
    ("P1_mossos_pipe", "qwen3.8-flash", "v4_msprt"),
    ("P1_mossos_pipe", "qwen3.8-flash", "opencode_native"),
    ("P1_mossos_pipe", "qwen3.8-flash", "claudecode_native"),
    # P2 Contiki-NG Pre-Fix Buggy (deepseek-v4.1-flash: 4 arms)
    ("P2_contiki_tcpip_prefix", "deepseek-v4.1-flash", "v4_msprt"),
    ("P2_contiki_tcpip_prefix", "deepseek-v4.1-flash", "opencode_native"),
    ("P2_contiki_tcpip_prefix", "deepseek-v4.1-flash", "opencode_mcp_nav8"),
    ("P2_contiki_tcpip_prefix", "deepseek-v4.1-flash", "claudecode_native"),
    # P3 Contiki-NG Post-Fix Clean Counterpart (deepseek-v4.1-flash: 4 arms)
    ("P3_contiki_tcpip_postfix", "deepseek-v4.1-flash", "v4_msprt"),
    ("P3_contiki_tcpip_postfix", "deepseek-v4.1-flash", "opencode_native"),
    ("P3_contiki_tcpip_postfix", "deepseek-v4.1-flash", "opencode_mcp_nav8"),
    ("P3_contiki_tcpip_postfix", "deepseek-v4.1-flash", "claudecode_native"),
    # P4 SC7 Compact C Synchronization Module (deepseek-v4.1-flash: 3 arms)
    ("P4_sc7_locks", "deepseek-v4.1-flash", "v4_msprt"),
    ("P4_sc7_locks", "deepseek-v4.1-flash", "opencode_native"),
    ("P4_sc7_locks", "deepseek-v4.1-flash", "claudecode_native"),
    # Side-by-side post-upgrade v4.1 cells (non-destructive; keeps pre-upgrade v4_msprt intact per AGENTS.md)
    ("P1_mossos_pipe", "deepseek-v4.1-flash", "v41_msprt"),
    ("P1_mossos_pipe", "qwen3.8-flash", "v41_msprt"),
    ("P2_contiki_tcpip_prefix", "deepseek-v4.1-flash", "v41_msprt"),
    ("P3_contiki_tcpip_postfix", "deepseek-v4.1-flash", "v41_msprt"),
    ("P4_sc7_locks", "deepseek-v4.1-flash", "v41_msprt"),
    # Side-by-side post-Codex-review v4.2 cells on P2 (Pre-Fix) & P3 (Post-Fix)
    ("P2_contiki_tcpip_prefix", "deepseek-v4.1-flash", "v42_msprt"),
    ("P3_contiki_tcpip_postfix", "deepseek-v4.1-flash", "v42_msprt"),
]


def run_smoke_tests(sandbox_root: Path, out_root: Path, api_key: str, global_ledger: GlobalRmbLedger) -> dict[str, Any]:
    """Minimal 1-turn live smoke tests (< ¥0.05 RMB) validating OpenCode, OpenCode+MCP, and Claude Code."""
    smoke_dir = out_root / "smoke_tests"
    p4_sb = sandbox_root / SCENARIO_SPECS["P4_sc7_locks"]["sandbox_name"]
    smoke_sys = (
        "You are verifying read-only tool connectivity. Do ONE single read/symbol lookup of `kernel/sleeplock.c`, "
        "then IMMEDIATELY return JSON: {\"findings\": []}."
    )
    smoke_usr_native = "Read lines 1-30 of `kernel/sleeplock.c` using your read tool and reply ONLY with `{\"findings\": []}`."
    smoke_usr_mcp = (
        "Call `os-kernel-tools_find_symbol_definition` (or `find_symbol_definition`) for `acquiresleep` once, "
        "then reply ONLY with `{\"findings\": []}`."
    )

    out: dict[str, Any] = {}
    out["opencode_native_smoke"] = run_arm_opencode(
        scenario_id="P4_sc7_locks",
        model="deepseek-v4.1-flash",
        with_mcp_nav=False,
        sandbox=p4_sb,
        cell_dir=smoke_dir / "opencode_native",
        api_key=api_key,
        global_ledger=global_ledger,
        cell_cap_rmb=0.15,
        max_requests=4,
        timeout_s=90,
        custom_prompts=(smoke_sys, smoke_usr_native),
    )
    out["opencode_mcp_nav8_smoke"] = run_arm_opencode(
        scenario_id="P4_sc7_locks",
        model="deepseek-v4.1-flash",
        with_mcp_nav=True,
        sandbox=p4_sb,
        cell_dir=smoke_dir / "opencode_mcp_nav8",
        api_key=api_key,
        global_ledger=global_ledger,
        cell_cap_rmb=0.15,
        max_requests=4,
        timeout_s=120,
        custom_prompts=(smoke_sys, smoke_usr_mcp),
    )
    out["claudecode_native_smoke"] = run_arm_claudecode(
        scenario_id="P4_sc7_locks",
        model="deepseek-v4.1-flash",
        sandbox=p4_sb,
        cell_dir=smoke_dir / "claudecode_native",
        api_key=api_key,
        global_ledger=global_ledger,
        cell_cap_rmb=0.15,
        max_requests=4,
        timeout_s=90,
        custom_prompts=(smoke_sys, smoke_usr_native),
    )
    _write_json(smoke_dir / "smoke_summary.json", out)
    return out


def build_blind_audit_packet(out_root: Path, sandbox_root: Path, seed: int = 20261209) -> dict[str, Any]:
    """Pool all emitted findings across live & static arms into a shuffled arm-blinded packet."""
    blind_dir = out_root / "blind_audit"
    blind_dir.mkdir(parents=True, exist_ok=True)
    raw_records: list[dict[str, Any]] = []

    cells_dir = out_root / "cells"
    if cells_dir.exists():
        for res_path in sorted(cells_dir.glob("*/cell_result.json")):
            d = json.loads(res_path.read_text(encoding="utf-8"))
            sc_id = d["scenario_id"]
            sb_path = str(sandbox_root / SCENARIO_SPECS[sc_id]["sandbox_name"])
            for idx, f in enumerate(d.get("findings") or [], start=1):
                raw_records.append({
                    "cell_id": d["cell_id"],
                    "scenario_id": sc_id,
                    "sandbox_path": sb_path,
                    "model": d["model"],
                    "arm": d["arm"],
                    "orig_index": idx,
                    "finding": {
                        "file": f.get("file", ""),
                        "in_manifest": bool(f.get("in_manifest", False)),
                        "start_line": int(f.get("start_line") or 0),
                        "end_line": int(f.get("end_line") or 0),
                        "severity": f.get("severity", ""),
                        "category": f.get("category", ""),
                        "title": f.get("title", ""),
                        "description": f.get("description", ""),
                        "fix_suggestion": f.get("fix_suggestion", ""),
                    },
                })

    static_path = out_root / "static_zero_cost" / "static_results.json"
    if static_path.exists():
        sd = json.loads(static_path.read_text(encoding="utf-8"))
        for cid, d in sorted(sd.items()):
            sc_id = d["scenario_id"]
            sb_path = str(sandbox_root / SCENARIO_SPECS[sc_id]["sandbox_name"])
            for idx, f in enumerate(d.get("findings") or [], start=1):
                raw_records.append({
                    "cell_id": cid,
                    "scenario_id": sc_id,
                    "sandbox_path": sb_path,
                    "model": "static",
                    "arm": d["arm"],
                    "orig_index": idx,
                    "finding": {
                        "file": f.get("file", ""),
                        "in_manifest": bool(f.get("in_manifest", False)),
                        "start_line": int(f.get("start_line") or 0),
                        "end_line": int(f.get("end_line") or 0),
                        "severity": f.get("severity", ""),
                        "category": f.get("category", ""),
                        "title": f.get("title", ""),
                        "description": f.get("description", ""),
                        "fix_suggestion": f.get("fix_suggestion", ""),
                    },
                })

    rng = random.Random(seed)
    order = list(range(len(raw_records)))
    rng.shuffle(order)

    blind_items: list[dict[str, Any]] = []
    unblind_key: dict[str, Any] = {}
    for b_idx, r_idx in enumerate(order, start=1):
        bid = f"bf-{b_idx:04d}"
        rec = raw_records[r_idx]
        # Note: conceal P2 vs P3 identity behind opaque sandbox dir name (`snap_c2_alpha` vs `snap_c2_beta`)!
        blind_items.append({
            "blind_id": bid,
            "snapshot_dir": rec["sandbox_path"],
            "snapshot_name": Path(rec["sandbox_path"]).name,
            **rec["finding"],
        })
        unblind_key[bid] = {
            "cell_id": rec["cell_id"],
            "scenario_id": rec["scenario_id"],
            "model": rec["model"],
            "arm": rec["arm"],
            "orig_index": rec["orig_index"],
            "file": rec["finding"]["file"],
            "start_line": rec["finding"]["start_line"],
            "end_line": rec["finding"]["end_line"],
            "title": rec["finding"]["title"],
        }

    packet = {
        "seed": seed,
        "total_blind_items": len(blind_items),
        "items": blind_items,
    }
    _write_json(blind_dir / "blind_findings_for_audit.json", packet)
    _write_json(blind_dir / "unblind_key.json", unblind_key)
    return {"total_blind_items": len(blind_items), "packet_path": str(blind_dir / "blind_findings_for_audit.json")}


def main() -> int:
    ap = argparse.ArgumentParser(description="Small-scale external-harness pilot for v4.0 on Bailian.")
    ap.add_argument("cmd", choices=["prepare", "smoke", "static", "run", "build_blind_packet"])
    ap.add_argument("--out-root", type=Path, default=DEFAULT_OUT_ROOT)
    ap.add_argument("--sandbox-root", type=Path, default=DEFAULT_SANDBOX_ROOT)
    ap.add_argument("--global-cap-rmb", type=float, default=GLOBAL_HARD_CAP_RMB)
    ap.add_argument("--cell-cap-rmb", type=float, default=DEFAULT_CELL_CAP_RMB)
    ap.add_argument("--cells", nargs="*", default=None, help="Optional filter of cell_ids or scenario prefixes")
    ap.add_argument("--resume", action="store_true", help="Skip cells with status=='completed' already on disk")
    ap.add_argument("--force-prepare", action="store_true")
    args = ap.parse_args()

    args.out_root.mkdir(parents=True, exist_ok=True)
    ledger = GlobalRmbLedger(args.out_root / "global_rmb_ledger.json", global_cap_rmb=args.global_cap_rmb)

    if args.cmd == "prepare":
        meta = prepare_sandboxes(args.sandbox_root, force=args.force_prepare)
        meta["repoaudit"] = REPOAUDIT_STATUS
        _write_json(args.out_root / "sandboxes_manifest.json", meta)
        print(json.dumps(meta, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "static":
        prepare_sandboxes(args.sandbox_root, force=False)
        res = run_static_baselines(args.sandbox_root, args.out_root)
        for k, v in res.items():
            print(f"[STATIC] {k}: rc={v.get('returncode', v.get('returncodes'))} findings={len(v['findings'])} time={v['wall_time_s']}s")
        return 0

    if args.cmd == "smoke":
        prepare_sandboxes(args.sandbox_root, force=False)
        api_key = _load_bailian_key()
        res = run_smoke_tests(args.sandbox_root, args.out_root, api_key, ledger)
        for k, v in res.items():
            p = v["proxy"]
            print(
                f"[SMOKE] {k}: status={v['status']} rc={v.get('returncode')} parsed={v.get('parsed_json_ok')} "
                f"reqs={p['forwarded_requests']} rmb=¥{p['cell_rmb']:.4f} "
                f"tools_seen={len(p['observed_tool_names'])} invoked={p['invoked_tool_counts']}"
            )
        print(f"[SMOKE] Global cumulative RMB: ¥{ledger.total_rmb():.4f} / ¥{ledger.global_cap_rmb:.2f}")
        return 0

    if args.cmd == "run":
        prepare_sandboxes(args.sandbox_root, force=False)
        api_key = _load_bailian_key()
        selected = []
        for sc_id, model, arm in ALL_18_CELLS:
            cid = f"{sc_id}__{model}__{arm}"
            if args.cells:
                if not any(cid == f or cid.startswith(f) or sc_id == f or arm == f for f in args.cells):
                    continue
            selected.append((sc_id, model, arm, cid))

        print(f"[RUN] Selected {len(selected)} cells | Starting global RMB: ¥{ledger.total_rmb():.4f} / ¥{ledger.global_cap_rmb:.2f}")
        for sc_id, model, arm, cid in selected:
            cdir = args.out_root / "cells" / cid
            res_file = cdir / "cell_result.json"
            if args.resume and res_file.exists():
                prev = json.loads(res_file.read_text(encoding="utf-8"))
                if prev.get("status") == "completed":
                    print(f"[SKIP] {cid} already completed (findings={len(prev.get('findings', []))}, rmb=¥{prev['proxy']['cell_rmb']:.4f})")
                    continue

            if ledger.total_rmb() >= ledger.global_cap_rmb - 0.10:
                print(f"[STOP] Global RMB cap approaching: ¥{ledger.total_rmb():.4f} / ¥{ledger.global_cap_rmb:.2f}")
                break

            sb = args.sandbox_root / SCENARIO_SPECS[sc_id]["sandbox_name"]
            print(f">>> Running {cid} (global before=¥{ledger.total_rmb():.4f}) ...", flush=True)
            if arm in ("v4_msprt", "v41_msprt", "v42_msprt"):
                r = run_arm_v4_msprt(
                    scenario_id=sc_id,
                    model=model,
                    sandbox=sb,
                    cell_dir=cdir,
                    api_key=api_key,
                    global_ledger=ledger,
                    cell_cap_rmb=args.cell_cap_rmb,
                    arm_label=arm,
                )
            elif arm == "opencode_native":
                r = run_arm_opencode(
                    scenario_id=sc_id,
                    model=model,
                    with_mcp_nav=False,
                    sandbox=sb,
                    cell_dir=cdir,
                    api_key=api_key,
                    global_ledger=ledger,
                    cell_cap_rmb=args.cell_cap_rmb,
                )
            elif arm == "opencode_mcp_nav8":
                r = run_arm_opencode(
                    scenario_id=sc_id,
                    model=model,
                    with_mcp_nav=True,
                    sandbox=sb,
                    cell_dir=cdir,
                    api_key=api_key,
                    global_ledger=ledger,
                    cell_cap_rmb=args.cell_cap_rmb,
                )
            elif arm == "claudecode_native":
                r = run_arm_claudecode(
                    scenario_id=sc_id,
                    model=model,
                    sandbox=sb,
                    cell_dir=cdir,
                    api_key=api_key,
                    global_ledger=ledger,
                    cell_cap_rmb=args.cell_cap_rmb,
                )
            else:
                raise ValueError(f"Unknown arm: {arm}")

            p = r["proxy"]
            print(
                f"<<< Done {cid}: status={r['status']} findings={len(r['findings'])} "
                f"reqs={p['forwarded_requests']} refused={p['refused_requests']} "
                f"in={p['total_in_tokens']} (cached={p['cached_in_tokens']}) out={p['out_tokens']} "
                f"cell_rmb=¥{p['cell_rmb']:.4f} global_rmb=¥{p['global_rmb_after']:.4f} time={r['wall_time_s']}s",
                flush=True,
            )
        return 0

    if args.cmd == "build_blind_packet":
        info = build_blind_audit_packet(args.out_root, args.sandbox_root)
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
