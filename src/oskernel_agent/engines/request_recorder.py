"""Localhost recorder between OpenCode and an OpenAI-compatible chat API.

Experiments use it to see what actually entered the model input. The API key is
injected here, so OpenCode configs only hold a placeholder; headers are never logged.
"""

from __future__ import annotations

import gzip
import http.client
import json
import shutil
import socketserver
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_RETRYABLE = {429, 500, 502, 503, 504}


def _append(path: Path, lock: threading.Lock, record: dict) -> None:
    with lock:
        fresh = not path.exists()
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        if fresh:
            path.chmod(0o600)


def parse_stream(raw: bytes) -> dict:
    """Rebuild one chat completion from its SSE chunks."""
    content, reasoning, calls, usage, finish = [], [], {}, None, None
    model_ids = set()
    for line in raw.decode("utf-8", errors="replace").splitlines():
        data = line[5:].strip() if line.startswith("data:") else ""
        if not data or data == "[DONE]":
            continue
        try:
            chunk = json.loads(data)
        except ValueError:
            continue
        usage = chunk.get("usage") or usage
        if isinstance(chunk.get('model'), str):
            model_ids.add(chunk['model'])
        for choice in chunk.get("choices") or []:
            delta = choice.get("delta") or {}
            content.append(delta.get("content") or "")
            reasoning.append(delta.get("reasoning_content") or "")
            for call in delta.get("tool_calls") or []:
                slot = calls.setdefault(call.get("index", 0), {"id": None, "name": "", "arguments": ""})
                slot["id"] = call.get("id") or slot["id"]
                function = call.get("function") or {}
                slot["name"] += function.get("name") or ""
                slot["arguments"] += function.get("arguments") or ""
            finish = choice.get("finish_reason") or finish
    return {"content": "".join(content), "reasoning": "".join(reasoning),
            "tool_calls": [calls[i] for i in sorted(calls)], "usage": usage, "finish_reason": finish,
            "returned_models": sorted(model_ids)}


def completion_summary(response: dict) -> dict:
    choice = (response.get("choices") or [{}])[0]
    message = choice.get("message") or {}
    return {"content": message.get("content") or "", "reasoning": message.get("reasoning_content") or "",
            "tool_calls": [{"id": c.get("id"), "name": (c.get("function") or {}).get("name"),
                            "arguments": (c.get("function") or {}).get("arguments")}
                           for c in message.get("tool_calls") or []],
            "usage": response.get("usage"), "finish_reason": choice.get("finish_reason"),
            "returned_models": [response['model']] if isinstance(response.get('model'), str) else []}


def complete(upstream: str, api_key: str, body: dict, timeout: int = 900, attempts: int = 8) -> dict:
    """One non-streaming completion with retries for transient failures."""
    data = json.dumps(dict(body, stream=False), ensure_ascii=False).encode()
    error = "not attempted"
    for attempt in range(attempts):
        request = urllib.request.Request(
            upstream.rstrip("/") + "/chat/completions", data=data, method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return completion_summary(json.load(response))
        except urllib.error.HTTPError as exc:
            error = f"HTTP {exc.code}: {exc.read()[:500].decode('utf-8', errors='replace')}"
            if exc.code not in _RETRYABLE:
                break
        except (OSError, ValueError) as exc:
            error = f"{type(exc).__name__}: {exc}"
        time.sleep(min(60, 5 * 2 ** attempt))
    return {"error": error}


class RecordingProxy:
    """Forward POSTs to `upstream`, logging bodies to requests.jsonl/responses.jsonl.

    `label` tags subsequent requests (e.g. main task vs. probe) for later analysis.
    """

    def __init__(self, upstream: str, api_key: str, directory: Path, timeout: int = 900, *, budget=None,
                 unix_socket: Path | None = None):
        self.upstream = upstream.rstrip("/")
        self.label = "unlabeled"
        directory.mkdir(parents=True, exist_ok=True)
        self.requests = directory / "requests.jsonl"
        self.responses = directory / "responses.jsonl"
        self._lock = threading.Lock()
        self._seq = 0
        self.recording_errors = 0
        self.budget = budget
        self._budget_segment = uuid.uuid4().hex
        proxy = self

        def record_log(path, record):
            text = json.dumps(record, ensure_ascii=False)
            if api_key:
                text = text.replace(api_key, '[redacted]')
            try:
                _append(path, proxy._lock, json.loads(text))
            except OSError:
                proxy.recording_errors += 1

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                if unix_socket is not None:
                    length = self.headers.get("Content-Length", "")
                    if self.path != '/chat/completions' or not length.isdecimal() or not 0 < int(length) <= 16_000_000:
                        self.send_error(400, 'Expected a bounded chat request')
                        return
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                with proxy._lock:
                    proxy._seq += 1
                    seq = proxy._seq
                label = self.headers.get("X-Request-Label") or proxy.label
                try:
                    payload = json.loads(body)
                except ValueError:
                    payload = None
                record_log(proxy.requests, {"seq": seq, "label": label, "path": self.path,
                                                      "time": time.time(), "body": payload})
                record = {"seq": seq, "label": label}
                reservation = None
                if proxy.budget is not None:
                    from .request_budget import BudgetRefused
                    try:
                        if proxy.recording_errors:
                            raise BudgetRefused('recording_unavailable')
                        reservation = proxy.budget.reserve(payload, f'{proxy._budget_segment}:{seq}')
                        record.update(budget_request_id=reservation, forwarded=True)
                    except (BudgetRefused, OSError, ValueError) as exc:
                        # 402 is non-retryable in the client helper; never turn
                        # a budget denial into a 429/5xx retry loop.
                        record.update(
                            status=402,
                            forwarded=False,
                            error='request_budget_refused',
                            budget_reason=str(exc),
                        )
                        record_log(proxy.responses, record)
                        self.send_error(402, f'request budget unavailable or exhausted ({exc})')
                        return
                raw = b""
                try:
                    try:
                        request = urllib.request.Request(
                            proxy.upstream + self.path, data=body, method="POST",
                            headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}",
                                     "Accept": self.headers.get("Accept", "*/*")})
                        for attempt in range(3):
                            try:
                                upstream = urllib.request.urlopen(request, timeout=timeout)
                                break
                            except urllib.error.HTTPError:
                                raise
                            except urllib.error.URLError as exc:
                                # Only retry TCP ConnectionRefusedError (zero HTTP bytes left client;
                                # impossible for the upstream provider to have processed or billed tokens).
                                if isinstance(exc.reason, ConnectionRefusedError) and attempt < 2:
                                    record["connect_retries"] = attempt + 1
                                    time.sleep(0.5 * (attempt + 1))
                                    continue
                                raise
                    except urllib.error.HTTPError as exc:
                        raw = exc.read()
                        record.update(status=exc.code, error=raw[:2000].decode("utf-8", errors="replace"))
                        self.send_response(exc.code)
                        self.send_header("Content-Type", exc.headers.get("Content-Type", "application/json"))
                        self.end_headers()
                        self.wfile.write(raw)
                        return
                    except (OSError, ValueError) as exc:
                        record.update(status=502, error=f"{type(exc).__name__}: {exc}")
                        self.send_error(502, "upstream unavailable")
                        return
                    with upstream:
                        kind = upstream.headers.get("Content-Type", "application/json")
                        record['status'] = upstream.status
                        client_open = True
                        try:
                            self.send_response(upstream.status)
                            self.send_header("Content-Type", kind)
                            self.end_headers()
                        except OSError:
                            client_open = False
                        try:
                            while chunk := upstream.read1(65536):
                                raw += chunk
                                if client_open:
                                    try:
                                        self.wfile.write(chunk)
                                        self.wfile.flush()
                                    except OSError:
                                        client_open = False
                        except (OSError, http.client.HTTPException) as exc:
                            record['transport_error'] = type(exc).__name__
                        if upstream.length not in (None, 0):
                            record['transport_error'] = 'IncompleteHTTPBody'
                    if 'event-stream' in kind:
                        record['stream_complete'] = any(line.strip() == b'data: [DONE]'
                                                        for line in raw.splitlines())
                    try:
                        record.update(parse_stream(raw) if "event-stream" in kind
                                      else completion_summary(json.loads(raw)))
                    except (ValueError, TypeError, AttributeError, IndexError):
                        record["error"] = raw[:2000].decode("utf-8", errors="replace")
                finally:
                    # A disconnect or malformed response must not erase the
                    # pending reservation, usage, or failed-response receipt.
                    if reservation is not None:
                        try:
                            usage_complete = (not record.get('transport_error') and not record.get('error')
                                              and record.get('stream_complete', True))
                            proxy.budget.settle(reservation, record.get('usage') if usage_complete else None,
                                                'http_' + str(record.get('status', 'unknown')))
                        except (OSError, ValueError):
                            record['budget_settlement_error'] = True
                    record_log(proxy.responses, record)

        self._socket_path = unix_socket
        if unix_socket is None:
            self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        else:
            if budget is None:
                raise ValueError('The study socket requires a request budget')
            # One study arm owns this socket. OpenCode can send its title and
            # report requests together. Settle the first bounded reservation
            # before deciding whether the next request fits the same ledger.
            self._server = socketserver.UnixStreamServer(str(unix_socket), Handler)
            unix_socket.chmod(0o600)
        if budget is not None:
            # Finish active settlements before the caller compresses receipts.
            # Each upstream read remains bounded by the configured timeout.
            self._server.daemon_threads = False
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        if self._socket_path is not None:
            raise ValueError('The study endpoint is a Unix socket')
        return f"http://127.0.0.1:{self._server.server_port}"

    def __enter__(self) -> "RecordingProxy":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
        if self._socket_path is not None:
            self._socket_path.unlink(missing_ok=True)


def compress_logs(directory: Path) -> None:
    """Request bodies repeat the whole context each turn; gzip them once the run ends."""
    for name in ("requests.jsonl", "responses.jsonl"):
        path = directory / name
        if path.exists():
            target = path.with_name(name + ".gz")
            with path.open("rb") as src, gzip.open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            target.chmod(0o600)
            path.unlink()


def load_records(directory: Path) -> list[dict]:
    """Requests joined with their responses, in send order."""
    def read(path: Path) -> list[dict]:
        if not path.exists() and path.with_name(path.name + ".gz").exists():
            with gzip.open(path.with_name(path.name + ".gz"), "rt", encoding="utf-8") as f:
                text = f.read()
        else:
            text = path.read_text(encoding="utf-8") if path.exists() else ""
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    responses = {r["seq"]: r for r in read(directory / "responses.jsonl")}
    return [dict(r, response=responses.get(r["seq"])) for r in read(directory / "requests.jsonl")]
