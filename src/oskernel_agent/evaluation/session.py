"""Resumable Bailian inference. Credentials never enter request records or errors."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import time
import tomllib
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

from ..engines.request_recorder import completion_summary
from ..paths import PROJECT_ROOT

DEFAULT_MODEL = "deepseek-v4.1-flash"
# Alibaba Cloud Bailian domestic models only (RMB per million tokens: uncached_in, cached_in, out).
RATES = {
    DEFAULT_MODEL: (2.0, 0.4, 8.0),
    "deepseek-v4-pro": (12.0, 2.4, 24.0),
    "deepseek-v3": (2.0, 0.5, 8.0),
    "deepseek-r1": (4.0, 1.0, 16.0),
    "qwen3.8-flash": (1.2, 0.25, 4.8),
    "qwen3.7-plus": (2.4, 0.48, 9.6),
    "qwen3.8-max": (12.0, 2.4, 36.0),
    "qwen4-max": (10.0, 2.0, 30.0),
    "qwen-plus": (0.8, 0.2, 2.0),
    "qwen-max": (2.4, 0.6, 9.6),
    "qwen-turbo": (0.3, 0.06, 0.6),
}
FOREIGN_MODEL_PREFIXES = ("gpt", "o1", "o3", "o4", "chatgpt", "gemini", "claude", "grok")
ENDPOINTS = {
    "https://token-plan.cn-beijing.maas.aliyuncs.com/compatible-mode/v1": "bailian_token_plan",
    "https://dashscope.aliyuncs.com/compatible-mode/v1": "bailian_payg",
}


def ensure_domestic_bailian_model(model: str) -> str:
    cleaned = (model or "").strip()
    low = cleaned.lower()
    if any(low.startswith(p) for p in FOREIGN_MODEL_PREFIXES):
        raise ValueError(
            f"生产内核评价系统仅使用阿里云百炼国产模型（当前传入 {cleaned}）；"
            "GPT/Gemini 仅限科研阶段独立事后审核脚本使用"
        )
    if cleaned not in RATES:
        raise ValueError(
            f"百炼模式仅支持已登记的阿里云国产模型：{', '.join(RATES)}"
        )
    return cleaned


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()


def _write(path: Path, value: dict):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, encoding="utf-8", delete=False) as f:
        json.dump(value, f, ensure_ascii=False)
    os.replace(f.name, path)


def tokens(usage):
    incoming = int(usage.get("prompt_tokens") or 0)
    outgoing = int(usage.get("completion_tokens") or 0)
    cached = int(
        (usage.get("prompt_tokens_details") or {}).get("cached_tokens")
        or usage.get("prompt_cache_hit_tokens")
        or 0
    )
    return Counter(
        input_tokens=incoming,
        cached_tokens=min(cached, incoming),
        output_tokens=outgoing,
        missing_usage=int(not incoming or not outgoing),
    )


def estimate(model: str, counts: Counter):
    uncached, cached, out = RATES[model]
    return round(
        (
            (counts["input_tokens"] - counts["cached_tokens"]) * uncached
            + counts["cached_tokens"] * cached
            + counts["output_tokens"] * out
        )
        / 1_000_000,
        6,
    )


class BailianSession:
    def __init__(self, out: Path, model: str | None = None, config: Path | None = None):
        try:
            api = tomllib.loads(
                (config or PROJECT_ROOT / "config.toml").read_text(encoding="utf-8")
            )["api"]
            endpoint = api["base_url"].strip().rstrip("/")
            key = api["key"].strip()
            cfg_model = str(api.get("model") or "").strip()
        except (ValueError, KeyError, TypeError, AttributeError, OSError):
            raise ValueError("无法读取 config.toml 中的阿里云百炼 [api] 配置") from None
        chosen_model = ensure_domestic_bailian_model(model or cfg_model or DEFAULT_MODEL)
        if not key or endpoint not in ENDPOINTS:
            raise ValueError("缺少阿里云百炼凭证或接入地址不在可信百炼端点列表")
        self._setup(out, endpoint, key, chosen_model)
        self.cache.mkdir(mode=0o700, parents=True, exist_ok=True)

    @classmethod
    def replay(cls, previous: Path):
        """Open an existing experiment without reading credentials or allowing network."""
        method = json.loads((previous / "evaluation.json").read_text(encoding="utf-8"))["method"]
        endpoint = next((k for k, v in ENDPOINTS.items() if v == method.get("channel")), None)
        if not endpoint:
            raise ValueError("复用目录中缺少受支持的阿里云百炼运行信息")
        chosen_model = ensure_domestic_bailian_model(str(method.get("model") or ""))
        session = cls.__new__(cls)
        session._setup(previous, endpoint, None, chosen_model)
        session.expected = method.get("response_sha256")
        session.packet_format = method.get("packet_format", "flat")
        return session

    def _setup(self, out, endpoint, key, model):
        self.endpoint, self._key, self.model = endpoint, key, model
        self.cache = out / "responses"
        self.lock = threading.Lock()
        self.counts = Counter()
        self.total = Counter()
        self.models = set()
        self.used = []
        self.expected = None
        self.digests = {}
        self.stopped = False

    def summary(self):
        return {
            "channel": ENDPOINTS[self.endpoint],
            "returned_models": sorted(self.models),
            "physical_requests": self.counts["attempts"],
            "replayed": self.counts["replayed"],
            "failed_attempts": self.counts["failed"],
            "usage": dict(self.total),
            "estimated_rmb": estimate(self.model, self.total),
            "new_estimated_rmb": estimate(self.model, self.counts),
            "rate_basis": "v50_RMB_per_million_tokens",
            "request_sha256": sorted(self.used),
            "response_sha256": dict(sorted(self.digests.items())),
        }

    def _post(self, body):
        req = urllib.request.Request(
            self.endpoint + "/chat/completions",
            data=json.dumps(body, ensure_ascii=False).encode(),
            method="POST",
            headers={"Authorization": "Bearer " + self._key, "Content-Type": "application/json"},
        )
        with urllib.request.build_opener(_NoRedirect()).open(req, timeout=150) as response:
            result = completion_summary(json.load(response))
        return {k: result[k] for k in ("content", "usage", "returned_models", "finish_reason")}

    def _record(self, key, status, result):
        record = {
            "at": time.time(),
            "sha256": key,
            "status": status,
            "response_sha256": digest(result) if status == 200 else None,
            "model": self.model,
            "usage": result.get("usage"),
            "finish_reason": result.get("finish_reason"),
            "returned_models": result.get("returned_models"),
        }
        with self.lock:
            self.counts["attempts"] += 1
            if status != 200:
                self.counts["failed"] += 1
            else:
                self.counts.update(tokens(result["usage"] or {}))
            with (self.cache.parent / "calls.jsonl").open("a", encoding="utf-8") as f:
                print(json.dumps(record, ensure_ascii=False), file=f)

    def complete(self, body):
        body = dict(body, model=self.model, stream=False, thinking={"type": "disabled"})
        raw = json.dumps([self.endpoint, body], ensure_ascii=False, sort_keys=True)
        if self._key and self._key in raw:
            raise ValueError("输入包含凭证，已停止发送")
        key = hashlib.sha256(raw.encode()).hexdigest()
        path = self.cache / (key + ".json")
        if path.exists():
            record = json.loads(path.read_text(encoding="utf-8"))
            if record["request"] != body or record["sha256"] != key:
                raise ValueError("模型复用记录与当前请求不符")
            result = record["response"]
            if record.get("response_sha256", digest(result)) != digest(result) or (
                self.expected is not None and self.expected.get(key) != digest(result)
            ):
                raise ValueError("模型回答摘要不符")
            with self.lock:
                self.counts["replayed"] += 1
        else:
            if not self._key:
                raise ValueError(f"离线复用缺少请求记录 {key}，未联网")
            for attempt in range(4):
                if self.stopped:
                    raise ValueError("本次百炼批次已暂停，可使用原命令续跑")
                result = {}
                try:
                    result = self._post(body)
                    status = 200
                except urllib.error.HTTPError as error:
                    status = error.code
                    error.close()
                except (OSError, ValueError, TypeError, AttributeError):
                    status = "transport_error"
                if self._key in json.dumps(result, ensure_ascii=False):
                    raise ValueError("模型响应包含凭证，已停止记录")
                self._record(key, status, result)
                if status == 200:
                    break
                if status not in {408, 429, 500, 502, 503, 504, "transport_error"} or attempt == 3:
                    self.stopped = True
                    raise ValueError(f"百炼请求失败（{status}），已保留完成记录，可续跑")
                time.sleep(2 ** (attempt + 1))
            _write(
                path,
                {
                    "sha256": key,
                    "request": body,
                    "response": result,
                    "response_sha256": digest(result),
                },
            )
        with self.lock:
            self.total.update(tokens(result["usage"] or {}))
            self.models.update(result["returned_models"])
            self.used.append(key)
            self.digests[key] = digest(result)
        return result
