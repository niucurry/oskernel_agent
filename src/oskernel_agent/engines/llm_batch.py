"""
LLM batch dispatcher: 并发 OpenCode 子进程 + JSON 校验 + 单次重试 + 文件缓存。

调用方（tree_builder）只关心三件事：
  - 用 OpenCode 跑一个 batch 任务，写 JSON 到指定路径
  - 失败 batch 重试一次（并触发 json_repair 兜底）
  - 多个 batch 之间可并发调度；OpenCode CLI 默认隔离 data/state 目录以避开本地 SQLite 锁

缓存策略：键由调用方算好（基于文件 mtime/size + prompt_version），命中则跳过 LLM。
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import atexit
from contextlib import contextmanager, nullcontext
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from .validation_execution import ExecutionCases

from oskernel_agent.paths import PROJECT_ROOT, SOURCE_ROOT


def _safe_exists(path: Path) -> bool:
    try:
        return path.exists()
    except OSError:
        return False

def _find_opencode() -> str:
    import shutil

    def _prefer_real_exe(path: Path) -> Path:
        # npm 全局 shim（opencode.cmd/.ps1/无扩展名）经 subprocess 调用时会走 cmd.exe，
        # 导致 prompt 里的 shell 元字符（如 severity "low|medium|high" 的 `|`）被 cmd
        # 当成管道符执行 → "'medium' is not recognized"，opencode 直接 255 失败。
        # 真实 opencode.exe 与 shim 同前缀，直接用它可绕过 cmd 解析。
        if path.suffix.lower() == ".exe":
            return path
        exe = path.parent / "node_modules" / "opencode-ai" / "bin" / "opencode.exe"
        return exe if _safe_exists(exe) else path

    for c in [
        Path.home() / "AppData" / "Roaming" / "npm" / "node_modules" / "opencode-ai" / "bin" / "opencode.exe",
        Path.home() / ".local" / "bin" / "opencode",
        Path.home() / "AppData" / "Roaming" / "npm" / "opencode",
        Path.home() / "AppData" / "Roaming" / "npm" / "opencode.cmd",
    ]:
        if _safe_exists(c):
            return str(_prefer_real_exe(c))
    found = shutil.which("opencode")
    if found:
        return str(_prefer_real_exe(Path(found)))
    return "opencode"

_OPENCODE = _find_opencode()
_DEFAULT_CONCURRENCY = 4
_WINDOWS_SAFE_MESSAGE_LIMIT = 20_000
_OPENCODE_RUN_LOCK = threading.Lock()
_OPENCODE_ISOLATION_RUN_ID = f"{os.getpid()}-{uuid.uuid4().hex}"
_OPENCODE_DATA_ROOT: Path | None = None
_OPENCODE_DATA_ROOT_REGISTERED = False
_OPENCODE_DATA_ROOT_LOCK = threading.Lock()


def opencode_isolated_data_enabled() -> bool:
    raw = os.environ.get("AGENT_OPENCODE_ISOLATED_DATA", "").strip().lower()
    if raw in ("0", "false", "no", "off"):
        return False
    if raw in ("1", "true", "yes", "on"):
        return True
    return True


def opencode_serial_enabled() -> bool:
    raw = os.environ.get("AGENT_OPENCODE_SERIAL", "").strip().lower()
    if raw in ("0", "false", "no", "off"):
        return False
    if raw in ("1", "true", "yes", "on"):
        return True
    if opencode_isolated_data_enabled():
        return False
    # OpenCode keeps mutable state in a single local SQLite DB. Parallel CLI
    # processes can fail with "database is locked", so serialize by default.
    return True


def _opencode_source_data_dir() -> Path:
    raw = os.environ.get("AGENT_OPENCODE_SOURCE_DATA_DIR", "").strip()
    if raw:
        return Path(raw)
    return PROJECT_ROOT / "data" / "opencode" / "data" / "opencode"


def _opencode_source_config_dir() -> Path:
    raw = os.environ.get("AGENT_OPENCODE_SOURCE_CONFIG_DIR", "").strip()
    if raw:
        return Path(raw)
    return PROJECT_ROOT / "data" / "opencode" / "config" / "opencode"


def _cleanup_opencode_data_root(path: Path) -> None:
    if os.environ.get("AGENT_OPENCODE_KEEP_DATA", "").strip().lower() in ("1", "true", "yes", "on"):
        return
    try:
        shutil.rmtree(path, ignore_errors=True)
    except OSError:
        pass


def _opencode_isolated_root() -> Path:
    global _OPENCODE_DATA_ROOT, _OPENCODE_DATA_ROOT_REGISTERED
    with _OPENCODE_DATA_ROOT_LOCK:
        if _OPENCODE_DATA_ROOT is not None:
            return _OPENCODE_DATA_ROOT

        raw = os.environ.get("AGENT_OPENCODE_DATA_ROOT", "").strip()
        if raw:
            root = Path(raw)
        else:
            root = (
                Path(tempfile.gettempdir())
                / "oskernel_agent"
                / "opencode-data"
                / _OPENCODE_ISOLATION_RUN_ID
            )
        root.mkdir(parents=True, exist_ok=True)
        _OPENCODE_DATA_ROOT = root

        if not raw and not _OPENCODE_DATA_ROOT_REGISTERED:
            atexit.register(_cleanup_opencode_data_root, root)
            _OPENCODE_DATA_ROOT_REGISTERED = True
        return root


def _safe_path_part(text: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", text).strip("._-")
    digest = hashlib.sha1(text.encode("utf-8", errors="replace")).hexdigest()[:10]
    return f"{cleaned[:48] or 'batch'}-{digest}"


def _prepare_opencode_data_home(task: "BatchTask") -> Path:
    root = _opencode_isolated_root() / _safe_path_part(task.batch_id)
    data_home = root / "data"
    state_home = root / "state"
    config_home = root / "config"
    opencode_data = data_home / "opencode"
    opencode_config = config_home / "opencode"
    opencode_data.mkdir(parents=True, exist_ok=True)
    state_home.mkdir(parents=True, exist_ok=True)
    opencode_config.mkdir(parents=True, exist_ok=True)

    source_auth = _opencode_source_data_dir() / "auth.json"
    target_auth = opencode_data / "auth.json"
    if _safe_exists(source_auth) and not _safe_exists(target_auth):
        try:
            shutil.copy2(source_auth, target_auth)
        except OSError as e:
            _log(f"[llm_batch] 复制 OpenCode auth.json 失败：{e}")
    for filename in ("opencode.json", "opencode.jsonc"):
        source_config = _opencode_source_config_dir() / filename
        target_config = opencode_config / filename
        if _safe_exists(source_config) and not _safe_exists(target_config):
            try:
                shutil.copy2(source_config, target_config)
            except OSError as e:
                _log(f"[llm_batch] 复制 OpenCode {filename} 失败：{e}")
    return root


def _opencode_lock_file() -> Path:
    raw = os.environ.get("AGENT_OPENCODE_LOCK_FILE", "").strip()
    if raw:
        return Path(raw)
    base = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
    return Path(base) / "oskernel_agent" / "opencode-run.lock"


@contextmanager
def _opencode_run_guard():
    if not opencode_serial_enabled():
        yield
        return

    with _OPENCODE_RUN_LOCK:
        lock_path = _opencode_lock_file()
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with lock_path.open("a+b") as lock_f:
            if os.name == "nt":
                import msvcrt

                while True:
                    try:
                        lock_f.seek(0)
                        msvcrt.locking(lock_f.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        time.sleep(0.25)
                try:
                    yield
                finally:
                    lock_f.seek(0)
                    msvcrt.locking(lock_f.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)


def _opencode_env(task: "BatchTask") -> dict:
    env = os.environ.copy()
    src_root = str(SOURCE_ROOT)
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        src_root
        if not existing_pythonpath
        else src_root + os.pathsep + existing_pythonpath
    )
    if task.repo_path is not None:
        env["OSKERNEL_AGENT_REPO_PATH"] = str(Path(task.repo_path).resolve())
    if os.environ.get('AGENT_EXPERIMENT_OUTPUT_PATH') == '1':
        env['OSKERNEL_AGENT_OUTPUT_PATH'] = str(task.output_path.resolve())
    if opencode_isolated_data_enabled() and not task.runtime_env:
        isolated_root = _prepare_opencode_data_home(task)
        env["XDG_DATA_HOME"] = str(isolated_root / "data")
        env["XDG_STATE_HOME"] = str(isolated_root / "state")
        env["XDG_CONFIG_HOME"] = str(isolated_root / "config")
    local_bin = str(Path.home() / ".local" / "bin")
    if local_bin not in env.get("PATH", ""):
        env["PATH"] = local_bin + os.pathsep + env.get("PATH", "")
    # 为每个 worker 隔离 session
    env["OPENCODE_SESSION_ID"] = uuid.uuid4().hex
    env.update(task.runtime_env)
    budget = os.environ.get('AGENT_CLAIM_REVIEW_OUTPUT_TOKENS', '').strip()
    if task.agent_name == 'os-kernel-claim-review' and budget and _measure_review():
        if not opencode_isolated_data_enabled() or task.runtime_env:
            raise ValueError('复核输出预算覆盖需要独立 OpenCode 数据目录')
        maximum = int(budget)
        if not 1024 <= maximum <= 65536:
            raise ValueError('复核输出 token 上限必须为 1024–65536')
        config_path = Path(env['XDG_CONFIG_HOME']) / 'opencode' / 'opencode.json'
        if config_path.with_suffix('.jsonc').exists():
            raise ValueError('复核输出预算覆盖仅支持独立目录内单一 opencode.json 配置')
        cfg = json.loads(config_path.read_text(encoding='utf-8'))
        model = (cfg.get('agent', {}).get(task.agent_name) or {}).get('model') or cfg.get('model')
        if not model or '/' not in model:
            raise ValueError('复核输出预算需要明确的 provider/model 配置')
        provider, name = model.split('/', 1)
        limits = cfg['provider'][provider]['models'][name]['limit']
        if maximum >= limits['context']:
            raise ValueError('复核输出预算必须小于模型上下文上限')
        limits['output'] = maximum
        config_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding='utf-8')
        config_path.chmod(0o600)
        task.invocation_outcome['output_token_limit'] = maximum
    return env


def get_concurrency() -> int:
    raw = os.environ.get("AGENT_LLM_CONCURRENCY", "").strip()
    if not raw:
        return _DEFAULT_CONCURRENCY
    try:
        n = int(raw)
        return max(1, min(n, 16))
    except ValueError:
        return _DEFAULT_CONCURRENCY


def cache_disabled() -> bool:
    return os.environ.get("AGENT_TREE_NO_CACHE", "").strip().lower() in ("1", "true", "yes")


# 缓存 I/O

def cache_key(*parts: str) -> str:
    h = hashlib.sha1()
    for p in parts:
        h.update(p.encode("utf-8", errors="replace"))
        h.update(b"\x1f")
    return h.hexdigest()


def cache_read(cache_dir: Path, key: str) -> dict | None:
    if cache_disabled():
        return None
    p = cache_dir / f"{key}.json"
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def cache_write(cache_dir: Path, key: str, data: dict) -> None:
    if cache_disabled():
        return
    cache_dir.mkdir(parents=True, exist_ok=True)
    target = cache_dir / f"{key}.json"
    # 原子写：先写临时文件再 os.replace，避免并发覆盖/崩溃留下半个 JSON。
    tmp = cache_dir / f".{key}.{os.getpid()}.tmp"
    try:
        tmp.write_text(
            json.dumps(data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


# OpenCode 调用

class RecallSource(Protocol):
    """Trusted evaluator input for a configuration-specific source experiment."""

    def inventory(self, repo: Path) -> list[dict]: ...

    def prepare(self, repo: Path, targets: list[dict], destination: Path, *, positions: tuple[str, ...]) -> dict: ...


@dataclass
class BatchTask:
    """单个 LLM batch 任务的描述。"""
    batch_id: str
    agent_name: str
    user_request: str       # 完整的 user message（含 output_path 指令）
    output_path: Path       # LLM 必须 write_report 到这个路径
    cache_dir: Path
    cache_key: str
    # 描述报告要求每次完整重生成时设为 False：既不读取，也不写入文件缓存。
    cache_enabled: bool = True
    fallback: dict = field(default_factory=dict)  # 失败兜底返回
    repo_path: Path | None = None
    # 写缓存前对 parsed 做增补（如把 agent 落盘的 HTML 正文读进 parsed），
    # 使正文随 JSON 一起进缓存，缓存命中时也能拿到完整正文。
    enrich: Callable[[dict], dict] | None = None
    # 缓存准入校验。用于拒绝结构合法但不满足交付约束（如残留英文正文）的结果；
    # 同时会校验旧缓存，避免一次异常输出被长期复用。
    # 返回值约定：True/None 通过；False 拒绝；str 拒绝且给出原因，
    # 原因会追加进重试请求（知情重试，避免模型重复同样的错误）。
    cache_validator: Callable[[dict], bool | str | None] | None = None
    # 大体积只读输入通过 OpenCode --file 附加，避免 Windows 命令行 32767 字符上限。
    input_files: tuple[Path, ...] = ()
    # Collect host events for native and MCP tools alike. Shared with retry tasks,
    # but each invocation has a separate receipt; consumers use only the last run.
    audit_source_reads: bool = False
    read_audit_runs: list[dict] = field(default_factory=list, repr=False)
    # Track the accepted result, which may precede a later failed retry.
    result_read_audit: dict | None = field(default=None, repr=False)
    read_repair_rounds: int = 0
    read_evidence: dict = field(default_factory=dict, repr=False)
    required_source_ranges: list[dict] = field(default_factory=list, repr=False)
    # Evaluator-owned snapshot, never populated from model output.
    evidence_plan: dict | None = field(default=None, repr=False)
    evaluation_assertions_enabled: bool = False
    runtime_env: dict = field(default_factory=dict, repr=False)
    recall_runs: list[dict] = field(default_factory=list, repr=False)
    recall_evidence: dict = field(default_factory=dict, repr=False)
    recall_budget: dict = field(default_factory=dict, repr=False)
    invocation_outcome: dict = field(default_factory=dict, repr=False)
    # Repo-relative files the task covers; unmarked recall controls are drawn from them.
    recall_scope: tuple[str, ...] = ()
    recall_source: RecallSource | None = field(default=None, repr=False)
    # Only evaluator-selected public task premises may be passed to independent reviewers.
    review_input_files: tuple[Path, ...] = ()
    shared_read_repair_budget: bool = False
    # None preserves the fixed review protocol used by study baselines.
    validation_budget: int | None = None
    retry_generation: bool = True
    execution_cases: ExecutionCases | None = field(default=None, repr=False)


_print_lock = threading.Lock()
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _log(msg: str) -> None:
    with _print_lock:
        print(msg, file=sys.stderr, flush=True)


def _delivery_verdict(task: BatchTask, value: dict) -> bool | str | None:
    """取交付校验判定；validator 缺失视为通过。"""
    if task.cache_validator is None:
        return True
    return task.cache_validator(value)


def _delivery_valid(verdict: bool | str | None) -> bool:
    """True/None 通过；False 或错误字符串拒绝。"""
    return verdict is True or verdict is None


def _delivery_reason(task: BatchTask, value: dict) -> str | None:
    """取校验失败原因（validator 返回非空 str 时）；无原因返回 None（盲重试）。"""
    verdict = _delivery_verdict(task, value)
    return verdict if isinstance(verdict, str) and verdict else None


def _retry_task(task: BatchTask, reason: str | None) -> BatchTask:
    """知情重试：把上次交付校验的失败原因追加进重试请求。

    盲重试（原 prompt 原样重跑）是「两次漂移一致」的根源——模型不知道上次
    为何被拒，只会重复同样的错误；附带具体原因后，模型能针对约束修正。
    无原因时原样返回，保持既有行为。
    """
    if not reason:
        return task
    return replace(
        task,
        user_request=(
            task.user_request
            + "\n\n【上次输出未通过交付校验】\n"
            + reason
            + "\n请针对以上原因修正后，重新生成完整结果并写到 output_path。"
        ),
    )


def _tail_text(text: str, limit: int = 2000) -> str:
    text = _ANSI_RE.sub("", text or "").strip()
    if len(text) <= limit:
        return text
    return "...<truncated>...\n" + text[-limit:]


_JSON_CLAIM_RE = re.compile(r"[`'\"]?[\w./\\-]+\.jsonl?", re.IGNORECASE)


def _json_repair_worthwhile(raw: str, written: list, ok: bool) -> bool:
    """纯聊天输出不值得再花一次 json_repair 调用；任一条件满足才修复，绝不误伤：
      - 有落盘内容（written 非空）→ 定向修复；
      - output_path 已存在（ok）→ 修复损坏文件；
      - stdout 含 JSON 字面量 { 或声明写盘的 *.json 文件名 → 可能可回收。
    """
    return bool(written) or ok or "{" in raw or _JSON_CLAIM_RE.search(raw)


def _opencode_message(text: str) -> str:
    # OpenCode 1.17.x on Windows drops or truncates multiline positional messages.
    return re.sub(r"[\r\n]+", " ", text).strip()


def _stdin_prompt_path(task: BatchTask) -> Path | None:
    structured_audit = task.audit_source_reads and any(c in task.user_request for c in ('"', '\n', '\r'))
    if not structured_audit and len(_opencode_message(task.user_request)) <= _WINDOWS_SAFE_MESSAGE_LIMIT:
        return None
    safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "-", task.batch_id)[:80] or "batch"
    return task.output_path.parent / f".{safe_id}.prompt.txt"


def _opencode_command(task: BatchTask) -> list[str]:
    """构造不会超过 Windows CreateProcess 长度上限的 OpenCode 命令。"""
    message = _opencode_message(task.user_request)
    input_files = [Path(path).resolve() for path in task.input_files]
    prompt_path = _stdin_prompt_path(task)
    if prompt_path is not None:
        prompt_path.parent.mkdir(parents=True, exist_ok=True)
        prompt_path.write_text(task.user_request, encoding="utf-8")
        # OpenCode renders --file text through read, truncating a JSON line at
        # 2,000 characters. Its noninteractive stdin accepts the original text.
        message = "请按以下完整任务说明执行。"
        _log(
            f"[llm_batch] {task.batch_id} 任务说明使用标准输入："
            f"{len(task.user_request)} 字符"
        )

    cmd = [_OPENCODE, "run", "--agent", task.agent_name]
    if task.audit_source_reads:
        cmd.extend(["--format", "json"])
    cmd.append(message)
    for input_file in input_files:
        cmd.extend(["--file", str(input_file)])
    return cmd


def _iter_json_objects(text: str):
    decoder = json.JSONDecoder()
    clean = _ANSI_RE.sub("", text or "")
    for i, ch in enumerate(clean):
        if ch != "{":
            continue
        try:
            obj, _ = decoder.raw_decode(clean[i:])
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            yield obj


def _safe_tool_write(task: BatchTask, raw_path: str, content) -> Path | None:
    """按 write_report 参数落盘；成功返回实际写入的绝对路径，失败返回 None。"""
    if content is None:
        return None
    raw_path = html.unescape(str(raw_path or "")).strip().strip('"')
    if not raw_path:
        return None

    target = Path(raw_path)
    if not target.is_absolute():
        target = task.output_path.parent / target
    try:
        resolved_target = target.resolve()
        allowed_root = task.output_path.parent.resolve()
        resolved_target.relative_to(allowed_root)
    except (OSError, ValueError):
        _log(f"[llm_batch] 忽略越界写入请求：{target}")
        return None

    if not isinstance(content, str):
        content = json.dumps(content, ensure_ascii=False, indent=2)
    content = html.unescape(content)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    _log(f"[llm_batch] 从 stdout 兜底写入：{target}（{len(content)} 字符）")
    return resolved_target


def _tool_params_from_json(obj: dict) -> tuple[str, str] | None:
    candidates = []
    if isinstance(obj.get("tool"), dict):
        candidates.append(obj["tool"].get("parameters") or {})
    if isinstance(obj.get("parameters"), dict):
        candidates.append(obj["parameters"])
    candidates.append(obj)

    for params in candidates:
        if not isinstance(params, dict):
            continue
        content = params.get("content")
        path = (
            params.get("output_path")
            or params.get("path")
            or params.get("file_path")
        )
        if path and content is not None:
            return str(path), content
    return None


def _extract_tag_value(body: str, names: tuple[str, ...]) -> str | None:
    for name in names:
        m = re.search(
            rf"<{name}\b[^>]*>(.*?)</{name}>",
            body,
            flags=re.IGNORECASE | re.DOTALL,
        )
        if m:
            return m.group(1).strip()
    return None


def _materialize_stdout_writes(task: BatchTask, stdout: str) -> list[Path]:
    """把模型输出中的伪工具调用/裸 JSON 兜底落盘。

    正常路径仍然依赖 MCP write_report。该函数只处理 OpenCode/模型偶发把
    tool call 当文本输出的情况，避免报告生成因为未落盘而退回 fallback。
    返回本次实际落盘的文件路径列表，供调用方在 output_path 缺失时找回
    模型写到别名路径的 JSON（如 .verdict.json）。
    """
    if not stdout:
        return []

    wrote: list[Path] = []
    clean = _ANSI_RE.sub("", stdout or "")

    def _record(written: Path | None) -> None:
        if written is not None:
            wrote.append(written)

    # 优先：整段 stdout 就是一个顶层 JSON 对象（报告对象）。只有这个"顶层对象"
    # 才允许写回 task.output_path；嵌套 dict 绝不写回报告路径，避免污染已落盘报告。
    try:
        top = json.loads(clean)
    except json.JSONDecodeError:
        top = None
    if isinstance(top, dict):
        params = _tool_params_from_json(top)
        if params is not None:
            path, content = params
            _record(_safe_tool_write(task, path, content))
        elif any(k in top for k in (
            "modules", "dimensions", "score_total", "summary", "stages"
        )):
            _record(_safe_tool_write(
                task,
                str(task.output_path),
                json.dumps(top, ensure_ascii=False, indent=2),
            ))

    # 扫描嵌套 JSON：只认带显式 output_path 的工具调用，不再把嵌套 magic-key 对象写盘。
    for obj in _iter_json_objects(stdout):
        if obj is top:
            continue
        params = _tool_params_from_json(obj)
        if params is not None:
            path, content = params
            _record(_safe_tool_write(task, path, content))

    for m in re.finditer(
        r"<(?P<tag>write_report|write_to_file|WriteToFile)\b[^>]*>"
        r"(?P<body>.*?)</(?P=tag)>",
        clean,
        flags=re.IGNORECASE | re.DOTALL,
    ):
        body = m.group("body")
        content = _extract_tag_value(body, ("content",))
        path = _extract_tag_value(body, ("output_path", "path", "file_path"))
        if path and content is not None:
            _record(_safe_tool_write(task, path, content))

    for m in re.finditer(
        r"<[^>]*invoke\b[^>]*name=[\"'](?P<tool>write_report|write_to_file)[\"'][^>]*>"
        r"(?P<body>.*?)</[^>]*invoke>",
        clean,
        flags=re.IGNORECASE | re.DOTALL,
    ):
        params: dict[str, str] = {}
        for p in re.finditer(
            r"<[^>]*parameter\b[^>]*name=[\"'](?P<name>[^\"']+)[\"'][^>]*>"
            r"(?P<value>.*?)</[^>]*parameter>",
            m.group("body"),
            flags=re.IGNORECASE | re.DOTALL,
        ):
            params[p.group("name")] = p.group("value").strip()
        content = params.get("content")
        path = params.get("output_path") or params.get("path") or params.get("file_path")
        if path and content is not None:
            _record(_safe_tool_write(task, path, content))

    return wrote


def _record_source_reads(task: BatchTask, stdout: str, returncode: int | None) -> None:
    if not task.audit_source_reads:
        return
    from ..analysis.read_audit import persist_read_audit

    run_id = uuid.uuid4().hex
    # Report jobs remove their working directories after successful delivery.
    # Receipts must live outside those directories, and outside isolated XDG data.
    root = Path(os.environ.get("AGENT_READ_AUDIT_DIR") or PROJECT_ROOT / "data" / "read_audit")
    target = f"{task.repo_path}:{task.output_path.resolve()}"
    target_key = hashlib.sha256(target.encode()).hexdigest()[:16]
    directory = root / target_key / _safe_path_part(task.batch_id) / run_id
    try:
        if task.repo_path is None:
            raise ValueError("读取审计缺少 repo_path")
        audit = persist_read_audit(
            stdout, task.repo_path, directory,
            batch_id=task.batch_id, run_id=run_id, returncode=returncode,
        )
    except (OSError, ValueError, TypeError) as exc:
        # Audit failure must never silently turn into a zero-read claim.
        audit = {"stream_status": "unknown", "run_id": run_id,
                 "batch_id": task.batch_id, "reason": f"audit_failed: {exc}"}
        _log(f"[llm_batch] {task.batch_id} 读取审计失败：{exc}")
    task.read_audit_runs.append(audit)


def _run_opencode_once(task: BatchTask, timeout: int) -> tuple[bool, str, list[Path]]:
    from .recall_check import enabled, run_once
    if enabled(task):
        return run_once(task, timeout, _run_opencode_once_raw)
    return _run_opencode_once_raw(task, timeout)


def _run_process(cmd: list[str], *, timeout: int, stdin=subprocess.DEVNULL, **kwargs) -> subprocess.CompletedProcess:
    """subprocess.run, but a timeout kills the whole process group.

    The `opencode` launcher is a node script that spawns the native binary; killing
    only the launcher leaves the binary (and its MCP servers) running as orphans.
    """
    options = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
                   errors="replace", stdin=stdin, **kwargs)
    if os.name == "nt":
        return subprocess.run(cmd, timeout=timeout, **options)
    with subprocess.Popen(cmd, start_new_session=True, **options) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except BaseException as exc:
            import signal
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            stdout, stderr = proc.communicate()
            if isinstance(exc, subprocess.TimeoutExpired):
                raise subprocess.TimeoutExpired(cmd, timeout, output=stdout, stderr=stderr) from None
            raise
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)


def _measure_review() -> bool:
    return os.environ.get('AGENT_RECALL_CHECK') == '1' or os.environ.get('AGENT_MEASURE_CLAIM_REVIEW') == '1'


def _record_review_outcome(task: BatchTask, stdout: str, returncode: int | None, failure: str = '') -> None:
    if task.agent_name != 'os-kernel-claim-review' or not _measure_review():
        return
    from ..analysis.read_audit import parse_events
    events, invalid = parse_events(stdout)
    sessions = sorted({e['sessionID'] for e in events})
    finished = [e['part'].get('reason') for e in events if e['type'] == 'step_finish']
    reason = finished[-1] if finished else None
    if failure:
        status = failure
    elif invalid or len(sessions) != 1:
        status = 'unknown'
    elif reason == 'length':
        status = 'length_limit'
    elif any(e['type'] == 'error' for e in events) or returncode not in (0, 1):
        status = 'process_error'
    else:
        status = 'completed' if reason == 'stop' else 'incomplete'
    task.invocation_outcome.update(status=status, finish_reason=reason, returncode=returncode,
                                   session_ids=sessions, invalid_event_lines=invalid)


def _run_opencode_once_raw(task: BatchTask, timeout: int) -> tuple[bool, str, list[Path]]:
    """跑一次 OpenCode 子进程。

    返回 (是否产生了 output_path 文件, stdout, 本次实际落盘的文件路径)。
    第三项用于 output_path 缺失时找回模型写到别名路径的 JSON。
    """
    cmd = _opencode_command(task)
    environment = _opencode_env(task)
    temporary = None
    dependencies = None
    if os.environ.get('AGENT_RECALL_CHECK') == '1' and not task.runtime_env:
        temporary = Path(tempfile.mkdtemp(prefix='oskernel-invocation-'))
        environment['TMPDIR'] = str(temporary)
        if opencode_isolated_data_enabled():
            dependencies = Path(environment['XDG_CONFIG_HOME']) / 'opencode' / 'node_modules'
    try:
        prompt_path = _stdin_prompt_path(task)
        with _opencode_run_guard(), (prompt_path.open('rb') if prompt_path is not None else nullcontext()) as prompt:
            # Both a regular file and DEVNULL supply a finite stdin with EOF.
            proc = _run_process(
                cmd,
                env=environment,
                timeout=timeout,
                **({'stdin': prompt} if prompt is not None else {}),
                **({"cwd": task.repo_path} if task.runtime_env else {}),
            )
    except subprocess.TimeoutExpired as exc:
        partial = exc.stdout or ""
        if isinstance(partial, bytes):
            partial = partial.decode("utf-8", errors="replace")
        _record_review_outcome(task, partial, None, 'timeout')
        _record_source_reads(task, partial, None)
        _log(f"[llm_batch] {task.batch_id} 超时 {timeout}s")
        return False, "", []
    except OSError:
        _record_review_outcome(task, '', None, 'process_error')
        _record_source_reads(task, "", None)
        raise
    finally:
        if temporary is not None:
            shutil.rmtree(temporary, ignore_errors=True)
        if dependencies is not None:
            shutil.rmtree(dependencies, ignore_errors=True)
    stdout = proc.stdout or ""
    _record_review_outcome(task, stdout, proc.returncode)
    _record_source_reads(task, stdout, proc.returncode)
    actual_writes: list[Path] = []
    if task.audit_source_reads:
        from ..analysis.read_audit import assistant_text, completed_output_writes
        actual_writes = completed_output_writes(stdout, task.output_path.parent)
        # Tool results may contain source text resembling write_report calls.
        # Only assistant text may enter the legacy output-recovery path.
        stdout = assistant_text(stdout)
    written = actual_writes + _materialize_stdout_writes(task, stdout)
    ok = task.output_path.exists()
    if proc.returncode not in (0, 1) or not ok:
        _log(
            f"[llm_batch] {task.batch_id} opencode returncode={proc.returncode} "
            f"output_exists={ok} output_path={task.output_path}"
        )
        stdout_tail = _tail_text(proc.stdout)
        stderr_tail = _tail_text(proc.stderr)
        if stdout_tail:
            _log(f"[llm_batch] {task.batch_id} stdout_tail:\n{stdout_tail}")
        if stderr_tail:
            _log(f"[llm_batch] {task.batch_id} stderr_tail:\n{stderr_tail}")
    return ok, stdout, written


_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*\r?\n(.*?)\r?\n```\s*$", re.IGNORECASE | re.DOTALL)
_JSON_KEY_COLON_RE = re.compile(r'"(?:[^"\\\r\n]|\\.){1,160}"\s*:')
_JSON_ARR_NEXT_RE = re.compile(
    r'(?:\]|"|\{|\[|(?:true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?=\s*[,\]]) )'.replace(" )", ")")
)
_JSON_HEX_RE = re.compile(r"^[0-9a-fA-F]{4}$")
_JSON_VALID_ESCAPES = set('"\\/bfnrt')


def _skip_ws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] in " \t\r\n":
        pos += 1
    return pos


def _is_closing_string_quote(text: str, quote_pos: int, container_state: str | None) -> bool:
    """Return True iff `text[quote_pos]` is the structural closing quote of a JSON string."""
    j = _skip_ws(text, quote_pos + 1)
    if j >= len(text):
        return container_state is None
    nxt = text[j]
    if container_state == "obj_key":
        return nxt == ":"
    if container_state == "obj_val":
        if nxt == "}":
            return True
        if nxt == ",":
            k = _skip_ws(text, j + 1)
            return k < len(text) and (text[k] == "}" or _JSON_KEY_COLON_RE.match(text, k) is not None)
        return False
    if container_state == "arr_val":
        if nxt == "]":
            return True
        if nxt == ",":
            k = _skip_ws(text, j + 1)
            return k < len(text) and _JSON_ARR_NEXT_RE.match(text, k) is not None
        return False
    return True


_JSON_LITERAL_DELIM_RE = re.compile(
    r"(?:true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)\s*[,\]}]"
)


class _UnrepairableJson(Exception):
    """Raised when lenient syntax repair detects structural breakage (e.g., missing comma)."""


def _has_same_line_closing_quote(
    text: str,
    inner_quote_pos: int,
    container_state: str | None,
    *,
    inner_quotes_seen: int = 0,
) -> bool:
    """Return True iff `text[inner_quote_pos]` is safely an inner quote on a single-line string.

    Prevents silently swallowing missing commas between JSON fields or array elements (e.g.,
    `"title": "foo"\n  "category": "bug"`, `{"title": "foo" "category": "bug"}`,
    `["a.c" "b.c"]`, or `["a.c" 123, "b.c"]`):
      1) If the next non-whitespace token is another `"key":` member, abort immediately.
      2) Inside a JSON array (`arr_val`), when `inner_quotes_seen` is even (not closing an
         already-opened inner quote), seeing whitespace + another JSON value starter (`"`, `{`,
         `[`, or a literal before `,`/`]`) signals a missing comma between elements -> abort.
      3) A matching structural closing quote MUST exist later on the SAME line (before \\n/\\r),
         with no `"key":` pattern inside the intervening span.
    """
    n = len(text)
    j = _skip_ws(text, inner_quote_pos + 1)
    if j < n and _JSON_KEY_COLON_RE.match(text, j) is not None:
        return False
    if container_state == "arr_val" and inner_quotes_seen % 2 == 0 and j < n:
        if text[j] in '"{[' or _JSON_LITERAL_DELIM_RE.match(text, j) is not None:
            return False
    k = inner_quote_pos + 1
    while k < n and text[k] not in "\r\n":
        ch = text[k]
        if ch == "\\":
            k += 2
            continue
        if ch == '"':
            if _is_closing_string_quote(text, k, container_state):
                return True
            if _JSON_KEY_COLON_RE.match(text, k) is not None:
                return False
            nxt = _skip_ws(text, k + 1)
            if nxt < n and _JSON_KEY_COLON_RE.match(text, nxt) is not None:
                return False
        k += 1
    return False


def _sanitize_json_syntax(raw: str) -> str:
    """Deterministically repair minor LLM JSON syntax glitches without inventing or swallowing fields.

    Handles:
      - outer ```json ... ``` fences;
      - unescaped inner ASCII double quotes inside single-line, properly terminated JSON string values
        (e.g. `"title": "procfs 解析 self 时未校验 "/self..." 后段",`);
      - invalid backslash escapes inside strings (e.g. `\\0` / `\\s` in C/Rust snippets);
      - unescaped control characters (\\n/\\r/\\t) inside strings;
      - trailing commas before `}` or `]`.
    Structural breakage (missing comma between keys, truncated string, missing closing `}`)
    raises `_UnrepairableJson` or remains invalid so fields are NEVER silently swallowed.
    """
    text = raw.lstrip("\ufeff").strip()
    m = _FENCE_RE.match(text)
    if m:
        text = m.group(1).strip()

    out: list[str] = []
    stack: list[str] = []
    n = len(text)
    i = 0

    def _finish_value() -> None:
        if not stack:
            return
        if stack[-1] == "obj_val":
            stack[-1] = "obj_after"
        elif stack[-1] == "arr_val":
            stack[-1] = "arr_after"

    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            out.append(ch)
            i += 1
            continue
        if ch == "{":
            out.append(ch)
            stack.append("obj_key")
            i += 1
            continue
        if ch == "[":
            out.append(ch)
            stack.append("arr_val")
            i += 1
            continue
        if ch in "}]":
            out.append(ch)
            if stack:
                stack.pop()
            _finish_value()
            i += 1
            continue
        if ch == ":":
            out.append(ch)
            if stack and stack[-1] == "obj_colon":
                stack[-1] = "obj_val"
            i += 1
            continue
        if ch == ",":
            k = _skip_ws(text, i + 1)
            if k < n and text[k] in "}]":
                # Drop trailing comma before closing delimiter.
                i += 1
                continue
            out.append(ch)
            if stack:
                if stack[-1] == "obj_after":
                    stack[-1] = "obj_key"
                elif stack[-1] == "arr_after":
                    stack[-1] = "arr_val"
            i += 1
            continue
        if ch == '"':
            state = stack[-1] if stack else None
            out.append('"')
            i += 1
            closed = False
            inner_quotes_seen = 0
            while i < n:
                c = text[i]
                if c == "\\":
                    if i + 1 < n:
                        esc = text[i + 1]
                        if esc in _JSON_VALID_ESCAPES:
                            out.append("\\" + esc)
                            i += 2
                            continue
                        if esc == "u" and i + 6 <= n and _JSON_HEX_RE.match(text[i + 2:i + 6]):
                            out.append(text[i:i + 6])
                            i += 6
                            continue
                        out.append("\\\\" + esc)
                        i += 2
                        continue
                    out.append("\\\\")
                    i += 1
                    continue
                if c == '"':
                    if _is_closing_string_quote(text, i, state):
                        out.append('"')
                        i += 1
                        closed = True
                        break
                    if not _has_same_line_closing_quote(
                        text, i, state, inner_quotes_seen=inner_quotes_seen
                    ):
                        raise _UnrepairableJson(f"ambiguous quote at offset {i}")
                    out.append('\\"')
                    inner_quotes_seen += 1
                    i += 1
                    continue
                if c == "\n":
                    out.append("\\n")
                    i += 1
                    continue
                if c == "\r":
                    out.append("\\r")
                    i += 1
                    continue
                if c == "\t":
                    out.append("\\t")
                    i += 1
                    continue
                out.append(c)
                i += 1
            if closed and stack:
                if stack[-1] == "obj_key":
                    stack[-1] = "obj_colon"
                else:
                    _finish_value()
            continue

        # Literal token (number, true, false, null) or unexpected byte.
        j = i
        while j < n and text[j] not in " \t\r\n,{}[]:\"":
            j += 1
        out.append(text[i:j])
        _finish_value()
        i = j

    return "".join(out)


def _parse_json_lenient(raw: str) -> dict | None:
    """Try deterministic local syntax repair; return dict only if cleanly parseable."""
    try:
        sanitized = _sanitize_json_syntax(raw)
        parsed = json.loads(sanitized)
    except (_UnrepairableJson, json.JSONDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _parse_json_file(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as e:
        _log(f"[llm_batch] 解析失败 {path.name}: {e}")
        return None
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError as e:
        try:
            parsed = json.loads(raw, strict=False)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            repaired = _parse_json_lenient(raw)
            if repaired is not None:
                _log(f"[llm_batch] 容错语法修复解析成功 {path.name}（原错：{e}）")
                return repaired
            _log(f"[llm_batch] 解析失败 {path.name}: {e}")
            return None


def _try_repair_json(task: BatchTask, raw_text: str,
                     schema_hint: str, timeout: int,
                     repair_validator=None) -> dict | None:
    """调用 json_repair agent 修复损坏文本。

    repair_validator 可选：repair 输出的轻量结构校验（非 None 且抛异常时
    弃用 repair 结果，让上层重试原始任务）。
    """
    repair_path = task.output_path.with_suffix(".repair.json")
    repair_request = (
        f"raw:\n{raw_text}\n\n"
        f"expected_schema:\n{schema_hint}\n\n"
        f"output_path:\n{repair_path}\n\n"
        "修复前先检查 output_path 所在目录是否存在本次任务生成的 JSON 文件"
        "（如 .verdict.json、report.json）：若存在，必须先用 read 工具读取其"
        "完整内容，以它为准修复语法并严格按 expected_schema 补全/规整字段，"
        "禁止凭空重建结构、改名或自创字段。仅当找不到任何该文件时才以 raw 为"
        "唯一依据。\n"
        "请只调用 write_report：content 参数为修复后的合法 JSON 字符串，"
        "output_path 参数必须使用上面的绝对路径。不要输出解释。"
    )
    repair_task = BatchTask(
        batch_id=f"{task.batch_id}-repair",
        agent_name="os-kernel-json-repair",
        user_request=repair_request,
        output_path=repair_path,
        cache_dir=task.cache_dir,
        cache_key="",
        repo_path=task.repo_path,
        audit_source_reads=task.audit_source_reads,
        read_audit_runs=task.read_audit_runs,
    )
    ok, _, written = _run_opencode_once(repair_task, timeout)
    # 修复产物同样回收别名落盘（修复 agent 偶发写到 report.json 等别名）。
    # repair_task 的 output_path 是 *.repair.json，_locate_parsed_json 会先
    # 解析它本身，再尝试其余落盘文件，二者任一可用即采用。
    parsed = _locate_parsed_json(repair_task, ok, written)
    if parsed is not None and repair_validator is not None:
        try:
            repair_validator(parsed)
        except Exception as exc:  # noqa: BLE001 — 结构不合法即弃用
            _log(f"[llm_batch] {task.batch_id} json_repair 输出未通过结构校验，弃用：{exc}")
            return None
    return parsed


def _locate_parsed_json(task: BatchTask, ok: bool,
                        written: list[Path]) -> dict | None:
    """优先 output_path 解析；缺失时找回模型写到别名路径的 JSON。

    模型偶发把 JSON 写到 .verdict.json / report.json 等别名路径（output_path
    未命中），修复 agent 仅凭 stdout 摘要重建会丢字段结构。这里直接采用
    实际落盘文件（定向取用，不重新生成），并把内容回写到 canonical 路径，
    .repair.json 后缀是修复产物，不参与回收。
    """
    parsed = _parse_json_file(task.output_path) if ok else None
    if parsed is not None:
        return parsed
    for wp in written or []:
        if wp == task.output_path:
            continue
        if wp.name.endswith(".repair.json"):
            continue
        candidate = _parse_json_file(wp)
        if candidate is not None:
            _log(f"[llm_batch] {task.batch_id} 采用模型实际落盘 JSON：{wp.name}")
            try:
                task.output_path.write_text(
                    wp.read_text(encoding="utf-8"), encoding="utf-8"
                )
                _log(f"[llm_batch] {task.batch_id} 回收内容已回写 {task.output_path.name}")
            except OSError:
                pass  # 无法回写 canonical 路径时仍采用回收内容
            return candidate
    return None


def _best_written_content(task: BatchTask, written: list[Path]) -> str:
    """取模型实际落盘内容里最完整的一份，供 json_repair 作为修复输入。

    模型把 JSON 写到别名路径时，stdout 里往往只有摘要；以 stdout 为输入
    会让修复 agent 从摘要重建结构（推倒重来）。以落盘内容为输入则只需修
    语法/规整字段，内容不丢失。优先 .json 后缀文件，其次取体积最大者。
    """
    candidates = [
        wp for wp in (written or [])
        if not wp.name.endswith(".repair.json")
    ]

    def _size(wp: Path) -> int:
        try:
            return wp.stat().st_size if wp.exists() else 0
        except OSError:
            return 0

    json_like = [wp for wp in candidates if wp.suffix.casefold() in {".json", ".jsonl"}]
    best = max(json_like or candidates, key=_size, default=None)
    if best is None:
        return ""
    try:
        return best.read_text(encoding="utf-8")
    except OSError:
        return ""


def run_batch_task(task: BatchTask, schema_hint: str = "",
                   timeout: int = 300,
                   repair_validator=None) -> dict:
    from .recall_check import enabled, verify
    active = enabled(task)
    if active:
        task.cache_enabled = False
        task.recall_evidence = {}
    parsed = _run_batch_task(task, schema_hint, timeout, repair_validator)
    if active and task.validation_budget is None and not parsed.get("_error") and _delivery_valid(_delivery_verdict(task, parsed)):
        parsed = verify(task, parsed, timeout)
    return parsed


def _run_batch_task(task: BatchTask, schema_hint: str = "",
                    timeout: int = 300, repair_validator=None) -> dict:
    """单 batch 完整执行：缓存查 → 跑 LLM → 解析 → 失败修复 → 兜底 fallback。

    repair_validator 可选：json_repair 输出的轻量结构校验（见 _try_repair_json）。
    """
    task.result_read_audit = None
    task.read_evidence = {}
    cached = cache_read(task.cache_dir, task.cache_key) if task.cache_enabled else None
    if cached is not None:
        if _delivery_valid(_delivery_verdict(task, cached)):
            _log(f"[llm_batch] {task.batch_id} 缓存命中")
            return cached
        _log(f"[llm_batch] {task.batch_id} 缓存未通过交付校验，重新生成")

    # 清理可能存在的旧文件
    if task.output_path.exists():
        try:
            task.output_path.unlink()
        except OSError:
            pass

    before = len(task.read_audit_runs)
    ok, stdout, written = _run_opencode_once(task, timeout)
    author_audit = task.read_audit_runs[-1] if len(task.read_audit_runs) > before else None
    parsed = _locate_parsed_json(task, ok, written)
    if parsed is not None:
        task.result_read_audit = author_audit

    if parsed is None and task.retry_generation:
        # 尝试 json 修复：输入优先取模型实际落盘的内容（定向修，不重建），
        # 找不到落盘内容才退到 stdout 摘要。
        raw = _best_written_content(task, written)
        if not raw and task.output_path.exists():
            try:
                raw = task.output_path.read_text(encoding="utf-8")
            except OSError:
                raw = ""
        if not raw:
            raw = stdout
        if raw and schema_hint and _json_repair_worthwhile(raw, written, ok):
            _log(f"[llm_batch] {task.batch_id} 触发 json_repair")
            parsed = _try_repair_json(task, raw, schema_hint, timeout,
                                      repair_validator)
            if parsed is not None:
                # 保留原生成会话的源码实读审计，避免被无读源的 json_repair 会话覆盖。
                task.result_read_audit = author_audit

    if parsed is None and task.retry_generation:
        # 最终重试 1 次（知情重试：附上上次输出片段，让模型对照修正格式）
        _log(f"[llm_batch] {task.batch_id} 重试 1 次")
        no_write = (not ok) and (not written)   # 空转：无任何落盘内容
        reason = (
            "上次输出不是合法 JSON，或没有写到指定的 output_path。\n"
            + (("检测到上次未调用 write_report，未产生任何输出文件。"
                "请直接调用 write_report 把结果写到 output_path。\n") if no_write else "")
            + "上次输出片段：\n" + _tail_text(raw or stdout, 1500)
        )
        retry_task = _retry_task(task, reason)
        before = len(task.read_audit_runs)
        ok2, _, written2 = _run_opencode_once(retry_task, timeout)
        parsed = _locate_parsed_json(retry_task, ok2, written2)
        if parsed is not None:
            task.result_read_audit = task.read_audit_runs[-1] if len(task.read_audit_runs) > before else None

    if parsed is None:
        _log(f"[llm_batch] {task.batch_id} 最终失败，使用 fallback")
        parsed = dict(task.fallback)
        parsed["_error"] = "llm_batch_failed"

    def enrich_result(value: dict) -> dict:
        if task.enrich is None:
            return value
        try:
            return task.enrich(value)
        except Exception as e:
            _log(f"[llm_batch] {task.batch_id} enrich 失败：{e}")
            return value

    # 增补正文后再做交付校验：保证缺正文、残留英文等语义不完整结果也会自动重试。
    parsed = enrich_result(parsed)
    delivery_valid = _delivery_valid(_delivery_verdict(task, parsed))
    if task.retry_generation and not parsed.get("_error") and not delivery_valid:
        _log(f"[llm_batch] {task.batch_id} 未通过交付校验，重试 1 次")
        if task.output_path.exists():
            try:
                task.output_path.unlink()
            except OSError:
                pass
        retry_task = _retry_task(task, _delivery_reason(task, parsed))
        before = len(task.read_audit_runs)
        ok2, _, written2 = _run_opencode_once(retry_task, timeout)
        retried = _locate_parsed_json(retry_task, ok2, written2)
        if retried is not None:
            parsed = enrich_result(retried)
            task.result_read_audit = task.read_audit_runs[-1] if len(task.read_audit_runs) > before else None

    if not parsed.get("_error") and _delivery_valid(_delivery_verdict(task, parsed)):
        from .read_repair import verify_source_reads
        parsed = verify_source_reads(task, parsed, timeout)

    # 只缓存成功结果：带 _error 的兜底**不写缓存**，否则一次瞬时失败（超时/限流/
    # 子进程异常）会被永久冻住，后续每次跑都命中空结果而不再重试。不缓存则下次自愈。
    cache_valid = _delivery_valid(_delivery_verdict(task, parsed))
    if parsed.get("_error"):
        _log(f"[llm_batch] {task.batch_id} 失败结果不入缓存，下次将重试")
    elif not cache_valid:
        _log(f"[llm_batch] {task.batch_id} 未通过交付校验，不入缓存")
    elif not task.cache_enabled:
        _log(f"[llm_batch] {task.batch_id} 描述报告缓存已关闭")
    else:
        cache_write(task.cache_dir, task.cache_key, parsed)
    return parsed
