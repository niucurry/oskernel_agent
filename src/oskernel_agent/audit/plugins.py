"""Pluggable candidate harvester architecture (S1 built-ins + external S2/S3 tool adapters).

Design principle (advisor guidance):
  - Primary inspection targets are S1 (major functional defects / hardcoding / stubs /
    degenerate simplifications) and M1 (above-baseline merits).
  - S2 (CVE-class vulnerabilities) and S3 (localized logic bugs) are supported via a
    clean plugin interface (`AuditPlugin`) so specialized external static analyzers
    (cppcheck, clang-tidy, clippy, semgrep, CodeQL, SARIF/JSON outputs) can feed into
    the exact same Stage-2 host-sliced self-consistency evidence gate without competing
    head-on against mature vulnerability-scanning algorithms.
"""
from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from .schema import normalize_taxonomy, parse_span, resolve_enclosing_symbol


class AuditPlugin(ABC):
    """Base interface for deterministic or external candidate-producing plugins."""

    name: str = "base_plugin"
    default_taxonomy_class: str = "S1"

    @abstractmethod
    def collect(
        self,
        repo: Path,
        graph: dict[str, Any],
        *,
        scope_files: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Return candidate dicts conforming to the unified Stage-1 candidate schema."""


def _scoped_files(graph: dict[str, Any], scope_files: list[str] | None) -> list[str]:
    files = sorted((graph.get("files") or {}).keys())
    if scope_files is None:
        return files
    allow = {str(s).replace("\\", "/").lstrip("./") for s in scope_files}
    return [f for f in files if f in allow]


def _is_plugin_scannable(graph: dict[str, Any], rel: str, scope_files: list[str] | None) -> bool:
    finfo = (graph.get("files") or {}).get(rel) or {}
    if finfo.get("is_impl") or finfo.get("has_executable_header_logic"):
        return True
    if scope_files is not None:
        allow = {str(s).replace("\\", "/").lstrip("./") for s in scope_files}
        if rel in allow:
            return True
    return False


def _read_file_text(repo: Path, rel: str) -> tuple[str, list[str]]:
    p = (repo / rel).resolve()
    p.relative_to(repo.resolve())
    text = p.read_text(encoding="utf-8", errors="replace")
    return text, text.splitlines()


def _enclosing_range(
    rel: str,
    line_no: int,
    total_lines: int,
    graph: dict[str, Any],
) -> tuple[int, int, str]:
    """Return `(lo, hi, enclosing_symbol)` clamped to <= 60 lines centered on `line_no`."""
    best_fn = None
    for fn in (graph.get("functions") or {}).values():
        if fn.get("path") == rel and int(fn["start_line"]) <= line_no <= int(fn["end_line"]):
            best_fn = fn
            break
    if best_fn is not None:
        f_lo, f_hi = int(best_fn["start_line"]), int(best_fn["end_line"])
        sym = str(best_fn.get("qualified_symbol") or best_fn.get("symbol") or "")
        if f_hi - f_lo + 1 <= 60:
            return f_lo, f_hi, sym
        lo = max(f_lo, line_no - 15)
        hi = min(f_hi, lo + 55)
        return lo, hi, sym
    lo = max(1, line_no - 8)
    hi = min(total_lines, line_no + 12)
    return lo, hi, ""


class HardcodeIntegrityPlugin(AuditPlugin):
    """Generic S1-A detector for test-targeted path/name branching & hardcoded shortcuts.

    Strictly generic OS-domain rules (NO repo-specific filenames or symbols):
      1. Path/directory/process-name branching on benchmark or test-suite identifiers
         (`ltp`, `lmbench`, `iozone`, `testcase`, `benchmark`, `cyclictest`, `busybox`, `qemu-`).
      2. Rewriting or fabricating fixed return results/enums for numbered test cases or
         magic test constants (e.g., `0xdeadbeef`, `Prog01`/`TestCase1`).
    All signals enter Stage 2 with `harvester_confidence="uncertain"` so legitimate
    compatibility fallbacks (e.g., `/bin/sh -> /musl/busybox`) are cleanly filtered!
    """

    name = "hardcode_integrity_s1a"
    default_taxonomy_class = "S1"

    _RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
        (
            "按测试套件/基准路径或目录名特判分支",
            re.compile(
                r"(?:strcmp|strncmp|strstr|starts_with|ends_with|contains|matches!)\s*\([^\n]{0,180}"
                r"[\"'][^\"'\n]*(?:ltp|lmbench|iozone|testcase|testcases|benchmark|cyclictest|open\d+_child|openat\d+|/tmp/hello|/code/)[^\"'\n]*[\"']",
                re.I,
            ),
            "代码按特定测试套件、基准路径或测试子进程名进行条件分支，需核实是否属于非通用硬编码特判或仅影响测试目录的语义篡改。",
        ),
        (
            "按进程名/运行宿主名切换真实错误与伪成功分支",
            re.compile(
                r"(?:name\(\)|comm|proc->name)[^\n]{0,80}(?:starts_with|contains|strcmp|strstr|==)\s*\(?\s*[\"'][^\"'\n]{2,40}[\"']",
                re.I,
            ),
            "代码根据当前进程或运行器名称切换返回行为，需核实是否存在对特定程序返回错误码而对其他测试返回伪成功/伪句柄的情况。",
        ),
        (
            "疑似按测试指令魔数/编号写死固定输出结果",
            re.compile(
                r"(?:0xdeadbeef|0xcafebabe|Prog0[1-9]|TestCase\d+|golden[_ ]?output|all tests passed)",
                re.I,
            ),
            "代码包含典型测试魔数或编号化测试分支枚举，需核实是否跳过真实算法/解释器直接返回写死的测试结果。",
        ),
        (
            "按根目录/常见工具路径做回退改写（需区分通用兼容与特判）",
            re.compile(
                r"(?:strcmp|strstr|matches!)\s*\([^\n]{0,140}[\"'](?:/bin/sh|/bin/busybox|/musl/busybox|/glibc/busybox)[\"']",
                re.I,
            ),
            "代码对 /bin/sh 或 busybox 路径存在分支改写，需交由第二阶段核实是合法的竞赛根文件系统兼容回退还是违规特判。",
        ),
    )

    def collect(
        self,
        repo: Path,
        graph: dict[str, Any],
        *,
        scope_files: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        seen_fn_rule: set[tuple[str, str, str]] = set()
        for rel in _scoped_files(graph, scope_files):
            if not _is_plugin_scannable(graph, rel, scope_files):
                continue
            try:
                text, lines = _read_file_text(repo, rel)
            except OSError:
                continue
            for title, rx, desc in self._RULES:
                for m in rx.finditer(text):
                    line_no = text.count("\n", 0, m.start()) + 1
                    lo, hi, sym = _enclosing_range(rel, line_no, len(lines), graph)
                    dedup_key = (rel, sym or f"blk-{lo // 40}", title)
                    if dedup_key in seen_fn_rule:
                        continue
                    seen_fn_rule.add(dedup_key)
                    excerpt = " ".join(lines[line_no - 1].split())[:140]
                    out.append({
                        "taxonomy_class": "S1",
                        "subtype": "S1-A",
                        "location": f"{rel}:{lo}-{hi}",
                        "enclosing_symbol": sym,
                        "title": title,
                        "description": f"{desc} 触发行 {rel}:{line_no}（`{excerpt}`）。",
                        "doubt_note": f"静态硬编码信号命中 {rel}:{line_no}，需核对上下文判断是实质测试特判（S1-A）还是合法通用兼容适配。",
                        "harvester_confidence": "uncertain",
                        "source_kind": "plugin_static_s1",
                        "source_name": self.name,
                    })
        return out


class StaticS1StubPlugin(AuditPlugin):
    """Generic S1-B/S1-C deterministic scanner for stubs, dummy handlers & explicit simplifications.

    Operates strictly over `repo_coverage`'s function table:
      - Empty or trivial constant-return exported/non-static functions (e.g., `return 0;`, `Ok(0)`).
      - Explicit dummy/stub/unimplemented markers (`dummy_fd`, `DummyFd`, `stub support only`,
        `todo!()`, `unimplemented!()`, `占位`, `伪实现`, `简化实现`, `简化版本`, `未实现字段填0`).
      - Functions whose doc-comment explicitly mentions a parameter/check (e.g. `expected_val`)
        that never appears in the function body.
    """

    name = "static_s1_stub_and_simplification"
    default_taxonomy_class = "S1"

    _TRIVIAL_C_BODY_RE = re.compile(
        r"^\s*\{\s*(?:(?:/\*.*?\*/|//[^\n]*)\s*)*return\s+(?:0|NULL|-?1|true|false)\s*;\s*\}\s*$",
        re.S,
    )
    _STUB_MARKER_RE = re.compile(
        r"\b(?:todo!\s*\(|unimplemented!\s*\(|dummy_fd|DummyFd|sys_dummy_fd|stub support only)\b"
        r"|(?:简化实现|简化版本|占位符|未实现字段填0|忽略写入数据|返回零数据|总是分配一页|只分配不释放|只要文件存在就允许)",
        re.I,
    )
    _COMMENT_LINE_RE = re.compile(r"^\s*(?://|/\*|\*)")

    def collect(
        self,
        repo: Path,
        graph: dict[str, Any],
        *,
        scope_files: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        allowed = set(_scoped_files(graph, scope_files))
        file_cache: dict[str, list[str]] = {}
        seen_fn: set[tuple[str, str]] = set()

        for fn_id, fn in sorted((graph.get("functions") or {}).items()):
            rel = fn["path"]
            if rel not in allowed or not _is_plugin_scannable(graph, rel, scope_files):
                continue
            if rel not in file_cache:
                try:
                    _, file_cache[rel] = _read_file_text(repo, rel)
                except OSError:
                    continue
            lines = file_cache[rel]
            lo, hi = int(fn["start_line"]), int(fn["end_line"])
            sym = str(fn.get("qualified_symbol") or fn["symbol"])
            if (rel, sym) in seen_fn:
                continue

            body_lines = lines[max(0, lo - 1):min(len(lines), hi)]
            body_text = "\n".join(body_lines)
            # Only scan contiguous comment lines immediately above `lo` (never bleed into previous function body!).
            doc_lines: list[str] = []
            cur_ln = lo - 1
            in_blk = False
            while cur_ln >= 1 and len(doc_lines) < 12:
                st = lines[cur_ln - 1].strip()
                if not st:
                    if doc_lines:
                        break
                    cur_ln -= 1
                    continue
                if st.startswith(("//", "///", "//!", "/*", "*", "*/", "#[")):
                    if st.endswith("*/") and not st.startswith("/*"):
                        in_blk = True
                    elif st.startswith("/*"):
                        in_blk = False
                    doc_lines.append(lines[cur_ln - 1])
                    cur_ln -= 1
                elif in_blk:
                    doc_lines.append(lines[cur_ln - 1])
                    cur_ln -= 1
                else:
                    break
            doc_text = "\n".join(reversed(doc_lines))

            # 1. Explicit stub / simplification marker inside function body or immediate doc comment.
            m = self._STUB_MARKER_RE.search(body_text) or self._STUB_MARKER_RE.search(doc_text)
            if m:
                seen_fn.add((rel, sym))
                matched_tok = m.group(0).strip()
                span_hi = min(hi, lo + 80)
                is_simpl = any(k in matched_tok for k in ("简化", "总是分配一页", "只要文件存在", "未实现字段"))
                subtype = "S1-C" if is_simpl else "S1-B"
                out.append({
                    "taxonomy_class": "S1",
                    "subtype": subtype,
                    "location": f"{rel}:{lo}-{span_hi}",
                    "enclosing_symbol": sym,
                    "title": f"{sym} 存在疑似{'简化实现' if is_simpl else '占位桩/伪实现'}信号（{matched_tok}）",
                    "description": (
                        f"静态函数扫描在 {rel}:{lo}-{span_hi}（`{sym}`）发现特征信号『{matched_tok}』，"
                        "需核实是否在受支持配置下省略了核心操作系统功能或返回伪成功结果。"
                    ),
                    "doubt_note": (
                        "需核实该函数是否为受支持路径下的实质性空桩/简化退化（S1-B/S1-C），"
                        "并排除编译期 #[cfg]/#ifdef 平台禁用桩或合法极简配置。"
                    ),
                    "harvester_confidence": "uncertain",
                    "source_kind": "plugin_static_s1",
                    "source_name": self.name,
                })
                continue

            # 2. Trivial constant-return C/Rust function body (non-static / public API stub).
            brace_idx = body_text.find("{")
            if brace_idx >= 0 and not fn.get("is_static"):
                brace_body = body_text[brace_idx:]
                if self._TRIVIAL_C_BODY_RE.match(brace_body) and (hi - lo + 1) <= 10:
                    # Skip trivial getters/predicates (e.g. `is_*`, `get_*`, `len`, `enabled`).
                    bare = str(fn["symbol"]).lower()
                    if not bare.startswith(("is_", "get_", "has_", "enabled", "len", "size", "count")):
                        seen_fn.add((rel, sym))
                        out.append({
                            "taxonomy_class": "S1",
                            "subtype": "S1-B",
                            "location": f"{rel}:{lo}-{hi}",
                            "enclosing_symbol": sym,
                            "title": f"{sym} 为直接返回常量的极简占位桩函数",
                            "description": (
                                f"对外接口 `{sym}`（{rel}:{lo}-{hi}）函数体仅直接返回常量，未执行任何实质状态操作。"
                            ),
                            "doubt_note": "需结合上下文与条件编译宏判断该空桩属于受支持接口的未实现缺陷（S1-B）还是合法编译期禁用桩。",
                            "harvester_confidence": "uncertain",
                            "source_kind": "plugin_static_s1",
                            "source_name": self.name,
                        })
        return out


class BuiltInS2S3StaticPlugin(AuditPlugin):
    """Optional lightweight S2/S3 plugin demonstrating pluggable CVE/logic integration.

    Illustrates how S2 (memory/concurrency/panic) & S3 (localized logic) rules feed
    into the exact same Stage-2 host-sliced self-consistency evidence gate.
    """

    name = "builtin_s2_s3_static"
    default_taxonomy_class = "S2"

    _PATTERNS: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
        (
            "S2",
            "memcpy/memmove 疑似对指针形参再次取地址",
            re.compile(r"\b(?:memmove|memcpy)\s*\([^,\n]+,\s*&([A-Za-z_][A-Za-z0-9_]*)\s*,"),
            "调用 memcpy/memmove 时对源变量取地址，若该变量本身为指针形参将拷贝栈上指针地址而非指向内容。",
        ),
        (
            "S2",
            "用户态长度直接传入 Layout::array(...).unwrap() 存在内核 panic 风险",
            re.compile(r"Layout::array::<\w+>\s*\([^)]+\)\s*\.unwrap\s*\("),
            "对可能由用户态传入的长度直接调用 Layout::array(...).unwrap()，溢出或非法布局可能引发内核 panic。",
        ),
        (
            "S2",
            "循环条件疑似先解引用指针再做上界检查",
            re.compile(r"\bwhile\s*\(\s*\*[A-Za-z_][A-Za-z0-9_]*[^&\n]{0,40}&&\s*[A-Za-z_][A-Za-z0-9_]*\s*<"),
            "while 条件先解引用指针再比较边界，到达上界时可能发生 1 元素越界读。",
        ),
    )

    def collect(
        self,
        repo: Path,
        graph: dict[str, Any],
        *,
        scope_files: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for rel in _scoped_files(graph, scope_files):
            if not _is_plugin_scannable(graph, rel, scope_files):
                continue
            try:
                text, lines = _read_file_text(repo, rel)
            except OSError:
                continue
            for cls, title, rx, desc in self._PATTERNS:
                for m in rx.finditer(text):
                    line_no = text.count("\n", 0, m.start()) + 1
                    lo, hi, sym = _enclosing_range(rel, line_no, len(lines), graph)
                    excerpt = " ".join(lines[line_no - 1].split())[:140]
                    out.append({
                        "taxonomy_class": cls,
                        "subtype": cls,
                        "location": f"{rel}:{lo}-{hi}",
                        "enclosing_symbol": sym,
                        "title": title,
                        "description": f"{desc} 命中位置 {rel}:{line_no}（`{excerpt}`）。",
                        "doubt_note": "来自 S2/S3 外部规则插件的候选信号，需在第二阶段结合类型签名、调用链和守卫分支确认真伪。",
                        "harvester_confidence": "uncertain",
                        "source_kind": "plugin_external_s2s3",
                        "source_name": self.name,
                    })
        return out


class SarifExternalPlugin(AuditPlugin):
    """Adapter importing external S2/S3 analyzer results (SARIF 2.1.0 or simple JSON).

    Enables seamless integration of cppcheck, clang-tidy, clippy, semgrep, CodeQL,
    or RepoAudit outputs into Stage 2's host-sliced self-consistency verifier.
    """

    name = "external_sarif_s2s3"
    default_taxonomy_class = "S2"

    def __init__(self, report_path: Path, *, tool_label: str = "external_sarif", default_class: str = "S2") -> None:
        self.report_path = Path(report_path)
        self.name = tool_label
        self.default_taxonomy_class = default_class

    def collect(
        self,
        repo: Path,
        graph: dict[str, Any],
        *,
        scope_files: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        if not self.report_path.is_file():
            return []
        data = json.loads(self.report_path.read_text(encoding="utf-8"))
        allowed = set(_scoped_files(graph, scope_files))
        out: list[dict[str, Any]] = []

        # Case A: Standard SARIF 2.1.0 format (`runs[].results[]`).
        if isinstance(data, dict) and isinstance(data.get("runs"), list):
            for run in data["runs"]:
                driver = ((run.get("tool") or {}).get("driver") or {}).get("name") or self.name
                for res in run.get("results") or []:
                    msg = ((res.get("message") or {}).get("text") or "").strip()
                    rule_id = str(res.get("ruleId") or "rule")
                    locs = res.get("locations") or []
                    if not locs:
                        continue
                    ploc = (locs[0].get("physicalLocation") or {})
                    raw_uri = str(((ploc.get("artifactLocation") or {}).get("uri") or "")).strip()
                    if raw_uri.startswith("file://"):
                        raw_uri = raw_uri[len("file://"):]
                    uri_p = Path(raw_uri)
                    if uri_p.is_absolute():
                        try:
                            uri = uri_p.resolve().relative_to(repo.resolve()).as_posix()
                        except ValueError:
                            uri = raw_uri.replace("\\", "/").lstrip("./")
                    else:
                        uri = raw_uri.replace("\\", "/").lstrip("./")
                    reg = ploc.get("region") or {}
                    lo = int(reg.get("startLine") or 1)
                    hi = int(reg.get("endLine") or lo)
                    if allowed and uri not in allowed:
                        continue
                    props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
                    cls, sub = normalize_taxonomy(props.get("taxonomy_class") or self.default_taxonomy_class, props.get("subtype") or "")
                    sym = resolve_enclosing_symbol(f"{uri}:{lo}-{hi}", graph)
                    out.append({
                        "taxonomy_class": cls,
                        "subtype": sub,
                        "location": f"{uri}:{lo}-{max(lo, hi)}",
                        "enclosing_symbol": sym,
                        "title": f"[{driver}/{rule_id}] {msg[:60]}",
                        "description": msg or f"External tool {driver} flagged {rule_id} at {uri}:{lo}-{hi}.",
                        "doubt_note": f"外部工具 {driver}（{rule_id}）报告的候选，需核实是否存在守卫或误报。",
                        "harvester_confidence": "uncertain",
                        "source_kind": "plugin_external_s2s3",
                        "source_name": driver,
                        "sarif_rule_id": rule_id,
                        "sarif_result_key": str(props.get("result_key") or f"{driver}:{rule_id}:{uri}:{lo}-{max(lo, hi)}"),
                    })
            return out

        # Case B: Simple JSON list of findings.
        items = data.get("findings") if isinstance(data, dict) else data
        if isinstance(items, list):
            for row in items:
                if not isinstance(row, dict):
                    continue
                parsed = parse_span(str(row.get("location") or ""))
                if parsed is None:
                    continue
                uri, lo, hi = parsed
                if allowed and uri not in allowed:
                    continue
                cls, sub = normalize_taxonomy(row.get("taxonomy_class") or self.default_taxonomy_class, row.get("subtype") or "")
                out.append({
                    "taxonomy_class": cls,
                    "subtype": sub,
                    "location": f"{uri}:{lo}-{hi}",
                    "enclosing_symbol": resolve_enclosing_symbol(f"{uri}:{lo}-{hi}", graph),
                    "title": str(row.get("title") or f"[{self.name}] candidate")[:100],
                    "description": str(row.get("description") or ""),
                    "doubt_note": str(row.get("doubt_note") or f"外部插件 {self.name} 候选，待第二阶段核实。"),
                    "harvester_confidence": "uncertain",
                    "source_kind": "plugin_external_s2s3",
                    "source_name": self.name,
                })
        return out


class PluginRegistry:
    """Registry managing built-in S1 plugins and optional S2/S3 external plugins."""

    def __init__(self) -> None:
        self._plugins: list[AuditPlugin] = []

    def register(self, plugin: AuditPlugin) -> None:
        self._plugins.append(plugin)

    @property
    def plugin_names(self) -> list[str]:
        return [p.name for p in self._plugins]

    def run_all(
        self,
        repo: Path,
        graph: dict[str, Any],
        *,
        scope_files: list[str] | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        collected: list[dict[str, Any]] = []
        counts: dict[str, int] = {}
        for plugin in self._plugins:
            items = plugin.collect(repo, graph, scope_files=scope_files)
            counts[plugin.name] = len(items)
            collected.extend(items)
        return collected, counts


def default_s1_registry(*, include_builtin_s2s3: bool = False) -> PluginRegistry:
    """Construct default plugin registry (S1 built-ins; optional S2/S3 demo plugin)."""
    reg = PluginRegistry()
    reg.register(HardcodeIntegrityPlugin())
    reg.register(StaticS1StubPlugin())
    if include_builtin_s2s3:
        reg.register(BuiltInS2S3StaticPlugin())
    return reg
