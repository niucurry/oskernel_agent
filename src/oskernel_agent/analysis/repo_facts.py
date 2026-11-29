"""
项目级共享事实档案：Python 预处理，避免 5 个 LLM 分会话各自重算口径不一致。

入口：build_repo_facts(repo_path, repo_name, ts) -> dict
"""

import re
from datetime import date
from pathlib import Path

from ..parsers.code_parser import build_profile
from ..tools.tool_dispatcher import _STANDARD_SYSCALLS
from ..cli.fetch_repo import summarize_commits
from ..cli.agent import _build_structure


# 关键文件候选名（用于体积/行数采样）
_KEY_FILE_CANDIDATES = (
    "kernel/syscall.c", "kernel/syscall.rs", "src/syscall.rs",
    "kernel/main.c", "kernel/main.rs", "src/main.rs",
    "kernel/proc.c", "kernel/task.rs", "src/task/mod.rs",
    "kernel/vm.c", "kernel/mm.c", "src/mm/mod.rs",
    "kernel/trap.c", "src/trap/mod.rs",
)

# SMP 探测关键词
_SMP_NCPU_RE = re.compile(r"^\s*#?\s*define\s+(?:NCPU|CPUS|NR_CPUS|NUMCPU)\s+(\d+)", re.M)
_SMP_RUST_RE = re.compile(r"const\s+(?:NCPU|CPUS|NR_CPUS|NUMCPU)\s*:\s*\w+\s*=\s*(\d+)")
_SMP_WAKEUP_RE = re.compile(r"\b(startothers|hart_start|secondary_start|smp_init|"
                            r"start_secondary|cpu_up|hart_wakeup)\b")


def _read_text_safe(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""


def _probe_standard_syscalls(repo_path: Path) -> tuple[int, list[str]]:
    """轻量探测标准 syscall 实现数（仅扫 sys_xxx/syscall_xxx 函数名）。

    不调用 ToolDispatcher（那个要 engine + level2_index 太重），仅做正则扫描。
    与 list_implemented_syscalls 的 function_name 策略对齐。
    """
    func_c = re.compile(r"^\s*(?:static\s+)?(?:unsigned\s+)?(?:int|long|isize_t|ssize_t|"
                        r"size_t|void|u?int\d+_t|u?int\d+|uintptr_t|usize|char|bool)\s+(\w+)\s*\(", re.M)
    func_rs = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)\s*\(", re.M)
    skip = {"vendor", "third_party", "target", ".git", "node_modules"}

    implemented: set[str] = set()
    for src in repo_path.rglob("*"):
        if not src.is_file():
            continue
        if any(p in skip for p in src.relative_to(repo_path).parts):
            continue
        if src.suffix not in (".c", ".rs", ".h"):
            continue
        text = _read_text_safe(src)
        if not text:
            continue
        regex = func_rs if src.suffix == ".rs" else func_c
        for m in regex.finditer(text):
            name = m.group(1)
            canonical = None
            if name.startswith("sys_"):
                canonical = name[4:]
            elif name.startswith("syscall_"):
                canonical = name[8:]
            if canonical and canonical.lower() in _STANDARD_SYSCALLS:
                implemented.add(canonical.lower())

    return len(implemented), sorted(implemented)


def _probe_syscall_dispatch(repo_path: Path) -> tuple[int, list[str]]:
    """Count distinct static syscall dispatch arms without claiming usability."""
    skip = {"vendor", "third_party", "target", ".git", "node_modules"}
    rust_arm = re.compile(r"^\s*(SYS_[A-Z0-9_]+)\s*=>", re.M)
    c_arm = re.compile(r"^\s*case\s+(SYS_[A-Z0-9_]+)\s*:", re.M)
    entries: set[str] = set()
    evidence: list[str] = []
    for src in repo_path.rglob("*"):
        if not src.is_file() or src.suffix not in (".c", ".rs", ".h"):
            continue
        if any(part in skip for part in src.relative_to(repo_path).parts):
            continue
        text = _read_text_safe(src)
        matches = list((rust_arm if src.suffix == ".rs" else c_arm).finditer(text))
        if not matches:
            continue
        entries.update(match.group(1) for match in matches)
        first_line = text.count("\n", 0, matches[0].start()) + 1
        evidence.append(f"{src.relative_to(repo_path).as_posix()}:{first_line}")
    return len(entries), evidence[:6]


def _probe_key_files(repo_path: Path) -> list[dict]:
    """采样关键内核文件的体积/行数（用于跨分片口径对齐）。"""
    facts: list[dict] = []
    seen: set[str] = set()
    for rel in _KEY_FILE_CANDIDATES:
        p = repo_path / rel
        if not p.exists() or rel in seen:
            continue
        seen.add(rel)
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
            facts.append({
                "path":  rel,
                "bytes": p.stat().st_size,
                "lines": text.count("\n") + 1,
            })
        except Exception:
            continue
    # 还兜底扫一下 syscall.c / syscall.rs / syscall/mod.rs 同名文件（不限路径）
    if not any("syscall" in f["path"] for f in facts):
        for pat in ("syscall.c", "syscall.rs", "syscall/mod.rs"):
            matched = False
            for cand in repo_path.rglob(pat):
                if any(p in cand.parts for p in ("vendor", "third_party", "target")):
                    continue
                rel = str(cand.relative_to(repo_path))
                try:
                    text = cand.read_text(encoding="utf-8", errors="replace")
                    facts.append({
                        "path":  rel,
                        "bytes": cand.stat().st_size,
                        "lines": text.count("\n") + 1,
                    })
                    matched = True
                    break
                except Exception:
                    continue
            if matched:
                break
    return facts


def _probe_smp(repo_path: Path) -> dict:
    """采集核数和唤醒名称线索，不据源码名称断言 SMP 可用性。"""
    numcpu: int | None = None
    evidence: list[str] = []
    wakeup_present = False

    candidate_files = [
        "kernel/param.h", "include/param.h", "src/config.rs",
        "Makefile", "Kbuild", "Kconfig",
    ]
    for rel in candidate_files:
        p = repo_path / rel
        if not p.exists():
            continue
        text = _read_text_safe(p)
        if not text:
            continue
        m = _SMP_NCPU_RE.search(text) or _SMP_RUST_RE.search(text)
        if m and numcpu is None:
            try:
                numcpu = int(m.group(1))
                evidence.append(f"{rel}:{text[:m.start()].count(chr(10)) + 1}")
            except ValueError:
                pass

    # 扫 Makefile 的 CPUS 变量
    mk = repo_path / "Makefile"
    if mk.exists():
        for line in _read_text_safe(mk).splitlines():
            m = re.match(r"^\s*CPUS\s*[:?]?=\s*(\d+)", line)
            if m and numcpu is None:
                try:
                    numcpu = int(m.group(1))
                    evidence.append(f"Makefile: CPUS={numcpu}")
                    break
                except ValueError:
                    pass

    # 扫多核唤醒函数（限于关键目录避免太慢）
    for src in repo_path.rglob("*"):
        if wakeup_present and len(evidence) >= 3:
            break
        if not src.is_file() or src.suffix not in (".c", ".rs", ".h", ".S"):
            continue
        rel_parts = src.relative_to(repo_path).parts
        if any(p in {"vendor", "third_party", "target", ".git"} for p in rel_parts):
            continue
        text = _read_text_safe(src)
        m = _SMP_WAKEUP_RE.search(text)
        if m:
            wakeup_present = True
            lineno = text[: m.start()].count("\n") + 1
            evidence.append(f"{src.relative_to(repo_path)}:{lineno}（{m.group(1)}）")

    if numcpu is None and not wakeup_present:
        summary = "未确认"
    elif (numcpu or 0) <= 1 and not wakeup_present:
        summary = f"源码核数线索为 {numcpu}；构建与运行状态未确认"
    else:
        summary = "发现疑似多核相关源码线索；构建与运行状态未确认"

    return {
        "numcpu":         numcpu,
        "wakeup_present": wakeup_present,
        "evidence":       evidence[:3],
        "summary":        summary,
        "status":         "unverified_source_signal" if evidence else "unknown",
        "source_note": (
            "核数常量与唤醒名称来自源码静态扫描；同名函数可能属于其他协议，"
            "代码也可能受配置或目标架构限制。未核对实际编译参数、构建产物和运行日志，"
            "不能据此确认或否定 SMP 支持，也不能将配置核数等同于已运行核数"
        ),
    }


def build_repo_facts(
    repo_path: Path,
    repo_name: str,
    ts: str,
) -> dict:
    """采集项目级共享事实档案，5 个分会话共用同一口径。"""
    repo_path = Path(repo_path).resolve()
    structure = _build_structure(repo_path)
    profile   = build_profile(str(repo_path), structure)

    ref_os = profile.get("reference_os") or None

    standard_count, std_list = _probe_standard_syscalls(repo_path)
    dispatch_count, dispatch_evidence = _probe_syscall_dispatch(repo_path)

    from oskernel_agent.finals.integrity import collect_integrity_facts

    return {
        "meta": {
            "repo_id":      repo_name,
            "repo_name":    repo_name,
            "review_date":  date.today().isoformat(),
            "reference_os": ref_os,
            "fragment_ts":  ts,
        },
        "syscall": {
            "standard_count":   standard_count,
            "standard_total":   len(_STANDARD_SYSCALLS),
            "standard_implemented": std_list,
            "dispatch_count": dispatch_count,
            "dispatch_evidence": dispatch_evidence,
            "source_note": (
                "standard_count 来自仓库内 sys_*/syscall_* 函数定义正则扫描；"
                "dispatch_count 来自 SYS_* 静态分发表分支；"
                "两种计数都只描述接口线索，不代表语义可用或测试通过"
            ),
        },
        "key_files":   _probe_key_files(repo_path),
        "smp":         _probe_smp(repo_path),
        "commits":     summarize_commits(str(repo_path)),
        "integrity":   collect_integrity_facts(repo_path),
        "profile_lite": {
            "primary_lang":  profile.get("primary_lang"),
            "kernel_type":   profile.get("kernel_type"),
            "target_arch":   profile.get("target_arch"),
            "loc":           profile.get("loc"),
            "ref_evidence":  profile.get("ref_evidence"),
        },
    }
