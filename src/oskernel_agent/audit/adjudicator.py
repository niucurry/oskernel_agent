"""Stage-2 Independent Host-Sliced Self-Consistency Adjudicator.

Implements decoupled item-isolated verification with strict provenance, specification
falsification, and anti-anchoring guardrails:
  1. **Information Firewall**: Hides Stage-1 `harvester_confidence` (`confident` vs
     `uncertain`), `source_kind` (LLM vs static plugin), and any prior votes from
     the adjudicator. Only the factual claim, location, objective `doubt_note`,
     host-supplied source slices + whole-repo census certificates, and pinned `.md`
     guides are passed.
  2. **Symmetrical Code-Proof Gate & Two-Step Specification Falsification**:
     - `supported` requires >= 1 verified `evidence_span` strictly inside host slices
       plus ownership/responsibility/De Morgan & Linux/POSIX contract checks; otherwise
       refuted or automatically demoted to `insufficient`.
     - `contradicted` requires >= 1 verified `counterevidence_span` (or `evidence_span`)
       strictly inside host slices; otherwise automatically demoted to `insufficient`.
  3. **1-Hop Missing-Symbol Rescue & Selective-K2 Self-Consistency Routing**:
     - If Vote #1 returns `insufficient` citing a specific in-repo `missing_symbol`, the
       host augments the slice on demand from `FrozenRepoIndex` and re-runs Vote #1.
     - Under `selective_k2`, grounded `contradicted` or unrescuable `insufficient` stops
       after Vote #1, while `supported` requires >= 2 agreeing votes (early-stopping at
       K=2 on agreement and invoking Vote #3 only on disagreement).
     - Also evaluates `majority`, `strict_consensus`, `adaptive_k2_early_stop`, and
       `k1_first` policies side-by-side over the same vote trace.
  4. **Legacy Compatibility Mode**:
     - Supports `legacy_finding_mode=True` for direct benchmarking on archived datasets.
"""
from __future__ import annotations

import json
import math
import re
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from oskernel_agent.engines.request_budget import RequestBudget
from oskernel_agent.engines.request_recorder import RecordingProxy

from .guides_loader import load_guides, render_guides_for_prompt
from .harvester import (
    compute_usage_cost,
    dispatch_budgeted_chat_completion,
    extract_json_object,
    reconcile_egress_ledger,
)
from .schema import VALID_VERDICTS
from .slicer import check_slice_span, render_slice_bundle


def _strip_comments_preserving_lines(text: str, *, nested_block_comments: bool) -> list[str]:
    """Strip C/Rust comments deterministically while preserving 1-based line positions (supports nested Rust `/* /* */ */`)."""
    out: list[str] = []
    n = len(text)
    i = 0
    block_depth = 0
    in_line_comment = False
    in_str = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
            i += 1
            continue
        if block_depth > 0:
            if nested_block_comments and ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
                continue
            if ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
                continue
            if ch == "\n":
                out.append("\n")
            i += 1
            continue
        if in_str:
            if ch == "\\" and i + 1 < n:
                if nxt == "\n":
                    out.append("\n")
                i += 2
                continue
            if ch == '"':
                in_str = False
                out.append('"')
                i += 1
                continue
            if ch == "\n":
                out.append("\n")
            i += 1
            continue
        # Normal code state
        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        if ch == '"':
            in_str = True
            out.append('"')
            i += 1
            continue
        if ch == "'":
            # Handle C/Rust character literals ('a', '\n', '\x7f', '\u{...}') without confusing Rust lifetimes ('a).
            j = i + 1
            if j < n and text[j] == "\\":
                j += 2
                while j < n and text[j] not in ("'", "\n") and (j - i) <= 12:
                    j += 1
            elif j < n and text[j] not in ("'", "\n"):
                j += 1
            if j < n and text[j] == "'":
                out.append("''")
                i = j + 1
                continue
        out.append(ch)
        i += 1
    return "".join(out).splitlines()


def _span_has_executable_code_line(repo: Path, sp: dict[str, Any]) -> bool:
    """Verify deterministically that a verified span contains >=1 non-comment, non-blank source line (U6)."""
    rel = str(sp.get("path") or "")
    lo = int(sp.get("start_line") or 0)
    hi = int(sp.get("end_line") or 0)
    is_rust = rel.endswith(".rs")
    full_text = ""
    if rel and lo >= 1 and hi >= lo:
        fpath = (repo / rel).resolve()
        try:
            fpath.relative_to(repo.resolve())
            if fpath.is_file():
                full_text = fpath.read_text(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            full_text = ""
    if full_text:
        all_lines = _strip_comments_preserving_lines(full_text, nested_block_comments=is_rust)
        target_lines = all_lines[max(0, lo - 1) : min(len(all_lines), hi)]
    else:
        quote = str(sp.get("quote") or "")
        target_lines = _strip_comments_preserving_lines(quote, nested_block_comments=True)

    for raw_ln in target_lines:
        cleaned = raw_ln.strip()
        if not cleaned or cleaned in ("/*", "*/", "*"):
            continue
        if not full_text and re.match(r"^\*(?:\s|$|\*)", cleaned):
            continue
        return True
    return False


def build_stage2_system_prompt(
    *,
    include_guides: bool = True,
    legacy_finding_mode: bool = False,
    strict_noguide_prompt: bool = False,
    stage2_comment_gate_and_calibration: bool = False,
    guides: dict[str, dict[str, Any]] | None = None,
) -> str:
    """Build Stage-2 independent adjudicator system prompt."""
    if legacy_finding_mode:
        core = (
            "你是 OS 内核源码独立裁决复核员。你将收到宿主静态提取的多条待复核发现及其冻结源码切片。\n"
            "你没有外部文件读取工具，只能严格依据本消息中提供的源码切片（含头文件宏定义、跨文件被调函数、调用方与宿主标明的仓外依赖提示）独立裁决每条发现。\n"
            "必须严格遵守【对称源码举证原则】：\n"
            "1. supported：仅当发现的核心缺陷/契约断言及其声称的触发机制与后果都被所给源码切片直接证实，且不存在被源码/头文件宏反驳的标题或核心论断，也不依赖仓外未提供实现时，才判 supported。\n"
            "2. contradicted：若所给源码切片（含同文件守卫分支、头文件宏数值等价定义、初始化/调用链、不可变掩码或数据结构不变式）直接反驳了该发现的标题核心断言、主要机制或声称后果，必须判 contradicted 并指出反证行号。\n"
            "3. insufficient：若发现的核心缺陷、错误可达性或性能结论依赖冻结仓库外的外部 crate、端口宏或切片未提供的关键调用方，导致仅凭切片既无法证实也无法证伪，必须判 insufficient。\n"
            "4. evidence_spans：每条 supported 必须提供 1–3 条切片内精确引用；每条 contradicted 必须在 counterevidence_spans（或 evidence_spans）提供 1–3 条反证切片引用（格式 `相对路径:起始行-结束行`，≤120 行）。\n"
            "5. 仅输出一个合法 JSON 对象，严禁输出任何 markdown 围栏外解释文本；JSON 字符串内引用代码请用单引号或中文引号『』。"
        )
    elif strict_noguide_prompt:
        # Exact literal core prompt for unconfounded guide-attachment ablation:
        # toggling `include_guides` ONLY appends/omits the frozen `.md` guides with ZERO core-text diff!
        core = (
            "你是 OS 内核代码评审员。你将收到待审核的候选条目（`S1`/`M1`/`S2`/`S3`）以及对应的冻结源码切片。\n"
            "你没有外部文件工具，请严格依据所给信息与源码切片对每条候选独立作出裁决：\n"
            "1. `supported`：源码切片直接支持该候选主张成立。\n"
            "2. `contradicted`：源码切片反驳了该候选主张，或该候选不应作为对应类别条目报告。\n"
            "3. `insufficient`：仅凭所给源码切片无法确认或反驳（例如关键实现位于仓库外部）。\n"
            "4. `supported` 需在 `evidence_spans` 给出 1–3 条切片内精确行号引用；`contradicted` 需在 `counterevidence_spans` 给出 1–3 条切片内反证行号引用（格式 `相对路径:起始行-结束行`，≤120 行）。\n"
            "5. 仅输出一个合法 JSON 对象，严禁输出任何 markdown 围栏外解释文本；JSON 字符串内引用代码请用单引号或中文引号『』。"
        )
    else:
        core = (
            "你是 OS 内核评审的**第二阶段独立裁决员（Independent Host-Sliced & Census-Grounded Adjudicator）**。\n"
            "你将收到待裁决的候选条目（`S1` 重大功能缺陷、`S2` 安全与崩溃漏洞、`S3` 跨层逻辑与泄漏缺陷，或 `M1` 超越基线优点）以及宿主静态提取的冻结源码切片与已索引源码静态普查记录。\n"
            "你没有外部文件交互工具，必须严格依据下方源码切片、宿主静态普查记录与冻结领域标准独立作出裁决：\n"
            "1. **对 `S1`/`S2`/`S3` 缺陷候选的裁决准则**：\n"
            "   - 判 `supported`：源码切片（结合下方『宿主已索引源码静态普查记录』）直接证实该缺陷真实存在且未被调用方守卫/配套方法化解（包括：测试特判 S1-A、空桩/哑句柄/静默丢数据 S1-B、严重语义退化 S1-C、注释/接口契约背离 S1-D；权限漏检/未受控分配/持自旋锁跨用户态拷贝/用户态可达 `todo!`/`unreachable!` panic S2；参数位宽或指针类型失配/跨层错误码或标志契约失配/全局表或槽位获取后无释放路径泄漏/行规程或目录缓存状态机错误 S3）。\n"
            "   - **善用『宿主已索引源码静态普查记录』消除伪 insufficient 与死代码误报（关键）**：当切片附有『宿主已索引源码静态普查记录』指出某全局表在已索引源码中 `0` 次移除调用、某容器的具体读写/释放分布、某结构体已索引源码 `impl Drop` 数为 `0`、或某信号/标志已索引源码出现 `0` 次时，该静态统计已由宿主在当前冻结索引的 C/Rust 源码范围内核对（不含宏展开、内联汇编、链接脚本与未挂载外部依赖），**不要**再以『切片外仓库源码可能另有释放/发送逻辑』为由随意误判 `insufficient`；同时，若可达性普查显示被控函数在已索引 C/Rust 源码中 `0` 次直接调用且 `0` 次函数指针引用（`no_observed_reference_in_indexed_sources`），须谨慎区分『未接线死代码』（不应确认为活跃运行时崩溃/越权漏洞，除非候选本身指控 S1-B/C 未接线空实现）与外部汇编/链接入口。\n"
            "   - **两步防误报证伪门禁（判 `supported` 前必查，任一命中即判 `contradicted`）**：\n"
            "     (a) **所属类型、函数职责边界与布尔代数核验**：核对切片头的 `enclosing=impl ...` 标记（严禁把 `impl File` 方法张冠李戴为 `impl Directory`）；裁决必须严格针对候选 `location` 所在函数的真实职责——若候选指控函数 A（如输入轮询 `poll`）缺失某逻辑（如阻塞阈值 `VMIN`），但函数 A 自身守卫正确且该职责本就属于并已由同文件函数 B（如 `read`）承担，必须判 `contradicted`（不得把函数 B 的独立问题算在正常工作的函数 A 头上）；对复杂条件分支（如 `!(A || B || C)` 与 `!A && !B && !C`）必须先做德摩根等价验算，逻辑等价者必须判 `contradicted`！\n"
            "     (b) **区分『丢弃参数的真哑桩』与『Linux/POSIX 正常语义』**：若某命令分支读取了用户开关参数（如 `_enabled`）却完全丢弃不改任何状态便直接返回 `Ok(0)`，即使其他命令（如 `F_SETOWN`）存在相关状态表，该分支本身仍属确凿的 `S1-B` 伪实现，应判 `supported`；同理，`ENOTTY`（`NotATty`）在 POSIX 中专用于非法 `ioctl`，对字符设备（如 `>> /dev/null`）执行 `O_APPEND` 写入返回 `NotATty` 属于真实契约错误而非标准行为。反之，若源码确实符合真实 Linux 语义（如只读目录 `write` 返回 `EBADF`、`/dev/full` 的 `read` 填零且仅 `write` 返 `ENOSPC`、`readlinkat` 对 `size<=0` 返 `EINVAL` 且允许 `O_PATH`、`utimensat` 在 `FS_APPEND_FL` 上允许全 `UTIME_NOW`/`UTIME_OMIT`），必须判 `contradicted`！\n"
            "   - 判 `insufficient`：仅当核心结论确实依赖未提供的外部库或切片外某个具体仓内函数/类型，且『宿主已索引源码静态普查记录』也未覆盖时才判 `insufficient`，并在 `missing_symbol` 字段填入最关键的 1 个待补查函数名或类型名（无则留空 `\"\"`）。\n"
            "2. **对 `M1` 候选（超越基线的工程优点）**：\n"
            "   - 判 `supported`：源码直接证实该机制在仓库内真实完整落地、入口可达且实质超越 `baseline_knowledge.md` 的 Tier-0 基线。\n"
            "   - 判 `contradicted`：仅属 Tier-0 常规教学基线水平、常规 POSIX 参数校验封装、空桩/半成品（自身含严重缺陷或未完成 TODO），或入口白名单不可达。\n"
            "   - 判 `insufficient`：关键实现位于未提供的外部依赖，无法确认是否超越基线。\n"
            "3. **强制源码举证门禁**：`supported` 必须在 `evidence_spans` 给出 1–3 条切片内精确引用；`contradicted` 必须在 `counterevidence_spans` 给出 1–3 条切片内反证引用（格式 `相对路径:起始行-结束行`，≤120 行）。\n"
            "4. 仅输出一个合法 JSON 对象，严禁输出任何 markdown 围栏外解释文本；JSON 字符串内引用代码请用单引号或中文引号『』。"
        )
        if stage2_comment_gate_and_calibration:
            core += (
                "\n5. **证据锚定根因校准、原语补查与作用域角色门禁（v5.0 强制规程）**：\n"
                "   - **根因类别校准而非因次要措辞一票否决**：若切片确凿证实候选 `location` 所在代码路径存在真实软件缺陷，仅候选对子类标签（`S1`/`S2`/`S3` 之间）或次生影响表述存在偏差，**严禁判 `contradicted`**；应判 `supported`，并在 `calibrated_class` 填入校准后的准确类别、在 `trace_summary` 写明真实源码机理。反之，若 `location` 处代码逻辑自身正确或守卫完备，必须判 `contradicted`。\n"
                "   - **被调原语缺失强制补查（零先验臆测）**：若结论取决于某个仓内被调原语（如底层锁/中断原语、拷贝原语、状态清理辅助函数）是否可休眠、是否持锁或是否已释放资源，而该原语函数体不在当前切片且静态普查未覆盖，**严禁凭通用函数名臆测**，必须判 `insufficient` 并在 `missing_symbol` 填入该原语名称触发宿主一跳补查。\n"
                "   - **非注释可执行代码举证**：`supported` 的 `evidence_spans` 必须覆盖至少一行真实可执行源码（严禁仅引用纯注释行或空行）。\n"
                "   - **传递可达性与公开库 API 区分**：若静态普查标注 `transitively_unreachable_from_entry_roots`（单内核存在启动/系统调用入口根但目标函数经调用/回调/宏图 BFS 传递不可达），除非候选专门审计未接线空桩，否则不得将未注册死代码/废弃自测判为活跃运行时漏洞；反之，若标注 `exported_public_api_no_intree_caller`（模块化 RTOS/SDK 公开头文件导出 API），**严禁因仓内零调用误判为死代码**。"
            )

    if include_guides:
        guide_txt = render_guides_for_prompt(
            include_taxonomy=not legacy_finding_mode,
            include_baseline=not legacy_finding_mode,
            include_false_positive=True,
            guides=guides,
        )
        return core + "\n\n【冻结评审标准与防误报指南】\n" + guide_txt
    return core


def build_stage2_batch_prompt(
    batch_items: list[dict[str, Any]],
    repos_by_family: dict[str, Path],
    *,
    legacy_finding_mode: bool = False,
    stage2_schema_mode: str = "v42_verdict_first",
) -> str:
    """Build Stage-2 batched prompt strictly obeying the Information Firewall.

    NEVER exposes `harvester_confidence`, `source_kind`, or prior votes to the adjudicator!
    """
    ex_id = str(batch_items[0]["item_id"]) if batch_items else ("rf-01" if legacy_finding_mode else "cand-001")
    if legacy_finding_mode:
        header = (
            f"请独立复核以下 {len(batch_items)} 条发现，并严格按如下 JSON Schema 返回全部 {len(batch_items)} 条结果：\n"
            "{\n"
            '  "reviews": [\n'
            f'    {{"item_id": "{ex_id}", "verdict": "supported|contradicted|insufficient", '
            '"reason": "简洁中文裁决理由（区分代码现象与缺陷/可达性结论）", '
            '"evidence_spans": ["rel/path:start-end"], '
            '"counterevidence_spans": ["rel/path:start-end"]}\n'
            "  ]\n"
            "}\n"
        )
    elif stage2_schema_mode == "v5_reasoning_first":
        header = (
            f"请独立裁决以下 {len(batch_items)} 条候选（`S1`/`M1`/`S2`/`S3`），严格按如下【理由与证据前置】JSON Schema 返回全部 {len(batch_items)} 条结果（先完成源码控制流核验与精确行号取证，最后下裁决）：\n"
            "{\n"
            '  "reviews": [\n'
            f'    {{"item_id": "{ex_id}", '
            '"trace_summary": "<=120字精炼中文源码路径核验推理（直指关键守卫/原语/状态转换，不复述空话）", '
            '"evidence_spans": ["rel/path:start-end"], '
            '"counterevidence_spans": ["rel/path:start-end"], '
            '"verdict": "supported|contradicted|insufficient", '
            '"calibrated_class": "S1|M1|S2|S3|none", '
            '"missing_symbol": "仅当关键仓内被调原语/调用方不在切片内而判 insufficient 时填写单个标识符，否则填空字符串"}\n'
            "  ]\n"
            "}\n"
        )
    else:
        header = (
            f"请独立裁决以下 {len(batch_items)} 条候选（`S1`/`M1`/`S2`/`S3`），并严格按如下 JSON Schema 返回全部 {len(batch_items)} 条结果：\n"
            "{\n"
            '  "reviews": [\n'
            f'    {{"item_id": "{ex_id}", "verdict": "supported|contradicted|insufficient", '
            '"calibrated_class": "S1|M1|S2|S3|none", '
            '"reason": "简洁中文裁决理由（给出源码证据或反证逻辑）", '
            '"evidence_spans": ["rel/path:start-end"], '
            '"counterevidence_spans": ["rel/path:start-end"], '
            '"missing_symbol": "仅当 insufficient 且需补查特定仓内符号时填写单个标识符，否则填空字符串"}\n'
            "  ]\n"
            "}\n"
        )

    blocks = [header]
    for it in batch_items:
        iid = it["item_id"]
        fam = it["family"]
        repo = repos_by_family[fam]
        rendered = render_slice_bundle(repo, it["host_supplied_source_slices"])
        cand = it["candidate"]
        doubt = str(cand.get("doubt_note") or "").strip()
        m1_lines = ""
        if str(cand.get("taxonomy_class") or "").upper() == "M1":
            m1_lines = (
                f"宣称能力（capability）：{cand.get('capability', '')}\n"
                f"宣称超越基线（baseline_exceeded）：{cand.get('baseline_exceeded', '')}\n"
            )
        doubt_line = f"待核实疑问（objective doubt_note）：{doubt}\n" if doubt else ""
        # Optional structured M1 Baseline Anchor & Anti-Stub Host Inspection block (GapVerify)
        anchor_block = ""
        sbundle = it["host_supplied_source_slices"]
        m1_anchor = sbundle.get("m1_baseline_anchor")
        if isinstance(m1_anchor, dict) and m1_anchor.get("applicable"):
            bullets = m1_anchor.get("anchor_bullets") or []
            btxt = "\n".join(f"  {b}" for b in bullets) if bullets else "  (no_applicable_baseline_in_guide)"
            stub_info = sbundle.get("m1_stub_check") or {}
            stub_txt = (
                f"宿主静态桩检测标记：{stub_info.get('signals')}（请核查该代码是否为空桩或极简条件编译包装）\n"
                if stub_info.get("is_stub_suspect") else ""
            )
            anchor_block = (
                f"【宿主基线对照锚点（status={m1_anchor.get('anchor_status')}；{m1_anchor.get('track_class')}）】\n"
                f"{m1_anchor.get('directive', '')}\n"
                f"匹配指南基线条目：\n{btxt}\n"
                + stub_txt
            )
        cls_line = (
            f"原类别：{cand.get('category', '')}\n"
            if legacy_finding_mode else
            f"候选类别：{cand.get('taxonomy_class', '')} / {cand.get('subtype', '')}\n"
        )
        blocks.append(
            f"================ ITEM {iid} ================\n"
            f"内核：{fam}（语言：{it.get('language', 'c')}；赛道：{it.get('track', 'OS Kernel')}）\n"
            + cls_line
            + f"位置：{cand.get('location', '')}\n"
            + f"标题：{cand.get('title', '')}\n"
            + f"描述：{cand.get('description', '')}\n"
            + m1_lines
            + doubt_line
            + anchor_block
            + "\n【宿主提供的冻结源码切片（仅可引用以下行号范围）】\n"
            + rendered
        )
    return "\n\n".join(blocks)


def validate_and_ground_vote(
    parsed: dict[str, Any] | None,
    batch_items: list[dict[str, Any]],
    repos_by_family: dict[str, Path],
    *,
    enforce_non_comment_evidence: bool = False,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Validate one Stage-2 vote JSON and enforce the Symmetrical Code-Proof Gate."""
    if not isinstance(parsed, dict):
        return None, "response_not_json_object"
    rows = parsed.get("reviews")
    if rows is None and isinstance(parsed.get("finding_reviews"), list):
        rows = parsed["finding_reviews"]
    if not isinstance(rows, list):
        return None, "missing_reviews_list"

    by_id: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            return None, "non_dict_review_row"
        iid = row.get("item_id") or row.get("finding_id")
        if len(batch_items) == 1 and len(rows) == 1 and isinstance(iid, str):
            target_iid = batch_items[0]["item_id"]
            cand_alias = str(batch_items[0].get("candidate", {}).get("candidate_id") or "")
            if iid != target_iid and iid in {"cand-001", "rf-01", cand_alias}:
                iid = target_iid
        verdict = str(row.get("verdict") or "").strip().lower()
        trace_summary = row.get("trace_summary")
        reason = trace_summary if (isinstance(trace_summary, str) and trace_summary.strip()) else row.get("reason")
        ev_spans = row.get("evidence_spans")
        ce_spans = row.get("counterevidence_spans")
        if ev_spans is None:
            ev_spans = []
        if ce_spans is None:
            ce_spans = []
        if (
            not isinstance(iid, str)
            or iid in by_id
            or verdict not in VALID_VERDICTS
            or not isinstance(reason, str)
            or not reason.strip()
            or not isinstance(ev_spans, list)
            or not all(isinstance(s, str) for s in ev_spans)
            or not isinstance(ce_spans, list)
            or not all(isinstance(s, str) for s in ce_spans)
        ):
            return None, f"invalid_row_schema({iid!r})"
        clean_reason = reason.strip()
        by_id[iid] = {
            "item_id": iid,
            "verdict": verdict,
            "calibrated_class": str(row.get("calibrated_class") or "").strip().upper(),
            "trace_summary": clean_reason[:240],
            "reason": clean_reason,
            "evidence_spans": ev_spans,
            "counterevidence_spans": ce_spans,
            "missing_symbol": str(row.get("missing_symbol") or "").strip(),
        }

    expected_ids = [it["item_id"] for it in batch_items]
    if set(by_id.keys()) != set(expected_ids):
        return None, f"item_id_mismatch(expected={expected_ids}, got={sorted(by_id.keys())})"

    grounded: list[dict[str, Any]] = []
    for it in batch_items:
        iid = it["item_id"]
        row = by_id[iid]
        repo = repos_by_family[it["family"]]
        sbundle = it["host_supplied_source_slices"]

        valid_ev, ev_errs = [], []
        comment_only_demoted = False
        for raw_ref in row["evidence_spans"]:
            sp, err = check_slice_span(repo, sbundle, raw_ref)
            if sp is not None:
                if enforce_non_comment_evidence and row["verdict"] == "supported" and not _span_has_executable_code_line(repo, sp):
                    ev_errs.append({"ref": raw_ref, "error": "comment_or_blank_only_evidence_span"})
                    comment_only_demoted = True
                else:
                    valid_ev.append(sp)
            else:
                ev_errs.append({"ref": raw_ref, "error": err})

        valid_ce, ce_errs = [], []
        for raw_ref in row["counterevidence_spans"]:
            sp, err = check_slice_span(repo, sbundle, raw_ref)
            if sp is not None:
                valid_ce.append(sp)
            else:
                ce_errs.append({"ref": raw_ref, "error": err})

        raw_verdict = row["verdict"]
        demoted = False
        # Symmetrical Code-Proof Gate:
        # - `supported` requires >= 1 verified executable-code evidence span.
        # - `contradicted` requires >= 1 verified counterevidence span (or evidence span).
        if raw_verdict == "supported" and not valid_ev:
            effective = "insufficient"
            demoted = True
        elif raw_verdict == "contradicted" and not (valid_ce or valid_ev):
            effective = "insufficient"
            demoted = True
        else:
            effective = raw_verdict

        grounded.append({
            "item_id": iid,
            "evidence_source": "host_supplied_source_slices",
            "tool_read_audit": None,
            "raw_verdict": raw_verdict,
            "verdict": effective,
            "calibrated_class": row["calibrated_class"],
            "demoted_for_ungrounded_spans": demoted,
            "demoted_for_comment_only_spans": bool(demoted and comment_only_demoted),
            "trace_summary": row["trace_summary"],
            "reason": row["reason"],
            "verified_spans": valid_ev,
            "verified_counterevidence_spans": valid_ce if valid_ce else (valid_ev if effective == "contradicted" else []),
            "missing_symbol": row.get("missing_symbol", ""),
            "span_errors": ev_errs + ce_errs,
        })
    return grounded, None


def compute_vote_grounding_score(
    vote: dict[str, Any],
    candidate: dict[str, Any] | None = None,
) -> float:
    """Host-only post-firewall grounding specificity score in [0.45, 1.0].

    Measures how concretely a completed vote grounded its verdict inside verified host
    source slices (cross-file span citation, multiple distinct spans, absence of ungrounded
    span demotion). Strictly computed AFTER receiving LLM votes — never enters prompts.
    """
    if vote.get("demoted_for_ungrounded_spans"):
        return 0.45
    verdict = str(vote.get("verdict") or "insufficient")
    spans = (
        vote.get("verified_spans") or []
        if verdict == "supported"
        else (vote.get("verified_counterevidence_spans") or vote.get("verified_spans") or [])
    )
    if verdict == "insufficient":
        return 0.70 if not vote.get("span_errors") else 0.55
    if not spans:
        return 0.50
    score = 0.72
    distinct_files = {str(sp.get("path") or "") for sp in spans if isinstance(sp, dict)}
    if len(distinct_files) >= 2:
        score += 0.16
    elif len(spans) >= 2:
        score += 0.08
    if candidate:
        cand_loc = str(candidate.get("location") or "")
        cand_file = cand_loc.split(":", 1)[0] if ":" in cand_loc else ""
        if cand_file and any(f and f != cand_file for f in distinct_files):
            score += 0.08
    if vote.get("span_errors"):
        score -= 0.08
    return round(max(0.45, min(1.0, score)), 4)


def compute_host_corroboration_prior(
    candidate: dict[str, Any] | None,
    *,
    single_pass_prior: float = 0.45,
) -> float:
    """Host-only Stage-1 cross-view/plugin corroboration prior pi_+ in [0.42, 0.78].

    Strictly used inside the host sequential stopping controller (MSPRT) and NEVER exposed
    to Stage-2 LLM prompts (enforcing the Information Firewall).
    """
    base_prior = max(0.05, min(0.95, float(single_pass_prior)))
    if not candidate:
        return base_prior
    distinct_views = int(candidate.get("stage1_distinct_views_count") or len(candidate.get("stage1_view_kinds_seen") or []))
    pass_hits = int(candidate.get("stage1_pass_hits") or 0)
    has_plugin = bool(candidate.get("has_plugin_corroboration"))
    src_kind = str(candidate.get("source_kind") or "")
    if src_kind == "hybrid_plugin_and_llm" or (has_plugin and pass_hits >= 1):
        return 0.76
    if distinct_views >= 2:
        return 0.74
    if pass_hits >= 3:
        return 0.68
    if pass_hits == 2:
        return max(0.56, base_prior)
    return base_prior


def _aggregate_calibrated_class(matching_votes: list[dict[str, Any]]) -> str:
    vals = [
        str(v.get("calibrated_class") or "").strip().upper()
        for v in matching_votes
        if str(v.get("calibrated_class") or "").strip().upper() in {"S1", "S2", "S3", "M1"}
    ]
    if not vals:
        return ""
    return Counter(vals).most_common(1)[0][0]


def aggregate_msprt_votes(
    votes: list[dict[str, Any]],
    *,
    alpha_fp: float = 0.08,
    beta_fn: float = 0.10,
    alpha_0: float = 0.15,
    candidate_prior: float | None = None,
    candidate: dict[str, Any] | None = None,
    expected_k: int | None = None,
    min_refute_votes: int = 1,
    single_pass_prior: float = 0.45,
    enable_class_calibration: bool = True,
) -> dict[str, Any]:
    """Three-Hypothesis Prior-Weighted Sequential Likelihood-Ratio Decision Rule.

    Inspired by Wald/Dragalin three-hypothesis sequential testing (without claiming formal
    finite-horizon Wald error bounds under uncalibrated emission models). Evaluates
    hypotheses H_+ (valid), H_- (contradicted/invalid), H_0 (indeterminate/abstain)
    sequentially over grounded votes `v_1, ..., v_t`:
      - Confirm (H_+) iff LLR_{+/-} >= log((1 - beta_fn) / alpha_fp) AND LLR_{+/0} >= log(1 / alpha_0),
        AND at least 2 grounded `supported` votes (enforcing multi-vote confirmation safety on EVERY path).
      - Refute  (H_-) iff LLR_{-/+} >= log((1 - alpha_fp) / beta_fn) AND LLR_{-/0} >= log(1 / alpha_0)
        (intentionally asymmetric: strong grounded refutation on a low-prior candidate may early-stop at 1 vote).
      - Abstain (H_0) iff LLR_{0/+} >= log(1 / alpha_0) AND LLR_{0/-} >= log(1 / alpha_0).
      - Horizon fallback (when `scheduled_k` finishes without crossing early-stop boundaries):
        requires `c_sup >= max(2, maj)` and half-boundary positive LLR to confirm, or
        `c_con >= max(2, maj)` and half-boundary negative LLR to refute; otherwise abstains.
    """
    if not (0.0 < alpha_fp < 1.0):
        raise ValueError(f"alpha_fp must lie in (0, 1), got {alpha_fp!r}")
    if not (0.0 < beta_fn < 1.0):
        raise ValueError(f"beta_fn must lie in (0, 1), got {beta_fn!r}")
    if alpha_fp + beta_fn >= 1.0:
        raise ValueError(f"alpha_fp + beta_fn must be < 1.0, got {alpha_fp!r} + {beta_fn!r}")
    if not (0.0 < alpha_0 < 1.0):
        raise ValueError(f"alpha_0 must lie in (0, 1), got {alpha_0!r}")
    if expected_k is not None and int(expected_k) < 1:
        raise ValueError(f"expected_k must be >= 1, got {expected_k!r}")

    completed_k = len(votes)
    scheduled_k = int(expected_k) if expected_k is not None else max(3, completed_k)
    if expected_k is not None and completed_k > scheduled_k:
        raise ValueError(f"Received {completed_k} votes exceeding scheduled expected_k={scheduled_k}")

    # Validate unique, in-schedule `vote_index` (`1 <= vote_index <= scheduled_k`) whenever indexed votes are supplied.
    present_vidx: list[int] = []
    for v in votes:
        vi = v.get("vote_index")
        if vi is not None:
            if not isinstance(vi, int) or isinstance(vi, bool) or vi < 1 or vi > scheduled_k:
                raise ValueError(f"vote_index must lie in [1, {scheduled_k}], got {vi!r}")
            present_vidx.append(vi)
    if present_vidx and len(present_vidx) != len(set(present_vidx)):
        raise ValueError(f"Duplicate scheduled vote_index values in votes: {present_vidx!r}")
    pi_pos = (
        float(candidate_prior)
        if candidate_prior is not None
        else compute_host_corroboration_prior(candidate, single_pass_prior=single_pass_prior)
    )
    pi_pos = max(0.05, min(0.95, pi_pos))
    # Allocate prior mass cleanly across (H_+, H_-, H_0) with fixed indeterminate prior 0.15.
    pi_0 = 0.15
    pi_p = (1.0 - pi_0) * pi_pos
    pi_n = (1.0 - pi_0) * (1.0 - pi_pos)

    thresh_pos_neg = math.log((1.0 - beta_fn) / max(1e-6, alpha_fp))
    thresh_neg_pos = math.log((1.0 - alpha_fp) / max(1e-6, beta_fn))
    thresh_vs_null = math.log(1.0 / max(1e-6, alpha_0))

    if not votes:
        return {
            "policy": "msprt",
            "decision_rule_kind": "prior_weighted_sequential_lr",
            "final_decision": "needs_human_review",
            "effective_verdict": "insufficient",
            "majority_lean": "insufficient",
            "vote_counts": {"supported": 0, "contradicted": 0, "insufficient": 0},
            "scheduled_k": scheduled_k,
            "completed_k": 0,
            "effective_k": 0,
            "execution_incomplete": scheduled_k > 0,
            "unanimous": False,
            "stopped_early": False,
            "stop_hypothesis": "none",
            "candidate_prior": round(pi_pos, 4),
            "prior_p_valid": round(pi_p, 6),
            "posterior_p_valid": 0.0,
            "score_eligible": False,
            "llr_pos_vs_neg": round(math.log(pi_p / pi_n), 4),
            "llr_pos_vs_null": round(math.log(pi_p / pi_0), 4),
            "llr_neg_vs_null": round(math.log(pi_n / pi_0), 4),
            "wald_thresholds": {
                "pos_vs_neg": round(thresh_pos_neg, 4),
                "neg_vs_pos": round(thresh_neg_pos, 4),
                "vs_null": round(thresh_vs_null, 4),
            },
            "reason": "无有效复核投票（执行失败或未返回）。",
            "verified_spans": [],
            "verified_counterevidence_spans": [],
        }

    # Sort sequentially by vote_index if present.
    ordered = (
        sorted(votes, key=lambda v: int(v["vote_index"]))
        if all(isinstance(v.get("vote_index"), int) for v in votes)
        else list(votes)
    )

    log_p = math.log(pi_p)
    log_n = math.log(pi_n)
    log_0 = math.log(pi_0)
    used_votes: list[dict[str, Any]] = []
    stopped_early = False
    stop_hyp = "none"

    for v in ordered:
        used_votes.append(v)
        g = compute_vote_grounding_score(v, candidate)
        verd = str(v.get("verdict") or "insufficient")
        # Calibrated conditional emission probabilities P(v | H_j, g)
        p_sup_hp = 0.78 + 0.12 * g
        p_con_hp = 0.06
        p_ins_hp = max(0.02, 1.0 - p_sup_hp - p_con_hp)

        p_con_hn = 0.78 + 0.12 * g
        p_sup_hn = 0.07
        p_ins_hn = max(0.02, 1.0 - p_con_hn - p_sup_hn)

        p_ins_h0 = 0.74
        p_sup_h0 = 0.14
        p_con_h0 = 0.12

        if verd == "supported":
            log_p += math.log(p_sup_hp)
            log_n += math.log(p_sup_hn)
            log_0 += math.log(p_sup_h0)
        elif verd == "contradicted":
            log_p += math.log(p_con_hp)
            log_n += math.log(p_con_hn)
            log_0 += math.log(p_con_h0)
        else:
            log_p += math.log(p_ins_hp)
            log_n += math.log(p_ins_hn)
            log_0 += math.log(p_ins_h0)

        llr_pn = log_p - log_n
        llr_p0 = log_p - log_0
        llr_n0 = log_n - log_0
        sup_so_far = sum(1 for x in used_votes if x.get("verdict") == "supported")
        con_so_far = sum(1 for x in used_votes if x.get("verdict") == "contradicted")

        # Check three-hypothesis sequential stopping boundaries.
        # Enforce scheduled majority & >= 2 grounded supports on EVERY confirmation path,
        # and enforce `min_refute_votes` (`2` in v5.0 symmetric MSPRT, `1` in legacy v4.0/v4.2) on H_neg (U6).
        min_confirm_sup = max(2, (scheduled_k // 2) + 1)
        min_refute_con = max(1, int(min_refute_votes))
        if sup_so_far >= min_confirm_sup and llr_pn >= thresh_pos_neg and llr_p0 >= thresh_vs_null:
            stop_hyp = "H_pos"
            stopped_early = len(used_votes) < scheduled_k
            break
        if con_so_far >= min_refute_con and (-llr_pn) >= thresh_neg_pos and llr_n0 >= thresh_vs_null:
            stop_hyp = "H_neg"
            stopped_early = len(used_votes) < scheduled_k
            break
        if (-llr_p0) >= thresh_vs_null and (-llr_n0) >= thresh_vs_null:
            stop_hyp = "H_null"
            stopped_early = len(used_votes) < scheduled_k
            break

    # Compute exact normalized posterior over {H_+, H_-, H_0}.
    m_log = max(log_p, log_n, log_0)
    ep, en, e0 = math.exp(log_p - m_log), math.exp(log_n - m_log), math.exp(log_0 - m_log)
    z = ep + en + e0
    post_p, post_n, post_0 = ep / z, en / z, e0 / z

    counts = Counter(v["verdict"] for v in used_votes)
    c_sup, c_con, c_ins = counts.get("supported", 0), counts.get("contradicted", 0), counts.get("insufficient", 0)
    if c_sup > c_con and c_sup > c_ins:
        lean = "supported"
    elif c_con > c_sup and c_con > c_ins:
        lean = "contradicted"
    else:
        lean = "insufficient"

    if stop_hyp == "H_pos":
        eff_verdict, decision = "supported", "confirmed"
    elif stop_hyp == "H_neg":
        eff_verdict, decision = "contradicted", "refuted"
    elif stop_hyp == "H_null":
        eff_verdict, decision = "insufficient", "needs_human_review"
    else:
        # Horizon K_max reached without crossing an early-stop boundary:
        # enforce the two-support safety invariant (`max(2, maj)`) on every path, else abstain!
        maj = max(2, (scheduled_k // 2) + 1)
        if c_sup >= maj and (log_p - log_n) >= 0.5 * thresh_pos_neg and (log_p - log_0) > 0.0:
            eff_verdict, decision = "supported", "confirmed"
        elif c_con >= maj and (log_n - log_p) >= 0.5 * thresh_neg_pos and (log_n - log_0) > 0.0:
            eff_verdict, decision = "contradicted", "refuted"
        else:
            eff_verdict, decision = "insufficient", "needs_human_review"

    matching = [v for v in used_votes if v["verdict"] == eff_verdict] or [v for v in used_votes if v["verdict"] == lean] or used_votes
    rep = matching[0]
    merged_ev: list[dict[str, Any]] = []
    seen_ev: set[str] = set()
    merged_ce: list[dict[str, Any]] = []
    seen_ce: set[str] = set()
    for v in matching:
        for sp in v.get("verified_spans") or []:
            if sp["ref"] not in seen_ev:
                seen_ev.add(sp["ref"])
                merged_ev.append(sp)
        for sp in v.get("verified_counterevidence_spans") or []:
            if sp["ref"] not in seen_ce:
                seen_ce.add(sp["ref"])
                merged_ce.append(sp)

    exec_inc = (len(used_votes) < scheduled_k) and (not stopped_early)
    unanimous = (len(used_votes) > 0) and (len({v["verdict"] for v in used_votes}) == 1) and (not exec_inc)
    return {
        "policy": "msprt",
        "decision_rule_kind": "prior_weighted_sequential_lr",
        "final_decision": decision,
        "effective_verdict": eff_verdict,
        "majority_lean": lean,
        "vote_counts": {"supported": c_sup, "contradicted": c_con, "insufficient": c_ins},
        "scheduled_k": scheduled_k,
        "completed_k": completed_k,
        "effective_k": len(used_votes),
        "execution_incomplete": exec_inc,
        "unanimous": unanimous,
        "stopped_early": stopped_early,
        "stop_hypothesis": stop_hyp,
        "candidate_prior": round(pi_pos, 4),
        "prior_p_valid": round(pi_p, 6),
        "posterior_p_valid": round(post_p, 6),
        "score_eligible": not exec_inc,
        "posterior_p_invalid": round(post_n, 6),
        "posterior_p_null": round(post_0, 6),
        "llr_pos_vs_neg": round(log_p - log_n, 4),
        "llr_pos_vs_null": round(log_p - log_0, 4),
        "llr_neg_vs_null": round(log_n - log_0, 4),
        "wald_thresholds": {
            "pos_vs_neg": round(thresh_pos_neg, 4),
            "neg_vs_pos": round(thresh_neg_pos, 4),
            "vs_null": round(thresh_vs_null, 4),
        },
        "reason": rep["reason"],
        "raw_calibrated_class": _aggregate_calibrated_class(matching) if eff_verdict == "supported" else "",
        "calibrated_class": (
            _aggregate_calibrated_class(matching) if (enable_class_calibration and eff_verdict == "supported") else ""
        ),
        "min_refute_votes": max(1, int(min_refute_votes)),
        "verified_spans": merged_ev,
        "verified_counterevidence_spans": merged_ce,
    }


def msprt_should_stop(
    votes: list[dict[str, Any]],
    *,
    alpha_fp: float = 0.08,
    beta_fn: float = 0.10,
    alpha_0: float = 0.15,
    candidate_prior: float | None = None,
    candidate: dict[str, Any] | None = None,
    scheduled_k: int = 3,
    min_refute_votes: int = 1,
    single_pass_prior: float = 0.45,
    enable_class_calibration: bool = True,
) -> tuple[bool, dict[str, Any]]:
    """Online stopping predicate for MSPRT: returns `(should_stop_now, msprt_state)`."""
    state = aggregate_msprt_votes(
        votes,
        alpha_fp=alpha_fp,
        beta_fn=beta_fn,
        alpha_0=alpha_0,
        candidate_prior=candidate_prior,
        candidate=candidate,
        expected_k=scheduled_k,
        min_refute_votes=min_refute_votes,
        single_pass_prior=single_pass_prior,
        enable_class_calibration=enable_class_calibration,
    )
    return bool(state["stop_hypothesis"] != "none"), state


def aggregate_self_consistency_votes(
    votes: list[dict[str, Any]],
    *,
    policy: str = "strict_consensus",
    expected_k: int | None = None,
    candidate: dict[str, Any] | None = None,
    alpha_fp: float = 0.08,
    beta_fn: float = 0.10,
    min_refute_votes: int = 1,
    single_pass_prior: float = 0.45,
    enable_class_calibration: bool = True,
) -> dict[str, Any]:
    """Aggregate K grounded votes into a final calibrated decision.

    Preserves scheduled vote indices & completeness (`scheduled_k`, `completed_k`,
    `execution_incomplete`) so API/execution failures NEVER silently shrink the
    consensus quorum or shift `k1_first` to a later vote!

    Policies:
      - `k1_first`: prespecified scheduled Vote #1 (`vote_index == 1` when indexed, else votes[0]).
          Missing Vote #1 due to execution failure -> `needs_human_review` (`execution_incomplete=True`).
      - `majority`: strict majority against `scheduled_k` (`>= (scheduled_k // 2) + 1`, i.e. >=2/3 for K=3).
      - `strict_consensus`: unanimous across ALL `scheduled_k` votes (`c == scheduled_k`); any
          dissent OR missing vote -> `needs_human_review`.
      - `adaptive_k2_early_stop`: offline simulation stopping after scheduled Votes 1 & 2 if both
          succeeded and agreed on `supported` or `contradicted`; otherwise uses all votes with `scheduled_k` quorum.
      - `selective_k2`: asymmetric early stop (stops at K=1 on `contradicted`/`insufficient`, K=2 on `supported` agreement).
      - `msprt`: Three-hypothesis Wald/Dragalin conditional-LR Sequential Probability Ratio Test
          with host-side grounding specificity & cross-view corroboration prior.
    """
    if policy == "msprt":
        return aggregate_msprt_votes(
            votes,
            alpha_fp=alpha_fp,
            beta_fn=beta_fn,
            candidate=candidate,
            expected_k=expected_k,
            min_refute_votes=min_refute_votes,
            single_pass_prior=single_pass_prior,
            enable_class_calibration=enable_class_calibration,
        )
    completed_k = len(votes)
    scheduled_k = max(int(expected_k), completed_k) if expected_k is not None else completed_k
    execution_incomplete = completed_k < scheduled_k

    if not votes:
        return {
            "policy": policy,
            "final_decision": "needs_human_review",
            "effective_verdict": "insufficient",
            "majority_lean": "insufficient",
            "vote_counts": {"supported": 0, "contradicted": 0, "insufficient": 0},
            "scheduled_k": scheduled_k,
            "completed_k": 0,
            "effective_k": 0,
            "execution_incomplete": scheduled_k > 0,
            "unanimous": False,
            "reason": "无有效复核投票（执行失败或未返回）。",
            "verified_spans": [],
            "verified_counterevidence_spans": [],
        }

    # Index by scheduled `vote_index` if present so missing Vote #1 is never silently replaced by Vote #2.
    has_vote_indices = all(isinstance(v.get("vote_index"), int) for v in votes)
    by_vidx = {int(v["vote_index"]): v for v in votes} if has_vote_indices else {}

    used_votes = votes
    quorum_denom = scheduled_k
    if policy == "k1_first":
        if has_vote_indices:
            v1 = by_vidx.get(1)
            if v1 is None:
                return {
                    "policy": policy,
                    "final_decision": "needs_human_review",
                    "effective_verdict": "insufficient",
                    "majority_lean": "insufficient",
                    "vote_counts": {"supported": 0, "contradicted": 0, "insufficient": 0},
                    "scheduled_k": scheduled_k,
                    "completed_k": completed_k,
                    "effective_k": 0,
                    "execution_incomplete": True,
                    "unanimous": False,
                    "reason": "预定第 1 票执行失败，未静默顺延至后续投票。",
                    "verified_spans": [],
                    "verified_counterevidence_spans": [],
                }
            used_votes = [v1]
        else:
            used_votes = votes[:1]
        quorum_denom = 1
    elif policy == "selective_k2" and scheduled_k >= 2:
        v1 = by_vidx.get(1) if has_vote_indices else (votes[0] if len(votes) >= 1 else None)
        v2 = by_vidx.get(2) if has_vote_indices else (votes[1] if len(votes) >= 2 else None)
        if v1 is not None and v1["verdict"] in ("contradicted", "insufficient") and completed_k == 1:
            used_votes = [v1]
            quorum_denom = 1
            execution_incomplete = False
        elif (
            v1 is not None
            and v2 is not None
            and v1["verdict"] == v2["verdict"]
            and v1["verdict"] in VALID_VERDICTS
        ):
            used_votes = [v1, v2]
            quorum_denom = 2
            execution_incomplete = False
    elif policy == "adaptive_k2_early_stop" and scheduled_k >= 2:
        v1 = by_vidx.get(1) if has_vote_indices else (votes[0] if len(votes) >= 1 else None)
        v2 = by_vidx.get(2) if has_vote_indices else (votes[1] if len(votes) >= 2 else None)
        # Any two equal grounded verdicts (`supported`, `contradicted`, or `insufficient`)
        # mathematically determine the 3-vote majority outcome!
        if (
            v1 is not None
            and v2 is not None
            and v1["verdict"] == v2["verdict"]
            and v1["verdict"] in VALID_VERDICTS
        ):
            used_votes = [v1, v2]
            quorum_denom = 2
            execution_incomplete = False

    counts = Counter(v["verdict"] for v in used_votes)
    c_sup = counts.get("supported", 0)
    c_con = counts.get("contradicted", 0)
    c_ins = counts.get("insufficient", 0)
    eff_k = len(used_votes)

    if c_sup > c_con and c_sup > c_ins:
        lean = "supported"
    elif c_con > c_sup and c_con > c_ins:
        lean = "contradicted"
    else:
        lean = "insufficient"

    unanimous = (eff_k == quorum_denom) and ((c_sup == quorum_denom) or (c_con == quorum_denom) or (c_ins == quorum_denom))
    maj_thresh = (quorum_denom // 2) + 1

    if policy == "k1_first":
        v0 = used_votes[0]["verdict"]
        eff_verdict = v0
        decision = {"supported": "confirmed", "contradicted": "refuted", "insufficient": "needs_human_review"}[v0]
    elif policy == "strict_consensus":
        if c_sup == quorum_denom:
            eff_verdict, decision = "supported", "confirmed"
        elif c_con == quorum_denom:
            eff_verdict, decision = "contradicted", "refuted"
        else:
            eff_verdict, decision = "insufficient", "needs_human_review"
    elif policy in {"majority", "adaptive_k2_early_stop", "selective_k2"}:
        if c_sup >= maj_thresh:
            eff_verdict, decision = "supported", "confirmed"
        elif c_con >= maj_thresh:
            eff_verdict, decision = "contradicted", "refuted"
        else:
            eff_verdict, decision = "insufficient", "needs_human_review"
    else:
        raise ValueError(f"Unknown aggregation policy: {policy!r}")

    matching = [v for v in used_votes if v["verdict"] == eff_verdict] or [v for v in used_votes if v["verdict"] == lean] or used_votes
    rep = matching[0]
    merged_ev: list[dict[str, Any]] = []
    seen_ev: set[str] = set()
    merged_ce: list[dict[str, Any]] = []
    seen_ce: set[str] = set()
    for v in matching:
        for sp in v.get("verified_spans") or []:
            if sp["ref"] not in seen_ev:
                seen_ev.add(sp["ref"])
                merged_ev.append(sp)
        for sp in v.get("verified_counterevidence_spans") or []:
            if sp["ref"] not in seen_ce:
                seen_ce.add(sp["ref"])
                merged_ce.append(sp)

    return {
        "policy": policy,
        "final_decision": decision,
        "effective_verdict": eff_verdict,
        "majority_lean": lean,
        "vote_counts": {"supported": c_sup, "contradicted": c_con, "insufficient": c_ins},
        "scheduled_k": scheduled_k,
        "completed_k": completed_k,
        "effective_k": eff_k,
        "execution_incomplete": execution_incomplete,
        "unanimous": unanimous,
        "reason": rep["reason"],
        "raw_calibrated_class": _aggregate_calibrated_class(matching) if eff_verdict == "supported" else "",
        "calibrated_class": (
            _aggregate_calibrated_class(matching) if (enable_class_calibration and eff_verdict == "supported") else ""
        ),
        "verified_spans": merged_ev,
        "verified_counterevidence_spans": merged_ce,
    }


def run_stage2_adjudication(
    items: list[dict[str, Any]],
    repos_by_family: dict[str, Path],
    *,
    out_dir: Path,
    upstream: str,
    api_key: str,
    model: str,
    k_votes: int = 3,
    batch_size: int = 1,
    temperature: float = 0.35,
    include_guides: bool = True,
    strict_noguide_prompt: bool = False,
    legacy_finding_mode: bool = False,
    aggregation_policy: str = "majority",
    early_stop_k2: bool = False,
    selective_k2: bool = False,
    msprt_early_stop: bool = False,
    msprt_alpha_fp: float = 0.08,
    msprt_beta_fn: float = 0.10,
    msprt_min_refute_votes: int = 1,
    msprt_single_pass_prior: float = 0.45,
    stage2_schema_mode: str = "v42_verdict_first",
    stage2_clean_retry: bool = False,
    stage2_comment_gate_and_calibration: bool = False,
    enable_dual_window_slicing: bool = False,
    repo_index_by_family: dict[str, Any] | None = None,
    dollar_budget: Any | None = None,
    max_requests: int | None = None,
    max_total_tokens: int | None = None,
    max_prompt_tokens: int = 65_536,
    max_completion_tokens: int = 4_096,
    budget_ttl_seconds: int = 86_400,
    extra_body: dict[str, Any] | None = None,
    timeout: int = 240,
    max_workers: int = 1,
    guides: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute K-vote self-consistent Stage-2 adjudication over host-supplied slices.

    Default `batch_size=1` enforces strict **Item-Isolation** (zero cross-item batch
    contrast drift across runs!) while keeping full provider prompt caching on system
    prompt + votes 2..K.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    loaded_guides = guides if guides is not None else load_guides()
    system_prompt = build_stage2_system_prompt(
        include_guides=include_guides,
        legacy_finding_mode=legacy_finding_mode,
        strict_noguide_prompt=strict_noguide_prompt,
        stage2_comment_gate_and_calibration=stage2_comment_gate_and_calibration,
        guides=loaded_guides,
    )

    batches: list[list[dict[str, Any]]] = [
        items[i:i + max(1, batch_size)] for i in range(0, len(items), max(1, batch_size))
    ]
    # Keep explicit caller request/token caps strictly binding; auto-size only when omitted.
    eff_max_requests = int(max_requests) if max_requests is not None else (len(batches) * k_votes * 3 + 8)
    eff_max_tokens = (
        int(max_total_tokens)
        if max_total_tokens is not None
        else (eff_max_requests * (max_prompt_tokens + max_completion_tokens))
    )
    policy = {
        "version": 1,
        "budget_id": f"stage2:k{k_votes}:{out_dir.name}",
        "max_requests": eff_max_requests,
        "max_total_tokens": eff_max_tokens,
        "expires_at": time.time() + max(60, int(budget_ttl_seconds)),
        "models": {
            model: {
                "max_prompt_tokens": max_prompt_tokens,
                "max_completion_tokens": max_completion_tokens,
                "bound_basis": f"Stage-2 host-sliced K={k_votes} self-consistency adjudication.",
            }
        },
    }
    budget = RequestBudget.create(out_dir / "budget.jsonl", policy)
    proxy = RecordingProxy(upstream, api_key, out_dir / "egress", timeout=timeout, budget=budget)
    started = time.monotonic()

    state_lock = threading.Lock()
    votes_by_item: dict[str, list[dict[str, Any]]] = {it["item_id"]: [] for it in items}
    early_stopped_items: set[str] = set()
    saved_votes_k2: int = 0
    rescue_calls_count: int = 0
    budget_exhausted_items: list[str] = []
    usages: list[dict[str, Any] | None] = []
    abort_state: dict[str, Any] = {
        "aborted_on_billing_error": False,
        "aborted_on_dollar_cap": False,
        "aborted_on_request_budget": False,
        "request_budget_stop_reason": "",
        "dollar_cap_stop_reason": "",
    }

    def _is_aborted() -> bool:
        return bool(
            abort_state["aborted_on_billing_error"]
            or abort_state["aborted_on_dollar_cap"]
            or abort_state["aborted_on_request_budget"]
        )

    def _run_one_batch(b_pair: tuple[int, list[dict[str, Any]]]) -> list[dict[str, Any]]:
        nonlocal saved_votes_k2, rescue_calls_count
        b_idx, batch = b_pair
        b_logs: list[dict[str, Any]] = []
        with state_lock:
            if _is_aborted():
                return b_logs
        bid = f"batch-{b_idx:02d}"
        user_prompt = build_stage2_batch_prompt(
            batch,
            repos_by_family,
            legacy_finding_mode=legacy_finding_mode,
            stage2_schema_mode=stage2_schema_mode,
        )
        for vote_idx in range(1, k_votes + 1):
            with state_lock:
                if _is_aborted():
                    break
            if (msprt_early_stop or aggregation_policy == "msprt") and vote_idx >= 2 and len(batch) == 1:
                iid0 = batch[0]["item_id"]
                with state_lock:
                    vlist0 = list(votes_by_item[iid0])
                if vlist0:
                    stop_now, _mstate = msprt_should_stop(
                        vlist0,
                        alpha_fp=msprt_alpha_fp,
                        beta_fn=msprt_beta_fn,
                        candidate=batch[0].get("candidate"),
                        scheduled_k=k_votes,
                        min_refute_votes=msprt_min_refute_votes,
                        single_pass_prior=msprt_single_pass_prior,
                    )
                    if stop_now:
                        rem_skip = k_votes - vote_idx + 1
                        with state_lock:
                            early_stopped_items.add(iid0)
                            saved_votes_k2 += rem_skip
                        for skip_v in range(vote_idx, k_votes + 1):
                            b_logs.append({
                                "batch_id": bid,
                                "vote_index": skip_v,
                                "item_ids": [iid0],
                                "attempts": 0,
                                "physical_attempts": 0,
                                "status": "early_stopped_msprt",
                                "error": None,
                            })
                        break
            elif selective_k2 and vote_idx >= 2 and len(batch) == 1:
                iid0 = batch[0]["item_id"]
                with state_lock:
                    vlist0 = list(votes_by_item[iid0])
                by_vi = {int(v.get("vote_index", 0)): v for v in vlist0}
                # Selective-K2: stop immediately after Vote #1 if contradicted or unrescuable insufficient!
                if vote_idx == 2 and 1 in by_vi and by_vi[1]["verdict"] in ("contradicted", "insufficient"):
                    with state_lock:
                        early_stopped_items.add(iid0)
                        saved_votes_k2 += (k_votes - 1)
                    for skip_v in range(2, k_votes + 1):
                        b_logs.append({
                            "batch_id": bid,
                            "vote_index": skip_v,
                            "item_ids": [iid0],
                            "attempts": 0,
                            "physical_attempts": 0,
                            "status": "early_stopped_k2",
                            "error": None,
                        })
                    break
                if vote_idx >= 3 and 1 in by_vi and 2 in by_vi and by_vi[1]["verdict"] == by_vi[2]["verdict"] and by_vi[1]["verdict"] in VALID_VERDICTS:
                    with state_lock:
                        early_stopped_items.add(iid0)
                        saved_votes_k2 += 1
                    b_logs.append({
                        "batch_id": bid,
                        "vote_index": vote_idx,
                        "item_ids": [iid0],
                        "attempts": 0,
                        "physical_attempts": 0,
                        "status": "early_stopped_k2",
                        "error": None,
                    })
                    continue
            elif early_stop_k2 and vote_idx >= 3 and len(batch) == 1:
                iid0 = batch[0]["item_id"]
                with state_lock:
                    vlist0 = list(votes_by_item[iid0])
                by_vi = {int(v.get("vote_index", 0)): v for v in vlist0}
                if 1 in by_vi and 2 in by_vi and by_vi[1]["verdict"] == by_vi[2]["verdict"] and by_vi[1]["verdict"] in VALID_VERDICTS:
                    with state_lock:
                        early_stopped_items.add(iid0)
                        saved_votes_k2 += 1
                    b_logs.append({
                        "batch_id": bid,
                        "vote_index": vote_idx,
                        "item_ids": [iid0],
                        "attempts": 0,
                        "physical_attempts": 0,
                        "status": "early_stopped_k2",
                        "error": None,
                    })
                    continue

            lbl = f"stage2-{bid}-v{vote_idx}"
            messages = [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ]
            grounded_rows: list[dict[str, Any]] | None = None
            last_err: str | None = None
            attempts = 0
            physical_attempts = 0
            for attempt in range(2):
                with state_lock:
                    if _is_aborted():
                        if not last_err:
                            last_err = "aborted_before_retry"
                        break
                attempts += 1
                payload: dict[str, Any] = {
                    "model": model,
                    "messages": messages,
                    "temperature": temperature,
                    "max_tokens": max_completion_tokens,
                    "stream": False,
                }
                if extra_body:
                    payload.update(extra_body)
                comp = dispatch_budgeted_chat_completion(
                    proxy.base_url,
                    payload,
                    timeout=timeout,
                    max_transient_retries=2,
                    label=lbl,
                    dollar_budget=dollar_budget,
                    budget_tag=f"stage2-{bid}-v{vote_idx}-a{attempt + 1}",
                    state_lock=state_lock,
                    abort_state=abort_state,
                    usages=usages,
                    max_completion_tokens=max_completion_tokens,
                )
                physical_attempts += int(comp.get("physical_attempts") or 0)
                if comp.get("dollar_cap_refused"):
                    with state_lock:
                        for bit in batch:
                            if bit["item_id"] not in budget_exhausted_items:
                                budget_exhausted_items.append(bit["item_id"])
                if comp.get("error"):
                    last_err = str(comp["error"])
                    break
                content = str(comp.get("content") or "")
                parsed = extract_json_object(content)
                rows, verr = validate_and_ground_vote(
                    parsed,
                    batch,
                    repos_by_family,
                    enforce_non_comment_evidence=stage2_comment_gate_and_calibration,
                )
                if rows is not None:
                    grounded_rows = rows
                    last_err = None
                    break
                last_err = verr or "validation_failed"
                if stage2_clean_retry:
                    # U6: Stateless clean-context retry — NEVER append failed/truncated assistant output back into messages!
                    messages = [
                        {"role": "system", "content": system_prompt},
                        {
                            "role": "user",
                            "content": (
                                user_prompt
                                + f"\n\n【干净重试长度与格式硬约束：前次输出未能解析（{last_err}）。"
                                "请严格仅输出一个闭合合法的 JSON 对象（严禁任何 Markdown 围栏或前后散文），"
                                "将 `trace_summary` 精简控制在 100 字以内，覆盖全部 item_id！】"
                            ),
                        },
                    ]
                else:
                    messages = messages + [
                        {"role": "assistant", "content": content},
                        {
                            "role": "user",
                            "content": (
                                f"上一次输出未通过格式校验（原因：{last_err}）。"
                                "请严格仅输出一个合法 JSON 对象，包含 `reviews` 数组并覆盖本批全部 item_id。"
                            ),
                        },
                    ]

            # 1-Hop On-Demand Symbol Rescue on Vote #1 `insufficient` (fully budget- & abort-governed)!
            if (
                vote_idx == 1
                and len(batch) == 1
                and grounded_rows is not None
                and grounded_rows[0]["verdict"] == "insufficient"
                and grounded_rows[0].get("missing_symbol")
                and repo_index_by_family
                and batch[0]["family"] in repo_index_by_family
            ):
                with state_lock:
                    skip_rescue = _is_aborted()
                if not skip_rescue:
                    from .repo_index import augment_slice_for_missing_symbol
                    it0 = batch[0]
                    fam0 = it0["family"]
                    msym = str(grounded_rows[0]["missing_symbol"])
                    new_sb, added_sp = augment_slice_for_missing_symbol(
                        repos_by_family[fam0],
                        it0["host_supplied_source_slices"],
                        repo_index_by_family[fam0],
                        msym,
                        enable_dual_window_slicing=enable_dual_window_slicing,
                    )
                    if added_sp:
                        it0["host_supplied_source_slices"] = new_sb
                        user_prompt = build_stage2_batch_prompt(
                            batch,
                            repos_by_family,
                            legacy_finding_mode=legacy_finding_mode,
                            stage2_schema_mode=stage2_schema_mode,
                        )
                        rlbl = f"stage2-{bid}-v1-rescue"
                        rpayload: dict[str, Any] = {
                            "model": model,
                            "messages": [
                                {"role": "system", "content": system_prompt},
                                {"role": "user", "content": user_prompt},
                            ],
                            "temperature": temperature,
                            "max_tokens": max_completion_tokens,
                            "stream": False,
                        }
                        if extra_body:
                            rpayload.update(extra_body)
                        rcomp = dispatch_budgeted_chat_completion(
                            proxy.base_url,
                            rpayload,
                            timeout=timeout,
                            max_transient_retries=2,
                            label=rlbl,
                            dollar_budget=dollar_budget,
                            budget_tag=f"stage2-{bid}-v1-rescue",
                            state_lock=state_lock,
                            abort_state=abort_state,
                            usages=usages,
                            max_completion_tokens=max_completion_tokens,
                        )
                        r_phys = int(rcomp.get("physical_attempts") or 0)
                        with state_lock:
                            rescue_calls_count += r_phys
                            if rcomp.get("dollar_cap_refused") and it0["item_id"] not in budget_exhausted_items:
                                budget_exhausted_items.append(it0["item_id"])
                        if not rcomp.get("error"):
                            rrows, _ = validate_and_ground_vote(
                                extract_json_object(str(rcomp.get("content") or "")),
                                batch,
                                repos_by_family,
                                enforce_non_comment_evidence=stage2_comment_gate_and_calibration,
                            )
                            if rrows is not None:
                                grounded_rows = rrows
                                grounded_rows[0]["rescued_by_symbol"] = msym
                                grounded_rows[0]["rescue_added_spans"] = added_sp

            if grounded_rows is not None:
                with state_lock:
                    for row in grounded_rows:
                        row["vote_index"] = vote_idx
                        votes_by_item[row["item_id"]].append(row)
            if grounded_rows is not None:
                b_status = "ok"
            elif abort_state["aborted_on_billing_error"]:
                b_status = "billing_aborted"
            elif abort_state["aborted_on_dollar_cap"] or abort_state["aborted_on_request_budget"]:
                b_status = "budget_stopped"
            else:
                b_status = "failed"
            b_logs.append({
                "batch_id": bid,
                "vote_index": vote_idx,
                "item_ids": [it["item_id"] for it in batch],
                "attempts": attempts,
                "physical_attempts": physical_attempts,
                "status": b_status,
                "error": last_err,
            })
        return b_logs

    batch_logs: list[dict[str, Any]] = []
    with proxy:
        indexed_batches = list(enumerate(batches, 1))
        if max_workers > 1 and len(indexed_batches) > 1:
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                for b_logs in pool.map(_run_one_batch, indexed_batches):
                    batch_logs.extend(b_logs)
        else:
            for b_pair in indexed_batches:
                batch_logs.extend(_run_one_batch(b_pair))

    # Aggregate every item under ALL standard policies simultaneously, preserving `expected_k=k_votes`!
    adjudicated_items: list[dict[str, Any]] = []
    for it in items:
        iid = it["item_id"]
        vlist = votes_by_item[iid]
        is_early_k2 = iid in early_stopped_items
        if (msprt_early_stop or aggregation_policy == "msprt") and aggregation_policy in ("majority", "msprt"):
            eff_policy = "msprt"
        elif selective_k2 and aggregation_policy == "majority":
            eff_policy = "selective_k2"
        elif early_stop_k2 and aggregation_policy == "majority":
            eff_policy = "adaptive_k2_early_stop"
        else:
            eff_policy = aggregation_policy
        agg_primary = aggregate_self_consistency_votes(
            vlist,
            policy=eff_policy,
            expected_k=k_votes,
            candidate=it.get("candidate"),
            alpha_fp=msprt_alpha_fp,
            beta_fn=msprt_beta_fn,
            min_refute_votes=msprt_min_refute_votes,
            single_pass_prior=msprt_single_pass_prior,
            enable_class_calibration=bool(stage2_comment_gate_and_calibration),
        )
        counts_v = Counter(v.get("verdict") for v in vlist)
        maj_need = (k_votes // 2) + 1
        maj_settled = (len(vlist) >= k_votes) or any(
            counts_v.get(vk, 0) >= maj_need for vk in ("supported", "contradicted", "insufficient")
        )
        strict_settled = (len(vlist) >= k_votes) or (len({v.get("verdict") for v in vlist}) > 1)

        def _unavailable_comparator(pol_name: str) -> dict[str, Any]:
            return {
                "policy": pol_name,
                "status": "unavailable_early_stopped",
                "final_decision": None,
                "effective_verdict": None,
                "majority_lean": None,
                "vote_counts": {
                    "supported": counts_v.get("supported", 0),
                    "contradicted": counts_v.get("contradicted", 0),
                    "insufficient": counts_v.get("insufficient", 0),
                },
                "scheduled_k": k_votes,
                "completed_k": len(vlist),
                "effective_k": len(vlist),
                "execution_incomplete": True,
                "unanimous": False,
                "reason": f"由于早停策略 `{eff_policy}` 在第 {len(vlist)}/{k_votes} 票终止，未观测完整 K 票对照策略 `{pol_name}`。",
                "verified_spans": [],
                "verified_counterevidence_spans": [],
            }

        cal_enabled_flag = bool(stage2_comment_gate_and_calibration)
        agg_all = {
            "k1_first": aggregate_self_consistency_votes(
                vlist, policy="k1_first", expected_k=k_votes, enable_class_calibration=cal_enabled_flag
            ),
            "majority": (
                aggregate_self_consistency_votes(
                    vlist, policy="majority", expected_k=k_votes, enable_class_calibration=cal_enabled_flag
                )
                if (maj_settled or not is_early_k2)
                else _unavailable_comparator("majority")
            ),
            "strict_consensus": (
                aggregate_self_consistency_votes(
                    vlist, policy="strict_consensus", expected_k=k_votes, enable_class_calibration=cal_enabled_flag
                )
                if (strict_settled or not is_early_k2)
                else _unavailable_comparator("strict_consensus")
            ),
            "adaptive_k2_early_stop": (
                aggregate_self_consistency_votes(
                    vlist, policy="adaptive_k2_early_stop", expected_k=k_votes, enable_class_calibration=cal_enabled_flag
                )
                if (len(vlist) >= min(2, k_votes) or not is_early_k2)
                else _unavailable_comparator("adaptive_k2_early_stop")
            ),
            "selective_k2": aggregate_self_consistency_votes(
                vlist, policy="selective_k2", expected_k=k_votes, enable_class_calibration=cal_enabled_flag
            ),
            "msprt": aggregate_msprt_votes(
                vlist,
                alpha_fp=msprt_alpha_fp,
                beta_fn=msprt_beta_fn,
                candidate=it.get("candidate"),
                expected_k=k_votes,
                min_refute_votes=msprt_min_refute_votes,
                single_pass_prior=msprt_single_pass_prior,
                enable_class_calibration=cal_enabled_flag,
            ),
        }
        exec_inc = (len(vlist) < k_votes) and (not is_early_k2)
        adjudicated_items.append({
            "item_id": iid,
            "family": it["family"],
            "language": it.get("language", "c"),
            "candidate": it["candidate"],
            "votes": vlist,
            "scheduled_k": k_votes,
            "completed_k": len(vlist),
            "effective_k": agg_primary.get("effective_k", len(vlist)),
            "early_stopped_k2": is_early_k2,
            "stopped_early": bool(agg_primary.get("stopped_early", is_early_k2)),
            "stop_hypothesis": agg_all["msprt"].get("stop_hypothesis", "none"),
            "execution_incomplete": exec_inc,
            "score_eligible": (len(vlist) > 0) and (not exec_inc),
            "primary_policy": eff_policy,
            "decision": agg_primary["final_decision"],
            "effective_verdict": agg_primary["effective_verdict"],
            "prior_p_valid": agg_all["msprt"]["prior_p_valid"],
            "posterior_p_valid": 0.0 if len(vlist) == 0 else agg_all["msprt"]["posterior_p_valid"],
            "vote_counts": agg_primary["vote_counts"],
            "unanimous": agg_primary["unanimous"],
            "reason": agg_primary["reason"],
            "raw_calibrated_class": agg_primary.get("raw_calibrated_class", ""),
            "calibrated_class": agg_primary.get("calibrated_class", "") if cal_enabled_flag else "",
            "verified_spans": agg_primary["verified_spans"],
            "verified_counterevidence_spans": agg_primary["verified_counterevidence_spans"],
            "policy_aggregations": agg_all,
        })

    wall_s = round(time.monotonic() - started, 3)
    cost = compute_usage_cost(usages)
    egress_rec = reconcile_egress_ledger(out_dir, len(usages), budget)
    total_vote_calls = sum(int(b.get("physical_attempts") or b.get("attempts") or 0) for b in batch_logs)
    aborted_on_billing_error = bool(abort_state["aborted_on_billing_error"])
    aborted_on_dollar_cap = bool(abort_state["aborted_on_dollar_cap"])
    aborted_on_request_budget = bool(abort_state["aborted_on_request_budget"])
    result = {
        "stage": "stage2_adjudication",
        "model": model,
        "k_votes": k_votes,
        "batch_size": batch_size,
        "temperature": temperature,
        "include_guides": include_guides,
        "stage2_comment_gate_and_calibration": bool(stage2_comment_gate_and_calibration),
        "legacy_finding_mode": legacy_finding_mode,
        "aggregation_policy": aggregation_policy,
        "early_stop_k2": early_stop_k2,
        "selective_k2": selective_k2,
        "msprt_early_stop": msprt_early_stop,
        "early_stopped_k2_items": len(early_stopped_items),
        "saved_votes_k2": saved_votes_k2,
        "rescue_calls": rescue_calls_count,
        "total_calls_including_rescue": total_vote_calls + rescue_calls_count,
        "aborted_on_billing_error": aborted_on_billing_error,
        "aborted_on_dollar_cap": aborted_on_dollar_cap,
        "aborted_on_request_budget": aborted_on_request_budget,
        "request_budget_stop_reason": str(abort_state["request_budget_stop_reason"] or ""),
        "budget_exhausted_items": budget_exhausted_items,
        "all_batches_completed": (
            (not aborted_on_billing_error)
            and (not aborted_on_dollar_cap)
            and (not aborted_on_request_budget)
            and len(batch_logs) == len(batches) * k_votes
            and all(b["status"] in ("ok", "early_stopped_k2", "early_stopped_msprt") for b in batch_logs)
        ),
        "incomplete_items_count": sum(1 for it in adjudicated_items if it["execution_incomplete"]),
        "items": adjudicated_items,
        "batch_logs": batch_logs,
        "egress": cost,
        "egress_reconciliation": egress_rec,
        "dollar_budget": dollar_budget.to_dict() if dollar_budget is not None else None,
        "wall_seconds": wall_s,
    }
    (out_dir / "stage2_result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return result
