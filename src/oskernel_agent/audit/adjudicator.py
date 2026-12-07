"""Stage-2 Independent Host-Sliced Self-Consistency Adjudicator.

Implements Sashiko-inspired decoupled verification + Wang et al. (ICLR 2023)
Self-Consistency voting with strict provenance & anti-anchoring guardrails:
  1. **Information Firewall**: Hides Stage-1 `harvester_confidence` (`confident` vs
     `uncertain`), `source_kind` (LLM vs static plugin), and any prior votes from
     the adjudicator! Only the factual claim, location, objective `doubt_note`,
     host-supplied source slices (from `slicer.py` v2), and pinned `.md` guides
     are passed.
  2. **Symmetrical Code-Proof Gate**:
     - `supported` requires >= 1 verified `evidence_span` strictly inside host slices;
       otherwise automatically demoted to `insufficient`.
     - `contradicted` requires >= 1 verified `counterevidence_span` (or `evidence_span`)
       strictly inside host slices; otherwise automatically demoted to `insufficient`.
  3. **K-Vote Self-Consistency & Consensus Routing**:
     - Runs K independent votes (default K=3) over identical prefix-cached prompts
       at controlled `temperature` (e.g. 0.35), so votes 2..K hit prompt cache!
     - Prespecified Vote #1 yields an exact, unbiased, paired `K=1` ablation with
       zero extra API calls.
     - Computes BOTH:
         * `majority` policy (`>= ceil(2K/3)` or strict majority -> confirmed/refuted, else needs_human_review)
         * `strict_consensus` policy (`K/K` unanimous -> confirmed/refuted; any 2–1 split or
           missing decisive evidence -> `needs_human_review` with exact vote tally)
         * `adaptive_early_stop` offline simulation (stop after K=2 if votes 1 & 2 agree
           and grounded; invoke vote 3 only on disagreement!).
  4. **Legacy Compatibility Mode**:
     - Also supports `legacy_finding_mode=True` for direct apples-to-apples re-evaluation
       on `dev-12` and `FreeRTOS queue.c holdout-8`.
"""
from __future__ import annotations

import json
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from oskernel_agent.engines.request_budget import RequestBudget
from oskernel_agent.engines.request_recorder import RecordingProxy

from .guides_loader import load_guides, render_guides_for_prompt
from .harvester import compute_usage_cost, extract_json_object, post_chat_completion
from .schema import VALID_VERDICTS
from .slicer import check_slice_span, render_slice_bundle


def build_stage2_system_prompt(
    *,
    include_guides: bool = True,
    legacy_finding_mode: bool = False,
    strict_noguide_prompt: bool = False,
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
            "你将收到待裁决的候选条目（`S1` 重大功能缺陷、`S2` 安全与崩溃漏洞、`S3` 跨层逻辑与泄漏缺陷，或 `M1` 超越基线优点）以及宿主静态提取的冻结源码切片与全仓完备普查证明。\n"
            "你没有外部文件交互工具，必须严格依据下方源码切片、宿主普查证明与冻结领域标准独立作出裁决：\n"
            "1. **对 `S1`/`S2`/`S3` 缺陷候选的裁决准则**：\n"
            "   - 判 `supported`：源码切片（结合下方『宿主全仓完备普查证明』）直接证实该缺陷真实存在且未被调用方守卫/配套方法化解（包括：测试特判 S1-A、空桩/哑句柄/静默丢数据 S1-B、严重语义退化 S1-C、注释/接口契约背离 S1-D；权限漏检/未受控分配/持自旋锁跨用户态拷贝/用户态可达 `todo!`/`unreachable!` panic S2；参数位宽或指针类型失配/跨层错误码或标志契约失配/全局表或槽位获取后无释放路径泄漏/行规程或目录缓存状态机错误 S3）。\n"
            "   - **善用『宿主全仓完备普查证明』消除伪 insufficient（关键）**：当切片附有『宿主全仓完备普查证明』指出某全局表全仓 `0` 次移除调用、某结构体全仓 `impl Drop` 数为 `0`、或某信号/标志全仓出现 `0` 次时，该全仓不存在性已由宿主对 100% 仓库源码静态穷举证实，**严禁**再以『切片外可能有释放/发送逻辑』为由误判 `insufficient`！\n"
            "   - **两步防误报证伪门禁（判 `supported` 前必查，任一命中即判 `contradicted`）**：\n"
            "     (a) **所属类型、函数职责边界与布尔代数核验**：核对切片头的 `enclosing=impl ...` 标记（严禁把 `impl File` 方法张冠李戴为 `impl Directory`）；裁决必须严格针对候选 `location` 所在函数的真实职责——若候选指控函数 A（如输入轮询 `poll`）缺失某逻辑（如阻塞阈值 `VMIN`），但函数 A 自身守卫正确且该职责本就属于并已由同文件函数 B（如 `read`）承担，必须判 `contradicted`（不得把函数 B 的独立问题算在正常工作的函数 A 头上）；对复杂条件分支（如 `!(A || B || C)` 与 `!A && !B && !C`）必须先做德摩根等价验算，逻辑等价者必须判 `contradicted`！\n"
            "     (b) **区分『丢弃参数的真哑桩』与『Linux/POSIX 正常语义』**：若某命令分支读取了用户开关参数（如 `_enabled`）却完全丢弃不改任何状态便直接返回 `Ok(0)`，即使其他命令（如 `F_SETOWN`）存在相关状态表，该分支本身仍属确凿的 `S1-B` 伪实现，应判 `supported`；同理，`ENOTTY`（`NotATty`）在 POSIX 中专用于非法 `ioctl`，对字符设备（如 `>> /dev/null`）执行 `O_APPEND` 写入返回 `NotATty` 属于真实契约错误而非标准行为。反之，若源码确实符合真实 Linux 语义（如只读目录 `write` 返回 `EBADF`、`/dev/full` 的 `read` 填零且仅 `write` 返 `ENOSPC`、`readlinkat` 对 `size<=0` 返 `EINVAL` 且允许 `O_PATH`、`utimensat` 在 `FS_APPEND_FL` 上允许全 `UTIME_NOW`/`UTIME_OMIT`），必须判 `contradicted`！\n"
            "   - 判 `insufficient`：仅当核心结论确实依赖未提供的外部库或切片外某个具体仓内函数/类型，且『宿主全仓完备普查证明』也未覆盖时才判 `insufficient`，并在 `missing_symbol` 字段填入最关键的 1 个待补查函数名或类型名（无则留空 `\"\"`）。\n"
            "2. **对 `M1` 候选（超越基线的工程优点）**：\n"
            "   - 判 `supported`：源码直接证实该机制在仓库内真实完整落地、入口可达且实质超越 `baseline_knowledge.md` 的 Tier-0 基线。\n"
            "   - 判 `contradicted`：仅属 Tier-0 常规教学基线水平、常规 POSIX 参数校验封装、空桩/半成品（自身含严重缺陷或未完成 TODO），或入口白名单不可达。\n"
            "   - 判 `insufficient`：关键实现位于未提供的外部依赖，无法确认是否超越基线。\n"
            "3. **强制源码举证门禁**：`supported` 必须在 `evidence_spans` 给出 1–3 条切片内精确引用；`contradicted` 必须在 `counterevidence_spans` 给出 1–3 条切片内反证引用（格式 `相对路径:起始行-结束行`，≤120 行）。\n"
            "4. 仅输出一个合法 JSON 对象，严禁输出任何 markdown 围栏外解释文本；JSON 字符串内引用代码请用单引号或中文引号『』。"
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
        reason = row.get("reason")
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
        by_id[iid] = {
            "item_id": iid,
            "verdict": verdict,
            "calibrated_class": str(row.get("calibrated_class") or "").strip().upper(),
            "reason": reason.strip(),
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
        for raw_ref in row["evidence_spans"]:
            sp, err = check_slice_span(repo, sbundle, raw_ref)
            if sp is not None:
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
        # - `supported` requires >= 1 verified evidence span.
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
            "reason": row["reason"],
            "verified_spans": valid_ev,
            "verified_counterevidence_spans": valid_ce if valid_ce else (valid_ev if effective == "contradicted" else []),
            "missing_symbol": row.get("missing_symbol", ""),
            "span_errors": ev_errs + ce_errs,
        })
    return grounded, None


def aggregate_self_consistency_votes(
    votes: list[dict[str, Any]],
    *,
    policy: str = "strict_consensus",
    expected_k: int | None = None,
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
    """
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
    repo_index_by_family: dict[str, Any] | None = None,
    dollar_budget: Any | None = None,
    max_requests: int = 60,
    max_total_tokens: int = 600_000,
    max_prompt_tokens: int = 32_768,
    max_completion_tokens: int = 4_096,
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
        guides=loaded_guides,
    )

    batches: list[list[dict[str, Any]]] = [
        items[i:i + max(1, batch_size)] for i in range(0, len(items), max(1, batch_size))
    ]
    eff_max_requests = max(max_requests, len(batches) * k_votes * 2 + 4)
    eff_max_tokens = max(max_total_tokens, eff_max_requests * (max_prompt_tokens + max_completion_tokens))
    policy = {
        "version": 1,
        "budget_id": f"stage2:k{k_votes}:{out_dir.name}",
        "max_requests": eff_max_requests,
        "max_total_tokens": eff_max_tokens,
        "expires_at": time.time() + 3600,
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
    budget_exhausted_items: list[str] = []
    usages: list[dict[str, Any] | None] = []
    aborted_on_billing_error = False
    aborted_on_dollar_cap = False

    def _run_one_batch(b_pair: tuple[int, list[dict[str, Any]]]) -> list[dict[str, Any]]:
        nonlocal saved_votes_k2, aborted_on_billing_error, aborted_on_dollar_cap
        b_idx, batch = b_pair
        b_logs: list[dict[str, Any]] = []
        with state_lock:
            if aborted_on_billing_error or aborted_on_dollar_cap:
                return b_logs
        bid = f"batch-{b_idx:02d}"
        user_prompt = build_stage2_batch_prompt(
            batch, repos_by_family, legacy_finding_mode=legacy_finding_mode
        )
        for vote_idx in range(1, k_votes + 1):
            with state_lock:
                if aborted_on_billing_error or aborted_on_dollar_cap:
                    break
            if selective_k2 and vote_idx >= 2 and len(batch) == 1:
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
                        "status": "early_stopped_k2",
                        "error": None,
                    })
                    continue

            lbl = f"stage2-{bid}-v{vote_idx}"
            proxy.label = lbl
            messages = [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ]
            grounded_rows: list[dict[str, Any]] | None = None
            last_err: str | None = None
            attempts = 0
            for attempt in range(2):
                with state_lock:
                    if dollar_budget is not None:
                        pchars = sum(len(m["content"]) for m in messages)
                        reserved_wc = dollar_budget.reserve(pchars, max_completion_tokens, tag=f"stage2-{bid}-v{vote_idx}-a{attempt+1}")
                        if reserved_wc is None:
                            last_err = dollar_budget.stop_reason or "dollar_cap_reached"
                            aborted_on_dollar_cap = True
                            for bit in batch:
                                if bit["item_id"] not in budget_exhausted_items:
                                    budget_exhausted_items.append(bit["item_id"])
                            break
                    else:
                        reserved_wc = None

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
                comp = post_chat_completion(proxy.base_url, payload, timeout=timeout, label=lbl)
                with state_lock:
                    usages.append(comp.get("usage"))
                    if comp.get("error"):
                        last_err = str(comp["error"])
                        if "HTTP 402" in last_err or "insufficient_balance" in last_err.lower():
                            aborted_on_billing_error = True
                            if dollar_budget is not None and reserved_wc is not None:
                                dollar_budget.settle(reserved_wc, actual_usd=0.0, tag=f"stage2-{bid}-v{vote_idx}-402")
                        elif dollar_budget is not None and reserved_wc is not None:
                            dollar_budget.settle(reserved_wc, actual_usd=None, tag=f"stage2-{bid}-v{vote_idx}-err")
                        break
                    if dollar_budget is not None and reserved_wc is not None:
                        u = comp.get("usage") or {}
                        actual_u = compute_usage_cost([u])["usd"] if u.get("prompt_tokens") is not None else None
                        dollar_budget.settle(reserved_wc, actual_usd=actual_u, usage=u, tag=f"stage2-{bid}-v{vote_idx}")
                content = str(comp.get("content") or "")
                parsed = extract_json_object(content)
                rows, verr = validate_and_ground_vote(parsed, batch, repos_by_family)
                if rows is not None:
                    grounded_rows = rows
                    last_err = None
                    break
                last_err = verr or "validation_failed"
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

            # 1-Hop On-Demand Symbol Rescue on Vote #1 `insufficient`!
            if (
                vote_idx == 1
                and len(batch) == 1
                and grounded_rows is not None
                and grounded_rows[0]["verdict"] == "insufficient"
                and grounded_rows[0].get("missing_symbol")
                and repo_index_by_family
                and batch[0]["family"] in repo_index_by_family
            ):
                from .repo_index import augment_slice_for_missing_symbol
                it0 = batch[0]
                fam0 = it0["family"]
                msym = str(grounded_rows[0]["missing_symbol"])
                new_sb, added_sp = augment_slice_for_missing_symbol(
                    repos_by_family[fam0], it0["host_supplied_source_slices"], repo_index_by_family[fam0], msym
                )
                if added_sp:
                    it0["host_supplied_source_slices"] = new_sb
                    user_prompt = build_stage2_batch_prompt(batch, repos_by_family, legacy_finding_mode=legacy_finding_mode)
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
                    rcomp = post_chat_completion(proxy.base_url, rpayload, timeout=timeout, label=rlbl)
                    with state_lock:
                        usages.append(rcomp.get("usage"))
                    if not rcomp.get("error"):
                        rrows, _ = validate_and_ground_vote(extract_json_object(str(rcomp.get("content") or "")), batch, repos_by_family)
                        if rrows is not None:
                            grounded_rows = rrows
                            grounded_rows[0]["rescued_by_symbol"] = msym
                            grounded_rows[0]["rescue_added_spans"] = added_sp

            if grounded_rows is not None:
                with state_lock:
                    for row in grounded_rows:
                        row["vote_index"] = vote_idx
                        votes_by_item[row["item_id"]].append(row)
            b_logs.append({
                "batch_id": bid,
                "vote_index": vote_idx,
                "item_ids": [it["item_id"] for it in batch],
                "attempts": attempts,
                "status": "ok" if grounded_rows is not None else ("budget_stopped" if aborted_on_dollar_cap else "failed"),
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
        if selective_k2 and aggregation_policy == "majority":
            eff_policy = "selective_k2"
        elif early_stop_k2 and aggregation_policy == "majority":
            eff_policy = "adaptive_k2_early_stop"
        else:
            eff_policy = aggregation_policy
        agg_primary = aggregate_self_consistency_votes(vlist, policy=eff_policy, expected_k=k_votes)
        agg_all = {
            "k1_first": aggregate_self_consistency_votes(vlist, policy="k1_first", expected_k=k_votes),
            "majority": aggregate_self_consistency_votes(vlist, policy=eff_policy if is_early_k2 else "majority", expected_k=k_votes),
            "strict_consensus": aggregate_self_consistency_votes(vlist, policy="strict_consensus", expected_k=k_votes),
            "adaptive_k2_early_stop": aggregate_self_consistency_votes(vlist, policy="adaptive_k2_early_stop", expected_k=k_votes),
            "selective_k2": aggregate_self_consistency_votes(vlist, policy="selective_k2", expected_k=k_votes),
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
            "early_stopped_k2": is_early_k2,
            "execution_incomplete": exec_inc,
            "primary_policy": eff_policy,
            "decision": agg_primary["final_decision"],
            "effective_verdict": agg_primary["effective_verdict"],
            "vote_counts": agg_primary["vote_counts"],
            "unanimous": agg_primary["unanimous"],
            "reason": agg_primary["reason"],
            "verified_spans": agg_primary["verified_spans"],
            "verified_counterevidence_spans": agg_primary["verified_counterevidence_spans"],
            "policy_aggregations": agg_all,
        })

    wall_s = round(time.monotonic() - started, 3)
    cost = compute_usage_cost(usages)
    result = {
        "stage": "stage2_adjudication",
        "model": model,
        "k_votes": k_votes,
        "batch_size": batch_size,
        "temperature": temperature,
        "include_guides": include_guides,
        "legacy_finding_mode": legacy_finding_mode,
        "aggregation_policy": aggregation_policy,
        "early_stop_k2": early_stop_k2,
        "early_stopped_k2_items": len(early_stopped_items),
        "saved_votes_k2": saved_votes_k2,
        "aborted_on_billing_error": aborted_on_billing_error,
        "aborted_on_dollar_cap": aborted_on_dollar_cap,
        "budget_exhausted_items": budget_exhausted_items,
        "all_batches_completed": (not aborted_on_billing_error) and (not aborted_on_dollar_cap) and len(batch_logs) == len(batches) * k_votes and all(b["status"] in ("ok", "early_stopped_k2") for b in batch_logs),
        "incomplete_items_count": sum(1 for it in adjudicated_items if it["execution_incomplete"]),
        "items": adjudicated_items,
        "batch_logs": batch_logs,
        "egress": cost,
        "dollar_budget": dollar_budget.to_dict() if dollar_budget is not None else None,
        "wall_seconds": wall_s,
    }
    (out_dir / "stage2_result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return result
