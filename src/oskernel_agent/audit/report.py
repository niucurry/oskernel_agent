"""Judge-facing HTML and JSON report builder for S1/M1 + Self-Consistent Audit Delivery.

Clearly separates:
  1. Host-Verified Coverage Exposure Ledger (100% impl files/lines exposed)
  2. Confirmed S1 Major Functional Defects & Evaluation Shortcuts (grouped by S1-A/B/C/D)
  3. Confirmed M1 Above-Baseline Engineering Merits (explicit capability + baseline_exceeded)
  4. Needs-Human-Review Triage Queue (2–1 split votes & external-dependency insufficient items)
  5. Optional Pluggable S2/S3 Auxiliary Findings (clearly isolated from primary S1/M1)
  6. Collapsible Refuted Candidates Audit Trail (with verified counterevidence spans)
"""
from __future__ import annotations

import html as html_lib
from typing import Any


def build_delivery_report(
    *,
    kernel_name: str,
    family_id: str,
    track: str,
    guides_sha: dict[str, str],
    exposure_audit: dict[str, Any],
    plugin_counts: dict[str, int],
    merged_candidates: list[dict[str, Any]],
    stage2_result: dict[str, Any],
    policy: str = "strict_consensus",
) -> dict[str, Any]:
    """Assemble structured delivery JSON separating confirmed S1, confirmed M1, triage, S2/S3 & refuted."""
    confirmed_s1: list[dict[str, Any]] = []
    confirmed_m1: list[dict[str, Any]] = []
    confirmed_s2s3: list[dict[str, Any]] = []
    needs_human_review: list[dict[str, Any]] = []
    refuted: list[dict[str, Any]] = []
    unavailable_early_stopped: list[dict[str, Any]] = []
    eligible_scored_pool: list[dict[str, Any]] = []

    for row in stage2_result.get("items") or []:
        cand = row["candidate"]
        agg = (row.get("policy_aggregations") or {}).get(policy) or {
            "final_decision": row["decision"],
            "effective_verdict": row["effective_verdict"],
            "vote_counts": row["vote_counts"],
            "majority_lean": row["effective_verdict"],
            "unanimous": row["unanimous"],
            "reason": row["reason"],
            "verified_spans": row["verified_spans"],
            "verified_counterevidence_spans": row["verified_counterevidence_spans"],
        }
        completed_k = int(agg.get("completed_k", row.get("completed_k", len(row.get("votes") or []))) or 0)
        scheduled_k = int(agg.get("scheduled_k", row.get("scheduled_k", 0)) or 0)
        effective_k = int(agg.get("effective_k", row.get("effective_k", completed_k)) or 0)
        exec_inc = bool(agg.get("execution_incomplete", row.get("execution_incomplete", False)))
        stopped_early = bool(agg.get("stopped_early", row.get("stopped_early", row.get("early_stopped_k2", False))))
        raw_post = row.get("posterior_p_valid")
        if raw_post is None and isinstance((row.get("policy_aggregations") or {}).get("msprt"), dict):
            raw_post = row["policy_aggregations"]["msprt"].get("posterior_p_valid")
        posterior_p_valid = 0.0 if completed_k == 0 else raw_post
        score_eligible = bool(row.get("score_eligible", (completed_k > 0) and (not exec_inc)))
        pol_status = str(
            agg.get("status")
            or ("unavailable_early_stopped" if agg.get("final_decision") is None else ("execution_incomplete" if exec_inc else "ok"))
        )
        cal_enabled = bool(stage2_result.get("stage2_comment_gate_and_calibration", True))
        orig_cls = str(cand.get("taxonomy_class") or "S1").upper()
        raw_cal_cls = str(
            agg.get("raw_calibrated_class")
            or row.get("raw_calibrated_class")
            or agg.get("calibrated_class")
            or row.get("calibrated_class")
            or ""
        ).upper()
        cal_cls = str(agg.get("calibrated_class") or row.get("calibrated_class") or "").upper() if cal_enabled else ""
        eff_cls = cal_cls if (cal_enabled and orig_cls in {"S1", "S2", "S3"} and cal_cls in {"S1", "S2", "S3"}) else orig_cls
        entry = {
            "item_id": row["item_id"],
            "taxonomy_class": eff_cls,
            "original_taxonomy_class": orig_cls,
            "calibrated_class": cal_cls,
            "raw_calibrated_class": raw_cal_cls,
            "subtype": cand.get("subtype", ""),
            "location": cand.get("location", ""),
            "enclosing_symbol": cand.get("enclosing_symbol", ""),
            "title": cand.get("title", ""),
            "description": cand.get("description", ""),
            "capability": cand.get("capability", ""),
            "baseline_exceeded": cand.get("baseline_exceeded", ""),
            "doubt_note": cand.get("doubt_note", ""),
            "source_kind": cand.get("source_kind", ""),
            "stage1_pass_hits": cand.get("stage1_pass_hits", 1),
            "stage1_total_passes": cand.get("stage1_total_passes", 1),
            "harvester_confidence_hidden_from_stage2": cand.get("harvester_confidence", ""),
            "policy_status": pol_status,
            "decision": agg["final_decision"],
            "effective_verdict": agg["effective_verdict"],
            "majority_lean": agg.get("majority_lean", agg["effective_verdict"]),
            "vote_counts": agg["vote_counts"],
            "scheduled_k": scheduled_k,
            "completed_k": completed_k,
            "effective_k": effective_k,
            "execution_incomplete": exec_inc,
            "stopped_early": stopped_early,
            "posterior_p_valid": posterior_p_valid,
            "score_eligible": score_eligible,
            "unanimous": agg["unanimous"],
            "adjudication_reason": agg["reason"],
            "verified_spans": agg["verified_spans"],
            "verified_counterevidence_spans": agg["verified_counterevidence_spans"],
            "evidence_source": "host_supplied_source_slices",
        }
        eligible_scored_pool.append({
            "item_id": entry["item_id"],
            "taxonomy_class": entry["taxonomy_class"],
            "subtype": entry["subtype"],
            "location": entry["location"],
            "policy_status": pol_status,
            "decision": entry["decision"],
            "effective_verdict": entry["effective_verdict"],
            "scheduled_k": scheduled_k,
            "completed_k": completed_k,
            "effective_k": effective_k,
            "execution_incomplete": exec_inc,
            "stopped_early": stopped_early,
            "posterior_p_valid": posterior_p_valid,
            "score_eligible": score_eligible,
        })
        dec = agg["final_decision"]
        cls = eff_cls
        if pol_status == "unavailable_early_stopped" or dec is None:
            unavailable_early_stopped.append(entry)
        elif dec == "confirmed":
            if cls == "S1":
                confirmed_s1.append(entry)
            elif cls == "M1":
                confirmed_m1.append(entry)
            else:
                confirmed_s2s3.append(entry)
        elif dec == "needs_human_review":
            needs_human_review.append(entry)
        elif dec == "refuted":
            refuted.append(entry)
        else:
            needs_human_review.append(entry)

    return {
        "schema_version": 2,
        "kernel_name": kernel_name,
        "family_id": family_id,
        "track": track,
        "aggregation_policy": policy,
        "guides_manifest_sha256": guides_sha,
        "exposure_audit": exposure_audit,
        "plugin_candidate_counts": plugin_counts,
        "summary_counts": {
            "total_merged_candidates": len(merged_candidates),
            "confirmed_s1": len(confirmed_s1),
            "confirmed_m1": len(confirmed_m1),
            "confirmed_s2s3_auxiliary": len(confirmed_s2s3),
            "needs_human_review": len(needs_human_review),
            "refuted": len(refuted),
            "unavailable_early_stopped": len(unavailable_early_stopped),
        },
        "confirmed_s1": confirmed_s1,
        "confirmed_m1": confirmed_m1,
        "confirmed_s2s3": confirmed_s2s3,
        "needs_human_review": needs_human_review,
        "refuted": refuted,
        "unavailable_early_stopped": unavailable_early_stopped,
        "eligible_scored_pool": eligible_scored_pool,
    }


def render_judge_html(delivery: dict[str, Any]) -> str:
    """Render clean, self-contained HTML report for OS competition judges."""
    esc = html_lib.escape
    counts = delivery["summary_counts"]
    exp = delivery["exposure_audit"]

    def _vote_badge(it: dict[str, Any]) -> str:
        vc = it.get("vote_counts") or {}
        txt = f"复核 {vc.get('supported', 0)}支持/{vc.get('contradicted', 0)}反驳/{vc.get('insufficient', 0)}存疑"
        if not it.get("unanimous", True) and it["decision"] == "confirmed":
            txt += " · 非全票"
        cls = "pill ok" if it["decision"] == "confirmed" else ("pill warn" if it["decision"] == "needs_human_review" else "pill muted")
        s1_tot = int(it.get("stage1_total_passes") or 1)
        s1_hits = int(it.get("stage1_pass_hits") or 0)
        s1_pill = f" <span class='pill muted'>发现 {s1_hits}/{s1_tot}</span>" if s1_tot > 1 else ""
        return f"<span class='{cls}'>{esc(txt)}</span>{s1_pill}"

    def _spans_html(spans: list[dict[str, Any]], label: str = "宿主核验源码切片") -> str:
        parts = []
        for sp in spans or []:
            parts.append(
                f"<details><summary><code>{esc(str(sp.get('ref', '')))}</code>（{esc(label)}）</summary>"
                f"<pre>{esc(str(sp.get('quote', '')))}</pre></details>"
            )
        return "".join(parts)

    def _card(it: dict[str, Any], kind: str) -> str:
        extra = ""
        if it.get("taxonomy_class") == "M1":
            extra = (
                f"<div class='meta'><strong>能力：</strong>{esc(it.get('capability', ''))}</div>"
                f"<div class='meta'><strong>超越基线：</strong>{esc(it.get('baseline_exceeded', ''))}</div>"
            )
        if it.get("doubt_note"):
            extra += f"<div class='meta'><strong>阶段一存疑点：</strong>{esc(it['doubt_note'])}</div>"
        spans_block = (
            _spans_html(it.get("verified_counterevidence_spans") or [], "反证源码切片")
            if kind == "refuted"
            else _spans_html(it.get("verified_spans") or [], "核验源码切片")
        )
        return (
            f"<div class='card {kind}'>"
            f"<div><strong>[{esc(it.get('subtype') or it.get('taxonomy_class', ''))}] "
            f"{esc(it.get('title', ''))}</strong> "
            f"<code>{esc(it.get('location', ''))}</code> {_vote_badge(it)}</div>"
            f"<p>{esc(it.get('description', ''))}</p>"
            f"{extra}"
            f"<div class='reason'><strong>第二阶段独立裁决：</strong>{esc(it.get('adjudication_reason', ''))}</div>"
            f"{spans_block}</div>"
        )

    s1_html = "".join(_card(x, "s1") for x in delivery["confirmed_s1"]) or "<p class='muted'>本内核未确认重大 S1 缺陷。</p>"
    m1_html = "".join(_card(x, "m1") for x in delivery["confirmed_m1"]) or "<p class='muted'>本内核未确认超越基线的 M1 亮点。</p>"
    triage_html = "".join(_card(x, "triage") for x in delivery["needs_human_review"]) or "<p class='muted'>无分歧待人工复核条目。</p>"
    s2s3_html = "".join(_card(x, "aux") for x in delivery["confirmed_s2s3"]) or "<p class='muted'>未启用或未确认 S2/S3 外部插件辅助发现。</p>"
    refuted_html = "".join(_card(x, "refuted") for x in delivery["refuted"])

    return (
        "<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>"
        f"<title>{esc(delivery['kernel_name'])} — OS 内核可核验评审报告 (S1/M1)</title>"
        "<style>"
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:1080px;margin:24px auto;padding:0 16px;color:#0f172a;background:#f8fafc}"
        "h1{font-size:22px;margin-bottom:8px}h2{font-size:18px;border-bottom:2px solid #cbd5e1;padding-bottom:6px;margin-top:26px}"
        ".kpi{display:flex;gap:12px;flex-wrap:wrap;margin:14px 0}.kpi div{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:10px 14px;min-width:140px}"
        ".card{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:12px 16px;margin:10px 0}"
        ".card.s1{border-left:4px solid #dc2626}.card.m1{border-left:4px solid #16a34a}.card.triage{border-left:4px solid #d97706}.card.refuted{border-left:4px solid #64748b;opacity:.92}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;margin-left:6px}"
        ".pill.ok{background:#dcfce7;color:#166534}.pill.warn{background:#fef3c7;color:#92400e}.pill.muted{background:#e2e8f0;color:#475569}"
        ".meta{font-size:13px;color:#334155;margin:4px 0}.reason{font-size:13px;background:#f1f5f9;padding:6px 10px;border-radius:6px;margin:8px 0}"
        ".muted{color:#64748b;font-size:14px}pre{background:#0f172a;color:#e2e8f0;padding:10px;border-radius:6px;overflow:auto;font-size:12px}"
        "</style></head><body>"
        f"<h1>{esc(delivery['kernel_name'])} — 覆盖闭合 · 基线标定 · 自一致内核评审报告</h1>"
        f"<div class='meta'>赛道：{esc(delivery['track'])} ｜ 裁决策略：{esc(delivery['aggregation_policy'])} ｜ "
        f"覆盖实测：{exp['exposed_impl_files']}/{exp['target_impl_files']} 实现文件（{exp['impl_file_exposure_recall']*100:.1f}%），"
        f"{exp['exposed_impl_lines']}/{exp['target_impl_lines']} 行（{exp['impl_line_exposure_recall']*100:.1f}%），共 {exp['shard_count']} 个分片</div>"
        "<div class='kpi'>"
        f"<div><strong>确认 S1 重大缺陷</strong><br>{counts['confirmed_s1']}</div>"
        f"<div><strong>确认 M1 超越基线优点</strong><br>{counts['confirmed_m1']}</div>"
        f"<div><strong>分歧待人工复核</strong><br>{counts['needs_human_review']}</div>"
        f"<div><strong>已反驳滤除误报</strong><br>{counts['refuted']}</div>"
        f"<div><strong>S2/S3 辅助插件</strong><br>{counts['confirmed_s2s3_auxiliary']}</div>"
        "</div>"
        f"<section><h2>一、确认的 S1 重大功能缺陷与评测捷径（{counts['confirmed_s1']} 项）</h2>{s1_html}</section>"
        f"<section><h2>二、确认的 M1 超越基线工程亮点（{counts['confirmed_m1']} 项）</h2>{m1_html}</section>"
        f"<section><h2>三、分歧/证据不足待人工复核队列（{counts['needs_human_review']} 项）</h2>{triage_html}</section>"
        f"<section><h2>四、可选 S2/S3 外部插件辅助发现（{counts['confirmed_s2s3_auxiliary']} 项）</h2>{s2s3_html}</section>"
        f"<section><details><summary><h2>五、已反驳滤除的候选审计追踪（{counts['refuted']} 项）</h2></summary>{refuted_html}</details></section>"
        "</body></html>"
    )
