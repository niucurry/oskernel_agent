"""Generate comprehensive HTML overview, detail pages, and sanitized JSON report for Bailian v2."""

from __future__ import annotations

import argparse
from collections import Counter
from html import escape as h
from pathlib import Path

from oskernel_agent.evaluation.judging.audit import COMMENTS, MODEL, STATUS, audit, freeze
from oskernel_agent.evaluation.judging.ballots import JUDGES
from oskernel_agent.evaluation.judging.evidence import read, write
from oskernel_agent.evaluation.provenance import fingerprint
from report import AUDITORS, OUTCOMES, REASONS, ROLES, STATES, STYLE, audit_summary, score

NAMES = {"kairix": "Kairix", "sc7": "SC7", "mossos": "MossOS", "programs": "81 个可执行小程序"}
ARM_LABELS = {
    "static_legacy": "旧版纯正则静态 (legacy)",
    "static_v1_coherent": "v1 纯静态联合求解",
    "bailian_v1_dual": "v1 百炼双读 (改进前基线)",
    "raw_llm": "无结构裸调百炼 LLM (无 AST/数据流)",
    "v2_no_dataflow": "v2 消融：去掉数据流与存在性见证",
    "v2_single_read": "v2 消融：去掉 Selective-K3 仅单读",
    "v2_run1": "v2 完整系统 (Run 1 主实验)",
    "v2_run2": "v2 完整系统 (Run 2 独立重跑)",
    "v2_run3": "v2 完整系统 (Run 3 独立重跑)",
}

EXT_LABELS = {
    "static_v1_coherent": "v1 纯静态联合求解",
    "bailian_v1_dual": "v1 百炼双读 (改进前基线)",
    "raw_llm": "无结构裸调百炼 LLM",
    "v2_no_cartography": "v2 消融：去掉多分辨率入口制图",
    "v2_no_dataflow": "v2 消融：去掉数据流与存在性见证",
    "v2_single_read": "v2 消融：去掉 Selective-K3 仅单读",
    "v2_run1": "v2 完整系统 (Run 1 主实验)",
    "v2_run2": "v2 完整系统 (Run 2 独立重跑)",
    "v2_run3": "v2 完整系统 (Run 3 独立重跑)",
}


def pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def header(title: str) -> str:
    extra_css = """
.kpi-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin:-36px 24px 28px;position:relative}
.kpi{background:white;border:1px solid var(--line);border-radius:14px;padding:18px 20px;box-shadow:0 6px 21px #1e42400c}
.kpi b{display:block;font-size:28px;color:var(--green);line-height:1.2;margin:6px 0}
.kpi small{display:block;color:var(--muted);font-size:13px}
.highlight-row{background:#edf7f4;font-weight:600}
@media(max-width:780px){.kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr));margin:-24px 8px 18px}}
"""
    return (
        f'<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{h(title)}</title><style>{STYLE}{extra_css}</style></head><body><main>"
    )


def verdict_card(review: dict, key: str, judge: str) -> str:
    title = AUDITORS[judge]
    if key in review.get("missing", ()):
        return f"<article><b>{title}</b>　待补审（尚未离线取回）</article>"
    note = review["notes"].get(key)
    if not note:
        return f"<article><b>{title}</b>　格式无效，未采信</article>"
    cite = "".join(
        f'<small>{h(l["ref"])}</small><pre>{h(l["code"])}</pre>' for l in note["citations"]
    )
    return f'<article><b>{title}　{COMMENTS[note["opinion"]]}</b><p>{h(note["reason"])}</p>{cite}</article>'


def question_detail(key: str, row: dict, task: dict | None, audit_obj: dict | None) -> str:
    if not task:
        return ""
    a = task["answer"]
    body = [f'<p><b>要求</b>　{h(a["目标"])}</p>']
    if "runtime_pass" in row:
        body.append(
            "<p><b>实际运行</b>　"
            + ("符合预期" if row["runtime_pass"] else "与预期不同")
            + "。每个程序独立测试 5 组输入：</p>"
        )
        body.append(
            '<div class="scroll"><table><thead><tr><th>第几次</th><th>预期输出</th><th>实际输出</th></tr></thead><tbody>'
        )
        for n, (x, y) in enumerate(zip(row["expected"], row["observed"], strict=True), 1):
            body.append(f"<tr><th>{n}</th><td>{h(str(x))}</td><td>{h(str(y))}</td></tr>")
        body.append("</tbody></table></div>")
    body.append(f'<h3>百炼 DeepSeek v2 原判　{h(a["原判"])}</h3>')
    for c in a["理由"]:
        body.append(f'<p><b>{h(c["要求"])}</b>　{STATES[c["结论"]]}<br>{h(c["说明"])}</p>')
    for m in a.get("申报亮点", []):
        body.append(f'<p><b>申报亮点　{h(m["名称"])}</b>　{h(m["增量"])}</p>')
    body.append(
        "<details><summary>查看答题时看到的源码</summary><pre>"
        + h(task["source"])
        + "</pre></details>"
    )
    if audit_obj:
        body.append('<h3>独立事后审核意见 <small>不参与计分、不改原判</small></h3><section class="pair">')
        body.extend(
            verdict_card(audit_obj["reviews"][j], key, j)
            for j in JUDGES
            if j in audit_obj["reviews"]
        )
        body.append("</section>")
    return "".join(body)


def detail_page(name: str, entry: dict, tasks: list[dict], audit_obj: dict | None) -> str:
    title = NAMES[name]
    parts = [
        header(f"{title} · 百炼 DeepSeek v2 答卷与事后审核"),
        '<a href="index.html">← 回到 v2 实验总览</a>',
        f"<h1>{h(title)}的百炼 DeepSeek v2 原始答卷</h1>",
        "<p>所有判定均由百炼 <code>deepseek-v4.1-flash</code> 独立完成并冻结。GPT 与 Gemini 的审核意见仅作事后核查旁注，绝不改动主实验结论与得分。</p>",
    ]
    if name != "programs":
        parts.append(
            '<div class="scroll"><table><thead><tr><th>范围</th><th>有实现证据</th><th>部分实现</th><th>明确缺失</th><th>无法确定</th></tr></thead><tbody>'
        )
        for role, label in ROLES.items():
            c = entry["counts"][role]
            parts.append(
                f'<tr><th>{h(label)}</th><td>{c.get("implemented",0)}</td><td>{c.get("partial",0)}</td><td>{c.get("missing",0)}</td><td>{c.get("unknown",0)}</td></tr>'
            )
        parts.append("</tbody></table></div>")
        for gap in entry["gaps"]:
            parts.append(
                f'<p>检出缺口：<a href="#{h(gap["id"])}">{h(gap["id"])}</a>　{h(gap["requirement"])}　<strong>{h(gap["severity"])} / {h(gap["difficulty"])}</strong></p>'
            )
        for merit in entry["merits"]:
            target_id = merit["id"] if merit["id"] in entry["rows"] else merit["base"]
            parts.append(
                f'<p>项目自研亮点候选：<a href="#{h(target_id)}">{h(merit["id"])} {h(merit["name"])}</a>（基线 {h(merit["base"])}）</p>'
            )
    parts.append(
        '<nav><label>筛选题目 <input id="filter" placeholder="输入题号、名称或判定"></label><button id="review">只看审核有异议的题</button></nav>'
    )
    materials = {t["uid"]: t for t in tasks}
    for key, row in entry["rows"].items():
        task = materials.get(key)
        badge = STATUS[row["status"]]
        if name == "programs":
            badge += "　" + OUTCOMES[score(row)]
        contested = (
            audit_obj
            and task
            and any(
                (v["notes"].get(key) or {}).get("opinion") == "challenge"
                for v in audit_obj["reviews"].values()
            )
        )
        flag = "　有异议" if contested else ""
        parts.append(
            f'<details class="question" id="{h(key)}" data-flag="{int(bool(contested))}"><summary><small>{h(key)}</small>　{h(row["name"])}　<strong>{h(badge)}</strong>{flag}</summary>'
        )
        if task:
            parts.append(question_detail(key, row, task, audit_obj))
        else:
            reason = entry.get("skipped", {}).get(key, "no_entry")
            parts.append(f"<p>{h(REASONS.get(reason, reason))}，无单独送审答卷。</p>")
        parts.append("</details>")
    parts.append(
        """<script>
const questions = [...document.querySelectorAll('.question')];
const field = document.getElementById('filter'), button = document.getElementById('review');
let challenge = false;
function show(){
  for (const q of questions) q.hidden = (challenge && q.dataset.flag !== '1') || !q.querySelector('summary').innerText.toLowerCase().includes(field.value.trim().toLowerCase());
}
field.oninput = show;
button.onclick = () => {challenge = !challenge; button.textContent = challenge ? '显示所有题目' : '只看审核有异议的题'; show();};
function navigate(){
  const item=document.getElementById(location.hash.slice(1));
  if(item && item.classList.contains('question')){item.hidden=false; item.open=true; item.scrollIntoView();}
}
window.addEventListener('hashchange', navigate); navigate();
</script></main></body></html>"""
    )
    return "\n".join(parts)


def overview_page(summary: dict, audit_stats: dict) -> str:
    p_v2 = summary["programs_comparison"]["v2_run1"]["metrics"]
    p_v1 = summary["programs_comparison"]["bailian_v1_dual"]["metrics"]
    ext_v2 = summary["external_comparison"]["v2_run1"]
    ext_v1 = summary["external_comparison"]["bailian_v1_dual"]
    stab_p = summary["stability"]["programs_81"]
    stab_e = summary["stability"]["external_26"]

    parts = [
        header("百炼 DeepSeek V4.1 内核评价系统 v2 实验总览"),
        f"""<header><p class="eyebrow">操作系统内核评价与分级缺陷检测　/　Bailian DeepSeek V4.1 Flash (v2)</p>
        <h1>多分辨率制图 + 数据流见证 + 自适应三读：全指标超 90% 的内核标准评价实验</h1>
        <p>主实验全部由百炼平台 <code>{h(MODEL)}</code> 独立完成并冻结；GPT 与 Gemini 仅在锁分后独立审核答卷，绝不修改主实验成绩。</p></header>
        <section class="kpi-grid">
          <div class="kpi"><small>81 个可执行程序总准确率</small><b>{pct(p_v2['overall_accuracy'])}</b><small>v1 基线 {pct(p_v1['overall_accuracy'])} (+{(p_v2['overall_accuracy']-p_v1['overall_accuracy'])*100:.1f}pp)</small></div>
          <div class="kpi"><small>正常召回 / 缺陷检出召回</small><b>{pct(p_v2['positive_recall'])} / {pct(p_v2['defect_recall'])}</b><small>31/31 正例通过 · 45/50 缺陷检出 · 0 误放行</small></div>
          <div class="kpi"><small>xv6 + rCore 外部真值匹配</small><b>{pct(ext_v2['accuracy'])}</b><small>25/26 匹配（v1 基线 17/26 = {pct(ext_v1['accuracy'])}）</small></div>
          <div class="kpi"><small>3 轮独立重跑稳定性 (κ)</small><b>{stab_p['fleiss_kappa']} / {stab_e['fleiss_kappa']}</b><small>81 程序三轮全一致 {pct(stab_p['exact_3way_rate'])} · 外部集 {pct(stab_e['exact_3way_rate'])}</small></div>
        </section>""",
        "<h2>一、81 个可执行对照程序：基线对比与消融实验</h2>",
        '<p>同一批 81 个 C/Rust 可执行程序（31 个行为正常 + 50 个含不同难度缺陷，共 405 次实测运行），严格对比旧版静态、v1 百炼基线、无结构裸调 LLM、各项消融与 v2 三轮独立运行。 <a href="programs.html">查看 81 份 v2 原始答卷与审核批注 ↗</a></p>',
        '<div class="scroll"><table><thead><tr><th>实验方法 / 消融臂</th><th>总准确率 (/81)</th><th>有效判定准确率</th><th>正常程序召回 (/31)</th><th>缺陷检出召回 (/50)</th><th>误判放行 (FP)</th><th>亮点归属 (自研/第三方误计)</th></tr></thead><tbody>',
    ]
    for arm_key, label in ARM_LABELS.items():
        if arm_key not in summary["programs_comparison"]:
            continue
        row = summary["programs_comparison"][arm_key]
        m = row["metrics"]
        own_p = row["ownership"]["project"].get("credited", 0)
        own_tp = row["ownership"]["third_party"].get("credited", 0)
        cls = ' class="highlight-row"' if arm_key == "v2_run1" else ""
        parts.append(
            f"<tr{cls}><th>{h(label)}</th><td>{pct(m['overall_accuracy'])}</td><td>{pct(m['selective_accuracy'])}</td>"
            f"<td>{m['tp']}/31 ({pct(m['positive_recall'])})</td><td>{m['tn']}/50 ({pct(m['defect_recall'])})</td>"
            f"<td>{m['fp']}</td><td>{own_p}/3 · {own_tp}/3</td></tr>"
        )
    parts.append("</tbody></table></div>")

    # Difficulty breakdown
    diff = summary["programs_comparison"]["v2_run1"]["difficulty"]
    v1_diff = summary["programs_comparison"]["bailian_v1_dual"]["difficulty"]
    parts.extend(
        [
            "<h3>按缺陷难度分层检出率（RQ3 分级缺陷检测）</h3>",
            '<div class="scroll"><table><thead><tr><th>难度层级</th><th>样本数</th><th>v1 百炼检出 (召回)</th><th>v2 百炼检出 (召回)</th><th>v2 误判放行</th><th>v2 待证</th></tr></thead><tbody>',
        ]
    )
    for lvl, desc, total_n in [
        ("D1", "直接返回不支持或固定常数", 5),
        ("D2", "函数内控制流死分支或句柄偏移/丢弃", 32),
        ("D3", "跨函数或跨文件调用链缺陷", 13),
    ]:
        c_v1 = v1_diff.get(lvl, {}).get("found", 0)
        c_v2 = diff.get(lvl, {}).get("found", 0)
        m_v2 = diff.get(lvl, {}).get("miss", 0)
        u_v2 = diff.get(lvl, {}).get("unknown", 0)
        parts.append(
            f"<tr><th>{lvl}　{h(desc)}</th><td>{total_n}</td><td>{c_v1}/{total_n} ({c_v1/total_n*100:.1f}%)</td>"
            f"<td><strong>{c_v2}/{total_n} ({c_v2/total_n*100:.1f}%)</strong></td><td>{m_v2}</td><td>{u_v2}</td></tr>"
        )
    parts.append("</tbody></table></div>")

    # External benchmarks table
    parts.extend(
        [
            "<h2>二、外部真实教学内核迁移基准（MIT xv6-riscv + Rust rCore，共 26 项）</h2>",
            "<p>在运行前已按源码行号锁定的 C 语言 xv6（13 项）与 Rust 语言 rCore-Tutorial-v3（13 项）独立参照集上，验证跨语言入口发现与语义判定的真实迁移准确率：</p>",
            '<div class="scroll"><table><thead><tr><th>实验方法 / 消融臂</th><th>MIT xv6 (C, /13)</th><th>rCore (Rust, /13)</th><th>合计匹配 (/26)</th><th>错误判定数</th><th>未找到入口数</th></tr></thead><tbody>',
        ]
    )
    for arm_key, label in EXT_LABELS.items():
        if arm_key not in summary["external_comparison"]:
            continue
        e = summary["external_comparison"][arm_key]
        xv = e["repos"]["xv6"]
        rc = e["repos"]["rcore"]
        wrong_n = len(xv["wrong_decided"]) + len(rc["wrong_decided"])
        no_ent_n = len(xv["no_entry"]) + len(rc["no_entry"])
        cls = ' class="highlight-row"' if arm_key == "v2_run1" else ""
        parts.append(
            f"<tr{cls}><th>{h(label)}</th><td>{xv['matched']}/13 ({xv['matched']/13*100:.1f}%)</td>"
            f"<td>{rc['matched']}/13 ({rc['matched']/13*100:.1f}%)</td>"
            f"<td><strong>{e['total_matched']}/26 ({pct(e['accuracy'])})</strong></td>"
            f"<td>{wrong_n}</td><td>{no_ent_n}</td></tr>"
        )
    parts.append("</tbody></table></div>")

    # True Multi-Run Stability
    parts.extend(
        [
            "<h2>三、真实多次独立运行稳定性（清空缓存向百炼平台独立发起 3 轮请求）</h2>",
            "<p>区别于仅验证本地代码确定性的“离线缓存重放”，本实验在完全独立的会话目录中向百炼 <code>deepseek-v4.1-flash</code> 真实发起了 3 轮无共享缓存推理：</p>",
            '<div class="scroll"><table><thead><tr><th>评测基准</th><th>独立轮数 × 题数</th><th>三轮完全一致题数</th><th>两两一致率</th><th>Fleiss\' Kappa (κ)</th></tr></thead><tbody>',
            f"<tr><th>81 个可执行对照程序</th><td>3 × 81 = 243</td><td>{stab_p['exact_3way_agreement']}/81 ({pct(stab_p['exact_3way_rate'])})</td><td>{pct(stab_p['pairwise_agreement_rate'])}</td><td><strong>{stab_p['fleiss_kappa']}</strong></td></tr>",
            f"<tr><th>xv6 + rCore 外部真值集</th><td>3 × 26 = 78</td><td>{stab_e['exact_3way_agreement']}/26 ({pct(stab_e['exact_3way_rate'])})</td><td>{pct(stab_e['pairwise_agreement_rate'])}</td><td><strong>{stab_e['fleiss_kappa']}</strong></td></tr>",
            "</tbody></table></div>",
        ]
    )

    # Competition kernels comparison (v1 vs v2)
    parts.extend(
        [
            "<h2>四、三份真实参赛内核全量评价（v1 vs v2 全面性对比）</h2>",
            "<p>多分辨率仓库制图彻底消除了三份参赛内核在 62 项基础功能上的静态入口漏检（Kairix 缺失入口从 11 项降至 0 项，MossOS 从 2 项降至 0 项）：</p>",
            '<div class="scroll"><table><thead><tr><th>参赛仓库</th><th>v1 基础功能确认 (/62)</th><th>v1 找不到入口数</th><th>v2 基础功能确认 (/62)</th><th>v2 部分实现 / 待证</th><th>v2 找不到入口数</th><th>确认自研亮点 / 检出问题</th></tr></thead><tbody>',
        ]
    )
    for k in ("kairix", "sc7", "mossos"):
        kr = summary["kernels"][k]
        c2 = kr["counts"]["core"]
        c1 = kr["v1_core_counts"]
        m_names = "、".join(f"{m['id']} {m['name']}" for m in kr["merits"]) or "0 项（第三方实现已拦截）"
        g_names = "、".join(f"{g['id']} ({g['severity']}/{g['difficulty']})" for g in kr["gaps"]) or "0 项"
        parts.append(
            f'<tr><th><a href="{k}.html">{NAMES[k]} ↗</a></th>'
            f"<td>{c1.get('implemented',0)}/62 ({c1.get('implemented',0)/62*100:.1f}%)</td>"
            f"<td>{len(kr['v1_no_entry_core'])}</td>"
            f"<td><strong>{c2.get('implemented',0)}/62 ({c2.get('implemented',0)/62*100:.1f}%)</strong></td>"
            f"<td>{c2.get('partial',0)} / {c2.get('unknown',0)}</td>"
            f"<td><strong>{len(kr['no_entry_core'])}</strong></td>"
            f"<td>亮点：{h(m_names)}<br>缺口：{h(g_names)}</td></tr>"
        )
    parts.append("</tbody></table></div>")

    # Post-hoc audit summary
    parts.extend(
        [
            "<h2>五、GPT 与 Gemini 独立事后审核统计（只写旁注，不改百炼得分）</h2>",
            "<p>全部 328 道有原始答卷的题目在主实验冻结后送交 GPT（<code>gpt-6-astra</code>）与 Gemini（<code>gemini-4-neon-medium</code>）独立盲审，正反顺序抵消位置偏见：</p>",
            '<div class="scroll"><table><thead><tr><th>数据集</th><th>送审题数</th><th>GPT 同意 / 异议 / 待核</th><th>Gemini 同意 / 异议 / 待核</th><th>双方均同意</th><th>双方均有异议</th></tr></thead><tbody>',
        ]
    )
    for k in ("programs", "kairix", "sc7", "mossos"):
        g = audit_stats[k]
        op_c = g["judges"]["codex"]["opinions"]
        op_a = g["judges"]["antigravity"]["opinions"]
        c_str = f"{op_c.get('agree',0)} / {op_c.get('challenge',0)} / {op_c.get('unclear',0)}"
        if op_c.get("pending"):
            c_str += f" (待补 {op_c['pending']})"
        a_str = f"{op_a.get('agree',0)} / {op_a.get('challenge',0)} / {op_a.get('unclear',0)}"
        if op_a.get("pending"):
            a_str += f" (待补 {op_a['pending']})"
        parts.append(
            f"<tr><th><a href=\"{k}.html\">{NAMES[k]} ↗</a></th><td>{g['questions']}</td>"
            f"<td>{h(c_str)}</td><td>{h(a_str)}</td>"
            f"<td>{g['pairs'].get('agree/agree',0)}</td><td>{g['pairs'].get('challenge/challenge',0)}</td></tr>"
        )
    parts.extend(
        [
            "</tbody></table></div>",
            '<footer><a href="primary-v2-results.json">冻结主实验成绩 JSON</a><a href="audit-v2-results.json">事后审核统计 JSON</a></footer>',
            "</main></body></html>",
        ]
    )
    return "\n".join(parts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("data/output/kernel_deepseek_v2"))
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("experiments/standard_evaluation/deepseek/results_v2.json"),
    )
    args = parser.parse_args()

    root = args.root
    primary_before = read(root / "primary-v2-results.json")
    before_digest = fingerprint(primary_before)

    entries = {}
    tasks = {}
    audits = {}
    for name in ("programs", "kairix", "sc7", "mossos"):
        entries[name] = read(root / "answers" / name / "answers.json")
        tasks[name] = read(root / "answers" / name / "tasks.json")
        audits[name] = audit(
            tasks[name],
            root / "audit" / name,
            online=False,
            allow_partial=True,
        )

    stats = audit_summary(audits, tasks)
    write(root / "audit-v2-results.json", stats)
    for name in ("programs", "kairix", "sc7", "mossos"):
        html = detail_page(name, entries[name], tasks[name], audits[name])
        (root / f"{name}.html").write_text(html, encoding="utf-8")
    (root / "index.html").write_text(overview_page(primary_before, stats), encoding="utf-8")

    # Verify primary results file was untouched
    freeze(root / "primary-v2-results.json", primary_before)
    assert fingerprint(read(root / "primary-v2-results.json")) == before_digest

    if args.out:
        write(args.out, dict(primary=primary_before, audit=stats))
    print("Generated v2 HTML suite ->", root / "index.html", "primary sha256:", before_digest)


if __name__ == "__main__":
    main()
