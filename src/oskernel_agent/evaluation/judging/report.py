"""Standalone Chinese report with side-by-side judgments and frozen citations."""

from __future__ import annotations

from html import escape as h
from .ballots import JUDGES
from ..standard import load_profile

STATES = {
    "implemented": "已支持",
    "partial": "部分实现",
    "missing": "明确缺失",
    "unknown": "待证",
    "not_applicable": "不适用",
}
ROLES = {"core": "核心功能", "extension": "扩展能力", "mechanism": "增强机制"}
RULES = {
    "shared": "双方共引的标准操作存在相容路径",
    "cache_paths": "同函数同键的缓存查找与未命中回填路径已核对",
    "unresolved": "子项未达成可采信的一致结论",
    "disagree": "评审意见不同",
    "invalid": "评审输出无效",
    "abstain": "两方均证据不足",
    "lead": "补充检索仍需连接入口",
    "derived": "合并架构入口",
    "no_evidence": "未检索到有效证据",
    "incompatible": "路径或分支条件冲突",
    "different_functions": "未在同一函数取到两项操作",
    "link_only": "仅引用了入口或注册点",
    "rooted": "入口下的引用通过路径检查",
    "ownership": "增量含第三方或归属不明的证据",
    "no_effect": "未验证项目的实质状态更新",
    "base": "基础能力待证",
    "function": "功能本身待证",
    "credited": "计入项目亮点",
    "rejected": "两方均不认可增量",
}
NAMES = {"codex": "Codex", "antigravity": "Antigravity"}
VOTES = {"yes": "支持", "no": "反证", "?": "待证"}
STYLE = """
*{box-sizing:border-box}body{margin:auto;max-width:1150px;padding:22px;background:#f4f6f8;color:#142f42;font:15px/1.68 system-ui,sans-serif}
header{padding:28px;background:#113d47;color:#eff9f8;border-radius:16px}h1{line-height:1.25;margin:8px 0}
header a{color:#aff0dc}a{color:#106863;text-underline-offset:3px}h2{font-size:20px;margin:26px 0 8px}
table{border-collapse:collapse;width:100%;background:white}td,th{text-align:left;vertical-align:top;padding:9px;border-bottom:1px solid #dce6e8}
th{background:#dfebed}details{border:1px solid #dce6e8;border-radius:8px;background:white;margin:7px 0;padding:10px 14px}
summary{cursor:pointer}summary strong{display:inline-block;min-width:90px}summary span{float:right}details[open] summary{border-bottom:1px solid #c9dada;padding-bottom:9px}
details:target{outline:2px solid #106863;scroll-margin-top:16px}
small{color:#516776}code{font:13px/1.6 monospace;white-space:pre-wrap}code,p,td,summary,small{overflow-wrap:anywhere}
.mark{color:#8f441e}.implemented{color:#0c6d52}.partial,.missing{color:#ac3a18}.unknown{color:#586878}
section{display:grid;grid-template-columns:1fr 1fr;gap:8px}article{background:#f4f7fa;padding:12px;min-width:0}
nav{margin:14px 0}nav a{margin:0 14px 0 0}ol{padding-left:24px}li{margin:6px 0}
@media(max-width:720px){body{padding:10px;font-size:14px}section{display:block}summary span{float:none;display:block}td,th{padding:5px}article{margin-bottom:6px}}
"""


def item_html(row, packet, sources, grades):
    key = h(row["id"])
    status = row["status"]
    note = RULES[row["policy"]]
    if row["policy"] == "lead":
        note += " · 双评建议" + STATES[row["proposal"]]
    if row["merit"]:
        note += " · " + RULES[row["merit"]["policy"]]
    if key in grades:
        note += " · " + grades[key]
    parts = [
        f'<details id="{key}"><summary><strong>{key}</strong> {h(row["name"])} '
        f'<span class="{status}">{STATES[status]}</span><br><small>{note}</small></summary>'
    ]
    if packet:
        parts.append(f"<p>{h(packet['criterion'])}</p>")
    if packet and packet.get("context"):
        parts.append("<p>" + h(packet["context"]) + "</p>")
        for e in packet["edges"]:
            parts.append(
                f"<small>{h(e['site'])} → {h(e['name'])} · {h(e['callee'])} {h(e.get('callback') or '')}</small><br>"
            )
    for k in row["refs"]:
        src = sources[k]
        parts.append(
            f'<a href="{h(src["url"])}">{h(k)} · {h(src["title"])}</a> <small>{h(src.get("section", ""))}</small><br>'
        )
    parts.append(f"<p>初筛为{STATES[row['discovery']]}。")
    if row.get("derived_from"):
        parts.append("取决于 " + "、".join(f'<a href="#{i}">{i}</a>' for i in row["derived_from"]))
    if row["library_evidence"]:
        parts.append("引用涉及第三方，允许计入功能。")
    parts.append("</p>")
    for dim, check in row["checks"].items():
        name = {"a": "要求 1", "b": "要求 2", "m": "项目增量"}[dim]
        if dim == "m":
            name += " · " + h(row["merit"]["name"]) + "（基础 " + h(row["merit"]["base"]) + "）"
        parts.append(
            f"<p><b>{name}</b>　{h(check['requirement'])}　<small>{RULES[check['policy']]}</small></p><section>"
        )
        accepted = {packet["lines"][n - 1]["ref"] for n in check["anchors"]}
        for judge in JUDGES:
            r = check["readings"][judge]
            parts.append("<article><b>" + NAMES[judge] + "</b>　")
            if r:
                parts.append(VOTES[r["verdict"]] + "　" + h(r["reason"]) + "<ol>")
                for n in r["lines"]:
                    t = packet["lines"][n - 1]
                    role = {"body": "函数", "link": "入口", "lead": "补充"}[t["role"]]
                    if t["ref"] not in accepted:
                        role += " · 上下文"
                    parts.append(
                        f"<li><small>{h(t['ref'])} · {role} · {h(t['origin'])}"
                        f" / {h(t['contribution'])}</small><br><code>{h(t['code'])}</code></li>"
                    )
                parts.append("</ol>")
            else:
                parts.append("输出无效")
            parts.append("</article>")
        parts.append("</section>")
    return "".join(parts) + "</details>"


def render(result, plan):
    std = load_profile("kernel")
    stats = result["summary"]
    counts = stats["counts"]
    title = h(result["repo"]) + " · 内核双评审"
    scope = {
        "focus": "补充上下文复审（独立诊断）",
        "all": "全部适用条目",
        "findings": "发现与复核队列",
        "changes": "发现、复核队列及初筛发生变化的条目",
    }[plan["scope"]]
    parts = [
        f'<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title><style>{STYLE}</style><body>',
        f"<header>2026　操作系统内核　/　独立源码复核　·　{h(result['version'])}",
        f"<h1>{title}</h1><p>{scope} · {len(plan['packets'])} 条送审 · {len(plan['skipped'])} 条跳过或推导</p>",
        "　".join(f"{NAMES[k]} · {h(v)}" for k, v in result["models"].items()),
        "<p>双评审仅核对源码片段。待证包含分歧、缺证及未接通的调用关系。该表不代表运行验收或竞赛得分。</p>",
        '<a href="result.json">结果 JSON</a>　<a href="plan.json">证据包</a></header>',
        '<nav><a href="#focus">发现</a><a href="#votes">一致性</a>',
    ]
    for k, v in ROLES.items():
        if counts[k]:
            parts.append(f'<a href="#{k}">{v}</a>')
    parts.append(
        "</nav><table><tr><th>范围</th><th>已支持</th><th>部分</th><th>缺失</th><th>待证</th><th>合计</th></tr>"
    )
    for k, v in ROLES.items():
        c = counts[k]
        if c:
            parts.append(
                "<tr><td>"
                + v
                + "</td>"
                + "".join(f"<td>{c.get(s, 0)}</td>" for s in list(STATES)[:4])
                + f"<td>{sum(c.values())}</td></tr>"
            )
    parts.append('</table><h2 id="focus">功能反证与项目增量</h2><ul>')
    grades = {}
    for g in result["gaps"]:
        grades.setdefault(g["id"], []).append(g["severity"] + " / " + g["difficulty"])
    grades = {key: "、".join(dict.fromkeys(v)) for key, v in grades.items()}

    def link(key):
        return f'<a href="#{h(key)}">{h(key)} · {h(result["rows"][key]["name"])}</a>'

    if not grades:
        parts.append("<li>本次范围内未形成可分级的核心反证。</li>")
    for g in result["gaps"]:
        parts.append(
            f"<li>{link(g['id'])}　{g['severity']} / {g['difficulty']}　{h(g['requirement'])}　{h(g['references'][-1])}</li>"
        )
    for key, r in result["rows"].items():
        if r["role"] == "extension" and r["status"] in ("missing", "partial"):
            parts.append(f"<li>{link(key)}　扩展项{STATES[r['status']]}，不计核心缺陷。</li>")
        m = r["merit"]
        if m:
            parts.append(f"<li>{link(key)}　{h(m['name'])}　{RULES[m['policy']]}</li>")
    parts.append(
        "</ul><small>严重度 P1 表示固定伪结果、明确不支持或整项缺失，P2 表示其他部分反证。取证难度 D1 为直接证据，D2 涉及局部分支或上下文，D3 涉及多个函数或文件。</small>"
    )
    extra = stats["supplemental"]
    if extra:
        parts.append("<p>两方有明确意见但引用了补充片段，仍列为待证。</p><ul>")
        parts.extend(f"<li>{link(i)}　建议{STATES[v]}</li>" for i, v in extra.items())
        parts.append("</ul>")
    parts.append('<h2 id="votes">原始意见一致性</h2>')
    for k, title in [("functionality", "功能子项"), ("increment", "项目增量")]:
        m = stats[k]
        if m["total"]:
            parts.append(
                f"<p>{title}共 {m['total']} 项。有效配对中相同 {m['same']}/{m['valid']}，含双方待证 {m['matrix'].get('?/?', 0)} 项。双方都表态 {m['decisive']} 项，其中意见相反 {m['conflicts']} 项。</p>"
            )
    parts.append(
        "<p>项目增量要求两位评审均支持，基础功能成立，且各自引用均可归属项目、含实质状态更新。下面各行可展开查看规则依据、理由与源码。引用旁依次为源码归属和调用归属。</p>"
    )
    packets = {p["id"]: p for p in plan["packets"]}
    for role, label in ROLES.items():
        if counts[role]:
            parts.append(f'<h2 id="{role}">{label}</h2>')
            parts.extend(
                item_html(r, packets.get(i), std.info["sources"], grades)
                for i, r in result["rows"].items()
                if r["role"] == role
            )
    parts.append(
        f"<hr><small>标准 {result['standard']}<br>证据包 {result['plan']}<br>结果 {result['sha256']}</small></body></html>"
    )
    return "\n".join(parts)
