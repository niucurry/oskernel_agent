"""Small self-contained report, with the original lines next to each decision."""

from __future__ import annotations

from html import escape as esc

from .pipeline import MERITS, ORIGINS, STATUS, VERDICTS
from .standard import DOMAINS
from .observations import OBS_STATUS, TARGETS


def _evidence(spans):
    return "".join(
        f'<div class="src"><span>{ORIGINS[x["origin"]]} {esc(x["library"])}</span>'
        f"<code>{esc(x['ref'])}</code><pre>{esc(x['text'])}</pre></div>"
        for x in spans
    )


def _refs(std, row):
    links = []
    for key in row.get("refs", []):
        source = std["sources"][key]
        label = f"{source['kind']} · {source['title']} · {source['section']}"
        links.append(
            f'<a href="{esc(source["url"])}" target="_blank" rel="noopener noreferrer">{esc(label)}</a>'
        )
    return '<div class="refs">' + "<br>".join(links) + "</div>" if links else ""


def _dimension(row):
    return row.get("area", row["domain"])


def _area(std, key):
    return std.get("areas", {}).get(key, {}).get("name", DOMAINS.get(key, key))


def _item(row, std):
    title = f"{esc(row['id'])}　{esc(row['name'])}"
    note = MERITS.get(row.get("merit"), "")
    checks = ""
    if row.get("criterion"):
        checks += f"<p><b>验收目标</b>　{esc(row['criterion'])}</p>{_refs(std, row)}<p>下列源码检查仅核对目标中的可见步骤。</p>"
    cert = row.get("retrieval", {}).get("certificate")
    if cert:
        path, line = cert["entry"]
        policy = {
            "same_body": "同一函数体",
            "alternatives": "分支分别取证",
            "cache_paths": "缓存命中与未命中回填配对",
            "compatible": "相容路径",
        }.get(cert["policy"], cert["policy"])
        checks += f"<p>入口 <code>{esc(path)}:{line}</code> · {policy} · 排除 {cert['infeasible']} 个不可达或矛盾命中。</p>"
        if cert.get("truncated") or cert.get("parse_errors") or row["retrieval"]["budget_reached"]:
            checks += f"<p>检索边界 · 解析不完整的函数 {cert['parse_errors']} 个，截去候选 {cert['truncated']} 个，函数预算已满 {('是' if row['retrieval']['budget_reached'] else '否')}。</p>"
        if "project_only" in cert:
            checks += (
                "<p>仅保留项目增量证据后，"
                + ("仍满足机制条件。" if cert["project_only"] else "未确认完整机制。")
                + "</p>"
            )
    if row.get("reviewed"):
        checks += (
            f"<p>规则初评为{STATUS[row['static_status']]}，两次语义判定使用同一入口下的源码。</p>"
        )
    elif row.get("derived_from"):
        checks += "<p>按两个架构各自的入口证据汇总。</p>"
    elif row.get("paths") == 0 and row["status"] == "unknown":
        checks += "<p>未取得可验证的接入路径，未发起模型请求。</p>"
    for c in row["checks"]:
        votes = ""
        if c.get("votes"):
            votes = "<small>两次判定　" + " / ".join(VERDICTS[v] for v in c["votes"]) + "</small>"
        checks += (
            f"<section><b>{esc(c['requirement'])}</b> · {VERDICTS[c['verdict']]}"
            f"<p>{esc(c['reason'])}</p>{votes}{_evidence(c['evidence'])}"
        )
        if c["route"]:
            checks += f"<details><summary>入口与调用证据</summary>{_evidence(c['route'])}</details>"
        checks += "</section>"
    return (
        f'<details class="item"><summary><strong>{title}</strong>'
        f'<span class="{row["status"]}">{STATUS[row["status"]]}</span> {note}</summary>'
        f"{checks or '<p>评测范围未纳入此项。</p>'}</details>"
    )


def _overview(report):
    rows = ""
    for domain, stats in report.get("domains", {}).items():
        basic = stats["basic"]
        total = sum(basic.values()) - basic.get("not_applicable", 0)
        name = esc(_area(report["standard"], domain))
        if domain in report["standard"].get("areas", {}):
            name = esc(domain) + "　" + name
        anchor = ("basic-" if basic else "runtime-") + esc(domain)
        done = basic.get("implemented", 0)
        cover = f"{done} / {total} · {done / total:.0%}" if total else "—"
        observations = stats.get("observations", {})
        required = sum(observations.values()) - observations.get("not_applicable", 0)
        recorded = (
            str(observations.get("reported_pass", 0)) + " / " + str(required) if required else "—"
        )
        if required and observations.get("pending") == required:
            recorded = f"待验证 {required} 项"
        rows += (
            f'<tr><th><a href="#{anchor}">{name}</a></th>'
            f"<td>{cover}</td><td>{basic.get('partial', 0)}</td>"
            f"<td>{basic.get('missing', 0)}</td><td>{basic.get('unknown', 0)}</td>"
            f"<td>{stats['advanced'].get('implemented', 0)}</td><td>{stats['merits']}</td><td>{recorded}</td></tr>"
        )
    return (
        '<div class="scroll"><table><thead><tr><th>评价范围</th><th>基础已实现</th>'
        "<th>部分实现</th><th>未实现</th><th>证据不足</th><th>进阶已实现</th>"
        f"<th>亮点候选</th><th>实测通过记录</th></tr></thead><tbody>{rows}</tbody></table></div>"
    )


def _protocol(report):
    std = report["standard"]
    if not std.get("areas"):
        return ""
    html = (
        '<details class="item"><summary><strong>评判口径和一手依据</strong>　核对日期 '
        + esc(std["verified"])
        + "</summary>"
    )
    for policy in std["policies"]:
        html += f"<section><b>{esc(policy['name'])}</b><p>{esc(policy['criterion'])}</p>{_refs(std, policy)}</section>"
    html += "</details>"
    if "observations" not in report:
        return html
    runtime = report["observations"]
    stage = "初赛" if runtime["stage"] == "preliminary" else "决赛"
    html += f"<h2>运行与工程验收 · {stage}</h2><p>导入 {runtime['records']} 份外部记录。附件摘要用于核对文件，内容与实际设备仍需复核。缺少记录保留待验证。</p>"
    specs = {r["id"]: r for r in std["observations"]}
    for area in std["areas"]:
        rows = [r for r in runtime["items"] if r["area"] == area]
        if not rows:
            continue
        html += f'<h3 id="runtime-{area}">{area}　{esc(_area(std, area))}</h3>'
        for row in rows:
            spec = specs[row["id"]]
            html += (
                f'<details class="item"><summary><strong>{row["id"]}　{esc(spec["name"])}</strong>'
                f"{OBS_STATUS[row['status']]}</summary><p>{esc(spec['criterion'])}</p>{_refs(std, spec)}"
            )
            if spec["requires"]:
                html += "<p>须先通过同平台的 " + "、".join(spec["requires"]) + "</p>"
            if row["reason"]:
                html += "<p>" + esc(row["reason"]) + "</p>"
            for target in row["targets"]:
                html += f"<section>{TARGETS[target['target']]}　{OBS_STATUS[target['status']]}"
                if record := target["record"]:
                    html += f"<p>{esc(record['summary'])}</p><code>{esc(record['artifact'])}　{record['sha256']}</code>"
                html += "</section>"
            html += "</details>"
    return html


def _validation(report):
    metrics = report.get("validation", {})
    if not metrics:
        return ""
    note = f"已核对 {metrics['unique_spans']} 段不重复的源码引用。"
    if metrics["reviewed_items"]:
        note += f"模型复核 {metrics['reviewed_items']} 项，{metrics['paired_checks']} 个子要求中有 {metrics['agreeing_checks']} 个两次判定相同。"
    library = metrics["implemented_with_library_evidence"]
    if library:
        note += "以下已实现项的证据或调用路径包含第三方代码。" + esc("、".join(library))
    kinds = {
        "fixed_output": "固定输出",
        "unsupported": "明确不支持",
        "counterexample": "行为与要求不符",
    }
    gaps = ""
    for g in metrics["gaps"]:
        gaps += (
            f"<section><b>{g['severity']} · {g['difficulty']}　{esc(g['id'])}　{kinds[g['kind']]}</b>"
            f"<p>{esc(g['requirement'])}</p><code>{esc('、'.join(g['references']))}</code></section>"
        )
    if gaps:
        gaps += "<p>P1 表示整项缺失、明确不支持或固定输出，P2 表示其他已确认的部分缺口。D1 至 D3 按直接反证、局部逻辑、跨调用证据分组，未测量人工发现难度。</p>"
    alerts = report["method"].get("review_queue", [])
    if alerts:
        note += "</p><h2>需人工复核</h2><p>以下线索单列展示，未计入已确认缺口。"
        for alert in alerts:
            note += f"</p><section><b>{esc(alert['id'])}</b>　{esc(alert['reason'])}{_evidence(alert['evidence'])}</section><p>"
    return f"<p>{note}</p><h2>有明确反证的基础功能</h2>{gaps or '<p>未确认基础功能缺口。证据不足项仍需复核。</p>'}"


def render(report):
    std = report["standard"]
    src = report["source"]
    basic = report["basic"]
    applicable = sum(basic.values()) - basic.get("not_applicable", 0)
    names = {x["id"]: x["name"] for x in report["items"]}
    method = report["method"]
    mode = "静态规则初评" if method["mode"] == "static" else f"模型复核 · {esc(method['model'])}"
    mode += " · " + esc(method.get("engine", "legacy"))
    merits = ""
    for m in report["merits"]:
        merits += (
            f'<details class="item"><summary><strong>{esc(m["name"])}</strong>'
            f"{'标准进阶' if m['kind'] == 'standard' else '开放发现'} · 相对 {esc(m['base'])} {esc(names[m['base']])}</summary>"
            f"<p>{esc(m.get('delta', '进阶条件均有项目实现证据'))}</p>"
            f"{_refs(std, m)}{_evidence(m['evidence'])}</details>"
        )
    counts = [
        ("基础项已实现", f"{basic.get('implemented', 0)} / {applicable}"),
        ("基础项部分实现", basic.get("partial", 0)),
        ("基础项未实现", basic.get("missing", 0)),
        ("基础项证据不足", basic.get("unknown", 0)),
        ("亮点候选", len(report["merits"])),
    ]
    cards = "".join(f"<div>{k}<b>{v}</b></div>" for k, v in counts)
    groups = ""
    for advanced, title in [(False, "基础功能"), (True, "进阶功能与贡献归属")]:
        rows = [r for r in report["items"] if bool(r["base"]) == advanced]
        groups += f"<h2>{title} · {len(rows)}</h2>"
        for domain in (d for d in report["domains"] if any(_dimension(r) == d for r in rows)):
            anchor = ("advanced-" if advanced else "basic-") + esc(domain)
            groups += f'<h3 id="{anchor}">{esc(_area(std, domain))}</h3>'
            groups += "".join(_item(r, std) for r in rows if _dimension(r) == domain)
    return f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(report["repo"])} · 功能与亮点评价</title>
<style>
*{{box-sizing:border-box}}body{{background:#f5f7fa;color:#17283a;font:15px/1.65 system-ui,sans-serif;
max-width:1180px;margin:42px auto;padding:0 20px;overflow-wrap:anywhere}}
h1{{line-height:1.3}}h2{{margin:30px 0 12px;font-size:19px}}p,footer{{color:#4a6074}}
small{{color:#176965;letter-spacing:1px}}article{{display:grid;grid-template-columns:repeat(auto-fit,minmax(125px,1fr));gap:8px}}
article div,.item{{background:white;border:1px solid #dfe6ee;border-radius:10px;padding:14px}}
article b{{display:block;font-size:25px}}.item{{margin:7px 0}}summary{{cursor:pointer}}
strong{{display:inline-block;min-width:52%}}summary span,.src span{{margin-right:10px;color:#516980}}
.implemented{{color:#067161}}.partial{{color:#915309}}.missing{{color:#ab3023}}
section{{margin-top:16px;border-top:1px solid #e8ebee;padding:12px 0}}pre{{white-space:pre-wrap;
overflow-wrap:anywhere;background:#f5f7fa;padding:12px;border-left:3px solid #2a877b}}
footer{{margin-top:28px;font-size:13px}}.src{{margin-top:12px}}code{{font-size:13px}}
.refs{{background:#edf5f5;padding:10px;font-size:13px}}.scroll{{overflow:auto}}table{{border-collapse:collapse;width:100%;background:white;white-space:nowrap}}
td,th{{text-align:right;padding:8px 12px;border-bottom:1px solid #dfe6ee}}
th:first-child{{text-align:left}}a{{color:#176965}}h3{{font-size:16px;margin:20px 0 8px}}
</style><small>{esc(std["id"])}　/　{mode}</small>
<h1>{esc(report["repo"])} · 功能与工程亮点评价</h1>
<p>{esc(std["title"])}。{esc(std["scope"])}</p><article>{cards}</article>
<p>功能计入有接入证据的库。亮点仅展示项目路径中有独立实现证据的增量。
“已实现”仅说明列出的源码检查有证据。运行目标另行验收，分域覆盖率不折算比赛成绩。点击条目展开源码。</p>
{_overview(report)}{_validation(report)}{_protocol(report)}
<h2>相对基线的亮点候选</h2>{merits or "<p>本次没有符合条件的项目亮点。</p>"}
{groups}
<footer>本次没有执行目标内核。检索未命中保留为证据不足。基础项分母包含证据不足项，排除不适用项。<br>
索引 {src["files"]} 个文件，含第三方 {src["third_party_files"]} 个，来源待核 {src["unknown_files"]} 个。
<br>标准 SHA-256　{std["sha256"]}<br>源码索引 SHA-256　{src["tree_sha256"]}
<br>来源映射 SHA-256　{src["origins_sha256"]}<br>判定 SHA-256　{esc(report.get("provenance", {}).get("decision_sha256", "未记录"))}</footer></html>"""
