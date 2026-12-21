"""Offline replay, audit and program measurements. Does not read manual annotations."""

from __future__ import annotations

import argparse
import json
from html import escape as h
from collections import Counter
from pathlib import Path

from oskernel_agent.evaluation.judging.ballots import JUDGES
from oskernel_agent.evaluation.judging.consensus import merge
from oskernel_agent.evaluation.judging.evidence import load_plan, read, write
from oskernel_agent.evaluation.judging.report import render, STATES, STYLE, ROLES, RULES
from oskernel_agent.evaluation.judging.runner import run
from oskernel_agent.evaluation.provenance import fingerprint

ROOT = Path("data/output/kernel_judge")


def score(labels, rows):
    table = {}
    for key, m in labels.items():
        ok = m["expected"] == m["observed"]
        row = rows[key]
        table[key] = dict(
            case=m["key"],
            family=m["family"],
            level=m["level"],
            correct=ok,
            initial=m["previous"],
            panel=row["status"],
        )

    def counts(values):
        return {
            method: {
                sign: dict(Counter(row[method] for row in values if row["correct"] == positive))
                for sign, positive in (("pass", True), ("fail", False))
            }
            for method in ("initial", "panel")
        }

    attribution = []
    for key, m in labels.items():
        if not m["owner"]:
            continue
        row = rows[key]
        attribution.append(
            dict(
                case=m["family"],
                owner=m["owner"],
                functional=row["status"],
                raw_votes=[
                    r["verdict"] if r else None for r in row["checks"]["m"]["readings"].values()
                ],
                policy=row["merit"]["policy"],
            )
        )
    return dict(
        programs=len(labels),
        overall=counts(table.values()),
        difficulty={
            level: counts([t for t in table.values() if t["level"] == level])
            for level in sorted({r["level"] for r in table.values()})
        },
        by_family={
            family: counts([t for t in table.values() if t["family"] == family])
            for family in sorted({r["family"] for r in table.values()})
        },
        attribution=attribution,
        observation_sha256=fingerprint(labels),
        missed_positive=[
            t["case"] for t in table.values() if t["correct"] and t["panel"] != "implemented"
        ],
        false_accepts=[
            t["case"] for t in table.values() if not t["correct"] and t["panel"] == "implemented"
        ],
    )


def check_measurements(study, root, plan):
    labels = read(root / "programs" / "measurements.json")
    reconstructed = {}
    for case in ("stateful", "controls"):
        data = read(study / case / "measurements.json")
        if data["standard"] != plan["standard"]:
            raise ValueError("对照标准不符")
        for row in data["rows"]:
            if case == "controls" and row["item"] != "FS12":
                continue
            key = row["tree"][:16] + "-" + row["item"]
            observation = {k: row[k] for k in ("key", "expected", "observed", "owner", "family")}
            reconstructed[key] = dict(
                observation,
                study=case,
                level=row["difficulty"],
                previous=row["engines"]["coherent"]["status"],
            )
            if plan["baseline"][key]["status"] != reconstructed[key]["previous"]:
                raise ValueError("对照原始结果不符 " + key)
    if reconstructed != labels or len(labels) != plan["source"]["programs"]:
        raise ValueError("可执行对照观测值不符")
    return labels


def analyze(root, study):
    source = read(root / "snapshot" / "source.json")
    panels = {}
    output = dict(models=JUDGES, source=source, panels=panels)
    for name in ("kairix", "sc7", "mossos", "focus", "programs"):
        path = root / name
        plan = load_plan(path)
        result = merge(plan, run(plan, path))
        if read(path / "result.json") != result:
            raise ValueError(name + " 结果和离线回放不符")
        if (path / "report.html").read_text(encoding="utf-8") != render(result, plan):
            raise ValueError(name + " 报告和离线回放不符")
        if name == "focus" and plan["prior_plan"] != panels["kairix"]["plan"]:
            raise ValueError("复审未绑定首轮输入")
        failures = path / "failures.jsonl"
        failed = (
            [json.loads(line) for line in failures.read_text().splitlines()]
            if failures.exists()
            else []
        )
        calls = {}
        for judge, records in result["calls"].items():
            usage = Counter()
            for r in records:
                usage.update(r["usage"])
            requests = {r["request"] for r in records}
            saved = {p.stem for p in (path / "responses" / judge).glob("*.json")}
            if requests != saved or any(
                e["request"] not in saved for e in failed if e["judge"] == judge
            ):
                raise ValueError("存在未核对的记录 " + name)
            calls[judge] = dict(
                versions=sorted({r["version"] for r in records}),
                responses=len(records),
                invalid=sum(1 for r in records if r.get("invalid")),
                failed_before_resume=sum(1 for r in failed if r["judge"] == judge),
                digest=fingerprint(records),
                usage=dict(usage),
            )
        stats = {
            k: v
            for k, v in result["summary"].items()
            if k not in ("changed", "libraries", "credited", "supplemental")
        }
        panels[name] = dict(
            scope=plan["scope"],
            scoring=result["version"],
            standard=plan["standard"],
            source=plan["source"],
            discovery=plan["discovery"],
            plan=plan["sha256"],
            result=result["sha256"],
            sent=len(plan["packets"]),
            skipped=plan["skipped"],
            calls=calls,
            **stats,
        )
        original = root / "strict-v1" / name / "result.json"
        if original.is_file():
            first = read(original)
            digest = first.pop("sha256")
            if (
                first["version"] != "kernel-consensus-1"
                or digest != fingerprint(first)
                or first["plan"] != plan["sha256"]
                or first["calls"] != result["calls"]
            ):
                raise ValueError("旧版结果或引用的模型记录不符 " + name)
            panels[name]["prior_scoring"] = dict(
                version=first["version"],
                sha256=digest,
                counts=first["summary"]["counts"],
                credited=first["summary"]["credited"],
                changed=[
                    k
                    for k, r in result["rows"].items()
                    if r["status"] != first["rows"][k]["status"]
                    or r["merit"] != first["rows"][k]["merit"]
                ],
            )
        if name == "programs":
            labels = check_measurements(study, root, plan)
            output["controls"] = score(labels, result["rows"])
        else:
            panels[name].update(
                gaps=result["gaps"],
                summary={
                    i: dict(
                        status=r["status"],
                        policy=r["policy"],
                        merit=r["merit"]["policy"] if r["merit"] else None,
                        discovery=r["discovery"],
                    )
                    for i, r in result["rows"].items()
                },
                library_evidence=result["summary"]["libraries"],
            )
    full = read(root / "kairix" / "result.json")
    focus = read(root / "focus" / "result.json")
    if (
        full["source"] != focus["source"]
        or full["standard"] != focus["standard"]
        or not set(focus["rows"]) <= full["rows"].keys()
    ):
        raise ValueError("两轮来源或条目不一致")
    rows = full["rows"] | focus["rows"]
    output["kairix_diagnostic"] = dict(
        first=full["sha256"],
        followup=focus["sha256"],
        replaced=list(focus["rows"]),
        counts={
            role: dict(Counter(row["status"] for row in rows.values() if row["role"] == role))
            for role in ROLES
        },
        credited=[k for k, r in rows.items() if r["merit"] and r["merit"]["policy"] == "credited"],
    )
    return output


def overview(result, root):
    diagnostic = result["kairix_diagnostic"]
    panels = result["panels"]
    focus = read(root / "focus" / "result.json")
    parts = [
        '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
        "<title>内核双评审 · 实验总览</title><style>" + STYLE + "</style><body>",
        "<header>2026 · Codex × Antigravity<h1>Kairix 内核功能与项目亮点</h1>",
        f"<p>版本 {h(result['source']['commit'][:12])}　·　源码诊断　·　未运行参赛内核</p>",
        '<a href="kairix/report.html">首轮 84 项</a>　<a href="focus/report.html">补充复审</a>　<a href="sc7/report.html">SC7</a>　<a href="mossos/report.html">MossOS</a>　<a href="programs/report.html">程序对照</a></header>',
        "<h2>补充证据后的诊断视图</h2>",
        "<p>保留首轮结果，仅对下表列出的条目采用补充复审。两轮有重叠，不能相加。待证包含证据不足、分歧和路径冲突。</p>",
        "<table><tr><th>范围</th><th>已支持</th><th>部分</th><th>缺失</th><th>待证</th></tr>",
    ]
    for role, label in ROLES.items():
        counts = diagnostic["counts"][role]
        parts.append(
            "<tr><td>"
            + label
            + "</td>"
            + "".join(f"<td>{counts.get(s, 0)}</td>" for s in list(STATES)[:4])
            + "</tr>"
        )
    parts.append(
        "</table><h2>逐项复审</h2><p>点击判定可查看两位评审引用的具体代码。项目亮点只计入项目自身的增量。</p><table><tr><th>条目</th><th>首轮</th><th>复审</th><th>亮点与分级</th></tr>"
    )
    for key, r in focus["rows"].items():
        first = panels["kairix"]["summary"][key]["status"]
        info = RULES[r["merit"]["policy"]] if r["merit"] else ""
        info += " ".join(
            g["severity"] + " / " + g["difficulty"] for g in focus["gaps"] if g["id"] == key
        )
        if r["role"] == "extension":
            info += "扩展项，单列"
        parts.append(
            f'<tr><td>{h(key)} · {h(r["name"])}</td><td><a href="kairix/report.html#{h(key)}">{STATES[first]}</a></td><td><a class="{r["status"]}" href="focus/report.html#{h(key)}">{STATES[r["status"]]}</a></td><td>{h(info)}</td></tr>'
        )
    parts.append(
        "</table><h2>可执行对照</h2><p>沿用已编译程序的输入输出观测。明确检出包含部分实现和明确缺失。待证不计检出。</p><table><tr><th>样本</th><th>已支持</th><th>明确检出</th><th>待证</th></tr>"
    )
    for level, group in result["controls"]["difficulty"].items():
        c = group["panel"]["pass" if level == "ok" else "fail"]
        parts.append(
            f"<tr><td>{'行为符合预期' if level == 'ok' else h(level)}</td><td>{c.get('implemented', 0)}</td><td>{c.get('partial', 0) + c.get('missing', 0)}</td><td>{c.get('unknown', 0)}</td></tr>"
        )
    parts.append(
        "</table><p>两位评审的一致意见只能反映给定片段上的判断。定向补证和路径规则修订发生在阅读初步结果后，以上结果用于诊断。</p></body></html>"
    )
    return "\n".join(parts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--study", type=Path, default=Path("data/output/kernel_study"))
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    result = analyze(args.root, args.study)
    write(args.out or args.root / "rechecked.json", result)
    (args.root / "index.html").write_text(overview(result, args.root), encoding="utf-8")
    print(result["controls"]["overall"])
    print("0 new model calls", fingerprint(result))
