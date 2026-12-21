"""All estimands use programs, never individual invocations, as observations."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
from collections import Counter, defaultdict
from statistics import mean
from pathlib import Path

from run import ENGINES, HERE, OUT, REFERENCE, ROOT, write
from oskernel_agent.evaluation.pipeline import aggregate
from oskernel_agent.evaluation.provenance import fingerprint, manifest
from oskernel_agent.evaluation.session import ENDPOINTS, estimate, tokens
from oskernel_agent.evaluation.standard import load_profile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_text())


def metrics(rows, method):
    groups = Counter()
    for row in rows:
        y = row["truth"]
        pred = row["engines"][method]["status"]
        if pred == "unknown":
            groups["unknown_pos" if y else "unknown_neg"] += 1
        elif pred == "implemented":
            groups["tp" if y else "fp"] += 1
        else:
            groups["fn" if y else "tn"] += 1
    tp, fp, tn, fn, up, un = [
        groups[k] for k in ("tp", "fp", "tn", "fn", "unknown_pos", "unknown_neg")
    ]
    decided = tp + fp + tn + fn
    return dict(
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        unknown_pos=up,
        unknown_neg=un,
        coverage=decided / len(rows),
        risk=(fp + fn) / decided if decided else None,
        fpr=fp / (tn + fp + un) if tn + fp + un else None,
        recall=tp / (tp + fn + up) if tp + fn + up else None,
        precision=tp / (tp + fp) if tp + fp else None,
    )


def contrast(rows):
    clusters = defaultdict(list)
    for row in rows:
        if not row["truth"]:

            def fp(engine):
                return int(row["engines"][engine]["status"] == "implemented")

            clusters[row["family"]].append(fp("coherent") - fp("legacy"))
    x = [mean(v) for v in clusters.values()]
    rng = random.Random(2026)
    boot = sorted(mean(rng.choices(x, k=len(x))) for _ in range(10000))
    wins = sum(v < 0 for v in x)
    losses = sum(v > 0 for v in x)
    n = wins + losses
    p = min(1, 2 * sum(math.comb(n, k) for k in range(min(wins, losses) + 1)) / 2**n)
    return dict(
        family_differences={k: mean(v) for k, v in clusters.items()},
        mean=mean(x),
        descriptive_cluster_interval=[boot[249], boot[9749]],
        better=wins,
        worse=losses,
        tied=len(x) - n,
        two_sided_sign_p=p,
    )


def first(item):
    return aggregate([c.get("votes", ["unknown"])[0] for c in item["checks"]])


def measures(base):
    raw = read(base / "measurements.json")
    rows = raw["rows"]
    physical = read(base / "online.json")
    require(physical == read(base / "replay.json"), "对照重放不一致")
    for row in rows:
        root = base / row["key"]
        require(
            hashlib.sha256(
                json.dumps(read(root / "program.json"), sort_keys=True).encode()
            ).hexdigest()
            == row["fixture_sha256"],
            "程序变化",
        )
        require(row["truth"] == (row["observed"] == row["expected"]), "行为标签错误")
        report = read(root / "model/evaluation.json")
        require(
            report["source"]["tree_sha256"] == row["tree"]
            and physical[row["key"]] == report["provenance"]["decision_sha256"],
            "绑定失败",
        )
        item = next(i for i in report["items"] if i["id"] == row["item"])
        row["engines"]["first"] = dict(status=first(item))
        row["engines"]["dual"] = dict(
            status=item["status"],
            merit=item.get("merit"),
            gaps=sorted(
                {g["difficulty"] for g in report["validation"]["gaps"] if g["id"] == row["item"]}
            ),
        )
    alerts = read(base / "triage.json")
    statistics = {}
    for method in [*ENGINES, "first", "dual"]:
        scores = metrics(rows, method)
        scores["difficulty"] = {}
        for level in ("D1", "D2", "D3"):
            group = [r for r in rows if r["difficulty"] == level]
            q = metrics(group, method)
            scores["difficulty"][level] = dict(
                n=len(group),
                detected=q["tn"],
                false_pass=q["fp"],
                unknown=q["unknown_neg"],
                correct_grade=sum(r["engines"][method].get("gaps") == [level] for r in group)
                if method != "first"
                else None,
            )
        if method != "first":
            for owner in ("project", "third_party"):
                scores[owner] = [
                    r["family"]
                    for r in rows
                    if r["owner"] == owner and r["engines"][method]["merit"] == "credited"
                ]
            scores["library_function"] = sum(
                r["family"] == "library" and r["engines"][method]["status"] == "implemented"
                for r in rows
            )
        scores["false_passes"] = [
            r["key"]
            for r in rows
            if not r["truth"] and r["engines"][method]["status"] == "implemented"
        ]
        statistics[method] = scores
    return dict(
        n=len(rows),
        posthoc_alerts=Counter(a for group in alerts.values() for a in group),
        compilers=raw["compilers"],
        programs=Counter(r["language"] for r in rows),
        negative_families=contrast(rows),
        scores=statistics,
        results_sha256=hashlib.sha256((base / "measurements.json").read_bytes()).hexdigest(),
    )


def scenario(folder, name, semantic=True):
    path = folder / name / "evaluation.json"
    r = read(path)
    if semantic:
        replay = read(folder.parent / "replay" / folder.name / name / "evaluation.json")
        require(
            r["provenance"]["decision_sha256"]
            == replay["provenance"]["decision_sha256"]
            == manifest(replay)["decision_sha256"]
            and replay["method"]["physical_requests"] == 0,
            "重放失败 " + str(path),
        )
    items = [i for i in r["items"] if i["status"] != "not_applicable" and not i["base"]]
    out = dict(
        basic=r["basic"],
        advanced=r["advanced"],
        reviewed=r["validation"]["reviewed_items"],
        merits=[
            dict(id=m["id"], name=m["name"], refs=[e["ref"] for e in m["evidence"]])
            for m in r["merits"]
        ],
        gaps=r["validation"]["gaps"],
        changed=r["validation"]["changed_items"],
        source=r["source"],
        agreement=[r["validation"]["agreeing_checks"], r["validation"]["paired_checks"]],
        invalid=[
            i["id"]
            for i in r["items"]
            if any(c.get("abstention") == "invalid_reading" for c in i["checks"])
        ],
        digest=r["provenance"]["decision_sha256"],
    )
    if semantic:
        out["first"] = Counter(first(i) for i in items)
        out["logical"] = r["method"]["requests"]
    if name in REFERENCE:
        ref = REFERENCE[name]["reference"]
        require({i["id"] for i in items} == set(ref), "外部范围错误")
        out["matches"] = sum(i["status"] == ref[i["id"]][0] for i in items)
        out["verdicts"] = {i["id"]: i["status"] for i in items}
        out["wrong_decided"] = [
            i["id"] for i in items if i["status"] != "unknown" and i["status"] != ref[i["id"]][0]
        ]
    else:
        old = read(OUT.parent / "evaluation_2026" / name / "evaluation.json")
        require(old["source"] == r["source"], "开发仓版本变化")
        if folder.name == "legacy":
            require(
                old["items"] == r["items"] and old["validation"] == r["validation"], "旧版判定变化"
            )
        old_items = {i["id"]: i for i in old["items"]}
        out["changed_vs_legacy"] = [
            i["id"] for i in items if i["status"] != old_items[i["id"]]["status"]
        ]
    return out


def audit():
    ledger = defaultdict(Counter)
    ok = set()
    seen = set()
    for path in sorted(OUT.rglob("calls.jsonl")):
        rel = path.relative_to(OUT)
        label = rel.parts[0]
        for line in path.read_text().splitlines():
            row = json.loads(line)
            model = row["model"]
            counts = ledger[(label, model)]
            counts["attempts"] += 1
            if row["status"] != 200:
                counts["failed"] += 1
                continue
            require(row["returned_models"] == [model], "模型不符")
            saved = read(path.parent / "responses" / (row["sha256"] + ".json"))
            require(
                saved["response"]["usage"] == row["usage"] and saved["request"]["model"] == model,
                "回执计量错误",
            )
            ok.add((row["sha256"], row["response_sha256"]))
            counts.update(tokens(row["usage"]))
    refs = Counter()
    std = load_profile("kernel").info["sha256"]
    for f in sorted(OUT.rglob("evaluation.json")):
        if "replay" in f.relative_to(OUT).parts or f.relative_to(OUT).parts[0] == "pilot":
            continue
        report = read(f)
        method = report["method"]
        require(
            report["standard"]["sha256"] == std
            and manifest(report)["decision_sha256"] == report["provenance"]["decision_sha256"],
            "决定或标准变化 " + str(f),
        )
        if method["mode"] != "semantic":
            continue
        endpoint = next(k for k, v in ENDPOINTS.items() if v == method["channel"])
        actual = Counter()
        for key in method["request_sha256"]:
            rec = read(f.parent / "responses" / (key + ".json"))
            raw = fingerprint([endpoint, rec["request"]])
            answer = fingerprint(rec["response"])
            require(
                raw == key == rec["sha256"]
                and answer == method["response_sha256"][key] == rec["response_sha256"],
                "请求或回答摘要不符",
            )
            require((key, answer) in ok, "缺少用量回执")
            actual.update(tokens(rec["response"]["usage"]))
            seen.add((key, answer))
        require(actual == Counter(method["usage"]), "用量不一致")
        refs["semantic_reports"] += 1
        refs["logical"] += method["requests"]
    require(seen == ok, "存在未纳入分析的成功调用")
    breakdown = {
        f"{stage}/{model}": dict(counts, estimated_rmb=estimate(model, counts))
        for (stage, model), counts in ledger.items()
    }
    return dict(
        refs,
        physical=sum(x["attempts"] for x in breakdown.values()),
        failed=sum(x.get("failed", 0) for x in breakdown.values()),
        estimated_rmb=round(sum(x["estimated_rmb"] for x in breakdown.values()), 6),
        breakdown=breakdown,
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=OUT / "summary.json")
    args = parser.parse_args()
    for line in (OUT / "baseline.sha256").read_text().splitlines():
        sig, path = line.split(maxsplit=1)
        require(hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == sig, "基线已改变")
    results = dict(
        standard=load_profile("kernel").info["sha256"],
        protocol_sha256=hashlib.sha256((HERE / "protocol.md").read_bytes()).hexdigest(),
        controls=measures(OUT / "controls"),
        stateful=measures(OUT / "stateful"),
        scenarios={},
    )
    for name in ["sc7", "mossos", *REFERENCE]:
        runs = {engine: scenario(OUT / "static" / engine, name, False) for engine in ENGINES}
        runs["revised_static"] = scenario(OUT / "revision/static/coherent", name, False)
        for channel in ["semantic", "qwen"] if name in REFERENCE else ["semantic"]:
            runs[channel] = scenario(OUT / channel, name)
            runs["revised_" + channel] = scenario(OUT / "revision" / channel, name)
        runs["mapped"] = scenario(OUT / "final/semantic", name)
        results["scenarios"][name] = runs
    results["audit"] = audit()
    write(args.out, results)
    print(results["audit"])


if __name__ == "__main__":
    main()
