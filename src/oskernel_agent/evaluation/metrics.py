"""Integrity checks and descriptive metrics. No runtime or accuracy claims."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import asdict


def _gap(row, check):
    evidence = check["evidence"]
    source = "\n".join(e["text"] for e in evidence)
    explicit = check.get("static_verdict", check["verdict"]) == "contradicted"
    if explicit and re.search(r'"[^"]*?\b\w+:\s*\d+\s*(?:kB|MB|bytes)?\b', source):
        kind = "fixed_output"
    elif explicit and re.search(
        r"ENOSYS|EOPNOTSUPP|ENOTSUP|Unsupported|NotImplemented|(?:todo|unimplemented)!", source
    ):
        kind = "unsupported"
    else:
        kind = "counterexample"
    direct = kind in {"fixed_output", "unsupported"}
    files = {x["ref"].rsplit(":", 1)[0] for x in evidence}
    cross = len(files) > 1 or len(check["route"]) > 1
    difficulty = "D1" if direct else ("D3" if cross else "D2")
    if witness := check.get("witness"):
        if witness["depth"] or len(files) > 1:
            difficulty = "D3"
        elif witness["guards"] or (
            kind == "unsupported"
            and not witness.get("direct_stub", ";" not in source.strip().rstrip("; }"))
        ):
            difficulty = "D2"
    return {
        "id": row["id"],
        "check": check["id"],
        "kind": kind,
        "requirement": check["requirement"],
        "severity": "P1" if direct or row["status"] == "missing" else "P2",
        "difficulty": difficulty,
        "references": list(dict.fromkeys(x["ref"] for x in evidence)),
    }


def inspect_report(report, sources):
    """Check all citations against frozen indexed lines and the actual origin map."""
    spans = {}
    agreements = Counter()
    gaps = []
    library_items = []

    def verify(e):
        path, span = e["ref"].rsplit(":", 1)
        low, high = map(int, span.split("-"))
        if path not in sources.origins or not 1 <= low <= high <= len(sources.index.files[path]):
            raise ValueError(f"证据位置无效 {e['ref']}")
        if e != asdict(sources.span(path, low, high)):
            raise ValueError(f"证据文本或来源不符 {e['ref']}")
        spans[e["ref"]] = e["origin"]

    for row in report["items"]:
        library = False
        for c in row["checks"]:
            if c["verdict"] != "unknown" and not c["evidence"]:
                raise ValueError(f"{row['id']} 结论缺少证据")
            for reading in c.get("readings", []):
                for e in reading["evidence"]:
                    verify(e)
            for proof in c["evidence"] + c["route"]:
                verify(proof)
                if c["verdict"] == "supported" and proof["origin"] == "third_party":
                    library = True
            if c.get("votes"):
                agreements["paired"] += 1
                agreements["same"] += int(len(set(c["votes"])) == 1)
            if (
                not row["base"]
                and row["status"] in {"missing", "partial"}
                and c["verdict"] == "contradicted"
            ):
                gaps.append(_gap(row, c))
        if library and row["status"] == "implemented":
            library_items.append(row["id"])
    for merit in report["merits"]:
        for e in merit["evidence"]:
            verify(e)
            if sources.contribution(e)[0] != "project":
                raise ValueError(f"{merit['id']} 的增量包含非项目证据")
    return {
        "unique_spans": len(spans),
        "span_origins": dict(Counter(spans.values())),
        "reviewed_items": sum(bool(i.get("reviewed")) for i in report["items"]),
        "changed_items": [
            i["id"] for i in report["items"] if i.get("static_status", i["status"]) != i["status"]
        ],
        "paired_checks": agreements["paired"],
        "agreeing_checks": agreements["same"],
        "implemented_with_library_evidence": library_items,
        "merit_kinds": dict(Counter(m["kind"] for m in report["merits"])),
        "gaps": gaps,
    }


def review_queue(prepared, items):
    """Preserve independently grounded warnings even when semantic readings abstain."""
    alerts = []
    for item, blocks, rules in prepared:
        row = items[item.id]

        def add(kind, message, proof):
            alerts.append(
                dict(id=item.id, kind=kind, reason=message, refs=list(item.refs), evidence=proof)
            )

        if item.base:
            continue
        if row["status"] == "unknown":
            negatives = [e for r in rules if r["verdict"] == "contradicted" for e in r["evidence"]]
            if negatives:
                add(
                    "static_conflict",
                    "规则发现明确反证，语义复核尚未确认。",
                    list({e["ref"]: e for e in negatives}.values()),
                )
            if any(c.get("abstention") == "invalid_reading" for c in row["checks"]):
                add("invalid_reading", "复核格式或行号错误，保留原始记录。", [])
        if item.id not in {"FS02", "FS03"} or not all(r["verdict"] == "supported" for r in rules):
            continue
        first, second = rules
        a, b = (r["witness"] for r in rules)
        if a["function"] != b["function"]:
            continue
        block = next(
            (
                x
                for x in blocks
                if x.name == a["function"]
                and x.path == first["evidence"][0]["ref"].rsplit(":", 1)[0]
            ),
            None,
        )
        if not block:
            continue
        assignment = re.search(r"\b(\w+)\s*=\s*$", block.code[: a["offset"][0]])
        if not assignment:
            continue
        handle = re.escape(assignment[1])
        use = block.code[slice(*b["offset"])]
        if re.search(r"\(\s*" + handle + r"\s*(?:[+*/%^|]|-(?!>))", use):
            add(
                "handle_transform",
                "文件查找结果经算术变换后传给后端，需核对操作对象是否一致。",
                first["evidence"] + second["evidence"],
            )
    return alerts
