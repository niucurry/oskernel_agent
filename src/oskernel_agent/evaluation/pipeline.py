"""Assess all standards, then admit only evidenced project increments as merits."""

from __future__ import annotations

import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .metrics import inspect_report, review_queue
from .provenance import manifest
from .authorization import project_delta
from .control import available
from .planner import V2_ENGINES, retrieve, use_v2_cartography, use_v2_dataflow
from .observations import observations
from .source import Block, Sources
from .decisions import _proof, _result, attribution
from .standard import Check, Item, Standard

STATUS = {
    "implemented": "已实现",
    "partial": "部分实现",
    "missing": "未实现",
    "unknown": "证据不足",
    "not_applicable": "不适用",
}
VERDICTS = {"supported": "支持", "contradicted": "明确反证", "unknown": "证据不足"}
ORIGINS = {"project": "项目路径", "third_party": "第三方库", "unknown": "来源待核"}
MERITS = {
    "credited": "亮点候选",
    "extension": "兼容扩展，不单独计亮点",
    "dependency": "库能力，不计亮点",
    "unverified": "贡献待核",
    "baseline": "基础项未确认",
    "unmet": "进阶条件未确认",
}


def aggregate(verdicts: list[str], *, v2: bool = False) -> str:
    states = set(verdicts)
    if states == {"supported"}:
        return "implemented"
    if states == {"contradicted"}:
        return "missing"
    if {"supported", "contradicted"} <= states:
        return "partial"
    if v2 and "contradicted" in states:
        return "partial"
    return "unknown"


def inspect(check: Check, blocks: list[Block], sources: Sources, item: Item) -> dict:
    hits = {}
    for block in blocks:
        text = block.body if item.literal else block.code
        for state, pattern in (("supported", check.positive), ("contradicted", check.negative)):
            if not pattern or state in hits:
                continue
            matches = list(pattern.finditer(text))
            if not matches:
                continue
            # Prefer the occurrence closest to the other required operations.
            # A large handler often contains several independent backend branches.
            peers = (
                [
                    m.start()
                    for other in item.checks
                    if other != check
                    for m in other.positive.finditer(text)
                ]
                if len(matches) > 1
                else []
            )
            match = min(matches, key=lambda m: min((abs(m.start() - p) for p in peers), default=0))
            hits[state] = (_proof(block, match, sources), block.chain)
    if len(hits) > 1:
        return _result(
            check,
            "unknown",
            "同时命中正反证据，需核对路径与配置",
            [v[0] for v in hits.values()],
            [x for _, chain in hits.values() for x in chain],
        )
    if not hits:
        return _result(
            check,
            "unknown",
            "未找到已接入的入口" if not blocks else "已定位入口，未取得充分证据",
            chain=blocks[0].chain if blocks else (),
        )
    state, (proof, chain) = next(iter(hits.items()))
    # Keep the actual library definition as context when the matched line invokes it.
    links = list(chain)
    for child in blocks:
        if len(child.chain) != len(chain) + 1 or child.chain[:-1] != chain:
            continue
        if not re.search(r"\b" + re.escape(child.name) + r"\s*\(", proof.text):
            continue
        if child.stub:
            return _result(
                check,
                "contradicted",
                "调用的后端明确返回不支持",
                [sources.span(child.path, child.line, child.line + child.body.count("\n"))],
                [*chain, proof],
            )
        if sources.origins[child.path][0] == "third_party":
            links.append(
                sources.span(child.path, child.line, child.line + min(18, child.body.count("\n")))
            )
    return _result(
        check,
        state,
        "实现路径命中标准条件" if state == "supported" else "实现路径命中反证条件",
        [proof],
        links,
    )


def _path_checks(item: Item, blocks: list[Block], sources: Sources) -> list[dict]:
    if item.area and item.id in ("CC01", "CC02", "CC03", "SY07", "PR06", "MM-A3", "FS-A6", "SC-A3"):
        # A caller and an unrelated descendant cannot establish a matched pair.
        # Keep the entire route available to semantic review, but require one
        # coherent body for the offline rule.
        for block in blocks:
            local = [inspect(c, [block], sources, item) for c in item.checks]
            if all(c["verdict"] == "supported" for c in local):
                return local
        blocks = blocks[:1]
    root = blocks[0]
    if root.stub:
        proof = sources.span(root.path, root.line, root.line + root.body.count("\n"))
        return [
            _result(c, "contradicted", "该入口明确返回不支持", [proof], root.chain)
            for c in item.checks
        ]
    return [inspect(c, blocks, sources, item) for c in item.checks]


def static_checks(item: Item, blocks: list[Block], sources: Sources) -> list[dict]:
    # Alternative entry points must not lend each other disconnected evidence.
    groups = {}
    for block in blocks:
        groups.setdefault(block.entry, []).append(block)
    if not groups:
        return [inspect(c, [], sources, item) for c in item.checks]
    rows = [_path_checks(item, group, sources) for group in groups.values()]
    if len(rows) == 1:
        return rows[0]
    for row in rows:
        if all(r["verdict"] == "supported" for r in row):
            return row
    if all(all(r["verdict"] == "contradicted" for r in row) for row in rows):
        return rows[0]
    return [_result(c, "unknown", "多个入口，无法确认单一路径满足全部条件") for c in item.checks]


def _retrieve(item, sources):
    """Expand inconclusive paths. Only one entry can support a semantic decision."""
    blocks = sources.trace(item)
    checks = static_checks(item, blocks, sources)
    expanded = bool(blocks and any(c["verdict"] == "unknown" for c in checks))
    if expanded:
        blocks = sources.trace(item, depth=4, limit=64)
        checks = static_checks(item, blocks, sources)
    groups = {}
    for block in blocks:
        groups.setdefault(block.entry, []).append(block)

    def score(group):
        local = _path_checks(item, group, sources)
        return (
            sum(c["verdict"] == "supported" for c in local),
            not all(c["verdict"] == "contradicted" for c in local),
            sum(hint in group[0].path.lower() for hint in item.hints),
        )

    selected = max(groups.values(), key=score) if groups else []
    # The static winner and semantic packet must refer to the same entry.
    if len(groups) > 1 and any(c["verdict"] != "unknown" for c in checks):
        checks = _path_checks(item, selected, sources)
    return (
        selected,
        checks,
        {
            "entries": len(groups),
            "expanded": expanded,
            "functions": len(blocks),
            "selected": len(selected),
        },
    )


def _overlap(a, b):
    spans = {}
    for x in a:
        path, limits = x["ref"].rsplit(":", 1)
        lo, hi = map(int, limits.split("-"))
        spans.setdefault(path, []).append((lo, hi))
    for x in b:
        path, limits = x["ref"].rsplit(":", 1)
        lo, hi = map(int, limits.split("-"))
        if any(start <= hi and end >= lo for start, end in spans.get(path, ())):
            return True
    return False


def evaluate(
    repo: Path,
    standard: Standard,
    *,
    ownership=None,
    exclude=(),
    reviewer=None,
    jobs=1,
    stage="final",
    observations_path=None,
    engine="auto",
    sources=None,
) -> dict:
    if engine == "auto":
        engine = "coherent" if standard.info.get("areas") and available() else "legacy"
    valid_engines = {
        "coherent",
        "joint-v1",
        "no-guards",
        "no-project",
        "legacy",
        "shallow",
        "raw-llm",
        *V2_ENGINES,
    }
    if engine not in valid_engines:
        raise ValueError("未知评判算法")
    is_v2 = engine in V2_ENGINES
    v2_df = use_v2_dataflow(engine)
    v2_cart = use_v2_cartography(engine)
    coherent = engine not in {"legacy", "raw-llm"}
    if coherent and not available():
        raise ValueError(
            "请先安装 requirements.txt 中的 tree-sitter、tree-sitter-c、tree-sitter-rust"
        )
    if sources is not None and (ownership is not None or sources.repo != repo.resolve()):
        raise ValueError("索引与仓库或来源设置不匹配")

    if set(exclude) - {it.id for it in standard.items}:
        raise ValueError("不适用清单含有未知标准编号")
    sources = sources or Sources(repo, ownership)
    if not 1 <= jobs <= 8:
        raise ValueError("并发数应在 1 至 8 之间")
    runtime = observations(standard.info, sources.snapshot["tree_sha256"], stage, observations_path)
    items, merits, open_merits, prepared = {}, [], [], []

    def dimension(row):
        return row.get("area", row["domain"])

    ordered = sorted(standard.items, key=lambda it: bool(it.base))
    for item in ordered:
        row = dict(item.describe(), checks=[], paths=0, status="not_applicable")
        items[item.id] = row
        if item.id in exclude or item.base in exclude:
            continue
        if item.area and item.id == "AR-A2":
            # The two ISA-specific entry points are alternative builds, never a shared call path.
            if not any(k in exclude for k in ("AR07", "AR08")):
                row.update(derived_from=["AR07", "AR08"], reviewed=False)
            continue
        blocks, checks, meta = (
            retrieve(item, sources, engine) if coherent else _retrieve(item, sources)
        )
        row.update(
            paths=meta["functions"],
            retrieval=meta,
            static_status=aggregate([c["verdict"] for c in checks], v2=v2_df),
            reviewed=False,
        )
        prepared.append((item, blocks, checks))

    def assess(args):
        item, blocks, checks = args
        if not reviewer or (not blocks and engine != "raw-llm"):
            return item, checks, None
        verdict, extra = reviewer.review(
            item, sources, blocks, checks, retrieval_meta=items[item.id].get("retrieval")
        )
        if (
            engine != "raw-llm"
            and items[item.id]["retrieval"]["entries"] > 1
            and all(c["verdict"] == "contradicted" for c in verdict)
            and items[item.id]["static_status"] != "missing"
        ):
            for check in verdict:
                check.update(verdict="unknown", reason="单一路径有反证，仍有其他入口未排除")
        items[item.id]["reviewed"] = True
        return item, verdict, extra

    if reviewer:
        reviewer.coherent = coherent
        reviewer.strict_all_lines = engine == "joint-v1"
        reviewer.v2 = is_v2
        reviewer.v2_dataflow = v2_df
        reviewer.selective_k3 = engine in {"v2", "v2-no-cartography", "v2-no-dataflow"}
        reviewer.single_read = engine == "v2-single-read"
        reviewer.raw_llm = engine == "raw-llm"
        reviewer.standards = {it.id: it.describe() for it in ordered}
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = [pool.submit(assess, args) for args in prepared]
        try:
            decisions = [f.result() for f in futures]
        except BaseException:
            for future in futures:
                future.cancel()
            raise
    for item, checks, extra in decisions:
        row = items[item.id]
        if extra:
            open_merits.append(extra)
        row.update(checks=checks, status=aggregate([c["verdict"] for c in checks], v2=v2_df))
        if item.base:
            if row["status"] != "implemented":
                row["merit"] = "unmet"
            elif item.role == "extension":
                row["merit"] = "extension"
            elif items[item.base]["status"] != "implemented":
                row["merit"] = "baseline"
            else:
                proofs = [e for c in checks for e in c["evidence"]]
                if is_v2 and row.get("reviewed"):
                    # Keep only purely project-contributed lines when evaluating substantive increment,
                    # provided each clause retains at least one project line and real state delta exists.
                    clause_proj = [
                        [e for e in c["evidence"] if sources.contribution(e)[0] == "project"]
                        for c in checks
                    ]
                    if all(clause_proj):
                        cand_proofs = [e for grp in clause_proj for e in grp]
                        if attribution(cand_proofs, sources) == "credited" and project_delta(cand_proofs, sources):
                            proofs = cand_proofs
                            row["merit"] = "credited"
                        else:
                            row["merit"] = attribution(proofs, sources)
                    else:
                        row["merit"] = attribution(proofs, sources)
                else:
                    row["merit"] = attribution(proofs, sources)
                if (
                    coherent
                    and not is_v2
                    and engine != "no-project"
                    and row["merit"] == "credited"
                    and not row["retrieval"].get("certificate", {}).get("project_only")
                ):
                    row["merit"] = "unverified"
                if row["merit"] == "credited":
                    merits.append(
                        {
                            "base": item.base,
                            "id": item.id,
                            "name": item.name,
                            "evidence": proofs,
                            "kind": "standard",
                        }
                    )
    for row in items.values():
        if "derived_from" not in row:
            continue
        for cid, identifier in zip(row["requirements"], row["derived_from"]):
            child = items[identifier]
            verdict = {"implemented": "supported", "missing": "contradicted"}.get(
                child["status"], "unknown"
            )
            row["checks"].append(
                dict(
                    id=cid,
                    requirement=row["requirements"][cid],
                    verdict=verdict,
                    reason=f"按独立架构入口 {identifier} 的结论合并",
                    evidence=[e for c in child["checks"] for e in c["evidence"]],
                    route=[e for c in child["checks"] for e in c["route"]],
                )
            )
            row["paths"] += child["paths"]
        row["status"] = aggregate([c["verdict"] for c in row["checks"]])
        row["merit"] = "extension" if row["status"] == "implemented" else "unmet"
    if v2_cart and reviewer and not exclude:
        from .cartography import scan_repo_merits

        for extra_prop in scan_repo_merits(sources, items, merits + open_merits, reviewer):
            open_merits.append(extra_prop)
    for proposal in open_merits:
        # A harness-specific choice of test programs is not a kernel mechanism.
        if re.search(
            r"(?:(?<![a-z])LTP(?![a-z])|测试用例|跑分|测试清单|测试配置)",
            proposal["name"] + " " + proposal["delta"],
            re.I,
        ):
            continue
        if items[proposal["base"]]["status"] != "implemented":
            continue
        if attribution(proposal["evidence"], sources) != "credited":
            continue
        # An extension that failed attribution cannot be reintroduced under
        # a new name by an open proposal citing the same mechanism.
        if any(
            row["base"] == proposal["base"]
            and row["status"] == "implemented"
            and _overlap([e for c in row["checks"] for e in c["evidence"]], proposal["evidence"])
            for row in items.values()
        ):
            continue
        if not any(
            m["name"] == proposal["name"] or _overlap(m["evidence"], proposal["evidence"])
            for m in merits
        ):
            merits.append(proposal)
    basic = Counter(r["status"] for r in items.values() if not r["base"])
    advanced = Counter(r["status"] for r in items.values() if r["base"])
    domains = {}
    groups = standard.info.get("areas") or dict.fromkeys(dimension(r) for r in items.values())
    for domain in groups:
        rows = [r for r in items.values() if dimension(r) == domain]
        counts = Counter(r["status"] for r in rows if not r["base"])
        applicable = sum(counts.values()) - counts["not_applicable"]
        live = Counter(t["status"] for t in runtime["items"] if t["area"] == domain)
        domains[domain] = {
            "basic": dict(counts),
            "advanced": dict(Counter(r["status"] for r in rows if r["base"])),
            "reviewed": sum(r.get("reviewed", False) for r in rows),
            "merits": sum(dimension(items[m["base"]]) == domain for m in merits),
            "coverage": counts["implemented"] / applicable if applicable else None,
            "observations": dict(live),
        }
    if standard.info.get("areas"):
        for row in items.values():
            for check in row["checks"]:
                check["refs"] = row["refs"]
        for merit in merits:
            reference = items.get(merit["id"], items[merit["base"]])
            merit["refs"] = list(dict.fromkeys([*reference["refs"], "R1", "R3", "T2", "T4"]))
    report = {
        "schema": 3 if standard.info.get("areas") else 2,
        "domains": domains,
        "repo": repo.resolve().name,
        "standard": standard.info,
        "source": sources.snapshot,
        "execution": "not_run",
        "method": reviewer.summary() if reviewer else {"mode": "static"},
        "basic": dict(basic),
        "advanced": dict(advanced),
        "items": list(items.values()),
        "merits": merits,
    }
    report["method"]["engine"] = "coherent" if engine == "joint-v1" else engine
    if engine == "raw-llm":
        report["method"]["algorithm"] = "raw-llm-1"
    elif is_v2:
        report["method"]["algorithm"] = "joint-witness-3"
    elif coherent:
        report["method"]["algorithm"] = (
            "joint-witness-1" if engine == "joint-v1" else "joint-witness-2"
        )
    if standard.info.get("observations"):
        report["observations"] = runtime
    report["validation"] = inspect_report(report, sources)
    for gap in report["validation"]["gaps"]:
        if items[gap["id"]].get("refs"):
            gap["refs"] = list(dict.fromkeys([*items[gap["id"]]["refs"], "R3"]))

    if coherent and engine != "joint-v1":
        report["method"]["review_queue"] = review_queue(prepared, items)
    report["provenance"] = manifest(report)
    return report
