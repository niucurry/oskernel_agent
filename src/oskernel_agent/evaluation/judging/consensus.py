"""Compute a separate, conservative panel reading. Never mutate discovery scores."""

from __future__ import annotations

from collections import Counter
import re

from ..control import combine
from ..metrics import _gap
from ..pipeline import aggregate
from ..planner import ALTERNATIVES, SAME_BODY
from ..provenance import fingerprint
from ..standard import load_profile
from .ballots import JUDGES

STATES = {"yes": "supported", "no": "contradicted", "?": "unknown"}
# A local wrapper or a test around a library call does not implement the mechanism.
EFFECT = re.compile(
    r"(?:->|\.)\w+\s*(?:[+\-*/|&^]?=(?!=)|\+\+|--)|"
    r"\b(?:insert|remove|push\w*|fetch_add|compare_exchange\w*|store|swap)\s*\(|"
    r"\b\w+\s*(?:\+=|-=|\|=|&=)|(?:\*\w+|\w+\[[^]]+\])\s*=(?!=)"
)


def coherent(lines):
    """All cited rooted instructions must fit one assignment of branch guards."""
    active = {()}
    for line in lines:
        if line["role"] != "body":
            continue
        active = {
            c
            for g in active
            for alt in line["guards"]
            if (c := combine(g, alt.items())) is not None
        }
        if not active or len(active) > 256:
            return False
    return True


def anchors(packet, numbers):
    return [packet["lines"][i - 1] for i in numbers]


def operation(line):
    # The offset of "} else {" belongs to the preceding branch. It carries no operation.
    return line["role"] != "link" and not re.fullmatch(r"}?\s*else\s*\{?", line["code"])


def shared(readings):
    return set.intersection(*(set(r["lines"]) for r in readings.values()))


def judge_check(packet, pair, dim, requirement, rule=None):
    readings = {}
    for name, v in pair.items():
        if v is None:
            readings[name] = None
        else:
            vote = v[dim]
            readings[name] = dict(**vote, refs=[x["ref"] for x in anchors(packet, vote["lines"])])
    votes = {v["verdict"] for v in readings.values() if v}
    lines = sorted({n for v in readings.values() if v for n in v["lines"]})
    evidence = [t for t in anchors(packet, lines) if operation(t)]
    vote = "?"
    selected = lines
    if None in readings.values():
        policy = "invalid"
    elif len(votes) != 1:
        policy = "disagree"
    elif votes == {"?"}:
        policy = "abstain"
    elif any(not any(operation(t) for t in anchors(packet, r["lines"])) for r in readings.values()):
        policy = "link_only"
    elif not coherent(evidence):
        policy = "incompatible"
        # A second example in another branch is context only when both readings
        # cite a complete common operation matching this standard's own rule.
        common = sorted(shared(readings))
        support = [t for t in anchors(packet, common) if operation(t)]
        if (
            votes == {"yes"}
            and rule
            and all(t["role"] == "body" for t in evidence)
            and coherent(support)
            and any(rule.search(t["code"]) for t in support)
        ):
            vote, policy, selected = "yes", "shared", common
    else:
        vote = next(iter(votes))
        policy = "lead" if any(t["role"] == "lead" for t in evidence) else "rooted"
    return dict(
        requirement=requirement,
        readings=readings,
        policy=policy,
        verdict=STATES[vote],
        lines=lines,
        anchors=[n for n in selected if operation(packet["lines"][n - 1])],
    )


def cache_paths(packet, checks):
    """A hit and a miss are alternatives. Require the same lookup and refill
    operations from *both* judges, the same cache, key, body and feasible miss path.
    """
    a, b = checks["a"], checks["b"]
    if a["policy"] != "rooted" or b["policy"] != "rooted":
        return None
    miss = anchors(packet, b["anchors"])
    for i in sorted(shared(a["readings"])):
        lookup = packet["lines"][i - 1]
        match = re.search(r"\b([\w.]+)\.get\(&?(\w+)\)", lookup["code"])
        if not match or lookup["role"] != "body" or not coherent([lookup, *miss]):
            continue
        cache, key = map(re.escape, match.groups())
        for j in sorted(shared(b["readings"])):
            fill = packet["lines"][j - 1]
            if fill["role"] != "body" or not re.search(
                rf"\b{cache}\.insert\({key}(?:\.clone\(\))?\s*,", fill["code"]
            ):
                continue
            path, loc = lookup["ref"].rsplit(":", 1)
            other, pos = fill["ref"].rsplit(":", 1)
            if (
                path == other
                and lookup["function"] == fill["function"]
                and int(loc.split("-")[0]) < int(pos.split("-")[0])
            ):
                return [i, j]
    return None


def same_body(packet, checks):
    # Context and callee details are allowed. Require the two judges to cite
    # operations in a common file + enclosing function for *both* subclaims.
    locations = []
    for check in checks:
        for r in check["readings"].values():
            locations.append(
                {
                    (x["ref"].rsplit(":", 1)[0], x["function"])
                    for x in anchors(packet, r["lines"])
                    if x["function"] and x["role"] != "link"
                }
            )
    return bool(set.intersection(*locations))


def assess(key, meta, packet, pair, standard):
    item = meta.get("standard_item", key)
    dims = ["a", "b"]
    checks = {
        d: judge_check(packet, pair, d, req, rule.positive)
        for d, req, rule in zip(dims, packet["requirements"], standard.checks, strict=True)
    }
    proposed = aggregate([c["verdict"] for c in checks.values()])
    evidence = anchors(packet, sorted({n for c in checks.values() for n in c["anchors"]}))
    cache = cache_paths(packet, checks) if item == "FS-A6" and proposed == "implemented" else None
    reason = "rooted"
    status = proposed
    if proposed == "unknown":
        reason = "unresolved"
    elif meta["conflict"] or (item not in ALTERNATIVES and not coherent(evidence) and not cache):
        reason = "incompatible"
        status = "unknown"
    elif any(c["policy"] == "lead" for c in checks.values()):
        reason = "lead"
        status = "unknown"
    elif item in SAME_BODY and not same_body(packet, checks.values()):
        reason = "different_functions"
        status = "unknown"
    elif cache:
        reason = "cache_paths"
    library = any(
        t["origin"] == "third_party" or t["contribution"] == "third_party" for t in evidence
    )
    if packet["merit"]:
        checks["m"] = judge_check(packet, pair, "m", packet["merit"]["delta"])
        m = checks["m"]
        if (
            reason == "cache_paths"
            and m["policy"] == "incompatible"
            and all(r["verdict"] == "yes" for r in m["readings"].values())
            and set(cache) <= shared(m["readings"])
            and all(t["role"] != "lead" for t in anchors(packet, m["lines"]))
        ):
            m.update(verdict="supported", policy="cache_paths", anchors=cache)
    return dict(
        status=status,
        proposal=proposed,
        policy=reason,
        checks=checks,
        library_evidence=library,
        merit=None,
    )


def credit(packet, row, rows):
    merit = packet["merit"]
    if not merit:
        return None
    m = row["checks"]["m"]
    candidate = dict(merit)
    if m["verdict"] != "supported":
        reason = "rejected" if m["verdict"] == "contradicted" else m["policy"]
    elif any(
        t["origin"] != "project" or t["contribution"] != "project"
        for t in anchors(packet, m["lines"])
    ):
        reason = "ownership"
    elif any(
        not any(
            x["role"] != "link" and EFFECT.search(re.sub(r'"(?:\\.|[^"\\])*"', '""', x["code"]))
            for x in anchors(packet, v["lines"])
        )
        for v in m["readings"].values()
    ):
        reason = "no_effect"
    elif m["policy"] == "lead" or row["policy"] == "lead":
        reason = "lead"
    elif row["status"] != "implemented":
        reason = "function"
    elif rows[merit["base"]]["status"] != "implemented":
        reason = "base"
    else:
        reason = "credited"
    return dict(candidate, policy=reason)


def gap(row, packet, dim, check):
    ev = anchors(packet, check["lines"])
    witness = dict(
        depth=int(len({x["function"] for x in ev}) > 1),
        guards=any(g for x in ev for g in x["guards"]),
    )
    return _gap(
        row,
        dict(
            id=dim,
            requirement=check["requirement"],
            verdict=check["verdict"],
            evidence=[dict(text=x["code"], ref=x["ref"]) for x in ev],
            route=[],
            witness=witness,
        ),
    )


def agreement(rows, dimensions):
    counts = Counter()
    for row in rows.values():
        for d, c in row["checks"].items():
            if d not in dimensions:
                continue
            a, b = c["readings"].values()
            counts[(a["verdict"] if a else "-") + "/" + (b["verdict"] if b else "-")] += 1
    valid = sum(v for k, v in counts.items() if "-" not in k)
    decided = sum(v for k, v in counts.items() if "?" not in k and "-" not in k)
    same = counts["yes/yes"] + counts["no/no"]
    return dict(
        total=sum(counts.values()),
        valid=valid,
        same=same + counts["?/?"],
        decisive=decided,
        same_decisive=same,
        conflicts=decided - same,
        matrix=dict(counts),
    )


def summarize(rows):
    return dict(
        counts={
            role: dict(Counter(r["status"] for r in rows.values() if r["role"] == role))
            for role in ("core", "extension", "mechanism")
        },
        policies=dict(Counter(r["policy"] for r in rows.values())),
        functionality=agreement(rows, ("a", "b")),
        increment=agreement(rows, ("m",)),
        supplemental={i: r["proposal"] for i, r in rows.items() if r["policy"] == "lead"},
        credited=[i for i, r in rows.items() if r["merit"] and r["merit"]["policy"] == "credited"],
        libraries=[
            i for i, r in rows.items() if r["library_evidence"] and r["status"] == "implemented"
        ],
        changed=[i for i, r in rows.items() if r["status"] != r["discovery"]],
    )


def merge(plan, results):
    if set(results) != set(JUDGES):
        raise ValueError("需要两位评审的独立记录")
    packets = {p["id"]: p for p in plan["packets"]}
    if any(set(v["votes"]) != packets.keys() for v in results.values()):
        raise ValueError("缺少评审记录或出现额外题目")
    std = load_profile("kernel")
    if std.info["sha256"] != plan["standard"]:
        raise ValueError("标准摘要不一致")
    items = {i.id: i for i in std.items}
    rows = {}
    for key, meta in plan["baseline"].items():
        item = meta.get("standard_item", key)
        if key in packets:
            pair = {name: results[name]["votes"][key] for name in JUDGES}
            row = assess(key, meta, packets[key], pair, items[item])
        else:
            row = dict(
                status="unknown",
                proposal="unknown",
                policy=plan["skipped"][key],
                checks={},
                library_evidence=False,
                merit=None,
            )
        rows[key] = dict(
            row,
            id=key,
            name=items[item].name,
            role=meta["role"],
            refs=meta["refs"],
            discovery=meta["status"],
            standard_item=item,
        )
    gaps = []
    for key, row in rows.items():
        if row["policy"] == "derived":
            if key != "AR-A2":
                raise ValueError("未知推导标准")
            children = ["AR07", "AR08"]
            row["derived_from"] = children
            row["status"] = row["proposal"] = aggregate(
                [
                    {"implemented": "supported", "missing": "contradicted"}.get(
                        rows.get(c, {}).get("status"), "unknown"
                    )
                    for c in children
                ]
            )
        elif key in packets:
            row["merit"] = credit(packets[key], row, rows)
            if row["role"] == "core" and row["status"] in ("missing", "partial"):
                gaps.extend(
                    gap(row, packets[key], dim, c)
                    for dim, c in row["checks"].items()
                    if dim != "m" and c["verdict"] == "contradicted"
                )
    calls = {
        name: [{k: v for k, v in r.items() if k != "fresh"} for r in results[name]["records"]]
        for name in JUDGES
    }
    result = dict(
        version="kernel-consensus-2",
        repo=plan["repo"],
        scope=plan["scope"],
        source=plan["source"],
        standard=plan["standard"],
        discovery=plan["discovery"],
        plan=plan["sha256"],
        models=JUDGES,
        calls=calls,
        summary=summarize(rows),
        rows=rows,
        gaps=gaps,
    )
    return dict(result, sha256=fingerprint(result))
