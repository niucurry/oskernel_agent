"""Bounded two-clause witness selection for the 2026 catalog."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from itertools import product

from .control import Guard, combine
from .dataflow import (
    V2_ALTERNATIVES,
    V2_CACHE_ITEMS,
    V2_SAME_BODY,
    cache_lines_coherent,
    check_handle_flow,
)
from .decisions import _proof, _result, attribution
from .source import Block, Source

SAME_BODY = {"CC01", "CC02", "CC03", "SY07", "PR06", "MM-A3", "FS-A6", "SC-A3"}
ALTERNATIVES = {"IP03", "SY-A1"}
LIMIT = 48
V2_ENGINES = {"v2", "v2-no-cartography", "v2-no-dataflow", "v2-single-read"}


def use_v2_cartography(engine: str) -> bool:
    return engine in {"v2", "v2-no-dataflow", "v2-single-read"}


def use_v2_dataflow(engine: str) -> bool:
    return engine in {"v2", "v2-no-cartography", "v2-single-read"}


@dataclass(frozen=True)
class Witness:
    block: Block
    proof: Source
    route: tuple[Source, ...]
    guard: Guard
    start: int
    end: int
    negative: str = ""

    @property
    def location(self):
        return self.block.path, self.block.line, self.start

    def result(self, check):
        row = _result(
            check,
            "contradicted" if self.negative else "supported",
            self.negative or "所选实现路径包含该操作",
            [self.proof],
            self.route,
        )
        row["witness"] = {
            "function": self.block.name,
            "depth": self.block.depth,
            "offset": [self.start, self.end],
            "guards": dict(self.guard),
        }
        return row


def binding_conflict(a, b):
    """Reject an explicitly unused local lookup result, not indirect or nested calls."""
    if a.block is not b.block:
        return False
    text = a.block.code
    assigned = re.search(r"\b(\w+)\s*=\s*$", text[: a.start])
    if not assigned or a.start > b.start:
        return False
    end = text.find(";", a.end)
    if end == -1 or end >= b.start:
        return False
    # A reference in an intermediate statement could transfer the handle.
    stop = text.find(";", b.end)
    tail = text[end + 1 : stop if stop != -1 else None]
    return not re.search(r"\b" + re.escape(assigned[1]) + r"\b", tail)


def cost(a, b):
    same = a.block is b.block
    return (
        int(not same),
        a.block.depth + b.block.depth,
        abs(a.start - b.start) if same else 0,
        a.location,
        b.location,
        a.guard,
        b.guard,
    )


def compatible(item, a, b, *, v2=False):
    if a.block.entry != b.block.entry:
        return False
    if v2:
        if item.id in V2_SAME_BODY and a.block is not b.block:
            return False
        if item.id in V2_CACHE_ITEMS:
            return a.block is b.block and cache_lines_coherent([asdict(a.proof)], [asdict(b.proof)])
        if item.id not in V2_ALTERNATIVES and combine(a.guard, b.guard) is None:
            return False
        if a.block is b.block and check_handle_flow(
            a.block.code, a.start, a.end, b.start, b.end, item_id=item.id
        ) is not None:
            return False
        return True
    if item.id in SAME_BODY and a.block is not b.block:
        return False
    if item.id not in ALTERNATIVES and combine(a.guard, b.guard) is None:
        return False
    if item.id in {"FS02", "FS03"} and binding_conflict(a, b):
        return False
    return True


def solve(item, pools, *, project=None, v2=False):
    """Exact lexicographic minimum over the retained cross product, or abstain."""

    def choices(pool):
        for w in pool:
            if project is None or project.contribution(asdict(w.proof))[0] == "project":
                yield w

    def allowed(pair):
        if not compatible(item, *pair, v2=v2):
            return False
        if project is None:
            return True
        return attribution([asdict(w.proof) for w in pair], project) == "credited"

    return min(
        (p for p in product(*(choices(pool) for pool in pools)) if allowed(p)),
        key=lambda p: cost(*p),
        default=None,
    )


def rejection(block):
    return block.stub or block.flow.unconditional_stub()


def stub_target(block, blocks):
    """Propagate a definite unsupported result through pure forwarding calls only."""
    current = block
    while True:
        if rejection(current):
            return current
        forwarded = re.fullmatch(
            r"\s*(?:return\s+)?(?:\w+::)*(\w+)\s*\([^;{}]*\)\s*;?\s*", current.code
        )
        if not forwarded:
            return None
        children = [
            b
            for b in blocks
            if b.name == forwarded[1]
            and b.chain[:-1] == current.chain
            and b.depth == current.depth + 1
            and combine(b.guards, current.guards) is not None
        ]
        if len(children) != 1:
            return None
        current = children[0]


def candidates(item, check, blocks, sources, guarded, stats):
    pos, neg = [], []
    for block in blocks:
        text = block.body if item.literal else block.code
        for pattern, negative in ((check.positive, ""), (check.negative, "实现路径命中反证条件")):
            if not pattern:
                continue
            for m in pattern.finditer(text):
                guard = combine(block.guards, block.flow.span(*m.span())) if guarded else ()
                if guard is None:
                    stats["infeasible"] += 1
                    continue
                proof = _proof(block, m, sources)
                route = block.chain
                why = negative
                for child in blocks:
                    if child.depth != block.depth + 1 or child.chain[:-1] != block.chain:
                        continue
                    if (
                        not re.search(r"\b" + re.escape(child.name) + r"\s*\(", m[0])
                        or combine(guard, child.guards) is None
                    ):
                        continue
                    if not negative and (stub := stub_target(child, blocks)):
                        neg.append(negative_witness(stub, sources))
                        why = "stub"
                        break
                    if sources.origins[child.path][0] == "third_party":
                        route = (
                            *route,
                            sources.span(
                                child.path, child.line, child.line + min(18, child.body.count("\n"))
                            ),
                        )
                if why != "stub":
                    (neg if why else pos).append(
                        Witness(block, proof, route, guard, *m.span(), why)
                    )
    stats["truncated"] += max(0, len(pos) - LIMIT)
    return pos[:LIMIT], neg


def negative_witness(block, sources):
    return Witness(
        block,
        sources.span(block.path, block.line, block.line + block.body.count("\n")),
        block.chain,
        block.guards,
        0,
        len(block.body),
        "入口或直达后端明确返回不支持",
    )


def plan_group(item, blocks, sources, engine):
    root = blocks[0]
    v2_df = use_v2_dataflow(engine)
    if v2_df:
        policy = (
            "alternatives"
            if item.id in V2_ALTERNATIVES
            else "cache_paths"
            if item.id in V2_CACHE_ITEMS
            else "same_body"
            if item.id in V2_SAME_BODY
            else "compatible"
        )
    else:
        policy = (
            "alternatives"
            if item.id in ALTERNATIVES
            else "same_body"
            if item.id in SAME_BODY
            else "compatible"
        )
    stats = dict(
        entry=list(root.entry),
        infeasible=0,
        truncated=0,
        parse_errors=sum(b.flow.errors for b in blocks),
        policy=policy,
    )
    if stub := stub_target(root, blocks):
        if v2_df:
            pos_a, _ = candidates(item, item.checks[0], [root], sources, True, stats)
            if pos_a:
                stats["decision"] = "partial_stub"
                neg_row = negative_witness(stub, sources).result(item.checks[1])
                neg_row["witness"]["direct_stub"] = False
                return [pos_a[0].result(item.checks[0]), neg_row], stats
        stats["decision"] = "unsupported"
        rows = [negative_witness(stub, sources).result(c) for c in item.checks]
        if engine != "joint-v1":
            for row in rows:
                row["witness"]["direct_stub"] = stub.stub
        return rows, stats
    pairs = [
        candidates(item, ck, blocks, sources, engine != "no-guards", stats) for ck in item.checks
    ]
    pools = [p for p, n in pairs]
    stats["candidates"] = [[len(p), len(n)] for p, n in pairs]
    best = solve(item, pools, v2=v2_df) if not any(n for _, n in pairs) else None
    if best:
        stats.update(decision="complete", cost=list(cost(*best)[:3]))
        if item.base and item.role != "extension" and engine != "no-project":
            local = solve(item, pools, project=sources, v2=v2_df)
            stats["project_only"] = bool(local)
            if local:
                stats["unrestricted"] = [w.proof.ref for w in best]
                best = local
        return [w.result(c) for w, c in zip(best, item.checks)], stats
    conflict = all(pools) and not any(n for _, n in pairs)
    if v2_df and stats["truncated"] == 0 and stats["parse_errors"] == 0 and not any(n for _, n in pairs):
        if not conflict and stats["infeasible"] > 0:
            dummy = {"infeasible": 0, "truncated": 0}
            unguarded = [candidates(item, ck, blocks, sources, False, dummy)[0] for ck in item.checks]
            if all(unguarded):
                stats["decision"] = "dead_code"
                return [
                    Witness(
                        u[0].block,
                        u[0].proof,
                        u[0].route,
                        (("dead", "1"),),
                        u[0].start,
                        u[0].end,
                        "实现位于恒假或提前返回后的不可达死代码分支",
                    ).result(ck)
                    for ck, u in zip(item.checks, unguarded)
                ], stats
        if conflict:
            branch_ok = [
                (wa, wb)
                for wa in pools[0]
                for wb in pools[1]
                if wa.block.entry == wb.block.entry
                and (item.id in V2_ALTERNATIVES or combine(wa.guard, wb.guard) is not None)
                and (item.id not in V2_SAME_BODY or wa.block is wb.block)
            ]
            if branch_ok and item.id not in V2_CACHE_ITEMS:
                wa, wb = branch_ok[0]
                reason = (
                    check_handle_flow(
                        wa.block.code, wa.start, wa.end, wb.start, wb.end, item_id=item.id
                    )
                    if wa.block is wb.block
                    else None
                ) or "unused_handle"
                stats["decision"] = reason
                msg = (
                    "查找到的句柄被施加偏移变换后传入后续操作"
                    if reason == "corrupted_handle"
                    else "查找到的对象句柄未传入后续操作"
                )
                neg_b = Witness(
                    wb.block,
                    wb.proof,
                    wb.route,
                    wb.guard or (("dataflow", "1"),),
                    wb.start,
                    wb.end,
                    msg,
                ).result(item.checks[1])
                return [wa.result(item.checks[0]), neg_b], stats
            wa, wb = pools[0][0], pools[1][0]
            stats["decision"] = "incompatible"
            neg_b = Witness(
                wb.block,
                wb.proof,
                wb.route,
                wb.guard or (("branch", "1"),),
                wb.start,
                wb.end,
                "两项必需操作位于互斥控制流分支，无共同执行路径",
            ).result(item.checks[1])
            return [wa.result(item.checks[0]), neg_b], stats
    stats["decision"] = "incompatible" if conflict else "incomplete"
    rows = []
    for c, (pos, neg) in zip(item.checks, pairs):
        if conflict or (pos and neg):
            witnesses = pos[:1] + neg[:1]
            rows.append(
                _result(
                    c,
                    "unknown",
                    "证据间存在路径或绑定冲突" if conflict else "同一入口有正反证据",
                    [w.proof for w in witnesses],
                    [r for w in witnesses for r in w.route],
                )
            )
        elif pos or neg:
            rows.append((pos or neg)[0].result(c))
        else:
            rows.append(_result(c, "unknown", "已定位入口，未取得充分证据", chain=root.chain))
    return rows, stats


def retrieve(item, sources, engine):
    if len(item.checks) != 2:
        raise ValueError("联合路径求解仅支持双子项标准")
    v2_cart = use_v2_cartography(engine)
    v2_df = use_v2_dataflow(engine)
    for depth, limit in [(2, 32), (4, 64)]:
        blocks = sources.trace(
            item,
            depth=depth,
            limit=limit,
            guarded=engine != "no-guards",
            imports=engine != "joint-v1",
            v2=v2_cart,
        )
        groups = {}
        for block in blocks:
            groups.setdefault(block.entry, []).append(block)
        plans = [(group, *plan_group(item, group, sources, engine)) for group in groups.values()]
        meta = dict(
            entries=len(groups),
            expanded=depth > 2,
            functions=len(blocks),
            selected=0,
            budget_reached=len(blocks) >= limit,
        )
        if not plans:
            return [], [_result(c, "unknown", "未找到已接入的入口") for c in item.checks], meta

        def score(plan):
            group, checks, stats = plan
            return (
                sum(c["verdict"] == "supported" for c in checks),
                stats.get("project_only", False),
                sum(c["verdict"] != "contradicted" for c in checks)
                if not v2_df
                else int(any(c["verdict"] == "supported" for c in checks)),
                sum(hint in group[0].path.lower() for hint in item.hints),
            )

        group, checks, stats = max(plans, key=score)
        if len(groups) > 1 and not all(c["verdict"] == "supported" for c in checks):
            has_unique_partial = (
                v2_df
                and {c["verdict"] for c in checks} == {"supported", "contradicted"}
                and sum(
                    1
                    for _, rows, _ in plans
                    if any(c["verdict"] == "supported" for c in rows)
                )
                == 1
            )
            if not has_unique_partial and not all(
                c["verdict"] == "contradicted" for _, rows, _ in plans for c in rows
            ):
                checks = [_result(c, "unknown", "不同入口的证据不能合并") for c in item.checks]
        if engine == "shallow" or not any(c["verdict"] == "unknown" for c in checks):
            break
    meta.update(selected=len(group), certificate=stats)
    return group, checks, meta
