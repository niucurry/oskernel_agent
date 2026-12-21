"""Authorize model references against rooted functions, independently of the prompt."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import asdict

from .control import combine
from .dataflow import (
    V2_ALTERNATIVES,
    V2_CACHE_ITEMS,
    V2_SAME_BODY,
    cache_lines_coherent,
    check_handle_flow,
    is_error_only_line,
    is_non_action_line,
    is_separator_line,
    semantic_counter_grounded,
)
from .planner import ALTERNATIVES, SAME_BODY

_CONTROL_HEADER_LINE = re.compile(
    r"^\s*(?:if|else\s+if|while|for|switch|match)\b[^{;]*\{\s*$|^\s*case\s+[^:]+:\s*\{?\s*$|^\s*default\s*:\s*\{?\s*$"
)


class Authority:
    def __init__(self, blocks):
        self.blocks = blocks
        self.lines = defaultdict(list)
        self.context = set()
        for i, b in enumerate(blocks):
            for r in b.chain:
                path, span = r.ref.rsplit(":", 1)
                lo, hi = map(int, span.split("-"))
                self.context.update((path, k) for k in range(lo, hi + 1))
            offset = 0
            for n, line in enumerate(b.body.split("\n"), b.line):
                if line.strip(" \t{};,"):
                    k = line.find(line.lstrip())
                    self.lines[b.path, n].append((i, offset + k))
                offset += len(line) + 1

    def function_ranges(self, packet):
        """Bind reduced bodies to definitions without admitting headers as witnesses."""
        ranges = {}
        for key, source in packet.items():
            path, span = source.ref.rsplit(":", 1)
            line = int(span.split("-")[0])
            for i, _ in self.lines.get((path, line), ()):
                b = self.blocks[i]
                ranges.setdefault((b.name, path, b.line), []).append(key)
        return [[name, ids[0], ids[-1]] for (name, _, _), ids in ranges.items()]

    def visible(self, path, line):
        return (path, line) in self.lines or (path, line) in self.context

    def paths(self, proofs, *, same=False, alternatives=False):
        """Keep a feasible assignment for every cited body line, not just one citation."""
        active = {(None, ()): ()}
        for proof in proofs:
            path, span = proof["ref"].rsplit(":", 1)
            lo, hi = map(int, span.split("-"))
            for n in range(lo, hi + 1):
                if (path, n) not in self.lines:
                    if (path, n) in self.context:
                        continue
                    return None
                updated = {}
                for i, k in self.lines[path, n]:
                    b = self.blocks[i]
                    guards = combine(b.guards, b.flow.at(k))
                    if guards is None:
                        continue
                    for (prev, old), route in active.items():
                        if same and prev is not None and prev != i:
                            continue
                        joined = combine(old, guards) if not alternatives else ()
                        if joined is not None:
                            updated.setdefault(
                                (i, joined), tuple(dict.fromkeys((*route, *b.chain)))
                            )
                if not updated or len(updated) > 256:
                    return None
                active = updated
        return next((route for (i, _), route in active.items() if i is not None), None)

    def anchors(self, rule, row):
        """Reduce contextual citations only if both readings cite the selected operation."""
        reads = [r["evidence"] for r in row["readings"]]
        if row["verdict"] == rule["verdict"] == "supported" and rule.get("witness"):
            ref = rule["evidence"][0]["ref"]
            path, span = ref.rsplit(":", 1)
            lo, hi = map(int, span.split("-"))
            keys = {f"{path}:{n}-{n}" for n in range(lo, hi + 1)}
            anchored = [[p for p in group if p["ref"] in keys] for group in reads]
            if all(anchored):
                row["citation_policy"] = "joint_anchor"
                return anchored
        return reads

    def validate(self, item, checks, rows, *, strict=False):
        core = []
        for row, rule in zip(rows, checks):
            if row["verdict"] == "unknown":
                continue
            reads = [r["evidence"] for r in row["readings"]] if strict else self.anchors(rule, row)
            evidence = [p for reading in reads for p in reading]
            core.extend(evidence)
            route = self.paths(evidence)
            if route is None or any(self.paths(group) is None for group in reads):
                self.abstain(row, "引用没有共同的可达函数路径")
            elif row["verdict"] == "contradicted" and rule["verdict"] != "contradicted":
                self.abstain(row, "反证仅由模型提出，需复核")
            elif rule["verdict"] == "unknown" and rule["reason"] in {
                "证据间存在路径或绑定冲突",
                "同一入口有正反证据",
            }:
                self.abstain(row, "已有结构冲突，无法自动消解")
            else:
                if row.get("citation_policy") == "joint_anchor":
                    row["evidence"] = list(rule["evidence"])
                row["route"] = [asdict(s) for s in route]
                if row["verdict"] == rule["verdict"]:
                    if "witness" in rule:
                        row["witness"] = rule["witness"]
                    row["route"].extend(e for e in rule["route"] if e not in row["route"])
        if all(r["verdict"] == "supported" for r in rows):
            joined = self.paths(
                core,
                same=item.id in SAME_BODY,
                alternatives=item.id in ALTERNATIVES,
            )
            if joined is None:
                for row in rows:
                    self.abstain(row, "两项引用不符合该条标准的路径约束")

    @staticmethod
    def abstain(row, why):
        row.update(verdict="unknown", reason=why + "。" + row["reason"], abstention=why)

    def _body_locs(self, proof):
        path, span = proof["ref"].rsplit(":", 1)
        lo, hi = map(int, span.split("-"))
        return [(path, n) for n in range(lo, hi + 1)]

    def _is_rooted_body(self, proof):
        locs = self._body_locs(proof)
        return any(loc in self.lines for loc in locs) and all(
            self.visible(*loc) for loc in locs
        )

    def pair_dataflow_ok(self, proof_a, proof_b, item_id):
        locs_a = [loc for loc in self._body_locs(proof_a) if loc in self.lines]
        locs_b = [loc for loc in self._body_locs(proof_b) if loc in self.lines]
        if not locs_a or not locs_b:
            return False
        checked_same = False
        for i_a, off_a in self.lines[locs_a[0]]:
            for i_b, off_b in self.lines[locs_b[0]]:
                if i_a == i_b:
                    checked_same = True
                    b = self.blocks[i_a]
                    if off_a <= off_b:
                        line_len_a = len(proof_a.get("text", "").strip()) or 1
                        line_len_b = len(proof_b.get("text", "").strip()) or 1
                        if (
                            check_handle_flow(
                                b.code,
                                off_a,
                                off_a + line_len_a,
                                off_b,
                                off_b + line_len_b,
                                item_id=item_id,
                            )
                            is None
                        ):
                            return True
                    else:
                        return True
        return not checked_same

    def validate_v2(self, item, checks, rows, *, retrieval_meta=None):
        """Existential non-error witness pairing + Def-Use handle integrity + grounded counter-evidence."""
        meta = retrieval_meta or {}
        cert = meta.get("certificate") or {}
        single_exhaustive = (
            meta.get("entries") == 1
            and cert.get("truncated", 0) == 0
            and cert.get("parse_errors", 0) == 0
        )
        proven_defect = single_exhaustive and cert.get("decision") in {
            "unsupported",
            "partial_stub",
            "dead_code",
            "unused_handle",
            "corrupted_handle",
            "incompatible",
        }

        witness_sets = []
        for row, rule in zip(rows, checks):
            v = row["verdict"]
            if v == "unknown":
                if proven_defect and rule["verdict"] == "contradicted":
                    row.update(
                        verdict="contradicted",
                        reason=rule["reason"] + "。" + row["reason"],
                        evidence=list(rule["evidence"]),
                        route=list(rule["route"]),
                    )
                    if "witness" in rule:
                        row["witness"] = rule["witness"]
                witness_sets.append([])
                continue

            agreeing = [
                p
                for r in row.get("readings", ())
                if r["verdict"] == v
                for p in r["evidence"]
            ] or list(row["evidence"])

            if v == "contradicted":
                rooted = [p for p in agreeing if self._is_rooted_body(p)]
                if not rooted:
                    if proven_defect and rule["verdict"] == "contradicted":
                        row["evidence"] = list(rule["evidence"])
                        row["route"] = list(rule["route"])
                    else:
                        self.abstain(row, "反证未引用有效的函数体代码行")
                elif not semantic_counter_grounded(rooted, rule["verdict"]):
                    self.abstain(row, "模型反证缺乏明确代码反例支撑")
                else:
                    row["evidence"] = list({p["ref"]: p for p in rooted}.values())
                    if rule["verdict"] == "contradicted" and "witness" in rule:
                        row["witness"] = rule["witness"]
                witness_sets.append([])
                continue

            # v == "supported"
            candidates = [
                p
                for p in agreeing
                if not is_non_action_line(p.get("text", ""), item.id)
                and self._is_rooted_body(p)
                and self.paths([p]) is not None
            ]
            if not candidates:
                if proven_defect and rule["verdict"] == "contradicted":
                    row.update(
                        verdict="contradicted",
                        reason=rule["reason"],
                        evidence=list(rule["evidence"]),
                        route=list(rule["route"]),
                    )
                    if "witness" in rule:
                        row["witness"] = rule["witness"]
                else:
                    self.abstain(row, "引用未包含可达的有效操作行")
                witness_sets.append([])
                continue

            if proven_defect and cert.get("decision") in {"corrupted_handle", "unused_handle"} and rule["verdict"] == "contradicted":
                # Dataflow proof refutes positive claim on clause b
                row.update(
                    verdict="contradicted",
                    reason=rule["reason"],
                    evidence=list(rule["evidence"]),
                    route=list(rule["route"]),
                )
                if "witness" in rule:
                    row["witness"] = rule["witness"]
                witness_sets.append([])
                continue

            route = self.paths([candidates[0]])
            row["route"] = [asdict(s) for s in route] if route else row["route"]
            if rule["verdict"] == "supported" and "witness" in rule:
                row["witness"] = rule["witness"]
            witness_sets.append(candidates)

        if all(r["verdict"] == "supported" for r in rows) and len(witness_sets) == 2:
            wa_list, wb_list = witness_sets
            if item.id in V2_CACHE_ITEMS:
                if not cache_lines_coherent(wa_list, wb_list):
                    for r in rows:
                        self.abstain(r, "缓存查询与未命中回填未能在同一模块闭环")
                return
            if item.id in V2_ALTERNATIVES:
                return
            same_req = item.id in V2_SAME_BODY
            matched_route = None
            for la in wa_list:
                for lb in wb_list:
                    r = self.paths([la, lb], same=same_req)
                    if r is not None and self.pair_dataflow_ok(la, lb, item.id):
                        matched_route = r
                        break
                if matched_route is not None:
                    break
            # Root-level branch & dataflow soundness: if both readings also cite root-function
            # statements, those root-level statements themselves must have a feasible joint path.
            if matched_route is not None:
                root_a = [
                    p
                    for p in wa_list
                    if any(self.blocks[i].depth == 0 for loc in self._body_locs(p) for i, _ in self.lines.get(loc, ()))
                    and not _CONTROL_HEADER_LINE.match(p.get("text", "").strip())
                ]
                root_b = [
                    p
                    for p in wb_list
                    if any(self.blocks[i].depth == 0 for loc in self._body_locs(p) for i, _ in self.lines.get(loc, ()))
                    and not _CONTROL_HEADER_LINE.match(p.get("text", "").strip())
                ]
                if root_a and root_b:
                    root_ok = any(
                        self.paths([ra, rb], same=True) is not None
                        and self.pair_dataflow_ok(ra, rb, item.id)
                        for ra in root_a
                        for rb in root_b
                    )
                    if not root_ok:
                        matched_route = None
            if matched_route is None:
                if proven_defect:
                    for row, rule in zip(rows, checks):
                        if rule["verdict"] == "contradicted":
                            row.update(
                                verdict="contradicted",
                                reason=rule["reason"],
                                evidence=list(rule["evidence"]),
                                route=list(rule["route"]),
                            )
                            if "witness" in rule:
                                row["witness"] = rule["witness"]
                else:
                    for r in rows:
                        self.abstain(r, "两项引用不存在满足路径与数据流约束的共同执行路径")
            else:
                route_dicts = [asdict(s) for s in matched_route]
                for r in rows:
                    r["route"] = list(
                        {x["ref"]: x for x in (*route_dicts, *r["route"])}.values()
                    )


def project_delta(evidence, sources):
    """Require more than control around a call. Line-level project effects only."""
    text = "\n".join(sources.contribution(p)[1] for p in evidence)
    return bool(
        re.search(
            r"(?:->|\.)\w+\s*(?:[+\-*/|&^]?=(?!=)|\+\+|--)|"
            r"\b(?:insert|remove|push\w*|fetch_add|compare_exchange\w*|store|swap)\s*\(|"
            r"\b\w+\s*(?:\+=|-=|\|=|&=)|\w+\[[^]]+\]\s*=(?!=)",
            text,
        )
    )
