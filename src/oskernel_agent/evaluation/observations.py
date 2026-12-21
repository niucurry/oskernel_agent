"""External test records are kept separate from source findings and contest scores."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

TARGETS = {
    "rv-qemu": "QEMU RISC-V64",
    "la-qemu": "QEMU LoongArch64",
    "rv-board": "VisionFive 2",
    "la-board": "2K1000LA",
    "common": "工程记录",
}
OBS_STATUS = {
    "pending": "待验证",
    "reported_pass": "记录通过",
    "reported_fail": "记录未通过",
    "blocked": "前提未满足",
    "not_applicable": "本阶段不适用",
}


def _targets(scope, stage):
    if scope == "common":
        return ["common"]
    if scope == "each":
        return list(TARGETS)[: 2 if stage == "preliminary" else 4]
    if stage == "preliminary":
        return []
    prefix = scope.split("-")[0]
    return [prefix + "-qemu", prefix + "-board"]


def _digest(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[a-f0-9]{64}", value))


def _artifact(root, record):
    name = record.get("artifact")
    if not isinstance(name, str) or not name or Path(name).is_absolute():
        raise ValueError("实测记录需提供相对路径")
    file = (root / name).resolve()
    if not file.is_relative_to(root) or not file.is_file() or file.stat().st_size == 0:
        raise ValueError("实测附件无效或超出记录目录")
    with file.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != record.get("sha256"):
        raise ValueError("实测附件摘要不匹配")


def _records(path, info, tree, allowed):
    if not path:
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if (
        not isinstance(raw, dict)
        or raw.get("tree_sha256") != tree
        or raw.get("standard_sha256") != info["sha256"]
    ):
        raise ValueError("实测记录与源码索引或标准版本不符")
    rows = raw.get("results")
    if not isinstance(rows, list):
        raise ValueError("实测记录需要 results 数组")
    records = {}
    for row in rows:
        if not isinstance(row, dict) or not all(
            isinstance(row.get(k), str) and row[k].strip() for k in ("id", "target", "summary")
        ):
            raise ValueError("实测项需注明编号、平台与结果说明")
        pair = (row["id"], row["target"])
        if pair not in allowed or pair in records or row.get("result") not in ("pass", "fail"):
            raise ValueError(f"{pair} 不适用、重复或结果无效")
        _artifact(path.resolve().parent, row)
        keys = ["id", "target", "summary", "result", "artifact", "sha256"]
        if row["target"] != "common":
            keys += ["workload_sha256", "result_sha256"]
            if not all(_digest(row.get(k)) for k in keys[-2:]):
                raise ValueError("需记录实测输入与归一结果的 SHA-256")
        records[pair] = {k: row[k] for k in keys}
    return records


def observations(info, tree, stage="final", path: Path | None = None):
    if stage not in ("preliminary", "final"):
        raise ValueError("未知比赛阶段")
    tests = info.get("observations", [])
    if not tests and path:
        raise ValueError("仅完整 2026 标准可导入实测记录")
    targets = {r["id"]: _targets(r["scope"], stage) for r in tests}
    allowed = {(k, t) for k, ts in targets.items() for t in ts}
    records = _records(path, info, tree, allowed)
    states = {}
    details = []
    for spec in tests:
        key = spec["id"]
        entries = []
        for target in targets[key]:
            record = records.get((key, target))
            missing = [p for p in spec["requires"] if states.get((p, target)) != "reported_pass"]
            status = "pending"
            if record:
                status = "reported_pass" if record["result"] == "pass" else "reported_fail"
                if missing:
                    status = "blocked"
            states[key, target] = status
            entries.append(dict(target=target, status=status, record=record, missing=missing))
        checks = {e["status"] for e in entries}
        if not entries:
            overall = "not_applicable"
        elif "reported_fail" in checks:
            overall = "reported_fail"
        elif "blocked" in checks:
            overall = "blocked"
        elif "pending" in checks:
            overall = "pending"
        else:
            overall = "reported_pass"
        reason = ""
        if spec["scope"].endswith("-pair") and overall == "reported_pass":
            left, right = [e["record"] for e in entries]
            if left["workload_sha256"] != right["workload_sha256"]:
                overall, reason = "blocked", "虚实平台使用的输入不同，无法比较"
            elif left["result_sha256"] != right["result_sha256"]:
                overall, reason = "reported_fail", "虚实平台归一结果不同"
        details.append(
            dict(id=key, area=spec["area"], status=overall, reason=reason, targets=entries)
        )
    return {
        "stage": stage,
        "records": len(records),
        "counts": dict(Counter(d["status"] for d in details)),
        "items": details,
    }
