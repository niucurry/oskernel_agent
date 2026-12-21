"""Versioned research standards. The evaluator supplies rules, never the submission."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, replace
from pathlib import Path

DEFAULT = Path(__file__).with_name("standards") / "filesystem.json"
DOMAINS = {
    "filesystem": "文件系统",
    "memory": "内存管理",
    "process": "进程与线程",
    "scheduler": "调度",
    "ipc": "进程间通信",
    "syscall": "系统调用与时间",
    "device": "设备",
    "architecture": "体系结构",
}


SUBSYSTEMS = {**DOMAINS, "synchronization": "同步与资源回收"}
CATALOG = DEFAULT.parent / "2026"


@dataclass(frozen=True)
class Check:
    id: str
    requirement: str
    positive: re.Pattern
    negative: re.Pattern | None = None


@dataclass(frozen=True)
class Item:
    id: str
    name: str
    entries: tuple[str, ...]
    literal: str
    checks: tuple[Check, ...]
    base: str = ""
    domain: str = "filesystem"
    hints: tuple[str, ...] = ()
    anchor: str = "dispatch"
    area: str = ""
    refs: tuple[str, ...] = ()
    criterion: str = ""
    role: str = ""

    def describe(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "base": self.base,
            "domain": self.domain,
            "requirements": {c.id: c.requirement for c in self.checks},
            **(
                {
                    "area": self.area,
                    "refs": list(self.refs),
                    "criterion": self.criterion,
                    "role": self.role,
                }
                if self.area
                else {}
            ),
        }


@dataclass(frozen=True)
class Standard:
    info: dict
    items: tuple[Item, ...]


def _text(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("标准字段必须为非空字符串")
    return value.strip()


def load_standard(path: Path | None = None) -> Standard:
    if path is None:
        return load_profile("kernel")
    if (
        path.resolve().parent == DEFAULT.parent.resolve()
        and path.stem in DOMAINS
        and path.suffix == ".json"
    ):
        return load_profile(path.stem)
    return _parse(path, path.read_bytes())


def _parse(path, raw, *, external_bases=()):

    obj = json.loads(raw)
    if not isinstance(obj, dict) or not isinstance(obj.get("items"), list) or not obj["items"]:
        raise ValueError("标准必须包含非空 items 数组")
    info = {k: _text(obj.get(k)) for k in ("id", "title", "scope")}
    domain = _text(obj.get("domain", "filesystem" if path == DEFAULT else "custom"))
    info["sha256"] = hashlib.sha256(raw).hexdigest()
    items = {}
    for spec in obj["items"]:
        if not isinstance(spec, dict):
            raise ValueError("标准项必须为对象")
        key = _text(spec.get("id"))
        entries = spec.get("entries", [])
        literal = _text(spec["literal"]) if "literal" in spec else ""
        if key in items or not isinstance(entries, list) or bool(entries) == bool(literal):
            raise ValueError(f"{key} 编号重复或未指定唯一入口类型 entries / literal")
        checks = {}
        if not isinstance(spec.get("checks"), list) or not spec["checks"]:
            raise ValueError(f"{key} 缺少子要求")
        for rule in spec["checks"]:
            if not isinstance(rule, list) or len(rule) not in (3, 4):
                raise ValueError(f"{key} 子要求应含编号、要求、支持模式和可选的反证模式")
            cid, title, *patterns = map(_text, rule)
            regexes = [re.compile(p) for p in patterns]
            if cid in checks or any(rx.search("") for rx in regexes):
                raise ValueError(f"{key}/{cid} 子要求重复或模式可匹配空串")
            checks[cid] = Check(cid, title, *regexes)
        hints = spec.get("hints", [])
        anchor = spec.get("anchor", "dispatch")
        if not isinstance(hints, list) or anchor not in ("dispatch", "kernel"):
            raise ValueError(f"{key} 无效的 hints 或 anchor")
        items[key] = Item(
            key,
            _text(spec.get("name")),
            tuple(map(_text, entries)),
            literal,
            tuple(checks.values()),
            _text(spec["base"]) if "base" in spec else "",
            _text(spec.get("domain", domain)),
            tuple(map(_text, hints)),
            anchor,
        )
    for item in items.values():
        if (
            item.base
            and item.base not in external_bases
            and (item.base not in items or items[item.base].base)
        ):
            raise ValueError(f"{item.id} 必须关联一个已定义的基础项")
    return Standard(info, tuple(items.values()))


def _legacy(name: str) -> Standard:
    if name in DOMAINS:
        path = DEFAULT.with_name(name + ".json")
        return _parse(path, path.read_bytes())
    if name != "kernel":
        raise ValueError(f"未知评价范围 {name}")
    parts = [_legacy(domain) for domain in DOMAINS]
    items = tuple(item for part in parts for item in part.items)
    if len({it.id for it in items}) != len(items):
        raise ValueError("跨子系统标准项编号重复")
    manifest = [part.info for part in parts]
    digest = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
    return Standard(
        {
            "id": "macro-kernel-1.0",
            "title": "竞赛宏内核综合评价",
            "scope": "按八个子系统逐项核对已接入的实现及额外能力，限定于本次索引的 C/Rust 源码。",
            "sha256": digest,
            "components": manifest,
        },
        items,
    )


def _validate_catalog(data, items):
    """Reject dangling, generic or unauditable citations in the bundled 2026 profile."""
    sources, areas = data["sources"], data["areas"]
    for key, source in sources.items():
        for field in ("title", "kind", "url", "section"):
            _text(source.get(field))
        if not source["url"].startswith("https://"):
            raise ValueError(f"{key} 需要可追溯的 HTTPS 地址")
        if source["kind"] == "2026 赛规" and (
            "#page=" not in source["url"]
            or not re.fullmatch("[0-9a-f]{64}", source.get("sha256", ""))
        ):
            raise ValueError(f"{key} 赛规需注明页码和文档摘要")
    if set(areas) != {f"K{i:02}" for i in range(1, 11)}:
        raise ValueError("2026 内核评审需覆盖十个能力域")
    if len(set(it.id for it in items)) != len(items) or {i.id for i in items} != set(data["items"]):
        raise ValueError("源码标准与依据清单没有一一对应")
    for row in [*areas.values(), *data["items"].values(), *data["observations"], *data["policies"]]:
        if not row.get("refs") or set(row["refs"]) - sources.keys():
            raise ValueError("缺少依据或引用未知来源")
        if "area" in row:
            if row["area"] not in areas:
                raise ValueError("未知能力域")
            _text(row.get("criterion"))
            if not any(sources[k]["kind"] != "2026 赛规" for k in row["refs"]):
                raise ValueError("缺少行业参考")
        if "role" not in row and not any(sources[k]["kind"] == "2026 赛规" for k in row["refs"]):
            raise ValueError("缺少比赛条款")
    prior = set()
    for spec in data["observations"]:
        if (
            spec["id"] in prior
            or set(spec["requires"]) - prior
            or spec["scope"] not in ("each", "rv-pair", "la-pair", "common")
        ):
            raise ValueError("运行项编号、前提或平台无效")
        prior.add(spec["id"])
    for item in items:
        role = data["items"][item.id]["role"]
        if item.domain not in SUBSYSTEMS or role not in (
            ("extension", "mechanism") if item.base else ("core",)
        ):
            raise ValueError(f"{item.id} 的子系统或标准角色无效")


def load_profile(name: str) -> Standard:
    """The legacy profile stays byte-compatible with the recorded 1.0 requests."""
    if name == "kernel-v1":
        return _legacy("kernel")
    if name not in ("kernel", *SUBSYSTEMS):
        raise ValueError(f"未知评价范围 {name}")
    old = _legacy("kernel")
    extra_path = CATALOG / "supplement.json"
    extra = _parse(
        extra_path, extra_path.read_bytes(), external_bases={i.id for i in old.items if not i.base}
    )
    raw = (CATALOG / "basis.json").read_bytes()
    data = json.loads(raw)
    all_items = old.items + extra.items
    _validate_catalog(data, all_items)
    mapping = data.pop("items")
    areas = data["areas"]
    selected = []
    for item in all_items:
        if name != "kernel" and item.domain != name:
            continue
        spec = mapping[item.id]
        refs = tuple(dict.fromkeys(areas[spec["area"]]["refs"] + spec["refs"]))
        selected.append(replace(item, **dict(spec, refs=refs)))
    if name != "kernel":
        data["id"] += "-" + name
        data["title"] += " · " + SUBSYSTEMS[name]
        data["areas"] = {k: v for k, v in areas.items() if any(it.area == k for it in selected)}
        data["observations"] = []
    data["components"] = old.info["components"] + [extra.info]
    data["sha256"] = hashlib.sha256(
        raw + old.info["sha256"].encode() + extra.info["sha256"].encode() + name.encode()
    ).hexdigest()
    return Standard(data, tuple(selected))
