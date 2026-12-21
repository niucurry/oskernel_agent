"""Build unlabelled, bounded review packets. No calls to an LLM in this module."""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import re

from ..authorization import Authority
from ..control import combine
from ..provenance import fingerprint, manifest
from ..review import _packet
from ..source import Sources
from ..standard import load_profile

VERSION = "kernel-panel-1"
# Independent lexical retrieval, never a verdict. Expand the Rust call chain across
# traits and indirect dispatch the baseline graph often leaves unresolved.
QUERIES = {
    "FS12": (
        r"meminfo|frame_alloc|procfs",
        [
            (r'insert\("/proc/meminfo|::new\("meminfo"|MeminfoFile::new', 2, 4),
            (r"free_kb\s*=|MemFree:|fn get_free_memory\(", 4, 10),
            (r"cached_kb[, ]|fn read\(|copy_from_slice", 2, 2),
        ],
    ),
    "FS-A6": (
        r"vfs/path|syscall/fs/mod|dcache",
        [
            (
                r"fn resolve_path_with_options|resolve_path_inner\(cwd|fn sys_openat\(|\bdo_openat\(",
                1,
                4,
            ),
            (r"\bresolve_path_with_options\(start", 1, 2),
            (r"\bcached_node\s*=.*[Cc][Aa][Cc][Hh][Ee]\.get", 3, 40),
            (r"fn (?:get|insert)\(&self, path", 0, 4),
        ],
    ),
    "MM-A3": (
        r"trap/|vm_set|frame_alloc",
        [
            (
                r"StorePageFault.*handle_store|fn handle_store_page_fault\(|vm_set\.handle_cow_page_fault",
                5,
                3,
            ),
            (r"fn handle_cow_page_fault\(", 0, 10),
            (
                r"old_owners\s*=|frame_alloc_copy_from\(old_frame|\*pte\s*=\s*PTE::new\(ppn, flags\)",
                5,
                9,
            ),
            (r"fn frame_alloc_copy_from\(", 0, 10),
        ],
    ),
    "SC05": (
        r"(?:task|sched)/.*(?:manager|processor|sched)",
        [
            (r"\bfn run_tasks\(|\bfn fetch_task\(", 0, 9),
            (r"\bfetch_task\(id\)|context_switch\(idle_task", 4, 6),
            (r"\bfn claim_task_from_cpu|ClaimTaskResult::Claimed\(task\)", 4, 8),
        ],
    ),
    "SC-A3": (
        r"(?:task|sched)/.*(?:manager|processor|sched)",
        [
            (r"\bfn fetch_task\(|\bfn claim_task_from_cpu|=\s*select_enqueue_cpu\(", 1, 10),
            (r"\bfn select_enqueue_cpu\(", 0, 45),
            (r"\bfetch_task\(id\)", 0, 2),
        ],
    ),
}
QUERIES["FS-A1"] = QUERIES["FS12"]
QUERIES.update(
    {
        "MM01": (
            r"frame_allocator|/mm/",
            [(r"fn (?:frame_alloc|alloc_ppn_with_reclaim)\(", 0, 14), (r"= frame_alloc\(", 2, 4)],
        ),
        "IP02": (
            r"/pipe\.rs|/syscall/pipe",
            [
                (r"fn (?:read_user_slice|write_user_slice|sys_pipe2)\(", 0, 42),
                (r"\.read_user_slice\(", 2, 2),
            ],
        ),
        "AR02": (
            r"src/main|trap/mod",
            [
                (
                    r"fn kernel_interrupt\(|match trap_type|TrapType::(?:Timer|UserEnvCall|SysCall) =>",
                    2,
                    15,
                )
            ],
        ),
        "AR03": (
            r"/(?:timer|main|sbi)\.rs",
            [(r"fn set_next_trigger\(|fn set_timer\(", 0, 21), (r"set_next_trigger\(\);", 3, 1)],
        ),
        "DV01": (
            r"tty\.rs|/sbi\.rs",
            [
                (r"fn (?:print_tty_bytes|write_tty_bytes|console_putchar)\(", 0, 15),
                (r"write_tty_bytes\(", 2, 2),
            ],
        ),
        "DV02": (
            r"tty\.rs|/sbi\.rs",
            [
                (r"fn (?:fill_tty_input_buffer|read_tty_input|console_getchar)\(", 0, 18),
                (r"read_tty_input\(\)", 2, 5),
            ],
        ),
        "DV03": (
            r"drivers/block/(?:virtio_blk|probe|mod)",
            [
                (
                    r"\bMmioTransport::new\(|_register_block_device\(|BlockDeviceImpl::new\(|fn _virtio_device\(",
                    5,
                    18,
                )
            ],
        ),
        "DV04": (
            r"drivers/block/virtio_blk",
            [(r"fn read_block\(", 2, 79), (r"VirtIOBlk::<", 3, 4)],
        ),
        "DV-A2": (r"/tty\.rs", [(r"\b(?:BACKSPACE|VERASE|DELETE)\b|0x7[fF]|0x08|\.pop\(", 4, 7)]),
        "AR06": (
            r"src/main\.rs|trap/mod",
            [(r"fn kernel_interrupt\(|TrapType::(?:Timer|External|Irq)\b", 3, 17)],
        ),
        "CC03": (
            r"/pipe\.rs|/syscall/fs/",
            [(r"fn sys_close\(|impl Drop for Pipe|strong_count\(", 2, 19)],
        ),
        "SY07": (
            r"/syscall/mod\.rs",
            [(r"\bENOSYS\b", 4, 3), (r"match syscall_id|fn syscall\(", 2, 5)],
        ),
        "SY01": (r"/syscall/mod\.rs", [(r"match syscall_id|fn syscall\(|SYSCALL_READ =>", 2, 6)]),
        "FS14": (
            r"syscall/fs/mod|vfs/path",
            [
                (
                    r"fn sys_openat\(|fn do_openat\(|get_start_dentry\(dirfd, start_path|= resolve_path_with_options\(start|resolve_path_inner\(cwd|dentry\.open\(",
                    1,
                    5,
                )
            ],
        ),
    }
)
QUERIES["FS01"] = (
    r"syscall/fs/mod",
    [
        (r"fn sys_openat\(|\bdo_openat\(|fn do_openat\(", 0, 10),
        (r"let open_result\b|let file = match open_result|let fd = inner.alloc_fd\(\)", 3, 10),
    ],
)
QUERIES["AR03"] = (
    r"/(?:timer|main|sbi|interrupts)\.rs",
    [
        (r"fn set_next_trigger\(|fn set_timer\(|fn program_next_timer\(", 0, 20),
        (r"set_next_trigger\(\);", 2, 1),
    ],
)
QUERIES["CC02"] = QUERIES["IP02"]
QUERIES["DV-A1"] = QUERIES["DV04"]
SENSITIVE = re.compile(
    r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY|(?:api[_-]?key|password|access_token|authorization)\s*[:=]\s*[\"']?\S{8,}|(?:sk-|ghp_|glpat-)[A-Za-z0-9_-]{15,}"
)


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp.chmod(0o600)
    temp.replace(path)


def windows(item, sources, authority):
    if item.id not in QUERIES:
        return
    path_pattern, terms = QUERIES[item.id]
    # Library code participates via the same rooted functions as project code.
    # An unreferenced dependency cannot be promoted by a lexical match alone.
    rooted = {b.path for b in authority.blocks}
    paths = [
        p
        for p, (origin, _) in sources.origins.items()
        if (origin != "third_party" or p in rooted) and re.search(path_pattern, p, re.I)
    ]
    for term, before, after in terms:
        pattern = re.compile(term)
        for path in paths:
            for n, line in enumerate(sources.clean(path), 1):
                if pattern.search(line):
                    for pos in range(n - before, n + after + 1):
                        if sources.origins[path][0] != "third_party" or authority.visible(
                            path, pos
                        ):
                            yield path, pos


def positions(proofs, pad=0):
    for proof in proofs:
        path, span = proof["ref"].rsplit(":", 1)
        lo, hi = map(int, span.split("-"))
        for n in range(lo - pad, hi + 1 + pad):
            yield path, n


def packet(item, row, sources, standard, open_candidate=None, extra=False):
    """Use the same entry as discovery. Supplemental lines are marked as unlinked."""
    retrieval = row.get("retrieval", {})
    entry = retrieval.get("certificate", {}).get("entry")
    blocks = []
    if entry:
        deep = retrieval["expanded"]
        blocks = [
            b
            for b in sources.trace(
                item, depth=4 if deep else 2, limit=64 if deep else 32, guarded=True, imports=True
            )
            if list(b.entry) == entry
        ]
        if not blocks:
            raise ValueError("无法重建原入口 " + item.id)
    authority = Authority(blocks)
    selected = {}

    def add(path, n, *, lead=False):
        if (path, n) in selected or not 1 <= n <= len(sources.index.files[path]):
            return
        line = sources.clean(path)[n - 1].strip()
        if not line.strip(" ;{},\t") or len(line) > 430 or SENSITIVE.search(line + " " + path):
            return
        guards = []
        for idx, k in authority.lines.get((path, n), ()):
            block = blocks[idx]
            cond = combine(block.guards, block.flow.at(k))
            if cond is not None:
                guards.append(dict(cond))
        if (path, n) in authority.lines and not guards:
            return
        role = "body" if guards else "link" if (path, n) in authority.context else "lead"
        if role == "lead" and not lead:
            return
        ev = asdict(sources.span(path, n, n))
        f = sources.index.find_enclosing_function(path, n, n)
        selected[path, n] = dict(
            ref=ev["ref"],
            code=line,
            origin=ev["origin"],
            library=ev["library"],
            contribution=sources.contribution(ev)[0],
            role=role,
            guards=guards,
            function=f["name"] if f else "",
            source_sha256=fingerprint(ev),
        )

    proofs = [p for c in row["checks"] for p in c["evidence"]]
    if open_candidate:
        proofs += open_candidate["evidence"]
    if blocks:
        for p, n in positions([asdict(x) for x in blocks[0].chain] + proofs):
            add(p, n)
        for p, n in positions(proofs, 3):
            if len(selected) >= 48:
                break
            add(p, n)
    if extra:
        for p, n in windows(item, sources, authority):
            if len(selected) >= 106:
                break
            add(p, n, lead=True)
    if extra and blocks:
        root = blocks[0]
        end = root.line + root.body.count("\n")
        for n in [
            *range(root.line, min(root.line + 48, end + 1)),
            *range(max(root.line, end - 10), end + 1),
        ]:
            if len(selected) >= (115 if item.id in QUERIES else 72):
                break
            add(root.path, n)
    if blocks:
        for src in _packet(sources, blocks, row["checks"], authority=authority).values():
            if len(selected) >= (115 if extra and item.id in QUERIES else 72):
                break
            add(*next(positions([asdict(src)])))
    lines = [selected[key] for key in sorted(selected)]
    if not any(p["role"] != "link" for p in lines):
        return None
    merit = None
    if item.role == "mechanism":
        merit = dict(base=item.base, name=item.name, delta=item.criterion, kind="standard")
    elif open_candidate:
        merit = {k: open_candidate[k] for k in ("base", "name", "delta", "kind")}
    if merit:
        merit["baseline"] = next(s.name for s in standard.items if s.id == merit["base"])
    return dict(
        id=item.id,
        name=item.name,
        criterion=item.criterion,
        requirements=[c.requirement for c in item.checks],
        merit=merit,
        lines=lines,
    )


def select(rows, report, scope):
    if scope == "all":
        return {key for key, row in rows.items() if row["status"] != "not_applicable"}
    ids = {m["id"] if m["kind"] == "standard" else m["base"] for m in report["merits"]}
    ids.update(p["id"] for p in report["method"].get("review_queue", []))
    ids.update(
        key
        for key, r in rows.items()
        if r["status"] in {"missing", "partial"}
        or r.get("merit") in {"unverified", "dependency", "credited"}
        or (scope == "changes" and r.get("static_status", r["status"]) != r["status"])
    )
    return ids | {rows[k]["base"] for k in ids if rows[k]["base"]}


def prepare(repo, report, *, scope="all", ownership=None, extra=False, sources=None):
    std = load_profile("kernel")
    if scope not in ("all", "changes", "findings") or report["standard"] != std.info:
        raise ValueError("请使用当前 2026 综合标准与有效范围")
    if report["method"].get("algorithm") != "joint-witness-2":
        raise ValueError("需要 joint-witness-2 原始报告")
    if report["provenance"]["decision_sha256"] != manifest(report)["decision_sha256"]:
        raise ValueError("原始判定摘要不符")
    if report["provenance"]["review_queue_sha256"] != fingerprint(
        report["method"].get("review_queue", [])
    ):
        raise ValueError("复核队列摘要不符")
    sources = sources or Sources(repo, ownership)
    if sources.repo != repo.resolve() or sources.snapshot != report["source"]:
        raise ValueError("源码或归属摘要不符")
    rows = {r["id"]: r for r in report["items"]}
    items = {i.id: i for i in std.items}
    if set(items) != set(rows):
        raise ValueError("标准项不匹配")
    requested = select(rows, report, scope)
    opens = {m["base"]: m for m in report["merits"] if m["kind"] == "open"}
    packets = []
    skipped = {}
    baseline = {}
    for key, item in items.items():
        if key not in requested:
            continue
        row = rows[key]
        baseline[key] = dict(
            status=row["status"],
            refs=list(item.refs),
            role=item.role,
            base=item.base,
            static=row.get("static_status"),
            merit=row.get("merit"),
            conflict=row.get("retrieval", {}).get("certificate", {}).get("decision")
            == "incompatible",
            entries=row.get("retrieval", {}).get("entries", 0),
        )
        if row.get("derived_from"):
            skipped[key] = "derived"
            continue
        data = packet(item, row, sources, std, opens.get(key), extra=extra)
        if not data:
            skipped[key] = "no_evidence"
        else:
            packets.append(data)
    return dict(
        version=VERSION,
        repo=report["repo"],
        source=sources.snapshot,
        standard=std.info["sha256"],
        discovery=report["provenance"]["decision_sha256"],
        scope=scope,
        extra=extra,
        baseline=baseline,
        packets=packets,
        skipped=skipped,
    )


def freeze(out, plan):
    plan = dict(plan, sha256=fingerprint(plan))
    path = Path(out) / "plan.json"
    if path.exists():
        if read(path) != plan:
            raise ValueError("输入已经冻结，请选择新的输出目录")
        return plan
    write(path, plan)
    return plan


def load_plan(out):
    plan = read(Path(out) / "plan.json")
    key = plan.pop("sha256")
    if key != fingerprint(plan) or plan["version"] != VERSION:
        raise ValueError("证据包摘要或版本不符")
    return dict(plan, sha256=key)


def verify_sources(plan, repo, ownership=None):
    sources = Sources(repo, ownership)
    if sources.snapshot != plan["source"]:
        raise ValueError("源码或归属摘要不符")
    for q in plan["packets"]:
        for t in q["lines"]:
            path, span = t["ref"].rsplit(":", 1)
            lo, hi = map(int, span.split("-"))
            ev = asdict(sources.span(path, lo, hi))
            if (
                lo != hi
                or fingerprint(ev) != t["source_sha256"]
                or ev["origin"] != t["origin"]
                or ev["library"] != t["library"]
                or sources.clean(path)[lo - 1].strip() != t["code"]
                or sources.contribution(ev)[0] != t["contribution"]
            ):
                raise ValueError("引用与源码不符 " + t["ref"])
