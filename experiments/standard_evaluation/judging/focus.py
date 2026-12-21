"""Post-hoc Kairix retrieval experiment. Only specifies call chains and search terms.
No verdicts, original readings, evidence labels or runtime measurements are inputs.
"""

from __future__ import annotations

import argparse
import re
from dataclasses import asdict
from pathlib import Path

from oskernel_agent.evaluation.control import combine
from oskernel_agent.evaluation.judging.evidence import SENSITIVE, freeze, load_plan, read
from oskernel_agent.evaluation.provenance import fingerprint
from oskernel_agent.evaluation.source import Sources

DEFAULT = Path("data/output/kernel_judge")
TASKS = ("FS12", "FS-A1", "SY04", "MM07", "MM-A3", "FS14", "FS-A6", "SC05", "SC-A3")
NOTICE = (
    "每个函数只展示有关片段。引用应聚焦一条足够的路径。标注调用归属的行可证明功能，"
    "m 仅引用项目自己的决策和状态更新，排除这类混合行。"
)
TERMS = {
    "SY04": "依据 getrusage(2) 的 DESCRIPTION，ru_utime 统计用户态执行所耗 CPU 时间，ru_stime 统计内核态执行所耗 CPU 时间。区分接口的统计对象与单位。",
    "SC-A3": "按本条两个要求分别核对。注意区分迁移来源和入队目标。Linux 调度域的负载均衡会查找繁忙队列并从中迁出任务。",
    "FS-A1": "依据 proc_meminfo(5)，Cached 表达文件页缓存占用，不含 SwapCached。",
}


class Route:
    """A bounded, pinned Rust call path. Fail closed on missing/ambiguous edges."""

    def __init__(self, sources):
        self.src = sources
        self.lines = {}
        self.edges = []

    def add(self, path, n, role="link", guards=()):
        code = self.src.clean(path)[n - 1].strip()
        if not code.strip(" ;{},\t") or len(code) > 430 or SENSITIVE.search(code + " " + path):
            return
        line = asdict(self.src.span(path, n, n))
        f = self.src.index.find_enclosing_function(path, n, n)
        item = dict(
            ref=line["ref"],
            code=code,
            origin=line["origin"],
            library=line["library"],
            contribution=self.src.contribution(line)[0],
            role=role,
            guards=[dict(guards)] if role == "body" else [],
            function=f["name"] if f else "",
            source_sha256=fingerprint(line),
        )
        if role == "body" or item["ref"] not in self.lines:
            self.lines[item["ref"]] = item

    def links(self, file, pattern):
        path = "os/src/" + file + ".rs"
        hits = [n for n, line in enumerate(self.src.clean(path), 1) if re.search(pattern, line)]
        if not hits:
            raise ValueError("没有绑定 " + pattern)
        for n in hits:
            self.add(path, n)

    def take(self, b, pattern, before=0, after=0):
        lines = b.body.split("\n")
        matches = [i for i, line in enumerate(lines) if re.search(pattern, line)]
        if not matches:
            raise ValueError("没有匹配 " + b.name + " " + pattern)
        selected = {
            j for i in matches for j in range(max(0, i - before), min(len(lines), i + after + 1))
        }
        offset = 0
        for i, line in enumerate(lines):
            if i in selected and line.strip():
                guards = combine(b.guards, b.flow.at(offset + len(line) - len(line.lstrip())))
                if guards is not None:
                    self.add(b.path, b.line + i, "body", guards)
            offset += len(line) + 1

    def fn(self, file, name, parent=None, site=None, *, callback=None):
        path = "os/src/" + file + ".rs"
        found = [f for f in self.src._functions(name) if f["file"] == path]
        if callback:

            def owner(f):
                prefix = "\n".join(self.src.clean(path)[: f["start_line"] - 1])
                return list(re.finditer(r"(?m)^impl\s+([^\n{]+)\s*\{", prefix))[-1][1].strip()

            found = [f for f in found if owner(f) == callback]
        if len(found) != 1:
            raise ValueError(f"{path} {name} 匹配数 {len(found)}")
        f = found[0]
        b = self.src._block(f, ())
        if b is None:
            raise ValueError("未找到完整函数 " + name)
        if parent:
            pattern = site or r"\b" + name + r"\s*\("
            matches = list(re.finditer(pattern, parent.code))
            if len(matches) != 1:
                raise ValueError(f"{parent.name} 到 {name} 的调用数 {len(matches)}")
            off = matches[0].start()
            n = parent.line_at(off)
            guards = combine(parent.guards, parent.flow.at(off))
            if guards is None:
                raise ValueError("调用不可达 " + name)
            b.guards = guards
            self.add(parent.path, n, "body", guards)
            if callback:
                # Verify the concrete Rust trait owner for the registered/opened object.
                prefix = "\n".join(self.src.clean(path)[: f["start_line"] - 1])
                impl = list(re.finditer(r"(?m)^impl\s+([^\n{]+)\s*\{", prefix))[-1]
                if (
                    impl[1].strip() != callback
                    or callback.split()[-1] + "::new" not in self.src.clean(parent.path)[n - 1]
                ):
                    raise ValueError("回调接收类型不符 " + callback)
                self.add(path, prefix.count("\n", 0, impl.start()) + 1)
            self.edges.append(
                dict(
                    site=f"{parent.path}:{n}",
                    callee=f"{path}:{f['start_line']}",
                    name=name,
                    callback=callback,
                )
            )
        self.add(path, f["start_line"])
        return b


def retrieve(src, key):
    q = Route(src)
    fn, take = q.fn, q.take
    if key in ("FS12", "FS-A1"):
        reg = fn("fs/procfs/mod", "init_procfs")
        take(reg, "meminfo_")
        opened = fn(
            "fs/procfs/meminfo",
            "open",
            reg,
            "MeminfoDentry::new",
            callback="Dentry for MeminfoDentry",
        )
        readfile = fn(
            "fs/procfs/meminfo", "read", opened, "MeminfoFile::new", callback="File for MeminfoFile"
        )
        take(readfile, ".")
        take(fn("mm/frame_allocator", "get_free_memory", readfile), ".")
    elif key == "SY04":
        q.links("syscall/mod", "SYSCALL_GETRUSAGE =>")
        q.links("syscall/time", "use .*::current_time")
        q.links("task/process", "kstart:")
        take(fn("syscall/time", "sys_getrusage"), ".")
    elif key in ("MM07", "MM-A3"):
        q.links("main", r"match handle_page_fault\(")
        pf = fn("trap/mod", "handle_page_fault")
        take(pf, r"let \(fault_address|StorePageFault|match trap_type|PageFaultProgressGuard::")
        store = fn("trap/mod", "handle_store_page_fault", pf)
        take(store, r"handle_file_backed|vm_set =|pte_opt =|find_area|cow_flag|handle_cow", 1, 1)
        q.links("mm/vm_set", "impl SetPageFaultException for UserVMSet")
        cow = fn("mm/vm_set", "handle_cow_page_fault", store)
        take(
            cow,
            r"let vpn|pte\.writable|let area =|let old_frame|let old_owners|if old_owners|new_frame|new_ppn|let flags =|\*pte =",
            2,
            2,
        )
        copy = fn("mm/frame_allocator", "frame_alloc_copy_from", cow)
        take(copy, ".")
    elif key in ("FS14", "FS-A6"):
        q.links("syscall/mod", "SYSCALL_OPENAT =>")
        syscall = fn("syscall/fs/mod", "sys_openat")
        take(syscall, ".")
        opened = fn("syscall/fs/mod", "do_openat", syscall)
        take(
            opened,
            "let start_path|let start_dentry|if has_tmpfile|let dir = resolve_path_with_options",
            1,
            3,
        )
        start = fn("fs/vfs/path", "get_start_dentry", opened)
        take(start, r"starts_with|GLOBAL_DCACHE|AT_FDCWD|get_dentry", 1, 2)
        resolve = fn(
            "fs/vfs/path",
            "resolve_path_with_options",
            opened,
            r"resolve_path_with_options\(start_dentry,",
        )
        take(resolve, ".")
        if key == "FS14":
            take(
                fn("syscall/fs/mod", "alloc_tmpfile_fd", opened),
                "let inode =|alloc_fd|fd_table|Ok\\(fd",
                1,
                3,
            )
        else:
            inner = fn("fs/vfs/path", "resolve_path_inner", resolve)
            take(
                inner,
                r"let next_dentry = if|let cached_node =|if let Some\(cached_node|if cached_node.path|let found = current.find|let d = found|GLOBAL_DCACHE.insert\(next_path|component_miss\(",
                2,
                2,
            )
    elif key == "SC05":
        q.links("main", r"task::run_tasks\(")
        run = fn("task/processor", "run_tasks")
        take(
            run,
            r"fetch_task\(id\)|task_status != TaskStatus::Ready|next_task_cx_ptr =|task_status = TaskStatus::Running|context_switch\(idle_task",
            1,
            2,
        )
        fetch = fn("task/manager", "fetch_task", run)
        take(fetch, ".")
        claim = fn("task/manager", "claim_task_from_cpu", fetch)
        take(
            claim,
            r"manager\.pop_next|try_claim_queued|claimed = Some|ClaimTaskResult::Claimed",
            2,
            3,
        )
        take(fn("task/manager", "pop_next", claim), r"pop_front\(|return Some\(task\)", 2, 2)
    elif key == "SC-A3":
        q.links("syscall/mod", "SYSCALL_SCHED_SETSCHEDULER =>")
        sched = fn("syscall/process", "sys_sched_setscheduler")
        apply = fn("syscall/process", "apply_task_scheduler", sched)
        take(apply, r"remove_task|add_task", 3, 2)
        add = fn("task/manager", "add_task", apply)
        take(add, ".")
        take(fn("task/manager", "select_enqueue_cpu", add), ".")
        cpu = fn("task/manager", "add_task_to_cpu", add)
        enqueue = fn("task/manager", "enqueue_task_on_cpu", cpu)
        take(enqueue, r"manager\.add\(|READY_TASKS\[cpu\]", 2, 2)
        take(fn("task/manager", "add", enqueue, r"manager\.add\("), ".")
        take(fn("task/manager", "fetch_task"), ".")
        q.links("task/processor", r"fetch_task\(id\)")
    return q


def prepare(root, sources):
    initial = load_plan(root / "kairix")
    if initial["source"] != sources.snapshot:
        raise ValueError("快照已变化")
    packets = {p["id"]: p for p in initial["packets"]}
    prior = initial.pop("sha256")
    plan = dict(
        initial,
        repo="kairix-context",
        prior_plan=prior,
        baseline={k: initial["baseline"][k] for k in TASKS},
        scope="focus",
        packets=[],
        skipped={},
    )
    for key in TASKS:
        r = retrieve(sources, key)
        print(key, len(r.lines), len(r.edges), flush=True)
        plan["packets"].append(
            dict(
                packets[key],
                lines=list(r.lines.values()),
                edges=r.edges,
                context=NOTICE + TERMS.get(key, ""),
            )
        )
    return freeze(root / "focus", plan)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=DEFAULT)
    args = parser.parse_args()
    snapshot = args.root / "snapshot"
    prepare(args.root, Sources(snapshot / "kairix", read(snapshot / "ownership.json")))
