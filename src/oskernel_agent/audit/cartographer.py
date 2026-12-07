"""Host Static Cartographer: Typed Relational Graph & Multi-View Discovery Unit Builder.

Implements zero-LLM-cost structural cartography over a frozen C/Rust kernel checkout so
Stage-1 candidate discovery receives both intact whole-function coverage and cross-file
relational context in bounded short prompts.

Constructs a two-layer, 100%-coverage-guaranteed discovery unit suite:
  - Base Layer (`clean_base_shards`): Intact whole-function horizontal shards providing
    100.0% deterministic manifest line exposure for thorough single-file inspection
    (with an optional `residual_coverage` packing mode when base shards are omitted).
  - Relational Overlay Layer (zero LLM cost):
      1. `vertical_contract`: External entrypoint / syscall -> intermediate dispatcher /
         forwarding -> concrete backend implementation(s), co-delivered in one prompt.
      2. `peer_matrix`: Side-by-side comparison of sibling `impl Trait` methods or C
         subsystem operation handlers, paired with a host-synthesized structural matrix
         highlighting guard/lock/return/error/stub divergences.
      3. `lifecycle_coupling`: Resource/state acquisition, registration, or lock paired
         with its release, `Drop`, close, or error-unwind path linked by shared owner type
         or field, plus one-sided zero-release global containers and lock-across-user-copy
         hazards.

Also exposes `query_relations(...)` so a single-agent baseline can query the exact same
free relational index on demand.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .repo_index import FrozenRepoIndex, _CALL_TOKEN_RE, _C_KEYWORDS, _COMMON_METHOD_NAMES, _FIELD_ACCESS_RE
from .slicer import _IDENT_STOPWORDS

_LIFECYCLE_ACQUIRE_STEMS = (
    "new", "create", "open", "alloc", "init", "register", "insert", "add", "attach",
    "connect", "bind", "map", "lock", "acquire", "get", "start", "arm", "spawn", "fork", "clone",
)
_LIFECYCLE_RELEASE_STEMS = (
    "drop", "destroy", "close", "free", "deinit", "unregister", "remove", "del", "detach",
    "disconnect", "unbind", "unmap", "unlock", "release", "put", "stop", "disarm", "exit", "clear",
)
_GUARD_PAT = re.compile(r"\b(?:if|match|ensure!|ok_or|ok_or_else|map_err|return\s+Err|return\s+-E[A-Z0-9_]+)\b")
_ERR_CODE_PAT = re.compile(r"\b(?:AxError::[A-Za-z0-9_]+|LinuxError::[A-Za-z0-9_]+|E[A-Z]{2,12})\b")
_LOCK_PAT = re.compile(r"\.(?:lock|read|write|try_lock)\s*\(|\b(?:acquire|release|push_off|pop_off|spin_lock|mutex_lock)\b")


def _sha256_str(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _fn_body_summary(lines: list[str], fn: dict[str, Any]) -> dict[str, Any]:
    lo = max(1, int(fn["start_line"]))
    hi = min(len(lines), int(fn["end_line"]))
    seg = lines[lo - 1 : hi]
    body = "\n".join(seg)
    sig = seg[0].strip() if seg else fn["name"]
    guards = len(_GUARD_PAT.findall(body))
    errs = sorted(set(_ERR_CODE_PAT.findall(body)))[:4]
    locks = len(_LOCK_PAT.findall(body))
    is_noop_like = (hi - lo + 1 <= 6) and ("Ok(0)" in body or "Ok(())" in body or "todo!" in body or "unimplemented!" in body or "ENOSYS" in body or "Unsupported" in body)
    return {
        "signature": sig[:110],
        "lines": hi - lo + 1,
        "guards": guards,
        "errors": errs,
        "locks": locks,
        "noop_or_stub_like": is_noop_like,
    }


def _classify_lifecycle_role(fn_name: str, impl_trait: str = "") -> str | None:
    low = fn_name.lower()
    if impl_trait.lower() == "drop" or low == "drop":
        return "release"
    for st in _LIFECYCLE_RELEASE_STEMS:
        if low == st or low.startswith(st + "_") or low.endswith("_" + st):
            return "release"
    for st in _LIFECYCLE_ACQUIRE_STEMS:
        if low == st or low.startswith(st + "_") or low.endswith("_" + st):
            return "acquire"
    return None


class HostCartographer:
    """Zero-LLM-cost typed relational index & multi-view discovery unit builder."""

    def __init__(self, repo_index: FrozenRepoIndex, manifest_files: list[str]) -> None:
        self.repo_index = repo_index
        self.manifest_files = [f for f in manifest_files if f in repo_index.files]
        self.manifest_set = set(self.manifest_files)

        self.vertical_chains: list[dict[str, Any]] = []
        self.peer_groups: list[dict[str, Any]] = []
        self.lifecycle_pairs: list[dict[str, Any]] = []
        self.orphan_resources: list[dict[str, Any]] = []
        self.atomic_hazards: list[dict[str, Any]] = []
        self._build_relations()

    def _in_manifest_fns(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for f in self.manifest_files:
            out.extend(self.repo_index.file_functions.get(f, []))
        return out

    def _extract_calls_in_span(self, rel: str, lo: int, hi: int) -> list[str]:
        lines = self.repo_index.files.get(rel, [])
        body = "\n".join(lines[max(0, lo - 1) : min(len(lines), hi)])
        seen: set[str] = set()
        res: list[str] = []
        for m in _CALL_TOKEN_RE.finditer(body):
            tok = m.group(1)
            if tok in _C_KEYWORDS or tok in _IDENT_STOPWORDS or tok in seen:
                continue
            seen.add(tok)
            res.append(tok)
        return res

    def _extract_fields_in_span(self, rel: str, lo: int, hi: int) -> set[str]:
        lines = self.repo_index.files.get(rel, [])
        body = "\n".join(lines[max(0, lo - 1) : min(len(lines), hi)])
        return {
            m.group(1)
            for m in _FIELD_ACCESS_RE.finditer(body)
            if m.group(1) not in _IDENT_STOPWORDS and m.group(1) not in _COMMON_METHOD_NAMES and len(m.group(1)) >= 4
        }

    def _build_relations(self) -> None:
        manifest_fns = self._in_manifest_fns()

        # 1. Peer Groups: group manifest functions by (impl_trait, method_name) OR shared interface method name across >=3 types/files
        by_trait_method: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        by_method_across_files: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for fn in manifest_fns:
            tr = fn.get("impl_trait") or ""
            nm = fn["name"]
            if tr:
                by_trait_method[(tr, nm)].append(fn)
            if nm not in {"new", "default", "fmt", "drop", "from", "into"}:
                by_method_across_files[nm].append(fn)

        seen_peer_keys: set[str] = set()
        for (tr, nm), members in sorted(by_trait_method.items()):
            if len(members) < 2:
                continue
            summaries = [_fn_body_summary(self.repo_index.files[m["file"]], m) for m in members]
            guard_vals = {s["guards"] > 0 for s in summaries}
            stub_vals = {s["noop_or_stub_like"] for s in summaries}
            err_sets = {tuple(s["errors"]) for s in summaries}
            has_divergence = len(guard_vals) > 1 or len(stub_vals) > 1 or len(err_sets) > 1
            gid = f"peer:{tr}::{nm}"
            seen_peer_keys.add(nm)
            self.peer_groups.append({
                "group_id": gid,
                "kind": "trait_method_peers",
                "interface": tr,
                "method": nm,
                "member_count": len(members),
                "has_divergence": has_divergence,
                "members": [
                    {
                        "file": m["file"],
                        "impl_type": m.get("impl_type") or Path(m["file"]).stem,
                        "name": m["name"],
                        "start_line": m["start_line"],
                        "end_line": m["end_line"],
                        **s,
                    }
                    for m, s in zip(members, summaries)
                ],
            })

        # Fallback interface-like peer methods across >=3 distinct manifest files/types (covers C vtables & untraited dispatch methods!)
        for nm, members in sorted(by_method_across_files.items()):
            if nm in seen_peer_keys:
                continue
            distinct_files = {m["file"] for m in members}
            if len(distinct_files) < 3:
                continue
            summaries = [_fn_body_summary(self.repo_index.files[m["file"]], m) for m in members]
            self.peer_groups.append({
                "group_id": f"peer:*::{nm}",
                "kind": "cross_module_method_peers",
                "interface": "duck_or_ops",
                "method": nm,
                "member_count": len(members),
                "has_divergence": True,
                "members": [
                    {
                        "file": m["file"],
                        "impl_type": m.get("impl_type") or Path(m["file"]).stem,
                        "name": m["name"],
                        "start_line": m["start_line"],
                        "end_line": m["end_line"],
                        **s,
                    }
                    for m, s in zip(members, summaries)
                ],
            })

        # Fallback C vtable / operation-suffix peer groups across >=2 distinct C files
        c_manifest_fns = [fn for fn in manifest_fns if fn["file"].endswith(".c")]
        if c_manifest_fns:
            _C_OP_SUFFIXES = (
                "read", "write", "open", "close", "ioctl", "stat", "trunc", "truncate",
                "mmap", "poll", "lookup", "create", "unlink", "mkdir", "alloc", "free", "init",
            )
            by_c_op: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for fn in c_manifest_fns:
                low_nm = fn["name"].lower()
                for op in _C_OP_SUFFIXES:
                    if low_nm.endswith("_" + op) or (len(low_nm) > len(op) + 2 and low_nm.endswith(op) and low_nm[:-len(op)].isalpha()):
                        by_c_op[op].append(fn)
                        break
            for op, members in sorted(by_c_op.items()):
                if len({m["file"] for m in members}) < 2 or len(members) > 12:
                    continue
                summaries = [_fn_body_summary(self.repo_index.files[m["file"]], m) for m in members]
                guard_vals = {s["guards"] > 0 for s in summaries}
                stub_vals = {s["noop_or_stub_like"] for s in summaries}
                err_sets = {tuple(s["errors"]) for s in summaries}
                has_div = len(guard_vals) > 1 or len(stub_vals) > 1 or len(err_sets) > 1
                self.peer_groups.append({
                    "group_id": f"peer:c_ops::{op}",
                    "kind": "c_subsystem_op_peers",
                    "interface": "c_subsystem_ops",
                    "method": op,
                    "member_count": len(members),
                    "has_divergence": has_div,
                    "members": [
                        {
                            "file": m["file"],
                            "impl_type": Path(m["file"]).stem,
                            "name": m["name"],
                            "start_line": m["start_line"],
                            "end_line": m["end_line"],
                            **s,
                        }
                        for m, s in zip(members, summaries)
                    ],
                })

        # 2. Entry-to-Backend Vertical Contract Chains
        # Entrypoints: `sys_*` functions, dispatcher functions in `syscall/`, C RTOS APIs,
        # OR manifest functions directly invoked from external `sys_*`/`syscall` callers or top-layer VFS dispatchers!
        entrypoints = []
        for fn in manifest_fns:
            nm = fn["name"]
            ext_sys_callers = [
                c for c in self.repo_index.callers.get(nm, [])
                if c["file"] not in self.manifest_set and (c["caller_fn"].startswith("sys_") or "syscall" in c["file"])
            ]
            in_manifest_callers = [
                c for c in self.repo_index.callers.get(nm, [])
                if c["file"] in self.manifest_set and c["file"] != fn["file"]
            ]
            if (
                nm.startswith("sys_")
                or "syscall" in fn["file"]
                or nm.startswith(("_tx_", "tx_", "xQueue", "vQueue"))
                or ext_sys_callers
                or (fn["file"].endswith(".c") and not in_manifest_callers)
            ):
                fn_copy = dict(fn)
                if ext_sys_callers:
                    fn_copy["external_syscall_callers"] = [f"{c['caller_fn']}@{c['file']}:{c['line']}" for c in ext_sys_callers[:3]]
                entrypoints.append(fn_copy)
        # Index manifest definitions by name for fast multi-hop expansion (including dynamic trait/method dispatch!)
        manifest_defs_by_name: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for fn in manifest_fns:
            manifest_defs_by_name[fn["name"]].append(fn)

        for ep in entrypoints:
            hop1_calls = self._extract_calls_in_span(ep["file"], ep["start_line"], ep["end_line"])
            hop1_targets: list[dict[str, Any]] = []
            hop2_targets: list[dict[str, Any]] = []
            unresolved_externals: list[str] = []

            for cname in hop1_calls:
                m_defs = [d for d in manifest_defs_by_name.get(cname, []) if not (d["file"] == ep["file"] and d["start_line"] == ep["start_line"])]
                if m_defs:
                    for md in m_defs[:4]:
                        if md not in hop1_targets:
                            hop1_targets.append(md)
                        # Trace hop 2 from intermediate forwarder (e.g., File::ioctl -> Device::ioctl -> Tty::ioctl!)
                        for c2 in self._extract_calls_in_span(md["file"], md["start_line"], md["end_line"]):
                            for md2 in manifest_defs_by_name.get(c2, [])[:5]:
                                if md2["file"] != ep["file"] and md2 not in hop1_targets and md2 not in hop2_targets:
                                    hop2_targets.append(md2)
                elif cname in self.repo_index.definitions:
                    # Defined in repo outside manifest (available on demand for verification!)
                    ext_files = sorted({d["file"] for d in self.repo_index.definitions[cname]})
                    unresolved_externals.append(f"{cname}@{ext_files[0]}")

            # Require at least one cross-file hop inside manifest to form a true cross-file vertical chain
            cross_hops = [t for t in (hop1_targets + hop2_targets) if t["file"] != ep["file"]]
            if not cross_hops:
                continue

            self.vertical_chains.append({
                "chain_id": f"vert:{ep['file']}:{ep['name']}",
                "entry": {
                    "file": ep["file"],
                    "name": ep["name"],
                    "start_line": ep["start_line"],
                    "end_line": ep["end_line"],
                },
                "hop1_forwarders": [
                    {"file": t["file"], "name": t["name"], "impl_type": t.get("impl_type", ""), "start_line": t["start_line"], "end_line": t["end_line"]}
                    for t in hop1_targets[:5]
                ],
                "hop2_backends": [
                    {"file": t["file"], "name": t["name"], "impl_type": t.get("impl_type", ""), "start_line": t["start_line"], "end_line": t["end_line"]}
                    for t in hop2_targets[:6]
                ],
                "distinct_files": sorted({ep["file"]} | {t["file"] for t in cross_hops}),
                "external_callees_outside_manifest": unresolved_externals[:6],
            })

        # 3. Lifecycle Coupling Pairs: link acquire <-> release strictly by shared `impl_type` OR shared rare struct field!
        acquires: list[tuple[dict[str, Any], set[str]]] = []
        releases: list[tuple[dict[str, Any], set[str]]] = []
        for fn in manifest_fns:
            role = _classify_lifecycle_role(fn["name"], fn.get("impl_trait", ""))
            if role == "acquire":
                acquires.append((fn, self._extract_fields_in_span(fn["file"], fn["start_line"], fn["end_line"])))
            elif role == "release":
                releases.append((fn, self._extract_fields_in_span(fn["file"], fn["start_line"], fn["end_line"])))

        seen_lc: set[tuple[str, int, str, int]] = set()
        for acq, acq_flds in acquires:
            for rel_fn, rel_flds in releases:
                if acq["file"] == rel_fn["file"] and acq["start_line"] == rel_fn["start_line"]:
                    continue
                same_owner = bool(acq.get("impl_type") and acq.get("impl_type") == rel_fn.get("impl_type"))
                shared_flds = sorted(acq_flds & rel_flds)
                if not same_owner and not shared_flds:
                    continue
                key_lc = (acq["file"], acq["start_line"], rel_fn["file"], rel_fn["start_line"])
                if key_lc in seen_lc:
                    continue
                seen_lc.add(key_lc)
                self.lifecycle_pairs.append({
                    "pair_id": f"life:{acq.get('impl_type') or Path(acq['file']).stem}:{acq['name']}<->{rel_fn['name']}",
                    "owner_type": acq.get("impl_type") or rel_fn.get("impl_type") or "",
                    "shared_fields": shared_flds[:5],
                    "cross_file": acq["file"] != rel_fn["file"],
                    "acquire": {"file": acq["file"], "name": acq["name"], "start_line": acq["start_line"], "end_line": acq["end_line"]},
                    "release": {"file": rel_fn["file"], "name": rel_fn["name"], "start_line": rel_fn["start_line"], "end_line": rel_fn["end_line"]},
                })

        # 4. Orphan One-Sided Global Resource Tables & Atomic-Context User-Copy Hazards
        _STATIC_TBL_RE = re.compile(r"\bstatic\s+(?:ref\s+)?([A-Z][A-Z0-9_]{3,})\b")
        _USER_COPY_RE = re.compile(r"\b(vm_read|vm_write|vm_read_slice|vm_write_slice|copy_to_user|copy_from_user)\b")
        _LOCK_ACQ_RE = re.compile(r"(\.lock\s*\(|\bacquire\s*\(|SpinNoPreempt|SpinNoIrq)")
        for mf in self.manifest_files:
            flines = self.repo_index.files.get(mf, [])
            for idx0, ln_txt in enumerate(flines):
                m_st = _STATIC_TBL_RE.search(ln_txt)
                if m_st:
                    gname = m_st.group(1)
                    ghits = self.repo_index.search_text(rf"\b{re.escape(gname)}\b", limit=25).get("hits") or []
                    win_blobs = [
                        "\n".join(self.repo_index.files[h["path"]][max(0, h["line"] - 2) : min(len(self.repo_index.files[h["path"]]), h["line"] + 12)])
                        for h in ghits if h["path"] in self.repo_index.files
                    ]
                    has_ins = any(any(k in wb for k in (".insert(", ".add(", ".push(", ".alloc(")) for wb in win_blobs)
                    has_rem = any(any(k in wb for k in (".remove(", ".free(", ".dealloc(", ".pop(", ".clear(", ".take(")) for wb in win_blobs)
                    if has_ins and not has_rem:
                        self.orphan_resources.append({
                            "symbol": gname,
                            "file": mf,
                            "start_line": max(1, idx0 + 1 - 2),
                            "end_line": min(len(flines), idx0 + 1 + 22),
                            "total_repo_refs": len(ghits),
                            "note": f"单边全局容器 `{gname}`：全仓有插入/分配操作但 `0` 次移除/释放调用（疑似永久槽位/内存泄漏）。",
                        })
            for fn in self.repo_index.file_functions.get(mf, []):
                body_lines = flines[fn["start_line"] - 1 : fn["end_line"]]
                lock_live = False
                for rel_i, bln in enumerate(body_lines):
                    s_bln = bln.strip()
                    if s_bln.startswith(("//", "/*", "*")):
                        continue
                    abs_ln = fn["start_line"] + rel_i
                    has_lck = bool(_LOCK_ACQ_RE.search(bln))
                    has_ucp = bool(_USER_COPY_RE.search(bln))
                    if "drop(" in bln or "release(" in bln:
                        lock_live = False
                    if has_lck and ("let " in bln or "acquire(" in bln):
                        lock_live = True
                    if has_ucp and (has_lck or lock_live):
                        self.atomic_hazards.append({
                            "file": mf,
                            "function": fn["name"],
                            "line": abs_ln,
                            "start_line": max(fn["start_line"], abs_ln - 8),
                            "end_line": min(fn["end_line"], abs_ln + 8),
                            "note": f"原子上下文风险 `{mf}:{abs_ln}` (`{fn['name']}`)：持锁或临时锁守卫存活期间执行用户态内存拷贝（缺页异常可致死锁/内核崩溃）。",
                        })
                        break

    def query_relations(self, query: str = "", kind: str = "all", cursor: int = 0, limit: int = 15) -> dict[str, Any]:
        """Paginated relational query API shared with Strong Single-Agent baseline."""
        q = (query or "").strip().lower()
        rows: list[dict[str, Any]] = []

        if kind in ("all", "vertical"):
            for vc in self.vertical_chains:
                blob = f"{vc['chain_id']} {' '.join(vc['distinct_files'])} {' '.join(x['name'] for x in vc['hop1_forwarders'] + vc['hop2_backends'])}".lower()
                if not q or q in blob:
                    rows.append({"relation_kind": "vertical_chain", **vc})
        if kind in ("all", "peers", "peer"):
            for pg in self.peer_groups:
                blob = f"{pg['group_id']} {pg['interface']} {pg['method']} {' '.join(m['file'] + ':' + m['impl_type'] for m in pg['members'])}".lower()
                if not q or q in blob:
                    rows.append({"relation_kind": "peer_group", **pg})
        if kind in ("all", "lifecycle"):
            for lp in self.lifecycle_pairs:
                blob = f"{lp['pair_id']} {lp['owner_type']} {' '.join(lp['shared_fields'])} {lp['acquire']['file']} {lp['release']['file']}".lower()
                if not q or q in blob:
                    rows.append({"relation_kind": "lifecycle_pair", **lp})
            for orp in self.orphan_resources:
                if not q or q in f"{orp['symbol']} {orp['file']}".lower():
                    rows.append({"relation_kind": "orphan_resource_no_release", **orp})
            for ah in self.atomic_hazards:
                if not q or q in f"{ah['function']} {ah['file']}".lower():
                    rows.append({"relation_kind": "lock_across_user_copy_hazard", **ah})
        if kind in ("callers", "callees") and query:
            sym_res = self.repo_index.search_symbol(query, kind="caller" if kind == "callers" else "def", limit=limit, cursor=cursor)
            return {"relation_kind": kind, **sym_res}

        page = rows[cursor : cursor + limit]
        return {
            "total_hits": len(rows),
            "cursor": cursor,
            "next_cursor": (cursor + limit) if (cursor + limit) < len(rows) else None,
            "relations": page,
        }

    def build_multi_view_units(
        self,
        *,
        max_lines_per_unit: int = 560,
        max_vertical_units: int = 6,
        max_peer_units: int = 4,
        max_lifecycle_units: int = 4,
        clean_base_shards: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Pack Vertical, Peer, Lifecycle, and Residual units achieving 100% deterministic manifest line coverage."""
        units: list[dict[str, Any]] = []
        delivered_lines: dict[str, set[int]] = {f: set() for f in self.manifest_files}

        def _coalesce_spans(raw_spans: list[tuple[str, int, int, str]]) -> tuple[list[dict[str, Any]], int]:
            by_file: dict[str, list[tuple[int, int, str]]] = defaultdict(list)
            for f, s, e, tag in raw_spans:
                if f not in self.manifest_set:
                    continue
                total_f = len(self.repo_index.files[f])
                lo = max(1, int(s))
                hi = min(total_f, int(e))
                if hi >= lo:
                    by_file[f].append((lo, hi, tag))

            merged_slices: list[dict[str, Any]] = []
            tot_lines = 0
            for f in self.manifest_files:
                if f not in by_file:
                    continue
                segs = sorted(by_file[f], key=lambda x: (x[0], x[1]))
                cur_lo, cur_hi, cur_tags = segs[0][0], segs[0][1], [segs[0][2]]
                for lo, hi, tg in segs[1:]:
                    if lo <= cur_hi + 5:
                        cur_hi = max(cur_hi, hi)
                        if tg not in cur_tags:
                            cur_tags.append(tg)
                    else:
                        merged_slices.append({"path": f, "start_line": cur_lo, "end_line": cur_hi, "tags": cur_tags})
                        tot_lines += cur_hi - cur_lo + 1
                        cur_lo, cur_hi, cur_tags = lo, hi, [tg]
                merged_slices.append({"path": f, "start_line": cur_lo, "end_line": cur_hi, "tags": cur_tags})
                tot_lines += cur_hi - cur_lo + 1
            return merged_slices, tot_lines

        def _register_unit(view_kind: str, title: str, code_notes: str, spans: list[tuple[str, int, int, str]]) -> bool:
            slices, tot = _coalesce_spans(spans)
            if not slices or tot == 0:
                return False
            # Skip if >90% of lines were ALREADY co-delivered in an identical view_kind unit
            new_line_cnt = sum(
                len(set(range(s["start_line"], s["end_line"] + 1)) - delivered_lines[s["path"]])
                for s in slices
            )
            if view_kind != "residual_coverage" and new_line_cnt < 15 and len(slices) < 2:
                return False
            uid = f"unit-{len(units) + 1:02d}-{view_kind[:4]}"
            for s in slices:
                delivered_lines[s["path"]].update(range(s["start_line"], s["end_line"] + 1))
            units.append({
                "shard_id": uid,
                "view_kind": view_kind,
                "title": title,
                "code_notes": code_notes,
                "files": sorted({s["path"] for s in slices}),
                "file_ranges": slices,
                "chunks": [{"path": s["path"], "start_line": s["start_line"], "end_line": s["end_line"]} for s in slices],
                "total_lines": tot,
                "newly_covered_lines": new_line_cnt,
            })
            return True

        # 1. Vertical Contract Units (rank by number of distinct cross-layer files covered!)
        ranked_vc = sorted(
            self.vertical_chains,
            key=lambda vc: (-len(vc["distinct_files"]), -(len(vc["hop1_forwarders"]) + len(vc["hop2_backends"])), vc["chain_id"]),
        )
        vc_added = 0
        # Merge related vertical chains until `max_lines_per_unit`
        cur_vc_spans: list[tuple[str, int, int, str]] = []
        cur_vc_notes: list[str] = []
        for vc in ranked_vc:
            if vc_added >= max_vertical_units:
                break
            cand_spans: list[tuple[str, int, int, str]] = []
            ep = vc["entry"]
            cand_spans.append((ep["file"], ep["start_line"], min(ep["end_line"], ep["start_line"] + 140), f"entry:{ep['name']}"))
            for h1 in vc["hop1_forwarders"]:
                cand_spans.append((h1["file"], h1["start_line"], min(h1["end_line"], h1["start_line"] + 90), f"dispatch:{h1['name']}"))
            for h2 in vc["hop2_backends"]:
                cand_spans.append((h2["file"], h2["start_line"], min(h2["end_line"], h2["start_line"] + 90), f"backend:{h2['name']}"))

            _, test_tot = _coalesce_spans(cur_vc_spans + cand_spans)
            note = (
                f"- 纵向链 `{ep['file']}::{ep['name']}` -> "
                f"转发 {[h['file']+':'+h['name'] for h in vc['hop1_forwarders']]} -> "
                f"后端 {[h['file']+':'+h['name'] for h in vc['hop2_backends']]}"
                + (f"（清单外可查依赖：{vc['external_callees_outside_manifest']}）" if vc["external_callees_outside_manifest"] else "")
            )
            if cur_vc_spans and test_tot > max_lines_per_unit:
                if _register_unit(
                    "vertical_contract",
                    "跨层入口→分派→后端契约审计单元",
                    "【宿主结构笔记：纵向调用与参数/命令分派链（重点核查参数/标志丢失、错误码契约失配、未处理命令分支与空桩转发）】\n" + "\n".join(cur_vc_notes),
                    cur_vc_spans,
                ):
                    vc_added += 1
                cur_vc_spans = []
                cur_vc_notes = []
            _, single_tot = _coalesce_spans(cand_spans)
            if single_tot <= max_lines_per_unit + 120:
                cur_vc_spans.extend(cand_spans)
                cur_vc_notes.append(note)
        if cur_vc_spans and vc_added < max_vertical_units:
            if _register_unit(
                "vertical_contract",
                "跨层入口→分派→后端契约审计单元",
                "【宿主结构笔记：纵向调用与参数/命令分派链（重点核查参数/标志丢失、错误码契约失配、未处理命令分支与空桩转发）】\n" + "\n".join(cur_vc_notes),
                cur_vc_spans,
            ):
                vc_added += 1

        # 2. Peer Matrix Units (prioritize divergent trait/interface groups with >=2 members)
        ranked_pg = sorted(
            self.peer_groups,
            key=lambda g: (0 if g["has_divergence"] else 1, -g["member_count"], g["group_id"]),
        )
        pg_added = 0
        cur_pg_spans: list[tuple[str, int, int, str]] = []
        cur_pg_notes: list[str] = []
        for pg in ranked_pg:
            if pg_added >= max_peer_units:
                break
            cand_spans = [
                (m["file"], m["start_line"], min(m["end_line"], m["start_line"] + 95), f"peer:{m['impl_type']}::{m['name']}")
                for m in pg["members"]
            ]
            matrix_rows = [f"Peer 组 `{pg['interface']}::{pg['method']}`（成员数={pg['member_count']}，行为差异={pg['has_divergence']}）："]
            for m in pg["members"]:
                matrix_rows.append(
                    f"  * `{m['impl_type']}` ({m['file']}:{m['start_line']}-{m['end_line']}) | "
                    f"guards={m['guards']} locks={m['locks']} errs={m['errors']} stub_like={m['noop_or_stub_like']}"
                )
            _, test_tot = _coalesce_spans(cur_pg_spans + cand_spans)
            if cur_pg_spans and test_tot > max_lines_per_unit:
                if _register_unit(
                    "peer_matrix",
                    "同级 Trait/Ops 实现一致性对比单元",
                    "【宿主结构笔记：同级实现对比矩阵（重点对比各实现对同一接口的守卫检查、锁保护、阻塞/非阻塞语义、返回值与空桩退化差异）】\n" + "\n".join(cur_pg_notes),
                    cur_pg_spans,
                ):
                    pg_added += 1
                cur_pg_spans, cur_pg_notes = [], []
            _, single_tot = _coalesce_spans(cand_spans)
            if single_tot <= max_lines_per_unit + 120:
                cur_pg_spans.extend(cand_spans)
                cur_pg_notes.append("\n".join(matrix_rows))
        if cur_pg_spans and pg_added < max_peer_units:
            if _register_unit(
                "peer_matrix",
                "同级 Trait/Ops 实现一致性对比单元",
                "【宿主结构笔记：同级实现对比矩阵（重点对比各实现对同一接口的守卫检查、锁保护、阻塞/非阻塞语义、返回值与空桩退化差异）】\n" + "\n".join(cur_pg_notes),
                cur_pg_spans,
            ):
                pg_added += 1

        # 3. Lifecycle Coupling Units (prioritize cross-file pairs and pairs with shared state fields)
        ranked_lc = sorted(
            self.lifecycle_pairs,
            key=lambda lp: (0 if lp["cross_file"] else 1, -len(lp["shared_fields"]), lp["pair_id"]),
        )
        lc_added = 0
        cur_lc_spans: list[tuple[str, int, int, str]] = []
        cur_lc_notes: list[str] = []
        for lp in ranked_lc:
            if lc_added >= max_lifecycle_units:
                break
            a, r = lp["acquire"], lp["release"]
            cand_spans = [
                (a["file"], a["start_line"], min(a["end_line"], a["start_line"] + 100), f"acquire:{a['name']}"),
                (r["file"], r["start_line"], min(r["end_line"], r["start_line"] + 100), f"release:{r['name']}"),
            ]
            note = (
                f"- 生命周期对 `{lp['pair_id']}` (owner=`{lp['owner_type']}`, shared_fields={lp['shared_fields']}): "
                f"获取 `{a['file']}:{a['start_line']}-{a['end_line']}` <-> 释放/清理 `{r['file']}:{r['start_line']}-{r['end_line']}`"
            )
            _, test_tot = _coalesce_spans(cur_lc_spans + cand_spans)
            if cur_lc_spans and test_tot > max_lines_per_unit:
                if _register_unit(
                    "lifecycle_coupling",
                    "资源与状态生命周期对偶审计单元",
                    "【宿主结构笔记：获取↔释放/Drop 对偶关系（重点核查引用计数/全局表残留、关闭时对端唤醒遗漏、异常路径回滚与锁顺序）】\n" + "\n".join(cur_lc_notes),
                    cur_lc_spans,
                ):
                    lc_added += 1
                cur_lc_spans, cur_lc_notes = [], []
            _, single_tot = _coalesce_spans(cand_spans)
            if single_tot <= max_lines_per_unit + 100:
                cur_lc_spans.extend(cand_spans)
                cur_lc_notes.append(note)
        # Inject Orphan One-Sided Containers & Atomic Lock-Across-User-Copy Hazards into lifecycle/hazard unit!
        has_special_hazards = bool(self.orphan_resources or self.atomic_hazards)
        for orp in self.orphan_resources:
            cur_lc_spans.append((orp["file"], orp["start_line"], orp["end_line"], f"orphan_no_release:{orp['symbol']}"))
            cur_lc_notes.append(f"- {orp['note']}")
        for ah in self.atomic_hazards[:6]:
            cur_lc_spans.append((ah["file"], ah["start_line"], ah["end_line"], f"lock_user_copy:{ah['function']}"))
            cur_lc_notes.append(f"- {ah['note']}")
        if cur_lc_spans and (lc_added < max_lifecycle_units or has_special_hazards):
            if _register_unit(
                "lifecycle_coupling",
                "资源生命周期对偶、孤儿表泄漏与持锁跨用户态风险审计单元",
                "【宿主结构笔记：获取↔释放/Drop 对偶、零释放全局容器与持锁跨用户态拷贝风险】\n" + "\n".join(cur_lc_notes),
                cur_lc_spans,
            ):
                lc_added += 1

        # 4. Base/Residual Coverage Layer:
        # When `clean_base_shards` is provided, keep 100% intact whole-function base shards
        # for thorough single-file inspection while tagging the relational units above as
        # focused cross-file overlays.
        if clean_base_shards is not None:
            overlay_prefix = (
                "【跨文件关系叠加专项指令：单文件常规局部问题已由基础全函数分片独立负责；"
                "在本关系单元中，请专门聚焦挖掘跨文件调用契约失配、同级实现行为不一致、跨文件/孤儿表生命周期泄漏或持锁跨用户态拷贝缺陷（≤ 6 条高价值跨文件/专项候选）】\n"
            )
            overlay_units = []
            for u in units:
                u["code_notes"] = overlay_prefix + str(u.get("code_notes") or "")
                overlay_units.append(u)
            base_units: list[dict[str, Any]] = []
            for bsh in clean_base_shards:
                b_copy = dict(bsh)
                # Preserve exact `render_shard_for_prompt` formatting (no `view_kind`) for 100% parity on whole-fn base shards!
                b_copy.pop("view_kind", None)
                for ch in (bsh.get("chunks") or []):
                    if ch["path"] in self.manifest_set:
                        delivered_lines[ch["path"]].update(range(int(ch["start_line"]), int(ch["end_line"]) + 1))
                base_units.append(b_copy)
            units = base_units + overlay_units
        else:
            res_spans: list[tuple[str, int, int, str]] = []
            res_lines_acc = 0
            for f in self.manifest_files:
                total_f = len(self.repo_index.files[f])
                uncovered = sorted(set(range(1, total_f + 1)) - delivered_lines[f])
                if not uncovered:
                    continue
                blocks: list[tuple[int, int]] = []
                b_lo = b_hi = uncovered[0]
                for ln in uncovered[1:]:
                    if ln <= b_hi + 12:
                        b_hi = ln
                    else:
                        blocks.append((b_lo, b_hi))
                        b_lo = b_hi = ln
                blocks.append((b_lo, b_hi))

                for lo, hi in blocks:
                    cur = lo
                    while cur <= hi:
                        end_c = min(hi, cur + max_lines_per_unit - 1)
                        chunk_len = end_c - cur + 1
                        if res_spans and (res_lines_acc + chunk_len > max_lines_per_unit):
                            _register_unit(
                                "residual_coverage",
                                "剩余源码全覆盖闭合审计单元",
                                "【宿主结构笔记：剩余未覆盖源码块（确保清单 100% 行暴露闭合，同时检查局部逻辑缺陷、硬编码、边界错误与工程亮点）】",
                                res_spans,
                            )
                            res_spans = []
                            res_lines_acc = 0
                        res_spans.append((f, cur, end_c, "residual_full_coverage"))
                        res_lines_acc += chunk_len
                        if end_c == hi:
                            break
                        cur = end_c + 1

            if res_spans:
                _register_unit(
                    "residual_coverage",
                    "剩余源码全覆盖闭合审计单元",
                    "【宿主结构笔记：剩余未覆盖源码块（确保清单 100% 行暴露闭合，同时检查局部逻辑缺陷、硬编码、边界错误与工程亮点）】",
                    res_spans,
                )

        total_manifest_lines = sum(len(self.repo_index.files[f]) for f in self.manifest_files)
        total_delivered_unique = sum(len(s) for s in delivered_lines.values())
        missing_lines = {
            f: sorted(set(range(1, len(self.repo_index.files[f]) + 1)) - delivered_lines[f])
            for f in self.manifest_files
            if len(delivered_lines[f]) < len(self.repo_index.files[f])
        }

        co_delivery = self.evaluate_relation_codelivery(units)
        return {
            "manifest_files": self.manifest_files,
            "manifest_total_lines": total_manifest_lines,
            "delivered_unique_lines": total_delivered_unique,
            "line_coverage_ratio": round(total_delivered_unique / max(1, total_manifest_lines), 6),
            "missing_lines": missing_lines,
            "unit_counts_by_view": dict(Counter(u.get("view_kind", "clean_base") for u in units)),
            "total_units": len(units),
            "total_prompt_lines_across_units": sum(u["total_lines"] for u in units),
            "redundancy_factor": round(sum(u["total_lines"] for u in units) / max(1, total_manifest_lines), 3),
            "relation_codelivery": co_delivery,
            "shards": units,
        }

    def evaluate_relation_codelivery(self, shards_or_units: list[dict[str, Any]]) -> dict[str, Any]:
        """Compute fraction of extracted cross-file relations whose endpoints are co-delivered in >=1 unit."""
        def _unit_covers_fn(unit: dict[str, Any], fpath: str, start_ln: int, end_ln: int) -> bool:
            ranges = unit.get("file_ranges")
            if isinstance(ranges, list):
                for r in ranges:
                    if r.get("path") == fpath:
                        ov = min(int(r["end_line"]), end_ln) - max(int(r["start_line"]), start_ln) + 1
                        if ov >= min(8, end_ln - start_ln + 1):
                            return True
                return False
            if isinstance(ranges, dict) and fpath in ranges:
                r = ranges[fpath]
                lo, hi = (int(r[0]), int(r[1])) if isinstance(r, (list, tuple)) else (int(r["start_line"]), int(r["end_line"]))
                ov = min(hi, end_ln) - max(lo, start_ln) + 1
                return ov >= min(8, end_ln - start_ln + 1)
            return fpath in (unit.get("files") or [])

        vert_total = len(self.vertical_chains)
        vert_codeliv = 0
        for vc in self.vertical_chains:
            ep = vc["entry"]
            targets = [t for t in (vc["hop1_forwarders"] + vc["hop2_backends"]) if t["file"] != ep["file"]]
            if any(
                _unit_covers_fn(u, ep["file"], ep["start_line"], ep["end_line"])
                and any(_unit_covers_fn(u, t["file"], t["start_line"], t["end_line"]) for t in targets)
                for u in shards_or_units
            ):
                vert_codeliv += 1

        peer_cross = [pg for pg in self.peer_groups if len({m["file"] for m in pg["members"]}) >= 2]
        peer_codeliv = 0
        for pg in peer_cross:
            if any(
                sum(1 for m in pg["members"] if _unit_covers_fn(u, m["file"], m["start_line"], m["end_line"])) >= min(3, len(pg["members"]))
                for u in shards_or_units
            ):
                peer_codeliv += 1

        lc_cross = [lp for lp in self.lifecycle_pairs if lp["cross_file"]]
        lc_codeliv = 0
        for lp in lc_cross:
            a, r = lp["acquire"], lp["release"]
            if any(
                _unit_covers_fn(u, a["file"], a["start_line"], a["end_line"])
                and _unit_covers_fn(u, r["file"], r["start_line"], r["end_line"])
                for u in shards_or_units
            ):
                lc_codeliv += 1

        return {
            "vertical_chains_total": vert_total,
            "vertical_chains_codelivered": vert_codeliv,
            "vertical_codelivery_rate": round(vert_codeliv / max(1, vert_total), 4) if vert_total else None,
            "cross_file_peer_groups_total": len(peer_cross),
            "cross_file_peer_groups_codelivered": peer_codeliv,
            "peer_codelivery_rate": round(peer_codeliv / max(1, len(peer_cross)), 4) if peer_cross else None,
            "cross_file_lifecycle_total": len(lc_cross),
            "cross_file_lifecycle_codelivered": lc_codeliv,
            "lifecycle_codelivery_rate": round(lc_codeliv / max(1, len(lc_cross)), 4) if lc_cross else None,
        }


def render_multi_view_unit_for_prompt(repo_root: Path, repo_index: FrozenRepoIndex, unit: dict[str, Any]) -> str:
    """Render a Multi-View discovery unit (with Host Structural Code Notes + non-contiguous slices)."""
    parts = [
        f"=== 审计单元 {unit['shard_id']} [{unit['view_kind']}]：{unit['title']} ===",
        unit.get("code_notes", ""),
        "\n【本单元交付的源码区间（主发现 location 必须落入以下任一已交付区间）】",
    ]
    for sl in unit["file_ranges"]:
        rel = sl["path"]
        lo, hi = int(sl["start_line"]), int(sl["end_line"])
        tags = ",".join(sl.get("tags") or [])
        lines = repo_index.files[rel]
        sha = repo_index.file_sha256[rel][:16]
        numbered = "\n".join(f"{ln:4d}: {lines[ln - 1]}" for ln in range(lo, hi + 1))
        parts.append(f"--- FILE: {rel}:{lo}-{hi} [sha256={sha}; roles={tags}] ---\n{numbered}")
    return "\n\n".join(p for p in parts if p)
