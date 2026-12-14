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
import math
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .repo_index import FrozenRepoIndex, _CALL_TOKEN_RE, _C_KEYWORDS, _COMMON_METHOD_NAMES, _FIELD_ACCESS_RE
from .slicer import _IDENT_STOPWORDS

_LIFECYCLE_ACQUIRE_STEMS = (
    "new", "create", "open", "alloc", "allocate", "reserve", "init", "setup", "enable",
    "register", "insert", "add", "attach", "connect", "bind", "map", "lock", "acquire",
    "get", "start", "arm", "spawn", "fork", "clone",
)
_LIFECYCLE_RELEASE_STEMS = (
    "drop", "destroy", "delete", "close", "free", "deinit", "cleanup", "teardown", "cancel",
    "reset", "disable", "unregister", "remove", "del", "detach", "disconnect", "unbind",
    "unmap", "unlock", "release", "put", "stop", "disarm", "exit", "clear",
)
_GUARD_PAT = re.compile(r"\b(?:if|match|ensure!|ok_or|ok_or_else|map_err|return\s+Err|return\s+-E[A-Z0-9_]+)\b")
_ERR_CODE_PAT = re.compile(r"\b(?:AxError::[A-Za-z0-9_]+|LinuxError::[A-Za-z0-9_]+|E[A-Z]{2,12})\b")
_LOCK_PAT = re.compile(r"\.(?:lock|read|write|try_lock)\s*\(|\b(?:acquire|release|push_off|pop_off|spin_lock|mutex_lock)\b")
_PERM_MODE_PAT = re.compile(
    r"\b(?:S_ISUID|S_ISGID|S_ISVTX|CAP_[A-Z_]+|euid|egid|fsuid|supplementary_groups|NodePermission|can_write|can_read|check_perm|capable)\b"
)
_USER_PTR_PAT = re.compile(
    r"\b(?:vm_read|vm_write|vm_read_slice|vm_write_slice|copyin|copyout|copy_to_user|copy_from_user|nullable|UserPtr|VmPtr|VmMutPtr)\b"
)
_DOMAIN_OBJECT_TYPES = (
    "NodePermission", "FsContext", "FileFlags", "OpenFlags", "Termios", "VfsNodeOps",
    "Inode", "PollEvents", "SpecialNode", "SigSet",
)
_OP_ROLE_MUTATE_STEMS = ("set", "chmod", "chown", "create", "mkdir", "mknod", "unlink", "link", "rename", "write", "trunc", "open", "ioctl", "update", "modify")
_OP_ROLE_READ_STEMS = ("get", "read", "stat", "lookup", "poll", "check", "can_", "is_", "resolve")


def _sha256_str(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _infer_op_role(fn_name: str) -> str:
    low = fn_name.lower()
    if any(k in low for k in _OP_ROLE_MUTATE_STEMS):
        return "mutate"
    if any(k in low for k in _OP_ROLE_READ_STEMS):
        return "inspect"
    return "other"


def _fn_body_summary(lines: list[str], fn: dict[str, Any]) -> dict[str, Any]:
    lo = max(1, int(fn["start_line"]))
    hi = min(len(lines), int(fn["end_line"]))
    seg = lines[lo - 1 : hi]
    body = "\n".join(seg)
    sig = seg[0].strip() if seg else fn["name"]
    loc = max(1, hi - lo + 1)
    guards = len(_GUARD_PAT.findall(body))
    errs = sorted(set(_ERR_CODE_PAT.findall(body)))[:6]
    locks = len(_LOCK_PAT.findall(body))
    perm_checks = len(_PERM_MODE_PAT.findall(body))
    user_checks = len(_USER_PTR_PAT.findall(body))
    is_noop_like = (loc <= 6) and (
        "Ok(0)" in body or "Ok(())" in body or "todo!" in body
        or "unimplemented!" in body or "ENOSYS" in body or "Unsupported" in body
    )
    return {
        "signature": sig[:110],
        "lines": loc,
        "op_role": _infer_op_role(fn["name"]),
        "guards": guards,
        "guards_per_10loc": round(guards * 10.0 / loc, 3),
        "errors": errs,
        "locks": locks,
        "locks_per_10loc": round(locks * 10.0 / loc, 3),
        "perm_checks": perm_checks,
        "user_ptr_checks": user_checks,
        "noop_or_stub_like": is_noop_like,
    }


def compute_peer_deviance_profile(
    members: list[dict[str, Any]],
    *,
    min_support_ratio: float = 0.65,
    laplace_alpha: float = 0.5,
) -> dict[str, Any]:
    """Compute length-normalized, leave-one-out smoothed information-theoretic deviance scores.

    Follows Engler et al. (SOSP'01), APISan (USENIX Sec'16), CRIX (USENIX Sec'19), and
    BugAuditor (USENIX Sec'26) defensive-handling inconsistency oracles while guarding
    against small-group instability via:
      1. Operation-role awareness and LOC-normalized guard/lock densities (`*_per_10loc`).
      2. Leave-one-out Beta/Laplace smoothed feature belief `p_{k,-m}` with an explicit
         minimum-support rule (`|G| >= 3` and `c_{k,-m} >= max(2, ceil(0.65*(|G|-1)))`)
         before flagging a missing majority defensive check.
      3. Robust MAD-scaled guard-density deficit (`max(0, median - x) / (1.4826*MAD + eps)`).
    """
    n = len(members)
    if n < 2:
        return {"has_divergence": False, "max_deviance_score": 0.0, "deviant_members": [], "feature_beliefs": {}}

    feature_extractors: tuple[tuple[str, Any], ...] = (
        ("has_guard", lambda m: int(m.get("guards", 0) > 0)),
        ("has_lock", lambda m: int(m.get("locks", 0) > 0)),
        ("has_error_return", lambda m: int(len(m.get("errors") or []) > 0)),
        ("has_perm_or_mode_check", lambda m: int(m.get("perm_checks", 0) > 0)),
        ("has_user_ptr_check", lambda m: int(m.get("user_ptr_checks", 0) > 0)),
        ("is_non_stub", lambda m: int(not bool(m.get("noop_or_stub_like")))),
    )

    # Precompute binary defensive vectors and LOC-normalized guard densities.
    feat_matrix: dict[str, list[int]] = {
        fname: [fn(m) for m in members] for fname, fn in feature_extractors
    }
    guard_dens = [float(m.get("guards_per_10loc", 0.0)) for m in members]
    sorted_gd = sorted(guard_dens)
    mid = n // 2
    med_gd = sorted_gd[mid] if (n % 2 == 1) else 0.5 * (sorted_gd[mid - 1] + sorted_gd[mid])
    abs_devs = sorted(abs(x - med_gd) for x in guard_dens)
    mad_gd = abs_devs[mid] if (n % 2 == 1) else 0.5 * (abs_devs[mid - 1] + abs_devs[mid])
    scale_gd = max(0.5, 1.4826 * mad_gd)

    feature_beliefs: dict[str, dict[str, float]] = {}
    for fname, vec in feat_matrix.items():
        p = sum(vec) / n
        ent = 0.0
        if 0.0 < p < 1.0:
            ent = -(p * math.log2(p) + (1.0 - p) * math.log2(1.0 - p))
        feature_beliefs[fname] = {"frequency": round(p, 4), "entropy_bits": round(ent, 4)}

    min_other_support = max(2, math.ceil(min_support_ratio * (n - 1))) if n >= 3 else 2
    deviant_members: list[dict[str, Any]] = []
    max_dev = 0.0

    for idx, m in enumerate(members):
        missing_checks: list[str] = []
        info_surprise = 0.0
        if n >= 3:
            for fname, vec in feat_matrix.items():
                if vec[idx] == 0:
                    other_pos = sum(vec) - vec[idx]
                    if other_pos >= min_other_support:
                        p_loo = (other_pos + laplace_alpha) / ((n - 1) + 2.0 * laplace_alpha)
                        info_surprise += -math.log2(max(1e-6, 1.0 - p_loo))
                        missing_checks.append(fname)
        # Robust one-sided guard-density deficit (only flags abnormally under-guarded peers).
        gd_deficit = max(0.0, (med_gd - guard_dens[idx]) / scale_gd) if n >= 3 else 0.0
        stub_pen = 1.25 if (m.get("noop_or_stub_like") and any(not x.get("noop_or_stub_like") for x in members)) else 0.0
        dev_score = round(info_surprise + 0.35 * min(4.0, gd_deficit) + stub_pen, 4)
        m["deviance_score"] = dev_score
        m["missing_majority_checks"] = missing_checks
        if dev_score > max_dev:
            max_dev = dev_score
        if missing_checks or stub_pen > 0.0 or dev_score >= 1.2:
            deviant_members.append({
                "impl_type": m.get("impl_type", ""),
                "name": m.get("name", ""),
                "file": m.get("file", ""),
                "deviance_score": dev_score,
                "missing_majority_checks": missing_checks,
            })

    guard_vals = {m.get("guards", 0) > 0 for m in members}
    stub_vals = {bool(m.get("noop_or_stub_like")) for m in members}
    err_sets = {tuple(m.get("errors") or ()) for m in members}
    has_div = bool(deviant_members) or len(guard_vals) > 1 or len(stub_vals) > 1 or len(err_sets) > 1
    return {
        "has_divergence": has_div,
        "max_deviance_score": round(max_dev, 4),
        "deviant_members": sorted(deviant_members, key=lambda d: (-d["deviance_score"], d["file"], d["name"])),
        "feature_beliefs": feature_beliefs,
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

    def __init__(
        self,
        repo_index: FrozenRepoIndex,
        manifest_files: list[str],
        *,
        enable_1hop_readonly_context: bool = False,
    ) -> None:
        self.repo_index = repo_index
        self.enable_1hop_readonly_context = bool(enable_1hop_readonly_context)
        # Deterministically sort & deduplicate manifest files so relation discovery is 100% manifest-order invariant.
        self.manifest_files = sorted(dict.fromkeys(f for f in manifest_files if f in repo_index.files))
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
        out.sort(key=lambda fn: (fn["file"], int(fn["start_line"]), int(fn["end_line"]), fn["name"]))
        return out

    def _extract_calls_with_lines_in_span(
        self,
        rel: str,
        lo: int,
        hi: int,
        *,
        self_fn_name: str = "",
    ) -> dict[str, list[int]]:
        """Extract called function/method identifiers mapped to their sorted 1-based call-site line numbers.

        Excludes function declarations (`fn foo(` in Rust and header lines `ln <= lo + 3` matching
        `self_fn_name` in C/Rust) as well as line comments, so a function's own signature is never
        mistaken for a cross-file call site.
        """
        lines = self.repo_index.files.get(rel, [])
        start_idx = max(0, lo - 1)
        end_idx = min(len(lines), hi)
        by_tok: dict[str, list[int]] = {}
        for idx in range(start_idx, end_idx):
            ln = idx + 1
            code_part = re.sub(r"//.*$", "", lines[idx])
            if not code_part.strip():
                continue
            for m in _CALL_TOKEN_RE.finditer(code_part):
                tok = m.group(1)
                if tok in _C_KEYWORDS or tok in _IDENT_STOPWORDS:
                    continue
                prefix = code_part[: m.start()].rstrip()
                # Skip Rust `fn <name>(` declarations and enclosing function signature header lines.
                if re.search(r"\bfn$", prefix):
                    continue
                if self_fn_name and tok == self_fn_name and ln <= lo + 3:
                    continue
                by_tok.setdefault(tok, []).append(ln)
        return by_tok

    def _extract_calls_in_span(self, rel: str, lo: int, hi: int, *, self_fn_name: str = "") -> list[str]:
        return list(self._extract_calls_with_lines_in_span(rel, lo, hi, self_fn_name=self_fn_name).keys())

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

        def _find_1hop_external_trait_peers(tr_name: str, meth_name: str) -> list[dict[str, Any]]:
            if not self.enable_1hop_readonly_context or not tr_name:
                return []
            ext_peers: list[dict[str, Any]] = []
            for d in self.repo_index.qual_definitions.get(f"{tr_name}::{meth_name}", []):
                if d.get("kind") == "fn" and d["file"] not in self.manifest_set:
                    ext_peers.append({
                        "file": d["file"],
                        "name": d["name"],
                        "impl_type": d.get("impl_type") or Path(d["file"]).stem,
                        "start_line": int(d["start_line"]),
                        "end_line": min(int(d["end_line"]), int(d["start_line"]) + 39),
                        "tag": f"readonly_peer:{tr_name}::{meth_name}",
                    })
            ext_peers.sort(key=lambda x: (x["file"], x["start_line"]))
            return ext_peers[:2]

        seen_peer_keys: set[str] = set()
        for (tr, nm), members in sorted(by_trait_method.items()):
            ext_ro_peers = _find_1hop_external_trait_peers(tr, nm)
            if len(members) < 2 and not (len(members) == 1 and ext_ro_peers):
                continue
            summaries = [_fn_body_summary(self.repo_index.files[m["file"]], m) for m in members]
            member_rows = [
                {
                    "file": m["file"],
                    "impl_type": m.get("impl_type") or Path(m["file"]).stem,
                    "name": m["name"],
                    "start_line": m["start_line"],
                    "end_line": m["end_line"],
                    **s,
                }
                for m, s in zip(members, summaries)
            ]
            dev_prof = compute_peer_deviance_profile(member_rows)
            gid = f"peer:{tr}::{nm}"
            seen_peer_keys.add(nm)
            self.peer_groups.append({
                "group_id": gid,
                "kind": "trait_method_peers",
                "interface": tr,
                "method": nm,
                "member_count": len(member_rows),
                "has_divergence": dev_prof["has_divergence"] or bool(ext_ro_peers),
                "max_deviance_score": dev_prof["max_deviance_score"],
                "deviant_members": dev_prof["deviant_members"],
                "feature_beliefs": dev_prof["feature_beliefs"],
                "members": member_rows,
                "readonly_external_peers": ext_ro_peers,
            })

        # Fallback interface-like peer methods across >=3 distinct manifest files/types (covers C vtables & untraited dispatch methods!)
        for nm, members in sorted(by_method_across_files.items()):
            if nm in seen_peer_keys:
                continue
            distinct_files = {m["file"] for m in members}
            if len(distinct_files) < 3:
                continue
            summaries = [_fn_body_summary(self.repo_index.files[m["file"]], m) for m in members]
            member_rows = [
                {
                    "file": m["file"],
                    "impl_type": m.get("impl_type") or Path(m["file"]).stem,
                    "name": m["name"],
                    "start_line": m["start_line"],
                    "end_line": m["end_line"],
                    **s,
                }
                for m, s in zip(members, summaries)
            ]
            dev_prof = compute_peer_deviance_profile(member_rows)
            self.peer_groups.append({
                "group_id": f"peer:*::{nm}",
                "kind": "cross_module_method_peers",
                "interface": "duck_or_ops",
                "method": nm,
                "member_count": len(member_rows),
                "has_divergence": dev_prof["has_divergence"],
                "max_deviance_score": dev_prof["max_deviance_score"],
                "deviant_members": dev_prof["deviant_members"],
                "feature_beliefs": dev_prof["feature_beliefs"],
                "members": member_rows,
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
                member_rows = [
                    {
                        "file": m["file"],
                        "impl_type": Path(m["file"]).stem,
                        "name": m["name"],
                        "start_line": m["start_line"],
                        "end_line": m["end_line"],
                        **s,
                    }
                    for m, s in zip(members, summaries)
                ]
                dev_prof = compute_peer_deviance_profile(member_rows)
                self.peer_groups.append({
                    "group_id": f"peer:c_ops::{op}",
                    "kind": "c_subsystem_op_peers",
                    "interface": "c_subsystem_ops",
                    "method": op,
                    "member_count": len(member_rows),
                    "has_divergence": dev_prof["has_divergence"],
                    "max_deviance_score": dev_prof["max_deviance_score"],
                    "deviant_members": dev_prof["deviant_members"],
                    "feature_beliefs": dev_prof["feature_beliefs"],
                    "members": member_rows,
                })

        # Domain-Object Operation-Conditioned Peer Groups: group handlers sharing both a domain
        # security/metadata object type AND operation role (mutate vs inspect) across >=2 functions.
        by_domain_role: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for fn in manifest_fns:
            flines = self.repo_index.files.get(fn["file"], [])
            body = "\n".join(flines[max(0, fn["start_line"] - 1) : min(len(flines), fn["end_line"])])
            role = _infer_op_role(fn["name"])
            if role == "other":
                continue
            for dtype in _DOMAIN_OBJECT_TYPES:
                if re.search(rf"\b{re.escape(dtype)}\b", body):
                    by_domain_role[(dtype, role)].append(fn)
        for (dtype, role), members in sorted(by_domain_role.items()):
            distinct_files = {m["file"] for m in members}
            # Require either cross-file siblings OR >=3 same-role handlers on a security object.
            if (len(distinct_files) < 2 and len(members) < 3) or len(members) > 10:
                continue
            summaries = [_fn_body_summary(self.repo_index.files[m["file"]], m) for m in members]
            member_rows = [
                {
                    "file": m["file"],
                    "impl_type": m.get("impl_type") or Path(m["file"]).stem,
                    "name": m["name"],
                    "start_line": m["start_line"],
                    "end_line": m["end_line"],
                    **s,
                }
                for m, s in zip(members, summaries)
            ]
            dev_prof = compute_peer_deviance_profile(member_rows)
            if not dev_prof["has_divergence"]:
                continue
            self.peer_groups.append({
                "group_id": f"peer:domain::{dtype}:{role}",
                "kind": "domain_object_peers",
                "interface": f"{dtype}({role})",
                "method": role,
                "member_count": len(member_rows),
                "has_divergence": dev_prof["has_divergence"],
                "max_deviance_score": dev_prof["max_deviance_score"],
                "deviant_members": dev_prof["deviant_members"],
                "feature_beliefs": dev_prof["feature_beliefs"],
                "members": member_rows,
            })

        # 2. Entry-to-Backend Vertical Contract Chains
        # Cross-language root parity: `sys_*` / `syscall/` dispatchers, functions invoked from external
        # syscall callers, OR any `.c` / `.h` / `.rs` manifest function with no cross-file caller inside manifest!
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
                or ext_sys_callers
                or (fn["file"].endswith((".c", ".h", ".rs")) and not in_manifest_callers)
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
            hop1_call_map = self._extract_calls_with_lines_in_span(
                ep["file"], ep["start_line"], ep["end_line"], self_fn_name=ep["name"]
            )
            hop1_by_key: dict[tuple[str, int, int, str], dict[str, Any]] = {}
            hop2_by_key: dict[tuple[str, int, int, str], dict[str, Any]] = {}
            unresolved_externals: list[str] = []
            readonly_ext_callees: list[dict[str, Any]] = []

            for cname in sorted(hop1_call_map.keys()):
                ep_call_lines = sorted(set(hop1_call_map[cname]))
                m_defs = sorted(
                    [
                        d for d in manifest_defs_by_name.get(cname, [])
                        if not (d["file"] == ep["file"] and d["start_line"] == ep["start_line"])
                    ],
                    key=lambda d: (d["file"], int(d["start_line"]), int(d["end_line"]), d["name"]),
                )
                if m_defs:
                    for md in m_defs[:4]:
                        k1 = (md["file"], int(md["start_line"]), int(md["end_line"]), md["name"])
                        if k1 not in hop1_by_key:
                            hop1_by_key[k1] = {
                                "file": md["file"],
                                "name": md["name"],
                                "impl_type": md.get("impl_type", ""),
                                "start_line": int(md["start_line"]),
                                "end_line": int(md["end_line"]),
                                "entry_callsite_lines": list(ep_call_lines),
                            }
                        else:
                            hop1_by_key[k1]["entry_callsite_lines"] = sorted(
                                set(hop1_by_key[k1]["entry_callsite_lines"]) | set(ep_call_lines)
                            )
                        # Trace hop 2 from intermediate forwarder WITH connecting call-site lines!
                        hop2_call_map = self._extract_calls_with_lines_in_span(
                            md["file"], md["start_line"], md["end_line"], self_fn_name=md["name"]
                        )
                        for c2 in sorted(hop2_call_map.keys()):
                            h1_call_lines = sorted(set(hop2_call_map[c2]))
                            m2_defs = sorted(
                                manifest_defs_by_name.get(c2, []),
                                key=lambda d: (d["file"], int(d["start_line"]), int(d["end_line"]), d["name"]),
                            )
                            for md2 in m2_defs[:5]:
                                k2 = (md2["file"], int(md2["start_line"]), int(md2["end_line"]), md2["name"])
                                if md2["file"] != ep["file"] and k2 not in hop1_by_key:
                                    if k2 not in hop2_by_key:
                                        hop2_by_key[k2] = {
                                            "file": md2["file"],
                                            "name": md2["name"],
                                            "impl_type": md2.get("impl_type", ""),
                                            "start_line": int(md2["start_line"]),
                                            "end_line": int(md2["end_line"]),
                                            "entry_callsite_lines": list(ep_call_lines),
                                            "hop1_callsite_lines": list(h1_call_lines),
                                            "via_hop1": {
                                                "file": md["file"],
                                                "name": md["name"],
                                                "start_line": int(md["start_line"]),
                                                "end_line": int(md["end_line"]),
                                            },
                                        }
                elif cname in self.repo_index.definitions and cname not in _COMMON_METHOD_NAMES:
                    # Defined in repo outside manifest (available on demand & optional 1-hop read-only context!)
                    ext_defs = sorted(
                        [d for d in self.repo_index.definitions[cname] if d["file"] not in self.manifest_set],
                        key=lambda d: (0 if d.get("kind") == "fn" else 1, d["file"], int(d["start_line"])),
                    )
                    if ext_defs:
                        ed0 = ext_defs[0]
                        unresolved_externals.append(f"{cname}@{ed0['file']}")
                        if self.enable_1hop_readonly_context and len(readonly_ext_callees) < 3:
                            readonly_ext_callees.append({
                                "file": ed0["file"],
                                "name": cname,
                                "start_line": int(ed0["start_line"]),
                                "end_line": min(int(ed0["end_line"]), int(ed0["start_line"]) + 41),
                                "entry_callsite_lines": list(ep_call_lines),
                                "tag": f"readonly_callee:{cname}",
                            })

            # Deterministically sort targets before bounded truncation so manifest order NEVER affects relations!
            hop1_targets = [hop1_by_key[k] for k in sorted(hop1_by_key.keys())][:5]
            hop2_targets = [hop2_by_key[k] for k in sorted(hop2_by_key.keys()) if k not in hop1_by_key][:6]

            # Require either >=1 cross-file hop inside manifest OR (when 1-hop read-only context is enabled) >=1 direct repo callee outside manifest
            cross_hops = [t for t in (hop1_targets + hop2_targets) if t["file"] != ep["file"]]
            if not cross_hops and not (self.enable_1hop_readonly_context and readonly_ext_callees):
                continue

            # Qualified, span-bearing relation ID guarantees zero collisions in `rel_universe`!
            impl_tag = ep.get("impl_type") or "_"
            chain_id = f"vert:{ep['file']}:{ep['start_line']}-{ep['end_line']}:{impl_tag}:{ep['name']}"
            self.vertical_chains.append({
                "chain_id": chain_id,
                "entry": {
                    "file": ep["file"],
                    "name": ep["name"],
                    "impl_type": ep.get("impl_type", ""),
                    "start_line": int(ep["start_line"]),
                    "end_line": int(ep["end_line"]),
                },
                "hop1_forwarders": hop1_targets,
                "hop2_backends": hop2_targets,
                "distinct_files": sorted({ep["file"]} | {t["file"] for t in cross_hops}),
                "external_callees_outside_manifest": sorted(set(unresolved_externals))[:6],
                "readonly_external_callees": readonly_ext_callees,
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

        ext_releases: list[tuple[dict[str, Any], set[str]]] = []
        ext_acquires: list[tuple[dict[str, Any], set[str]]] = []
        if self.enable_1hop_readonly_context and (acquires or releases):
            manifest_types = {fn.get("impl_type") for fn, _ in (acquires + releases) if fn.get("impl_type")}
            manifest_flds = set().union(*(flds for _, flds in (acquires + releases))) if (acquires or releases) else set()
            for rf, rf_fns in sorted(self.repo_index.file_functions.items()):
                if rf in self.manifest_set:
                    continue
                for rfn in rf_fns:
                    r_role = _classify_lifecycle_role(rfn["name"], rfn.get("impl_trait", ""))
                    if r_role not in ("acquire", "release"):
                        continue
                    same_ty = bool(rfn.get("impl_type") and rfn.get("impl_type") in manifest_types)
                    rflds = self._extract_fields_in_span(rf, rfn["start_line"], rfn["end_line"]) if (same_ty or manifest_flds) else set()
                    if not same_ty and not (rflds & manifest_flds):
                        continue
                    if r_role == "release" and len(ext_releases) < 16:
                        ext_releases.append((rfn, rflds))
                    elif r_role == "acquire" and len(ext_acquires) < 16:
                        ext_acquires.append((rfn, rflds))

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
                    "pair_id": (
                        f"life:{acq['file']}:{acq['start_line']}-{acq['end_line']}:{acq['name']}"
                        f"<->{rel_fn['file']}:{rel_fn['start_line']}-{rel_fn['end_line']}:{rel_fn['name']}"
                    ),
                    "owner_type": acq.get("impl_type") or rel_fn.get("impl_type") or "",
                    "shared_fields": shared_flds[:5],
                    "cross_file": acq["file"] != rel_fn["file"],
                    "acquire": {"file": acq["file"], "name": acq["name"], "start_line": acq["start_line"], "end_line": acq["end_line"]},
                    "release": {"file": rel_fn["file"], "name": rel_fn["name"], "start_line": rel_fn["start_line"], "end_line": rel_fn["end_line"]},
                    "readonly_counterpart": None,
                })
            # 1-hop out-of-manifest release counterpart as read-only repo context
            for ext_rel_fn, ext_rel_flds in ext_releases:
                same_owner = bool(acq.get("impl_type") and acq.get("impl_type") == ext_rel_fn.get("impl_type"))
                shared_flds = sorted(acq_flds & ext_rel_flds)
                if not same_owner and len(shared_flds) < 2:
                    continue
                key_lc = (acq["file"], acq["start_line"], ext_rel_fn["file"], ext_rel_fn["start_line"])
                if key_lc in seen_lc:
                    continue
                seen_lc.add(key_lc)
                self.lifecycle_pairs.append({
                    "pair_id": (
                        f"life_ro:{acq['file']}:{acq['start_line']}-{acq['end_line']}:{acq['name']}"
                        f"<->{ext_rel_fn['file']}:{ext_rel_fn['start_line']}:{ext_rel_fn['name']}"
                    ),
                    "owner_type": acq.get("impl_type") or ext_rel_fn.get("impl_type") or "",
                    "shared_fields": shared_flds[:5],
                    "cross_file": True,
                    "primary_manifest_role": "acquire",
                    "acquire": {"file": acq["file"], "name": acq["name"], "start_line": acq["start_line"], "end_line": acq["end_line"]},
                    "release": {
                        "file": ext_rel_fn["file"],
                        "name": ext_rel_fn["name"],
                        "start_line": int(ext_rel_fn["start_line"]),
                        "end_line": int(ext_rel_fn["end_line"]),
                        "readonly_external": True,
                    },
                    "readonly_counterpart": {
                        "role": "release",
                        "file": ext_rel_fn["file"],
                        "name": ext_rel_fn["name"],
                        "start_line": int(ext_rel_fn["start_line"]),
                        "end_line": min(int(ext_rel_fn["end_line"]), int(ext_rel_fn["start_line"]) + 41),
                        "tag": f"readonly_release:{ext_rel_fn['name']}",
                    },
                })
                break

        for rel_fn, rel_flds in releases:
            for ext_acq_fn, ext_acq_flds in ext_acquires:
                same_owner = bool(rel_fn.get("impl_type") and rel_fn.get("impl_type") == ext_acq_fn.get("impl_type"))
                shared_flds = sorted(rel_flds & ext_acq_flds)
                if not same_owner and len(shared_flds) < 2:
                    continue
                key_lc = (ext_acq_fn["file"], ext_acq_fn["start_line"], rel_fn["file"], rel_fn["start_line"])
                if key_lc in seen_lc:
                    continue
                seen_lc.add(key_lc)
                self.lifecycle_pairs.append({
                    "pair_id": (
                        f"life_ro:{ext_acq_fn['file']}:{ext_acq_fn['start_line']}:{ext_acq_fn['name']}"
                        f"<->{rel_fn['file']}:{rel_fn['start_line']}-{rel_fn['end_line']}:{rel_fn['name']}"
                    ),
                    "owner_type": rel_fn.get("impl_type") or ext_acq_fn.get("impl_type") or "",
                    "shared_fields": shared_flds[:5],
                    "cross_file": True,
                    "primary_manifest_role": "release",
                    "acquire": {
                        "file": ext_acq_fn["file"],
                        "name": ext_acq_fn["name"],
                        "start_line": int(ext_acq_fn["start_line"]),
                        "end_line": int(ext_acq_fn["end_line"]),
                        "readonly_external": True,
                    },
                    "release": {"file": rel_fn["file"], "name": rel_fn["name"], "start_line": rel_fn["start_line"], "end_line": rel_fn["end_line"]},
                    "readonly_counterpart": {
                        "role": "acquire",
                        "file": ext_acq_fn["file"],
                        "name": ext_acq_fn["name"],
                        "start_line": int(ext_acq_fn["start_line"]),
                        "end_line": min(int(ext_acq_fn["end_line"]), int(ext_acq_fn["start_line"]) + 41),
                        "tag": f"readonly_acquire:{ext_acq_fn['name']}",
                    },
                })
                break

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
                            "note": (
                                f"持锁拷贝待核实点 `{mf}:{abs_ln}` (`{fn['name']}`)：持锁或锁守卫存活期间调用用户态/缓冲区拷贝原语，"
                                "须结合底层拷贝原语实现核实其是否真实可能休眠、阻塞或触发可睡眠缺页路径（若底层为纯软件页表查表或原子内存访问则非休眠违背）。"
                            ),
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
        packing_strategy: str = "submodular",
        overlay_line_budget: int | None = None,
        total_budget_lines: int | None = None,
    ) -> dict[str, Any]:
        """Pack Vertical, Peer, Lifecycle, and Base/Residual units achieving 100% deterministic line coverage.

        Supports:
          - `packing_strategy="submodular"` (v4 default): Precomputes feasible complete-witness prompt
            bundles `u in B`, assigns each bundle its exact completely-witnessed relation set `R_u`
            (verifying BOTH connecting call-site lines AND target endpoint spans) and rendered line
            cost `c(u)` (source lines + note lines), and solves the monotone submodular Budgeted
            Maximum Coverage problem:
                max_{S subseteq B: sum_{u in S} c(u) <= B_overlay} sum_{e in U_{u in S} R_u} w(e)
            via the modified greedy algorithm `max(density_greedy, best_singleton)` (Khuller, Moss
            & Naor 1999; closed tight >= 0.405 factor proven by Tang et al., ACM POMACS /
            arXiv:2008.05391, 2021, for fixed nonnegative relation weights & additive bundle costs).
          - `packing_strategy="greedy_v3"`: Legacy v3.4 fixed-cap sequential packing for ablation.
        """
        if overlay_line_budget is None and total_budget_lines is not None:
            overlay_line_budget = total_budget_lines
        units: list[dict[str, Any]] = []
        delivered_lines: dict[str, set[int]] = {f: set() for f in self.manifest_files}
        submodular_diag: dict[str, Any] | None = None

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

        def _coalesce_readonly_spans(raw_ro_spans: list[tuple[str, int, int, str]], max_ro_lines: int = 90) -> list[dict[str, Any]]:
            if not raw_ro_spans or not self.enable_1hop_readonly_context:
                return []
            by_file: dict[str, list[tuple[int, int, str]]] = defaultdict(list)
            for f, s, e, tag in raw_ro_spans:
                if f in self.manifest_set or f not in self.repo_index.files:
                    continue
                total_f = len(self.repo_index.files[f])
                lo = max(1, int(s))
                hi = min(total_f, int(e))
                if hi >= lo:
                    by_file[f].append((lo, hi, tag))
            out_ro: list[dict[str, Any]] = []
            used_ro = 0
            for f in sorted(by_file.keys()):
                segs = sorted(by_file[f], key=lambda x: (x[0], x[1]))
                cur_lo, cur_hi, cur_tags = segs[0][0], segs[0][1], [segs[0][2]]
                for lo, hi, tg in segs[1:]:
                    if lo <= cur_hi + 4:
                        cur_hi = max(cur_hi, hi)
                        if tg not in cur_tags:
                            cur_tags.append(tg)
                    else:
                        ln_cnt = cur_hi - cur_lo + 1
                        if used_ro + ln_cnt <= max_ro_lines:
                            out_ro.append({"path": f, "start_line": cur_lo, "end_line": cur_hi, "tags": cur_tags})
                            used_ro += ln_cnt
                        cur_lo, cur_hi, cur_tags = lo, hi, [tg]
                ln_cnt = cur_hi - cur_lo + 1
                if used_ro + ln_cnt <= max_ro_lines:
                    out_ro.append({"path": f, "start_line": cur_lo, "end_line": cur_hi, "tags": cur_tags})
                    used_ro += ln_cnt
            return out_ro

        def _register_unit(
            view_kind: str,
            title: str,
            code_notes: str,
            spans: list[tuple[str, int, int, str]],
            ro_spans: list[tuple[str, int, int, str]] | None = None,
        ) -> bool:
            slices, tot = _coalesce_spans(spans)
            if not slices or tot == 0:
                return False
            ro_slices = _coalesce_readonly_spans(ro_spans or [])
            new_line_cnt = sum(
                len(set(range(s["start_line"], s["end_line"] + 1)) - delivered_lines[s["path"]])
                for s in slices
            )
            if view_kind != "residual_coverage" and new_line_cnt < 15 and len(slices) < 2 and not ro_slices:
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
                "readonly_context_ranges": ro_slices,
                "readonly_context_lines": sum(int(r["end_line"]) - int(r["start_line"]) + 1 for r in ro_slices),
                "total_lines": tot,
                "newly_covered_lines": new_line_cnt,
            })
            return True

        def _fn_span_cap(fn_obj: dict[str, Any], cap: int) -> tuple[str, int, int]:
            lo = int(fn_obj["start_line"])
            hi = int(fn_obj["end_line"])
            if hi - lo + 1 <= cap:
                return fn_obj["file"], lo, hi
            return fn_obj["file"], lo, lo + cap - 1

        if packing_strategy == "submodular":
            # Build complete-witness relational universe E = {rel_id: (weight, required_fns, spans, view_kind, note)}.
            rel_universe: dict[str, dict[str, Any]] = {}

            for vc in self.vertical_chains:
                ep = vc["entry"]
                ep_f, ep_lo, ep_hi = _fn_span_cap(ep, 180)
                c_spans: list[tuple[str, int, int, str]] = [(ep_f, ep_lo, ep_hi, f"entry:{ep['name']}")]
                cross_h1_reqs: list[dict[str, Any]] = []
                cross_h2_reqs: list[dict[str, Any]] = []
                for h1 in vc["hop1_forwarders"]:
                    # Ensure connecting call-site line(s) in `entry` are actually included in `c_spans`!
                    for cln in (h1.get("entry_callsite_lines") or [])[:1]:
                        if cln > ep_hi:
                            c_spans.append((ep_f, max(ep_lo, cln - 6), min(ep["end_line"], cln + 8), f"entry_callsite:{h1['name']}"))
                    f1, l1, r1 = _fn_span_cap(h1, 120)
                    c_spans.append((f1, l1, r1, f"dispatch:{h1['name']}"))
                    if f1 != ep_f:
                        cross_h1_reqs.append({
                            "target": (f1, int(h1["start_line"]), int(h1["end_line"])),
                            "entry_callsite_lines": list(h1.get("entry_callsite_lines") or []),
                        })
                for h2 in vc["hop2_backends"]:
                    for cln in (h2.get("entry_callsite_lines") or [])[:1]:
                        if cln > ep_hi:
                            c_spans.append((ep_f, max(ep_lo, cln - 6), min(ep["end_line"], cln + 8), f"entry_callsite:{h2['name']}"))
                    via = h2.get("via_hop1")
                    if via:
                        vf, vlo, vhi = _fn_span_cap(via, 120)
                        c_spans.append((vf, vlo, vhi, f"bridge:{via['name']}"))
                        for bcln in (h2.get("hop1_callsite_lines") or [])[:1]:
                            if bcln > vhi:
                                c_spans.append((vf, max(vlo, bcln - 6), min(via["end_line"], bcln + 8), f"bridge_callsite:{h2['name']}"))
                    f2, l2, r2 = _fn_span_cap(h2, 120)
                    c_spans.append((f2, l2, r2, f"backend:{h2['name']}"))
                    if f2 != ep_f:
                        cross_h2_reqs.append({
                            "target": (f2, int(h2["start_line"]), int(h2["end_line"])),
                            "entry_callsite_lines": list(h2.get("entry_callsite_lines") or []),
                            "via_hop1": (via["file"], int(via["start_line"]), int(via["end_line"])) if via else None,
                            "hop1_callsite_lines": list(h2.get("hop1_callsite_lines") or []),
                        })
                ro_vc_spans = [
                    (rc["file"], int(rc["start_line"]), int(rc["end_line"]), str(rc.get("tag") or "readonly_callee"))
                    for rc in (vc.get("readonly_external_callees") or [])
                ]
                ro_vc_reqs = [
                    {
                        "target": (rc["file"], int(rc["start_line"]), int(rc["end_line"])),
                        "entry_callsite_lines": list(rc.get("entry_callsite_lines") or []),
                    }
                    for rc in (vc.get("readonly_external_callees") or [])
                ]
                for rc in (vc.get("readonly_external_callees") or []):
                    for cln in (rc.get("entry_callsite_lines") or [])[:1]:
                        if cln > ep_hi:
                            c_spans.append((ep_f, max(ep_lo, cln - 6), min(ep["end_line"], cln + 8), f"entry_callsite:{rc['name']}"))
                note = (
                    f"- 纵向链 `{ep['file']}::{ep['name']}` -> "
                    f"转发 {[h['file']+':'+h['name'] for h in vc['hop1_forwarders']]} -> "
                    f"后端 {[h['file']+':'+h['name'] for h in vc['hop2_backends']]}"
                    + (f"（清单外可查依赖：{vc['external_callees_outside_manifest']}）" if vc["external_callees_outside_manifest"] else "")
                )
                w = 1.0 + 0.35 * max(0, len(vc["distinct_files"]) - 1) + 0.15 * min(4, len(vc["hop2_backends"])) + (0.25 if ro_vc_spans else 0.0)
                rid = vc["chain_id"]
                if rid in rel_universe:
                    raise ValueError(f"Duplicate vertical relation ID in rel_universe: {rid}")
                rel_universe[rid] = {
                    "rel_id": rid,
                    "view_kind": "vertical_contract",
                    "weight": round(w, 4),
                    "entry": (ep_f, int(ep["start_line"]), int(ep["end_line"])),
                    "cross_h1_reqs": cross_h1_reqs,
                    "cross_h2_reqs": cross_h2_reqs,
                    "ro_callee_reqs": ro_vc_reqs,
                    "spans": c_spans,
                    "ro_spans": ro_vc_spans,
                    "note": note,
                }

            for pg in self.peer_groups:
                ro_pg_peers = list(pg.get("readonly_external_peers") or [])
                if len({m["file"] for m in pg["members"]}) < 2 and pg.get("kind") != "domain_object_peers" and not ro_pg_peers:
                    continue
                c_spans = []
                req_members: list[tuple[str, int, int]] = []
                for m in pg["members"]:
                    mf, ml, mr = _fn_span_cap(m, 115)
                    c_spans.append((mf, ml, mr, f"peer:{m['impl_type']}::{m['name']}"))
                    req_members.append((mf, ml, mr))
                ro_pg_spans = [
                    (rp["file"], int(rp["start_line"]), int(rp["end_line"]), str(rp.get("tag") or "readonly_peer"))
                    for rp in ro_pg_peers
                ]
                matrix_rows = [
                    f"Peer 组 `{pg['interface']}::{pg['method']}`（成员数={pg['member_count']}，"
                    f"行为差异={pg['has_divergence']}，最大偏离度={pg.get('max_deviance_score', 0.0):.2f}）："
                ]
                for m in pg["members"]:
                    miss = m.get("missing_majority_checks") or []
                    miss_s = f" missing={miss}" if miss else ""
                    matrix_rows.append(
                        f"  * `{m['impl_type']}` ({m['file']}:{m['start_line']}-{m['end_line']}) | "
                        f"guards={m['guards']} ({m.get('guards_per_10loc', 0.0):.1f}/10L) locks={m['locks']} "
                        f"errs={m['errors']} stub_like={m['noop_or_stub_like']} dev={m.get('deviance_score', 0.0):.2f}{miss_s}"
                    )
                for rp in ro_pg_peers:
                    matrix_rows.append(
                        f"  * [只读仓参考同族] `{rp['impl_type']}` ({rp['file']}:{rp['start_line']}-{rp['end_line']})"
                    )
                w = (2.0 if pg["has_divergence"] else 0.9) + 0.5 * min(4.0, float(pg.get("max_deviance_score", 0.0)))
                if pg["group_id"] in rel_universe:
                    raise ValueError(f"Duplicate peer relation ID in rel_universe: {pg['group_id']}")
                rel_universe[pg["group_id"]] = {
                    "rel_id": pg["group_id"],
                    "view_kind": "peer_matrix",
                    "weight": round(w, 4),
                    "members_req": req_members,
                    "min_members_req": min(3, len(req_members)),
                    "spans": c_spans,
                    "ro_spans": ro_pg_spans,
                    "note": "\n".join(matrix_rows),
                }

            for lp in self.lifecycle_pairs:
                a, r = lp["acquire"], lp["release"]
                ro_cp = lp.get("readonly_counterpart")
                if ro_cp:
                    prim_fn = a if lp.get("primary_manifest_role") != "release" else r
                    pf, pl, pr = _fn_span_cap(prim_fn, 120)
                    c_spans = [(pf, pl, pr, f"lifecycle_primary:{prim_fn['name']}")]
                    ro_lp_spans = [(ro_cp["file"], int(ro_cp["start_line"]), int(ro_cp["end_line"]), str(ro_cp.get("tag") or "readonly_lifecycle"))]
                    pair_req_val = ((pf, pl, pr), (pf, pl, pr))
                    ro_pair_req_val: tuple[str, int, int] | None = (ro_cp["file"], int(ro_cp["start_line"]), int(ro_cp["end_line"]))
                    note = (
                        f"- 生命周期对（含清单外只读配对）`{lp['pair_id']}` (owner=`{lp['owner_type']}`, shared_fields={lp['shared_fields']}): "
                        f"清单内 `{prim_fn['file']}:{prim_fn['start_line']}-{prim_fn['end_line']}` <-> [只读参考 {ro_cp['role']}] `{ro_cp['file']}:{ro_cp['start_line']}-{ro_cp['end_line']}`"
                    )
                else:
                    af, al, ar = _fn_span_cap(a, 120)
                    rf, rl, rr = _fn_span_cap(r, 120)
                    c_spans = [(af, al, ar, f"acquire:{a['name']}"), (rf, rl, rr, f"release:{r['name']}")]
                    ro_lp_spans = []
                    pair_req_val = ((af, al, ar), (rf, rl, rr))
                    ro_pair_req_val = None
                    note = (
                        f"- 生命周期对 `{lp['pair_id']}` (owner=`{lp['owner_type']}`, shared_fields={lp['shared_fields']}): "
                        f"获取 `{a['file']}:{a['start_line']}-{a['end_line']}` <-> 释放/清理 `{r['file']}:{r['start_line']}-{r['end_line']}`"
                    )
                w = (2.2 if lp["cross_file"] else 0.8) + 0.25 * len(lp["shared_fields"])
                if lp["pair_id"] in rel_universe:
                    raise ValueError(f"Duplicate lifecycle relation ID in rel_universe: {lp['pair_id']}")
                rel_universe[lp["pair_id"]] = {
                    "rel_id": lp["pair_id"],
                    "view_kind": "lifecycle_coupling",
                    "weight": round(w, 4),
                    "pair_req": pair_req_val,
                    "ro_pair_req": ro_pair_req_val,
                    "spans": c_spans,
                    "ro_spans": ro_lp_spans,
                    "note": note,
                }

            for idx_o, orp in enumerate(self.orphan_resources):
                rid = f"hazard:orphan:{orp['symbol']}:{idx_o}"
                sp = (orp["file"], orp["start_line"], orp["end_line"], f"orphan_no_release:{orp['symbol']}")
                rel_universe[rid] = {
                    "rel_id": rid,
                    "view_kind": "lifecycle_coupling",
                    "weight": 3.0,
                    "hazard_span": (orp["file"], orp["start_line"], orp["end_line"]),
                    "spans": [sp],
                    "note": f"- {orp['note']}",
                }
            for idx_a, ah in enumerate(self.atomic_hazards[:8]):
                rid = f"hazard:atomic:{ah['file']}:{ah['line']}:{idx_a}"
                sp = (ah["file"], ah["start_line"], ah["end_line"], f"lock_user_copy:{ah['function']}")
                rel_universe[rid] = {
                    "rel_id": rid,
                    "view_kind": "lifecycle_coupling",
                    "weight": 2.6,
                    "hazard_span": (ah["file"], ah["start_line"], ah["end_line"]),
                    "spans": [sp],
                    "note": f"- {ah['note']}",
                }

            def _bundle_witnesses(
                slices: list[dict[str, Any]],
                cand_rel_ids: list[str] | None = None,
                ro_spans_raw: list[tuple[str, int, int, str]] | None = None,
            ) -> set[str]:
                """Return the exact set R_u of relations COMPLETELY witnessed by `slices` (+ `ro_spans_raw` for 1-hop external refs)."""
                def _cov(fp: str, lo: int, hi: int, min_req: int = 8) -> bool:
                    req_lines = min(min_req, max(1, hi - lo + 1))
                    for sl in slices:
                        if sl["path"] == fp:
                            ov = min(int(sl["end_line"]), hi) - max(int(sl["start_line"]), lo) + 1
                            if ov >= req_lines:
                                return True
                    return False

                def _cov_ro(fp: str, lo: int, hi: int, min_req: int = 8) -> bool:
                    if not ro_spans_raw:
                        return False
                    req_lines = min(min_req, max(1, hi - lo + 1))
                    for rf, rlo, rhi, _rtag in ro_spans_raw:
                        if rf == fp:
                            ov = min(int(rhi), hi) - max(int(rlo), lo) + 1
                            if ov >= req_lines:
                                return True
                    return False

                def _cov_any_line(fp: str, line_nos: list[int]) -> bool:
                    if not line_nos:
                        return True
                    for ln in line_nos:
                        for sl in slices:
                            if sl["path"] == fp and int(sl["start_line"]) <= ln <= int(sl["end_line"]):
                                return True
                    return False

                witnessed: set[str] = set()
                check_ids = cand_rel_ids if cand_rel_ids is not None else list(rel_universe.keys())
                for rid in check_ids:
                    rinfo = rel_universe[rid]
                    vk = rinfo["view_kind"]
                    if vk == "vertical_contract":
                        ef, elo, ehi = rinfo["entry"]
                        if not _cov(ef, elo, ehi, min_req=6):
                            continue
                        h1_ok = any(
                            _cov_any_line(ef, req["entry_callsite_lines"])
                            and _cov(req["target"][0], req["target"][1], req["target"][2], min_req=8)
                            for req in rinfo.get("cross_h1_reqs", [])
                        )
                        h2_ok = any(
                            _cov_any_line(ef, req["entry_callsite_lines"])
                            and (
                                req["via_hop1"] is None
                                or (
                                    _cov(req["via_hop1"][0], req["via_hop1"][1], req["via_hop1"][2], min_req=6)
                                    and _cov_any_line(req["via_hop1"][0], req["hop1_callsite_lines"])
                                )
                            )
                            and _cov(req["target"][0], req["target"][1], req["target"][2], min_req=8)
                            for req in rinfo.get("cross_h2_reqs", [])
                        )
                        ro_ok = any(
                            _cov_any_line(ef, req["entry_callsite_lines"])
                            and _cov_ro(req["target"][0], req["target"][1], req["target"][2], min_req=8)
                            for req in rinfo.get("ro_callee_reqs", [])
                        )
                        if h1_ok or h2_ok or ro_ok:
                            witnessed.add(rid)
                    elif vk == "peer_matrix":
                        hits = sum(1 for mf, mlo, mhi in rinfo["members_req"] if _cov(mf, mlo, mhi))
                        if hits >= rinfo["min_members_req"]:
                            witnessed.add(rid)
                    elif "pair_req" in rinfo:
                        (af, alo, ahi), (rf, rlo, rhi) = rinfo["pair_req"]
                        ro_pr = rinfo.get("ro_pair_req")
                        if ro_pr is not None:
                            if _cov(af, alo, ahi) and _cov_ro(ro_pr[0], ro_pr[1], ro_pr[2]):
                                witnessed.add(rid)
                        elif _cov(af, alo, ahi) and _cov(rf, rlo, rhi):
                            witnessed.add(rid)
                    elif "hazard_span" in rinfo:
                        hf, hlo, hhi = rinfo["hazard_span"]
                        if _cov(hf, hlo, hhi):
                            witnessed.add(rid)
                return witnessed

            # Precompute feasible complete-witness candidate bundles B grouped by view kind.
            # Overlap-aware bundling packs relations sharing files/dispatchers first to amortize line cost.
            candidate_bundles: list[dict[str, Any]] = []
            view_meta = {
                "vertical_contract": (
                    "跨层入口→分派→后端契约审计单元",
                    "【宿主结构笔记：纵向调用与参数/命令分派链（重点核查参数/标志丢失、错误码契约失配、未处理命令分支与空桩转发）】",
                ),
                "peer_matrix": (
                    "同级 Trait/Ops 与领域对象一致性对比单元",
                    "【宿主结构笔记：同级与领域对象实现对比矩阵（含去一法信息论偏离度与缺失多数守卫提示，重点对比守卫、权限、锁、返回值与空桩差异）】",
                ),
                "lifecycle_coupling": (
                    "资源生命周期对偶、孤儿表泄漏与持锁跨用户态风险审计单元",
                    "【宿主结构笔记：获取↔释放/Drop 对偶、零释放全局容器与持锁跨用户态拷贝风险】",
                ),
            }

            for vk in ("vertical_contract", "peer_matrix", "lifecycle_coupling"):
                vk_rels = [r for r in rel_universe.values() if r["view_kind"] == vk]
                if not vk_rels:
                    continue
                # Build overlap-affinity packed bundles covering ALL feasible relations in `vk_rels`.
                remaining_ids = [r["rel_id"] for r in sorted(vk_rels, key=lambda x: (-x["weight"], x["rel_id"]))]
                unassigned = set(remaining_ids)
                while unassigned:
                    # Seed new bundle with highest-weight unassigned relation that fits.
                    seed_id = next((rid for rid in remaining_ids if rid in unassigned), None)
                    if seed_id is None:
                        break
                    unassigned.remove(seed_id)
                    seed_r = rel_universe[seed_id]
                    cur_spans = list(seed_r["spans"])
                    cur_ro_spans = list(seed_r.get("ro_spans") or [])
                    cur_notes = [seed_r["note"]]
                    cur_slices, cur_tot = _coalesce_spans(cur_spans)
                    if cur_tot > max_lines_per_unit + 140 and cur_spans:
                        # Proportionally cap individual spans in a giant single relation so it stays feasible.
                        per_cap = max(35, (max_lines_per_unit - 40) // max(1, len(cur_spans)))
                        cur_spans = [
                            (f, lo, min(hi, lo + per_cap - 1), tag)
                            for f, lo, hi, tag in cur_spans
                        ]
                        cur_slices, cur_tot = _coalesce_spans(cur_spans)
                    if cur_tot > max_lines_per_unit + 180 or not cur_slices:
                        continue
                    # Greedily add unassigned relations with highest weight / incremental-line-cost ratio!
                    while unassigned:
                        best_add: tuple[float, float, str, list[dict[str, Any]], int] | None = None
                        for cand_id in sorted(unassigned):
                            cr = rel_universe[cand_id]
                            test_slices, test_tot = _coalesce_spans(cur_spans + cr["spans"])
                            if test_tot > max_lines_per_unit:
                                continue
                            inc_lines = max(1, test_tot - cur_tot)
                            ratio = cr["weight"] / inc_lines
                            if best_add is None or (ratio, cr["weight"]) > (best_add[0], best_add[1]):
                                best_add = (ratio, cr["weight"], cand_id, test_slices, test_tot)
                        if best_add is None:
                            break
                        _, _, add_id, cur_slices, cur_tot = best_add
                        unassigned.remove(add_id)
                        cur_spans.extend(rel_universe[add_id]["spans"])
                        cur_ro_spans.extend(rel_universe[add_id].get("ro_spans") or [])
                        cur_notes.append(rel_universe[add_id]["note"])

                    # Complete-witness credit set R_u over same-view relations (exact set cover ground truth!).
                    witnessed_ids = _bundle_witnesses(cur_slices, remaining_ids, ro_spans_raw=cur_ro_spans)
                    title_s, note_hdr = view_meta[vk]
                    rendered_notes = note_hdr + "\n" + "\n".join(cur_notes)
                    note_line_cost = max(2, len(rendered_notes.splitlines()))
                    candidate_bundles.append({
                        "bundle_id": f"bundle-{len(candidate_bundles) + 1:02d}-{vk[:4]}",
                        "view_kind": vk,
                        "title": title_s,
                        "code_notes": rendered_notes,
                        "spans": cur_spans,
                        "ro_spans": cur_ro_spans,
                        "slices": cur_slices,
                        "source_lines": cur_tot,
                        "rendered_cost": cur_tot + note_line_cost,
                        "witnessed_relations": witnessed_ids,
                    })

            # Solve provably monotone submodular Budgeted Maximum Coverage over candidate_bundles!
            if overlay_line_budget is None:
                # Default budget scales naturally with configured unit caps (plus gentle redundancy floor
                # so dense cross-layer repos aren't arbitrarily clipped at 6 units while staying bounded).
                cap_budget = (max_vertical_units + max_peer_units + max_lifecycle_units) * max_lines_per_unit
                manifest_loc = sum(len(self.repo_index.files[f]) for f in self.manifest_files)
                if clean_base_shards is not None and self.enable_1hop_readonly_context:
                    # Base shards already deliver 100% whole-function coverage; keep relational overlay budget
                    # compact so Stage-1 + Stage-2 stays inside the uniform 64-request budget envelope.
                    eff_budget = min(cap_budget, max(max_lines_per_unit * 2, int(0.85 * manifest_loc)))
                else:
                    eff_budget = max(cap_budget, int(1.15 * manifest_loc))
            else:
                eff_budget = int(overlay_line_budget)

            rel_weights = {rid: float(r["weight"]) for rid, r in rel_universe.items()}
            selected_bundles, submodular_diag = solve_submodular_multiview_cover(
                candidate_bundles,
                rel_weights,
                budget=eff_budget,
            )
            if clean_base_shards is not None and self.enable_1hop_readonly_context and len(selected_bundles) > 3:
                diverse_top: list[dict[str, Any]] = []
                seen_vk: set[str] = set()
                for b in selected_bundles:
                    if b["view_kind"] not in seen_vk:
                        diverse_top.append(b)
                        seen_vk.add(b["view_kind"])
                        if len(diverse_top) == 3:
                            break
                if len(diverse_top) < 3:
                    for b in selected_bundles:
                        if b not in diverse_top:
                            diverse_top.append(b)
                            if len(diverse_top) == 3:
                                break
                submodular_diag["pre_cap_selected_bundles"] = len(selected_bundles)
                selected_bundles = diverse_top
                submodular_diag["selected_bundles"] = len(selected_bundles)
            submodular_diag["relation_universe_size"] = len(rel_universe)
            submodular_diag["total_candidate_cost_lines"] = sum(int(b["rendered_cost"]) for b in candidate_bundles)
            submodular_diag["budget_binding"] = sum(int(b["rendered_cost"]) for b in candidate_bundles) > eff_budget
            for b in selected_bundles:
                _register_unit(b["view_kind"], b["title"], b["code_notes"], b["spans"], ro_spans=b.get("ro_spans"))
        else:
            # Legacy v3.4 fixed-cap sequential greedy packing (preserved for direct controlled ablation).
            ranked_vc = sorted(
                self.vertical_chains,
                key=lambda vc: (-len(vc["distinct_files"]), -(len(vc["hop1_forwarders"]) + len(vc["hop2_backends"])), vc["chain_id"]),
            )
            vc_added = 0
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

            ranked_pg = sorted(
                self.peer_groups,
                key=lambda g: (0 if g["has_divergence"] else 1, -float(g.get("max_deviance_score", 0.0)), -g["member_count"], g["group_id"]),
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
                if lp.get("readonly_counterpart"):
                    continue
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
            "packing_strategy": packing_strategy,
            "submodular_diagnostics": submodular_diag,
            "unit_counts_by_view": dict(Counter(u.get("view_kind", "clean_base") for u in units)),
            "total_units": len(units),
            "total_prompt_lines_across_units": sum(u["total_lines"] for u in units),
            "redundancy_factor": round(sum(u["total_lines"] for u in units) / max(1, total_manifest_lines), 3),
            "relation_codelivery": co_delivery,
            "shards": units,
        }

    def evaluate_relation_codelivery(self, shards_or_units: list[dict[str, Any]]) -> dict[str, Any]:
        """Compute exact fraction of extracted cross-file relations co-delivered in >=1 unit.

        Strictly inspects exact delivered line ranges (`file_ranges` OR `chunks` on clean base
        shards) AND verifies connecting call-site lines for vertical contract chains — NEVER
        over-crediting an entire file or disconnected endpoints!
        """
        def _unit_ranges_for_file(unit: dict[str, Any], fpath: str) -> list[tuple[int, int]]:
            ranges = unit.get("file_ranges")
            if isinstance(ranges, list) and ranges:
                return [(int(r["start_line"]), int(r["end_line"])) for r in ranges if r.get("path") == fpath]
            if isinstance(ranges, dict) and ranges:
                if fpath not in ranges:
                    return []
                r = ranges[fpath]
                lo, hi = (int(r[0]), int(r[1])) if isinstance(r, (list, tuple)) else (int(r["start_line"]), int(r["end_line"]))
                return [(lo, hi)]
            chunks = unit.get("chunks")
            if isinstance(chunks, list) and chunks:
                return [(int(ch["start_line"]), int(ch["end_line"])) for ch in chunks if ch.get("path") == fpath]
            return []

        def _unit_readonly_ranges_for_file(unit: dict[str, Any], fpath: str) -> list[tuple[int, int]]:
            ro_ranges = unit.get("readonly_context_ranges")
            if isinstance(ro_ranges, list) and ro_ranges:
                return [(int(r["start_line"]), int(r["end_line"])) for r in ro_ranges if r.get("path") == fpath]
            return []

        def _unit_covers_fn(
            unit: dict[str, Any],
            fpath: str,
            start_ln: int,
            end_ln: int,
            min_req: int = 8,
            *,
            readonly_only: bool = False,
        ) -> bool:
            req = min(min_req, max(1, end_ln - start_ln + 1))
            segs = _unit_readonly_ranges_for_file(unit, fpath) if readonly_only else _unit_ranges_for_file(unit, fpath)
            for lo, hi in segs:
                if min(hi, end_ln) - max(lo, start_ln) + 1 >= req:
                    return True
            return False

        def _unit_covers_endpoint(unit: dict[str, Any], ep_info: dict[str, Any], min_req: int = 8) -> bool:
            is_ext = bool(ep_info.get("readonly_external")) or (ep_info["file"] not in self.manifest_set)
            return _unit_covers_fn(
                unit,
                ep_info["file"],
                int(ep_info["start_line"]),
                int(ep_info["end_line"]),
                min_req=min_req,
                readonly_only=is_ext,
            )

        def _unit_covers_any_line(unit: dict[str, Any], fpath: str, line_nos: list[int]) -> bool:
            if not line_nos:
                return True
            segs = _unit_ranges_for_file(unit, fpath)
            for ln in line_nos:
                if any(lo <= ln <= hi for lo, hi in segs):
                    return True
            return False

        def _unit_witnesses_h1(unit: dict[str, Any], ep: dict[str, Any], h1: dict[str, Any]) -> bool:
            return (
                _unit_covers_fn(unit, ep["file"], ep["start_line"], ep["end_line"], min_req=6)
                and _unit_covers_any_line(unit, ep["file"], list(h1.get("entry_callsite_lines") or []))
                and _unit_covers_fn(unit, h1["file"], h1["start_line"], h1["end_line"], min_req=8)
            )

        def _unit_witnesses_h2(unit: dict[str, Any], ep: dict[str, Any], h2: dict[str, Any]) -> bool:
            via = h2.get("via_hop1")
            via_ok = (
                via is None
                or (
                    _unit_covers_fn(unit, via["file"], via["start_line"], via["end_line"], min_req=6)
                    and _unit_covers_any_line(unit, via["file"], list(h2.get("hop1_callsite_lines") or []))
                )
            )
            return (
                _unit_covers_fn(unit, ep["file"], ep["start_line"], ep["end_line"], min_req=6)
                and _unit_covers_any_line(unit, ep["file"], list(h2.get("entry_callsite_lines") or []))
                and via_ok
                and _unit_covers_fn(unit, h2["file"], h2["start_line"], h2["end_line"], min_req=8)
            )

        def _unit_witnesses_ro_callee(unit: dict[str, Any], ep: dict[str, Any], rc: dict[str, Any]) -> bool:
            return (
                _unit_covers_fn(unit, ep["file"], ep["start_line"], ep["end_line"], min_req=6)
                and _unit_covers_any_line(unit, ep["file"], list(rc.get("entry_callsite_lines") or []))
                and _unit_covers_fn(unit, rc["file"], int(rc["start_line"]), int(rc["end_line"]), min_req=8, readonly_only=True)
            )

        vert_total = len(self.vertical_chains)
        vert_codeliv = 0
        vert_primary_codeliv = 0
        vert_ro_codeliv = 0
        vert_full_witness = 0
        for vc in self.vertical_chains:
            ep = vc["entry"]
            h1_cross = [t for t in vc["hop1_forwarders"] if t["file"] != ep["file"]]
            h2_cross = [t for t in vc["hop2_backends"] if t["file"] != ep["file"]]
            ro_ext = list(vc.get("readonly_external_callees") or [])
            prim_hit = any(
                any(_unit_witnesses_h1(u, ep, h1) for h1 in h1_cross)
                or any(_unit_witnesses_h2(u, ep, h2) for h2 in h2_cross)
                for u in shards_or_units
            )
            ro_hit = bool(ro_ext) and any(
                any(_unit_witnesses_ro_callee(u, ep, rc) for rc in ro_ext)
                for u in shards_or_units
            )
            if prim_hit:
                vert_primary_codeliv += 1
            if ro_hit:
                vert_ro_codeliv += 1
            if prim_hit or ro_hit:
                vert_codeliv += 1
            if (h1_cross or h2_cross or ro_ext) and any(
                all(_unit_witnesses_h1(u, ep, h1) for h1 in h1_cross)
                and all(_unit_witnesses_h2(u, ep, h2) for h2 in h2_cross)
                and all(_unit_witnesses_ro_callee(u, ep, rc) for rc in ro_ext)
                for u in shards_or_units
            ):
                vert_full_witness += 1

        peer_cross = [pg for pg in self.peer_groups if len({m["file"] for m in pg["members"]}) >= 2]
        peer_codeliv = 0
        peer_full_witness = 0
        for pg in peer_cross:
            if any(
                sum(1 for m in pg["members"] if _unit_covers_fn(u, m["file"], m["start_line"], m["end_line"])) >= min(3, len(pg["members"]))
                for u in shards_or_units
            ):
                peer_codeliv += 1
            if any(
                all(_unit_covers_fn(u, m["file"], m["start_line"], m["end_line"]) for m in pg["members"])
                for u in shards_or_units
            ):
                peer_full_witness += 1

        lc_cross = [lp for lp in self.lifecycle_pairs if lp["cross_file"]]
        lc_codeliv = 0
        lc_primary_codeliv = 0
        lc_ro_codeliv = 0
        for lp in lc_cross:
            a, r = lp["acquire"], lp["release"]
            has_ro_end = bool(lp.get("readonly_counterpart")) or bool(a.get("readonly_external")) or bool(r.get("readonly_external"))
            if any(
                _unit_covers_endpoint(u, a) and _unit_covers_endpoint(u, r)
                for u in shards_or_units
            ):
                lc_codeliv += 1
                if has_ro_end:
                    lc_ro_codeliv += 1
                else:
                    lc_primary_codeliv += 1

        return {
            "vertical_chains_total": vert_total,
            "vertical_chains_codelivered": vert_codeliv,
            "vertical_primary_chains_codelivered": vert_primary_codeliv,
            "vertical_readonly_external_codelivered": vert_ro_codeliv,
            "vertical_codelivery_rate": round(vert_codeliv / max(1, vert_total), 4) if vert_total else None,
            "vertical_full_witness_codelivered": vert_full_witness,
            "vertical_full_witness_rate": round(vert_full_witness / max(1, vert_total), 4) if vert_total else None,
            "cross_file_peer_groups_total": len(peer_cross),
            "cross_file_peer_groups_codelivered": peer_codeliv,
            "peer_codelivery_rate": round(peer_codeliv / max(1, len(peer_cross)), 4) if peer_cross else None,
            "peer_full_witness_codelivered": peer_full_witness,
            "peer_full_witness_rate": round(peer_full_witness / max(1, len(peer_cross)), 4) if peer_cross else None,
            "cross_file_lifecycle_total": len(lc_cross),
            "cross_file_lifecycle_codelivered": lc_codeliv,
            "cross_file_lifecycle_primary_codelivered": lc_primary_codeliv,
            "cross_file_lifecycle_readonly_codelivered": lc_ro_codeliv,
            "lifecycle_codelivery_rate": round(lc_codeliv / max(1, len(lc_cross)), 4) if lc_cross else None,
        }


def solve_submodular_multiview_cover(
    candidate_bundles: list[dict[str, Any]],
    relation_weights: dict[str, float],
    *,
    budget: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Modified-Greedy Budgeted Monotone Submodular Maximum Coverage solver.

    Each bundle `u` has fixed complete-witness relation set `R_u` and additive rendered cost `c(u)`.
    Objective: `F(S) = sum_{e in U_{u in S} R_u} w(e)` (w(e) >= 0) subject to `sum_{u in S} c(u) <= budget`.
    Returns `max(density_greedy, best_feasible_singleton)` (Khuller, Moss & Naor 1999; proven
    >= 0.405 worst-case approximation factor closing the KMN proof gap by Tang et al., ACM POMACS /
    arXiv:2008.05391, 2021), and computes exact OPT via branch-and-bound when `|B| <= 22`.
    """
    feasible = [
        b for b in candidate_bundles
        if int(b.get("rendered_cost") or 0) > 0
        and int(b["rendered_cost"]) <= budget
        and bool(b.get("witnessed_relations"))
    ]
    total_possible_w = sum(relation_weights.get(e, 1.0) for e in {r for b in feasible for r in b["witnessed_relations"]})
    if not feasible or budget <= 0:
        return [], {
            "algorithm": "khuller_moss_naor_budgeted_submodular",
            "candidate_bundles": len(candidate_bundles),
            "feasible_bundles": len(feasible),
            "selected_bundles": 0,
            "budget_lines": budget,
            "used_cost_lines": 0,
            "achieved_weight": 0.0,
            "total_feasible_weight": round(total_possible_w, 4),
            "weighted_coverage_ratio": 1.0 if total_possible_w == 0 else 0.0,
            "exact_opt_weight": 0.0 if total_possible_w == 0 else None,
            "optimality_ratio": 1.0 if total_possible_w == 0 else None,
        }

    # Solution A: Cost-effective marginal-gain-per-line greedy over monotone submodular F(S).
    covered: set[str] = set()
    used_cost = 0
    greedy_sel: list[dict[str, Any]] = []
    remaining = list(feasible)
    while remaining:
        best_idx = -1
        best_key: tuple[float, float, str] | None = None
        for idx, b in enumerate(remaining):
            cost = int(b["rendered_cost"])
            if used_cost + cost > budget:
                continue
            marginal = sum(relation_weights.get(e, 1.0) for e in b["witnessed_relations"] if e not in covered)
            if marginal <= 0.0:
                continue
            density = marginal / cost
            # Compare exact unrounded (density, marginal) so small-weight ratios never collapse to false ties!
            key = (density, marginal, b["bundle_id"])
            if best_key is None or (key[0], key[1]) > (best_key[0], best_key[1]) or (
                (key[0], key[1]) == (best_key[0], best_key[1]) and key[2] < best_key[2]
            ):
                best_idx = idx
                best_key = key
        if best_idx < 0:
            break
        chosen = remaining.pop(best_idx)
        greedy_sel.append(chosen)
        used_cost += int(chosen["rendered_cost"])
        covered.update(chosen["witnessed_relations"])

    greedy_val = sum(relation_weights.get(e, 1.0) for e in covered)

    # Solution B: Best feasible singleton bundle (required for the Khuller-Moss-Naor guarantee).
    best_single = max(
        feasible,
        key=lambda b: (
            sum(relation_weights.get(e, 1.0) for e in b["witnessed_relations"]),
            -int(b["rendered_cost"]),
            b["bundle_id"],
        ),
    )
    single_val = sum(relation_weights.get(e, 1.0) for e in best_single["witnessed_relations"])

    if single_val > greedy_val:
        final_sel = [best_single]
        final_val = single_val
        final_cost = int(best_single["rendered_cost"])
        final_cov = set(best_single["witnessed_relations"])
        winner = "best_singleton"
    else:
        final_sel = greedy_sel
        final_val = greedy_val
        final_cost = used_cost
        final_cov = covered
        winner = "density_greedy"

    exact_opt: float | None = None
    opt_ratio: float | None = None
    if len(feasible) <= 22:
        _, exact_opt = solve_exact_bundle_cover(feasible, relation_weights, budget=budget)
        opt_ratio = round(final_val / exact_opt, 6) if exact_opt > 0 else 1.0

    return final_sel, {
        "algorithm": "khuller_moss_naor_budgeted_submodular",
        "winner": winner,
        "candidate_bundles": len(candidate_bundles),
        "feasible_bundles": len(feasible),
        "selected_bundles": len(final_sel),
        "budget_lines": budget,
        "used_cost_lines": final_cost,
        "covered_relations_count": len(final_cov),
        "achieved_weight": round(final_val, 4),
        "total_feasible_weight": round(total_possible_w, 4),
        "weighted_coverage_ratio": round(final_val / total_possible_w, 4) if total_possible_w > 0 else 1.0,
        "exact_opt_weight": round(exact_opt, 4) if exact_opt is not None else None,
        "optimality_ratio": opt_ratio,
    }


def solve_exact_bundle_cover(
    bundles: list[dict[str, Any]],
    relation_weights: dict[str, float],
    *,
    budget: int,
) -> tuple[list[int], float]:
    """Exact branch-and-bound solver for small Budgeted Maximum Coverage instances (|B| <= 22)."""
    m = len(bundles)
    if m == 0 or budget <= 0:
        return [], 0.0
    # Precompute bitmasks over universe relations for fast O(1) union & upper-bound pruning.
    all_rels = sorted({r for b in bundles for r in b["witnessed_relations"]})
    r_idx = {r: i for i, r in enumerate(all_rels)}
    w_arr = [float(relation_weights.get(r, 1.0)) for r in all_rels]

    order = sorted(
        range(m),
        key=lambda i: (
            -sum(relation_weights.get(r, 1.0) for r in bundles[i]["witnessed_relations"]) / max(1, int(bundles[i]["rendered_cost"])),
            int(bundles[i]["rendered_cost"]),
        ),
    )
    costs = [int(bundles[i]["rendered_cost"]) for i in order]
    masks = []
    for i in order:
        mk = 0
        for r in bundles[i]["witnessed_relations"]:
            mk |= 1 << r_idx[r]
        masks.append(mk)

    # Suffix union masks for admissible upper bound.
    suf_union = [0] * (m + 1)
    for i in range(m - 1, -1, -1):
        suf_union[i] = suf_union[i + 1] | masks[i]

    def _mask_val(mk: int) -> float:
        tot = 0.0
        cur = mk
        while cur:
            lsb = cur & -cur
            tot += w_arr[lsb.bit_length() - 1]
            cur ^= lsb
        return tot

    best_val = -1.0
    best_chosen: list[int] = []

    def _dfs(pos: int, rem_budget: int, cov_mask: int, cur_val: float, chosen: list[int]) -> None:
        nonlocal best_val, best_chosen
        if cur_val > best_val:
            best_val = cur_val
            best_chosen = list(chosen)
        if pos >= m or rem_budget <= 0:
            return
        potential = suf_union[pos] & ~cov_mask
        if potential == 0:
            return
        if cur_val + _mask_val(potential) <= best_val:
            return
        # Branch 1: take bundle `pos` if it fits and adds new coverage.
        if costs[pos] <= rem_budget:
            added = masks[pos] & ~cov_mask
            if added:
                chosen.append(order[pos])
                _dfs(pos + 1, rem_budget - costs[pos], cov_mask | added, cur_val + _mask_val(added), chosen)
                chosen.pop()
        # Branch 2: skip bundle `pos`.
        _dfs(pos + 1, rem_budget, cov_mask, cur_val, chosen)

    _dfs(0, budget, 0, 0.0, [])
    return sorted(best_chosen), max(0.0, best_val)


def render_multi_view_unit_for_prompt(repo_root: Path, repo_index: FrozenRepoIndex, unit: dict[str, Any]) -> str:
    """Render a Multi-View discovery unit (with Host Structural Code Notes, non-contiguous slices, and optional read-only repo context)."""
    parts = [
        f"=== 审计单元 {unit['shard_id']} [{unit['view_kind']}]：{unit['title']} ===",
        unit.get("code_notes", ""),
        "\n【本单元交付的源码区间（主发现 location 必须落入以下任一已交付清单区间）】",
    ]
    for sl in unit["file_ranges"]:
        rel = sl["path"]
        lo, hi = int(sl["start_line"]), int(sl["end_line"])
        tags = ",".join(sl.get("tags") or [])
        lines = repo_index.files[rel]
        sha = repo_index.file_sha256[rel][:16]
        numbered = "\n".join(f"{ln:4d}: {lines[ln - 1]}" for ln in range(lo, hi + 1))
        parts.append(f"--- FILE: {rel}:{lo}-{hi} [sha256={sha}; roles={tags}] ---\n{numbered}")
    ro_ranges = unit.get("readonly_context_ranges") or []
    if ro_ranges:
        ro_blocks = [
            "=== [READ-ONLY REPO CONTEXT — primary location must remain in manifest] ==="
        ]
        for rsl in ro_ranges:
            rel = rsl["path"]
            if rel not in repo_index.files:
                continue
            lo, hi = int(rsl["start_line"]), int(rsl["end_line"])
            tags = ",".join(rsl.get("tags") or [])
            lines = repo_index.files[rel]
            sha = repo_index.file_sha256[rel][:16]
            numbered = "\n".join(f"{ln:4d}: {lines[ln - 1]}" for ln in range(lo, hi + 1))
            ro_blocks.append(
                f"--- [READ-ONLY REPO CONTEXT — primary location must remain in manifest] {rel}:{lo}-{hi} [sha256={sha}; roles={tags}] ---\n{numbered}"
            )
        if len(ro_blocks) > 1:
            parts.append("\n\n".join(ro_blocks))
    return "\n\n".join(p for p in parts if p)
