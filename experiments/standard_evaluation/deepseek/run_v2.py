"""Comprehensive v2 primary evaluation runner using Bailian deepseek-v4.1-flash.

Runs and freezes:
  1. 81 executable control programs across baselines, ablations, and 3 independent Bailian runs
  2. External ground-truth kernels (MIT xv6-riscv + Rust rCore-Tutorial-v3, 26 items) across arms + 3 runs
  3. Three competition kernels (Kairix, SC7, MossOS) under Bailian deepseek-v4.1-flash v2
  4. Independent post-hoc GPT (Codex) & Gemini (Antigravity) audit over frozen v2 answers (never alters scores)
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
from pathlib import Path
import tempfile
import time

from oskernel_agent.evaluation.judging.audit import (
    MODEL,
    audit,
    card,
    freeze,
    is_complete,
    kernel_cards,
    validated,
)
from oskernel_agent.evaluation.judging.ballots import JUDGES
from oskernel_agent.evaluation.judging.evidence import read, write
from oskernel_agent.evaluation.pipeline import evaluate
from oskernel_agent.evaluation.provenance import fingerprint
from oskernel_agent.evaluation.report import render
from oskernel_agent.evaluation.review import Reviewer
from oskernel_agent.evaluation.session import BailianSession
from oskernel_agent.evaluation.source import Sources
from oskernel_agent.evaluation.standard import load_profile

ROOT = Path("data/output/kernel_deepseek_v2")
STUDY = Path("data/output/kernel_study")
V1_ROOT = Path("data/output/kernel_deepseek")
EXTERNAL_SPEC = Path("experiments/standard_evaluation/study/external.json")


def load_81_samples(study: Path) -> list[dict]:
    samples = []
    for case in ("stateful", "controls"):
        folder = study / case
        observed = read(folder / "measurements.json")
        for row in observed["rows"]:
            if case == "controls" and row["item"] != "FS12":
                continue
            prog_path = folder / row["key"] / "program.json"
            prog = read(prog_path)
            raw = json.dumps(prog, sort_keys=True).encode()
            if hashlib.sha256(raw).hexdigest() != row["fixture_sha256"]:
                raise ValueError("样本摘要不符 " + row["key"])
            samples.append(dict(row, dataset=case, files=prog))
    if len(samples) != 81:
        raise ValueError(f"预期 81 个对照程序，实际 {len(samples)}")
    return samples


def eval_program_arm(sample: dict, std, out_dir: Path, *, engine: str, semantic: bool, online: bool) -> dict:
    key, item_id = sample["key"], sample["item"]
    arm_dir = out_dir / key
    rep_path = arm_dir / "evaluation.json"
    if not online and rep_path.exists() and not semantic:
        return read(rep_path)

    skip = [i.id for i in std.items if i.id not in {item_id, "SC05" if sample["owner"] else item_id}]
    reviewer = None
    if semantic:
        if online:
            session = BailianSession(arm_dir, MODEL)
        else:
            session = BailianSession.replay(arm_dir)
        reviewer = Reviewer("", "", session.model, session=session)
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        for rel, code in sample["files"].items():
            target = (repo / rel).resolve()
            if not target.is_relative_to(repo.resolve()):
                raise ValueError("越界文件")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(code, encoding="utf-8")
        report = evaluate(repo, std, engine=engine, exclude=skip, reviewer=reviewer)
        if report["source"]["tree_sha256"] != sample["tree"]:
            raise ValueError("对照程序源码摘要变化 " + key)
    if online or not rep_path.exists():
        write(rep_path, report)
    else:
        saved = read(rep_path)
        if saved["provenance"]["decision_sha256"] != report["provenance"]["decision_sha256"]:
            raise ValueError(f"离线重放摘要不符 {arm_dir}")
    return report


def run_programs_suite(root: Path, study: Path, *, online: bool, workers: int = 6):
    std = load_profile("kernel")
    samples = load_81_samples(study)

    # 1. Static baselines & ablations (zero API cost)
    for static_arm, eng in [
        ("static_legacy", "legacy"),
        ("static_v1_coherent", "coherent"),
        ("static_v2", "v2"),
        ("static_v2_no_dataflow", "v2-no-dataflow"),
    ]:
        arm_out = root / "programs" / static_arm
        for s in samples:
            eval_program_arm(s, std, arm_out, engine=eng, semantic=False, online=online)
        print(f"[programs] {static_arm} completed (81/81)", flush=True)

    # 2. Semantic arms on Bailian deepseek-v4.1-flash:
    #    - raw_llm (naive LLM without AST path/dataflow)
    #    - v2_single_read (ablation without Selective-K3 multi-read)
    #    - v2_no_dataflow (ablation without Def-Use / existential witness v2)
    #    - v2_run1 (primary v2 experiment)
    #    - v2_run2, v2_run3 (independent fresh Bailian runs for true stability analysis)
    semantic_arms = [
        ("raw_llm", "raw-llm"),
        ("v2_single_read", "v2-single-read"),
        ("v2_no_dataflow", "v2-no-dataflow"),
        ("v2_run1", "v2"),
        ("v2_run2", "v2"),
        ("v2_run3", "v2"),
    ]
    for arm_name, eng in semantic_arms:
        arm_out = root / "programs" / arm_name
        t0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [
                pool.submit(
                    eval_program_arm, s, std, arm_out, engine=eng, semantic=True, online=online
                )
                for s in samples
            ]
            reps = [f.result() for f in futs]
        reqs = sum(r["method"].get("requests", 0) for r in reps)
        print(
            f"[programs] {arm_name} ({eng}) completed 81/81 in {time.monotonic()-t0:.1f}s ({reqs} logical requests)",
            flush=True,
        )


def run_external_suite(root: Path, study: Path, *, online: bool, jobs: int = 4):
    std = load_profile("kernel")
    ext = read(EXTERNAL_SPEC)
    for rname, spec in ext.items():
        repo = study / "external" / rname
        if not repo.is_dir():
            raise ValueError(f"缺少外部基准目录 {repo}")
        exclude = [i.id for i in std.items if i.id not in spec["reference"]]
        idx = Sources(repo)

        # Static arms
        for static_arm, eng in [
            ("static_v1_coherent", "coherent"),
            ("static_v2", "v2"),
        ]:
            out_dir = root / "external" / static_arm / rname
            rep = evaluate(repo, std, sources=idx, exclude=exclude, engine=eng)
            write(out_dir / "evaluation.json", rep)

        # Semantic arms + 3 independent runs
        for arm_name, eng in [
            ("raw_llm", "raw-llm"),
            ("v2_no_cartography", "v2-no-cartography"),
            ("v2_no_dataflow", "v2-no-dataflow"),
            ("v2_single_read", "v2-single-read"),
            ("v2_run1", "v2"),
            ("v2_run2", "v2"),
            ("v2_run3", "v2"),
        ]:
            out_dir = root / "external" / arm_name / rname
            t0 = time.monotonic()
            session = BailianSession(out_dir, MODEL) if online else BailianSession.replay(out_dir)
            reviewer = Reviewer("", "", session.model, session=session)
            rep = evaluate(
                repo, std, sources=idx, exclude=exclude, engine=eng, reviewer=reviewer, jobs=jobs
            )
            if online or not (out_dir / "evaluation.json").exists():
                write(out_dir / "evaluation.json", rep)
                (out_dir / "report.html").write_text(render(rep), encoding="utf-8")
            else:
                saved = read(out_dir / "evaluation.json")
                if saved["provenance"]["decision_sha256"] != rep["provenance"]["decision_sha256"]:
                    raise ValueError(f"外部基准离线重放不一致 {out_dir}")
            imap = {i["id"]: i for i in rep["items"]}
            matches = sum(1 for k, v in spec["reference"].items() if imap[k]["status"] == v[0])
            print(
                f"[external:{rname}] {arm_name} ({eng}) -> {matches}/13 matched in {time.monotonic()-t0:.1f}s (reqs={rep['method']['requests']})",
                flush=True,
            )


def run_kernels_suite(root: Path, *, online: bool, jobs: int = 6, only: str | None = None):
    std = load_profile("kernel")
    specs = [
        ("sc7", Path("../benchmarks/kernels/sc7"), None),
        ("mossos", Path("../benchmarks/kernels/mossos"), None),
        (
            "kairix",
            Path("data/output/kernel_judge/snapshot/kairix"),
            read("data/output/kernel_judge/snapshot/ownership.json"),
        ),
    ]
    for name, repo, own in specs:
        if only and name != only:
            continue
        out_dir = root / "kernels" / name
        t0 = time.monotonic()
        idx = Sources(repo, ownership=own)
        print(f"[kernel:{name}] indexed {len(idx.origins)} files in {time.monotonic()-t0:.1f}s", flush=True)
        session = BailianSession(out_dir, MODEL) if online else BailianSession.replay(out_dir)
        reviewer = Reviewer("", "", session.model, session=session)
        t1 = time.monotonic()
        rep = evaluate(repo, std, sources=idx, engine="v2", reviewer=reviewer, jobs=jobs)
        if online or not (out_dir / "evaluation.json").exists():
            write(out_dir / "evaluation.json", rep)
            (out_dir / "report.html").write_text(render(rep), encoding="utf-8")
        else:
            saved = read(out_dir / "evaluation.json")
            if saved["provenance"]["decision_sha256"] != rep["provenance"]["decision_sha256"]:
                raise ValueError(f"参赛内核离线重放不一致 {out_dir}")
        print(
            f"[kernel:{name}] v2 basic={rep['basic']} advanced={rep['advanced']} merits={len(rep['merits'])} gaps={len(rep['validation']['gaps'])} reqs={rep['method']['requests']} in {time.monotonic()-t1:.1f}s",
            flush=True,
        )


def score_program_row(status: str, runtime_pass: bool) -> str:
    if status == "unknown":
        return "unknown"
    accepted = status == "implemented"
    if runtime_pass:
        return "pass" if accepted else "false_alarm"
    return "miss" if accepted else "found"


def summarize_program_arm(samples: list[dict], get_item_and_report) -> dict:
    normal, abnormal = Counter(), Counter()
    by_diff = {}
    ownership = {"project": Counter(), "third_party": Counter()}
    lib_normal = Counter()
    grade_match = Counter()
    found_keys, wrong_keys = [], []
    requests = 0

    for s in samples:
        it, rep = get_item_and_report(s)
        requests += rep.get("method", {}).get("requests", 0)
        ok = s["observed"] == s["expected"]
        outcome = score_program_row(it["status"], ok)
        (normal if ok else abnormal)[outcome] += 1
        lvl = s["difficulty"]
        by_diff.setdefault(lvl, Counter())[outcome] += 1
        if outcome == "found":
            found_keys.append(s["key"])
            gaps = [g for g in rep.get("validation", {}).get("gaps", ()) if g["id"] == s["item"]]
            if gaps and any(g["difficulty"] == lvl for g in gaps):
                grade_match[lvl] += 1
        elif outcome in ("miss", "false_alarm"):
            wrong_keys.append(s["key"])
        if s["owner"] in ownership:
            ownership[s["owner"]]["credited" if it.get("merit") == "credited" else "not_credited"] += 1
        if s["family"] == "library" and ok:
            lib_normal[outcome] += 1

    tp = normal["pass"]
    fp = abnormal["miss"]
    tn = abnormal["found"]
    fn = normal["false_alarm"]
    up = normal["unknown"]
    un = abnormal["unknown"]
    decided = tp + fp + tn + fn
    acc_all = (tp + tn) / len(samples)
    acc_decided = (tp + tn) / decided if decided else 0.0
    pos_recall = tp / 31
    bug_recall = tn / 50
    precision_impl = tp / (tp + fp) if (tp + fp) else 0.0
    precision_defect = tn / (tn + fn) if (tn + fn) else 0.0
    f1_impl = (2 * precision_impl * pos_recall / (precision_impl + pos_recall)) if (precision_impl + pos_recall) else 0.0
    f1_defect = (2 * precision_defect * bug_recall / (precision_defect + bug_recall)) if (precision_defect + bug_recall) else 0.0

    return dict(
        n=len(samples),
        requests=requests,
        normal=dict(normal),
        abnormal=dict(abnormal),
        metrics=dict(
            tp=tp,
            fp=fp,
            tn=tn,
            fn=fn,
            unknown_pos=up,
            unknown_neg=un,
            coverage=round(decided / len(samples), 4),
            overall_accuracy=round(acc_all, 4),
            selective_accuracy=round(acc_decided, 4),
            positive_recall=round(pos_recall, 4),
            defect_recall=round(bug_recall, 4),
            implemented_precision=round(precision_impl, 4),
            defect_precision=round(precision_defect, 4),
            implemented_f1=round(f1_impl, 4),
            defect_f1=round(f1_defect, 4),
            false_pass_rate=round(fp / 50, 4),
        ),
        difficulty={k: dict(v) for k, v in sorted(by_diff.items())},
        grade_accuracy=dict(grade_match),
        ownership={k: dict(v) for k, v in ownership.items()},
        library=dict(lib_normal),
        found=found_keys,
        wrong=wrong_keys,
    )


def fleiss_kappa(ratings_matrix: list[list[str]], categories: tuple[str, ...]) -> float:
    """Compute Fleiss' kappa across N items and k independent runs."""
    if not ratings_matrix:
        return 1.0
    n_items = len(ratings_matrix)
    k = len(ratings_matrix[0])
    if k < 2:
        return 1.0
    cat_idx = {c: i for i, c in enumerate(categories)}
    totals = [0] * len(categories)
    p_i_sum = 0.0
    for row in ratings_matrix:
        counts = [0] * len(categories)
        for r in row:
            counts[cat_idx[r]] += 1
        for j, c in enumerate(counts):
            totals[j] += c
        p_i_sum += (sum(c * c for c in counts) - k) / (k * (k - 1))
    p_bar = p_i_sum / n_items
    p_e = sum((t / (n_items * k)) ** 2 for t in totals)
    if abs(1.0 - p_e) < 1e-12:
        return 1.0
    return round((p_bar - p_e) / (1.0 - p_e), 4)


def mcnemar_exact(wins_b: int, losses_c: int) -> float:
    n = wins_b + losses_c
    if n == 0:
        return 1.0
    m = min(wins_b, losses_c)
    p = 2.0 * sum(math.comb(n, k) for k in range(m + 1)) / (2**n)
    return round(min(1.0, p), 6)


def freeze_and_summarize(root: Path, study: Path):
    samples = load_81_samples(study)
    ext_spec = read(EXTERNAL_SPEC)

    # Historical v1 Bailian arm from frozen kernel_study
    def get_v1_prog(s):
        rep = read(study / s["dataset"] / s["key"] / "model" / "evaluation.json")
        it = next(i for i in rep["items"] if i["id"] == s["item"])
        return it, rep

    prog_arms = {"bailian_v1_dual": summarize_program_arm(samples, get_v1_prog)}
    for arm in (
        "static_legacy",
        "static_v1_coherent",
        "static_v2",
        "static_v2_no_dataflow",
        "raw_llm",
        "v2_single_read",
        "v2_no_dataflow",
        "v2_run1",
        "v2_run2",
        "v2_run3",
    ):
        arm_dir = root / "programs" / arm
        if not arm_dir.exists():
            continue

        def getter(s, base=arm_dir):
            rep = read(base / s["key"] / "evaluation.json")
            it = next(i for i in rep["items"] if i["id"] == s["item"])
            return it, rep

        prog_arms[arm] = summarize_program_arm(samples, getter)

    # Paired McNemar test on 81 programs: correct decision (pass on normal OR found on bug)
    def prog_correct_map(arm_key):
        out = {}
        for s in samples:
            if arm_key == "bailian_v1_dual":
                it, _ = get_v1_prog(s)
            else:
                rep = read(root / "programs" / arm_key / s["key"] / "evaluation.json")
                it = next(i for i in rep["items"] if i["id"] == s["item"])
            ok = s["observed"] == s["expected"]
            out[s["key"]] = score_program_row(it["status"], ok) in {"pass", "found"}
        return out

    v2_corr = prog_correct_map("v2_run1")
    paired_tests = {}
    for base_arm in ("bailian_v1_dual", "raw_llm", "static_legacy", "static_v1_coherent", "v2_no_dataflow", "v2_single_read"):
        if base_arm not in prog_arms:
            continue
        b_corr = prog_correct_map(base_arm)
        wins = sum(1 for k in v2_corr if v2_corr[k] and not b_corr[k])
        losses = sum(1 for k in v2_corr if not v2_corr[k] and b_corr[k])
        paired_tests[f"v2_vs_{base_arm}"] = dict(
            v2_only_correct=wins,
            baseline_only_correct=losses,
            two_sided_mcnemar_p=mcnemar_exact(wins, losses),
        )

    # Multi-run stability on 81 programs across v2_run1, v2_run2, v2_run3
    categories = ("implemented", "partial", "missing", "unknown")
    prog_matrix = []
    flips_prog = []
    for s in samples:
        row_statuses = []
        for rname in ("v2_run1", "v2_run2", "v2_run3"):
            rep = read(root / "programs" / rname / s["key"] / "evaluation.json")
            it = next(i for i in rep["items"] if i["id"] == s["item"])
            row_statuses.append(it["status"])
        prog_matrix.append(row_statuses)
        if len(set(row_statuses)) > 1:
            flips_prog.append(dict(key=s["key"], statuses=row_statuses))

    # External benchmarks summary (xv6 + rCore = 26 items)
    ext_arms = {}
    # Historical v1
    v1_ext = {"total_matched": 0, "total_items": 26, "repos": {}}
    for rname, spec in ext_spec.items():
        rep = read(study / "final" / "semantic" / rname / "evaluation.json")
        imap = {i["id"]: i for i in rep["items"]}
        matched = sum(1 for k, v in spec["reference"].items() if imap[k]["status"] == v[0])
        decided = sum(1 for k in spec["reference"] if imap[k]["status"] != "unknown")
        wrong_dec = [k for k, v in spec["reference"].items() if imap[k]["status"] not in ("unknown", v[0])]
        no_ent = [k for k in spec["reference"] if imap[k].get("retrieval", {}).get("entries", 0) == 0]
        v1_ext["repos"][rname] = dict(
            matched=matched,
            total=len(spec["reference"]),
            decided=decided,
            wrong_decided=wrong_dec,
            no_entry=no_ent,
            verdicts={k: imap[k]["status"] for k in spec["reference"]},
        )
        v1_ext["total_matched"] += matched
    v1_ext["accuracy"] = round(v1_ext["total_matched"] / 26, 4)
    ext_arms["bailian_v1_dual"] = v1_ext

    for arm in (
        "static_v1_coherent",
        "static_v2",
        "raw_llm",
        "v2_no_cartography",
        "v2_no_dataflow",
        "v2_single_read",
        "v2_run1",
        "v2_run2",
        "v2_run3",
    ):
        if not (root / "external" / arm).exists():
            continue
        entry = {"total_matched": 0, "total_items": 26, "requests": 0, "repos": {}}
        for rname, spec in ext_spec.items():
            rep = read(root / "external" / arm / rname / "evaluation.json")
            entry["requests"] += rep.get("method", {}).get("requests", 0)
            imap = {i["id"]: i for i in rep["items"]}
            matched = sum(1 for k, v in spec["reference"].items() if imap[k]["status"] == v[0])
            decided = sum(1 for k in spec["reference"] if imap[k]["status"] != "unknown")
            wrong_dec = [k for k, v in spec["reference"].items() if imap[k]["status"] not in ("unknown", v[0])]
            no_ent = [k for k in spec["reference"] if imap[k].get("retrieval", {}).get("entries", 0) == 0]
            entry["repos"][rname] = dict(
                matched=matched,
                total=len(spec["reference"]),
                decided=decided,
                wrong_decided=wrong_dec,
                no_entry=no_ent,
                verdicts={k: imap[k]["status"] for k in spec["reference"]},
            )
            entry["total_matched"] += matched
        entry["accuracy"] = round(entry["total_matched"] / 26, 4)
        ext_arms[arm] = entry

    ext_matrix = []
    flips_ext = []
    for rname, spec in ext_spec.items():
        for iid in spec["reference"]:
            row_st = [
                ext_arms[rn]["repos"][rname]["verdicts"][iid]
                for rn in ("v2_run1", "v2_run2", "v2_run3")
            ]
            ext_matrix.append(row_st)
            if len(set(row_st)) > 1:
                flips_ext.append(dict(key=f"{rname}:{iid}", statuses=row_st))

    # Build primary answers & post-hoc audit cards for v2_run1 (81 programs + 3 competition kernels)
    prog_tasks = []
    prog_rows = {}
    for s in samples:
        key, code = s["key"], s["item"]
        folder = root / "programs" / "v2_run1" / key
        rep, sources = validated(folder)
        it = next(i for i in rep["items"] if i["id"] == code)
        prog_rows[key] = dict(
            item=it["id"],
            name=it["name"],
            status=it["status"],
            role=it["role"],
            reviewed=it.get("reviewed", False),
            credit=it.get("merit"),
            family=s["family"],
            dataset=s["dataset"],
            level=s["difficulty"],
            owner=s["owner"],
            observations=len(s["observed"]),
            runtime_pass=s["observed"] == s["expected"],
            expected=s["expected"],
            observed=s["observed"],
            decision_sha256=rep["provenance"]["decision_sha256"],
        )
        prog_tasks.append(card(rep, it, sources[code], key))
    prog_tasks.sort(key=lambda t: fingerprint(t["uid"]))
    freeze(root / "answers" / "programs" / "answers.json", dict(model=MODEL, rows=prog_rows))
    freeze(root / "answers" / "programs" / "tasks.json", prog_tasks)

    kernels_summary = {}
    all_tasks = {"programs": prog_tasks}
    for kname in ("kairix", "sc7", "mossos"):
        kdir = root / "kernels" / kname
        rep, sources = validated(kdir)
        ktasks, kskipped = kernel_cards(rep, sources)
        all_tasks[kname] = ktasks
        krows = {
            i["id"]: dict(
                item=i["id"],
                name=i["name"],
                status=i["status"],
                role=i["role"],
                reviewed=i.get("reviewed", False),
                credit=i.get("merit"),
            )
            for i in rep["items"]
        }
        counts = {
            role: dict(Counter(i["status"] for i in rep["items"] if i["role"] == role))
            for role in ("core", "extension", "mechanism")
        }
        no_entry_core = [
            i["id"]
            for i in rep["items"]
            if i["role"] == "core" and i.get("retrieval", {}).get("entries", 0) == 0
        ]
        v1_k = read(V1_ROOT / "primary-results.json")["kernels"][kname]
        k_entry = dict(
            model=MODEL,
            decision_sha256=rep["provenance"]["decision_sha256"],
            source_sha256=rep["source"]["tree_sha256"],
            requests=rep["method"]["requests"],
            tie_breakers=rep["method"].get("tie_breakers", 0),
            counts=counts,
            v1_core_counts=v1_k["counts"]["core"],
            no_entry_core=no_entry_core,
            v1_no_entry_core=[k for k, reason in v1_k["skipped"].items() if reason == "no_entry" and "-" not in k],
            merits=[
                dict(id=m["id"], name=m["name"], base=m["base"], kind=m["kind"], delta=m.get("delta", ""))
                for m in rep["merits"]
            ],
            gaps=rep["validation"]["gaps"],
            skipped=kskipped,
            rows=krows,
        )
        kernels_summary[kname] = {k: v for k, v in k_entry.items() if k != "rows"}
        freeze(root / "answers" / kname / "answers.json", k_entry)
        freeze(root / "answers" / kname / "tasks.json", ktasks)

    stability = dict(
        programs_81=dict(
            runs=3,
            n=len(prog_matrix),
            exact_3way_agreement=sum(1 for r in prog_matrix if len(set(r)) == 1),
            exact_3way_rate=round(sum(1 for r in prog_matrix if len(set(r)) == 1) / len(prog_matrix), 4),
            pairwise_agreement_rate=round(
                sum((r[0] == r[1]) + (r[0] == r[2]) + (r[1] == r[2]) for r in prog_matrix)
                / (3 * len(prog_matrix)),
                4,
            ),
            fleiss_kappa=fleiss_kappa(prog_matrix, categories),
            flipped_items=flips_prog,
        ),
        external_26=dict(
            runs=3,
            n=len(ext_matrix),
            exact_3way_agreement=sum(1 for r in ext_matrix if len(set(r)) == 1),
            exact_3way_rate=round(sum(1 for r in ext_matrix if len(set(r)) == 1) / len(ext_matrix), 4),
            pairwise_agreement_rate=round(
                sum((r[0] == r[1]) + (r[0] == r[2]) + (r[1] == r[2]) for r in ext_matrix)
                / (3 * len(ext_matrix)),
                4,
            ),
            fleiss_kappa=fleiss_kappa(ext_matrix, categories),
            flipped_items=flips_ext,
        ),
    )

    primary_summary = dict(
        version="bailian-v2",
        model=MODEL,
        programs_comparison=prog_arms,
        paired_significance=paired_tests,
        external_comparison=ext_arms,
        stability=stability,
        kernels=kernels_summary,
        audit_task_counts={k: len(v) for k, v in all_tasks.items()},
    )
    freeze(root / "primary-v2-results.json", primary_summary)
    print(
        "Frozen v2 primary summary ->",
        root / "primary-v2-results.json",
        "sha256:",
        fingerprint(primary_summary),
        flush=True,
    )
    return primary_summary, all_tasks


def run_posthoc_audit(root: Path, all_tasks: dict[str, list[dict]], *, online: bool, judge: str | None, workers: int, agy: str):
    judges = (judge,) if judge else tuple(JUDGES)
    audits = {}
    for name, tasks in all_tasks.items():
        directory = root / "audit" / name
        notes = audit(
            tasks,
            directory,
            online=online,
            workers=workers,
            agy=agy,
            judges=judges,
            allow_partial=not online,
        )
        if is_complete(notes):
            freeze(directory / "comments.json", notes)
        audits[name] = notes
    return audits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=["programs", "external", "kernels", "freeze", "audit", "all"])
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--study", type=Path, default=STUDY)
    parser.add_argument("--online", action="store_true")
    parser.add_argument("--only-kernel", choices=["sc7", "mossos", "kairix"])
    parser.add_argument("--judge", choices=tuple(JUDGES))
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--agy", default="agy")
    args = parser.parse_args()

    if args.step in ("programs", "all"):
        run_programs_suite(args.root, args.study, online=args.online, workers=min(6, max(1, args.workers)))
    if args.step in ("external", "all"):
        run_external_suite(args.root, args.study, online=args.online, jobs=min(6, max(1, args.workers)))
    if args.step in ("kernels", "all"):
        run_kernels_suite(args.root, online=args.online, jobs=min(6, max(1, args.workers)), only=args.only_kernel)
    if args.step in ("freeze", "audit", "all"):
        summary, all_tasks = freeze_and_summarize(args.root, args.study)
        if args.step == "audit":
            run_posthoc_audit(
                args.root,
                all_tasks,
                online=args.online,
                judge=args.judge,
                workers=min(4, max(1, args.workers)),
                agy=args.agy,
            )


if __name__ == "__main__":
    main()
