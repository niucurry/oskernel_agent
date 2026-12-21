"""No model calls. Audit the boundary between model responses and admissible claims."""

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from oskernel_agent.evaluation.control import available
from oskernel_agent.evaluation.judging.__main__ import main
from oskernel_agent.evaluation.judging.ballots import JUDGES, batches, message, parse
from oskernel_agent.evaluation.judging.consensus import merge
from oskernel_agent.evaluation.judging.evidence import (
    VERSION,
    freeze,
    load_plan,
    prepare,
    read,
    verify_sources,
    write,
)
from oskernel_agent.evaluation.judging.report import render
from oskernel_agent.evaluation.judging.runner import run, unpack
from oskernel_agent.evaluation.pipeline import evaluate
from oskernel_agent.evaluation.provenance import fingerprint
from oskernel_agent.evaluation.standard import load_profile

INVOKE = "oskernel_agent.evaluation.judging.runner.invoke"


def evidence(n, code):
    return dict(
        ref=f"src/lib.rs:{n}-{n}",
        code=code,
        origin="project",
        library="",
        contribution="project",
        role="body",
        guards=[{}],
        function="scheduler",
    )


def prompt_item(key, merit=False):
    return dict(
        id=key,
        name="队列" + key,
        criterion="有实现",
        requirements=["选择队列", "切换任务"],
        merit=dict(base="SC05", name="负载", delta="多队列", kind="standard", baseline="选择")
        if merit
        else None,
        lines=[evidence(1, "let cpu = choose(queue);"), evidence(2, "self.queue.push(task);")],
    )


def sample(root):
    std = load_profile("kernel")
    items = [prompt_item("SC05"), prompt_item("SC-A3", True)]
    baseline = {
        i.id: dict(role=i.role, refs=list(i.refs), base=i.base, status="unknown", conflict=False)
        for i in std.items
        if i.id in {"SC05", "SC-A3"}
    }
    return freeze(
        root,
        dict(
            version=VERSION,
            source={},
            repo="demo",
            standard=std.info["sha256"],
            discovery="hidden-result",
            scope="all",
            extra=False,
            skipped={},
            baseline=baseline,
            packets=items,
        ),
    )


def answers():
    return {
        "A": {"a": ["yes", ["A1"], "读队列"], "b": ["yes", ["A2"], "完成切换"]},
        "B": {
            "a": ["yes", ["B1"], "比较"],
            "b": ["yes", ["B2"], "迁移"],
            "m": ["yes", ["B2"], "项目更新"],
        },
    }


def respond(req, *args):
    return dict(answer=json.dumps(answers()), usage={"input_tokens": 11}, cli="test", seconds=1)


class Panel(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.plan = sample(self.root)
        self.group = next(batches(self.plan))

    def votes(self, other=None):
        return {
            j: dict(
                votes=parse(
                    json.dumps(other if other and j == "antigravity" else answers()), self.group
                ),
                records=[],
            )
            for j in JUDGES
        }

    def test_blinding_and_reversed_order(self):
        direct = message(self.group, "codex")
        reverse = message(self.group, "antigravity")
        self.assertLess(direct.index("队列SC05"), direct.index("队列SC-A3"))
        self.assertGreater(reverse.index("队列SC05"), reverse.index("队列SC-A3"))
        for s in (direct, reverse):
            self.assertNotIn("hidden-result", s)
            self.assertNotIn("discovery", s)
            self.assertNotIn("unknown", s)
            self.assertNotIn("demo", s)
        with self.assertRaises(ValueError):
            list(batches(dict(packets=self.plan["packets"] * 2)))

    def test_foreign_citations_duplicate_keys_and_wrong_fields(self):
        for refs in [[], ["B2"], ["A1", "A1"], ["A0"], ["A3"], ["A02"], ["A1", "A3"]]:
            obj = answers()
            obj["A"]["a"][1] = refs
            with self.subTest(refs=refs), self.assertRaises(ValueError):
                parse(json.dumps(obj), self.group)
        with self.assertRaises(ValueError):
            parse('{"A":0,"A":0}', self.group)
        obj = answers()
        del obj["B"]["m"]
        with self.assertRaises(ValueError):
            parse(json.dumps(obj), self.group)

    def test_ownership_is_only_a_gate_on_credit(self):
        for field, origin in [
            ("origin", "third_party"),
            ("contribution", "third_party"),
            ("origin", "unknown"),
        ]:
            plan = copy.deepcopy(self.plan)
            plan["packets"][1]["lines"][1][field] = origin
            row = merge(plan, self.votes())["rows"]["SC-A3"]
            self.assertEqual(row["status"], "implemented")
            self.assertEqual(row["merit"]["policy"], "ownership")
        self.plan["packets"][0]["lines"][0]["origin"] = "third_party"
        result = merge(self.plan, self.votes())
        self.assertEqual(result["summary"]["credited"], ["SC-A3"])
        self.assertEqual(result["summary"]["libraries"], ["SC05"])
        self.plan["packets"][1]["lines"][1]["code"] = 'if (flag) vendor_balance("q.push(task)");'
        self.assertEqual(
            merge(self.plan, self.votes())["rows"]["SC-A3"]["merit"]["policy"], "no_effect"
        )

    def test_disagreement_does_not_invent_a_defect_or_a_merit(self):
        other = answers()
        other["A"]["b"][0] = "no"
        result = merge(self.plan, self.votes(other))
        self.assertEqual(result["rows"]["SC05"]["status"], "unknown")
        self.assertEqual(result["rows"]["SC-A3"]["merit"]["policy"], "base")
        self.assertEqual(result["summary"]["functionality"]["conflicts"], 1)
        self.assertEqual(result["gaps"], [])
        other["A"]["b"] = ["?", [], "未见"]
        self.assertEqual(
            merge(self.plan, self.votes(other))["summary"]["functionality"]["decisive"], 3
        )
        other["B"]["m"][0] = "no"
        self.assertEqual(merge(self.plan, self.votes(other))["summary"]["credited"], [])

    def test_exclusive_branches_unlinked_lines_and_structural_conflict(self):
        for mode in ("conflict", "guards", "lead", "link", "body"):
            plan = copy.deepcopy(self.plan)
            x, y = plan["packets"][1]["lines"]
            if mode == "guards":
                x["guards"], y["guards"] = [{"flag": "0"}], [{"flag": "1"}]
            elif mode == "conflict":
                plan["baseline"]["SC-A3"]["conflict"] = True
            elif mode == "body":
                y["function"] = "other"
            else:
                y["role"] = mode
                y["guards"] = []
            r = merge(plan, self.votes())
            self.assertEqual(r["rows"]["SC-A3"]["status"], "unknown", mode)
            self.assertEqual(r["summary"]["credited"], [])
            self.assertEqual(r["gaps"], [])

    def test_cache_paths_share_receiver_key_and_refill(self):
        plan = copy.deepcopy(self.plan)
        plan["baseline"]["SC-A3"]["standard_item"] = "FS-A6"
        q = plan["packets"][1]
        q["lines"] = [
            evidence(i, t)
            for i, t in enumerate(
                [
                    "let cached = cache.get(&path);",
                    "return cached;",
                    "} else {",
                    "let obj = dir.find(name)?;",
                    "cache.insert(path.clone(), obj);",
                ],
                1,
            )
        ]
        for n in (2, 3, 4, 5):
            q["lines"][n - 1]["guards"] = [{"hit": str(int(n <= 3))}]
        obj = answers()
        obj["B"]["a"][1] = ["B1", "B2"]
        obj["B"]["b"][1] = ["B3", "B4", "B5"]
        obj["B"]["m"][1] = ["B1", "B2", "B4", "B5"]
        group = next(batches(plan))
        votes = {j: dict(votes=parse(json.dumps(obj), group), records=[]) for j in JUDGES}

        def assess():
            return merge(plan, votes)["rows"]["SC-A3"]

        self.assertEqual(assess()["policy"], "cache_paths")
        self.assertEqual(assess()["merit"]["policy"], "credited")
        q["lines"][4]["origin"] = "third_party"
        self.assertEqual(assess()["merit"]["policy"], "ownership")
        q["lines"][4]["origin"] = "project"
        for code in ("other.insert(path.clone(), obj);", "cache.insert(different, obj);"):
            q["lines"][4]["code"] = code
            self.assertEqual(assess()["status"], "unknown")
        q["lines"][4]["code"] = "cache.insert(path, obj);"
        q["lines"][4]["function"] = "unrelated"
        self.assertEqual(assess()["status"], "unknown")

    def test_conflicting_context_requires_common_rule_operation(self):
        q = self.plan["packets"][0]
        q["lines"][0].update(code="let task = pick_next();", guards=[{"flag": "1"}])
        q["lines"].append(dict(evidence(3, "let task = pop_front();"), guards=[{"flag": "0"}]))
        obj = answers()
        obj["A"]["a"][1] = ["A1", "A3"]
        row = merge(self.plan, self.votes(obj))["rows"]["SC05"]
        self.assertEqual(row["checks"]["a"]["policy"], "shared")
        self.assertEqual(row["status"], "implemented")
        q["lines"][0]["code"] = "let x = 1;"
        self.assertEqual(merge(self.plan, self.votes(obj))["rows"]["SC05"]["status"], "unknown")

    def test_static_grading_and_html_escaping(self):
        votes = self.votes()
        for j in votes:
            votes[j]["votes"]["SC05"]["b"].update(verdict="no", reason="<script>untrusted</script>")
        line = self.plan["packets"][0]["lines"][1]
        line.update(code='"MemFree: 800 kB"', guards=[{"flag": "1"}])
        r = merge(self.plan, votes)
        self.assertEqual(r["rows"]["SC05"]["status"], "partial")
        gap = r["gaps"][0]
        self.assertEqual(
            (gap["kind"], gap["severity"], gap["difficulty"]), ("fixed_output", "P1", "D2")
        )
        page = render(r, self.plan)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>", page)
        self.assertIn("src/lib.rs:2-2", page)

    def test_cache_replay_and_external_ledger_binding(self):
        with patch(INVOKE, side_effect=respond) as f:
            with self.assertRaisesRegex(ValueError, "未联网"):
                run(self.plan, self.root)
            f.assert_not_called()
            first = run(self.plan, self.root, online=True)
            self.assertEqual(f.call_count, 2)
        with patch("subprocess.run", side_effect=AssertionError("offline")):
            again = run(load_plan(self.root), self.root)
            self.assertEqual(merge(self.plan, first), merge(self.plan, again))
            main(["replay", "--out", str(self.root)])
        self.assertTrue((self.root / "report.html").exists())
        path = next((self.root / "responses" / "codex").glob("*.json"))
        raw = read(path)
        raw["response"]["answer"] = raw["response"]["answer"].replace("yes", "no")
        raw["response_sha256"] = fingerprint(raw["response"])
        write(path, raw)
        with self.assertRaisesRegex(ValueError, "台账"):
            run(self.plan, self.root)

    def test_bad_answer_retries_once_cannot_vote(self):
        def bad(req, *args):
            return dict(respond(req), answer="{}") if req["judge"] == "codex" else respond(req)

        with patch(INVOKE, side_effect=bad) as f:
            results = run(self.plan, self.root, online=True)
            self.assertEqual(f.call_count, 3)
        summary = merge(self.plan, results)["summary"]
        self.assertEqual(summary["functionality"]["valid"], 0)
        self.assertEqual(summary["credited"], [])
        self.assertEqual(merge(self.plan, run(self.plan, self.root))["summary"], summary)

    def test_resume_without_repeating_other_judge(self):
        with patch(INVOKE, side_effect=respond) as f:
            single = run(self.plan, self.root, online=True, judges=("codex",))
            with self.assertRaises(ValueError):
                merge(self.plan, single)
            run(self.plan, self.root, online=True)
            self.assertEqual([call.args[0]["judge"] for call in f.call_args_list], list(JUDGES))
        path = self.root / "plan.json"
        write(path, dict(read(path), repo="tampered"))
        with self.assertRaises(ValueError):
            load_plan(self.root)

    def test_wrong_model_tool_or_multiple_turns_rejected(self):
        with self.assertRaises(ValueError):
            unpack(
                "codex",
                json.dumps({"type": "item.completed", "item": {"type": "command_execution"}}),
                "model",
            )
        for model, turns in (("other", 1), ("model", 2)):
            events = [
                {"event": "init", "init": {"model": model}},
                {
                    "event": "result",
                    "result": {"status": "SUCCESS", "num_turns": turns, "response": "{}"},
                },
            ]
            with self.assertRaises(ValueError):
                unpack("antigravity", "\n".join(map(json.dumps, events)), "model")

    @unittest.skipUnless(available(), "requires tree-sitter")
    def test_real_extraction_binds_sources_and_report(self):
        repo = self.root / "kernel"
        repo.mkdir()
        file = repo / "s.c"
        file.write_text(
            "int dispatch(int x){return sys_read(x);}\nint sys_read(int x){\nreturn -ENOSYS;\n}\n"
        )
        s = load_profile("kernel")
        r = evaluate(repo, s, engine="coherent", exclude=[i.id for i in s.items if i.id != "FS02"])
        p = prepare(repo, r)
        self.assertEqual([x["id"] for x in p["packets"]], ["FS02"])
        verify_sources(p, repo)
        bad = copy.deepcopy(r)
        bad["method"]["review_queue"] = [{"id": "FS02"}]
        with self.assertRaises(ValueError):
            prepare(repo, bad)
        r["items"][0]["status"] = "invalid"
        with self.assertRaises(ValueError):
            prepare(repo, r)
        file.write_text("int sys_read(int x){return x;}")
        with self.assertRaises(ValueError):
            verify_sources(p, repo)


class PosthocAuditTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def _make_primary(self, folder: Path):
        from oskernel_agent.evaluation.judging.audit import MODEL
        from oskernel_agent.evaluation.provenance import manifest
        from oskernel_agent.evaluation.session import ENDPOINTS, tokens

        endpoint = next(iter(ENDPOINTS))
        std = load_profile("kernel")
        source_text = "project kernel/fs.c\nL1 [239] int free_kb = 935008;\nL2 [240] write_meminfo(free_kb);"
        req = {
            "model": MODEL,
            "messages": [
                {
                    "role": "user",
                    "content": json.dumps(
                        {
                            "independent_review": True,
                            "standard": {"id": "FS12"},
                            "source": source_text,
                        },
                        ensure_ascii=False,
                    ),
                }
            ],
        }
        raw_usage = {"prompt_tokens": 100, "completion_tokens": 20}
        resp = {"returned_models": [MODEL], "usage": raw_usage, "content": "{}"}
        req_sha = fingerprint([endpoint, req])
        resp_sha = fingerprint(resp)
        write(
            folder / "responses" / f"{req_sha}.json",
            {
                "request": req,
                "response": resp,
                "sha256": req_sha,
                "response_sha256": resp_sha,
            },
        )
        (folder / "calls.jsonl").write_text(
            json.dumps(
                {
                    "sha256": req_sha,
                    "status": 200,
                    "model": MODEL,
                    "returned_models": [MODEL],
                    "response_sha256": resp_sha,
                    "usage": raw_usage,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        report = {
            "standard": std.info,
            "source": {"tree_sha256": "a" * 64},
            "items": [
                {
                    "id": "FS12",
                    "name": "内存统计",
                    "role": "core",
                    "criterion": "输出空闲内存",
                    "status": "partial",
                    "reviewed": True,
                    "checks": [
                        {
                            "requirement": "创建节点",
                            "verdict": "supported",
                            "reason": "已创建",
                            "evidence": [{"ref": "kernel/fs.c:240-240"}],
                        },
                        {
                            "requirement": "动态读取",
                            "verdict": "contradicted",
                            "reason": "固定常数",
                            "evidence": [{"ref": "kernel/fs.c:239-239"}],
                        },
                    ],
                },
                {
                    "id": "MM01",
                    "name": "页表映射",
                    "role": "core",
                    "criterion": "建立映射",
                    "status": "unknown",
                    "reviewed": False,
                    "checks": [],
                },
            ],
            "merits": [],
            "validation": {"gaps": []},
            "method": {
                "channel": ENDPOINTS[endpoint],
                "model": MODEL,
                "returned_models": [MODEL],
                "mode": "semantic",
                "algorithm": "joint-witness-2",
                "engine": "coherent",
                "requests": 1,
                "request_sha256": [req_sha],
                "response_sha256": {req_sha: resp_sha},
                "usage": dict(tokens(raw_usage)),
            },
        }
        report["provenance"] = manifest(report)
        write(folder / "evaluation.json", report)
        return folder

    def test_posthoc_parse_rejects_replacement_and_bad_labels(self):
        from oskernel_agent.evaluation.judging.audit import parse as parse_audit

        group = {
            "A": {
                "uid": "FS12",
                "source": "project kernel/fs.c\nL1 [239] int free_kb = 935008;\nL2 [240] return free_kb;",
            }
        }
        ok = parse_audit('{"A":["challenge",["A1"],"固定常数写死"]}', group)
        self.assertEqual(ok["FS12"]["opinion"], "challenge")
        self.assertEqual(ok["FS12"]["citations"][0]["ref"], "kernel/fs.c:239")
        for bad in (
            '{"A":["yes",["A1"],"试图替换结论"]}',
            '{"A":["agree",[],"缺少引用"]}',
            '{"A":["agree",["239"],"用了物理行号"]}',
            '{"A":["agree",["A1","A1"],"重复引用"]}',
            '{"A":["agree",["B1"],"跨题引用"]}',
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_audit(bad, group)

    def test_validated_audit_partial_and_immutable_primary_score(self):
        import importlib.util
        import subprocess
        from oskernel_agent.evaluation.judging.audit import (
            MODEL,
            audit,
            is_complete,
            review_experiment,
            validated,
        )
        from oskernel_agent.evaluation.judging.runner import CliFailure, invoke

        exp_dir = self._make_primary(self.root / "primary_exp")
        report, sources = validated(exp_dir)
        self.assertEqual(list(sources), ["FS12"])

        # Writing audit output inside primary directory is forbidden
        with self.assertRaisesRegex(ValueError, "单独存放"):
            review_experiment(exp_dir, exp_dir / "sub")

        # Tampered primary decision is rejected
        tampered = self.root / "tampered"
        tampered.mkdir()
        write(tampered / "evaluation.json", dict(report, items=[]))
        with self.assertRaisesRegex(ValueError, "改动"):
            validated(tampered)

        # Partial offline audit marks missing batch as pending without calling subprocess
        audit_out = self.root / "audit_out"

        def only_gemini(req, *args):
            self.assertEqual(req["judge"], "antigravity")
            return dict(
                answer='{"A":["challenge",["A1"],"两方质疑也不改原判"]}',
                usage={"input_tokens": 9},
                cli="test",
                seconds=0.1,
            )

        with patch(INVOKE, side_effect=only_gemini):
            n, skipped = review_experiment(
                exp_dir, audit_out, online=True, judges=("antigravity",)
            )
        self.assertEqual((n, skipped), (1, 1))
        self.assertFalse((audit_out / "comments.json").exists())

        tasks = read(audit_out / "assignment.json")["tasks"]
        with self.assertRaisesRegex(ValueError, "联网"):
            audit(tasks, audit_out, online=True, allow_partial=True)
        partial = audit(tasks, audit_out, online=False, allow_partial=True)
        self.assertFalse(is_complete(partial))
        self.assertEqual(partial["reviews"]["codex"]["missing"], ["FS12"])

        # Load deepseek/report.py and confirm primary score never changes even when challenged
        spec = importlib.util.spec_from_file_location(
            "deepseek_report",
            Path(__file__).resolve().parents[1]
            / "experiments"
            / "standard_evaluation"
            / "deepseek"
            / "report.py",
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        prog_rows = {}
        prog_tasks = []
        for uid, ok, lvl, status, exp, obs in (
            ("FS02-wrong_value-c", False, "D2", "implemented", [[1, 112]], [[1, 113]]),
            ("FS12-mem_fixed-c", False, "D1", "partial", ["MemFree: 3 kB"] * 5, ["MemFree: 123 kB"] * 5),
            ("FS02-stub-c", False, "D3", "unknown", [[1, 10]], [[-1, 0]]),
            ("FS02-ok-c", True, "ok", "implemented", [[1, 10]], [[1, 10]]),
        ):
            prog_rows[uid] = dict(
                item=uid.split("-")[0],
                name=uid,
                status=status,
                role="core",
                reviewed=True,
                credit=None,
                family="demo",
                dataset="stateful",
                level=lvl,
                owner=None,
                observations=len(obs),
                runtime_pass=ok,
                expected=exp,
                observed=obs,
            )
            prog_tasks.append(
                dict(
                    uid=uid,
                    primary="p",
                    item=uid.split("-")[0],
                    answer=dict(项目=uid, 目标="演示", 原判="有实现证据", 理由=[]),
                    source="project a.c\nL1 [1] return 0;",
                )
            )
        primary_data = {
            "programs": dict(model=MODEL, rows=prog_rows, requests=3),
            "kairix": dict(
                model=MODEL,
                rows={"FS12": dict(item="FS12", name="内存", status="partial", role="core", reviewed=True, credit=None)},
                origin={},
                requests=1,
                counts={"core": {"partial": 1}, "extension": {}, "mechanism": {}},
                skipped={"MM01": "no_entry"},
                merits=[],
                gaps=[],
            ),
            "sc7": dict(
                model=MODEL,
                rows={},
                origin={},
                requests=0,
                counts={"core": {}, "extension": {}, "mechanism": {}},
                skipped={},
                merits=[],
                gaps=[],
            ),
            "mossos": dict(
                model=MODEL,
                rows={},
                origin={},
                requests=0,
                counts={"core": {}, "extension": {}, "mechanism": {}},
                skipped={},
                merits=[],
                gaps=[],
            ),
        }
        before = mod.results(primary_data)
        prog_audit = {
            "purpose": "audit-only",
            "tasks_sha256": fingerprint(prog_tasks),
            "reviews": {
                j: {
                    "model": JUDGES[j],
                    "notes": {
                        t["uid"]: {"opinion": "challenge", "reason": "质疑", "citations": []}
                        for t in prog_tasks
                    },
                    "records": [],
                }
                for j in JUDGES
            },
        }
        empty_audit = {
            "purpose": "audit-only",
            "tasks_sha256": fingerprint([]),
            "reviews": {j: {"model": JUDGES[j], "notes": {}, "records": []} for j in JUDGES},
        }
        audits = {
            "programs": prog_audit,
            "kairix": partial,
            "sc7": empty_audit,
            "mossos": empty_audit,
        }
        all_tasks = {"programs": prog_tasks, "kairix": tasks, "sc7": [], "mossos": []}
        out_html = self.root / "html_out"
        out_html.mkdir()
        mod.deliver(out_html, primary_data, audits, all_tasks)
        self.assertEqual(read(out_html / "primary-results.json"), before)
        self.assertIn("待补审", (out_html / "kairix.html").read_text(encoding="utf-8"))
        self.assertEqual(
            read(out_html / "audit-results.json")["kairix"]["judges"]["codex"]["opinions"],
            {"pending": 1},
        )

        # CLI usage limit categorization
        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="codex 0.1\n", stderr="")
            return subprocess.CompletedProcess(
                cmd, 1, stdout='{"error":"You’ve hit your usage limit"}\n', stderr=""
            )

        with patch("shutil.which", return_value="/usr/bin/codex"), patch(
            "subprocess.run", side_effect=fake_run
        ):
            with self.assertRaises(CliFailure) as ctx:
                invoke({"judge": "codex", "model": "gpt-6-astra", "prompt": "hi"}, "agy", 10)
            self.assertEqual(ctx.exception.category, "usage limit")
