"""Regression, invariant and metamorphic checks for the bounded 2026 solver."""

import json
import random
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from oskernel_agent.evaluation.control import available, combine
from oskernel_agent.evaluation.pipeline import evaluate
from oskernel_agent.evaluation.planner import Witness, solve
from oskernel_agent.evaluation.review import Reviewer
from oskernel_agent.evaluation.session import BailianSession
from oskernel_agent.evaluation.source import Block, Source, Sources
from oskernel_agent.evaluation.standard import load_profile


@unittest.skipUnless(available(), "requires the project's three tree-sitter packages")
class JointEvaluation(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.repo = self.root / "kernel"
        self.repo.mkdir()
        self.std = load_profile("kernel")

    def assess(self, code, item="FS02", engine="coherent", reviewer=None):
        (self.repo / "entry.c").write_text(code)
        report = evaluate(
            self.repo,
            self.std,
            engine=engine,
            reviewer=reviewer,
            exclude=[i.id for i in self.std.items if i.id != item],
        )
        return next(i for i in report["items"] if i["id"] == item), report

    def handler(self, body, **kwargs):
        return self.assess(
            "int dispatch(int x){return sys_read(x);}\nint sys_read(int x){\n" + body + "\n}\n",
            **kwargs,
        )[0]

    def test_disallow_dormant_and_mutually_exclusive(self):
        for body in [
            "if (x) {fdget(x);} else {fileread(x,buf);}",
            "if (x) {fdget(x); return 0;} return fileread(x,buf);",
            "if (x) fdget(x);\nif (!x) fileread(x,buf);",
            "if(0) {fdget(x); fileread(x,buf);}",
            "return 1;\nfdget(x); fileread(x,buf);",
            "switch(x) {case 1:fdget(x);break;default:fileread(x,buf);}",
            "int handle = fdget(x);\nreturn fileread(x,buf);",
            "0 && fdget(x);\nreturn fileread(x,buf);",
        ]:
            with self.subTest(body=body):
                self.assertEqual("implemented", self.handler(body, engine="legacy")["status"])
                self.assertEqual("unknown", self.handler(body)["status"])

    def test_separate_operations_are_allowed(self):
        code = """int syscall(int n){return sys_futex(n);}
int sys_futex(int op){
    switch(op){
    case WAIT: return wait_queue(op);
    case WAKE: return wake_task(op);
    }
}"""
        row, _ = self.assess(code, "IP03")
        self.assertEqual("implemented", row["status"])
        self.assertEqual("alternatives", row["retrieval"]["certificate"]["policy"])

    def test_conditions_propagate_and_second_route_survives(self):
        code = """int dispatch(int x){return sys_read(x);}
int lookup(int x){return fdget(x);}
int transfer(int x){return fileread(x,buf);}
int sys_read(int x){
    if(x){return lookup(x);}
    return transfer(x);
}"""
        row, _ = self.assess(code)
        self.assertEqual("unknown", row["status"])
        self.assertEqual("incompatible", row["retrieval"]["certificate"]["decision"])
        row, _ = self.assess(code.replace("return transfer(x);", "return transfer(lookup(x));"))
        self.assertEqual("implemented", row["status"])

    def test_stub_classification_and_ablation(self):
        for code, level in [
            ("return -ENOSYS;", "D1"),
            ("int f=fdget(x);\nreturn -ENOSYS;", "D2"),
            ("return relay(x);", "D3"),
        ]:
            r, report = self.assess(
                "int dispatch(int x){return sys_read(x);}\nint sys_read(int x){\n"
                + code
                + "\n}\nint relay(int x){return deeper(x);}\nint deeper(int x){return reject(x);}\nint reject(int x){return -ENOSYS;}"
            )
            self.assertEqual("missing", r["status"])
            self.assertEqual(
                {("P1", level)},
                {(g["severity"], g["difficulty"]) for g in report["validation"]["gaps"]},
            )

    def test_project_reselection_only_for_locally_implemented_increment(self):
        std = load_profile("scheduler")
        (self.repo / "vendor").mkdir()
        (self.repo / "vendor/queue.c").write_text("""void lib_balance(){
    if(nr_running){steal_remote();}
}
int pick_next(){return READY;}
int switch_to(int x){return x;}""")
        (self.repo / "scheduler.c").write_text("""int main(){return scheduler();}
int scheduler(){
    lib_balance();
    project_balance();
    int t=pick_next();
    return switch_to(t);
}
void project_balance(){
    if(is_idle()){
            steal_task();
        }
}""")
        for engine, want in (("coherent", 1), ("no-project", 0)):
            out = evaluate(self.repo, std, engine=engine)
            self.assertEqual(want, len(out["merits"]))
            self.assertIn("SC05", out["validation"]["implemented_with_library_evidence"])
        self.assertFalse(evaluate(self.repo, std, ownership={"scheduler.c": "unknown"})["merits"])

    def test_repair_failure_does_not_fabricate_votes(self):
        reviewer = Reviewer("", "", "test")
        with patch.object(reviewer, "_ask", return_value={}):
            row = self.handler("int f = fdget(x);\nreturn fileread(f,buf);", reviewer=reviewer)
        self.assertEqual("unknown", row["status"])
        for check in row["checks"]:
            self.assertNotIn("votes", check)
            self.assertEqual("invalid_reading", check["abstention"])

    def test_both_readings_must_cite_anchors(self):
        def ask(req):
            lines = {v["text"].strip(): k for k, v in req["source"].items()}
            self.assertFalse(any("distractor" in line for line in lines))
            return dict(
                checks=[
                    dict(
                        id="lookup",
                        verdict="supported",
                        reason="lookup",
                        evidence=[lines["if(!fdget(x))"], lines["return -1;"]],
                    ),
                    dict(
                        id="read",
                        verdict="supported",
                        reason="read",
                        evidence=[lines["return fileread(x,buf);"]],
                    ),
                ]
            )

        code = """int dispatch(int x){return sys_read(x);}
int distractor(){return 0;}
int sys_read(int x){
if(!fdget(x))
    return -1;
return fileread(x,buf);
}"""
        reviewer = Reviewer("", "", "test")
        with patch.object(reviewer, "_ask", side_effect=ask):
            row, _ = self.assess(code, reviewer=reviewer)
            before, _ = self.assess(code, reviewer=reviewer, engine="joint-v1")
        self.assertEqual("unknown", before["status"])
        self.assertEqual("implemented", row["status"])
        self.assertEqual(2, len(row["checks"][0]["readings"][0]["evidence"]))
        self.assertEqual(1, len(row["checks"][0]["evidence"]))

    def test_report_preserves_static_alerts_when_model_abstains(self):
        from oskernel_agent.evaluation.report import render

        reviewer = Reviewer("", "", "test")

        def unknown(data):
            self.assertIn("sys_read", [r[0] for r in data["function_ranges"]])
            return {
                "checks": [dict(id=k, verdict="unknown", reason="待核") for k in ("lookup", "read")]
            }

        with patch.object(reviewer, "_ask", side_effect=unknown):
            row, report = self.assess(
                "int dispatch(int x){return sys_read(x);}\nint sys_read(int x){return -ENOSYS;}",
                reviewer=reviewer,
            )
        self.assertEqual("unknown", row["status"])
        self.assertEqual("static_conflict", report["method"]["review_queue"][0]["kind"])
        self.assertIn("需人工复核", render(report))

    def test_transformed_handle_is_queued_without_changing_the_score(self):
        for handle in ("handle", "handle + 3"):
            row, report = self.assess(
                "int dispatch(int x){return sys_read(x);}\nint sys_read(int x){ int handle=fdget(x); return fileread("
                + handle
                + ",buf); }"
            )
            self.assertEqual("implemented", row["status"])
            self.assertEqual(bool(report["method"]["review_queue"]), "+" in handle)

    def test_rust_module_scope(self):
        for crate in ("user", "os"):
            path = self.repo / crate / "src"
            path.mkdir(parents=True)
            (path / "io.rs").write_text(
                "pub fn sys_read(x:i32) -> i32 {let f=fdget(x);fileread(f,buf)}"
            )
        file = self.repo / "os/src/mod.rs"
        file.write_text("mod io;\nuse io::*;\npub fn syscall(x:i32)->i32 {sys_read(x)}")
        row, _ = self.assess("int other(){return 0;}")
        self.assertEqual("implemented", row["status"])
        file.write_text("mod io;\npub fn syscall(x:i32)->i32 {sys_read(x)}")
        row, _ = self.assess("int other(){return 0;}")
        self.assertEqual("unknown", row["status"])

    def test_solver_matches_enumeration_and_order_invariance(self):
        rng = random.Random(2026)
        item = next(i for i in self.std.items if i.id == "PR01")
        block = Block("unit.c", 1, "getpid", "", ())

        def witness(n):
            return Witness(
                block,
                Source(f"unit.c:{n}-{n}", "project", "", ""),
                (),
                ((rng.choice("ab"), str(rng.randrange(2))),),
                n,
                n + 1,
            )

        for _ in range(250):
            a, b = ([witness(n + start) for n in range(rng.randrange(6))] for start in [1, 10])
            valid = [
                (abs(x.start - y.start), x.start, y.start)
                for x in a
                for y in b
                if len(dict(x.guard + y.guard)) == len(set(x.guard + y.guard))
            ]
            for order in [(a, b), (list(reversed(a)), list(reversed(b)))]:
                chosen = solve(item, order)
                self.assertEqual(
                    min(valid)[1:] if valid else None,
                    tuple(w.start for w in chosen) if chosen else None,
                )
        self.assertIsNone(combine((("x", "1"),), (("x", "0"),)))

    def test_index_and_decision_binding(self):
        row, report = self.assess("int main(){return 0;}")
        index = Sources(self.repo)
        with self.assertRaises(ValueError):
            evaluate(self.root, self.std, sources=index)
        other = evaluate(
            self.repo,
            self.std,
            engine="coherent",
            sources=index,
            exclude=[i.id for i in self.std.items if i.id != row["id"]],
            jobs=4,
        )
        self.assertEqual(
            report["provenance"]["decision_sha256"], other["provenance"]["decision_sha256"]
        )

    def test_changed_cached_answer_rejected_even_if_request_matches(self):
        config = self.root / "mock.toml"
        config.write_text(
            '[api]\nbase_url="https://dashscope.aliyuncs.com/compatible-mode/v1"\nkey="dummy-noncredential"'
        )
        session = BailianSession(self.root, config=config)
        response = {
            "content": "{}",
            "returned_models": [session.model],
            "usage": {},
            "finish_reason": "stop",
        }
        with patch.object(session, "_post", return_value=response):
            session.complete({"demo": True})
        (self.root / "evaluation.json").write_text(
            json.dumps(dict(method=dict(model=session.model, **session.summary())))
        )
        record = next((self.root / "responses").glob("*.json"))
        obj = json.loads(record.read_text())
        obj["response"]["content"] = "changed"
        record.write_text(json.dumps(obj))
        with self.assertRaisesRegex(ValueError, "摘要"):
            BailianSession.replay(self.root).complete({"demo": True})
