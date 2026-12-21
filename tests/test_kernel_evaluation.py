"""Integration boundaries for the full profile, semantic retrieval and paid replay."""

import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from oskernel_agent.evaluation.__main__ import main
from oskernel_agent.evaluation.pipeline import evaluate
from oskernel_agent.evaluation.review import Reviewer
from oskernel_agent.evaluation.session import BailianSession, ENDPOINTS
from oskernel_agent.evaluation.standard import DOMAINS, load_profile, load_standard


class KernelEvaluationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.spec = {
            "id": "control",
            "title": "test",
            "scope": "local",
            "items": [
                {
                    "id": "B",
                    "name": "保存",
                    "entries": ["sys_item"],
                    "checks": [["store", "保存", "save_record"]],
                }
            ],
        }

    def run_case(self, src, **kwargs):
        (self.repo / "kernel.c").write_text(src)
        path = self.root / "std.json"
        path.write_text(json.dumps(self.spec))
        return evaluate(self.repo, load_standard(path), **kwargs)["items"][0]

    def test_profile(self):
        std = load_profile("kernel-v1")
        self.assertEqual(47, sum(not i.base for i in std.items))
        self.assertEqual(19, sum(bool(i.base) for i in std.items))
        self.assertEqual(132, sum(len(i.checks) for i in std.items))
        self.assertEqual(set(DOMAINS), {i.domain for i in std.items})
        (self.repo / "main.c").write_text("int main() { return 0; }")
        out = self.root / "out"
        with patch(
            "oskernel_agent.evaluation.session.BailianSession._post", side_effect=AssertionError
        ):
            main(
                ["--repo", str(self.repo), "--out", str(out), "--profile", "kernel", "--jobs", "3"]
            )
        report = json.loads((out / "evaluation.json").read_text())
        self.assertEqual(10, len(report["domains"]))
        self.assertEqual("static", report["method"]["mode"])

    def test_switch_alias_and_adaptive_call_depth(self):
        result = self.run_case("""int dispatch(int n) {
    switch(n) {
    case SYS_item: return renamed(n);
    }
}
int renamed(int n) { return transfer(n); }
int transfer(int n) { return persist(n); }
int persist(int n) { return store(n); }
int store(int n) { return save_record(n); }
""")
        self.assertEqual("implemented", result["status"])
        self.assertTrue(result["retrieval"]["expanded"])
        self.assertEqual(4, len(result["checks"][0]["route"]))

    def test_handler_table(self):
        result = self.run_case("""int sys_item(int n) { return save_record(n); }
static handler syscalls[] = {
    [SYS_item] = sys_item,
};
""")
        self.assertEqual("implemented", result["status"])

    def test_project_calls_vendor_via_wrapper(self):
        self.spec["items"][0].update(entries=["persist"], anchor="kernel")
        (self.repo / "vendor").mkdir()
        (
            self.repo / "vendor" / "store.c"
        ).write_text("""int persist(int n) { return save_record(n); }
int backend(int n) { return persist(n); }
""")
        self.assertEqual("unknown", self.run_case("int boot() { return 0; }")["status"])
        result = self.run_case("int boot() { return backend(1); }")
        self.assertEqual("implemented", result["status"])
        self.assertEqual(
            ["project", "third_party"], [s["origin"] for s in result["checks"][0]["route"]]
        )

    def test_alternatives_do_not_pool_proofs(self):
        self.spec["items"][0].update(
            entries=["sys_item", "sys_other"],
            checks=[["a", "写", "write_data"], ["b", "保存", "save_record"]],
        )
        row = self.run_case("""int dispatch(int n) {
    if (n) return sys_item(n);
    return sys_other(n);
}
int sys_item(int n) { return write_data(n); }
int sys_other(int n) { return save_record(n); }
""")
        self.assertEqual("unknown", row["status"])
        self.assertEqual(2, row["retrieval"]["entries"])
        self.assertEqual(1, row["retrieval"]["selected"])

    def test_rust_trait_in_dependency(self):
        self.spec["items"][0].update(entries=["Device::write"], anchor="kernel")
        (self.repo / "vendor").mkdir()
        (self.repo / "vendor" / "dev.rs").write_text("""impl DeviceWrite for Device {
    fn write(&self, n:usize) { save_record(n); }
}
""")
        (self.repo / "main.rs").write_text("fn main() { let dev = Device::new(); }")
        row = self.run_case("")
        self.assertEqual("implemented", row["status"])
        self.assertEqual("third_party", row["checks"][0]["evidence"][0]["origin"])

    def test_disagreeing_readings_cannot_override_stub(self):
        reviewer = Reviewer("", "", "test")
        response = {
            "checks": [{"id": "store", "verdict": "supported", "reason": "ok", "evidence": ["L1"]}]
        }
        with patch.object(reviewer, "_ask", return_value=response):
            result = self.run_case(
                """int dispatch(int n) { return sys_item(n); }
int sys_item(int n) { return -ENOSYS; }""",
                reviewer=reviewer,
            )
        self.assertEqual("unknown", result["status"])
        self.assertEqual("missing", result["static_status"])

    def test_semantic_follow_up_is_limited_to_attached_functions(self):
        reviewer = Reviewer("", "", "test")
        asked = []

        def ask(req):
            asked.append(req)
            if len(asked) == 1:
                return {
                    "checks": [{"id": "store", "verdict": "unknown", "reason": "more"}],
                    "need": ["helper", "unrelated"],
                }
            self.assertFalse(any("unrelated" in s["text"] for s in req["source"].values()))
            key = next(k for k, s in req["source"].items() if "last_number" in s["text"])
            return {
                "checks": [
                    {"id": "store", "verdict": "supported", "reason": "ok", "evidence": [key]}
                ]
            }

        src = (
            "int dispatch(int n) { return sys_item(n); }\nint sys_item(int n) { return helper(n); }\nint helper(int n) {\n"
            + "    n++;\n" * 26
            + "    last_number = n;\n"
            + "    n++;\n" * 12
            + "    return n;\n}\nint unrelated(int n) { return n; }"
        )
        with patch.object(reviewer, "_ask", side_effect=ask):
            row = self.run_case(src, reviewer=reviewer)
        self.assertEqual("implemented", row["status"])
        self.assertEqual(3, len(asked))

    def session(self, endpoint=next(iter(ENDPOINTS))):
        config = self.root / "config.toml"
        config.write_text('[api]\nkey="synthetic-key-for-session"\nbase_url="' + endpoint + '"\n')
        return BailianSession(self.root / "out", config=config)

    def test_replay_costs_and_secret_isolation(self):
        session = self.session()
        result = {
            "content": "{}",
            "returned_models": [session.model],
            "finish_reason": "stop",
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 20,
                "prompt_tokens_details": {"cached_tokens": 50},
            },
        }
        with patch.object(session, "_post", return_value=result) as post:
            self.assertEqual(result, session.complete({"q": 1}))
            self.assertEqual(result, session.complete({"q": 1}))
            self.assertEqual(1, post.call_count)
        self.assertEqual(0.00028, session.summary()["new_estimated_rmb"])
        self.assertEqual(1, session.summary()["replayed"])
        for path in (self.root / "out").rglob("*"):
            if path.is_file():
                self.assertNotIn("synthetic-key-for-session", path.read_text())
        with self.assertRaises(ValueError):
            self.session("https://dashscope.aliyuncs.com.example.com/compatible-mode/v1")

    def test_transient_retry_and_redacted_failure(self):
        session = self.session()

        def error(n):
            return urllib.error.HTTPError("url", n, "synthetic-key-for-session", {}, None)

        with (
            patch("oskernel_agent.evaluation.session.time.sleep"),
            patch.object(session, "_post", side_effect=[error(429), error(401)]),
        ):
            with self.assertRaisesRegex(ValueError, "401"):
                session.complete({})
        self.assertEqual(2, session.summary()["failed_attempts"])
        self.assertNotIn(
            "synthetic-key-for-session", (self.root / "out" / "calls.jsonl").read_text()
        )

    def test_gap_grades_and_exclusion(self):
        (self.repo / "kernel.c").write_text(
            'void dir_init(void) { create_file("/proc/meminfo", "MemFree: 123 kB"); }'
        )
        result = evaluate(self.repo, load_profile("filesystem"))
        gaps = result["validation"]["gaps"]
        self.assertEqual(["FS12"], [g["id"] for g in gaps])
        self.assertEqual(
            ("P1", "D1", "fixed_output"),
            (gaps[0]["severity"], gaps[0]["difficulty"], gaps[0]["kind"]),
        )
        self.assertFalse(
            evaluate(self.repo, load_profile("filesystem"), exclude=["FS12"])["validation"]["gaps"]
        )

    def test_no_network_replay_even_when_missing(self):
        original = self.session()
        result = {
            "content": "{}",
            "returned_models": [original.model],
            "finish_reason": "stop",
            "usage": {"prompt_tokens": 12, "completion_tokens": 2},
        }
        with patch.object(original, "_post", return_value=result):
            original.complete({"demo": 1})
        previous = self.root / "out"
        (previous / "evaluation.json").write_text(
            json.dumps({"method": {"model": original.model, **original.summary()}})
        )
        (self.root / "config.toml").unlink()
        with patch.object(BailianSession, "_post", side_effect=AssertionError):
            session = BailianSession.replay(previous)
            self.assertEqual(result, session.complete({"demo": 1}))
            with self.assertRaisesRegex(ValueError, "未联网"):
                session.complete({"demo": 2})
        self.assertEqual(0, session.summary()["physical_requests"])

    def test_unknown_backend_cannot_gain_credit(self):
        self.spec["items"].append(
            {
                "id": "A",
                "base": "B",
                "name": "记录",
                "entries": ["sys_item"],
                "checks": [["record", "记录", "record_change"]],
            }
        )
        (self.repo / "lib").mkdir()
        (self.repo / "lib" / "import.c").write_text(
            "int record_change(int n) { return queue_update(n); }"
        )
        src = """int dispatch(int n) { return sys_item(n); }
int sys_item(int n) {
    if (n > 0) { record_change(n); }
    return save_record(n);
}"""
        self.run_case(src)
        result = evaluate(self.repo, load_standard(self.root / "std.json"))
        self.assertEqual("unverified", result["items"][1]["merit"])
        self.assertEqual([], result["merits"])

    def test_open_proposal_requires_an_explicit_vote(self):
        reviewer = Reviewer("", "", "test")
        src = """int dispatch(int n) { return sys_item(n); }
int sys_item(int n) {
    if (n > 0) { record_change(n); }
    return save_record(n);
}"""

        def ask(req):
            if req.get("merit_only"):
                return {"accept_merit": False}
            record = next(k for k, v in req["source"].items() if "record_change" in v["text"])
            save = next(k for k, v in req["source"].items() if "save_record" in v["text"])
            return {
                "checks": [
                    {"id": "store", "verdict": "supported", "reason": "ok", "evidence": [save]}
                ],
                "merit": {"name": "增量", "delta": "记录变化", "evidence": [record]},
            }

        with patch.object(reviewer, "_ask", side_effect=ask) as mock:
            self.run_case(src, reviewer=reviewer)
            self.assertEqual(3, mock.call_count)
            self.assertTrue(mock.call_args.args[0]["merit_only"])

    def test_generic_rust_methods_are_not_vendor_ownership(self):
        (self.repo / "vendor").mkdir()
        (self.repo / "vendor" / "other.rs").write_text("pub fn push(n:usize) { other_storage(n); }")
        (self.repo / "main.rs").write_text("""fn dispatch(n:usize) { sys_item(n); }
fn sys_item(n:usize) {
    save_record(n);
    if n > 0 { events.push(n); }
}""")
        self.spec["items"].append(
            {
                "id": "A",
                "base": "B",
                "name": "记录",
                "entries": ["sys_item"],
                "checks": [["record", "记录", r"events\.push"]],
            }
        )
        self.run_case("")
        result = evaluate(self.repo, load_standard(self.root / "std.json"))
        self.assertEqual("credited", result["items"][1]["merit"])

    def test_local_and_cross_function_difficulty(self):
        self.spec["items"][0]["checks"].append(
            ["change", "提交变化", "submit_change", "ignore_change"]
        )
        for src, expected in [
            ("int sys_item(int n) { save_record(n); ignore_change(n); }", "D2"),
            (
                "int sys_item(int n) { save_record(n); return helper(n); }\nint helper(int n) { ignore_change(n); }",
                "D3",
            ),
        ]:
            with self.subTest(expected=expected):
                self.run_case("int dispatch(int n) { return sys_item(n); }\n" + src)
                report = evaluate(self.repo, load_standard(self.root / "std.json"))
                gap = report["validation"]["gaps"][0]
                self.assertEqual(("P2", expected), (gap["severity"], gap["difficulty"]))

    def test_test_setup_and_rejected_extensions_cannot_be_open_merits(self):
        src = """int dispatch(int n) { return sys_item(n); }
int sys_item(int n) {
    if (n > 0) { record_change(n); }
    return save_record(n);
}"""
        self.run_case(src)
        reviewer = Reviewer("", "", "test")
        for title in ["启动时选择LTP用例", "额外记录"]:
            with self.subTest(title=title):
                if title == "额外记录":
                    self.spec["items"].append(
                        {
                            "id": "A",
                            "base": "B",
                            "name": "记录",
                            "entries": ["sys_item"],
                            "checks": [["record", "记录", "record_change"]],
                        }
                    )
                    self.run_case(src)

                def ask(req):
                    target = "record_change" if req["standard"]["base"] else "save_record"
                    ref = next(k for k, v in req["source"].items() if target in v["text"])
                    record = next(
                        k for k, v in req["source"].items() if "record_change" in v["text"]
                    )
                    return {
                        "checks": [
                            {
                                "id": next(iter(req["standard"]["requirements"])),
                                "verdict": "supported",
                                "reason": "ok",
                                "evidence": [ref],
                            }
                        ],
                        "merit": {"name": title, "delta": "额外机制", "evidence": [record]},
                        "accept_merit": True,
                    }

                with patch.object(reviewer, "_ask", side_effect=ask):
                    report = evaluate(
                        self.repo, load_standard(self.root / "std.json"), reviewer=reviewer
                    )
                    self.assertFalse(any(m["kind"] == "open" for m in report["merits"]))

    def test_trait_wrapper_not_the_returned_device(self):
        (self.repo / "main.rs").write_text("""fn dispatch(n:usize) { sys_item(n); }
fn sys_item(n:usize) { factory()?.transfer(n); }
impl Write for Wrapper {
    fn transfer(&self, n:usize) { save_record(n); }
}
""")
        (self.repo / "other.rs").write_text("""impl Write for Other {
    fn transfer(&self, n:usize) { send(n); }
}""")
        self.assertEqual("unknown", self.run_case("")["status"])
