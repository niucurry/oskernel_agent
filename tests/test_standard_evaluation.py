"""Small synthetic kernels for attribution, coverage, replay and citation regressions."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from oskernel_agent.audit.repo_index import FrozenRepoIndex
from oskernel_agent.evaluation.__main__ import main
from oskernel_agent.evaluation.pipeline import aggregate, evaluate
from oskernel_agent.evaluation.report import render
from oskernel_agent.evaluation.review import Reviewer
from oskernel_agent.evaluation.standard import load_standard


DISPATCH = "int dispatch(int n) { return sys_item(n); }\n"
ADAPTER = "int sys_item(int n) { return backend(n); }\n"
CORE = """int backend(int n) {
    if (n > 0) { record_change(n); }
    return save_record(n);
}
"""


class StandardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = self.root / "sample"
        self.path = self.root / "standard.json"
        self.spec = {
            "id": "test",
            "title": "test",
            "scope": "test",
            "items": [
                {
                    "id": "B",
                    "name": "存储",
                    "entries": ["sys_item"],
                    "checks": [["write", "保存", r"save_record\("]],
                },
                {
                    "id": "A",
                    "name": "增量",
                    "base": "B",
                    "entries": ["sys_item"],
                    "checks": [["record", "记录变化", r"record_change\("]],
                },
            ],
        }
        self.write("kernel.c", DISPATCH + ADAPTER)

    def write(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def standard(self):
        self.path.write_text(json.dumps(self.spec), encoding="utf-8")
        return load_standard(self.path)

    def run_eval(self, **kw):
        return evaluate(self.repo, self.standard(), **kw)

    def test_dependency_counts_for_both_capabilities_but_never_merit(self):
        for directory in ("vendor", "third_party", "external", "3rdparty", "third-party", "deps"):
            with self.subTest(directory=directory):
                name = directory + "/storage/backend.c"
                self.write(name, CORE)
                r = self.run_eval(ownership={directory: "project"})
                self.assertEqual(["implemented", "implemented"], [x["status"] for x in r["items"]])
                self.assertEqual("dependency", r["items"][1]["merit"])
                self.assertEqual(r["merits"], [])
                proof = r["items"][0]["checks"][0]
                self.assertEqual("third_party", proof["evidence"][0]["origin"])
                self.assertEqual(2, len(proof["route"]))
                if directory in ("vendor", "third_party"):
                    self.assertNotIn(name, FrozenRepoIndex(self.repo).files)
                (self.repo / name).unlink()

    def test_disconnected_library_is_not_a_capability(self):
        self.write("kernel.c", DISPATCH + "int sys_item(int n) { return 0; }\n")
        self.write("vendor/backend.c", CORE)
        self.assertEqual(self.run_eval()["basic"], {"unknown": 1})
        self.write("kernel.c", ADAPTER)
        self.assertEqual(self.run_eval()["basic"], {"unknown": 1})

    def test_vendor_dispatch_target(self):
        self.write("kernel.c", DISPATCH)
        self.write("third_party/fs/api.c", CORE.replace("backend", "sys_item"))
        self.assertEqual(self.run_eval()["items"][1]["merit"], "dependency")
        (self.repo / "kernel.c").unlink()
        self.write("third_party/fs/dispatch.c", DISPATCH)
        self.assertEqual(self.run_eval()["basic"], {"unknown": 1})

    def test_mixed_implementation_only_local_increment_is_credited(self):
        self.write("vendor/lib/io.c", "int backend(int n) { return save_record(n); }")
        self.write(
            "kernel.c",
            DISPATCH
            + """int sys_item(int n) {
    if (n > 0) { record_change(n); }
    return backend(n);
}""",
        )
        r = self.run_eval()
        self.assertEqual(["A"], [x["id"] for x in r["merits"]])
        self.assertEqual(["project"], [x["origin"] for x in r["merits"][0]["evidence"]])
        self.assertEqual("third_party", r["items"][0]["checks"][0]["evidence"][0]["origin"])

    def test_source_mapping_and_renamed_library(self):
        self.write("imported/backend.c", CORE)
        self.assertEqual(len(self.run_eval()["merits"]), 1)
        for tag in ("unknown", "third_party"):
            r = self.run_eval(ownership={"imported": tag})
            self.assertEqual([], r["merits"])
            self.assertEqual({"implemented": 1}, r["basic"])
        self.write("imported/Cargo.toml", '[package]\nname="lwext4_rust"')
        self.assertEqual("dependency", self.run_eval()["items"][1]["merit"])
        self.write("imported/Cargo.toml", '[package]\nname="other"')
        self.write("imported/backend.c", "/** @addtogroup lwext4 */\n" + CORE)
        self.assertEqual("dependency", self.run_eval()["items"][1]["merit"])

    def test_pure_wrapper_is_not_a_merit(self):
        self.write("core.c", "int backend(int n) { record_change(n); return save_record(n); }")
        self.assertEqual("unverified", self.run_eval()["items"][1]["merit"])

    def test_disabled_code_comments_and_strings_are_not_evidence(self):
        self.write(
            "core.c",
            """int backend(int n) {
#if 0
    return save_record(n);
#endif
    // save_record(n);
    log("save_record(n)");
    return 0;
}""",
        )
        self.assertEqual({"unknown": 1}, self.run_eval()["basic"])

    def test_real_line_numbers_after_string_removal_and_html_escaping(self):
        self.write(
            "core.c",
            """int backend(int n) {
    log("long string containing fake save_record(n)");
    return save_record(n); // <script>alert(1)</script>
}""",
        )
        r = self.run_eval()
        self.assertEqual("core.c:3-3", r["items"][0]["checks"][0]["evidence"][0]["ref"])
        self.assertNotIn("<script>", render(r))

    def test_statuses(self):
        self.write("kernel.c", DISPATCH + "int sys_item(int n) { return -ENOSYS; }")
        self.assertEqual({"missing": 1}, self.run_eval()["basic"])
        self.assertEqual("partial", aggregate(["supported", "contradicted"]))
        self.assertEqual("unknown", aggregate(["supported", "unknown"]))
        r = self.run_eval(exclude=["B"])
        self.assertEqual(["not_applicable"] * 2, [x["status"] for x in r["items"]])

    def test_rust_patch_is_still_library_evidence(self):
        (self.repo / "kernel.c").unlink()
        self.write(
            "src/main.rs",
            """pub fn dispatch(n: i32) -> i32 { sys_item(n) }
pub fn sys_item(n: i32) -> i32 { storage::backend(n) }""",
        )
        self.write(
            "vendor/storage/src/lib.rs",
            """pub fn backend(n: i32) -> i32 {
    if n > 0 { record_change(n); }
    save_record(n)
}""",
        )
        self.write("Cargo.toml", '[patch.crates-io]\nstorage={path="vendor/storage"}')
        result = self.run_eval()
        self.assertEqual({"implemented": 1}, result["basic"])
        self.assertEqual([], result["merits"])

    def test_bad_standards_rejected(self):
        self.spec["items"][1]["base"] = "missing"
        with self.assertRaises(ValueError):
            self.standard()
        self.spec["items"][1]["id"] = "B"
        with self.assertRaises(ValueError):
            self.standard()

    def test_offline_cli_and_default_requirements(self):
        self.write(
            "kernel.c",
            """void dir_init(void) {
    create_file("/proc/meminfo", "MemFree: 123 kB");
}""",
        )
        out = self.root / "out"
        with patch("oskernel_agent.evaluation.review.complete", side_effect=AssertionError):
            self.assertEqual(0, main(["--repo", str(self.repo), "--out", str(out)]))
        report = json.loads((out / "evaluation.json").read_text())
        self.assertEqual(84, len(report["items"]))
        self.assertEqual("partial", report["items"][11]["status"])
        self.assertIn("部分实现", (out / "report.html").read_text())

    def test_model_cannot_award_library_or_invent_lines(self):
        self.write("vendor/lib/io.c", CORE)
        reviewer = Reviewer("", "", "local")
        self.spec["items"] = self.spec["items"][:1]

        def ask(req):
            key = next(k for k, s in req["source"].items() if "record_change" in s["text"])
            return {
                "checks": [
                    {"id": "write", "verdict": "supported", "reason": "ok", "evidence": [key]}
                ],
                "merit": {"name": "false", "delta": "extra", "evidence": [key]},
                "accept_merit": True,
            }

        with patch.object(reviewer, "_ask", side_effect=ask):
            self.assertEqual([], self.run_eval(reviewer=reviewer)["merits"])
        bad = {
            "checks": [
                {"id": "write", "verdict": "supported", "reason": "ok", "evidence": ["fake"]}
            ]
        }
        with patch.object(reviewer, "_ask", return_value=bad), self.assertRaises(ValueError):
            self.run_eval(reviewer=reviewer)

    def test_library_call_inside_local_condition_cannot_earn_merit(self):
        self.write(
            "kernel.c",
            DISPATCH
            + """int sys_item(int n) {
    if (n > 0) { record_change(n); }
    return save_record(n);
}""",
        )
        self.write("vendor/backend.c", "int record_change(int n) { return queue_update(n); }")
        row = self.run_eval()["items"][1]
        self.assertEqual("implemented", row["status"])
        self.assertEqual("dependency", row["merit"])

    def test_unknown_implementation_and_library_stub(self):
        self.write("kernel.c", DISPATCH + "int sys_item(int n) { return save_record(n); }")
        self.write("third_party/fs/backend.c", "int save_record(int n) { return -ENOSYS; }")
        self.assertEqual({"missing": 1}, self.run_eval()["basic"])
        self.write("third_party/fs/backend.c", "int save_record(int n) { return storage(n); }")
        self.assertEqual({"implemented": 1}, self.run_eval()["basic"])

    def test_library_registration_requires_local_integration(self):
        self.write(
            "vendor/fs/setup.c",
            """void init_proc(void) {
    create_file("/proc/meminfo", "MemFree: 1 kB");
}""",
        )
        self.assertEqual("unknown", evaluate(self.repo, load_standard())["items"][11]["status"])
        self.write("kernel.c", "void boot(void) { init_proc(); }")
        self.assertEqual("partial", evaluate(self.repo, load_standard())["items"][11]["status"])

    def test_open_review_only_with_two_readings_and_local_evidence(self):
        self.write("storage.c", CORE)
        self.spec["items"] = self.spec["items"][:1]
        reviewer = Reviewer("", "", "local")

        def scripted(_upstream, _key, body, **kwargs):
            req = json.loads(body["messages"][1]["content"])

            def ref(word):
                return next(k for k, s in req["source"].items() if word in s["text"])

            result = {
                "checks": [
                    {
                        "id": "write",
                        "reason": "调用保存操作",
                        "verdict": "supported",
                        "evidence": [ref("save_record")],
                    }
                ]
            }
            if req.get("independent_review"):
                self.assertNotIn("checks", req)
                result["accept_merit"] = True
            else:
                result["merit"] = {
                    "name": "增量记录",
                    "delta": "按变化登记",
                    "evidence": [ref("record_change")],
                }
            return {"content": json.dumps(result)}

        with patch("oskernel_agent.evaluation.review.complete", side_effect=scripted):
            r = self.run_eval(reviewer=reviewer)
            self.assertEqual(2, r["method"]["requests"])
            self.assertEqual("open", r["merits"][0]["kind"])

    def test_disagreeing_readings_preserve_unknown(self):
        self.write("storage.c", CORE)
        self.spec["items"] = self.spec["items"][:1]
        reviewer = Reviewer("", "", "local")
        a = {
            "checks": [
                {"id": "write", "reason": "有实现", "verdict": "supported", "evidence": ["L1"]}
            ]
        }
        b = {"checks": [{"id": "write", "reason": "证据不足", "verdict": "unknown"}]}
        with patch.object(reviewer, "_ask", side_effect=[a, b]):
            r = self.run_eval(reviewer=reviewer)
            self.assertEqual({"unknown": 1}, r["basic"])
