"""Contract checks for the 2026 rubric, external observations and historical replay."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from oskernel_agent.evaluation.catalog import render_catalog
from oskernel_agent.evaluation.observations import observations
from oskernel_agent.evaluation.pipeline import evaluate
from oskernel_agent.evaluation.report import render
from oskernel_agent.evaluation.standard import (
    CATALOG,
    _validate_catalog,
    load_profile,
    load_standard,
)


class ContestStandardTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.repo = self.root / "kernel"
        self.repo.mkdir()
        (self.repo / "kernel.c").write_text("int main() { return 0; }")
        self.std = load_profile("kernel")
        self.info = self.std.info

    def test_all_references_and_documentation(self):
        self.assertEqual(84, len(self.std.items))
        self.assertEqual(62, sum(not x.base for x in self.std.items))
        self.assertEqual(168, sum(len(x.checks) for x in self.std.items))
        self.assertEqual(15, len(self.info["observations"]))
        self.assertEqual(10, len(self.info["areas"]))
        self.assertEqual(self.info["sha256"], load_standard().info["sha256"])
        self.assertEqual(
            "5f500b97cd7ebd81925600f2a2776b5a758038d946f9ce83a3965b0dd5c52661",
            load_profile("kernel-v1").info["sha256"],
        )
        self.assertEqual(
            render_catalog(),
            (
                Path(__file__).resolve().parents[1] / "docs/research/kernel-standard-2026.md"
            ).read_text(),
        )
        for rule in [*[x.describe() for x in self.std.items], *self.info["observations"]]:
            refs = rule["refs"]
            self.assertTrue(rule["criterion"].strip())
            kinds = {self.info["sources"][k]["kind"] for k in refs}
            self.assertIn("2026 赛规", kinds)
            self.assertGreater(len(kinds), 1)

    def test_reject_broken_reference(self):
        for change in ("missing", "generic", "bad_id", "incomplete", "forward"):
            data = json.loads((CATALOG / "basis.json").read_text())
            if change == "missing":
                del data["items"]["FS01"]
            if change == "generic":
                data["items"]["FS01"]["refs"] = ["R2"]
            if change == "bad_id":
                data["items"]["FS01"]["refs"] = ["invented"]
            if change == "incomplete":
                data["sources"]["R2"]["section"] = ""
            if change == "forward":
                data["observations"][0]["requires"] = ["RT14"]
            with self.subTest(change=change), self.assertRaises(ValueError):
                _validate_catalog(data, self.std.items)

    def test_domains_and_no_runtime_inference(self):
        report = evaluate(self.repo, self.std)
        self.assertEqual(10, len(report["domains"]))
        self.assertEqual(15, report["observations"]["counts"]["pending"])
        self.assertIsNone(report["domains"]["K10"]["coverage"])
        self.assertIsNone(report["domains"]["K09"]["coverage"])
        self.assertEqual(0, report["domains"]["K04"]["coverage"])
        for row in report["items"]:
            self.assertTrue(all(c["refs"] == row["refs"] for c in row["checks"]))
        html = render(report)
        for t in ("#page=2", "K09", "待验证", "RISC-V", "2K1000LA", "man2/read.2.html"):
            self.assertIn(t, html)
        prelim = observations(self.info, "tree", "preliminary")
        self.assertEqual(2, prelim["counts"]["not_applicable"])
        self.assertEqual(13, prelim["counts"]["pending"])
        self.assertFalse(any("board" in t["target"] for r in prelim["items"] for t in r["targets"]))

    def test_required_abi_errors_and_common_behavior(self):
        (self.repo / "kernel.c").write_text("""int syscall(int nr) {
    switch(nr) {
    case SYS_read: return sys_read(nr);
    default: return -ENOSYS;
    }
}
int sys_read(int fd) {
    if(fd < 0) return -EBADF;
    return 0;
}""")
        result = evaluate(self.repo, self.std)
        rows = {r["id"]: r for r in result["items"]}
        self.assertEqual("implemented", rows["FS13"]["status"])
        self.assertEqual("implemented", rows["SY07"]["status"])
        self.assertNotEqual("implemented", rows["FS02"]["status"])
        self.assertEqual([], result["merits"])
        self.assertEqual(1 / 14, result["domains"]["K04"]["coverage"])

    def test_ordinary_compatibility_is_not_an_engineering_merit(self):
        (self.repo / "kernel.c").write_text("""int dispatch(int n) { return sys_wait4(n); }
int sys_wait4(int pid) {
    if (options & WNOHANG) return 0;
    return do_wait(pid);
}""")
        report = evaluate(self.repo, load_profile("process"))
        row = next(i for i in report["items"] if i["id"] == "PR-A2")
        self.assertEqual("implemented", row["status"])
        self.assertEqual("extension", row["merit"])
        self.assertFalse(report["merits"])

    def test_library_mechanism_and_project_mechanism(self):
        (self.repo / "kernel.c").write_text("int main() { return scheduler(); }\n")
        logic = """int scheduler() {
    if (is_idle()) { steal_task(); }
    int next = pick_next();
    return switch_to(next);
}
"""
        for origin, expected in [("vendor", "dependency"), ("local", "credited")]:
            p = self.repo / origin / "queue.c"
            p.parent.mkdir()
            p.write_text(logic)
            report = evaluate(self.repo, load_profile("scheduler"))
            row = next(r for r in report["items"] if r["id"] == "SC-A3")
            self.assertEqual("implemented", row["status"])
            self.assertEqual(expected, row["merit"])
            p.unlink()

    def record(self, key, target):
        file = self.root / "output.txt"
        file.write_text("test results")
        return {
            "id": key,
            "target": target,
            "result": "pass",
            "summary": "source <script> check",
            "artifact": file.name,
            "sha256": hashlib.sha256(file.read_bytes()).hexdigest(),
            "workload_sha256": "a" * 64,
            "result_sha256": "b" * 64,
        }

    def run_records(self, rows, tree="tree", stage="final"):
        path = self.root / "observations.json"
        path.write_text(
            json.dumps(
                {"standard_sha256": self.info["sha256"], "tree_sha256": tree, "results": rows}
            )
        )
        runtime = observations(self.info, "tree", stage, path)
        return {r["id"]: r for r in runtime["items"]}

    def test_virtual_physical_pairs(self):
        rows = [self.record("RT10", target) for target in ("rv-qemu", "rv-board")]
        self.assertEqual("pending", self.run_records(rows[:1])["RT10"]["status"])
        self.assertEqual("reported_pass", self.run_records(rows)["RT10"]["status"])
        rows[1]["result_sha256"] = "c" * 64
        self.assertEqual("reported_fail", self.run_records(rows)["RT10"]["status"])
        rows[1]["workload_sha256"] = "e" * 64
        self.assertEqual("blocked", self.run_records(rows)["RT10"]["status"])
        with self.assertRaises(ValueError):
            self.run_records(rows, stage="preliminary")

    def test_mismatched_hash_duplicate_stale_or_outside(self):
        row = self.record("RT10", "rv-qemu")
        for rows in (
            [row, row],
            [dict(row, sha256="0" * 64)],
            [dict(row, artifact="../wrong")],
            [dict(row, target="la-board")],
        ):
            with self.assertRaises(ValueError):
                self.run_records(rows)
        with self.assertRaises(ValueError):
            self.run_records([row], tree="wrong")

    def test_performance_requires_prior_evidence_per_target(self):
        perf = next(r for r in self.info["observations"] if r["id"] == "RT14")
        rows = [
            self.record(key, target)
            for target in ("rv-qemu", "la-qemu")
            for key in ["RT14", *perf["requires"]]
        ]
        self.assertEqual(
            "reported_pass", self.run_records(rows, stage="preliminary")["RT14"]["status"]
        )
        rows[-1]["result"] = "fail"
        blocked = self.run_records(rows, stage="preliminary")["RT14"]
        self.assertEqual("blocked", blocked["status"])
        self.assertEqual(["RT13"], blocked["targets"][1]["missing"])
        self.assertEqual("reported_pass", blocked["targets"][0]["status"])
