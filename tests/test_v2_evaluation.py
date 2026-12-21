"""Unit tests for v2 evaluation architecture: cartography, dataflow, existential witness, and Selective-K3."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from oskernel_agent.evaluation.control import available
from oskernel_agent.evaluation.dataflow import check_handle_flow
from oskernel_agent.evaluation.pipeline import evaluate
from oskernel_agent.evaluation.review import Reviewer
from oskernel_agent.evaluation.standard import load_profile


@unittest.skipUnless(available(), "requires tree-sitter packages")
class EvaluationV2Tests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.repo = self.root / "kernel"
        self.repo.mkdir()
        self.std = load_profile("kernel")

    def eval_one(self, files: dict[str, str], item_id: str, engine: str = "v2", reviewer=None):
        for p in list(self.repo.rglob("*")):
            if p.is_file():
                p.unlink()
        for rel, content in files.items():
            target = self.repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        keep = {item_id}
        it_obj = next(i for i in self.std.items if i.id == item_id)
        if it_obj.base:
            keep.add(it_obj.base)
        exclude = [i.id for i in self.std.items if i.id not in keep]
        rep = evaluate(self.repo, self.std, engine=engine, reviewer=reviewer, exclude=exclude)
        row = next(i for i in rep["items"] if i["id"] == item_id)
        return row, rep

    def test_abi_family_and_rust_syscall_const_dispatch(self):
        # rCore-style SYSCALL_EXEC => sys_exec should resolve PR03 under v2, not under v1 coherent
        files = {
            "os/src/syscall/mod.rs": """
mod process;
use process::*;
pub fn syscall(id: usize, path: usize, args: usize) -> isize {
    match id {
        SYSCALL_EXEC => sys_exec(path, args),
        _ => -1,
    }
}
""",
            "os/src/syscall/process.rs": """
pub fn sys_exec(path: usize, argv: usize) -> isize {
    let p = translated_str(token, path);
    task.exec(p, argv)
}
""",
        }
        v1_row, _ = self.eval_one(files, "PR03", engine="coherent")
        v2_row, _ = self.eval_one(files, "PR03", engine="v2")
        self.assertEqual(v1_row["retrieval"]["entries"], 0)
        self.assertGreaterEqual(v2_row["retrieval"]["entries"], 1)

    def test_vendor_deshadowing_and_cartography_fallback(self):
        # Vendor defines console_putchar too, plus renamed project allocator `frame_alloc_page`
        files = {
            "os/vendor/sbi/src/lib.rs": "pub fn console_putchar(c: usize) { sbi_call(c); }\n",
            "os/src/sbi.rs": "pub fn console_putchar(c: usize) { uart_send(c); }\n",
            "os/src/console.rs": """
use crate::sbi::console_putchar;
pub fn kernel_main() {
    let ch = read_buf();
    console_putchar(ch);
}
""",
        }
        v1_row, _ = self.eval_one(files, "DV01", engine="coherent")
        v2_row, _ = self.eval_one(files, "DV01", engine="v2")
        self.assertEqual(v1_row["retrieval"]["entries"], 0)
        self.assertGreaterEqual(v2_row["retrieval"]["entries"], 1)

    def test_def_use_handle_corruption_and_address_arithmetic_safety(self):
        code_corrupt = "int handle = fdget(fd);\nreturn fileread(handle + 1, buf);"
        self.assertEqual(
            check_handle_flow(code_corrupt, 13, 22, 31, 55, item_id="FS02"),
            "corrupted_handle",
        )
        code_unused = "int handle = fdget(fd);\nreturn fileread(fd, buf);"
        self.assertEqual(
            check_handle_flow(code_unused, 13, 22, 31, 48, item_id="FS02"),
            "unused_handle",
        )
        # Address arithmetic in MM02 must NOT be flagged as corrupted_handle
        code_brk = "usize end = current_brk(vm);\nreturn set_brk(end + 4096);"
        self.assertIsNone(check_handle_flow(code_brk, 12, 27, 36, 55, item_id="MM02"))

        row, rep = self.eval_one(
            {
                "fs.c": "int dispatch(int fd, int *buf){return sys_read(fd, buf);}\n"
                "int sys_read(int fd, int *buf){int handle = fdget(fd); return fileread(handle + 1, buf);}\n"
            },
            "FS02",
            engine="v2",
        )
        self.assertEqual(row["status"], "partial")
        self.assertEqual(len(rep["validation"]["gaps"]), 1)

    def test_dead_code_and_late_stub_graded_defects(self):
        dead_row, _ = self.eval_one(
            {
                "fs.c": "int dispatch(int x){return sys_read(x);}\n"
                "int sys_read(int x){if (0) { int h = fdget(x); return fileread(h, buf); } return 0;}\n"
            },
            "FS02",
            engine="v2",
        )
        self.assertEqual(dead_row["status"], "missing")

        late_row, late_rep = self.eval_one(
            {
                "fs.c": "int dispatch(int x){return sys_read(x);}\n"
                "int sys_read(int x){int h = fdget(x); return -ENOSYS;}\n"
            },
            "FS02",
            engine="v2",
        )
        self.assertEqual(late_row["status"], "partial")
        self.assertEqual(late_rep["validation"]["gaps"][0]["difficulty"], "D2")

    def test_existential_witness_allows_guard_plus_multiple_arms(self):
        code = """
pub fn syscall(id: usize, fd: usize, buf: usize, len: usize) -> isize {
    match id {
        63 => sys_read(fd, buf, len),
        _ => -1,
    }
}
pub fn sys_read(fd: usize, buf: usize, len: usize) -> isize {
    if fd >= 16 {
        return -9;
    }
    let slot = grab_slot(fd);
    if len == 0 {
        return pull_bytes(slot, buf, 0);
    }
    return pull_bytes(slot, buf, len);
}
"""
        reviewer = Reviewer("", "", "test")

        def ask(req):
            by_txt = {}
            for lid, info in req["source"].items():
                by_txt.setdefault(info["text"].strip(), []).append(lid)
            return {
                "checks": [
                    {
                        "id": "lookup",
                        "verdict": "supported",
                        "reason": "先校验 fd 再查槽位",
                        "evidence": [by_txt["return -9;"][0], by_txt["let slot = grab_slot(fd);"][0]],
                    },
                    {
                        "id": "read",
                        "verdict": "supported",
                        "reason": "两个分支均读取数据",
                        "evidence": [
                            by_txt["return pull_bytes(slot, buf, 0);"][0],
                            by_txt["return pull_bytes(slot, buf, len);"][0],
                        ],
                    },
                ]
            }

        with patch.object(reviewer, "_ask", side_effect=ask):
            v1_row, _ = self.eval_one({"os/src/fs.rs": code}, "FS02", engine="coherent", reviewer=reviewer)
            v2_row, _ = self.eval_one({"os/src/fs.rs": code}, "FS02", engine="v2", reviewer=reviewer)
        self.assertEqual(v1_row["status"], "unknown")
        self.assertEqual(v2_row["status"], "implemented")

    def test_selective_k3_triggers_only_on_disagreement(self):
        code = """
int dispatch(int fd, char *buf) { return sys_read(fd, buf); }
int sys_read(int fd, char *buf) {
    int f = fdget(fd);
    return fileread(f, buf);
}
"""
        calls = []

        def split_then_resolve(req):
            calls.append(req)
            by_txt = {info["text"].strip(): lid for lid, info in req["source"].items()}
            l_lookup = by_txt["int f = fdget(fd);"]
            l_read = by_txt["return fileread(f, buf);"]
            # Reading 2 abstains on read; Reading 1 and Reading 3 support both
            is_second = req.get("independent_review") and not req.get("tie_breaker_round")
            return {
                "checks": [
                    {"id": "lookup", "verdict": "supported", "reason": "ok", "evidence": [l_lookup]},
                    {
                        "id": "read",
                        "verdict": "unknown" if is_second else "supported",
                        "reason": "unsure" if is_second else "ok",
                        "evidence": [] if is_second else [l_read],
                    },
                ]
            }

        reviewer = Reviewer("", "", "test")
        with patch.object(reviewer, "_ask", side_effect=split_then_resolve):
            row, rep = self.eval_one({"fs.c": code}, "FS02", engine="v2", reviewer=reviewer)
        self.assertEqual(row["status"], "implemented")
        self.assertEqual(len(calls), 3)
        self.assertEqual(rep["method"]["tie_breakers"], 1)

        # Single-read ablation stops at 1 call
        calls.clear()
        reviewer_single = Reviewer("", "", "test")
        with patch.object(reviewer_single, "_ask", side_effect=split_then_resolve):
            row_s, _ = self.eval_one({"fs.c": code}, "FS02", engine="v2-single-read", reviewer=reviewer_single)
        self.assertEqual(row_s["status"], "implemented")
        self.assertEqual(len(calls), 1)

    def test_production_cli_defaults_to_v2_and_enforces_domestic_bailian_models(self):
        import json
        from oskernel_agent.evaluation.__main__ import main as cli_main
        from oskernel_agent.evaluation.session import (
            BailianSession,
            ENDPOINTS,
            ensure_domestic_bailian_model,
        )

        # 1. Production CLI defaults --engine auto to v2 (joint-witness-3)
        (self.repo / "fs.c").write_text(
            "int dispatch(int fd, int *buf){return sys_read(fd, buf);}\n"
            "int sys_read(int fd, int *buf){int h = fdget(fd); return fileread(h + 1, buf);}\n",
            encoding="utf-8",
        )
        out_dir = self.root / "prod_out"
        self.assertEqual(0, cli_main(["--repo", str(self.repo), "--out", str(out_dir)]))
        rep = json.loads((out_dir / "evaluation.json").read_text(encoding="utf-8"))
        self.assertEqual(rep["method"]["engine"], "v2")
        self.assertEqual(rep["method"]["algorithm"], "joint-witness-3")
        fs02 = next(i for i in rep["items"] if i["id"] == "FS02")
        self.assertEqual(fs02["status"], "partial")

        # 2. Domestic Alibaba Cloud Bailian models are accepted (including config.toml [api].model)
        for domestic in ("deepseek-v4.1-flash", "deepseek-v4-pro", "qwen3.8-flash", "qwen3.8-max", "qwen-plus"):
            self.assertEqual(ensure_domestic_bailian_model(domestic), domestic)

        cfg = self.root / "bailian.toml"
        endpoint = next(iter(ENDPOINTS))
        cfg.write_text(
            f'[api]\nkey = "test-bailian-token"\nbase_url = "{endpoint}"\nmodel = "qwen3.8-flash"\n',
            encoding="utf-8",
        )
        sess = BailianSession(self.root / "sess_out", config=cfg)
        self.assertEqual(sess.model, "qwen3.8-flash")

        # 3. Foreign models (GPT / Gemini / Claude) are strictly rejected in production evaluation
        for foreign in ("gpt-4o", "gpt-6-astra", "gemini-2.5-pro", "gemini-4-neon-medium", "claude-3-7-sonnet", "o3-mini"):
            with self.subTest(foreign=foreign):
                with self.assertRaisesRegex(ValueError, "阿里云百炼国产模型"):
                    ensure_domestic_bailian_model(foreign)
                with self.assertRaisesRegex(ValueError, "阿里云百炼国产模型"):
                    BailianSession(self.root / "bad_out", model=foreign, config=cfg)


if __name__ == "__main__":
    unittest.main()
