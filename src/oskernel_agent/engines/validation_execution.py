"""Run only evaluator-supplied, prebuilt finite checks in an isolated process.

AGENT_EXECUTION_CASES points outside the submission to a JSON object with
source_inventory_sha256, binary (relative to the manifest), binary_sha256 and
cases. Each case pins item_id, statement, scope, conditions, argv (arguments
only), checks ([{"path": ["field"], "equals": value}]) and optionally polarity
(false for a claim that the conjunction is false). Extra conditions do not match.
"""

from __future__ import annotations

import subprocess
import tempfile
import time
from pathlib import Path

from ..analysis.execution_evidence import _inside, digest, object_digest, parse_json, repository_inventory


class ExecutionCases:
    def __init__(self, repo: Path, manifest: Path):
        manifest = manifest.resolve()
        if repo.resolve() in manifest.parents:
            raise ValueError("执行清单必须位于评测方目录")
        spec = parse_json(manifest.read_bytes())
        self.binary = _inside(manifest.parent, spec["binary"])
        if repo.resolve() in self.binary.resolve().parents:
            raise ValueError("须使用评测方冻结的可执行文件")
        self.binary_sha256 = spec["binary_sha256"]
        self.repo = repo
        self.inventory_sha256 = spec["source_inventory_sha256"]
        self.cases = {}
        for case in spec["cases"]:
            key = self.key(case)
            if (key in self.cases or not isinstance(case["argv"], list)
                    or not all(isinstance(a, str) for a in case["argv"])
                    or type(case.get("polarity", True)) is not bool or not case["checks"]):
                raise ValueError("执行用例缺失、重复或格式无效")
            for check in case["checks"]:
                if (not isinstance(check["path"], list) or not check["path"]
                        or not all(isinstance(k, str) for k in check["path"]) or "equals" not in check):
                    raise ValueError("执行用例缺少字段等式")
            self.cases[key] = case

    @staticmethod
    def key(row):
        return object_digest([row[k] for k in ("item_id", "statement", "scope", "conditions")])

    def available(self, row):
        return self.key(row) in self.cases

    def run(self, row):
        case = self.cases[self.key(row)]
        receipt = {"claim_id": row["claim_id"], "case_sha256": object_digest(case),
                   "binary_sha256": self.binary_sha256, "argv": case["argv"],
                   "checks": case["checks"], "polarity": case.get("polarity", True),
                   "status": "execution_inconclusive"}
        started = time.monotonic()
        try:
            binary = self.binary.read_bytes()
            if (digest(binary) != self.binary_sha256
                    or object_digest(repository_inventory(self.repo)) != self.inventory_sha256):
                return dict(receipt, reason="snapshot_mismatch", elapsed_seconds=time.monotonic() - started)
            with tempfile.TemporaryDirectory(prefix="claim-case-") as temp:
                path = Path(temp) / "subject"
                path.write_bytes(binary)
                path.chmod(0o500)
                command = ["/usr/bin/prlimit", "--cpu=3", "--as=268435456", "--fsize=65536",
                           "--core=0", "--", "/usr/bin/bwrap", "--unshare-all",
                           "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
                           "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib",
                           "--ro-bind", "/lib64", "/lib64", "--dev", "/dev", "--tmpfs", "/tmp",
                           "--ro-bind", str(path), "/subject", "--", "/usr/bin/prlimit",
                           "--nproc=64", "--", "/subject", *case["argv"]]
                with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
                    proc = subprocess.run(command, env={"LC_ALL": "C"}, stdin=subprocess.DEVNULL,
                                          stdout=out, stderr=err, timeout=5)
                    out.seek(0)
                    err.seek(0)
                    receipt.update(returncode=proc.returncode, stderr=err.read(65536).decode(errors="replace"),
                                   stdout=out.read(65536).decode(errors="replace"))
                if proc.returncode:
                    return dict(receipt, reason="process_error", elapsed_seconds=time.monotonic() - started)
                observed = parse_json(receipt["stdout"])
                matches = []
                for check in case["checks"]:
                    value = observed
                    for key in check["path"]:
                        value = value[key]
                    matches.append(object_digest(value) == object_digest(check["equals"]))
                receipt.update(actual=observed, status="bounded_observations" if all(matches) == receipt["polarity"]
                               else "counterexample_observed")
        except subprocess.TimeoutExpired:
            receipt["reason"] = "timed_out"
        except (OSError, KeyError, TypeError, ValueError) as exc:
            receipt["reason"] = type(exc).__name__
        return dict(receipt, elapsed_seconds=time.monotonic() - started)
