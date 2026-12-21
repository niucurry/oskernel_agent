"""Reproducible decision fingerprints, separate from transport and cost."""

from __future__ import annotations

import hashlib
import json
import platform
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path


def fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def manifest(report):
    folder = Path(__file__).parent
    files = sorted(folder.glob("*.py")) + [
        folder.parent / p
        for p in (
            "audit/repo_index.py",
            "analysis/source_evidence.py",
            "comparison/report/libraries.py",
        )
    ]
    deps = {}
    for package in ("tree-sitter", "tree-sitter-c", "tree-sitter-rust", "PyYAML"):
        try:
            deps[package] = version(package)
        except PackageNotFoundError:
            deps[package] = None
    method = report["method"]
    decisions = {k: v for k, v in report.items() if k not in {"method", "provenance"}}
    decisions["method"] = {
        k: method.get(k)
        for k in ("engine", "algorithm", "mode", "model", "request_sha256", "response_sha256")
    }
    return {
        "implementation_sha256": fingerprint(
            {
                str(p.relative_to(folder.parent)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in files
            }
        ),
        "decision_sha256": fingerprint(decisions),
        "review_queue_sha256": fingerprint(method.get("review_queue", [])),
        "dependencies": deps,
        "python": platform.python_version(),
    }
