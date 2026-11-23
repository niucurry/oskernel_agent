"""Offline verification of evaluator-owned execution receipts; no API or subprocess."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ..analysis.execution_evidence import parse_json, verify_execution_evidence
from ..reports.execution_evidence import render_execution_document


def export_evidence(repo: Path, report: Path, plan: Path, manifest: Path, output: Path) -> dict:
    output = output.resolve()
    repo = repo.resolve()
    if output == repo or repo in output.parents or output.exists():
        raise ValueError('输出须为被评仓库之外的新目录')
    evidence = verify_execution_evidence(repo, report, plan, manifest)
    html = render_execution_document(evidence, parse_json(report.read_bytes()))
    # Never overwrite a historical result; leave a failed export visible.
    output.mkdir(parents=True, mode=0o700)
    (output / 'execution-evidence.json').write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2, allow_nan=False), encoding='utf-8')
    (output / 'execution-evidence.html').write_text(html, encoding='utf-8')
    return {'output': str(output), 'status': evidence['status'],
            'targets': {r['key']: r['execution_status'] for r in evidence['targets']},
            'score_status': 'not_computed'}


def main() -> None:
    parser = argparse.ArgumentParser(description='核对外部评测方执行证据，生成补充报告；不执行代码、不调用模型')
    for name in ('repo', 'report', 'plan-snapshot', 'manifest', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        result = export_evidence(args.repo, args.report, args.plan_snapshot, args.manifest, args.output)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f'执行证据未接入：{exc}\n')
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
