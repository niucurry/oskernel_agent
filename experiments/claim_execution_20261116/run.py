"""Execute all-six-claim development protocol, retaining untested facets; no API."""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

from oskernel_agent.analysis.execution_evidence import digest, object_digest, parse_json
from oskernel_agent.analysis.read_coverage import source_functions

BASE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('fixed_execution_common', BASE.parent / 'execution_validation_20261114/run.py')
common = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = common
spec.loader.exec_module(common)


def preflight(repo: Path, report: Path, plan: Path) -> dict:
    prepared = common.preflight(repo, report, plan)
    protocol = parse_json((BASE / 'protocol.json').read_bytes())
    for name, actual in (('report_file_sha256', digest(prepared['report_data'])),
                         ('plan_file_sha256', digest(prepared['plan_data'])),
                         ('source_inventory_sha256', object_digest(prepared['source_files']))):
        if protocol[name] != actual:
            raise ValueError('Frozen six-claim protocol binding mismatch: ' + name)
    node = parse_json(prepared['report_data'])['children'][0]
    claims = node['claim_review']['claims']
    if {c['id'] for c in claims} != {c['id'] for c in protocol['claims']} or len(claims) != len(protocol['claims']):
        raise ValueError('Entire reviewed claim list must be retained')
    targets = prepared['targets'][:1]
    for entry in protocol['claims']:
        found = [c for c in claims if c['id'] == entry['id']]
        if len(found) != 1 or object_digest(found[0]) != entry['sha256'] or found[0]['text'] != entry['text']:
            raise ValueError('Reviewed claim version mismatch')
        targets.append(dict(key=entry['key'], node_path=['children', 0], kind='reviewed_claim',
                            id=entry['id'], sha256=entry['sha256']))
    fragments, extracted = [], []
    for name, symbols in protocol['sources'].items():
        data = (repo / name).read_bytes()
        inventory = source_functions(repo, name)
        if inventory['status'] != 'parsed':
            raise ValueError('Reliable function extraction unavailable: ' + name)
        for symbol in symbols:
            found = [f for f in inventory['functions'] if f['symbol'] == symbol]
            if len(found) != 1:
                raise ValueError('Ambiguous function: ' + symbol)
            f = found[0]
            fragment = b''.join(data.splitlines(keepends=True)[f['start_line'] - 1:f['end_line']])
            fragments.append(f'#line {f["start_line"]} "{name}"\n'.encode() + fragment + b'\n')
            extracted.append(dict(path=name, symbol=symbol, start_line=f['start_line'],
                                  end_line=f['end_line'], sha256=digest(fragment)))
    keys = {t['key'] for t in targets}
    ids = [c['id'] for c in protocol['cases']]
    if len(ids) != 12 or len(set(ids)) != len(ids) or any(set(c['relations']) - keys for c in protocol['cases']):
        raise ValueError('Frozen scenario list is invalid')
    return dict(prepared, protocol=protocol, fragments=b'\n'.join(fragments), extraction=extracted, targets=targets)


def summarize(output: Path) -> None:
    protocol = parse_json((output / 'protocol.json').read_bytes())
    evidence = parse_json((output / 'report/execution-evidence.json').read_bytes())
    targets = {t['key']: t for t in evidence['targets']}
    rows = []
    for entry in protocol['claims']:
        target = targets[entry['key']]
        rows.append(dict(entry, source_review_status=target['source_status'],
                         execution_status=target['execution_status'], cases=target['cases'],
                         matched_cases=target['matched_cases'], unresolved_cases=target['unresolved_cases'],
                         counterexample_cases=target['counterexample_cases'], whole_claim_verified=False,
                         score_status='not_computed'))
    common.save(output / 'claim-results.json', {
        'data_role': 'development', 'claims': rows, 'original_claim_count': len(protocol['claims']),
        'execution_manifest_sha256': evidence['manifest_sha256'],
        'original_report_file_sha256': evidence['report_file_sha256'],
        'independent_method_effect': 'not_measured', 'score_status': 'not_computed',
        'limitations': protocol['limitations']})
    lines = ['# 六条普通结论的执行分项记录', '',
        '同一开发仓库、同一历史报告；不是独立验证集或方法准确率。原两票支持状态保留。',
        '实验只覆盖预定桩环境的具体行为；原评价清单明确本次不计分。', '',
        '| 原结论 | 本轮有限核对 | 执行状态／场景 | 尚未验证 |', '| --- | --- | --- | --- |']
    clean = lambda s: str(s).replace('|', '\\|').replace('\n', ' ')
    for row in rows:
        lines.append('| ' + ' | '.join(map(clean, (row['text'], row['bounded_question'],
            row['execution_status'] + ' / ' + ', '.join(row['cases']), '；'.join(row['unresolved_facets'])))) + ' |')
    not_run = sum(r['execution_status'] == 'not_run' for r in rows)
    lines.extend(['', f"预定 12 个场景不是 12 个独立样本；{not_run} 条结论没有本轮执行观测，仍列为 not_run。",
                  '空指针短路条件是已知开发反例的扩展复现，不能统计为新发现或泛化效果。',
                  '全部原始记录、版本和失败情况见 execution-evidence.html 与 result.json。'])
    with (output / 'claim-results.md').open('x', encoding='utf-8') as handle:
        handle.write('\n'.join(lines) + '\n')


def run(repo: Path, report: Path, plan: Path, output: Path) -> dict:
    repo, report, plan, output = [p.resolve() for p in (repo, report, plan, output)]
    if output.exists() or output == repo or repo in output.parents:
        raise ValueError('Output must be a new directory outside the subject repository')
    prepared = preflight(repo, report, plan)
    result = common.run_prepared(repo, report, plan, output, prepared,
                                 fixture_dir=BASE, fixture_runner=Path(__file__))
    summary_status = {'status': 'failed', 'failure': None}
    try:
        summarize(output)
        summary_status['status'] = 'exported'
    except BaseException as exc:
        summary_status['failure'] = f'{type(exc).__name__}: {exc}'
        raise
    finally:
        common.save(output / 'summary-result.json', summary_status)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repo', 'report', 'plan-snapshot', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    result = run(args.repo, args.report, args.plan_snapshot, args.output)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if result['status'] != 'executed':
        raise SystemExit(1)


if __name__ == '__main__':
    main()
