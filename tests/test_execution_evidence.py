import copy
import json

import pytest

from oskernel_agent.analysis.execution_evidence import (
    digest, object_digest, repository_inventory, verify_execution_evidence,
)
from oskernel_agent.cli.execution_evidence import export_evidence
from oskernel_agent.reports.execution_evidence import render_execution_document


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False))


@pytest.fixture
def bundle(tmp_path):
    repo = tmp_path / 'repo'
    repo.mkdir()
    (repo / 'lock.c').write_text('int held(int locked) { return locked && owner(); }\n')
    inventory = repository_inventory(repo)
    plan = {'snapshot_sha256': 'a' * 64, 'plan_sha256': 'b' * 64,
            'items': [{'id': 'ownership', 'evidence': [{'path': 'lock.c', 'sha256': inventory['lock.c']}]}]}
    item = {'item_id': 'ownership', 'claim_id': 'claim-item', 'statement': '锁判断包含所有者条件',
            'question': '如何判断锁的持有者？',
            'scope': 'held 函数', 'conditions': ['调用者具有有效进程'], 'status': 'insufficient',
            'errors': ['missing_target_quotes'], 'execution_status': 'not_run'}
    claim = {'id': 'null', 'text': '每次调用都解引用 owner', 'status': 'supported'}
    report = {'children': [{'evaluation_assertions': dict(plan, items=[item]),
                            'claim_review': {'claims': [claim]}}]}
    report_path, plan_path = tmp_path / 'report.json', tmp_path / 'plan.json'
    save(report_path, report)
    save(plan_path, plan)
    receipt = {'argv': ['/work/test', 'unlocked'], 'returncode': 0, 'timed_out': False,
               'stdout': '{"called": 0}', 'stderr': '', 'elapsed_seconds': .02}
    save(tmp_path / 'case.json', receipt)
    save(tmp_path / 'build.json', dict(receipt, argv=['cc', 'test.c'], stdout=''))
    manifest = {'version': 1, 'experiment_id': 'local-fixture',
                'report_file_sha256': digest(report_path.read_bytes()),
                'plan_file_sha256': digest(plan_path.read_bytes()),
                'plan_snapshot_sha256': plan['snapshot_sha256'], 'source_files': inventory,
                'protocol': {'scope': 'host stubs', 'dataset_role': 'development',
                             'limitations': ['not a real kernel']},
                'artifacts': {n: digest((tmp_path / n).read_bytes()) for n in ['case.json', 'build.json']},
                'prerequisites': ['build.json'], 'targets': [
                    {'key': 'item', 'node_path': ['children', 0], 'kind': 'evaluation_item',
                     'id': 'ownership', 'sha256': object_digest(item)},
                    {'key': 'claim', 'node_path': ['children', 0], 'kind': 'reviewed_claim',
                     'id': 'null', 'sha256': object_digest(claim)}],
                'cases': [{'id': 'unlocked', 'conditions': 'locked=0', 'expected': {'called': 0},
                           'receipt': 'case.json', 'argv': receipt['argv'], 'relations': {
                               'item': {'kind': 'observation', 'interpretation': '仅覆盖未持锁场景'},
                               'claim': {'kind': 'counterexample', 'interpretation': '未调用 owner'}}}]}
    manifest_path = tmp_path / 'manifest.json'
    save(manifest_path, manifest)
    return dict(repo=repo, report=report_path, plan=plan_path, manifest=manifest_path,
                root=tmp_path, m=manifest, receipt=receipt)


def verify(b):
    save(b['manifest'], b['m'])
    return verify_execution_evidence(b['repo'], b['report'], b['plan'], b['manifest'])


def update_receipt(b, data, name='case.json'):
    save(b['root'] / name, data)
    b['m']['artifacts'][name] = digest((b['root'] / name).read_bytes())


def test_counterexample_keeps_original_source_status_and_missing_quotes(bundle):
    before = bundle['report'].read_bytes()
    checked = verify(bundle)
    item, claim = checked['targets']
    assert item['source_status'] == 'insufficient'
    assert item['source_errors'] == ['missing_target_quotes']
    assert item['execution_status'] == 'bounded_observations'
    assert claim['source_status'] == 'supported'
    assert claim['execution_status'] == 'counterexample_observed'
    assert claim['counterexample_cases'] == ['unlocked']
    assert checked['score_status'] == 'not_computed'
    assert checked['historical_report_updated'] is False
    assert bundle['report'].read_bytes() == before


@pytest.mark.parametrize('fault', ['report', 'plan', 'source', 'added_source', 'removed_source',
                                 'receipt', 'missing_receipt', 'claim', 'conditions', 'snapshot',
                                 'unknown_target', 'duplicate_target', 'duplicate_case',
                                 'reused_receipt', 'command', 'escape', 'symlink', 'repo_manifest'])
def test_rejects_wrong_binding_without_export(bundle, fault):
    b = bundle
    if fault in ('report', 'plan'):
        b[fault].write_text(b[fault].read_text() + '\n')
    elif fault == 'source':
        (b['repo'] / 'lock.c').write_text('changed')
    elif fault == 'added_source':
        (b['repo'] / 'new.c').write_text('added')
    elif fault == 'removed_source':
        (b['repo'] / 'lock.c').unlink()
    elif fault == 'receipt':
        (b['root'] / 'case.json').write_text('{}')
    elif fault == 'missing_receipt':
        (b['root'] / 'case.json').unlink()
    elif fault == 'claim':
        b['m']['targets'][1]['sha256'] = 'f' * 64
    elif fault == 'conditions':
        report = json.loads(b['report'].read_text())
        report['children'][0]['evaluation_assertions']['items'][0]['conditions'] = ['new condition']
        save(b['report'], report)
        b['m']['report_file_sha256'] = digest(b['report'].read_bytes())
    elif fault == 'snapshot':
        b['m']['plan_snapshot_sha256'] = 'f' * 64
    elif fault == 'unknown_target':
        b['m']['cases'][0]['relations']['unknown'] = {'kind': 'observation', 'interpretation': 'x'}
    elif fault == 'duplicate_target':
        entry = dict(b['m']['targets'][0], key='duplicate')
        b['m']['targets'].append(entry)
    elif fault == 'duplicate_case':
        b['m']['cases'].append(copy.deepcopy(b['m']['cases'][0]))
    elif fault == 'reused_receipt':
        b['m']['cases'].append(dict(b['m']['cases'][0], id='another'))
    elif fault == 'command':
        b['m']['cases'][0]['argv'] = ['/different']
    elif fault == 'escape':
        b['m']['artifacts']['../report.json'] = digest(b['report'].read_bytes())
    elif fault == 'symlink':
        (b['root'] / 'link.json').symlink_to(b['root'] / 'case.json')
        b['m']['artifacts']['link.json'] = digest((b['root'] / 'case.json').read_bytes())
    elif fault == 'repo_manifest':
        b['manifest'] = b['repo'] / 'manifest.json'
    save(b['manifest'], b['m'])
    output = b['root'] / 'export'
    with pytest.raises(ValueError):
        export_evidence(b['repo'], b['report'], b['plan'], b['manifest'], output)
    assert not output.exists()


@pytest.mark.parametrize('change,status', [
    ({'timed_out': True}, 'timed_out'), ({'returncode': -11}, 'execution_error'),
    ({'stdout': '{"called": 1}'}, 'mismatched'), ({'stdout': 'not JSON'}, 'invalid_output'),
    ({'stdout': '{"called": false}'}, 'mismatched'),
    ({'stdout': '{"called": 0, "called": 1}'}, 'invalid_output'),
    ({'stdout': '{"called": NaN}'}, 'invalid_output'),
])
def test_failed_or_mismatching_execution_is_not_a_counterexample(bundle, change, status):
    update_receipt(bundle, dict(bundle['receipt'], **change))
    result = verify(bundle)
    assert result['cases'][0]['status'] == status
    assert all(t['execution_status'] == 'execution_inconclusive' for t in result['targets'])
    assert not result['targets'][1]['counterexample_cases']


def test_build_failure_blocks_even_matching_saved_stdout(bundle):
    update_receipt(bundle, dict(bundle['receipt'], returncode=1), 'build.json')
    result = verify(bundle)
    assert result['cases'][0]['status'] == 'prerequisite_failed'
    assert result['targets'][1]['execution_status'] == 'execution_inconclusive'


def test_absent_cases_remain_not_run(bundle):
    bundle['m']['cases'] = []
    result = verify(bundle)
    assert all(t['execution_status'] == 'not_run' for t in result['targets'])


def test_observed_counterexample_does_not_erase_other_failed_cases(bundle):
    update_receipt(bundle, dict(bundle['receipt'], returncode=-11), 'other.json')
    bundle['m']['cases'].append(dict(bundle['m']['cases'][0], id='other', receipt='other.json'))
    result = verify(bundle)
    target = result['targets'][1]
    assert target['execution_status'] == 'counterexample_observed'
    assert target['counterexample_cases'] == ['unlocked'] and target['unresolved_cases'] == ['other']


def test_export_is_additive_rerender_binds_version_and_escapes_text(bundle):
    bundle['m']['cases'][0]['conditions'] = '<script>alert(1)</script>'
    verify(bundle)
    b = bundle
    output = b['root'] / 'export'
    export_evidence(b['repo'], b['report'], b['plan'], b['manifest'], output)
    html = (output / 'execution-evidence.html').read_text()
    assert '<script>' not in html and '&lt;script&gt;' in html
    assert '指定条件下观察到反例' in html and '源码状态：supported' in html
    assert '分数未计算' in html and 'missing_target_quotes' in html
    with pytest.raises(ValueError, match='新目录'):
        export_evidence(b['repo'], b['report'], b['plan'], b['manifest'], output)
    checked = json.loads((output / 'execution-evidence.json').read_text())
    changed = json.loads(b['report'].read_text())
    changed['summary'] = 'new summary'
    with pytest.raises(ValueError, match='其他报告版本'):
        render_execution_document(checked, changed)


def test_repository_symlink_is_not_silently_excluded(bundle):
    (bundle['repo'] / 'link.c').symlink_to(bundle['repo'] / 'lock.c')
    with pytest.raises(ValueError, match='符号链接'):
        verify(bundle)


def test_complete_html_requires_explicit_matching_evaluator_evidence(bundle):
    from oskernel_agent.reports.html_tree import render_tree_html

    # The plain root fixture is wrapped in the production report shape. The
    # binding must be recomputed by verification, never patched after import.
    b = bundle
    tree = {'meta': {'repo': 'fixture'}, 'facts': {}, 'verdict': {},
            'tree': dict(json.loads(b['report'].read_text()), type='root', name='fixture')}
    save(b['report'], tree)
    b['m']['report_file_sha256'] = digest(b['report'].read_bytes())
    for target in b['m']['targets']:
        target['node_path'].insert(0, 'tree')
    checked = verify(b)
    html = render_tree_html(tree, execution_evidence=checked)
    assert 'data-execution-evidence="true"' in html
    assert 'counterexample_observed' not in html  # readable state, not raw code
    assert '指定条件下观察到反例' in html
    assert 'data-execution-evidence="true"' not in render_tree_html(dict(tree, execution_evidence=checked))
    with pytest.raises(ValueError, match='其他报告版本'):
        render_tree_html(dict(tree, meta={'repo': 'changed'}), execution_evidence=checked)
