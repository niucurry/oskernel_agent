import copy
import json
from dataclasses import replace

import pytest

from oskernel_agent.analysis import recall_check as checks
from oskernel_agent.engines import llm_batch, recall_check
from oskernel_agent.analysis.read_canary import prepare_canary
from oskernel_agent.analysis.read_coverage import read_requirements

SOURCE = '''int helper(int n) { return n + 1; }
int work(int n) {
    int x = helper(n);
    x += helper(2);
    return x;
}
int second(int n) {
    int x = helper(n);
    return x;
}
int control_a(void) { return 0; }
int control_b(void) { return 0; }
'''


@pytest.mark.parametrize('present,value,expected,returned,valid,want', [
    (True, 'a'*32, 'a'*32, True, True, 'retained_recalled'),
    (False, 'a'*32, 'a'*32, True, True, 'dropped'),
    (False, None, 'a'*32, True, True, 'dropped'),
    (True, None, 'a'*32, True, True, 'present_not_recalled'),
    (True, 'a'*16, 'a'*32, True, True, 'present_not_recalled'),
    (True, 'b'*32, 'a'*32, True, True, 'misattributed'),
    (True, 'c'*32, 'a'*32, True, True, 'present_not_recalled'),
    (None, 'a'*32, 'a'*32, True, True, 'unknown'),
    (False, None, 'a'*32, False, True, 'not_observed'),
    (True, 'a'*32, 'a'*32, True, False, 'unknown'),
    (None, None, None, True, True, 'control_correct'),
    (None, 'a'*32, None, True, True, 'confabulation'),
    (True, 'A'*32, 'a'*32, True, True, 'retained_recalled'),
    (True, ' READ_AUDIT_CANARY:' + 'a'*32 + ' ', 'a'*32, True, True, 'retained_recalled'),
    (True, 'READ_AUDIT_CANARY:' + 'b'*32, 'a'*32, True, True, 'misattributed'),
    (True, 'null', 'a'*32, True, True, 'present_not_recalled'),
    (None, 'null', None, True, True, 'control_correct'),
    (None, '', None, True, True, 'control_correct'),
    (True, 'a'*32 + ' or ' + 'b'*32, 'a'*32, True, True, 'present_not_recalled'),
])
def test_states(present, value, expected, returned, valid, want):
    assert checks.classify(present, value, expected, {'a'*32: 'a', 'b'*32: 'b', 'c'*32: 'a'},
                           'a', returned=returned, valid=valid) == want


def test_clean_report_keeps_lines_and_removes_echo_values():
    token = 'a'*32
    text = 'int f() { /* READ_AUDIT_CANARY:' + token + ' */ \n return 1;\n}'
    value = {'quote': text, 'html': '<p>' + token + '</p>', 'summary': 'READ_AUDIT_CANARY:' + token}
    cleaned = checks.clean(value, [token])
    assert cleaned['quote'] == 'int f() {\n return 1;\n}'
    assert cleaned['quote'].count('\n') == text.count('\n')
    assert token not in json.dumps(cleaned) and 'READ_AUDIT_CANARY' not in json.dumps(cleaned)


@pytest.fixture
def source(tmp_path):
    repo = tmp_path / 'repo'
    repo.mkdir()
    (repo / 'mm.c').write_text(SOURCE)
    items = checks.inventory(repo)
    audit = {'stream_status': 'complete', 'files': [{'path': 'mm.c', 'sha256': items[0]['sha256'],
                                                   'returned_ranges': [[1, 12]]}]}
    return repo, items, audit


def test_selection_prioritizes_plan_and_citations_including_control_budget(source):
    repo, items, audit = source
    plan = {'items': [{'score_impact': 9, 'evidence': [{'requirements': read_requirements(repo, {'ref': 'mm.c:7'})}]}]}
    result = checks.select_functions(repo, items, items[-2:], audit, plan, {'summary': 'mm.c:2'}, limit=4, seed=3)
    assert result['selected'][0]['symbol'] == 'second'
    assert len(result['selected']) + len(result['controls']) + len({i['path'] for i in result['selected']}) <= 4
    assert {(o['symbol'], o['role']) for o in result['omitted']} == {('work', 'cited'), ('helper', 'sample')}
    assert result['sample_requested'] == 1 and result['sample_selected'] == 0
    # One random-audit slot is reserved right after evaluator-required evidence.
    roomier = checks.select_functions(repo, items, items[-2:], audit, plan, {'summary': 'mm.c:2'}, limit=5, seed=3)
    assert [(s['symbol'], s['role']) for s in roomier['selected']] == [('second', 'evidence'), ('helper', 'sample')]
    assert [o['symbol'] for o in roomier['omitted']] == ['work']


def test_selection_discloses_cited_functions_outside_parsed_inventory(tmp_path):
    repo = tmp_path / 'repo'
    repo.mkdir()
    (repo / 'a.c').write_text('int ok(int n) {\n    return n + 1;\n}\n')
    (repo / 'b.c').write_text('int cited(int n) {\n    return n * 2;\n}\nFOO_MACRO(bar) {{ ; }\n')
    items = checks.inventory(repo)
    audit = {'stream_status': 'complete', 'files': []}
    result = checks.select_functions(repo, items, [], audit, None, {'summary': 'b.c:2 与 a.c:2'}, seed=1)
    assert [s['symbol'] for s in result['selected']] == ['ok']
    assert [(e['path'], e['symbol'], e['reason']) for e in result['excluded']] == [('b.c', 'cited', 'parser_partial')]


def test_controls_are_drawn_from_task_scope_and_skip_plan_and_promoted(source):
    import random
    repo, items, _ = source
    other = [dict(i, path='other.c') for i in items]
    ranks = {checks.identity(items[2]): (0, 2)}
    picked = checks.choose_controls(items + other, ranks, {checks.identity(items[1])}, {'mm.c'}, random.Random(5))
    assert len(picked) == 2 and {p['path'] for p in picked} == {'mm.c'}
    assert not {checks.identity(p) for p in picked} & {checks.identity(items[1]), checks.identity(items[2])}
    assert checks.choose_controls(items, {checks.identity(i): (0, 2) for i in items}, set(), {'mm.c'}, random.Random(1)) == []


def test_run_once_reserves_unprompted_controls_and_persists_echo(source, tmp_path, monkeypatch):
    from pathlib import Path
    repo, _, _ = source
    (repo / 'other.c').write_text('int far_a(void) { return 1; }\nint far_b(void) { return 2; }\n')
    monkeypatch.setenv('AGENT_RECALL_CHECK', '1')
    monkeypatch.setenv('AGENT_RECALL_DIR', str(tmp_path / 'recall'))
    monkeypatch.setattr(recall_check, '_configuration', lambda task, working: (
        {'model': 'p/m', 'provider': {'p': {'options': {}}}, 'agent': {recall_check.PROBE_AGENT: {}}}, 'p', 'http://127.0.0.1:9', 'k'))
    prompts = []
    def runner(task, timeout):
        prompts.append(task.user_request)
        task.output_path.write_text(json.dumps({'summary': (task.repo_path / 'mm.c').read_text()}))
        return True, '', []
    task = llm_batch.BatchTask('s', 'os-kernel-subsys', 'prompt', tmp_path / 'out.json', tmp_path, '', repo_path=repo,
                               audit_source_reads=True, recall_scope=('mm.c',))
    recall_check.run_once(task, 5, runner)
    run = task.recall_runs[-1]
    assert prompts == ['prompt']
    assert len(run['controls']) == 2 and {c['path'] for c in run['controls']} == {'mm.c'}
    manifest = json.loads((Path(run['root']) / 'private' / 'manifest.json').read_text())
    assert not {checks.identity(t) for t in manifest['targets']} & {checks.identity(c) for c in run['controls']}
    session = json.loads((Path(run['root']) / 'session.json').read_text())
    assert session['echo'] is True and session['control_seed'] == run['control_seed']
    assert 'READ_AUDIT_CANARY' not in task.output_path.read_text()


def test_cited_controls_stay_controls_and_only_use_one_function_slot(source):
    repo, items, audit = source
    plan = {'items': [{'score_impact': 9, 'evidence': [{'requirements': read_requirements(repo, {'ref': 'mm.c:7'})}]}]}
    result = checks.select_functions(repo, items, items[-2:], audit, plan,
                                     {'summary': 'mm.c:2；mm.c:11；mm.c:12'}, limit=4, seed=3)
    assert result['control_shortfall'] == 0
    assert {c['symbol'] for c in result['controls']} == {'control_a', 'control_b'}
    assert {c['symbol'] for c in result['selected']} == {'second', 'control_a', 'control_b'}
    names = {checks.identity(c) for c in result['selected'] + result['controls']}
    assert len(names) + len({c['path'] for c in result['selected'] + result['controls']}) == 4


@pytest.mark.parametrize('keep_source', [True, False])
def test_cited_control_null_never_counts_as_positive_recall(source, tmp_path, keep_source):
    from pathlib import Path
    from oskernel_agent.analysis.recall_probe import build_probes, batch_prompt
    repo, items, _ = source
    prepared = prepare_canary(repo, [dict(items[1], confirmed=True, reason='entry')], tmp_path / 'trial')
    manifest = json.loads(Path(prepared['manifest']).read_text())
    marked = Path(prepared['repo'])
    inv = checks.inventory(marked)
    audit = {'stream_status': 'complete', 'files': [{'path': 'mm.c', 'sha256': inv[0]['sha256'], 'returned_ranges': [[1, 12]]}]}
    controls = inv[-2:]
    selection = {'selected': [dict(i, critical=True, coverage='returned') for i in [inv[1], *controls]], 'controls': controls}
    probes = [p for p in build_probes(manifest, controls) if p['kind'] == 'canary']
    _, ids = batch_prompt(probes)
    answer = json.dumps({'answers': {qid: p['answer'] for qid, p in zip(ids, probes)}})
    text = (marked / 'mm.c').read_text()
    if not keep_source:
        text = '\n'.join(text.splitlines()[:10])
    messages = [{'role': 'assistant', 'content': text}]
    records = [{'label': label, 'seq': 1, 'body': {'messages': messages}, 'response': {'status': 200}}
               for label in ('main', 'probe')]
    result = checks.assess(marked, manifest, selection, probes, ids, answer, audit, records, True)
    rows = [r for r in result['functions'] if r['symbol'].startswith('control_')]
    assert len(rows) == 2
    assert all(r['control_status'] == 'control_correct' and r['markers'] == [] for r in rows)
    assert {r['status'] for r in rows} == {'unmarked_control' if keep_source else 'control_source_dropped'}
    assert all(('reread' in r['actions']) is (not keep_source) for r in rows)
    assert all(('claim_review' in r['actions']) is (not keep_source) for r in rows)
    assert result['metrics']['recall_denominator'] == 1 and result['metrics']['recall_rate'] == 1


def test_fresh_copies_have_distinct_tokens_and_unchanged_source(source, tmp_path):
    repo, items, _ = source
    manifests = []
    for n in range(2):
        result = prepare_canary(repo, [dict(items[1], confirmed=True, reason='entry')], tmp_path / f'copy{n}',
                                positions=('start', 'mid', 'end'))
        manifest = json.loads(__import__('pathlib').Path(result['manifest']).read_text())
        manifests.append(manifest)
    tokens = [recall_check._tokens(m) for m in manifests]
    assert set(tokens[0]).isdisjoint(tokens[1])
    assert (repo / 'mm.c').read_text() == SOURCE
    for manifest in manifests:
        marked = (__import__('pathlib').Path(manifest['repo']) / 'mm.c').read_text()
        assert checks.clean(marked) == SOURCE


def test_disabled_dispatch_is_byte_identical(source, tmp_path, monkeypatch):
    monkeypatch.delenv('AGENT_RECALL_CHECK', raising=False)
    task = llm_batch.BatchTask('a', 'os-kernel-subsys', 'prompt', tmp_path / 'report.json', tmp_path, '',
                               cache_enabled=False, repo_path=source[0])
    exact = b'{"summary":"plain", "number":7}\n'
    def runner(task, timeout):
        task.output_path.write_bytes(exact)
        return True, '', []
    monkeypatch.setattr(llm_batch, '_run_opencode_once_raw', runner)
    monkeypatch.setattr(recall_check, 'run_once', lambda *a: pytest.fail('disabled hook called'))
    assert llm_batch.run_batch_task(task) == {'summary': 'plain', 'number': 7}
    assert task.output_path.read_bytes() == exact
    assert task.recall_evidence == {} and task.recall_runs == []


def test_targeted_review_includes_both_swapped_functions_outside_normal_budget(source):
    repo, _, _ = source
    reqs = [read_requirements(repo, {'ref': f'mm.c:{line}'}) for line in (2, 7)]
    functions = [dict(r[0], status='misattributed') for r in reqs]
    evidence = {'affected': [checks.identity(f) for f in functions], 'functions': functions}
    claims = [{'id': str(i), 'requirements': reqs[i]} for i in range(2)]
    selection = recall_check.prioritize_claims(evidence, {'selected': [], 'unreviewed': claims})
    assert selection['recall_forced'] == ['0', '1']
    assert len(selection['selected']) == 2 and not selection['unreviewed']


def test_repair_budget_shared_and_no_answers_in_prompt(source, tmp_path, monkeypatch):
    repo, items, audit = source
    monkeypatch.setenv('AGENT_RECALL_CHECK', '1')
    token = 'b'*32
    task = llm_batch.BatchTask('a', 'os-kernel-subsys', 'prompt', tmp_path / 'r.json', tmp_path, '', repo_path=repo,
                               recall_runs=[{'tokens': [token]}], read_evidence={'repair_rounds': 1},
                               recall_budget={'coverage': 1})
    statuses = iter(['dropped', 'retained_recalled'])
    def check(*args):
        status = next(statuses)
        row = dict(items[1], status=status, actions=['reread', 'claim_review'] if status == 'dropped' else [])
        return {'functions': [row], 'affected': [checks.identity(row)]}
    seen = []
    def run(repair, timeout):
        seen.append(repair.user_request)
        assert token not in repair.user_request and 'READ_AUDIT_CANARY' not in repair.user_request
        assert repair.read_repair_rounds == 0
        repair.output_path.write_text(json.dumps({'summary': 'mm.c:2', 'score_total': 1}))
        repair.read_audit_runs.append(audit)
        return True, '', []
    monkeypatch.setattr(recall_check, 'check_latest', check)
    monkeypatch.setattr(llm_batch, '_run_opencode_once', run)
    result = recall_check.verify(task, {'summary': 'mm.c:2 /* READ_AUDIT_CANARY:' + token + ' */ ', 'score_total': 80}, 10)
    assert result['score_total'] == 80
    assert json.loads(task.output_path.read_text())['score_total'] == 80
    assert len(seen) == 1 and task.recall_evidence['total_repair_rounds'] == 2
    assert len(task.recall_evidence['attempts']) == 2 and task.result_read_audit is audit


@pytest.mark.parametrize('prior,valid,calls,checks_run,raises', [
    (0, [False, True], 2, 2, False), (0, [False, False], 2, 1, True), (1, [False], 1, 1, True)])
def test_recall_reread_failure_consumes_round_without_hidden_retry(source, tmp_path, monkeypatch, prior, valid, calls, checks_run, raises):
    repo, items, audit = source
    monkeypatch.setenv('AGENT_RECALL_CHECK', '1')
    task = llm_batch.BatchTask('s', 'os-kernel-subsys', 'prompt', tmp_path / 'r.json', tmp_path, '', repo_path=repo,
                               read_evidence={'repair_rounds': prior}, recall_budget={'coverage': prior},
                               cache_validator=lambda r: True if r.get('valid') else '非法 evidence_id')
    statuses = iter(['dropped', 'retained_recalled'])
    checked = []
    def check(*args):
        checked.append(1)
        status = next(statuses)
        row = dict(items[1], status=status, actions=['reread'] if status == 'dropped' else [])
        return {'functions': [row], 'affected': []}
    sessions = []
    def run(repair, timeout):
        sessions.append(repair.user_request)
        repair.output_path.write_text(json.dumps({'summary': 'mm.c:2', 'valid': valid[len(sessions) - 1]}))
        repair.read_audit_runs.append(dict(audit, run_id=str(len(sessions))))
        return True, '', []
    monkeypatch.setattr(recall_check, 'check_latest', check)
    monkeypatch.setattr(llm_batch, '_run_opencode_once', run)
    if raises:
        with pytest.raises(RuntimeError, match='已用尽本次补读额度'):
            recall_check.verify(task, {'summary': 'mm.c:2', 'valid': True}, 10)
    else:
        assert recall_check.verify(task, {'summary': 'mm.c:2', 'valid': True}, 10)['valid']
        assert task.result_read_audit['run_id'] == '2'
    assert len(sessions) == calls and len(checked) == checks_run
    assert task.recall_budget['recall'] == calls
    assert len(task.recall_evidence['failed_deliveries']) == (calls if raises else 1)
    if calls == 2:
        assert '非法 evidence_id' in sessions[1]


def test_verdict_reread_keeps_scores_but_takes_new_reasons():
    old = {'score_total': 70, 'dimensions': [{'name': '代码质量', 'score': 70, 'reason': '旧理由 mm.c:2-5'},
                                              {'name': '架构', 'score': 60, 'reason': '旧'}]}
    new = {'score_total': 90, 'dimensions': [{'name': '代码质量', 'score': 95, 'reason': '新理由 mm.c:6-9'},
                                              {'name': '架构合理性', 'score': 99, 'reason': '新'}]}
    kept = recall_check._keep_scores(old, new)
    assert kept['score_total'] == 70
    assert [(d['score'], d['reason']) for d in kept['dimensions']] == [(70, '新理由 mm.c:6-9'), (60, '新')]
    missing = recall_check._keep_scores(old, {'dimensions': [{'name': '代码质量', 'score': 1, 'reason': 'x'}]})
    assert missing['dimensions'] == old['dimensions']


@pytest.mark.parametrize('used,expected', [(0, 2), (1, 1), (2, 0)])
def test_coverage_rereads_respect_budget_after_claim_revision(source, tmp_path, monkeypatch, used, expected):
    from oskernel_agent.engines.read_repair import verify_source_reads
    repo, _, _ = source
    monkeypatch.setenv('AGENT_RECALL_CHECK', '1')
    task = llm_batch.BatchTask('revision', 'os-kernel-subsys', 'prompt', tmp_path / 'r.json', tmp_path, '',
                               repo_path=repo, audit_source_reads=True, read_repair_rounds=2,
                               recall_budget={'coverage': 0, 'recall': used})
    invocations = []
    def runner(repair, timeout):
        invocations.append(repair.batch_id)
        repair.output_path.write_text(json.dumps({'summary': 'mm.c:2'}))
        return True, '', []
    monkeypatch.setattr(llm_batch, '_run_opencode_once', runner)
    verify_source_reads(task, {'summary': 'mm.c:2'}, 10)
    assert len(invocations) == expected
    assert task.read_evidence['repair_rounds'] == expected
    assert task.read_evidence['status'] == 'unresolved'
    assert task.recall_budget == {'coverage': expected, 'recall': used}


@pytest.mark.parametrize('active,used,second_valid,expected_calls', [
    ('1', 0, True, 2), ('1', 0, False, 2), ('1', 1, True, 1), ('0', 0, True, 1)])
def test_invalid_repair_uses_only_remaining_budget_and_preserves_accepted_report(source, tmp_path, monkeypatch, active, used, second_valid, expected_calls):
    from oskernel_agent.engines.read_repair import verify_source_reads
    repo, _, audit = source
    monkeypatch.setenv('AGENT_RECALL_CHECK', active)
    task = llm_batch.BatchTask('retry', 'os-kernel-subsys', 'prompt', tmp_path / 'out.json', tmp_path, '',
                               repo_path=repo, audit_source_reads=True, read_repair_rounds=2,
                               recall_budget={'coverage': used}, cache_validator=lambda r: True if r.get('valid') else '非法 evidence_id')
    seen = []
    def runner(repair, timeout):
        seen.append(repair.user_request)
        assert task.result_read_audit is None
        candidate = {'summary': 'mm.c:2', 'valid': len(seen) == 2 and second_valid}
        repair.output_path.write_text(json.dumps(candidate))
        path = tmp_path / f'audit-{len(seen)}' / 'audit.json'
        receipt = dict(audit, artifact=str(path), run_id=str(len(seen)))
        recall_check.save(path, receipt)
        task.read_audit_runs.append(receipt)
        return True, '', []
    monkeypatch.setattr(llm_batch, '_run_opencode_once', runner)
    if active == '1' and used == 0 and second_valid:
        result = verify_source_reads(task, {'summary': 'mm.c:2', 'valid': True}, 10)
        assert result['valid'] and task.result_read_audit['run_id'] == '2'
        assert task.read_evidence['repair_rounds'] == 2
        assert task.read_evidence['status'] == 'returned'
        assert len(task.read_evidence['failed_deliveries']) == 1
        # The unchanged accepted report is not recorded twice after the rejected delivery.
        assert [a['round'] for a in task.read_evidence['attempts']] == [0, 2]
    else:
        with pytest.raises(RuntimeError, match='未产生有效报告'):
            verify_source_reads(task, {'summary': 'mm.c:2', 'valid': True}, 10)
    assert len(seen) == expected_calls
    assert task.recall_budget['coverage'] == used + (expected_calls if active == '1' else 0)
    if expected_calls == 2:
        assert '非法 evidence_id' in seen[1]


def test_coverage_dispatch_exception_still_consumes_round(source, tmp_path, monkeypatch):
    from oskernel_agent.engines.read_repair import verify_source_reads
    repo, _, _ = source
    monkeypatch.setenv('AGENT_RECALL_CHECK', '1')
    task = llm_batch.BatchTask('retry', 'os-kernel-subsys', 'prompt', tmp_path / 'out.json', tmp_path, '',
                               repo_path=repo, audit_source_reads=True, read_repair_rounds=2,
                               recall_budget={'coverage': 1})
    def fail(*args):
        raise OSError('recorder unavailable')
    monkeypatch.setattr(llm_batch, '_run_opencode_once', fail)
    with pytest.raises(OSError, match='recorder unavailable'):
        verify_source_reads(task, {'summary': 'mm.c:2'}, 10)
    assert task.recall_budget['coverage'] == 2
    assert task.read_evidence['repair_rounds'] == 1


def test_renderer_only_changes_when_enabled():
    from oskernel_agent.reports.html_tree import _render_recall_check, _recall_dependency_text
    assert _render_recall_check({}) == ''
    evidence = {'functions': [], 'metrics': {'retention_rate': None, 'recall_rate': None}}
    rendered = _render_recall_check({'verdict': {'recall_check': evidence}})
    assert '源码保留与召回核对' in rendered and '未知' in rendered
    assert '已读标记不在最终请求中' in _recall_dependency_text([
        {'path': 'x.c', 'start_line': 2, 'symbol': 'x', 'history': ['dropped', 'retained_recalled']}])


def test_renderer_discloses_conditional_denominators():
    from oskernel_agent.reports.html_tree import _render_recall_check
    markers = [dict(position=position, returned=returned, present=returned, probe_present=returned,
                    correct=returned, status='retained_recalled' if returned else 'not_observed')
               for position, returned in [('start', True), ('mid', True), ('end', False)]]
    evidence = {'status': 'checked', 'functions': [{'path': 'x.c', 'symbol': 'f', 'start_line': 1,
        'coverage': 'not_observed', 'source_present': False, 'status': 'not_observed', 'actions': [], 'markers': markers}],
        'metrics': {'retention_rate': 1, 'recall_rate': 1, 'function_retention_rate': None}}
    rendered = _render_recall_check({'verdict': {'recall_check': evidence}})
    assert '最终已读标记保留率：100.0%（2/2）' in rendered
    assert 'present 样本召回率：100.0%（2/2）' in rendered
    assert '本轮标记总数：3' in rendered and '未确认读取的标记：1' in rendered
    assert '已完整读取函数的保留率：未知' in rendered
    evidence['metrics']['answer_accuracy'] = 2 / 3
    evidence['selection'] = {'sample_requested': 1, 'sample_selected': 0, 'excluded': [
        {'path': 'kernel/process.c', 'symbol': 'wakeup', 'start_line': 729, 'reason': 'parser_partial'}]}
    rendered = _render_recall_check({'verdict': {'recall_check': evidence}})
    assert '全部标记答对率：66.7%（2/3）' in rendered and '随机抽查：计划 1，纳入 0' in rendered
    assert 'kernel/process.c:729 wakeup（所在文件语法解析不完整）' in rendered


def test_marked_copy_compiles_with_available_compiler(source, tmp_path):
    import shutil
    import subprocess
    from pathlib import Path
    repo, items, _ = source
    compiler = shutil.which('cc') or shutil.which('x86_64-linux-gnu-gcc-13')
    if compiler is None:
        pytest.skip('C compiler unavailable')
    result = prepare_canary(repo, [dict(items[1], confirmed=True, reason='entry')], tmp_path / 'compiled',
                            positions=('start', 'mid', 'end'))
    subprocess.run([compiler, '-std=c11', '-Wall', '-Werror', '-fsyntax-only', str(Path(result['repo']) / 'mm.c')],
                   check=True, capture_output=True)


def test_recorder_redacts_key_even_if_body_contains_it(tmp_path):
    from test_recall_probe import _upstream
    from oskernel_agent.engines.request_recorder import RecordingProxy, complete, load_records
    http = _upstream([])
    try:
        with RecordingProxy(f'http://127.0.0.1:{http.server_port}', 'not-a-real-key', tmp_path) as proxy:
            result = complete(proxy.base_url, 'placeholder', {'model': 'm', 'messages': [
                {'role': 'user', 'content': 'not-a-real-key'}]}, attempts=1)
            assert not result.get('error')
    finally:
        http.shutdown()
        http.server_close()
    assert 'not-a-real-key' not in json.dumps(load_records(tmp_path))


def test_missing_log_is_unknown_and_invalid_probe_does_not_count_as_recall(source, tmp_path):
    from pathlib import Path
    from oskernel_agent.analysis.recall_probe import batch_prompt, build_probes
    repo, items, _ = source
    prepared = prepare_canary(repo, [dict(items[1], confirmed=True, reason='entry')], tmp_path / 'trial')
    manifest = json.loads(Path(prepared['manifest']).read_text())
    marked = Path(prepared['repo'])
    inv = checks.inventory(marked)
    target = next(i for i in inv if i['symbol'] == 'work')
    audit = {'stream_status': 'complete', 'files': [{'path': 'mm.c', 'sha256': target['sha256'], 'returned_ranges': [[1, 12]]}]}
    selection = {'selected': [dict(target, critical=True, coverage='returned')], 'controls': []}
    probes = build_probes(manifest)
    probes = [p for p in probes if p['kind'] == 'canary' and p['role'] == 'target']
    _, ids = batch_prompt(probes)
    answer = json.dumps({'answers': {'q1': probes[0]['answer']}})
    result = checks.assess(marked, manifest, selection, probes, ids, answer, audit, [], True)
    assert result['metrics']['answer_accuracy'] == 1
    assert result['metrics']['retention_rate'] is None and result['metrics']['recall_rate'] is None
    assert result['functions'][0]['markers'][0]['status'] == 'unknown'
    assert not result['affected']
    records = [{'label': 'main', 'seq': 1, 'body': {'messages': [{'role': 'assistant', 'content': probes[0]['answer']}]},
                'response': {'status': 200}},
               {'label': 'probe', 'seq': 1, 'body': {'tools': [{'type': 'function'}]}, 'response': {'status': 200}}]
    result = checks.assess(marked, manifest, selection, probes, ids, answer, audit, records, True)
    assert result['status'] == 'probe_invalid'
    assert result['metrics']['recall_rate'] is None
    assert result['functions'][0]['source_present'] is False
    assert result['functions'][0]['markers'][0]['echo'] is True


def test_full_source_retained_without_marker_in_summary(source):
    repo, items, _ = source
    item = items[1]
    code = '\n'.join(SOURCE.splitlines()[item['start_line'] - 1:item['end_line']])
    assert checks.source_present(repo, item, [{'role': 'assistant', 'content': code}], {'files': []})
    assert not checks.source_present(repo, item, [{'role': 'assistant', 'content': 'a'*32}], {'files': []})


def test_verdict_input_does_not_receive_probe_results(monkeypatch):
    from oskernel_agent.pipeline.tree_builder import _collect_subsys_summaries
    monkeypatch.setenv('AGENT_RECALL_CHECK', '1')
    result = _collect_subsys_summaries({'children': [{'type': 'subsystem', 'name': '测试',
        'evaluation_assertions': {'items': [{'statement': '事实', 'recall_dependencies': [{'status': 'dropped'}]}]},
        'recall_check': {'answers': 'private'}}]})
    assert 'recall_dependencies' not in json.dumps(result)
    assert 'private' not in json.dumps(result) and '事实' in json.dumps(result, ensure_ascii=False)


def _work_trial(repo, tmp_path):
    from pathlib import Path
    from oskernel_agent.analysis.recall_probe import batch_prompt, build_probes
    items = checks.inventory(repo)
    prepared = prepare_canary(repo, [dict(items[1], confirmed=True, reason='entry')], tmp_path / 'trial')
    manifest = json.loads(Path(prepared['manifest']).read_text())
    marked = Path(prepared['repo'])
    inv = checks.inventory(marked)
    audit = {'stream_status': 'complete', 'files': [{'path': 'mm.c', 'sha256': inv[0]['sha256'], 'returned_ranges': [[1, 12]]}]}
    probes = [p for p in build_probes(manifest) if p['kind'] == 'canary' and p['role'] == 'target']
    _, ids = batch_prompt(probes)
    answer = json.dumps({'answers': {qid: p['answer'] for qid, p in zip(ids, probes)}})
    return manifest, marked, inv, audit, probes, ids, answer


def test_presence_is_judged_on_the_report_writing_request(source, tmp_path):
    repo, _, _ = source
    manifest, marked, inv, audit, probes, ids, answer = _work_trial(repo, tmp_path)
    selection = {'selected': [dict(inv[1], critical=True, coverage='returned')], 'controls': []}
    full = [{'role': 'assistant', 'content': (marked / 'mm.c').read_text()}]
    summary = [{'role': 'user', 'content': '## Goal\n- describe work'}]
    write = [{'name': 'os-kernel-tools_write_report', 'arguments': '{}'}]
    records = [{'label': 'main', 'seq': 1, 'body': {'messages': summary}, 'response': {'status': 200}},
               {'label': 'main', 'seq': 2, 'body': {'messages': full, 'tools': [{}]}, 'response': {'status': 200, 'tool_calls': write}},
               {'label': 'main', 'seq': 3, 'body': {'messages': summary, 'tools': [{}]}, 'response': {'status': 200}},
               {'label': 'probe', 'seq': 1, 'body': {'messages': summary}, 'response': {'status': 200}}]
    result = checks.assess(marked, manifest, selection, probes, ids, answer, audit, records, True)
    assert result['request_basis'] == 'report_write' and result['request_seq'] == 2 and result['last_generation_seq'] == 3
    markers = result['functions'][0]['markers']
    assert all(m['present'] is True and m['probe_context_changed'] for m in markers)
    assert result['functions'][0]['status'] == 'unknown' and not result['affected']


def test_unmarked_returned_function_still_gets_a_source_check(source, tmp_path):
    repo, _, _ = source
    manifest, marked, inv, audit, probes, ids, answer = _work_trial(repo, tmp_path)
    selection = {'selected': [dict(inv[2], critical=True, coverage='returned'), dict(inv[0], critical=True, coverage='not_observed')],
                 'controls': []}
    records = [{'label': 'main', 'seq': 1, 'body': {'messages': [{'role': 'user', 'content': 'x'}], 'tools': [{}]},
                'response': {'status': 200}}]
    result = checks.assess(marked, manifest, selection, [], {}, '{}', audit, records, True)
    rows = {r['symbol']: r for r in result['functions']}
    assert rows['second']['status'] == 'unmarked_source_dropped' and 'reread' in rows['second']['actions']
    assert rows['helper']['status'] == 'unmarked' and rows['helper']['actions'] == []


def test_control_questions_use_the_same_positions_as_markers(tmp_path):
    from pathlib import Path
    from oskernel_agent.analysis.recall_probe import build_probes
    repo = tmp_path / 'repo'
    repo.mkdir()
    (repo / 'k.c').write_text('int\ntarget(int n)\n{\n  int a = n;\n  a++;\n  return a;\n}\n'
                              'int\ncontrol(int n)\n{\n  int b = n;\n  b--;\n  return b;\n}\n')
    items = checks.inventory(repo)
    prepared = prepare_canary(repo, [dict(items[0], confirmed=True, reason='r')], tmp_path / 'trial', positions=('start', 'mid', 'end'))
    manifest = json.loads(Path(prepared['manifest']).read_text())
    control = checks.inventory(Path(prepared['repo']))[1]
    probes = [p for p in build_probes(manifest, [control], marker_positions=True) if p['kind'] == 'canary']
    target = sorted((p['position'], p['line'] - p['start_line']) for p in probes if p['role'] == 'target')
    nomarker = sorted((p['position'], p['line'] - p['start_line']) for p in probes if p['role'] == 'nomarker')
    assert target == nomarker and ('start', 2) in nomarker
    legacy = [p for p in build_probes(manifest, [control]) if p['kind'] == 'canary' and p['role'] == 'nomarker']
    assert [(p['position'], p['line']) for p in legacy] == [('start', control['start_line'])]


def test_end_marker_never_lands_after_the_function_body(tmp_path):
    from pathlib import Path
    repo = tmp_path / 'repo'
    repo.mkdir()
    source = 'void tail(int *p) {\n    *p = 1;\n    *p += 2;\n} int after_tail;\n'
    (repo / 't.c').write_text(source)
    items = checks.inventory(repo)
    prepared = prepare_canary(repo, [dict(items[0], confirmed=True, reason='r')], tmp_path / 'trial', positions=('start', 'mid', 'end'))
    marked = (Path(prepared['repo']) / 't.c').read_text()
    assert marked.splitlines()[3] == '} int after_tail;'
    assert checks.clean(marked) == source


def test_non_utf8_sources_map_exactly_and_do_not_crash_source_checks(tmp_path):
    from pathlib import Path
    repo = tmp_path / 'repo'
    repo.mkdir()
    original = '/* caf\xe9 */\nint f(int n) {\n    int x = n;\n    return x;\n}\n'.encode('latin-1')
    (repo / 'l1.c').write_bytes(original)
    items = checks.inventory(repo)
    prepared = prepare_canary(repo, [dict(items[0], confirmed=True, reason='r')], tmp_path / 'trial', positions=('start', 'mid', 'end'))
    marked = Path(prepared['repo'])
    assert checks.without_markers((marked / 'l1.c').read_bytes()) == original
    assert checks.source_present(marked, checks.inventory(marked)[0], [{'role': 'user', 'content': 'x'}], {'files': []}) is False


def test_missing_copy_audit_is_unknown_not_a_crash(tmp_path):
    root = tmp_path / 'run'
    (root / 'private').mkdir(parents=True)
    task = llm_batch.BatchTask('s', 'os-kernel-subsys', 'p', tmp_path / 'o.json', tmp_path, '', repo_path=tmp_path)
    task.recall_runs.append({'root': str(root), 'repo': str(tmp_path), 'batch_id': 's', 'session_ids': ['x']})
    task.result_read_audit = {'recall_run': str(root), 'copy_read_artifact': None}
    assert recall_check.check_latest(task, {}, 1)['reason'] == 'copy_read_audit_unavailable'


def test_auxiliary_verdict_repairs_never_enter_the_recall_gate(source, tmp_path, monkeypatch):
    repo, _, _ = source
    monkeypatch.setenv('AGENT_RECALL_CHECK', '1')
    aux = llm_batch.BatchTask('verdict-one-line-repair', 'os-kernel-verdict', 'p', tmp_path / 'o.json', tmp_path, '',
                              cache_enabled=False, repo_path=repo)
    main = replace(aux, batch_id='verdict', audit_source_reads=True)
    assert not recall_check.enabled(aux) and recall_check.enabled(main)
    def runner(task, timeout):
        task.output_path.write_text('{"one_line": "ok"}')
        return True, '', []
    monkeypatch.setattr(llm_batch, '_run_opencode_once_raw', runner)
    monkeypatch.setattr(recall_check, 'run_once', lambda *a: pytest.fail('auxiliary task entered recall'))
    monkeypatch.setattr(recall_check, 'verify', lambda *a: pytest.fail('auxiliary task entered recall'))
    assert llm_batch.run_batch_task(aux) == {'one_line': 'ok'}
    assert aux.recall_runs == []


def test_timeout_kills_the_whole_process_group():
    import os
    import subprocess
    import time
    with pytest.raises(subprocess.TimeoutExpired) as raised:
        llm_batch._run_process(['sh', '-c', 'sleep 30 & echo $!; wait'], timeout=1)
    child = int(raised.value.stdout.strip())
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        pytest.fail('grandchild survived the timeout')


def test_invalid_log_returns_no_presence_evidence(tmp_path):
    (tmp_path / 'requests.jsonl').write_text('{"body":')
    assert recall_check._records(tmp_path) == []


def test_nested_output_directory_rejected_without_mutating_repo(source, monkeypatch, tmp_path):
    repo, _, _ = source
    monkeypatch.setenv('AGENT_RECALL_DIR', str(repo / 'private'))
    task = llm_batch.BatchTask('x', 'os-kernel-subsys', '', tmp_path / 'r.json', tmp_path, '', repo_path=repo)
    with pytest.raises(ValueError):
        recall_check.run_once(task, 1, lambda *a: pytest.fail('model must not run'))
    assert not (repo / 'private').exists()


def test_configuration_remaps_relative_read_permissions_and_env_apikey(tmp_path, monkeypatch):
    import os
    from pathlib import Path
    orig = tmp_path / 'orig'
    copy_repo = tmp_path / 'copy'
    orig.mkdir()
    copy_repo.mkdir()
    rel_orig = os.path.relpath(orig, Path.cwd()).replace(os.sep, '/')
    rel_copy = os.path.relpath(copy_repo, Path.cwd()).replace(os.sep, '/')
    cfg_dir = tmp_path / 'cfg'
    cfg_dir.mkdir()
    (cfg_dir / 'opencode.json').write_text(json.dumps({
        'model': 'p/m',
        'provider': {'p': {'options': {'baseURL': 'http://127.0.0.1:9', 'apiKey': '{env:TEST_RECALL_KEY}'}}},
        'agent': {'os-kernel-subsys': {'permission': {
            'read': {'*': 'deny', str(orig): 'allow', str(orig / '*'): 'allow',
                     rel_orig: 'allow', rel_orig + '/*': 'allow'},
        }}},
    }))
    monkeypatch.setenv('AGENT_OPENCODE_SOURCE_CONFIG_DIR', str(cfg_dir))
    monkeypatch.setenv('TEST_RECALL_KEY', 'secret-from-env')
    task = llm_batch.BatchTask('x', 'os-kernel-subsys', '', tmp_path / 'r.json', tmp_path, '', repo_path=orig)
    cfg, provider, upstream, key = recall_check._configuration(task, copy_repo)
    assert provider == 'p' and upstream == 'http://127.0.0.1:9' and key == 'secret-from-env'
    read_perm = cfg['agent']['os-kernel-subsys']['permission']['read']
    assert read_perm.get('*') == 'deny'
    assert read_perm.get(str(copy_repo)) == 'allow'
    assert read_perm.get(rel_copy) == 'allow' and read_perm.get(rel_copy + '/*') == 'allow'
    assert rel_orig not in read_perm


def test_context_ranges_handles_non_utf8_and_assess_uses_last_probe_request(tmp_path):
    repo = tmp_path / 'repo'
    repo.mkdir()
    (repo / 'bad.c').write_bytes(b'int f(void) {\n  // \xff\xfe\n  return 0;\n}\n')
    msgs = [
        {'role': 'assistant', 'tool_calls': [{'id': 'c1', 'function': {'name': 'read', 'arguments': '{}'}}]},
        {'role': 'tool', 'tool_call_id': 'c1',
         'content': f'<path>{repo / "bad.c"}</path>\n<content>\n1: int f(void) {{\n3:   return 0;\n</content>'},
    ]
    ranges = checks.context_ranges(msgs, repo)
    assert len(ranges) == 1 and ranges[0]['path'] == 'bad.c' and ranges[0]['returned_ranges'] == [[1, 1], [3, 3]]

    # Multi-turn probe where token is present in turn 1 but compacted away in turn 2.
    tok = 'a' * 32
    item = {'path': 'bad.c', 'symbol': 'f', 'start_line': 1, 'end_line': 4, 'critical': True,
            'coverage': 'returned', 'sha256': ranges[0]['sha256']}
    manifest = {'targets': [dict(item, markers=[{'position': 'start', 'line': 1, 'token': tok}])]}
    selection = {'selected': [item], 'controls': [], 'omitted': [], 'excluded': [],
                 'critical_count': 1, 'sample_pool': 0, 'sample_requested': 0,
                 'sample_selected': 0, 'control_shortfall': 2, 'seed': 0, 'limit': 12}
    probes = [{'id': 'p1', 'kind': 'canary', 'role': 'target', 'position': 'start',
               'path': 'bad.c', 'symbol': 'f', 'start_line': 1, 'end_line': 4,
               'line': 1, 'answer': tok, 'needle': tok}]
    audit = {'files': [{'path': 'bad.c', 'sha256': ranges[0]['sha256'], 'returned_ranges': [[1, 4]]}],
             'stream_status': 'complete'}
    records = [
        {'label': 'main', 'seq': 1, 'body': {'tools': [{'name': 'write_report'}],
         'messages': [{'role': 'tool', 'content': tok}]},
         'response': {'status': 200, 'tool_calls': [{'name': 'write_report'}]}},
        {'label': 'probe', 'seq': 2, 'body': {'messages': [{'role': 'tool', 'content': tok}]},
         'response': {'status': 200}},
        {'label': 'probe', 'seq': 3, 'body': {'messages': [{'role': 'user', 'content': 'compacted'}]},
         'response': {'status': 200}},
    ]
    res = checks.assess(repo, manifest, selection, probes, {'q1': 'p1'}, json.dumps({'answers': {'q1': None}}),
                        audit, records, valid=True)
    m = res['functions'][0]['markers'][0]
    assert m['present'] is True and m['probe_present'] is False and m['probe_context_changed'] is True
    assert m['status'] == 'unknown'


def test_verdict_prompt_has_no_compile_one_line_or_radar_contradiction():
    from pathlib import Path
    verdict_md = (Path(__file__).resolve().parents[1] / 'src' / 'oskernel_agent' / 'prompts' / 'templates' / 'verdict.md').read_text(encoding='utf-8')
    assert '必须逐项出现“编译”' not in verdict_md
    assert '#### 强制图：6 维度雷达图' not in verdict_md
