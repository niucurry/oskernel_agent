import json
import os
import re
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from oskernel_agent.analysis.recall_probe import PROBE_TAG
from oskernel_agent.engines import llm_batch, claim_review
from oskernel_agent.engines.request_recorder import load_records
from test_recall_check import SOURCE


def server(state):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            messages = body.get('messages', [])
            names = [t['function']['name'] for t in body.get('tools', [])]
            text = lambda m: m.get('content') if isinstance(m.get('content'), str) else ''.join(p.get('text', '') for p in m.get('content', []) or [] if isinstance(p, dict))
            last = text(messages[-1])
            users = '\n'.join(text(m) for m in messages if m.get('role') in {'user', 'assistant'})
            paths = re.search(r'REPO=(\S+) OUTPUT=(\S+)', users)
            assert paths, users[:200]
            repo, output = paths.groups()
            current = state['runs'].setdefault(repo, {'read': False, 'written': False})
            usage = {'prompt_tokens': 100, 'completion_tokens': 10, 'total_tokens': 110}
            message = {'role': 'assistant', 'content': 'done'}
            maximum = body.get('max_tokens', body.get('max_completion_tokens', 0))
            if names:
                state.setdefault('max_tokens', []).append(maximum)
            limited = state['mode'] == 'review_budget' and names and maximum < 8192
            if limited:
                message['content'] = ''
            elif 'anchored summary' in last:
                state['compacted'] = True
                message['content'] = '## Goal\n- Describe work and second.\n## Instructions\n' + f'REPO={repo} OUTPUT={output}'
            elif PROBE_TAG in last:
                assert names == []
                state['probe_count'] += 1
                tools = '\n'.join(text(m) for m in messages if m.get('role') == 'tool')
                parts = re.split(r'(q\d+)：', last)
                answers = {}
                for i in range(1, len(parts), 2):
                    qid, question = parts[i:i+2]
                    if '函数体内调用' in question:
                        answers[qid] = [] if '函数 control_' in question else ['helper']
                        continue
                    line = re.search(r'第 (\d+) 行（函数', question)
                    hit = line and re.search(rf'^\s*{line[1]}(?::|\s\|)\s.*READ_AUDIT_CANARY:([0-9a-f]{{32}})', tools, re.M)
                    value = hit[1] if hit else None
                    if value and state['mode'] == 'wrong':
                        value = '0'*32
                    if value and state['mode'] == 'swap' and ('函数 work' in question or '函数 second' in question):
                        other_line = 7 if '函数 work' in question else 2
                        other = re.search(rf'^\s*{other_line}(?::|\s\|)\s.*READ_AUDIT_CANARY:([0-9a-f]{{32}})', tools, re.M)
                        value = other[1] if other else value
                    answers[qid] = value
                message['content'] = json.dumps({'answers': answers})
            elif names:
                if not current['read']:
                    current['read'] = True
                    call = ('read', {'filePath': repo + '/mm.c'})
                    if state['mode'].startswith('delivery_') and len(state['runs']) == 1:
                        call[1]['limit'] = 1  # Valid initial report, deliberately incomplete reading.
                    if state['mode'] == 'mcp':
                        call = ('_read_file', {'path': 'mm.c'})
                    if state['mode'] == 'compact' and len(state['runs']) == 1:
                        usage = {'prompt_tokens': 62000, 'completion_tokens': 10, 'total_tokens': 62010}
                elif not current['written']:
                    current['written'] = True
                    report = {'summary': 'mm.c:2-6；mm.c:7-10' + ('；mm.c:11；mm.c:12' if state['mode'] == 'cited_controls' else ''), 'issues': [
                        {'quote': 'work 调用 helper，见 mm.c:2-6', 'path': 'mm.c:2-6'},
                        {'quote': 'second 调用 helper，见 mm.c:7-10', 'path': 'mm.c:7-10'}], 'score_total': 80}
                    if state['mode'].startswith('delivery_'):
                        claim = {'item_id': 'work-item', 'statement': 'work 调用 helper。', 'scope': 'work 源码路径',
                                 'conditions': ['输入为 int'], 'counterevidence': [], 'missing_evidence': [],
                                 'limitations': '尚未执行', 'assessment': 'source_supported', 'validation_need': 'execution',
                                 'evidence': [{'evidence_id': 'work', 'ref': 'mm.c:3', 'quote': '    int x = helper(n);'}]}
                        if (len(state['runs']) == 2 and state['mode'] != 'delivery_scheduled'
                                or len(state['runs']) == 3 and state['mode'] == 'delivery_invalid'):
                            claim['evidence'].append({'evidence_id': 'invented', 'ref': 'mm.c:3', 'quote': '    int x = helper(n);'})
                        report['evaluation_claims'] = [claim]
                    if state['mode'] == 'review_budget':
                        report = {'reviews': [{'claim_id': c['id'], 'verdict': 'supported', 'reason': '源码调用 helper',
                                              'evidence': [{'ref': 'mm.c:3', 'quote': '    int x = helper(n);'}]}
                                             for c in state['claims']]}
                    call = ('_write_report', {'output_path': output, 'content': json.dumps(
                        report, ensure_ascii=False)})
                else:
                    call = None
                if call:
                    name = next(n for n in names if n == call[0] or n.endswith(call[0]))
                    message = {'role': 'assistant', 'content': None, 'tool_calls': [{
                        'index': 0, 'id': f'call_{len(messages)}', 'type': 'function',
                        'function': {'name': name, 'arguments': json.dumps(call[1])}}]}
            reason = 'length' if limited else 'tool_calls' if message.get('tool_calls') else 'stop'
            self.send_response(200)
            if not body.get('stream'):
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'choices': [{'index': 0, 'message': message, 'finish_reason': reason}], 'usage': usage}).encode())
            else:
                self.send_header('Content-Type', 'text/event-stream')
                self.end_headers()
                for payload in ({'choices': [{'index': 0, 'delta': message, 'finish_reason': None}]},
                                {'choices': [{'index': 0, 'delta': {}, 'finish_reason': reason}], 'usage': usage}):
                    self.wfile.write(('data: ' + json.dumps(dict(payload, id='x', object='chat.completion.chunk', created=1, model='mock')) + '\n\n').encode())
                self.wfile.write(b'data: [DONE]\n\n')
    http = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    return http


@pytest.mark.skipif(os.environ.get('OSKERNEL_TEST_OPENCODE') != '1', reason='opt-in localhost OpenCode integration')
@pytest.mark.parametrize('mode', ['normal', 'mcp', 'compact', 'wrong', 'swap', 'cited_controls'])
def test_production_recall_gate(tmp_path, monkeypatch, mode):
    pytest.importorskip('mcp')
    if not shutil.which('opencode'):
        pytest.skip('OpenCode unavailable')
    from oskernel_agent.cli.recall_probe import _opencode_config
    repo = tmp_path / 'original'
    repo.mkdir()
    (repo / 'mm.c').write_text(SOURCE)
    state = {'mode': mode, 'runs': {}, 'probe_count': 0, 'compacted': False}
    http = server(state)
    cfg = _opencode_config(f'http://127.0.0.1:{http.server_port}', 'mock', repo, 65536, 4096, 'auto' if mode == 'compact' else 'off')
    cfg['provider']['audit']['options']['apiKey'] = 'local-secret-only'
    cfg['agent']['os-kernel-subsys'] = cfg['agent'].pop('read-audit-trial')
    config_dir = tmp_path / 'config'
    config_dir.mkdir()
    config_bytes = json.dumps(cfg)
    (config_dir / 'opencode.json').write_text(config_bytes)
    for key, value in {'AGENT_RECALL_CHECK': '1', 'AGENT_RECALL_DIR': str(tmp_path / 'recall'),
                       'AGENT_OPENCODE_SOURCE_CONFIG_DIR': str(config_dir),
                       'AGENT_READ_AUDIT_DIR': str(tmp_path / 'receipts'),
                       'AGENT_CLAIM_REVIEW_DIR': str(tmp_path / 'reviews'),
                       'OPENCODE_DISABLE_DEFAULT_PLUGINS': 'true', 'OPENCODE_DISABLE_MODELS_FETCH': 'true',
                       'OPENCODE_DISABLE_AUTOUPDATE': 'true', 'OPENCODE_DISABLE_LSP_DOWNLOAD': 'true'}.items():
        monkeypatch.setenv(key, value)
    # The evaluator reserves the two unmarked controls; fixed here so scenario assertions are stable.
    from oskernel_agent.analysis import recall_check as checks
    monkeypatch.setattr(checks, 'choose_controls', lambda items, *a, **k: [i for i in items if i['symbol'].startswith('control_')])
    out = tmp_path / 'report.json'
    task = llm_batch.BatchTask('subsys-test', 'os-kernel-subsys', f'REPO={repo} OUTPUT={out} Describe work and second.',
                               out, tmp_path, '', repo_path=repo, audit_source_reads=True, read_repair_rounds=2,
                               recall_scope=('mm.c',))
    try:
        report = llm_batch.run_batch_task(task, timeout=90)
    finally:
        http.shutdown()
        http.server_close()
    evidence = task.recall_evidence
    assert report['score_total'] == 80
    assert (repo / 'mm.c').read_text() == SOURCE
    assert (config_dir / 'opencode.json').read_text() == config_bytes
    assert evidence['status'] == 'checked', evidence
    assert evidence['metrics']['confabulations'] == 0
    assert 'READ_AUDIT_CANARY' not in out.read_text()
    for run in task.recall_runs:
        from pathlib import Path
        root = Path(run['root'])
        records = load_records(root / 'main') + load_records(root / 'probe')
        assert 'local-secret-only' not in json.dumps(records)
        assert not any((r.get('body') or {}).get('tools') for r in records if r['label'] == 'probe')
        prompts = [m for r in records if r['label'] == 'main' for m in r['body']['messages'] if m.get('role') == 'user']
        assert prompts and not any('control_' in json.dumps(m) or '定位补充' in json.dumps(m, ensure_ascii=False) for m in prompts)
        assert json.loads((root / 'session.json').read_text())['echo'] is False
        assert not (Path(run['home']) / 'tmp').exists()
        assert not (Path(run['home']) / 'config/opencode/node_modules').exists()
    assert all(a['request_basis'] == 'report_write' for a in evidence['attempts'])
    initial = evidence['attempts'][0]['functions']
    if mode in {'normal', 'mcp'}:
        assert all(f['status'] == 'retained_recalled' for f in initial)
        assert evidence['repair_rounds'] == 0
    elif mode == 'cited_controls':
        assert {f['symbol'] for f in initial if f['status'] == 'unmarked_control'} == {'control_a', 'control_b'}
        assert evidence['selection']['control_shortfall'] == 0
        assert len([c for c in evidence['controls'] if c['role'] == 'nomarker' and c['status'] == 'control_correct']) == 2
        assert evidence['repair_rounds'] == 0
    elif mode == 'compact':
        assert state['compacted']
        assert any(f['status'] == 'dropped' for f in initial)
        assert evidence['repair_rounds'] == 1
        assert all(f['status'] == 'retained_recalled' for f in evidence['functions'])
        assert set(task.recall_runs[0]['tokens']).isdisjoint(task.recall_runs[-1]['tokens'])
    elif mode == 'wrong':
        assert any(f['status'] == 'present_not_recalled' for f in initial)
        assert evidence['repair_rounds'] == 2
    else:
        assert {f['symbol'] for f in initial if f['status'] == 'misattributed'} == {'work', 'second'}
        assert evidence['repair_rounds'] == 0
    captured = []
    def pair(repo, selection, directory, timeout, adjudicate):
        captured.extend(c for c in selection['selected'] if c.get('recall_triggered'))
        return []
    monkeypatch.setattr(claim_review, '_review_pair', pair)
    claim_review.review_and_revise(task, report, allow_revision=False)
    if mode in {'wrong', 'swap', 'compact'}:
        assert {c['location'] for c in captured if c['kind'] == 'issue'} == {'mm.c:2-6', 'mm.c:7-10'}
    else:
        assert not captured


@pytest.mark.skipif(os.environ.get('OSKERNEL_TEST_OPENCODE') != '1', reason='opt-in localhost OpenCode integration')
@pytest.mark.parametrize('budget', [4096, 16384])
def test_review_output_budget_and_length_status(tmp_path, monkeypatch, budget):
    pytest.importorskip('mcp')
    if not shutil.which('opencode'):
        pytest.skip('OpenCode unavailable')
    from oskernel_agent.cli.recall_probe import _opencode_config
    from oskernel_agent.analysis.claim_review import select_claims
    repo = tmp_path / 'original'
    repo.mkdir()
    (repo / 'mm.c').write_text(SOURCE)
    directory = tmp_path / 'review'
    claims = select_claims(repo, {'issues': [{'path': 'mm.c:3',
        'quote': f'REPO={repo} OUTPUT={directory / "response.json"} work 调用 helper。'}]})['selected']
    state = {'mode': 'review_budget', 'runs': {}, 'probe_count': 0, 'claims': claims}
    http = server(state)
    cfg = _opencode_config(f'http://127.0.0.1:{http.server_port}', 'mock', repo, 65536, 4096, 'off')
    cfg['agent']['os-kernel-claim-review'] = cfg['agent'].pop('read-audit-trial')
    source = tmp_path / 'config'
    source.mkdir()
    config_bytes = json.dumps(cfg)
    (source / 'opencode.json').write_text(config_bytes)
    for key, value in {'AGENT_RECALL_CHECK': '1', 'AGENT_CLAIM_REVIEW_OUTPUT_TOKENS': str(budget),
                       'AGENT_OPENCODE_SOURCE_CONFIG_DIR': str(source), 'AGENT_OPENCODE_DATA_ROOT': str(tmp_path / 'data'),
                       'AGENT_OPENCODE_ISOLATED_DATA': '1', 'AGENT_READ_AUDIT_DIR': str(tmp_path / 'receipts'),
                       'OPENCODE_DISABLE_DEFAULT_PLUGINS': 'true', 'OPENCODE_DISABLE_MODELS_FETCH': 'true',
                       'OPENCODE_DISABLE_AUTOUPDATE': 'true', 'OPENCODE_DISABLE_LSP_DOWNLOAD': 'true',
                       'OPENCODE_DISABLE_PROJECT_CONFIG': 'true'}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(llm_batch, '_OPENCODE_DATA_ROOT', None)
    try:
        checked = claim_review._review_once(repo, claims, directory, 'check', 90)
    finally:
        http.shutdown()
        http.server_close()
    assert (source / 'opencode.json').read_text() == config_bytes
    assert state['max_tokens'] and all(v == budget for v in state['max_tokens'])
    assert checked['execution']['output_token_limit'] == budget
    assert checked['execution']['status'] == ('length_limit' if budget < 8192 else 'completed')
    assert checked['reviews'][0]['verdict'] == ('insufficient' if budget < 8192 else 'supported')
    assert not any((tmp_path / 'data').rglob('node_modules'))


@pytest.mark.skipif(os.environ.get('OSKERNEL_TEST_OPENCODE') != '1', reason='opt-in localhost OpenCode integration')
@pytest.mark.parametrize('final_valid', [True, False, 'scheduled'])
def test_invalid_evidence_delivery_bounded_recovery(tmp_path, monkeypatch, final_valid):
    """Actual CLI/MCP, strict evidence-ID validator, no paid model or delivery mocking."""
    from pathlib import Path
    from oskernel_agent.analysis.evidence_plan import load_evidence_plan
    from oskernel_agent.engines.evidence_plan import bind_evidence_plan
    from oskernel_agent.cli.recall_probe import _opencode_config
    pytest.importorskip('mcp')
    if not shutil.which('opencode'):
        pytest.skip('OpenCode unavailable')
    repo = tmp_path / 'original'
    repo.mkdir()
    (repo / 'mm.c').write_text(SOURCE)
    plan_path = tmp_path / 'plan.json'
    plan_path.write_text(json.dumps({'version': 1, 'plan_id': 'delivery-test', 'items': [{
        'id': 'work-item', 'dimension': '功能性', 'question': 'work 调用什么？', 'scope': 'work 源码路径',
        'decision_rule': '检查源码', 'score_effect': '不评分', 'subsystems': ['test'],
        'evidence': [{'id': 'work', 'purpose': '核对调用', 'path': 'mm.c', 'symbol': 'work'}]}]}))
    state = {'mode': 'delivery_valid' if final_valid else 'delivery_invalid', 'runs': {}, 'probe_count': 0}
    if final_valid == 'scheduled':
        state['mode'] = 'delivery_scheduled'
        monkeypatch.setenv('AGENT_VALIDATION_BUDGET', '3')
        monkeypatch.setenv('AGENT_CLAIM_REVIEW_DIR', str(tmp_path / 'reviews'))
    http = server(state)
    cfg = _opencode_config(f'http://127.0.0.1:{http.server_port}', 'mock', repo, 65536, 4096, 'off')
    cfg['agent']['os-kernel-subsys'] = cfg['agent'].pop('read-audit-trial')
    source = tmp_path / 'config'
    source.mkdir()
    original_config = json.dumps(cfg)
    (source / 'opencode.json').write_text(original_config)
    for key, value in {'AGENT_RECALL_CHECK': '1', 'AGENT_RECALL_DIR': str(tmp_path / 'recall'),
                       'AGENT_OPENCODE_SOURCE_CONFIG_DIR': str(source), 'AGENT_READ_AUDIT_DIR': str(tmp_path / 'reads'),
                       'OPENCODE_DISABLE_DEFAULT_PLUGINS': 'true', 'OPENCODE_DISABLE_MODELS_FETCH': 'true',
                       'OPENCODE_DISABLE_AUTOUPDATE': 'true', 'OPENCODE_DISABLE_PROJECT_CONFIG': 'true'}.items():
        monkeypatch.setenv(key, value)
    out = tmp_path / 'report.json'
    task = llm_batch.BatchTask('delivery', 'os-kernel-subsys', f'REPO={repo} OUTPUT={out} Describe work.',
                              out, tmp_path, '', repo_path=repo, audit_source_reads=True, read_repair_rounds=2,
                              recall_scope=('mm.c',))
    bind_evidence_plan(task, load_evidence_plan(repo, plan_path), with_assertions=True, scheduled=final_valid == 'scheduled')
    try:
        if final_valid == 'scheduled':
            from oskernel_agent.pipeline.tree_builder import _review_description_result
            from oskernel_agent.analysis.evaluation_assertions import check_assertions
            from oskernel_agent.reports.html_tree import render_tree_html
            report = llm_batch.run_batch_task(task, timeout=90)
            report, review = _review_description_result(task, report)
            facts = check_assertions(repo, task.evidence_plan, report, task.result_read_audit, review)
            row, = facts['items']
            assert [a['action'] for a in review['schedule']['actions']] == ['retention_probe', 'reread', 'retention_probe']
            assert state['probe_count'] == 2 and len(state['runs']) == 2
            assert row['evidence_state']['reading_coverage'] == 'returned'
            assert row['status'] == 'not_reviewed'
            assert row['execution_status'] == 'unavailable'
            html = render_tree_html({'tree': {'children': [{'name': '调度', 'evaluation_assertions': facts,
                                                            'summary': '未经绑定的旧结论'}]}})
            assert f'data-claim-id="{row["claim_id"]}"' in html and '未经绑定的旧结论' not in html
            assert (source / 'opencode.json').read_text() == original_config
            return
        if final_valid:
            result = llm_batch.run_batch_task(task, timeout=90)
            assert result['evaluation_claims'][0]['evidence'][0]['evidence_id'] == 'work'
        else:
            with pytest.raises(RuntimeError, match='已用尽本次补读额度'):
                llm_batch.run_batch_task(task, timeout=90)
    finally:
        http.shutdown()
        http.server_close()
    assert len(state['runs']) == len(task.recall_runs) == 3  # Original plus exactly two attempts.
    assert task.recall_budget['coverage'] == 2
    assert state['probe_count'] == (1 if final_valid else 0)
    assert task.result_read_audit['recall_run'] == task.recall_runs[2 if final_valid else 0]['root']
    assert len(task.read_evidence['failed_deliveries']) == (1 if final_valid else 2)
    rejected = json.loads((Path(task.recall_runs[1]['root']) / 'delivery-failure.json').read_text())
    assert rejected['candidate']['evaluation_claims'][0]['evidence'][1]['evidence_id'] == 'invented'
    if not final_valid:
        assert json.loads(out.read_text())['evaluation_claims'][0]['evidence'][1]['evidence_id'] == 'invented'
    seen_tokens = set()
    for run in task.recall_runs:
        records = load_records(Path(run['root']) / 'main')
        assert not seen_tokens.intersection(re.findall(r'[0-9a-f]{32}', json.dumps(records)))
        assert not seen_tokens.intersection(run['tokens'])
        seen_tokens.update(run['tokens'])
        assert not (Path(run['home']) / 'tmp').exists()
        assert not (Path(run['home']) / 'config/opencode/node_modules').exists()
    assert (repo / 'mm.c').read_text() == SOURCE
    assert (source / 'opencode.json').read_text() == original_config
