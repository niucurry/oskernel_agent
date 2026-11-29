import json
import http.client
import multiprocessing
import select
import socket
import struct
import threading
import urllib.error
import urllib.request
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from oskernel_agent.analysis.execution_evidence import object_digest
from oskernel_agent.engines.request_budget import BudgetRefused, RequestBudget
from oskernel_agent.engines.request_recorder import RecordingProxy, complete, load_records


@pytest.fixture
def policy():
    return {'version': 1, 'budget_id': 'local-test-only', 'max_requests': 3,
            'max_total_tokens': 100, 'expires_at': 2000,
            'models': {'test-model': {'max_prompt_tokens': 20, 'max_completion_tokens': 10,
                                      'bound_basis': 'local scripted service, fixed output'}}}


def payload():
    return {'model': 'test-model', 'max_tokens': 10, 'messages': [{'role': 'user', 'content': 'private content'}]}


def usage(prompt=5, completion=3):
    return {'prompt_tokens': prompt, 'completion_tokens': completion, 'total_tokens': prompt + completion}


def test_reserve_then_settle_actual_usage_releases_only_unused_capacity(policy, tmp_path):
    policy['max_total_tokens'] = 38
    b = RequestBudget.create(tmp_path / 'budget.jsonl', policy, clock=lambda: 1000)
    b.reserve(payload(), 'a')
    assert b.snapshot()['charged_tokens'] == 30
    with pytest.raises(BudgetRefused, match='token_budget'):
        b.reserve(payload(), 'blocked')
    b.settle('a', usage(), 'http_200')
    b.reserve(payload(), 'b')
    state = b.snapshot()
    assert state['charged_tokens'] == 38 and state['requests_used'] == 2
    assert state['reservations']['b']['state'] == 'pending'
    assert (tmp_path / 'budget.jsonl').stat().st_mode & 0o777 == 0o600
    assert 'private content' not in (tmp_path / 'budget.jsonl').read_text()


@pytest.mark.parametrize('bad_usage', [None, {}, {'total_tokens': 0}, usage(-1, 0),
                                     {'prompt_tokens': True, 'completion_tokens': 0, 'total_tokens': 1}])
def test_unknown_or_invalid_usage_keeps_full_reservation(policy, tmp_path, bad_usage):
    policy['max_total_tokens'] = 30
    b = RequestBudget.create(tmp_path / 'budget.jsonl', policy, clock=lambda: 1000)
    b.reserve(payload(), 'a')
    b.settle('a', bad_usage, 'failed')
    assert b.snapshot()['charged_tokens'] == 30
    assert b.snapshot()['reservations']['a']['state'] == 'unknown'
    with pytest.raises(BudgetRefused):
        b.reserve(payload(), 'b')


def test_restart_does_not_reset_pending_or_used_budget(policy, tmp_path):
    policy['max_requests'] = 1
    path = tmp_path / 'budget.jsonl'
    b = RequestBudget.create(path, policy, clock=lambda: 1000)
    b.reserve(payload(), 'crashed-before-response')
    reopened = RequestBudget(path, object_digest(policy), clock=lambda: 1000)
    assert reopened.snapshot()['charged_tokens'] == 30
    with pytest.raises(BudgetRefused, match='request_budget'):
        reopened.reserve(payload(), 'new')
    with pytest.raises(FileExistsError):
        RequestBudget.create(path, policy)
    with pytest.raises(ValueError, match='策略'):
        RequestBudget(path, 'f' * 64)


def test_bound_violation_records_actual_usage_and_stops_later_dispatch(policy, tmp_path):
    b = RequestBudget.create(tmp_path / 'budget.jsonl', policy, clock=lambda: 1000)
    b.reserve(payload(), 'a')
    b.settle('a', usage(21, 3), 'http_200')
    assert b.snapshot()['charged_tokens'] == 24 and b.snapshot()['halted']
    with pytest.raises(BudgetRefused, match='previous_bound_violation'):
        b.reserve(payload(), 'b')
    with pytest.raises(ValueError, match='已经结算'):
        b.settle('a', usage(), 'http_200')


@pytest.mark.parametrize('fault,reason', [('model', 'model_not_allowed'), ('missing_limit', 'invalid_output_limit'),
    ('large_limit', 'invalid_output_limit'), ('conflicting_limits', 'invalid_output_limit'),
    ('bool_limit', 'invalid_output_limit'), ('n', 'multiple_completions'),
    ('best_of', 'multiple_completions'), ('expired', 'budget_expired')])
def test_invalid_or_expired_request_is_not_reserved(policy, tmp_path, fault, reason):
    b = RequestBudget.create(tmp_path / 'budget.jsonl', policy, clock=lambda: 2001 if fault == 'expired' else 1000)
    body = payload()
    if fault == 'model':
        body['model'] = 'unapproved'
    elif fault == 'missing_limit':
        body.pop('max_tokens')
    elif fault == 'large_limit':
        body['max_tokens'] = 11
    elif fault == 'conflicting_limits':
        body['max_completion_tokens'] = 9
    elif fault == 'bool_limit':
        body['max_tokens'] = True
    elif fault in ('n', 'best_of'):
        body[fault] = 2
    with pytest.raises(BudgetRefused, match=reason):
        b.reserve(body, 'refused')
    assert b.snapshot()['requests_used'] == 0


def test_concurrent_budget_instances_cannot_overreserve(policy, tmp_path):
    policy['max_requests'] = 2
    path = tmp_path / 'budget.jsonl'
    RequestBudget.create(path, policy, clock=lambda: 1000)
    def attempt(i):
        other = RequestBudget(path, object_digest(policy), clock=lambda: 1000)
        try:
            other.reserve(payload(), str(i))
            return True
        except BudgetRefused:
            return False
    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(attempt, range(8))) == 2
    b = RequestBudget(path, object_digest(policy))
    assert b.snapshot()['charged_tokens'] == 60


def _process_reserve(arguments):
    path, policy_sha, request_id = arguments
    other = RequestBudget(path, policy_sha, clock=lambda: 1000)
    try:
        other.reserve(payload(), request_id)
        return True
    except BudgetRefused:
        return False


def test_separate_processes_share_budget_without_overreservation(policy, tmp_path):
    policy['max_requests'] = 2
    path = tmp_path / 'budget.jsonl'
    budget = RequestBudget.create(path, policy, clock=lambda: 1000)
    with ProcessPoolExecutor(max_workers=4, mp_context=multiprocessing.get_context('spawn')) as pool:
        accepted = list(pool.map(_process_reserve, [(path, object_digest(policy), str(i)) for i in range(8)]))
    assert sum(accepted) == 2
    assert budget.snapshot()['requests_used'] == 2 and budget.snapshot()['charged_tokens'] == 60


@pytest.mark.parametrize('fault', ['truncated', 'changed', 'deleted'])
def test_corrupt_journal_fails_closed(policy, tmp_path, fault):
    path = tmp_path / 'budget.jsonl'
    b = RequestBudget.create(path, policy, clock=lambda: 1000)
    if fault == 'truncated':
        path.write_text(path.read_text().rstrip('\n'))
    elif fault == 'changed':
        path.write_text(path.read_text().replace('max_requests": 3', 'max_requests": 99'))
    else:
        path.unlink()
    with pytest.raises((ValueError, OSError)):
        b.reserve(payload(), 'a')


@pytest.fixture
def upstream():
    state = {'requests': [], 'status': 200, 'usage': usage(), 'raw': None,
             'content_type': 'application/json', 'extra_length': 0,
             'started': threading.Event(), 'release': None}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_POST(self):
            state['requests'].append(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
            response = {'choices': [{'message': {'content': 'ok'}, 'finish_reason': 'stop'}], 'usage': state['usage']}
            data = state['raw'] if state['raw'] is not None else json.dumps(response).encode()
            self.send_response(state['status'])
            self.send_header('Content-Type', state['content_type'])
            self.send_header('Content-Length', str(len(data) + state['extra_length']))
            self.end_headers()
            self.wfile.write(data[:8])
            self.wfile.flush()
            state['started'].set()
            if state['release'] is not None:
                state['release'].wait(timeout=5)
            self.wfile.write(data[8:])
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f'http://127.0.0.1:{server.server_port}', state
    server.shutdown()
    server.server_close()
    thread.join()


def post(url):
    request = urllib.request.Request(url + '/chat/completions', data=json.dumps(payload()).encode(),
                                     headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(request, timeout=3) as response:
        return response.read()


def test_study_socket_queues_overlapping_reservations(policy, tmp_path, upstream):
    url, state = upstream
    policy['max_total_tokens'] = 38  # One reservation (30) fits beside one settled call (8).
    budget = RequestBudget.create(tmp_path / 'ledger', policy, clock=lambda: 1000)
    path = tmp_path / 'study.sock'
    state['release'] = threading.Event()

    def send_request():
        connection = http.client.HTTPConnection('localhost', timeout=5)
        connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.sock.settimeout(5)
        connection.sock.connect(str(path))
        connection.request('POST', '/chat/completions', json.dumps(payload()))
        return connection

    with RecordingProxy(url, 'local-only', tmp_path / 'logs', budget=budget, unix_socket=path):
        first = send_request()
        assert state['started'].wait(timeout=3)
        second = send_request()
        try:
            assert not select.select([second.sock], [], [], .25)[0]
        finally:
            state['release'].set()
        for connection in (first, second):
            with connection.getresponse() as response:
                assert response.status == 200 and json.loads(response.read())['usage'] == usage()
            connection.close()
        third = send_request()
        with third.getresponse() as response:
            assert response.status == 402
        third.close()
    assert len(state['requests']) == 2 and budget.snapshot()['charged_tokens'] == 16


def test_proxy_denies_before_upstream_and_client_does_not_retry(policy, tmp_path, upstream):
    url, state = upstream
    policy['max_requests'] = 1
    b = RequestBudget.create(tmp_path / 'budget.jsonl', policy, clock=lambda: 1000)
    with RecordingProxy(url, 'fake-secret', tmp_path / 'logs', budget=b) as proxy:
        assert json.loads(post(proxy.base_url))['usage'] == usage()
        response = complete(proxy.base_url, 'placeholder', payload(), attempts=3)
        assert 'HTTP 402' in response['error']
    assert len(state['requests']) == 1
    assert b.snapshot()['requests_used'] == 1 and b.snapshot()['charged_tokens'] == 8
    records = load_records(tmp_path / 'logs')
    assert len(records) == 2 and records[1]['response']['forwarded'] is False
    assert 'fake-secret' not in (tmp_path / 'logs/requests.jsonl').read_text()


@pytest.mark.parametrize('fault', ['http_failure', 'missing_usage', 'malformed'])
def test_proxy_keeps_unknown_cost_on_failed_response(policy, tmp_path, upstream, fault):
    url, state = upstream
    policy['max_total_tokens'] = 30
    if fault == 'http_failure':
        state['status'] = 500
    elif fault == 'missing_usage':
        state['usage'] = None
    else:
        state['raw'] = b'not json'
    b = RequestBudget.create(tmp_path / 'budget.jsonl', policy, clock=lambda: 1000)
    with RecordingProxy(url, 'fake-secret', tmp_path / 'logs', budget=b) as proxy:
        try:
            post(proxy.base_url)
        except urllib.error.HTTPError:
            pass
        with pytest.raises(urllib.error.HTTPError) as exc:
            post(proxy.base_url)
        assert exc.value.code == 402
    assert len(state['requests']) == 1
    assert b.snapshot()['charged_tokens'] == 30
    assert next(iter(b.snapshot()['reservations'].values()))['state'] == 'unknown'
    assert len(load_records(tmp_path / 'logs')) == 2


def test_proxy_recording_failure_prevents_dispatch(policy, tmp_path, upstream, monkeypatch):
    from oskernel_agent.engines import request_recorder
    url, state = upstream
    b = RequestBudget.create(tmp_path / 'budget.jsonl', policy, clock=lambda: 1000)
    def fail(*args):
        raise OSError('disk full')
    monkeypatch.setattr(request_recorder, '_append', fail)
    with RecordingProxy(url, 'fake-secret', tmp_path / 'logs', budget=b) as proxy:
        with pytest.raises(urllib.error.HTTPError) as exc:
            post(proxy.base_url)
        assert exc.value.code == 402
    assert not state['requests'] and b.snapshot()['requests_used'] == 0


def stream_body(*, terminal=True, with_usage=True):
    chunk = {'choices': [{'delta': {'content': 'ok'}, 'finish_reason': 'stop'}]}
    if with_usage:
        chunk['usage'] = usage()
    return ('data: ' + json.dumps(chunk) + '\n\n' + ('data: [DONE]\n\n' if terminal else '')).encode()


@pytest.mark.parametrize('fault', ['none', 'missing_terminal', 'missing_usage', 'short_body'])
def test_stream_usage_requires_complete_response(policy, tmp_path, upstream, fault):
    url, state = upstream
    state['content_type'] = 'text/event-stream'
    state['raw'] = stream_body(terminal=fault != 'missing_terminal', with_usage=fault != 'missing_usage')
    state['extra_length'] = 100 if fault == 'short_body' else 0
    b = RequestBudget.create(tmp_path / 'budget.jsonl', policy, clock=lambda: 1000)
    with RecordingProxy(url, 'fake-secret', tmp_path / 'logs', budget=b) as proxy:
        assert post(proxy.base_url) == state['raw']
    reservation = next(iter(b.snapshot()['reservations'].values()))
    assert reservation['state'] == ('known' if fault == 'none' else 'unknown')
    assert reservation['charged_tokens'] == (8 if fault == 'none' else 30)
    assert len(load_records(tmp_path / 'logs')) == 1


def test_client_disconnect_still_consumes_usage_and_exit_finishes_settlement(policy, tmp_path, upstream):
    from urllib.parse import urlparse
    url, state = upstream
    state.update(content_type='text/event-stream', raw=stream_body(), release=threading.Event())
    b = RequestBudget.create(tmp_path / 'budget.jsonl', policy, clock=lambda: 1000)
    with RecordingProxy(url, 'fake-secret', tmp_path / 'logs', budget=b) as proxy:
        parsed = urlparse(proxy.base_url)
        client = socket.create_connection((parsed.hostname, parsed.port), timeout=3)
        try:
            body = json.dumps(payload()).encode()
            client.sendall(b'POST /chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n'
                           + f'Content-Length: {len(body)}\r\n\r\n'.encode() + body)
            assert state['started'].wait(timeout=3)
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
        finally:
            client.close()
            state['release'].set()
    assert b.snapshot()['charged_tokens'] == 8
    record = load_records(tmp_path / 'logs')[0]
    assert record['response']['usage'] == usage() and record['response']['stream_complete']


def test_invalid_upstream_url_still_settles_and_records_failure(policy, tmp_path):
    b = RequestBudget.create(tmp_path / 'budget.jsonl', policy, clock=lambda: 1000)
    with RecordingProxy('invalid-url', 'fake-secret', tmp_path / 'logs', budget=b) as proxy:
        with pytest.raises(urllib.error.HTTPError) as exc:
            post(proxy.base_url)
        assert exc.value.code == 502
    assert next(iter(b.snapshot()['reservations'].values()))['state'] == 'unknown'
    assert load_records(tmp_path / 'logs')[0]['response']['status'] == 502


def test_proxy_retries_transient_connection_refused_before_settling_known(policy, tmp_path, upstream, monkeypatch):
    from oskernel_agent.engines import request_recorder

    url, state = upstream
    real_urlopen = urllib.request.urlopen
    calls = {'n': 0}

    def flaky_urlopen(req, *args, **kwargs):
        if isinstance(req, urllib.request.Request) and req.full_url.startswith(url):
            calls['n'] += 1
            if calls['n'] == 1:
                raise urllib.error.URLError(ConnectionRefusedError(111, 'Connection refused'))
        return real_urlopen(req, *args, **kwargs)

    monkeypatch.setattr(urllib.request, 'urlopen', flaky_urlopen)
    monkeypatch.setattr(request_recorder.time, 'sleep', lambda _s: None)
    b = RequestBudget.create(tmp_path / 'budget.jsonl', policy, clock=lambda: 1000)
    with RecordingProxy(url, 'fake-secret', tmp_path / 'logs', budget=b) as proxy:
        assert json.loads(post(proxy.base_url))['usage'] == usage()
    assert calls['n'] == 2
    assert len(state['requests']) == 1
    res = next(iter(b.snapshot()['reservations'].values()))
    assert res['state'] == 'known' and res['charged_tokens'] == 8
    rec = load_records(tmp_path / 'logs')[0]['response']
    assert rec['status'] == 200 and rec['connect_retries'] == 1
