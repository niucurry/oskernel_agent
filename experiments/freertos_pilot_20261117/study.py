"""Freeze, rehearse and run one explicitly approved three-arm FreeRTOS development pilot."""
from __future__ import annotations

import argparse
import ctypes
import json
import multiprocessing
import os
import signal
import tempfile
import time
import tomllib
from pathlib import Path

from local_run import BASE, CONTRACT_LIST_SHA, METHODS, Script, accounting, context, launch, start
from report_contract import PACK_LIST_SHA, write_json
from wire_audit import public_inputs
from verify import delivery
from oskernel_agent.analysis.execution_evidence import digest, object_digest, parse_json, repository_inventory
from oskernel_agent.analysis.study_results import analyze_study, task_digest, validate_protocol
from oskernel_agent.engines.request_budget import RequestBudget
from oskernel_agent.engines.request_recorder import RecordingProxy, compress_logs, load_records

TASK = 'freertos-eight-shared-report'
LIMITS = {'max_requests': 44, 'max_total_tokens': 2_200_000, 'max_prompt_tokens': 65536,
          'max_completion_tokens': 16384, 'reservation_prompt_tokens': 131_072,
          'wall_seconds': 1200, 'session_seconds': 300}
PRICE_PAGE = 'https://api-docs.deepseek.com/quick_start/pricing/'
RECEIPT_ERRORS = (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError, EOFError)
NATIVE = Path.home() / '.local/lib/node_modules/opencode-ai/bin/.opencode'


def read(p: Path):
    return parse_json(p.read_bytes())


def implementation() -> dict:
    project = BASE.parents[1]
    files = {}
    for folder in (project / 'src', BASE, BASE.parent / 'freertos_posix_20261117', BASE.parent / 'execution_validation_20261114'):
        files.update({str(folder.relative_to(project) / p): sha for p, sha in repository_inventory(folder).items()
                      if not p.endswith('.pyc')})
    return files


def freeze(evidence: Path, contract: Path, pack: Path, output: Path,
           tokenizer: Path | None = None, reports_only: bool = False) -> dict:
    evidence, contract, pack, output = [p.resolve() for p in (evidence, contract, pack, output)]
    if output.exists() or any(output == p or output in p.parents or p in output.parents for p in (evidence, contract, pack, BASE.parents[1])):
        raise ValueError('Study directory must be new and outside all frozen inputs')
    spec, plan, tasks = context(contract, evidence / 'FreeRTOS-Kernel')
    pack_list = pack / 'artifact-hashes.json'
    oracle_path = pack / 'private/derived-oracle.json'
    oracle_sha = digest(oracle_path.read_bytes())
    if digest(pack_list.read_bytes()) != PACK_LIST_SHA or oracle_sha != read(pack_list)['private/derived-oracle.json']:
        raise ValueError('Expected frozen finite execution oracle')
    oracles = read(oracle_path)['oracles']
    units = []
    for task, oracle in zip(tasks, oracles, strict=True):
        if oracle['task_id'] != task['id'] or oracle['task_sha256'] != object_digest(task):
            raise ValueError('Task and finite execution observation differ')
        known = oracle['status'] == 'bounded_execution_observation' and type(oracle['label']) is bool
        units.append({'id': task['id'], 'task_id': TASK, 'family_id': task['family_id'], 'split': 'development',
                      'repository_sha256': spec['source_inventory_sha256'], 'statement': task['statement'],
                      'scope': task['scope'], 'conditions': [task['conditions']],
                      'oracle': {'status': 'verified' if known else 'unresolved', 'kind': 'execution',
                                 'label': oracle['label'] if known else None, 'artifact_sha256': oracle_sha,
                                 'limitations': '有限开发观测，题目在观测后选定，两次运行共享配置与仓库，人工审查未完成。'}})
    if not reports_only and tokenizer is None:
        raise ValueError('The paired control requires --tokenizer')
    output.mkdir(parents=True, mode=0o700)
    if not reports_only:
        from paired_comments import freeze_pair
        pair = freeze_pair(evidence / 'FreeRTOS-Kernel', contract, plan, tasks, tokenizer)
        write_json(output / 'paired-inputs.json', pair)
    files = implementation()
    write_json(output / 'implementation-files.json', files)
    bundle_sha = object_digest(files)
    methods = [{'id': name, 'implementation_sha256': object_digest({'files': bundle_sha, 'recipe': recipe}),
                'recipe': recipe} for name, recipe in METHODS.items()]
    for phase in ('rehearsal','observed'):
        design = {'version': 2, 'study_id': 'freertos-eight-' + phase, 'evaluation_split': 'development',
                  'data_origin': 'synthetic_fixture' if phase == 'rehearsal' else 'observed',
                  'prediction_schema': 'boolean_or_abstain', 'methods': methods, 'repetitions': [0], 'units': units,
                  'budget_per_run': {'max_model_requests': LIMITS['max_requests'], 'max_total_tokens': LIMITS['max_total_tokens'],
                                     'max_wall_seconds': LIMITS['wall_seconds'], 'max_execution_seconds': 55},
                  'bootstrap': {'seed': 20261118, 'resamples': 1000},
                  'comparisons': [{'candidate': 'state-driven', 'reference': 'review', 'role': 'primary'},
                                  {'candidate': 'review', 'reference': 'author', 'role': 'exploratory'}]}
        validate_protocol(design)
        write_json(output / (phase + '-design.json'), design)
    proposal = {'version': 1, 'scope': 'one FreeRTOS development report per method, one repetition, eight shared items',
                'order': list(METHODS), 'evidence': str(evidence), 'contract': str(contract), 'task_pack': str(pack),
                'source_commit': spec['source_commit'], 'contract_artifacts_sha256': CONTRACT_LIST_SHA,
                'opencode_sha256': digest(NATIVE.read_bytes()),
                'implementation_sha256': bundle_sha, 'model': 'deepseek-flash', 'thinking': 'disabled',
                'upstream': 'https://api.deepseek.com/v1',
                'published_model_version_on_2026_11_18': 'DeepSeek-V4.1-Flash-1017', 'limits': LIMITS,
                'price_source': PRICE_PAGE, 'price_checked': '2026-11-23',
                'peak_USD_per_million': {'input_miss': .30, 'input_hit': .006, 'output': 1.20},
                'max_study_requests': 132, 'max_study_total_tokens': 6_600_000,
                'max_study_output_tokens': 2_162_688, 'peak_token_fee_bound_USD_rounded_up': 3.93,
                'paired_control': {'max_requests': 2, 'max_total_tokens': 320_000, 'max_output_tokens_per_request': 16384},
                'combined_peak_fee_USD_rounded_up': 4.06, 'combined_approval_ceiling_USD': 4.06,
                'price_conditions': 'advertised peak token prices, compliant provider usage, one completion per request',
                'budget_basis': '65k OpenCode context (observed max 68.7k); reserve 131,072 input tokens plus 16,384 output limit before each dispatch',
                'stopping': 'one run per arm, request/token/elapsed limits; preserve and count budget denials and incomplete trials',
                'limits_of_inference': ['one_development_family', 'candidate_and_reference_share_finite_harness', 'shared_scripted_rehearsal_is_not_effect',
                     'no_execution_labels_in_model_input', 'no_competition_score', 'one_paired_comment_diagnostic'],
                'frozen_files': {p.name: digest(p.read_bytes()) for p in output.iterdir()}}
    if reports_only:
        proposal.update(paired_control=None, combined_peak_fee_USD_rounded_up=3.93,
                        combined_approval_ceiling_USD=3.93)
        proposal['limits_of_inference'].remove('one_paired_comment_diagnostic')
    write_json(output / 'proposal.json', proposal)
    return {'proposal_sha256': digest((output / 'proposal.json').read_bytes()), 'directory': str(output)}


def arm_host(method, study, phase, directory, policy_sha, parent_pid):
    # Linux supervisor death must end the budget socket as well as the bwrap worker.
    if ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL, 0, 0, 0) or os.getppid() != parent_pid:
        raise RuntimeError('Study supervisor unavailable')
    os.setsid()
    proposal = read(study / 'proposal.json')
    design = read(study / (phase + '-design.json'))
    evidence, contract = Path(proposal['evidence']), Path(proposal['contract'])
    budget = RequestBudget(directory / 'budget.jsonl', policy_sha)
    model = 'scripted' if phase == 'rehearsal' else proposal['model']
    # Only model settings and limits cross the read-only public mount.
    run_spec = {'data_origin': design['data_origin'], 'model': model, 'limits': proposal['limits'],
                'thinking': proposal.get('thinking'),
                'implementation_sha256': proposal['implementation_sha256']}
    server = None
    if phase == 'rehearsal':
        _, plan, tasks = context(contract, evidence / 'FreeRTOS-Kernel')
        script = Script(tasks, plan)
        server = start(script)
        upstream, credential = f'http://127.0.0.1:{server.server_port}', 'fixture-placeholder'
    else:
        config = tomllib.loads((BASE.parents[1] / 'config.toml').read_text())['api']
        if config['base_url'].rstrip('/') != proposal['upstream'] or not config.get('key'):
            raise ValueError('Approved provider configuration unavailable')
        upstream, credential = proposal['upstream'], config['key']
    egress = directory / 'egress'
    try:
        # Short socket path avoids the Linux pathname limit. Only this socket is mounted in the worker.
        with tempfile.TemporaryDirectory(prefix='freertos-study-') as sockdir:
            path = Path(sockdir) / 'model.sock'
            with RecordingProxy(upstream, credential, egress, timeout=LIMITS['session_seconds'], budget=budget, unix_socket=path) as proxy:
                proxy.label = method
                launch(method, evidence, contract, directory / 'run', socket_path=path, run_spec=run_spec)
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
            write_json(directory / 'fixture-received.json', script.calls)
        compress_logs(egress)


def row_identity(method, phase, design):
    method_sha = next(m['implementation_sha256'] for m in design['methods'] if m['id'] == method)
    return {'protocol_sha256': object_digest(design), 'task_id': TASK, 'task_sha256': task_digest(TASK, design['units']),
            'method_id': method, 'implementation_sha256': method_sha, 'repetition': 0, 'receipt_id': phase + ':' + method}


def summarize(method, study, phase, directory, budget, elapsed, host_ok):
    design, proposal = read(study / (phase + '-design.json')), read(study / 'proposal.json')
    work = directory / 'run/worker'
    problems = []
    state = None
    try:
        state = budget.snapshot()
        cost = accounting(directory / 'egress', budget)
    except RECEIPT_ERRORS as exc:
        reserved = state['reservations'] if state else {}
        cost = {'ledger_complete': False, 'charged_tokens': state['charged_tokens'] if state else None,
                'denied_before_forwarding': None, 'requests': [
                    {'segment': 'reservation', 'sequence': i, 'usage': r.get('usage'), 'reservation': key,
                     'state': r['state'], 'charged_tokens': r['charged_tokens']}
                    for i, (key, r) in enumerate(reserved.items(), start=1)]}
        problems.append('usage: ' + type(exc).__name__ + ': ' + str(exc))
    write_json(directory / 'usage.json', cost)
    denied = state['denied_requests'] if state else None
    predictions = {}
    execution_seconds = 0.0
    try:
        outcome = read(directory / 'run/result.json')
        if (not host_ok or outcome['status'] != 'completed' or not state or state['halted'] or elapsed > LIMITS['wall_seconds']
                or not outcome['implementation_unchanged'] or not outcome['upstream_unchanged']):
            problems.append('host_or_run_incomplete')
        plan = read(work / 'session-plan.snapshot.json')
        inputs = tuple(read(f) for f in (work / 'reviews').rglob('input.json'))
        wire = public_inputs(load_records(directory / 'egress'), plan, (work / 'public-premises.txt').read_text(), inputs)
        write_json(directory / 'public-input-receipts.json', wire)
        if not any(r['role']=='author' for r in wire) or any(r['role'] in ('author','review') and
                (not r['premises_exact_lines'] or r['plan_json_exact'] is False or r['review_payload_exact'] is False) for r in wire):
            problems.append('incomplete_public_input')
        for file in (work / 'reviews').glob('*/*/actions.json'):
            execution_seconds += sum(a.get('outcome', {}).get('elapsed_seconds', 0)
                                     for a in read(file) if a['action'] == 'execute')
        projection, audit = delivery(work, Path(proposal['contract']), METHODS[method])
        write_json(directory / 'reconstruction.json', audit)
        if audit['review_claims'] and not any(r['role'] == 'review' for r in wire):
            problems.append('review_wire_missing')
        if phase == 'rehearsal':
            received = read(directory / 'fixture-received.json')
            if len(received) != len(cost['requests']) or any(r['usage'] is None or r.get('status') != 200 for r in cost['requests']):
                problems.append('scripted_request_mismatch')
            scripted = {r['unit_id'].removeprefix('freertos-posix-'):r for r in projection['predictions']}
            if ({k:r['raw_prediction'] for k,r in scripted.items() if r['raw_prediction'] != 'unknown'}
                      != {'heap_free_null':'false', 'heap_oversize':'true'}
                    or {k:r['source_prediction'] for k,r in scripted.items() if r['source_prediction'] != 'unknown'}
                      != {'heap_free_null':'false'}):
                problems.append('scripted_judgments_mismatch')
            if method == 'review' and (scripted['heap_free_null']['review_prediction'] != 'false' or audit['review_claims'] != 8):
                problems.append('scripted_review_mismatch')
            if method == 'state-driven' and (scripted['heap_free_null']['scheduled_prediction'] != 'unknown'
                    or not any(r['execution_status'] == 'counterexample_observed'
                               for r in projection['reviewed_assertions']['items'])):
                problems.append('scripted_counterexample_missing')
            if METHODS[method]['recall'] and ('probe' not in received or audit['recall_status'] != 'checked'):
                problems.append('scripted_probe_mismatch')
        items = {u['id']: u for u in design['units']}
        for row in projection['predictions']:
            value = {'true': True, 'false': False, 'unknown': None}[row[METHODS[method]['decision']]]
            predictions[row['unit_id']] = {'unit_sha256': object_digest(items[row['unit_id']]), 'status': 'completed', 'prediction': value}
        if set(predictions) != set(items) or len(projection['predictions']) != len(items):
            raise ValueError('Complete run omitted or duplicated a frozen unit')
    except RECEIPT_ERRORS as exc:
        problems.append('delivery: ' + type(exc).__name__ + ': ' + str(exc))
    status = 'budget_exhausted' if denied else 'failed' if problems else 'completed'
    return {**row_identity(method, phase, design), 'status': status, 'predictions': predictions if status == 'completed' else {},
            'requests': cost['requests'], 'wall_seconds': elapsed,
            'execution_seconds': execution_seconds, 'request_ledger_complete': cost['ledger_complete'], 'problems': problems,
            'denied_before_forwarding': denied, 'charged_including_reserved': cost['charged_tokens']}


def execute(study: Path, phase: str, approval: str | None) -> dict:
    if phase not in ('rehearsal', 'observed'):
        raise ValueError('Unknown pilot phase')
    study = study.resolve()
    payload = (study / 'proposal.json').read_bytes()
    proposal = parse_json(payload)
    fingerprint = digest(payload)
    if phase == 'observed':
        rehearsal = read(study / 'rehearsal/result.json')
        if (approval != fingerprint or rehearsal.get('status') != 'rehearsal_verified'
                or rehearsal.get('proposal_sha256') != fingerprint or not rehearsal.get('all_arms_completed')):
            raise ValueError('Requires an explicitly approved matching proposal and a completed rehearsal')
    files = implementation()
    required = {'implementation-files.json', 'observed-design.json', 'rehearsal-design.json'}
    if proposal['paired_control'] is not None:
        required.add('paired-inputs.json')
    if (proposal['limits'] != LIMITS or proposal['order'] != list(METHODS) or proposal['implementation_sha256'] != object_digest(files)
            or files != read(study / 'implementation-files.json') or digest(NATIVE.read_bytes()) != proposal['opencode_sha256']
            or set(proposal['frozen_files']) != required
            or any(digest((study / p).read_bytes()) != sha for p, sha in proposal['frozen_files'].items())):
        raise ValueError('Frozen inputs or implementation changed; no requests may start')
    run = study / phase
    run.mkdir(mode=0o700, exist_ok=False)
    write_json(run / 'started.json', {'phase': phase, 'proposal_sha256': fingerprint, 'started_unix': time.time()})
    design = read(study / (phase + '-design.json'))
    records, interrupted = [], False
    for method in proposal['order']:
        directory = run / method
        directory.mkdir(mode=0o700)
        if interrupted:
            row = dict(row_identity(method, phase, design), status='not_started', predictions={}, requests=[],
                       wall_seconds=0, execution_seconds=0, request_ledger_complete=True, problems=['study_interrupted'])
            write_json(directory / 'study-record.json', row)
            records.append(row)
            continue
        model = 'scripted' if phase == 'rehearsal' else proposal['model']
        policy = {'version': 1, 'budget_id': f'{fingerprint}:{phase}:{method}', 'max_requests': LIMITS['max_requests'],
                  'max_total_tokens': LIMITS['max_total_tokens'], 'expires_at': time.time()+LIMITS['wall_seconds'],
                  'models': {model: {'max_prompt_tokens': LIMITS['reservation_prompt_tokens'],
                             'max_completion_tokens': LIMITS['max_completion_tokens'], 'bound_basis': proposal['budget_basis']}}}
        budget = RequestBudget.create(directory / 'budget.jsonl', policy)
        started = time.monotonic()
        process = multiprocessing.get_context('spawn').Process(target=arm_host,
                     args=(method, study, phase, directory, budget.policy_sha256, os.getpid()))
        try:
            process.start()
            process.join(timeout=max(0, LIMITS['wall_seconds'] - (time.monotonic() - started)))
        except KeyboardInterrupt:
            interrupted = True
        finally:
            if process.pid and process.is_alive():
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    process.kill()
                process.join()
        elapsed = time.monotonic() - started
        row = summarize(method, study, phase, directory, budget, elapsed, process.exitcode == 0 and not interrupted)
        process.close()
        records.append(row)
        write_json(directory / 'study-record.json', row)
    write_json(run / 'records.json', records)
    write_json(run / 'analysis.json', analyze_study(design, records))
    complete = all(r['status']=='completed' for r in records)
    state = {'status': ('rehearsal_verified' if complete else 'rehearsal_failed') if phase == 'rehearsal' else 'closed',
             'arm_statuses': {r['method_id']: r['status'] for r in records}, 'proposal_sha256': fingerprint,
             'requests': sum(len(r['requests']) for r in records), 'phase': phase, 'all_arms_completed': bool(complete)}
    write_json(run / 'result.json', state)
    if phase == 'observed' and not interrupted and proposal['paired_control'] is not None:
        from paired_comments import run_pair
        config = tomllib.loads((BASE.parents[1] / 'config.toml').read_text())['api']
        if config['base_url'].rstrip('/') != proposal['upstream'] or not config.get('key'):
            raise ValueError('Approved provider configuration unavailable')
        run_pair(study, proposal, config['key'])
    return state


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    prep = commands.add_parser('freeze')
    for k in ('evidence','contract','pack','output'):
        prep.add_argument('--'+k, type=Path, required=True)
    control = prep.add_mutually_exclusive_group(required=True)
    control.add_argument('--tokenizer', type=Path)
    control.add_argument('--reports-only', action='store_true', help='Freeze only the three report arms')
    for action in ('rehearse','execute-approved'):
        sub = commands.add_parser(action)
        sub.add_argument('--study', type=Path, required=True)
        if action == 'execute-approved':
            sub.add_argument('--proposal-sha256', required=True)
    args = vars(parser.parse_args())
    action = args.pop('action')
    if action == 'freeze':
        state = freeze(**args)
    else:
        state = execute(args['study'], 'rehearsal' if action == 'rehearse' else 'observed', args.get('proposal_sha256'))
    print(json.dumps(state, ensure_ascii=False, indent=2))
    if state.get('status') == 'rehearsal_failed':
        raise SystemExit(1)
