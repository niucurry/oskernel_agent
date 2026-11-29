"""Network-isolated OpenCode integration for the frozen FreeRTOS development tasks."""
from __future__ import annotations

import argparse
import copy
import gzip
import json
import os
import shutil
import site
import subprocess
import sys
import time
from pathlib import Path

from report_contract import BASE, PUBLIC, bind, extract, write_json
from compiled_source import CompiledSource
from report_methods import METHODS, BINARY_SHA, bind_modules, execution_cases, render_report, scheduled_predictions
from oskernel_agent.engines.evidence_scheduler import validate_report
from scripted_model import Script, start
from oskernel_agent.analysis.evidence_plan import load_evidence_plan
from oskernel_agent.analysis.execution_evidence import digest, object_digest, parse_json, repository_inventory
from oskernel_agent.cli.recall_probe import TRIAL_AGENT, _opencode_config
from oskernel_agent.engines.claim_review import review_and_revise
from oskernel_agent.engines.llm_batch import BatchTask, run_batch_task
from oskernel_agent.engines.request_budget import RequestBudget
from oskernel_agent.engines.request_recorder import RecordingProxy, compress_logs, load_records
from wire_audit import public_inputs

WORK = Path('/tmp/freertos-pilot')
SRC = Path('/inputs/FreeRTOS-Kernel')
CONTRACT = Path('/inputs/contract')
MODEL = 'scripted'
LIMIT = {'max_requests': 36, 'max_total_tokens': 262144, 'wall_seconds': 480,
         'max_prompt_tokens': 65536, 'max_completion_tokens': 16384, 'session_seconds': 65}
CONTRACT_LIST_SHA = '137be2adda90892f5976f3f01fd62af4ee74c5581036c589666e478330be3388'


def context(contract: Path, repo: Path) -> tuple[dict, dict, list[dict]]:
    inventory = repository_inventory(contract)
    hashes = parse_json((contract / 'artifact-hashes.json').read_bytes())
    if (inventory['artifact-hashes.json'] != CONTRACT_LIST_SHA or
            inventory != dict(hashes, **{k: inventory[k] for k in ('result.json', 'artifact-hashes.json')})):
        raise ValueError('Unexpected report contract or artifact inventory')
    spec = parse_json((contract / 'contract.json').read_bytes())
    public = contract / 'public'
    if (repository_inventory(public) != spec['public_files'] or digest((BASE / 'report_contract.py').read_bytes()) != spec['report_contract_sha256']
            or object_digest(repository_inventory(repo)) != spec['source_inventory_sha256']):
        raise ValueError('Frozen public inputs, extractor or source differ')
    plan = load_evidence_plan(repo, public / 'evidence-plan.json')
    original = parse_json((contract / 'original-plan.snapshot.json').read_bytes())
    if (plan['plan_sha256'] != spec['plan_sha256'] or plan['items'] != original['items']
            or plan['plan_id'] != original['plan_id']):
        raise ValueError('Working copy resolution differs from the frozen original')
    return spec, plan, parse_json((public / 'tasks.json').read_bytes())['tasks']


def run_method(method: str, plan: dict, tasks: list[dict], model: str, proxy_url: str,
               limits: dict) -> None:
    recipe = METHODS[method]
    repo = Path(plan['repo_path'])
    author = 'os-kernel-subsys'
    cfg = _opencode_config(proxy_url, model, repo, limits['max_prompt_tokens'], limits['max_completion_tokens'], 'off')
    cfg['mcp']['os-kernel-tools']['command'].extend(['--max-steps', '80'])
    profile = cfg['agent'].pop(TRIAL_AGENT)
    for name in (author, 'os-kernel-claim-review', 'os-kernel-json-repair'):
        cfg['agent'][name] = copy.deepcopy(profile)
    config = WORK / 'source-config'
    config.mkdir()
    write_json(config / 'opencode.json', cfg)
    os.environ.update(AGENT_OPENCODE_SOURCE_CONFIG_DIR=str(config), AGENT_OPENCODE_SOURCE_DATA_DIR=str(WORK / 'empty-auth'),
        AGENT_OPENCODE_DATA_ROOT=str(WORK / 'sessions'), AGENT_READ_AUDIT_DIR=str(WORK / 'audit'),
        AGENT_CLAIM_REVIEW_DIR=str(WORK / 'reviews'), AGENT_RECALL_DIR=str(WORK / 'recall'),
        AGENT_RECALL_CHECK='1' if recipe['recall'] else '0', AGENT_MEASURE_CLAIM_REVIEW='1',
        AGENT_CLAIM_REVIEW_OUTPUT_TOKENS=str(limits['max_completion_tokens']))
    public = CONTRACT / 'public'
    premises = WORK / 'public-premises.txt'
    with premises.open('x', encoding='utf-8') as file:
        for name in PUBLIC:
            file.write('\n===== ' + name + ' =====\n' + (public / name).read_text())
    output = WORK / 'author' / 'candidate.json'
    output.parent.mkdir()
    task = BatchTask(batch_id='freertos-posix-report', agent_name=author, output_path=output,
        user_request=(f'本次评价仓库 {repo}。公开附件含 8 题及固定配置和测试程序。'
                      '分析题设中的行为，给每题写一个 evaluation_claims 条目。必要时声明证据不足。'
                      '每项 conditions 数组仅包含本题 conditions 原文这一条字符串（不附加额外元素）；'
                      'evidence 只能使用该项清单列出的 evidence_id，每条 quote 只取能证明该断言的关键 3–15 行完整源码（无需粘贴整函数）；'
                      '读完必要范围后直接调用 write_report 写入结果，避免在输出前冗长重复草稿。'
                      f'必须用 write_report 写入以下绝对路径。\nPILOT_OUTPUT={output}\n'),
        repo_path=repo, cache_dir=WORK, cache_key='', cache_enabled=False, input_files=(premises,),
        review_input_files=(premises,), retry_generation=False, read_repair_rounds=recipe['coverage_rereads'], shared_read_repair_budget=True,
        recall_scope=tuple(sorted({e['path'] for i in plan['items'] for e in i['evidence']})))
    if recipe['recall']:
        task.recall_source = CompiledSource(SRC, Path('/inputs/acquisition.json'), Path('/inputs/index'), WORK / 'compiler')
    bind(task, plan, tasks)
    bind_modules(task, tasks)
    if method == "state-driven":
        task.validation_budget = recipe["validation_credits"]
        task.execution_cases = execution_cases(task, tasks, WORK)
    write_json(WORK / 'session-plan.snapshot.json', plan)
    try:
        result = run_batch_task(task, schema_hint='{"evaluation_claims":[...]}', timeout=limits['session_seconds'])
        initial = extract(task, tasks, result)
        write_json(WORK / 'accepted-author.json', result)
        write_json(WORK / 'author-projection.json', initial)
        if recipe['review']:
            if method == "state-driven":
                result, review = validate_report(task, result, limit=len(tasks), timeout=limits['session_seconds'])
            else:
                result, review = review_and_revise(task, result, limit=len(tasks), timeout=limits['session_seconds'],
                                                   fixed_pair=True)
            projection = extract(task, tasks, result, review)
        else:
            projection = initial
        if method == "state-driven":
            scheduled_predictions(projection)
        render_report(result, projection, WORK)
        write_json(WORK / 'accepted-final.json', result)
        write_json(WORK / 'final-projection.json', projection)
    finally:
        write_json(WORK / 'audit-selection.json', {'accepted_audit': task.result_read_audit,
                   'coverage': task.read_evidence, 'recall': task.recall_evidence, 'reread_budget': task.recall_budget})


def accounting(directory: Path, budget: RequestBudget) -> dict:
    def rows(name):
        file = directory / (name + '.jsonl')
        archive = file.with_suffix('.jsonl.gz')
        if file.exists() and archive.exists():
            raise ValueError('Recorder has overlapping plain and compressed receipts')
        if not file.exists() and not archive.exists():
            return []
        with (file.open(encoding='utf-8') if file.exists() else gzip.open(archive, 'rt', encoding='utf-8')) as handle:
            return [parse_json(line) for line in handle]

    requests, responses = rows('requests'), rows('responses')
    state = budget.snapshot()
    reserved = state['reservations']
    ordered = sorted(requests, key=lambda r: r['seq'])
    if ([r['seq'] for r in ordered] != list(range(1, len(ordered) + 1))
            or sorted(r['seq'] for r in responses) != [r['seq'] for r in ordered]):
        raise ValueError('Recorder request/response sequence incomplete or duplicated')
    by_seq = {r['seq']: r for r in responses}
    forwarded, denied, seen = [], [], set()
    for req in ordered:
        seq = req['seq']
        res = by_seq[seq]
        if res.get('forwarded') is False and res.get('status') == 402:
            denied.append(seq)
            continue
        key = res.get('budget_request_id')
        reservation = reserved.get(key, {})
        if (key in seen or res.get('forwarded') is not True or reservation.get('request_sha256') != object_digest(req['body'])
                or reservation.get('state') not in ('known', 'unknown', 'bound_violation') or res.get('budget_settlement_error')):
            raise ValueError('Forwarding and request budget ledger do not agree')
        usage = res.get('usage') if reservation['state'] != 'unknown' else None
        if usage is not None and {k: usage[k] for k in reservation['usage']} != reservation['usage']:
            raise ValueError('Provider counters and settlement differ')
        details = (usage or {}).get('completion_tokens_details') or {}
        if isinstance(details, dict) and 'reasoning_tokens' in details and details['reasoning_tokens'] is not None:
            if 'reasoning_tokens' in usage and usage['reasoning_tokens'] != details['reasoning_tokens']:
                raise ValueError('Provider reasoning token counters disagree')
            usage = dict(usage, reasoning_tokens=details['reasoning_tokens'])
        if usage is not None:
            for component, parent in (('reasoning_tokens','completion_tokens'), ('prompt_cache_hit_tokens','prompt_tokens'),
                                ('prompt_cache_miss_tokens','prompt_tokens')):
                if component in usage and (type(usage[component]) is not int or not 0 <= usage[component] <= usage[parent]):
                    raise ValueError('Invalid provider token component: ' + component)
            if ('prompt_cache_hit_tokens' in usage and 'prompt_cache_miss_tokens' in usage
                    and usage['prompt_cache_hit_tokens'] + usage['prompt_cache_miss_tokens'] != usage['prompt_tokens']):
                raise ValueError('Provider cache counters disagree')
        seen.add(key)
        forwarded.append({'segment': 'egress', 'sequence': seq, 'status': res.get('status'),
                          'usage': usage, 'reservation': key, 'state': reservation['state'],
                          'requested_model': req['body']['model'], 'returned_models': res.get('returned_models', [])})
    if seen != set(reserved) or len(denied) != state['denied_requests']:
        raise ValueError('Missing reservations or denials')
    return {'requests': forwarded, 'denied_before_forwarding': denied, 'charged_tokens': state['charged_tokens'],
            'ledger_complete': True, 'halted': state['halted'], 'journal_sha256': state['journal_sha256']}


def worker(method: str) -> None:
    repo = WORK / 'source'
    shutil.copytree(SRC, repo, ignore=shutil.ignore_patterns('.git'))
    spec, plan, tasks = context(CONTRACT, repo)
    script = Script(tasks, plan)
    # This entry point only has a scripted loopback provider inside a private network namespace.
    server = start(script)
    budget = RequestBudget.create(WORK / 'budget.jsonl', {'version': 1, 'budget_id': 'free-local-' + method,
        'max_requests': LIMIT['max_requests'], 'max_total_tokens': LIMIT['max_total_tokens'],
        'expires_at': time.time() + LIMIT['wall_seconds'], 'models': {MODEL: {'max_prompt_tokens': LIMIT['max_prompt_tokens'],
        'max_completion_tokens': LIMIT['max_completion_tokens'], 'bound_basis': 'isolated fixture emits 100 input / 10 output tokens'}}})
    directory = WORK / 'egress'
    try:
        with RecordingProxy(f'http://127.0.0.1:{server.server_port}', 'fixture-placeholder', directory,
                            timeout=LIMIT['session_seconds'], budget=budget) as proxy:
            proxy.label = method
            run_method(method, plan, tasks, MODEL, proxy.base_url, LIMIT)
    finally:
        server.shutdown()
        server.server_close()
        write_json(WORK / 'script-received.json', script.calls)
        compress_logs(directory)
        cost = accounting(directory, budget)
        write_json(WORK / 'usage.json', cost)
        premises = WORK / 'public-premises.txt'
        review_payloads = tuple(parse_json(f.read_bytes()) for f in (WORK / 'reviews').rglob('input.json'))
        wire = public_inputs(load_records(directory), plan, premises.read_text(), review_payloads) if premises.exists() else []
        write_json(WORK / 'public-input-receipts.json', wire)
        for row in wire:
            if ((row['role'] == 'author' and not row['plan_json_exact']) or
                    (row['role'] == 'review' and not row['review_payload_exact']) or
                    (row['role'] in ('author', 'review') and not row['premises_exact_lines'])):
                raise ValueError('Public material differs from what OpenCode sent')
        if len(cost['requests']) != len(script.calls):
            raise ValueError('Local endpoint receipt count differs from gateway')
        if object_digest(repository_inventory(repo)) != spec['source_inventory_sha256']:
            raise ValueError('Original working source changed')
    projection = parse_json((WORK / 'final-projection.json').read_bytes())
    predictions = {r['unit_id'].removeprefix('freertos-posix-'): r for r in projection['predictions']}
    observations = [parse_json(p.read_bytes()) for p in (WORK / 'observer').glob('*/observation.json')]
    raw = {case: r['raw_prediction'] for case, r in predictions.items() if r['raw_prediction'] != 'unknown'}
    qualified = {case: r['source_prediction'] for case, r in predictions.items() if r['source_prediction'] != 'unknown'}
    checks = {'eight_items': len(predictions) == 8, 'expected_script_decisions': raw == {'heap_free_null': 'false', 'heap_oversize': 'true'},
              'only_grounded_script_decision': qualified == {'heap_free_null': 'false'},
              'all_sessions_observed': bool(observations) and all(o['status'] == 'matched' for o in observations),
              'complete_public_inputs': any(r['role'] == 'author' for r in wire),
              'no_external_requests': True}
    if method == 'review':
        reviews = [parse_json(f.read_bytes()) for f in (WORK / 'reviews').glob('*/*/review.json')]
        checks['two_independent_reviews'] = (len(reviews) == 1 and any(row.get('status') == 'supported'
              and row['id'] == predictions['heap_free_null']['claim_id'] for row in reviews[0]['claims'])
              and predictions['heap_free_null']['review_prediction'] == 'false' and any(r['role'] == 'review' for r in wire))
    if METHODS[method]['recall']:
        audit = parse_json((WORK / 'audit-selection.json').read_bytes())
        checks['post_report_probe'] = 'probe' in script.calls and audit['recall'].get('status') == 'checked'
        checks['counterexample_abstained'] = predictions['heap_free_null']['scheduled_prediction'] == 'unknown'
        checks['compiler_handoffs'] = bool(list((WORK / 'compiler').glob('*-handoff.json')))
    write_json(WORK / 'fixture-checks.json', checks)
    if not all(checks.values()):
        raise ValueError('Fixture checks failed: ' + ', '.join(k for k, ok in checks.items() if not ok))


def gateway_worker(method: str) -> None:
    from gateway import chat_endpoint
    spec = parse_json(Path('/inputs/run.json').read_bytes())
    repo = WORK / 'source'
    shutil.copytree(SRC, repo, ignore=shutil.ignore_patterns('.git'))
    frozen, plan, tasks = context(CONTRACT, repo)
    extra = {'thinking': {'type': spec['thinking']}} if spec.get('thinking') else None
    try:
        with chat_endpoint(Path('/service/model.sock'), spec['limits']['session_seconds'], extra_body=extra) as base_url:
            run_method(method, plan, tasks, spec['model'], base_url, spec['limits'])
    finally:
        write_json(WORK / 'source-integrity.json', {'source_unchanged': object_digest(repository_inventory(repo)) == frozen['source_inventory_sha256']})


def launch(method: str, evidence: Path, contract: Path, output: Path, *, socket_path: Path | None = None, run_spec: dict | None = None) -> dict:
    evidence, contract, output = [p.resolve() for p in (evidence, contract, output)]
    project = BASE.parents[1]
    if output.exists() or any(output == p or p in output.parents or output in p.parents for p in (evidence, contract, project)):
        raise ValueError('Output must be new and separate from the input trees')
    context(contract, evidence / 'FreeRTOS-Kernel')
    output.mkdir(parents=True, mode=0o700)
    work = output / 'worker'
    work.mkdir(mode=0o700)
    frozen = output / 'implementation'
    shutil.copytree(project / 'src', frozen / 'src', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    for name in ('freertos_posix_20261117', 'execution_validation_20261114', BASE.name):
        shutil.copytree(BASE.parent / name, frozen / 'experiments' / name, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    opencode = Path.home() / '.local/lib/node_modules/opencode-ai/bin/.opencode'
    venv = Path(sys.prefix)
    deps = Path.home() / '.cache/oskernel-description-test-deps'
    source = evidence / 'FreeRTOS-Kernel'
    inventory = repository_inventory(source)
    files = repository_inventory(frozen)
    command = ['/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
               '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--tmpfs', '/home/niu', '--clearenv']
    for path in ('/usr','/bin','/lib','/lib64','/etc/ld.so.cache','/etc/alternatives','/etc/passwd','/etc/group'):
        command.extend(['--ro-bind', path, path])
    user_packages = Path(site.getusersitepackages())
    observer = frozen / 'experiments' / BASE.name / 'observed_opencode.py'
    observer.chmod(0o700)
    for src, dest in ((frozen, project), (venv, venv), (deps, deps), (user_packages, user_packages),
                      (observer, '/opt/pilot/bin/opencode'), (opencode, '/opt/pilot/native'),
                      (source, SRC), (evidence / 'acquisition.json', '/inputs/acquisition.json'),
                      (evidence / 'compiled-index-01', '/inputs/index'), (contract, CONTRACT)):
        command.extend(['--ro-bind', str(src), str(dest)])
    if method == "state-driven":
        binary = evidence / "posix-run-02-phases/sandbox/subject"
        if digest(binary.read_bytes()) != BINARY_SHA:
            raise ValueError("Pinned evaluator build is missing or changed")
        command.extend(["--ro-bind", str(binary), "/inputs/subject"])
    command.extend(['--bind', str(work), str(WORK), '--chdir', str(project)])
    env = {'PATH': '/opt/pilot/bin:/usr/bin:/bin', 'HOME': str(Path.home()), 'LC_ALL': 'C.UTF-8',
           'PYTHONPATH': str(project / 'src') + ':' + str(deps), 'PYTHONDONTWRITEBYTECODE': '1',
           'OPENCODE_DISABLE_DEFAULT_PLUGINS': 'true', 'OPENCODE_DISABLE_PROJECT_CONFIG': 'true',
           'OPENCODE_DISABLE_AUTOUPDATE': 'true', 'OPENCODE_DISABLE_LSP_DOWNLOAD': 'true',
           'OPENCODE_DISABLE_MODELS_FETCH': 'true'}
    for key, value in env.items():
        command.extend(['--setenv', key, value])
    if (socket_path is None) != (run_spec is None):
        raise ValueError('Study socket requires its frozen run specification')
    spec = run_spec or {'data_origin': 'synthetic_fixture', 'model': MODEL, 'limits': LIMIT}
    if run_spec is not None:
        if object_digest(files) != spec['implementation_sha256'] or not socket_path.is_socket():
            raise ValueError('Frozen implementation or study socket unavailable')
        write_json(output / 'public-run.json', spec)
        command.extend(['--setenv', 'AGENT_EXPERIMENT_OUTPUT_PATH', '1',
                        '--setenv', 'PILOT_VENV', str(venv), '--setenv', 'PILOT_DEPS', str(deps),
                        '--setenv', 'PILOT_USER_SITE', str(user_packages)])
        command.extend(['--ro-bind', str(socket_path), '/service/model.sock', '--ro-bind', str(output / 'public-run.json'), '/inputs/run.json'])
    command.extend([sys.executable, str(BASE / 'local_run.py'), '--gateway-worker' if run_spec else '--worker', method])
    write_json(output / 'protocol.json', {'data_origin': spec['data_origin'], 'method': method, 'recipe': METHODS[method],
        'model': spec['model'], 'limits': spec['limits'], 'source_inventory_sha256': object_digest(inventory), 'implementation_files': files,
        'contract_artifacts_sha256': CONTRACT_LIST_SHA, 'command': command, 'opencode_sha256': digest(opencode.read_bytes()),
        'model_ledger': 'host_egress' if run_spec else 'scripted_loopback', 'max_validation_credits': METHODS[method].get('validation_credits', 0), 'expected_units': 8, 'repetitions': 1})
    started = time.monotonic()
    status = {'status': 'failed', 'timeout': False}
    if spec['data_origin'] == 'synthetic_fixture':
        status['external_model_requests'] = 0
    try:
        with (output / 'stdout.txt').open('xb') as stdout, (output / 'stderr.txt').open('xb') as stderr:
            proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, timeout=spec['limits']['wall_seconds'])
        status['returncode'] = proc.returncode
        if proc.returncode == 0:
            projection = parse_json((work / 'final-projection.json').read_bytes())
            status.update(status='completed', units=len(projection['predictions']))
            if not run_spec:
                status['local_requests'] = len(parse_json((work / 'usage.json').read_bytes())['requests'])
            elif parse_json((work / 'source-integrity.json').read_bytes())['source_unchanged'] is not True:
                status['status'] = 'integrity_failed'
    except subprocess.TimeoutExpired:
        status['timeout'] = True
    finally:
        status.update(wall_seconds=time.monotonic()-started, upstream_unchanged=inventory==repository_inventory(source),
                      implementation_unchanged=files==repository_inventory(frozen))
        if not status['upstream_unchanged'] or not status['implementation_unchanged']:
            status['status'] = 'integrity_failed'
        write_json(output / 'result.json', status)
    return status


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', choices=METHODS, help=argparse.SUPPRESS)
    parser.add_argument('--gateway-worker', choices=METHODS, help=argparse.SUPPRESS)
    parser.add_argument('--method', choices=METHODS)
    for key in ('evidence','contract','output'):
        parser.add_argument('--' + key, type=Path)
    args = parser.parse_args()
    if args.gateway_worker:
        gateway_worker(args.gateway_worker)
    elif args.worker:
        worker(args.worker)
    elif all((args.method, args.evidence, args.contract, args.output)):
        state = launch(args.method, args.evidence, args.contract, args.output)
        print(json.dumps(state))
        sys.exit(0 if state['status'] == 'completed' else 1)
    else:
        parser.error('--method, --evidence, --contract and --output are required')
