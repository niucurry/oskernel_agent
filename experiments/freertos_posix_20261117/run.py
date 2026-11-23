"""Frozen upstream POSIX-port API experiment; no model requests or dependency install."""

from __future__ import annotations

import argparse
import importlib.util
import json
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

from oskernel_agent.analysis.execution_evidence import digest, object_digest, parse_json, repository_inventory

BASE = Path(__file__).resolve().parent
COMMON_PATH = BASE.parent / 'execution_validation_20261114/run.py'
spec = importlib.util.spec_from_file_location('freertos_execution_common', COMMON_PATH)
common = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = common
spec.loader.exec_module(common)
PORT = 'portable/ThirdParty/GCC/Posix'
SOURCES = ['tasks.c', 'queue.c', 'list.c', 'timers.c', 'event_groups.c', 'stream_buffer.c',
           'portable/MemMang/heap_4.c', PORT + '/port.c', PORT + '/utils/wait_for_event.c']


def classify_receipt(receipt: dict, expected: dict) -> dict:
    """Keep partial observations separate from successful process completion."""
    actual = None
    if receipt['timed_out']:
        status = 'timed_out'
    elif receipt['returncode'] != 0:
        status = 'execution_error'
    else:
        try:
            actual = parse_json(receipt['stdout'])
            status = 'matched' if object_digest(actual) == object_digest(expected) else 'mismatched'
        except (ValueError, TypeError):
            status = 'invalid_output'
    lines = receipt['stderr'].splitlines()
    observation = None
    observation_status = 'missing'
    # A malformed, duplicate, or out-of-order phase stream is not inferred valid.
    phase_stream_valid = (len(lines) == 3 and lines[0] == 'api_started'
                          and lines[1].startswith('api_observation:') and lines[2] == 'cleanup_started')
    if phase_stream_valid:
        try:
            observation = parse_json(lines[1].removeprefix('api_observation:'))
            observation_status = ('matched' if object_digest(observation) == object_digest(expected)
                                  else 'mismatched')
        except (ValueError, TypeError):
            observation_status = 'invalid'
    elif any(line.startswith('api_observation:') for line in lines):
        observation_status = 'invalid'
    # New protocol requires a coherent phase receipt as well as final output.
    if status == 'matched' and (observation_status != 'matched'
                                or object_digest(observation) != object_digest(actual)):
        status = 'invalid_phase_output'
    return {'actual': actual, 'status': status, 'api_started': bool(lines and lines[0] == 'api_started'),
            'api_observation': observation, 'api_observation_status': observation_status,
            'cleanup_started': phase_stream_valid, 'phase_stream_valid': phase_stream_valid,
            'returncode': receipt['returncode'], 'timed_out': receipt['timed_out']}


def preflight(repo: Path, acquisition: Path) -> dict:
    protocol_bytes, acquisition_bytes = (BASE / 'protocol.json').read_bytes(), acquisition.read_bytes()
    protocol, acquired = parse_json(protocol_bytes), parse_json(acquisition_bytes)
    if not isinstance(protocol, dict) or not isinstance(acquired, dict):
        raise ValueError('Protocol and acquisition must be objects')
    if repo == acquisition or repo in acquisition.parents:
        raise ValueError('Evaluator acquisition ledger must be outside repository')
    commit = subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'], text=True).strip()
    inventory = repository_inventory(repo)
    if (commit != protocol['commit'] or commit != acquired['commit']
            or inventory != acquired['source_files']
            or object_digest(inventory) != acquired['source_inventory_sha256']):
        raise ValueError('Upstream snapshot differs from fixed acquisition')
    if any(name not in inventory for name in SOURCES):
        raise ValueError('Required upstream source missing; no download fallback')
    ids = [c['id'] for c in protocol['cases']]
    if len(ids) != 8 or len(set(ids)) != len(ids):
        raise ValueError('Expected eight distinct fixed API cases')
    return dict(protocol=protocol, protocol_bytes=protocol_bytes, acquisition_bytes=acquisition_bytes,
                inventory=inventory, commit=commit)


def run(repo: Path, acquisition: Path, output: Path) -> dict:
    repo, acquisition, output = [p.resolve() for p in (repo, acquisition, output)]
    if output.exists() or output == repo or repo in output.parents:
        raise ValueError('Output must be a new evaluator directory outside upstream')
    prepared = preflight(repo, acquisition)
    if not all(Path(p).is_file() for p in (common.COMPILER, common.SANDBOX)):
        raise RuntimeError('Existing GCC 13 and bwrap required; no install or fallback')
    output.mkdir(parents=True, mode=0o700)
    state = {'status': 'preparing', 'failure': None, 'model_requests': 0, 'cases': []}
    inputs, frozen = {}, {}
    try:
        stage = output / 'sandbox'
        stage.mkdir()
        shutil.copytree(repo, stage / 'upstream', ignore=shutil.ignore_patterns('.git', '__pycache__'))
        for name in ('harness.c', 'FreeRTOSConfig.h'):
            shutil.copyfile(BASE / name, stage / name)
        inputs = repository_inventory(stage)
        evaluator_source = Path(sys.modules[repository_inventory.__module__].__file__)
        for source, name in [(Path(__file__), 'runner.py'), (COMMON_PATH, 'isolation-runner.py'),
                             (BASE / 'harness.c', 'harness.c'), (BASE / 'FreeRTOSConfig.h', 'FreeRTOSConfig.h'),
                             (BASE / 'protocol.json', 'protocol.json'), (acquisition, 'acquisition.json'),
                             (evaluator_source, 'execution-evidence.py')]:
            shutil.copyfile(source, output / name)
            frozen[name] = digest((output / name).read_bytes())
        if (output / 'protocol.json').read_bytes() != prepared['protocol_bytes'] or (output / 'acquisition.json').read_bytes() != prepared['acquisition_bytes']:
            raise ValueError('Inputs changed between preflight and freezing')
        compile_command = [common.COMPILER, '-std=gnu11', '-O0', '-g', '-Wall', '-Wextra', '-Werror', '-pthread',
                           '-I.', '-Iupstream/include', '-Iupstream/' + PORT, 'harness.c',
                           *['upstream/' + name for name in SOURCES], '-o', 'subject']
        execution_spec = {'version': 1, 'commit': prepared['commit'], 'protocol': prepared['protocol'],
            'source_inventory_sha256': object_digest(prepared['inventory']), 'stage_inputs': inputs,
            'evaluator_files': frozen.copy(), 'compile_command': compile_command,
            'tool_sha256': {p: digest(Path(p).read_bytes()) for p in (common.COMPILER, common.SANDBOX)},
            'python': sys.version, 'platform': platform.platform(), 'resource_limits': common.LIMITS,
            'build_timeout_seconds': 15, 'case_timeout_seconds': 5, 'model_requests': 0}
        common.save(output / 'spec.json', execution_spec)
        frozen['spec.json'] = digest((output / 'spec.json').read_bytes())
        common.save(output / 'started.json', {'time': time.time(), 'spec_sha256': frozen['spec.json']})
        state['status'] = 'running'
        for name, command in [('isolation', ['/usr/bin/test', '!', '-e', '/home/niu']),
                              ('compiler', [common.COMPILER, '--version']), ('build', compile_command)]:
            receipt = common.isolated(stage, command, output, name, timeout=15, writable=name == 'build')
            if receipt['returncode'] != 0 or receipt['timed_out']:
                state.update(status='preparation_failed', failure=name)
                break
        if state['status'] == 'running':
            binary_sha = digest((stage / 'subject').read_bytes())
            common.save(output / 'binary.json', {'sha256': binary_sha})
            for case in prepared['protocol']['cases']:
                receipt = common.isolated(stage, ['/work/subject', case['id']], output, case['id'], timeout=5)
                state['cases'].append(dict(case, **classify_receipt(receipt, case['expected']),
                    receipt=case['id'] + '.json',
                    receipt_sha256=digest((output / (case['id'] + '.json')).read_bytes())))
            if digest((stage / 'subject').read_bytes()) != binary_sha:
                raise RuntimeError('Compiled binary changed during execution')
            state['status'] = ('executed' if all(c['status'] == 'matched' for c in state['cases'])
                               else 'executed_with_unresolved_cases')
        if any(digest((stage / name).read_bytes()) != sha for name, sha in inputs.items()):
            raise RuntimeError('Staged source or evaluator config changed during execution')
        if any(digest((output / name).read_bytes()) != sha for name, sha in frozen.items()):
            raise RuntimeError('Frozen evaluator inputs changed during execution')
        common.save(output / 'artifact-hashes.json', {
            p.relative_to(output).as_posix(): digest(p.read_bytes()) for p in output.rglob('*') if p.is_file()})
    except BaseException as exc:
        state.update(status='failed', failure=f'{type(exc).__name__}: {exc}')
        raise
    finally:
        state['integrity_errors'] = []
        for name, check in {
            'upstream_unchanged': lambda: repository_inventory(repo) == prepared['inventory'],
            'acquisition_unchanged': lambda: acquisition.read_bytes() == prepared['acquisition_bytes'],
            'protocol_unchanged': lambda: (BASE / 'protocol.json').read_bytes() == prepared['protocol_bytes']}.items():
            try:
                state[name] = check()
            except (OSError, ValueError) as exc:
                state[name] = False
                state['integrity_errors'].append(type(exc).__name__ + ': ' + str(exc))
        if not all(state[k] for k in ('upstream_unchanged', 'acquisition_unchanged', 'protocol_unchanged')):
            state['status'] = 'integrity_failed'
        state['unexecuted_cases'] = [c['id'] for c in prepared['protocol']['cases']
                                     if c['id'] not in {r['id'] for r in state['cases']}]
        common.save(output / 'result.json', state)
    return state


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repo', 'acquisition', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    state = run(args.repo, args.acquisition, args.output)
    print(json.dumps({'status': state['status'], 'failure': state['failure'], 'model_requests': 0,
                      'case_statuses': {c['id']: c['status'] for c in state['cases']},
                      'unexecuted_cases': state['unexecuted_cases']}, indent=2))
    if state['status'] != 'executed':
        raise SystemExit(1)


if __name__ == '__main__':
    main()
