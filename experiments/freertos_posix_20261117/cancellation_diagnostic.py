"""Three fixed helper diagnostics, not a retry or replacement of kernel cases."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

import run as api_runner
from oskernel_agent.analysis.execution_evidence import digest

BASE = Path(__file__).resolve().parent
HELPER = api_runner.PORT + '/utils/wait_for_event'
CASES = [
    {'id': 'normal_signal', 'expected': {'waiter_returned': 1, 'mutex_available': 1}},
    {'id': 'cancel_inspect', 'expected': {'waiter_cancelled': 1, 'mutex_busy': 1}},
    {'id': 'cancel_then_signal', 'expected': 'timeout_after_cancelled_joined_mutex_busy'},
]


def run(repo: Path, acquisition: Path, output: Path) -> dict:
    repo, acquisition, output = [p.resolve() for p in (repo, acquisition, output)]
    if output.exists() or output == repo or repo in output.parents:
        raise ValueError('Diagnostic output must be new and outside upstream')
    prepared = api_runner.preflight(repo, acquisition)
    output.mkdir(parents=True, mode=0o700)
    state = {'status': 'preparing', 'model_requests': 0, 'cases': [], 'failure': None}
    common = api_runner.common
    try:
        stage = output / 'sandbox'
        (stage / 'upstream' / HELPER).parent.mkdir(parents=True)
        for ext in ('.c', '.h'):
            shutil.copyfile(repo / (HELPER + ext), stage / 'upstream' / (HELPER + ext))
        shutil.copyfile(BASE / 'cancellation_harness.c', stage / 'harness.c')
        for src, name in [(Path(__file__), 'runner.py'), (BASE / 'run.py', 'api-runner.py'),
                          (api_runner.COMMON_PATH, 'isolation-runner.py'),
                          (BASE / 'protocol.json', 'api-protocol.json'),
                          (BASE / 'cancellation_harness.c', 'harness.c'),
                          (acquisition, 'acquisition.json')]:
            shutil.copyfile(src, output / name)
        command = [common.COMPILER, '-std=gnu11', '-O0', '-g', '-Wall', '-Wextra', '-Werror',
                   '-pthread', 'harness.c', '-Wl,--wrap=pthread_cond_wait', '-o', 'subject']
        frozen = api_runner.repository_inventory(output)
        common.save(output / 'protocol.json', {
            'purpose': 'Helper cancellation ordering diagnostic; not first timeout root-cause proof',
            'commit': prepared['commit'], 'cases': CASES, 'compile_command': command,
            'diagnostic_changes': ['wrap cond_wait to announce entry',
                                   'join before signal to select cancellation-completed ordering'],
            'case_timeout_seconds': 5, 'resource_limits': common.LIMITS,
            'frozen_inputs': frozen, 'model_requests': 0})
        build = common.isolated(stage, command, output, 'build', timeout=15, writable=True)
        if build['returncode'] or build['timed_out']:
            state['status'] = 'build_failed'
            return state
        binary_sha = digest((stage / 'subject').read_bytes())
        common.save(output / 'binary.json', {'sha256': binary_sha})
        for case in CASES:
            receipt = common.isolated(stage, ['/work/subject', case['id']], output, case['id'])
            if case['id'] == 'cancel_then_signal':
                matched = receipt['timed_out'] and receipt['stdout'] == '' and receipt['stderr'] == 'cancelled_joined_mutex_busy; before_event_signal\n'
            else:
                try:
                    matched = (not receipt['timed_out'] and receipt['returncode'] == 0
                               and api_runner.parse_json(receipt['stdout']) == case['expected'])
                except (ValueError, TypeError):
                    matched = False
            state['cases'].append({'id': case['id'], 'diagnostic_expectation_matched': matched,
                                   'timed_out': receipt['timed_out'], 'returncode': receipt['returncode'],
                                   'receipt_sha256': digest((output / (case['id'] + '.json')).read_bytes())})
        state['status'] = 'diagnosed' if all(c['diagnostic_expectation_matched'] for c in state['cases']) else 'unresolved'
        state['frozen_inputs_unchanged'] = all(digest((output / path).read_bytes()) == sha for path, sha in frozen.items())
        state['binary_unchanged'] = digest((stage / 'subject').read_bytes()) == binary_sha
        if not state['frozen_inputs_unchanged'] or not state['binary_unchanged']:
            state['status'] = 'integrity_failed'
    except BaseException as exc:
        state.update(status='failed', failure=f'{type(exc).__name__}: {exc}')
        raise
    finally:
        checks = {'upstream_unchanged': lambda: api_runner.repository_inventory(repo) == prepared['inventory'],
                  'acquisition_unchanged': lambda: acquisition.read_bytes() == prepared['acquisition_bytes'],
                  'api_protocol_unchanged': lambda: (BASE / 'protocol.json').read_bytes() == prepared['protocol_bytes']}
        state['integrity_errors'] = []
        for name, check in checks.items():
            try:
                state[name] = check()
            except (OSError, ValueError) as exc:
                state[name] = False
                state['integrity_errors'].append(f'{name}: {type(exc).__name__}: {exc}')
        if not all(state[name] for name in checks):
            state['status'] = 'integrity_failed'
        state['unexecuted_cases'] = [c['id'] for c in CASES if c['id'] not in {r['id'] for r in state['cases']}]
        common.save(output / 'result.json', state)
    return state


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repo', 'acquisition', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    result = run(args.repo, args.acquisition, args.output)
    print(json.dumps(result, indent=2))
    sys.exit(0 if result['status'] == 'diagnosed' else 1)
