"""Offline development task pack with bounded executable predicates; no model calls.

The pack does not register an independent benchmark or authorize any paid run.
Public tasks contain conditions and claims, never the derived labels/receipts.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import sys
from pathlib import Path, PurePosixPath

from oskernel_agent.analysis.execution_evidence import digest, object_digest, parse_json, repository_inventory

BASE = Path(__file__).resolve().parent
NATIVE = BASE.parent / 'freertos_posix_20261117'
_spec = importlib.util.spec_from_file_location('pilot_native_runner', NATIVE / 'run.py')
native = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = native
_spec.loader.exec_module(native)

# These statements are chosen before any pilot model response. They are derived
# from already observed development scenarios, NOT blind held-out labels.
TASKS = [
    ('queue_fifo_full', '连续两次接收得到最先入队的 11 和 22；满队列的第三次发送失败。',
     [(['values'], [11, 22]), (['send'], [1, 1, 0])]),
    ('queue_peek', 'peek 之后紧接的一次接收得到 22。', [(['receive_value'], 22)]),
    ('queue_empty', '新建空队列上的零等待接收返回成功。', [(['receive_success'], 1)]),
    ('binary_semaphore', '新建二值信号量上的第一次零等待获取成功。', [(['initial_take'], 1)]),
    ('heap_lifecycle', '释放两块内存后可用堆恢复，历史最小可用堆保持分配期间的值。',
     [(['free_restored'], 1), (['minimum_preserved'], 1)]),
    ('heap_oversize', '请求两倍总堆容量得到非空指针。', [(['returned_null'], 0)]),
    ('heap_free_null', '释放 NULL 不改变可用堆。', [(['free_unchanged'], 1)]),
    ('scheduler_handoff', '回复值为 42，四个程序事件按 1、2、3、4 的顺序发生。',
     [(['reply'], 42), (['events'], [1, 2, 3, 4])]),
]


def save(path: Path, value: object, *, private: bool = False) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600 if private else 0o644)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, allow_nan=False)


def predicate_value(observation: dict, checks: list[dict]) -> bool:
    if not checks:
        raise ValueError('Empty predicate is not an accepted task')
    outcomes = []
    for check in checks:
        value = observation
        for key in check['path']:
            if not isinstance(value, dict) or key not in value:
                raise ValueError('Predicate path is absent from execution observation')
            value = value[key]
        # JSON booleans are not interchangeable with integer return codes.
        outcomes.append(object_digest(value) == object_digest(check['equals']))
    return all(outcomes)


def read_suite(directory: Path, *, phase_protocol: bool) -> dict:
    hashes = parse_json((directory / 'artifact-hashes.json').read_bytes())
    inventory = repository_inventory(directory)
    if set(inventory) != set(hashes) | {'artifact-hashes.json', 'result.json'}:
        raise ValueError('Native suite artifact inventory changed')
    for path, sha in hashes.items():
        pure = PurePosixPath(path)
        if pure.is_absolute() or '..' in pure.parts or inventory.get(path) != sha:
            raise ValueError('Native suite artifact hash mismatch')
    protocol = parse_json((directory / 'protocol.json').read_bytes())
    result = parse_json((directory / 'result.json').read_bytes())
    if [c['id'] for c in result['cases']] != [c['id'] for c in protocol['cases']]:
        raise ValueError('Native suite omitted or reordered predefined cases')
    for case, original in zip(result['cases'], protocol['cases']):
        if object_digest({k: case[k] for k in original}) != object_digest(original):
            raise ValueError('Native case conditions/expectations changed')
        receipt = parse_json((directory / case['receipt']).read_bytes())
        if digest((directory / case['receipt']).read_bytes()) != case['receipt_sha256']:
            raise ValueError('Native receipt digest changed')
        if receipt['stdout'] != (directory / (case['id'] + '.stdout')).read_text() or receipt['stderr'] != (directory / (case['id'] + '.stderr')).read_text():
            raise ValueError('Native receipt differs from raw streams')
        if phase_protocol:
            classified = native.classify_receipt(receipt, case['expected'])
            if object_digest({k: case[k] for k in classified}) != object_digest(classified):
                raise ValueError('Native phase classification changed')
        else:
            if receipt['timed_out']:
                status = 'timed_out'
            elif receipt['returncode'] != 0:
                status = 'execution_error'
            else:
                actual = parse_json(receipt['stdout'])
                status = 'matched' if object_digest(actual) == object_digest(case['expected']) else 'mismatched'
                if object_digest(actual) != object_digest(case['actual']):
                    raise ValueError('Native original observation changed')
            if status != case['status']:
                raise ValueError('Native first-run status changed')
    return {'protocol': protocol, 'result': result, 'files': inventory,
            'result_sha256': digest((directory / 'result.json').read_bytes())}


def prepare(evidence_root: Path, output: Path) -> dict:
    evidence_root, output = evidence_root.resolve(), output.resolve()
    if output.exists() or output == evidence_root or evidence_root in output.parents or output in evidence_root.parents:
        raise ValueError('Output must be new and disjoint from evidence root')
    acquisition = parse_json((evidence_root / 'acquisition.json').read_bytes())
    repo = evidence_root / 'FreeRTOS-Kernel'
    if repository_inventory(repo) != acquisition['source_files']:
        raise ValueError('Upstream source differs from acquisition')
    suites = {name: read_suite(evidence_root / name, phase_protocol=phase) for name, phase in
              [('posix-run-01', False), ('posix-run-02-phases', True)]}
    current = suites['posix-run-02-phases']
    if ([c['id'] for c in current['protocol']['cases']] != [t[0] for t in TASKS]
            or current['protocol']['commit'] != acquisition['commit']):
        raise ValueError('Task universe differs from fixed native cases')
    for name in suites:
        if repository_inventory(evidence_root / name / 'sandbox/upstream') != acquisition['source_files']:
            raise ValueError('Executed source snapshot differs from acquired version')
        if (suites[name]['protocol']['cases'] != current['protocol']['cases']
                or suites[name]['protocol']['commit'] != acquisition['commit']
                or (evidence_root / name / 'FreeRTOSConfig.h').read_bytes()
                   != (evidence_root / 'posix-run-02-phases/FreeRTOSConfig.h').read_bytes()):
            raise ValueError('Historical conditions or configuration differ; no implicit pooling')
    output.mkdir(parents=True, mode=0o700)
    state = {'status': 'preparing', 'failure': None, 'model_requests': 0, 'tasks': 0}
    try:
        public, private = output / 'public', output / 'private'
        public.mkdir();private.mkdir(mode=0o700)
        shutil.copyfile(Path(__file__), output / 'preparer.py')
        shutil.copyfile(NATIVE / 'run.py', output / 'native-classifier.py')
        for name in ('harness.c', 'FreeRTOSConfig.h'):
            # Exact executed evaluator inputs, never a silently updated fixture.
            shutil.copyfile(evidence_root / 'posix-run-02-phases' / name, public / name)
        tasks, oracles = [], []
        for i, (case_id, statement, checks) in enumerate(TASKS):
            case = current['result']['cases'][i]
            predicates = [{'path': path, 'equals': value} for path, value in checks]
            task = {'id': 'freertos-posix-' + case_id, 'scenario_id': case_id,
                'family_id': 'freertos-kernel', 'split': 'development',
                'commit': acquisition['commit'], 'repository_inventory_sha256': acquisition['source_inventory_sha256'],
                'statement': statement, 'predicate': {'operator': 'all_equal', 'checks': predicates},
                'conditions': case['conditions'], 'configuration': 'FreeRTOSConfig.h',
                'harness': 'harness.c', 'invocation_case_argument': case_id,
                'scope': 'Only listed API return values and state observations in this fixed native configuration; not all schedules, scheduler shutdown reliability or hardware correctness.',
                'answer_schema': {'judgment': 'true | false | unknown', 'evidence': 'source references',
                                  'limitations': 'missing or unverified conditions'},
                'scoring_rule': 'Formal predicate defines this finite judgment; no competition score or whole-function correctness inferred.'}
            tasks.append(task)
            trials = []
            labels = []
            for name, suite in suites.items():
                prior = suite['result']['cases'][i]
                observation = prior['actual'] if prior['status'] == 'matched' else None
                label = predicate_value(observation, predicates) if observation is not None else None
                if label is not None:
                    labels.append(label)
                trials.append({'suite': name, 'status': prior['status'], 'observation': observation,
                               'predicate_value': label, 'receipt': prior['receipt'],
                               'receipt_sha256': prior['receipt_sha256'],
                               'harness_sha256': digest((evidence_root / name / 'harness.c').read_bytes()),
                               'configuration_sha256': digest((evidence_root / name / 'FreeRTOSConfig.h').read_bytes()),
                               'independent_sample': False})
            label = labels[0] if labels and len(set(labels)) == 1 else None
            oracles.append({'task_id': task['id'], 'task_sha256': object_digest(task),
                'status': 'bounded_execution_observation' if label is not None else 'unresolved',
                'label': label, 'completed_observations': len(labels), 'trials': trials,
                'human_reviews': [], 'independent_holdout': False,
                'limitations': ['same_development_fixture', 'finite_conditions_only',
                                'historical_timeout_preserved', 'no_coverage_gold', 'no_scoring_rubric']})
        save(public / 'tasks.json', {'version': 1, 'tasks': tasks})
        save(private / 'derived-oracle.json', {'version': 1, 'oracles': oracles}, private=True)
        review = {'version': 1, 'reviewer_id': None, 'reviewed_before_seeing_derived_labels': None,
                  'tasks': [{'task_id': t['id'], 'judgment': None, 'conditions_sufficient': None,
                             'source_references': [], 'execution_notes': '', 'limitations': ''} for t in tasks]}
        save(output / 'independent-review-template.json', review)
        manifest = {'version': 1, 'data_role': 'development_execution_diagnostic',
            'source': {'repository_url': acquisition['repository_url'], 'commit': acquisition['commit'],
                       'source_files': acquisition['source_files'], 'repository_path': str(repo)},
            'public_files': repository_inventory(public),
            'private_oracle_sha256': digest((private / 'derived-oracle.json').read_bytes()),
            'evidence_suites': {name: {'path': str(evidence_root / name), 'result_sha256': s['result_sha256'],
                                      'files': s['files']} for name, s in suites.items()},
            'model_requests': 0, 'paid_run_ready': False,
            'unresolved_before_paid_run': ['method_recipes_not_frozen', 'bounded_experiment_runner_not_implemented',
                                          'new_model_budget_not_authorized'],
            'human_scope_review': 'not_performed', 'competition_score': 'not_computed',
            'label_balance_chosen_after_development_observation': True,
            'not_claimed': ['independent_gold_benchmark','method_effect','defect_prevalence','whole_repository_correctness']}
        save(output / 'manifest.json', manifest)
        state.update(status='prepared_for_review', tasks=len(tasks),
                     true_labels=sum(o['label'] is True for o in oracles),
                     false_labels=sum(o['label'] is False for o in oracles),
                     unresolved_labels=sum(o['label'] is None for o in oracles),
                     historical_noncompleted_trials=sum(t['status'] != 'matched' for o in oracles for t in o['trials']))
        save(output / 'artifact-hashes.json', repository_inventory(output))
    except BaseException as exc:
        state.update(status='failed', failure=f'{type(exc).__name__}: {exc}')
        raise
    finally:
        state['integrity_errors'] = []
        checks = {'source_unchanged': lambda: repository_inventory(repo) == acquisition['source_files'],
                  **{name + '_unchanged': (lambda name=name: repository_inventory(evidence_root / name) == suites[name]['files']) for name in suites}}
        for name, check in checks.items():
            try:
                state[name] = check()
            except (OSError, ValueError) as exc:
                state[name] = False
                state['integrity_errors'].append(f'{name}: {type(exc).__name__}: {exc}')
        if not all(state[name] for name in checks):
            state['status'] = 'integrity_failed'
        save(output / 'result.json', state)
    return state


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence-root', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    result = prepare(args.evidence_root, args.output)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    sys.exit(0 if result['status'] == 'prepared_for_review' else 1)
