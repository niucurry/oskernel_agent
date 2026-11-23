"""Fixed development fixture, not a general executor or an independent test set.

Run as an evaluator command. No LLM calls, project tools, or global configuration
changes. Requires already installed Linux bwrap and GCC 13.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import platform
import resource
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

from oskernel_agent.analysis.execution_evidence import digest, object_digest, repository_inventory
from oskernel_agent.analysis.read_coverage import source_functions
from oskernel_agent.cli.execution_evidence import export_evidence
from oskernel_agent.reports.execution_evidence import render_execution_document

BASE = Path(__file__).resolve().parent
COMPILER = '/usr/bin/x86_64-linux-gnu-gcc-13'
SANDBOX = '/usr/bin/bwrap'
LIMITS = {'cpu_seconds': 10, 'address_space_bytes': 512 * 1024**2,
          'output_file_bytes': 1024**2, 'open_files': 64, 'core_bytes': 0}


def save(path: Path, value: object) -> None:
    with path.open('x', encoding='utf-8') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, allow_nan=False)


def limits() -> None:
    for key, value in ((resource.RLIMIT_CPU, LIMITS['cpu_seconds']),
                       (resource.RLIMIT_AS, LIMITS['address_space_bytes']),
                       (resource.RLIMIT_FSIZE, LIMITS['output_file_bytes']),
                       (resource.RLIMIT_NOFILE, LIMITS['open_files']), (resource.RLIMIT_CORE, 0)):
        resource.setrlimit(key, (value, value))


def isolated(stage: Path, command: list[str], output: Path, name: str,
             *, timeout: float = 5, writable: bool = False) -> dict:
    """Stdout/stderr go to size-limited files, not unbounded memory pipes."""
    argv = [SANDBOX, '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
            '--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib', '--ro-bind', '/lib64', '/lib64',
            '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
            '--bind' if writable else '--ro-bind', str(stage), '/work', '--chdir', '/work',
            '--clearenv', '--setenv', 'PATH', '/usr/bin', '--setenv', 'LC_ALL', 'C', *command]
    start = time.monotonic()
    timed_out = False
    with (output / (name + '.stdout')).open('xb') as stdout, (output / (name + '.stderr')).open('xb') as stderr:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                env={'PATH': '/usr/bin', 'LC_ALL': 'C'},
                                start_new_session=True, preexec_fn=limits)
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        finally:
            # Also reap background descendants when the direct child exits early.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
    receipt = {'argv': argv, 'returncode': proc.returncode, 'timed_out': timed_out,
               'stdout': (output / (name + '.stdout')).read_bytes().decode(errors='replace'),
               'stderr': (output / (name + '.stderr')).read_bytes().decode(errors='replace'),
               'elapsed_seconds': time.monotonic() - start, 'wall_time_limit_seconds': timeout,
               'resource_limits': LIMITS, 'work_readonly': not writable}
    save(output / (name + '.json'), receipt)
    return receipt


def preflight(repo: Path, report_path: Path, plan_path: Path) -> dict:
    """All bindings and extraction checks precede directory creation and execution."""
    protocol = json.loads((BASE / 'protocol.json').read_bytes())
    report_data, plan_data = report_path.read_bytes(), plan_path.read_bytes()
    report, plan = json.loads(report_data), json.loads(plan_data)
    if repo in report_path.resolve().parents or repo in plan_path.resolve().parents:
        raise ValueError('Evaluator inputs must be outside the subject repository')
    if plan['repo_path'] != str(repo):
        raise ValueError('Plan repository mismatch')
    matches = [i for i in plan['items'] if i['id'] == protocol['item_id']]
    if len(matches) != 1:
        raise ValueError('Expected one sleep-lock evaluation item')
    data = (repo / protocol['source_file']).read_bytes()
    targets = matches[0]['evidence']
    if (set(e.get('symbol') for e in targets) != set(protocol['symbols'])
            or any(e.get('sha256') != digest(data) or e['path'] != protocol['source_file'] for e in targets)):
        raise ValueError('Source differs from the fixed acceptance checklist')
    inventory = source_functions(repo, protocol['source_file'])
    if inventory['status'] != 'parsed':
        raise ValueError('Reliable function extraction unavailable')
    fragments, extraction = [], []
    for symbol in protocol['symbols']:
        functions = [f for f in inventory['functions'] if f['symbol'] == symbol]
        if len(functions) != 1:
            raise ValueError('Ambiguous target function')
        f = functions[0]
        fragment = b''.join(data.splitlines(keepends=True)[f['start_line'] - 1:f['end_line']])
        fragments.append(f'#line {f["start_line"]} "{protocol["source_file"]}"\n'.encode() + fragment + b'\n')
        extraction.append({k: f[k] for k in ('symbol', 'start_line', 'end_line')} | {'sha256': digest(fragment)})
    node = report['children'][0]
    claims = [c for c in node['claim_review']['claims'] if c['id'] == protocol['compared_claim_id']]
    if len(claims) != 1 or claims[0]['text'] != protocol['compared_claim_text']:
        raise ValueError('Compared claim differs from the fixed development case')
    items = [i for i in node['evaluation_assertions']['items'] if i['item_id'] == protocol['item_id']]
    if len(items) != 1 or node['evaluation_assertions']['snapshot_sha256'] != plan['snapshot_sha256']:
        raise ValueError('Evaluation assertion version mismatch')
    return {'protocol': protocol, 'plan': plan, 'report_data': report_data, 'plan_data': plan_data,
            'source_files': repository_inventory(repo), 'fragments': b'\n'.join(fragments),
            'extraction': extraction, 'targets': [
                dict(key='lock-owner-state', node_path=['children', 0], kind='evaluation_item',
                     id=items[0]['item_id'], sha256=object_digest(items[0])),
                dict(key='null-context-claim', node_path=['children', 0], kind='reviewed_claim',
                     id=claims[0]['id'], sha256=object_digest(claims[0]))]}


def run(repo: Path, report: Path, plan: Path, output: Path) -> dict:
    repo, report, plan, output = [p.resolve() for p in (repo, report, plan, output)]
    if output.exists() or output == repo or repo in output.parents:
        raise ValueError('Output must be a new directory outside the subject repository')
    prepared = preflight(repo, report, plan)
    return run_prepared(repo, report, plan, output, prepared, fixture_dir=BASE)


def run_prepared(repo: Path, report: Path, plan: Path, output: Path, prepared: dict,
                 *, fixture_dir: Path, fixture_runner: Path | None = None) -> dict:
    """Run a preflighted evaluator-owned fixture with the same isolation limits.

    This Python interface is for fixed evaluator scripts, never model or repo
    input. The caller must freeze and validate its entire claim/scenario list.
    """
    repo, report, plan, output = [p.resolve() for p in (repo, report, plan, output)]
    if output.exists() or output == repo or repo in output.parents:
        raise ValueError('Output must be a new directory outside the subject repository')
    if not all(Path(p).is_file() for p in (COMPILER, SANDBOX)):
        raise RuntimeError('Requires installed bwrap and GCC 13; no fallback or installation')
    output.mkdir(parents=True, mode=0o700)
    status = {'status': 'preparing', 'failure': None, 'model_requests': 0}
    frozen, inputs = {}, {}
    try:
        stage = output / 'sandbox'
        stage.mkdir()
        (stage / 'subject.inc').write_bytes(prepared['fragments'])
        for name in prepared['protocol']['headers']:
            shutil.copyfile(repo / 'include/kernel' / name, stage / name)
        shutil.copyfile(fixture_dir / 'harness.c', stage / 'harness.c')
        inputs = {p.name: digest(p.read_bytes()) for p in stage.iterdir()}
        # Copies and hashes below are frozen BEFORE any compiler or subject process.
        runner_sources = [(Path(__file__), 'runner.py'), (fixture_dir / 'protocol.json', 'protocol.json'),
                          (fixture_dir / 'harness.c', 'harness.c')]
        if fixture_runner is not None:
            runner_sources.append((fixture_runner, 'fixture-runner.py'))
        for src, name in runner_sources:
            shutil.copyfile(src, output / name)
            frozen[name] = digest((output / name).read_bytes())
        helper_files = {function.__module__: Path(sys.modules[function.__module__].__file__)
                        for function in (repository_inventory, source_functions,
                                         export_evidence, render_execution_document)}
        helper_hashes = {name: digest(path.read_bytes()) for name, path in helper_files.items()}
        (output / 'evaluator-code').mkdir()
        for name, path in helper_files.items():
            destination = 'evaluator-code/' + name + '.py'
            shutil.copyfile(path, output / destination)
            frozen[destination] = digest((output / destination).read_bytes())
        spec = {'version': 1, 'protocol': prepared['protocol'], 'runner_inputs': frozen,
                'source_files': prepared['source_files'], 'stage_inputs': inputs,
                'extracted_functions': prepared['extraction'], 'targets': prepared['targets'],
                'report_file_sha256': digest(prepared['report_data']),
                'plan_file_sha256': digest(prepared['plan_data']),
                'plan_snapshot_sha256': prepared['plan']['snapshot_sha256'],
                'tools': {p: digest(Path(p).read_bytes()) for p in (COMPILER, SANDBOX)},
                'environment': {'python': sys.version, 'platform': platform.platform(),
                                'packages': {name: importlib.metadata.version(name)
                                             for name in ('tree-sitter', 'tree-sitter-c')}},
                'helper_modules': helper_hashes,
                'resource_limits': LIMITS, 'build_timeout_seconds': 15, 'case_timeout_seconds': 5}
        save(output / 'spec.json', spec)
        frozen['spec.json'] = digest((output / 'spec.json').read_bytes())
        save(output / 'started.json', {'spec_sha256': frozen['spec.json'], 'started_at_unix': time.time()})
        status['status'] = 'running'
        prerequisites = []
        commands = [('isolation', ['/usr/bin/test', '!', '-e', '/home/niu']),
                    ('compiler', [COMPILER, '--version']),
                    ('build', [COMPILER, '-std=c11', '-O0', '-Wall', '-Wextra', '-Werror', 'harness.c', '-o', 'subject'])]
        for name, command in commands:
            r = isolated(stage, command, output, name, timeout=15, writable=name == 'build')
            prerequisites.append(name + '.json')
            if r['returncode'] or r['timed_out']:
                status['status'] = 'preparation_failed'
                break
        cases = []
        if status['status'] == 'running':
            binary_hash = digest((stage / 'subject').read_bytes())
            save(output / 'binary.json', {'sha256': binary_hash})
            for case in prepared['protocol']['cases']:
                r = isolated(stage, ['/work/subject', case['id']], output, case['id'])
                relations = case.get('relations')
                if relations is None:
                    relations = {'lock-owner-state': {'kind': 'observation',
                        'interpretation': case['symbol'] + ' 的指定桩环境观测；不补齐引文，不证明整个评价项。'}}
                    ce = prepared['protocol']['counterexample']
                    if case['id'] == ce['case']:
                        relations['null-context-claim'] = {'kind': 'counterexample', 'interpretation': ce['interpretation']}
                cases.append(dict(id=case['id'], conditions=case['conditions'], expected=case['expected'],
                                  receipt=case['id'] + '.json', argv=r['argv'], relations=relations))
            if digest((stage / 'subject').read_bytes()) != binary_hash:
                raise RuntimeError('Compiled binary changed during execution')
            status['status'] = 'executed'
        if any(digest((stage / name).read_bytes()) != sha for name, sha in inputs.items()):
            raise RuntimeError('Fixture or extracted source changed during execution')
        if any(digest((output / name).read_bytes()) != sha for name, sha in frozen.items()):
            raise RuntimeError('Frozen evaluator inputs changed during execution')
        if any(digest(path.read_bytes()) != helper_hashes[name] for name, path in helper_files.items()):
            raise RuntimeError('Evaluator modules changed during execution')
        artifacts = {p.relative_to(output).as_posix(): digest(p.read_bytes()) for p in output.rglob('*') if p.is_file()}
        protocol = prepared['protocol']
        manifest = dict(version=1, experiment_id=protocol['name'],
            report_file_sha256=spec['report_file_sha256'], plan_file_sha256=spec['plan_file_sha256'],
            plan_snapshot_sha256=spec['plan_snapshot_sha256'], source_files=prepared['source_files'],
            protocol={k: protocol[k] for k in ('scope', 'dataset_role', 'limitations')},
            artifacts=artifacts, prerequisites=prerequisites, targets=prepared['targets'], cases=cases)
        save(output / 'manifest.json', manifest)
        status['export'] = export_evidence(repo, report, plan, output / 'manifest.json', output / 'report')
        verified = json.loads((output / 'report/execution-evidence.json').read_bytes())
        status['unresolved_cases'] = [c['id'] for c in verified['cases'] if c['status'] != 'matched']
        if status['status'] == 'executed' and status['unresolved_cases']:
            status['status'] = 'executed_with_unresolved_cases'
        return status
    except BaseException as exc:
        status.update(status='failed', failure=f'{type(exc).__name__}: {exc}')
        raise
    finally:
        # Failure records survive; no retries, source rewrites or result promotion.
        checks = {'original_repository_unchanged': lambda: repository_inventory(repo) == prepared['source_files'],
                  'original_report_unchanged': lambda: report.read_bytes() == prepared['report_data'],
                  'plan_unchanged': lambda: plan.read_bytes() == prepared['plan_data']}
        status['integrity_check_errors'] = {}
        for name, check in checks.items():
            try:
                status[name] = check()
            except (OSError, ValueError) as exc:
                status[name] = False
                status['integrity_check_errors'][name] = f'{type(exc).__name__}: {exc}'
        if not all(status[name] for name in checks) and status['failure'] is None:
            status.update(status='integrity_failed', failure='Original evaluator inputs changed or became unavailable')
        save(output / 'result.json', status)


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
