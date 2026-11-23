"""Compiler equivalence on eligible files, with unsupported files in denominator.

Three fixed copies: unchanged, canary, and byte-length-matched ordinary comments.
No model call, token-length claim, runtime reliability comparison or gold labels.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

import run as api_runner
from oskernel_agent.analysis.execution_evidence import digest, object_digest, repository_inventory
from oskernel_agent.analysis.read_canary import MARKER, prepare_canary
from oskernel_agent.analysis.read_coverage import source_functions

BASE = Path(__file__).resolve().parent
ARMS = ('unchanged', 'canary', 'ordinary_comment')


def selection(repo: Path) -> tuple[list[dict], list[dict]]:
    eligibility, targets = [], []
    for path in api_runner.SOURCES:
        inv = source_functions(repo, path)
        eligibility.append({'path': path, 'status': inv['status'], 'eligible': inv['status'] == 'parsed',
                            'recognized_functions': len(inv['functions'])})
        if inv['status'] == 'parsed':
            targets.extend({'path': path, 'symbol': f['symbol'], 'line': f['start_line'],
                            'confirmed': True,
                            'reason': 'Evaluator-selected syntactically complete function in a compiled unit; compatibility test only, not relevance gold'}
                           for f in inv['functions'])
    if not targets:
        raise ValueError('No completely parsed compiled units; do not bypass parser gate')
    return eligibility, targets


def ordinary_comment(block: bytes) -> bytes:
    body = b'ordinary explanatory annotation'
    if len(block) < len(body) + 8:
        raise ValueError('Marker too short for fixed ordinary comment')
    return b' /* ' + body.ljust(len(block) - 8, b' ') + b' */ '


def verify_and_convert(original: bytes, marked: bytes, markers: list[dict]) -> bytes:
    restored, neutral = marked, marked
    for marker in markers:
        block = f" /* {MARKER}{marker['token']} */ ".encode()
        if restored.count(block) != 1:
            raise ValueError('Expected one exact generated marker, never generic stripping')
        restored = restored.replace(block, b'')
        neutral = neutral.replace(block, ordinary_comment(block))
    if restored != original or marked.count(b'\n') != original.count(b'\n'):
        raise ValueError('Canary changed original bytes or line numbers')
    if len(neutral) != len(marked) or MARKER.encode() in neutral:
        raise ValueError('Ordinary control length or marker removal failed')
    return neutral


def run(repo: Path, acquisition: Path, output: Path) -> dict:
    repo, acquisition, output = [p.resolve() for p in (repo, acquisition, output)]
    if output.exists() or output == repo or repo in output.parents:
        raise ValueError('Output must be new and outside upstream')
    prepared = api_runner.preflight(repo, acquisition)
    eligibility, targets = selection(repo)
    common = api_runner.common
    output.mkdir(parents=True, mode=0o700)
    state = {'status': 'preparing', 'failure': None, 'model_requests': 0, 'subject_executions': 0,
             'eligibility': eligibility, 'selected_functions': len(targets), 'arms': {}}
    immutable = {}
    try:
        frozen_dir = output / 'evaluator-code'
        frozen_dir.mkdir()
        code_paths = [Path(__file__), BASE / 'run.py', api_runner.COMMON_PATH,
                      BASE / 'harness.c', BASE / 'FreeRTOSConfig.h', BASE / 'protocol.json']
        code_paths.extend(Path(sys.modules[f.__module__].__file__) for f in
                          (prepare_canary, source_functions, repository_inventory))
        for i, src in enumerate(code_paths):
            dest = frozen_dir / f'{i:02d}-{src.name}'
            shutil.copyfile(src, dest)
            immutable[dest.relative_to(output).as_posix()] = digest(dest.read_bytes())
        shutil.copyfile(acquisition, output / 'acquisition.json')
        immutable['acquisition.json'] = digest((output / 'acquisition.json').read_bytes())
        compile_command = [common.COMPILER, '-std=gnu11', '-O0', '-g0', '-Wall', '-Wextra', '-Werror',
                           '-pthread', '-I.', '-Iupstream/include', '-Iupstream/' + api_runner.PORT,
                           'harness.c', *['upstream/' + p for p in api_runner.SOURCES], '-o', 'subject']
        common.save(output / 'protocol.json', {
            'version': 1, 'purpose': __doc__, 'commit': prepared['commit'],
            'source_inventory_sha256': object_digest(prepared['inventory']),
            'eligibility': eligibility, 'targets': targets, 'positions': ['start', 'mid', 'end'],
            'arms': ARMS, 'compile_command': compile_command,
            'preprocessing': '-E -P, exact bytes compared without normalization',
            'comparisons': ['exact preprocessed output for all nine units', 'exact complete executable bytes'],
            'fixed_configuration_only': True, 'model_token_lengths': 'not_measured',
            'no_retries': True, 'model_requests': 0, 'subject_executions': 0,
            'tool_hashes': {p: digest(Path(p).read_bytes()) for p in (common.COMPILER, common.SANDBOX)},
            'resource_limits': common.LIMITS, 'command_timeout_seconds': 15,
            'evaluator_files': immutable.copy()})
        immutable['protocol.json'] = digest((output / 'protocol.json').read_bytes())
        trial = prepare_canary(repo, targets, output / 'canary-trial', positions=('start', 'mid', 'end'))
        manifest_path = Path(trial['manifest'])
        manifest = api_runner.parse_json(manifest_path.read_bytes())
        immutable[manifest_path.relative_to(output).as_posix()] = digest(manifest_path.read_bytes())
        marked_repo = Path(trial['repo'])
        by_file: dict[str, list[dict]] = {}
        for target in manifest['targets']:
            by_file.setdefault(target['path'], []).extend(target['markers'])
        neutral_files = {p: verify_and_convert((repo / p).read_bytes(), (marked_repo / p).read_bytes(), markers)
                         for p, markers in by_file.items()}
        marked_inventory = repository_inventory(marked_repo)
        if set(marked_inventory) != set(prepared['inventory']) or any(
                marked_inventory[p] != sha for p, sha in prepared['inventory'].items() if p not in by_file):
            raise ValueError('Unexpected copy or file modification outside exact marker targets')
        state['markers'] = sum(len(v) for v in by_file.values())
        state['marked_files'] = sorted(by_file)
        state['private_manifest_mode'] = oct(manifest_path.stat().st_mode & 0o777)
        for arm in ARMS:
            arm_dir = output / arm
            stage = arm_dir / 'sandbox'
            stage.mkdir(parents=True)
            source = marked_repo if arm == 'canary' else repo
            shutil.copytree(source, stage / 'upstream', ignore=shutil.ignore_patterns('.git', '__pycache__'))
            if arm == 'ordinary_comment':
                for p, data in neutral_files.items():
                    (stage / 'upstream' / p).write_bytes(data)
            for name in ('harness.c', 'FreeRTOSConfig.h'):
                shutil.copyfile(BASE / name, stage / name)
            inputs = repository_inventory(stage)
            common.save(arm_dir / 'inputs.json', inputs)
            row = {'preprocessed': {}, 'build': None, 'binary_sha256': None}
            state['arms'][arm] = row
            # Every planned unit remains in the record, including failures.
            for i, path in enumerate(api_runner.SOURCES):
                command = compile_command[:compile_command.index('harness.c')] + ['-E', '-P', 'upstream/' + path]
                name = f'preprocess-{i:02d}'
                receipt = common.isolated(stage, command, arm_dir, name, timeout=15)
                row['preprocessed'][path] = {
                    'completed': receipt['returncode'] == 0 and not receipt['timed_out'],
                    'stdout_sha256': digest((arm_dir / (name + '.stdout')).read_bytes()),
                    'receipt_sha256': digest((arm_dir / (name + '.json')).read_bytes())}
            build = common.isolated(stage, compile_command, arm_dir, 'build', timeout=15, writable=True)
            row['build'] = {'completed': build['returncode'] == 0 and not build['timed_out'],
                            'receipt_sha256': digest((arm_dir / 'build.json').read_bytes())}
            if row['build']['completed']:
                row['binary_sha256'] = digest((stage / 'subject').read_bytes())
            if any(digest((stage / p).read_bytes()) != sha for p, sha in inputs.items()):
                raise ValueError('Stage inputs changed during compiler execution')
        state['all_commands_completed'] = all(r['build']['completed'] and all(
            v['completed'] for v in r['preprocessed'].values()) for r in state['arms'].values())
        state['preprocessed_equal'] = {p: len({r['preprocessed'][p]['stdout_sha256'] for r in state['arms'].values()}) == 1
                                       for p in api_runner.SOURCES}
        state['binaries_equal'] = (state['all_commands_completed'] and
                                   len({r['binary_sha256'] for r in state['arms'].values()}) == 1)
        state['status'] = ('compiler_equivalence_observed' if state['all_commands_completed']
                           and state['binaries_equal'] and all(state['preprocessed_equal'].values()) else 'unresolved')
        if any(digest((output / p).read_bytes()) != sha for p, sha in immutable.items()):
            raise ValueError('Frozen evaluator inputs changed')
        common.save(output / 'artifact-hashes.json', repository_inventory(output))
    except BaseException as exc:
        state.update(status='failed', failure=f'{type(exc).__name__}: {exc}')
        raise
    finally:
        checks = {'upstream_unchanged': lambda: repository_inventory(repo) == prepared['inventory'],
                  'acquisition_unchanged': lambda: acquisition.read_bytes() == prepared['acquisition_bytes'],
                  'api_protocol_unchanged': lambda: (BASE / 'protocol.json').read_bytes() == prepared['protocol_bytes']}
        state['integrity_errors'] = []
        for name, check in checks.items():
            try:
                state[name] = check()
            except (OSError, ValueError) as exc:
                state[name] = False
                state['integrity_errors'].append(f'{type(exc).__name__}: {exc}')
        if not all(state[name] for name in checks):
            state['status'] = 'integrity_failed'
        state['unprepared_arms'] = [arm for arm in ARMS if arm not in state['arms']]
        common.save(output / 'result.json', state)
    return state


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repo', 'acquisition', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    result = run(args.repo, args.acquisition, args.output)
    print(json.dumps({k: v for k, v in result.items() if k != 'arms'}, indent=2))
    sys.exit(0 if result['status'] == 'compiler_equivalence_observed' else 1)
