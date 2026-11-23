"""Fixed-configuration canary prototype with compiler evidence, not a parser bypass.

Only evaluator-owned recorded compiler views are accepted. Original production
prepare_canary keeps rejecting partial files. This experiment's candidates become
compiler-compatible only after exact preprocessing and executable comparisons.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import sys
from pathlib import Path, PurePosixPath

import run as api_runner
import compiled_index
import canary_compatibility as comparison
from oskernel_agent.analysis.execution_evidence import digest, object_digest, parse_json, repository_inventory
from oskernel_agent.analysis.read_canary import MARKER, marker_points
from oskernel_agent.analysis.read_coverage import source_functions, syntax_tree

BASE = Path(__file__).resolve().parent
ARMS = comparison.ARMS


def save_private_manifest(path: Path, manifest: dict) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        json.dump(manifest, handle, ensure_ascii=False, indent=2, allow_nan=False)


def read_index(repo: Path, acquisition: Path, directory: Path) -> dict:
    """Reverify raw compiler receipts, source snapshot and every recorded binding."""
    prepared = api_runner.preflight(repo, acquisition)
    inventory = repository_inventory(directory)
    hashes = parse_json((directory / 'artifact-hashes.json').read_bytes())
    if set(inventory) != set(hashes) | {'artifact-hashes.json', 'result.json'}:
        raise ValueError('Index artifact inventory differs from its closed first run')
    for path, sha in hashes.items():
        pure = PurePosixPath(path)
        if pure.is_absolute() or '..' in pure.parts or inventory.get(path) != sha:
            raise ValueError('Index artifact digest mismatch or unsafe path')
    protocol = parse_json((directory / 'protocol.json').read_bytes())
    previous = parse_json((directory / 'result.json').read_bytes())
    command = [api_runner.common.COMPILER, '-std=gnu11', '-O0', '-pthread', '-I.',
               '-Iupstream/include', '-Iupstream/' + api_runner.PORT, '-E']
    if (protocol['commit'] != prepared['commit']
            or protocol['source_inventory_sha256'] != object_digest(prepared['inventory'])
            or protocol['units'] != api_runner.SOURCES or protocol['command_prefix'] != command
            or protocol['compiler_sha256'] != digest(Path(command[0]).read_bytes())
            or (directory / 'sandbox/FreeRTOSConfig.h').read_bytes() != (BASE / 'FreeRTOSConfig.h').read_bytes()
            or repository_inventory(directory / 'sandbox/upstream') != prepared['inventory']
            or previous['status'] != 'indexing_completed_with_disclosed_limits'
            or previous['unexecuted_units']):
        raise ValueError('Index compiler, configuration, source or execution scope differs')
    units = []
    for i, path in enumerate(api_runner.SOURCES):
        name = f'preprocess-{i:02d}'
        receipt = parse_json((directory / (name + '.json')).read_bytes())
        data = (directory / (name + '.stdout')).read_bytes()
        if (type(receipt['returncode']) is not int or receipt['returncode'] != 0
                or receipt['timed_out'] is not False or receipt['work_readonly'] is not True
                or receipt['resource_limits'] != api_runner.common.LIMITS
                or receipt['wall_time_limit_seconds'] != 15
                or receipt['argv'][-len(command)-1:] != command + ['upstream/' + path]
                or receipt['stdout'] != data.decode('utf-8', errors='strict')
                or receipt['stderr'] != (directory / (name + '.stderr')).read_text()):
            raise ValueError('Index receipt is not the fixed successful compiler invocation')
        row = compiled_index.index_view(repo, path, data)
        row['receipt_sha256'] = digest((directory / (name + '.json')).read_bytes())
        if row != previous['units'][i] or row != parse_json((directory / f'index-{i:02d}.json').read_bytes()):
            raise ValueError('Recorded binding differs from recomputed compiler view')
        units.append(row)
    return dict(prepared, units=units, command=command, index_files=inventory,
                index_result_sha256=digest((directory / 'result.json').read_bytes()))


def candidates(repo: Path, index: Path, units: list[dict]) -> dict:
    """Each candidate preserves a valid original subtree and compiled active line."""
    targets, omitted = [], []
    for i, row in enumerate(units):
        if not row['bound_functions']:
            continue
        path = row['path']
        data = (repo / path).read_bytes()
        if MARKER.encode() in data:
            raise ValueError('Original source already contains canary markers')
        raw = source_functions(repo, path)
        tree = syntax_tree('.c', data)
        cleaned, origins = compiled_index.source_map((index / f'preprocess-{i:02d}.stdout').read_bytes())
        active = {origin[1] for line, origin in zip(cleaned.splitlines(), origins)
                  if line.strip() and origin and origin[0] == 'upstream/' + path}
        for binding in row['bound_functions']:
            found = [f for f in raw['functions'] if all(f[k] == binding[k] for k in
                     ('symbol', 'start_line', 'end_line', 'body_byte', 'body_end_byte'))]
            if len(found) != 1 or binding['binding'] != 'compiled_origin_and_original_body_agree':
                raise ValueError('Original function no longer agrees with compiled binding')
            f = found[0]
            points = []
            for point in marker_points(tree, f, data, ('start', 'mid', 'end')):
                if point['line'] in active:
                    points.append(point)
                else:
                    omitted.append({'path': path, 'symbol': f['symbol'], **point,
                                    'reason': 'candidate_line_not_active_in_fixed_configuration'})
            if not any(p['position'] == 'start' for p in points):
                raise ValueError('Bound function opening brace is not active')
            targets.append({'path': path, 'original_sha256': digest(data), **f,
                            'raw_parse_status': raw['status'], 'binding': binding,
                            'points': points, 'validation': 'provisional_before_compiler_comparison'})
    if not targets:
        raise ValueError('No bound candidates; never fabricate fallback positions')
    return {'targets': targets, 'omitted_positions': omitted}


def insert_files(repo: Path, plan: dict) -> tuple[dict, dict, dict]:
    """Return candidate bytes and private map; original files are never written."""
    manifest = {'version': 1, 'validation': 'provisional_before_compiler_comparison', 'targets': []}
    by_file, expected, tokens = {}, {}, set()
    for target in plan['targets']:
        markers = [dict(point, token=secrets.token_hex(16)) for point in target['points']]
        if any(m['token'] in tokens for m in markers) or len({m['token'] for m in markers}) != len(markers):
            raise ValueError('Duplicate random value; no silent regeneration')
        tokens.update(m['token'] for m in markers)
        if expected.setdefault(target['path'], target['original_sha256']) != target['original_sha256']:
            raise ValueError('Inconsistent original file hashes')
        manifest['targets'].append({**target, 'markers': markers})
        by_file.setdefault(target['path'], []).extend(markers)
    marked, neutral = {}, {}
    for path, markers in by_file.items():
        original = (repo / path).read_bytes()
        if digest(original) != expected[path]:
            raise ValueError('Original source changed after candidate binding')
        if len({m['byte'] for m in markers}) != len(markers):
            raise ValueError('Duplicate insertion offset')
        data = original
        for marker in sorted(markers, key=lambda m: m['byte'], reverse=True):
            block = f" /* {MARKER}{marker['token']} */ ".encode()
            data = data[:marker['byte']] + block + data[marker['byte']:]
        marked[path] = data
        neutral[path] = comparison.verify_and_convert(original, data, markers)
    return marked, neutral, manifest


def run(repo: Path, acquisition: Path, index: Path, output: Path, *, include_functions: set[str] | None = None) -> dict:
    repo, acquisition, index, output = [p.resolve() for p in (repo, acquisition, index, output)]
    if output.exists() or any(output == p or p in output.parents or output in p.parents for p in (repo, index)):
        raise ValueError('Output must be new and disjoint from repository and index')
    prepared = read_index(repo, acquisition, index)
    plan = candidates(repo, index, prepared['units'])
    if include_functions is not None:
        from oskernel_agent.analysis.recall_check import identity
        targets = [t for t in plan['targets'] if identity(t['binding'] | {'path': t['path']}) in include_functions]
        if not targets or len(targets) != len(include_functions):
            raise ValueError('Requested function outside the compiled candidate inventory')
        plan = dict(plan, targets=targets)
    common = api_runner.common
    output.mkdir(parents=True, mode=0o700)
    state = {'status': 'preparing', 'failure': None, 'model_requests': 0, 'subject_executions': 0,
             'functions': len(plan['targets']), 'omitted_positions': plan['omitted_positions'], 'arms': {},
             'coverage_limits': [{k: row[k] for k in ('path','raw_parse_status','compiled_parse_status',
                                   'unmapped_functions','raw_functions_without_binding','status')} for row in prepared['units']]}
    frozen = {}
    try:
        # Freeze evaluator code and upstream inputs before any compiler dispatch.
        stage = output / 'unchanged/sandbox'
        stage.mkdir(parents=True)
        shutil.copytree(repo, stage / 'upstream', ignore=shutil.ignore_patterns('.git', '__pycache__'))
        for name in ('harness.c', 'FreeRTOSConfig.h'):
            shutil.copyfile(BASE / name, stage / name)
        code = [Path(__file__), BASE / 'compiled_index.py', BASE / 'canary_compatibility.py', BASE / 'run.py',
                api_runner.COMMON_PATH, BASE / 'protocol.json', acquisition]
        code += [Path(sys.modules[f.__module__].__file__) for f in (marker_points, source_functions, repository_inventory)]
        for i, src in enumerate(code):
            shutil.copyfile(src, output / f'{i:02d}-{src.name}')
        frozen = repository_inventory(output)
        compile_command = [common.COMPILER, '-std=gnu11', '-O0', '-g0', '-Wall', '-Wextra', '-Werror',
                           '-pthread', '-I.', '-Iupstream/include', '-Iupstream/' + api_runner.PORT,
                           'harness.c', *['upstream/' + p for p in api_runner.SOURCES], '-o', 'subject']
        common.save(output / 'protocol.json', {'version': 1, 'purpose': __doc__,
            'source_inventory_sha256': object_digest(prepared['inventory']),
            'index_result_sha256': prepared['index_result_sha256'], 'index_files': prepared['index_files'],
            'configuration_sha256': digest((BASE / 'FreeRTOSConfig.h').read_bytes()),
            'plan': plan, 'arms': ARMS, 'compile_command': compile_command,
            'requested_functions': sorted(include_functions) if include_functions is not None else None,
            'fresh_index_check_command': prepared['command'], 'planned_commands': 9 + 27 + 3,
            'fixed_configuration_only': True, 'model_token_lengths': 'not_measured',
            'no_retries': True, 'model_requests': 0, 'subject_executions': 0,
            'tool_hashes': {p: digest(Path(p).read_bytes()) for p in (common.COMPILER, common.SANDBOX)},
            'resource_limits': common.LIMITS, 'command_timeout_seconds': 15, 'frozen_inputs': frozen})
        frozen['protocol.json'] = digest((output / 'protocol.json').read_bytes())
        for i, path in enumerate(api_runner.SOURCES):
            name = f'fresh-index-{i:02d}'
            receipt = common.isolated(stage, prepared['command'] + ['upstream/' + path], output, name, timeout=15)
            if (receipt['returncode'] != 0 or receipt['timed_out']
                    or (output / (name + '.stdout')).read_bytes() != (index / f'preprocess-{i:02d}.stdout').read_bytes()):
                raise ValueError('Fresh compiler view differs from frozen index; no insertion')
        marked, neutral, manifest = insert_files(repo, plan)
        private = output / 'private'
        private.mkdir(mode=0o700)
        save_private_manifest(private / 'manifest.json', manifest)
        frozen['private/manifest.json'] = digest((private / 'manifest.json').read_bytes())
        state['markers'] = sum(len(t['markers']) for t in manifest['targets'])
        for arm in ARMS:
            arm_dir = output / arm
            arm_stage = arm_dir / 'sandbox'
            if arm != 'unchanged':
                arm_stage.mkdir(parents=True)
                shutil.copytree(stage / 'upstream', arm_stage / 'upstream')
                for name in ('harness.c', 'FreeRTOSConfig.h'):
                    shutil.copyfile(stage / name, arm_stage / name)
                for path, data in (marked if arm == 'canary' else neutral).items():
                    (arm_stage / 'upstream' / path).write_bytes(data)
            inputs = repository_inventory(arm_stage)
            # Original arm may already contain subject only after this loop's build;
            # other arms copy only source and config, never a prior binary.
            common.save(arm_dir / 'inputs.json', inputs)
            row = {'preprocessed': {}, 'build': None, 'binary_sha256': None}
            state['arms'][arm] = row
            for i, path in enumerate(api_runner.SOURCES):
                command = compile_command[:compile_command.index('harness.c')] + ['-E','-P','upstream/' + path]
                name = f'preprocess-{i:02d}'
                receipt = common.isolated(arm_stage, command, arm_dir, name, timeout=15)
                if receipt['returncode'] != 0 or receipt['timed_out']:
                    raise ValueError(f'{arm}/{path}: preprocessing failed; no retry')
                row['preprocessed'][path] = digest((arm_dir / (name + '.stdout')).read_bytes())
            build = common.isolated(arm_stage, compile_command, arm_dir, 'build', timeout=15, writable=True)
            row['build'] = {'returncode': build['returncode'], 'timed_out': build['timed_out']}
            if build['returncode'] != 0 or build['timed_out']:
                raise ValueError(f'{arm}: compilation failed; no retry')
            row['binary_sha256'] = digest((arm_stage / 'subject').read_bytes())
            if any(digest((arm_stage / path).read_bytes()) != sha for path, sha in inputs.items()):
                raise ValueError('Stage inputs changed during compilation')
        state['preprocessed_equal'] = {p: len({r['preprocessed'][p] for r in state['arms'].values()}) == 1
                                       for p in api_runner.SOURCES}
        state['binaries_equal'] = len({r['binary_sha256'] for r in state['arms'].values()}) == 1
        if not all(state['preprocessed_equal'].values()) or not state['binaries_equal']:
            raise ValueError('Compiler outputs differ; candidate insertion remains unvalidated')
        if any(digest((output / path).read_bytes()) != sha for path, sha in frozen.items()):
            raise ValueError('Frozen evaluator or original inputs changed')
        state['status'] = 'compiler_equivalence_observed'
        common.save(output / 'artifact-hashes.json', repository_inventory(output))
    except BaseException as exc:
        state.update(status='failed', failure=f'{type(exc).__name__}: {exc}')
        raise
    finally:
        checks = {'upstream_unchanged': lambda: repository_inventory(repo) == prepared['inventory'],
                  'acquisition_unchanged': lambda: acquisition.read_bytes() == prepared['acquisition_bytes'],
                  'index_unchanged': lambda: repository_inventory(index) == prepared['index_files']}
        state['integrity_errors'] = []
        for name, check in checks.items():
            try:
                state[name] = check()
            except (OSError, ValueError) as exc:
                state[name] = False
                state['integrity_errors'].append(f'{name}: {type(exc).__name__}: {exc}')
        if not all(state[name] for name in checks):
            state['status'] = 'integrity_failed'
        state['unprepared_arms'] = [arm for arm in ARMS if arm not in state['arms']]
        common.save(output / 'result.json', state)
    return state


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repo','acquisition','index','output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    result = run(args.repo, args.acquisition, args.index, args.output)
    print(json.dumps({k: v for k, v in result.items() if k not in {'arms','coverage_limits','omitted_positions'}}, indent=2))
    sys.exit(0 if result['status'] == 'compiler_equivalence_observed' else 1)
