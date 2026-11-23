"""Evaluator-owned configured source index; never changes the production parser gate.

Preprocessing is a view for one fixed build configuration. A complete compiled
AST is bound to original, already recognized function bodies, or stays unmapped.
This tool does not insert markers or establish an independent relevance oracle.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

import run as api_runner
from oskernel_agent.analysis.execution_evidence import digest, object_digest, repository_inventory
from oskernel_agent.analysis.read_coverage import source_functions, syntax_tree, walk

BASE = Path(__file__).resolve().parent
LINE_MARKER = re.compile(rb'^#[ \t]+([0-9]+)[ \t]+"([^"\\]*)"(?:[ \t]+[0-9]+)*[ \t]*$')


def source_map(data: bytes) -> tuple[bytes, list[tuple[str, int] | None]]:
    """Blank GCC line markers without changing physical byte offsets or lines.

    No guessed filename/line before the first marker. Unrecognized numeric or
    #line directives fail closed; escaped filenames are deliberately unsupported.
    """
    lines, origins = [], []
    origin = None
    for line in data.splitlines(keepends=True):
        body = line.rstrip(b'\r\n')
        match = LINE_MARKER.fullmatch(body)
        if match:
            origin = (match[2].decode('utf-8', errors='strict'), int(match[1]))
            lines.append(b' ' * len(body) + line[len(body):])
            origins.append(None)
        elif re.match(rb'^\s*#\s*(?:[0-9]|line\b)', body):
            raise ValueError('Unsupported compiler line marker; do not infer source origins')
        else:
            lines.append(line)
            origins.append(origin)
            if origin is not None:
                origin = (origin[0], origin[1] + 1)
    return b''.join(lines), origins


def function_name(node):
    decl = node.child_by_field_name('declarator')
    fn = next((n for n in walk(decl) if n.type == 'function_declarator'), None) if decl else None
    name = fn.child_by_field_name('declarator') if fn else None
    while name and name.type in {'pointer_declarator', 'parenthesized_declarator'}:
        name = name.child_by_field_name('declarator') or next(iter(name.named_children), None)
    return name


def index_view(repo: Path, path: str, preprocessed: bytes) -> dict:
    original = (repo / path).read_bytes()
    raw = source_functions(repo, path)
    cleaned, origins = source_map(preprocessed)
    tree = syntax_tree('.c', cleaned)
    result = {'path': path, 'original_sha256': digest(original), 'raw_parse_status': raw['status'],
              'raw_recognized_functions': len(raw['functions']),
              'preprocessed_sha256': digest(preprocessed),
              'compiled_parse_status': 'partial' if tree.root_node.has_error else 'parsed',
              'configuration_scope': 'fixed_POSIX_configuration_only',
              'bound_functions': [], 'unmapped_functions': [], 'external_functions': [],
              'raw_functions_without_binding': [], 'production_canary_eligible': raw['status'] == 'parsed'}
    if tree.root_node.has_error:
        result['status'] = 'compiled_parse_incomplete'
        result['raw_functions_without_binding'] = [dict(symbol=f['symbol'], start_line=f['start_line']) for f in raw['functions']]
        return result
    source_name = 'upstream/' + path
    used = set()
    for node in walk(tree.root_node):
        if node.type != 'function_definition':
            continue
        name, body = function_name(node), node.child_by_field_name('body')
        symbol = name.text.decode(errors='strict') if name else None
        base = {'symbol': symbol, 'compiled_start_line': node.start_point[0] + 1,
                'compiled_end_line': node.end_point[0] + 1}
        if not name or not body:
            result['unmapped_functions'].append(dict(base, reason='missing_name_or_body'))
            continue
        name_origin = origins[name.start_point[0]]
        if name_origin and name_origin[0] != source_name:
            result['external_functions'].append(dict(base, origin=list(name_origin)))
            continue
        # All nonblank compiled lines in a definition must map to this source,
        # monotonically. Header expansion into a definition remains unresolved.
        function_lines = cleaned.splitlines()[node.start_point[0]:node.end_point[0] + 1]
        mapped = [origins[node.start_point[0] + i] for i, line in enumerate(function_lines) if line.strip()]
        if (not mapped or any(o is None or o[0] != source_name or o[1] < 1 for o in mapped)
                or [o[1] for o in mapped] != sorted(o[1] for o in mapped)):
            result['unmapped_functions'].append(dict(base, reason='missing_mixed_or_nonmonotonic_origin'))
            continue
        open_origin = origins[body.start_point[0]]
        close_origin = origins[body.end_point[0]]
        candidates = [f for f in raw['functions'] if f['symbol'] == symbol
                      and original[:f['body_byte']].count(b'\n') + 1 == open_origin[1]
                      and original[:f['body_end_byte'] - 1].count(b'\n') + 1 == close_origin[1]
                      and f['start_line'] <= mapped[0][1] <= mapped[-1][1] <= f['end_line']]
        if len(candidates) != 1:
            result['unmapped_functions'].append(dict(base, reason='no_unique_original_body',
                                                      source_start=mapped[0][1], source_end=mapped[-1][1]))
            continue
        f = candidates[0]
        identity = (f['symbol'], f['start_line'])
        if identity in used:
            raise ValueError('Multiple compiled definitions bind to one original function')
        used.add(identity)
        original_fragment = b''.join(original.splitlines(keepends=True)[f['start_line'] - 1:f['end_line']])
        result['bound_functions'].append(dict(base, start_line=f['start_line'], end_line=f['end_line'],
            body_byte=f['body_byte'], body_end_byte=f['body_end_byte'],
            original_fragment_sha256=digest(original_fragment),
            compiled_fragment_sha256=digest(cleaned[node.start_byte:node.end_byte]),
            binding='compiled_origin_and_original_body_agree',
            insertion_authorized=False))
    result['raw_functions_without_binding'] = [dict(symbol=f['symbol'], start_line=f['start_line'])
                                               for f in raw['functions'] if (f['symbol'], f['start_line']) not in used]
    result['status'] = 'indexed_with_unmapped_functions' if result['unmapped_functions'] else 'indexed'
    if not result['bound_functions'] and not result['unmapped_functions']:
        result['status'] = 'no_active_unit_functions'
    return result


def run(repo: Path, acquisition: Path, output: Path) -> dict:
    repo, acquisition, output = [p.resolve() for p in (repo, acquisition, output)]
    if output.exists() or output == repo or repo in output.parents:
        raise ValueError('Output must be new and outside upstream')
    prepared = api_runner.preflight(repo, acquisition)
    output.mkdir(parents=True, mode=0o700)
    common = api_runner.common
    state = {'status': 'preparing', 'failure': None, 'model_requests': 0, 'subject_executions': 0, 'units': []}
    try:
        stage = output / 'sandbox'
        stage.mkdir()
        shutil.copytree(repo, stage / 'upstream', ignore=shutil.ignore_patterns('.git', '__pycache__'))
        shutil.copyfile(BASE / 'FreeRTOSConfig.h', stage / 'FreeRTOSConfig.h')
        for i, src in enumerate([Path(__file__), BASE / 'run.py', api_runner.COMMON_PATH,
                                 BASE / 'protocol.json', acquisition,
                                 Path(sys.modules[source_functions.__module__].__file__),
                                 Path(sys.modules[repository_inventory.__module__].__file__)]):
            shutil.copyfile(src, output / f'{i:02d}-{src.name}')
        frozen = repository_inventory(output)
        command = [common.COMPILER, '-std=gnu11', '-O0', '-pthread', '-I.', '-Iupstream/include',
                   '-Iupstream/' + api_runner.PORT, '-E']
        common.save(output / 'protocol.json', {'version': 1, 'purpose': __doc__,
            'commit': prepared['commit'], 'source_inventory_sha256': object_digest(prepared['inventory']),
            'units': api_runner.SOURCES, 'command_prefix': command, 'frozen_inputs': frozen,
            'limits': common.LIMITS, 'command_timeout_seconds': 15,
            'compiler_sha256': digest(Path(common.COMPILER).read_bytes()),
            'unbound_is_not_absent': True, 'insertion_authorized': False, 'model_requests': 0})
        frozen['protocol.json'] = digest((output / 'protocol.json').read_bytes())
        for i, path in enumerate(api_runner.SOURCES):
            name = f'preprocess-{i:02d}'
            receipt = common.isolated(stage, command + ['upstream/' + path], output, name, timeout=15)
            if receipt['returncode'] != 0 or receipt['timed_out']:
                row = {'path': path, 'status': 'preprocess_failed'}
            else:
                row = index_view(repo, path, (output / (name + '.stdout')).read_bytes())
            row['receipt_sha256'] = digest((output / (name + '.json')).read_bytes())
            common.save(output / f'index-{i:02d}.json', row)
            state['units'].append(row)
        if any(digest((output / p).read_bytes()) != sha for p, sha in frozen.items()):
            raise ValueError('Frozen evaluator or stage inputs changed')
        state['status'] = 'indexing_completed_with_disclosed_limits'
        common.save(output / 'artifact-hashes.json', repository_inventory(output))
    except BaseException as exc:
        state.update(status='failed', failure=f'{type(exc).__name__}: {exc}')
        raise
    finally:
        checks = {'upstream_unchanged': lambda: repository_inventory(repo) == prepared['inventory'],
                  'acquisition_unchanged': lambda: acquisition.read_bytes() == prepared['acquisition_bytes']}
        state['integrity_errors'] = []
        for name, check in checks.items():
            try:
                state[name] = check()
            except (OSError, ValueError) as exc:
                state[name] = False
                state['integrity_errors'].append(f'{name}: {type(exc).__name__}: {exc}')
        if not all(state[name] for name in checks):
            state['status'] = 'integrity_failed'
        state['unexecuted_units'] = [p for p in api_runner.SOURCES if p not in {r['path'] for r in state['units']}]
        common.save(output / 'result.json', state)
    return state


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repo', 'acquisition', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    result = run(args.repo, args.acquisition, args.output)
    print(json.dumps({'status': result['status'], 'failure': result['failure'],
                      'units': [{k: (len(v) if isinstance(v, list) else v) for k, v in r.items()
                                 if k in {'path','status','raw_parse_status','compiled_parse_status','bound_functions','unmapped_functions','external_functions','raw_functions_without_binding'}}
                                for r in result['units']],
                      'unexecuted_units': result['unexecuted_units']}, indent=2))
    sys.exit(0 if result['status'] == 'indexing_completed_with_disclosed_limits' else 1)
