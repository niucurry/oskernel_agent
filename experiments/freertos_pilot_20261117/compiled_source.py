"""Supply a verified fixed-configuration FreeRTOS copy to the existing recall workflow."""
from __future__ import annotations

import shutil
from pathlib import Path

from report_contract import read_index, write_json
import compiled_canary
from oskernel_agent.analysis.execution_evidence import digest, parse_json, repository_inventory
from oskernel_agent.analysis.read_coverage import source_functions
from oskernel_agent.analysis.recall_check import identity, without_markers


class CompiledSource:
    def __init__(self, upstream: Path, acquisition: Path, index: Path, reports: Path):
        self.upstream, self.acquisition, self.index = (p.resolve() for p in (upstream, acquisition, index))
        self.reports = reports.resolve()
        self.reports.mkdir(mode=0o700, parents=True, exist_ok=False)
        checked = read_index(self.upstream, self.acquisition, self.index)
        self.original = checked['inventory']
        self.units = checked['units']
        self.copies: dict[Path, dict] = {}
        self.used_tokens: set[str] = set()

    def inventory(self, repo: Path) -> list[dict]:
        expected = self.copies.get(repo.resolve(), self.original)
        if repository_inventory(repo) != expected:
            raise ValueError('Source tree is neither the frozen input nor its verified working copy')
        items = []
        for unit in self.units:
            if not unit['bound_functions']:
                continue
            path = unit['path']
            raw = source_functions(repo, path)
            if raw['status'] != unit['raw_parse_status'] or raw['sha256'] != expected[path]:
                raise ValueError('Working copy parse status or file changed')
            for binding in unit['bound_functions']:
                matches = [f for f in raw['functions'] if all(f[k] == binding[k] for k in ('symbol', 'start_line', 'end_line'))]
                if len(matches) != 1:
                    raise ValueError('Working copy lost the original function range')
                items.append(dict(matches[0], path=path, sha256=raw['sha256'], scope='function',
                                  parser_status=raw['status'], binding='fixed_configuration_compiler_view'))
        return items

    def prepare(self, repo: Path, targets: list[dict], destination: Path, *, positions: tuple[str, ...]) -> dict:
        if positions != ('start', 'mid', 'end') or repository_inventory(repo) != self.original:
            raise ValueError('Expected original tree and frozen position policy')
        keys = {identity(t) for t in targets}
        if not keys or len(keys) != len(targets):
            raise ValueError('Missing or duplicate recall target')
        directory = self.reports / destination.parent.name
        state = compiled_canary.run(self.upstream, self.acquisition, self.index, directory, include_functions=keys)
        if state['status'] != 'compiler_equivalence_observed' or state['functions'] != len(keys):
            raise ValueError('No compiler-verified source available for author dispatch')
        compiler_manifest = parse_json((directory / 'private/manifest.json').read_bytes())
        if {identity(t) for t in compiler_manifest['targets']} != keys:
            raise ValueError('Compiler target set differs from the control selection')
        staged = directory / 'canary/sandbox/upstream'
        hashes = parse_json((directory / 'artifact-hashes.json').read_bytes())
        expected = {p: hashes['canary/sandbox/upstream/' + p] for p in self.original}
        if repository_inventory(staged) != expected:
            raise ValueError('Compiler input changed after build')
        destination.mkdir(mode=0o700, parents=True, exist_ok=False)
        working = destination / 'repo'
        shutil.copytree(staged, working)
        if repository_inventory(working) != expected:
            raise ValueError('Author copy differs from the verified compiler input')
        tokens = [m['token'] for t in compiler_manifest['targets'] for m in t['markers']]
        if len(tokens) != len(set(tokens)) or self.used_tokens.intersection(tokens):
            raise ValueError('Random marker value repeated across fresh author sessions')
        self.used_tokens.update(tokens)
        for path in {t['path'] for t in compiler_manifest['targets']}:
            if without_markers((working / path).read_bytes()) != (repo / path).read_bytes():
                raise ValueError('Compiler copy cannot be mapped exactly to the original source')
        self.copies[working.resolve()] = expected
        inventory = {identity(t): t for t in self.inventory(working)}
        rows = []
        for target in compiler_manifest['targets']:
            start, = [m for m in target['markers'] if m['position'] == 'start']
            rows.append(dict(inventory[identity(target)], original_sha256=target['original_sha256'],
                             token=start['token'], marker_line=start['line'], markers=target['markers'],
                             role='target', reason='fixed_configuration_compiler_view'))
        manifest = {'schema_version': 1, 'repo': str(working), 'original_repo': str(repo.resolve()),
                    'targets': rows, 'decoys': [], 'positions': list(positions), 'gold_functions': None,
                    'limitations': ['fixed_configuration_only', 'unmapped_functions_excluded', 'calls_from_original_syntax']}
        private = destination / 'private'
        private.mkdir(mode=0o700)
        compiled_canary.save_private_manifest(private / 'manifest.json', manifest)
        write_json(directory.with_name(directory.name + '-handoff.json'), {'compiler_result_sha256': digest((directory / 'result.json').read_bytes()),
                   'compiler_artifact_list_sha256': digest((directory / 'artifact-hashes.json').read_bytes()),
                   'working_copy': str(working), 'working_source_count': len(expected),
                   'functions_marked': len(rows), 'markers': len(tokens),
                   'working_source_sha256': compiled_canary.object_digest(expected),
                   'target_set': sorted(keys), 'manifest_sha256': digest((private / 'manifest.json').read_bytes())})
        return {'repo': str(working), 'manifest': str(private / 'manifest.json')}
