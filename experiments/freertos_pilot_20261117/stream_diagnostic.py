"""Finite pipe/file comparison of the real OpenCode CLI event stream with the local fixture."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from oskernel_agent.analysis.execution_evidence import digest, parse_json, repository_inventory
from oskernel_agent.analysis.read_audit import parse_events
from report_contract import write_json

WRAPPER = '''#!/usr/bin/python3
import os, subprocess, sys
from pathlib import Path
root = Path('/tmp/freertos-pilot')
raw = root / 'cli.stdout'
with (root / 'cli.stderr').open('xb') as err:
    if os.environ['DIAGNOSTIC_STDOUT'] == 'pipe':
        p = subprocess.run(['/opt/pilot/native', *sys.argv[1:]], stdout=subprocess.PIPE, stderr=err)
        raw.write_bytes(p.stdout)
    else:
        with raw.open('xb') as out:
            p = subprocess.run(['/opt/pilot/native', *sys.argv[1:]], stdout=out, stderr=err)
sys.stdout.buffer.write(raw.read_bytes())
sys.stdout.buffer.flush()
sys.exit(p.returncode)
'''


def run(baseline: Path, output: Path) -> dict:
    baseline, output = baseline.resolve(), output.resolve()
    if baseline in output.parents or output.exists():
        raise ValueError('Expected a new separate diagnostic directory')
    protocol = parse_json((baseline / 'protocol.json').read_bytes())
    if (protocol['method'] != 'review' or protocol['model'] != 'scripted'
            or repository_inventory(baseline / 'implementation') != protocol['implementation_files']):
        raise ValueError('Expected the closed review integration fixture')
    command = protocol['command']
    if command[:2] != ['/usr/bin/bwrap', '--unshare-all'] or command[-2:] != ['--worker', 'review']:
        raise ValueError('Expected local network-isolated runner')
    output.mkdir(mode=0o700, parents=True)
    wrapper = output / 'opencode'
    wrapper.write_text(WRAPPER)
    wrapper.chmod(0o700)
    shutil.copyfile(__file__, output / 'diagnostic.py')
    write_json(output / 'protocol.json', {'baseline_protocol_sha256': digest((baseline / 'protocol.json').read_bytes()),
               'wrapper_sha256': digest(wrapper.read_bytes()), 'arms': ['pipe','file'], 'method': 'author',
               'wall_seconds_per_arm': 90, 'external_model_requests': 0})
    rows = []
    for mode in ('pipe','file'):
        work = output / mode
        work.mkdir(mode=0o700)
        args = list(command)
        args[args.index(str(baseline / 'worker'))] = str(work)
        args[args.index('/opt/pilot/bin/opencode')] = '/opt/pilot/native'
        args[1:1] = ['--ro-bind', str(wrapper), '/opt/pilot/bin/opencode']
        args[-4:-4] = ['--setenv', 'DIAGNOSTIC_STDOUT', mode]
        args[-1] = 'author'
        row = {'mode': mode, 'external_model_requests': 0}
        try:
            with (output / (mode + '.stdout')).open('xb') as out, (output / (mode + '.stderr')).open('xb') as err:
                proc = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=90)
            row['returncode'] = proc.returncode
        except subprocess.TimeoutExpired:
            row['timed_out'] = True
        if (work / 'cli.stdout').exists():
            data = (work / 'cli.stdout').read_bytes()
            events, invalid = parse_events(data.decode('utf-8', errors='replace'))
            row.update(bytes=len(data), raw_sha256=digest(data), invalid_lines=invalid,
                       types=[e['type'] for e in events],
                       finish_reasons=[e['part'].get('reason') for e in events if e['type']=='step_finish'])
        rows.append(row)
        write_json(output / (mode + '.result.json'), row)
    result = {'arms': rows, 'baseline_implementation_unchanged': repository_inventory(baseline / 'implementation') == protocol['implementation_files']}
    write_json(output / 'result.json', result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    print(json.dumps(run(**vars(parser.parse_args()))))
