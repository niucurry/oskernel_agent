"""Independently read raw process outputs and the frozen ThreadX executable."""
from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
from pathlib import Path

from oskernel_agent.analysis.execution_evidence import digest, object_digest, parse_json


def load(path):
    return parse_json(path.read_bytes())


def ensure(ok, field):
    if not ok:
        raise ValueError('Mismatched evidence: ' + field)


def verify(frozen, expected_sha):
    spec = load(frozen/'freeze.json')
    ensure(digest((frozen/'freeze.json').read_bytes()) == expected_sha, 'frozen version')
    ensure(all(digest((frozen/file).read_bytes()) == sha for file,sha in spec['inputs'].items()), 'frozen input hashes')
    loader = importlib.util.spec_from_file_location('threadx_frozen_reader', frozen/'runner.py')
    host = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(host)
    repo, run = Path(spec['repo']), frozen/'execution'
    inventory = host.tree(repo, spec['commit'])
    ensure(inventory == load(frozen/'upstream-tree.json') and object_digest(inventory)==spec['upstream_sha256'], 'original sources')
    inputs = load(run/'build-inputs.json')
    ensure(all(digest((run/'stage/upstream'/p).read_bytes())==sha==inventory[p]['sha256'] for p,sha in inputs.items()), 'compiler source')
    binary = run/'stage/observation'
    data = binary.read_bytes()
    ensure(data[:6] == b'\x7fELF\x02\x01' and int.from_bytes(data[18:20],'little')==62, 'host x86-64 executable')
    library = run/'stage/upstream/ports/linux/gnu/example_build/tx.a'
    identity = load(run/'binary.json')
    ensure(digest(data)==identity['sha256'] and digest(library.read_bytes())==identity['library_sha256'], 'binary and library hashes')
    objects = subprocess.check_output(['/usr/bin/ar','t',library],text=True).splitlines()
    symbols = set(l.split()[-1] for l in subprocess.check_output(['/usr/bin/nm','-g','--defined-only',binary],text=True).splitlines() if l.strip())
    required = {'_tx_initialize_low_level','_tx_thread_schedule','_tx_queue_send','_tx_queue_front_send','_tx_queue_receive',
                '_tx_semaphore_ceiling_put','_tx_semaphore_get','_tx_event_flags_get','_tx_mutex_get','_tx_block_allocate','_tx_block_release'}
    ensure(required <= symbols and len(set(objects)) == len(objects), 'linked kernel and port routines')
    result = load(run/'result.json')
    protocol = load(frozen/'private/protocol.json')
    cases = protocol['cases']
    ensure([r['id'] for r in cases]==[r['id'] for r in result['items']], 'complete denominator')
    rows = []
    for case, saved in zip(cases,result['items'],strict=True):
        values = []
        for i in range(1,protocol['replicates']+1):
            prefix = f"rep-{i}-{case['id']}"
            receipt = load(run/(prefix+'.json'))
            stdout, stderr = [(run/(prefix+'.'+channel)).read_text() for channel in ('stdout','stderr')]
            ensure(saved['replicates'][i-1]['raw_receipt_sha256'] == digest((run/(prefix+'.json')).read_bytes())
                   and (stdout,stderr) == (receipt['stdout'],receipt['stderr']),prefix+' bytes')
            ensure(receipt['argv'][-5:]==['/usr/bin/taskset','-c',str(spec['cpu']),'/work/observation',case['id']]
                   and receipt['work_readonly'] and '--unshare-all' in receipt['argv']
                   and receipt['wall_time_limit_seconds']==protocol['case_wall_seconds'],prefix+' invocation')
            measured = None
            phases = [s+' '+case['id'] for s in ('kernel_enter','app_entered','observation_finished')]
            if not receipt['timed_out'] and receipt['returncode']==0 and stderr.splitlines()==phases:
                parsed = parse_json(stdout)
                if isinstance(parsed,dict) and set(parsed)==set(case['expected_observation']) and all(type(v) is int for v in parsed.values()):
                    measured = parsed
            ensure(measured==saved['replicates'][i-1]['observation'], prefix+' raw fields')
            values.append(measured)
        valid = len(values)==2 and values[0] is not None and values[0]==values[1]
        label = all(values[0][k]==v for k,v in case['predicate'].items()) if valid else None
        ensure(label is saved['label'],case['id']+' predicate')
        rows.append({'id':case['id'], 'observed':values, 'finite_label':label, 'matches_prior_vector':values[0]==case['expected_observation'] if valid else None})
    return {'input_files':len(inputs), 'source_entries':len(inventory), 'source_sha256':spec['upstream_sha256'],
            'checkout_eol_conversions':sum(v['checkout_eol_conversion'] for v in inventory.values()), 'archive_objects':len(objects),
            'required_symbols_in_executable':sorted(required), 'binary_sha256':identity['sha256'], 'items':rows,
            'model_requests':0, 'subject_processes_repeated_by_verifier':0}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--frozen',type=Path,required=True)
    p.add_argument('--spec-sha256',required=True)
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    report=verify(args.frozen,args.spec_sha256)
    with args.output.open('x',encoding='utf-8') as f:
        json.dump(report,f,ensure_ascii=False,indent=2)
    print(json.dumps({k:v for k,v in report.items() if k not in ('items','required_symbols_in_executable')}))
