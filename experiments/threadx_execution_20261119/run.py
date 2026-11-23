"""Freeze and observe finite ThreadX Linux/GNU API behavior. No model calls."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

from oskernel_agent.analysis.execution_evidence import digest, object_digest, parse_json, repository_inventory

BASE = Path(__file__).resolve().parent
SHARED = BASE.parent / 'execution_validation_20261114/run.py'
GCC = '/usr/bin/x86_64-linux-gnu-gcc-13'
PORT = 'ports/linux/gnu'
SELECTED = ('common/inc', 'common/src', PORT)
CASE_IDS = ('queue_front','queue_full','sem_ceiling','sem_one','flags_clear','flags_and','mutex_nested','block_return')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def save(path, value, *, private=False):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600 if private else 0o644)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write('\n')


def git(repo, *args):
    return subprocess.check_output(['/usr/bin/git', '-C', str(repo), *args], timeout=30)


def tree(repo, commit):
    require(git(repo,'rev-parse','HEAD').decode().strip() == commit, 'Upstream commit differs')
    require(not git(repo,'status','--porcelain','--untracked-files=all'), 'Upstream worktree changed')
    eol = {}
    for raw in git(repo,'ls-files','--eol','-z').split(b'\0'):
        if raw:
            fields, filename = raw.split(b'\t',1)
            eol[os.fsdecode(filename)] = fields.decode()
    entries = {}
    for raw in git(repo,'ls-tree','-rz',commit).split(b'\0'):
        if not raw:
            continue
        meta, name = raw.split(b'\t',1)
        mode, kind, blob = meta.decode().split()
        rel = os.fsdecode(name)
        path = repo / rel
        require(kind == 'blob' and mode in ('100644','100755','120000'), 'Unexpected Git tree entry')
        require(path.is_symlink() == (mode == '120000'), 'Git entry type mismatch')
        data = os.fsencode(os.readlink(path)) if path.is_symlink() else path.read_bytes()
        canonical = data
        if 'eol=crlf' in eol[rel] and 'i/lf' in eol[rel] and 'w/crlf' in eol[rel]:
            canonical = data.replace(b'\r\n', b'\n')
            require(canonical.replace(b'\n',b'\r\n') == data, 'Inconsistent declared CRLF checkout: ' + rel)
        require(hashlib.sha1(b'blob ' + str(len(canonical)).encode() + b'\0' + canonical).hexdigest() == blob, 'Git blob mismatch: ' + rel)
        entries[rel] = {'mode':mode, 'blob':blob, 'sha256':digest(data), 'checkout_eol_conversion':canonical != data}
    return entries


def freeze(repo, output):
    protocol = parse_json((BASE/'protocol.json').read_bytes())
    require([r['id'] for r in protocol['cases']] == list(CASE_IDS) and protocol['replicates'] == 2, 'Prespecified cases differ')
    require(not (output == repo or repo in output.parents or output in repo.parents), 'Inputs and results must be separate')
    entries = tree(repo, protocol['commit'])
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    private, public = output/'private', output/'public'
    private.mkdir(mode=0o700)
    public.mkdir()
    save(output/'upstream-tree.json', entries)
    for src, dest in ((BASE/'protocol.json',private/'protocol.json'), (BASE/'harness.c',public/'harness.c'),
                      (Path(__file__),output/'runner.py'), (SHARED,output/'isolated-runner.py'), (repo/'LICENSE.txt',public/'LICENSE.txt')):
        shutil.copyfile(src, dest)
    (private/'protocol.json').chmod(0o600)
    public_protocol = {k:protocol[k] for k in ('version','study_id','family','source_url','tag','commit','conditions','replicates','limitations')}
    public_protocol['cases'] = [{k:case[k] for k in ('id','statement','predicate')} for case in protocol['cases']]
    save(public/'tasks.json', public_protocol)
    files = repository_inventory(output)
    spec = {'commit':protocol['commit'], 'repo':str(repo), 'git_tree':git(repo,'rev-parse','HEAD^{tree}').decode().strip(),
            'upstream_sha256':object_digest(entries), 'tracked_entries':len(entries),
            'symlinks_recorded_as_link_text':sum(e['mode']=='120000' for e in entries.values()),
            'inputs':files, 'cpu':min(os.sched_getaffinity(0)), 'tool_files':{path:digest(Path(path).read_bytes())
                   for path in (GCC,'/usr/bin/make','/usr/bin/ar','/usr/bin/bwrap','/usr/bin/taskset')},
            'compiler_version':subprocess.check_output([GCC,'-dumpfullversion'],text=True).strip(),
            'created_unix':time.time(), 'model_requests':0, 'subject_processes_so_far':0}
    save(output/'freeze.json', spec)
    return {'directory':str(output), 'spec_sha256':digest((output/'freeze.json').read_bytes()), 'tracked_entries':len(entries)}


def classify(receipt, case):
    if receipt['timed_out']:
        return {'status':'timed_out', 'observation':None}
    if receipt['returncode'] != 0:
        return {'status':'execution_error', 'observation':None}
    phases = [stage + ' ' + case['id'] for stage in ('kernel_enter','app_entered','observation_finished')]
    if receipt['stderr'].splitlines() != phases:
        return {'status':'unexpected_phase_output','observation':None}
    try:
        values = parse_json(receipt['stdout'])
        require(isinstance(values,dict) and set(values)==set(case['expected_observation'])
                and all(type(n) is int for n in values.values()), 'Unexpected observation fields')
    except (TypeError, ValueError):
        return {'status':'invalid_output', 'observation':None}
    return {'status':'observed', 'observation':values,
            'matches_predicted_observation':values==case['expected_observation']}


def result_for(case, replicates):
    complete = len(replicates)==2 and all(r['status']=='observed' for r in replicates)
    same = complete and replicates[0]['observation'] == replicates[1]['observation']
    label = all(replicates[0]['observation'][field] == value for field,value in case['predicate'].items()) if same else None
    return {'id':case['id'], 'status':'replicated' if same else 'inconsistent' if complete else 'unresolved',
            'label':label, 'replicates':replicates}


def run(frozen, expected_sha):
    payload = (frozen/'freeze.json').read_bytes()
    require(digest(payload) == expected_sha, 'Different frozen protocol')
    spec = parse_json(payload)
    require(all(digest((frozen/p).read_bytes())==v for p,v in spec['inputs'].items())
            and all(digest(Path(p).read_bytes())==v for p,v in spec['tool_files'].items()), 'Frozen files or tools changed')
    require(digest(Path(__file__).read_bytes()) == spec['inputs']['runner.py'], 'Running a different runner')
    repo = Path(spec['repo'])
    original = tree(repo, spec['commit'])
    require(object_digest(original) == spec['upstream_sha256'] and spec['cpu'] in os.sched_getaffinity(0), 'Source or pinned CPU unavailable')
    protocol = parse_json((frozen/'private/protocol.json').read_bytes())
    loader = importlib.util.spec_from_file_location('frozen_threadx_transport', frozen/'isolated-runner.py')
    shared = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(shared)
    trial = frozen/'execution'
    trial.mkdir(mode=0o700, exist_ok=False)
    save(trial/'started.json', {'freeze_sha256':expected_sha, 'started_unix':time.time(), 'ordered_cases':list(CASE_IDS)})
    stage = trial/'stage'
    stage.mkdir()
    rows = {case['id']:[] for case in protocol['cases']}
    outcome = {'status':'failed', 'model_requests':0, 'build_calls':0, 'case_processes':0,
               'planned_processes':2*len(CASE_IDS), 'failure':None}
    source_inputs = {p:e['sha256'] for p,e in original.items() if any(p.startswith(part+'/') for part in SELECTED)}
    try:
        for part in SELECTED:
            require(all(not (repo / p).is_symlink() for p in source_inputs if p.startswith(part+'/')), 'Selected source includes symlink')
            shutil.copytree(repo/part, stage/'upstream'/part)
        shutil.copyfile(frozen/'public/harness.c', stage/'harness.c')
        require(repository_inventory(stage/'upstream') == source_inputs, 'Staged source differs from Git')
        save(trial/'build-inputs.json',source_inputs)
        # The upstream unstripped static library needs larger file space than individual observations.
        shared.LIMITS = dict(shared.LIMITS, output_file_bytes=protocol['build_max_file_bytes'])
        build = shared.isolated(stage,['/usr/bin/make','-C','/work/upstream/'+PORT+'/example_build',
                '-j1','ARCH64=1','SHELL=/usr/bin/sh','CC='+GCC,'tx.a'],trial,'library',
                timeout=protocol['build_wall_seconds'],writable=True)
        outcome['build_calls'] += 1
        require(not build['timed_out'] and build['returncode']==0, 'Official ARCH64 library build incomplete')
        command = [GCC,'-std=c99','-fPIC','-g3','-gdwarf-2','-DTX_LINUX_DEBUG_ENABLE','-D_GNU_SOURCE',
                   '-DTX_LINUX_MULTI_CORE','-DTX_ENABLE_EVENT_TRACE','-Iupstream/common/inc','-Iupstream/'+PORT+'/inc',
                   'harness.c','upstream/'+PORT+'/example_build/tx.a','-lpthread','-lrt','-o','observation']
        link = shared.isolated(stage,command,trial,'link',timeout=30,writable=True)
        outcome['build_calls'] += 1
        require(not link['timed_out'] and link['returncode']==0, 'Host experiment link incomplete')
        executable_sha = digest((stage/'observation').read_bytes())
        save(trial/'binary.json', {'sha256':executable_sha, 'library_sha256':digest((stage/'upstream'/PORT/'example_build/tx.a').read_bytes())})
        shared.LIMITS = dict(shared.LIMITS, output_file_bytes=protocol['case_max_file_bytes'])
        for repetition in range(1, protocol['replicates']+1):
            for case in protocol['cases']:
                filename = f"rep-{repetition}-{case['id']}"
                receipt = shared.isolated(stage, ['/usr/bin/taskset','-c',str(spec['cpu']),'/work/observation',case['id']],
                                          trial, filename, timeout=protocol['case_wall_seconds'])
                outcome['case_processes'] += 1
                rows[case['id']].append(dict(classify(receipt,case), repetition=repetition,
                    raw_receipt_sha256=digest((trial/(filename+'.json')).read_bytes())))
        require(digest((stage/'observation').read_bytes())==executable_sha, 'Subject binary changed')
        outcome['status'] = 'observed' if all(result_for(c,rows[c['id']])['status']=='replicated' for c in protocol['cases']) else 'partial'
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        outcome['failure'] = f'{type(exc).__name__}: {exc}'
    finally:
        outcome['items'] = [result_for(c,rows[c['id']]) for c in protocol['cases']]
        try:
            outcome['upstream_unchanged'] = tree(repo,spec['commit']) == original
            outcome['inputs_unchanged'] = all(digest((frozen/p).read_bytes())==v for p,v in spec['inputs'].items())
            outcome['staged_inputs_unchanged'] = all((stage/'upstream'/p).is_file()
                     and digest((stage/'upstream'/p).read_bytes()) == sha for p,sha in source_inputs.items())
            if not all(outcome[k] for k in ('upstream_unchanged','inputs_unchanged','staged_inputs_unchanged')):
                raise ValueError('Frozen inputs changed or staging incomplete')
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            outcome['status'] = 'integrity_failed'
            outcome['integrity_error'] = f'{type(exc).__name__}: {exc}'
            for row in outcome['items']:
                row.update(label=None, status='integrity_failed')
        save(trial/'result.json',outcome, private=True)
    return {k:v for k,v in outcome.items() if k!='items'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    prep = sub.add_parser('freeze')
    prep.add_argument('--repo',type=Path,required=True)
    prep.add_argument('--output',type=Path,required=True)
    start = sub.add_parser('run')
    start.add_argument('--frozen',type=Path,required=True)
    start.add_argument('--spec-sha256',required=True)
    args = parser.parse_args()
    result = freeze(args.repo.resolve(),args.output.resolve()) if args.action=='freeze' else run(args.frozen.resolve(),args.spec_sha256)
    print(json.dumps(result,ensure_ascii=False))
    raise SystemExit(int(args.action=='run' and result['status'] != 'observed'))
