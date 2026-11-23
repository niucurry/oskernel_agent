"""Read-only reconstruction of a pilot arm from host-owned evidence and public inputs."""
from __future__ import annotations

from pathlib import Path

from local_run import CONTRACT, WORK, context
from observed_opencode import project
from report_contract import bind, extract
from oskernel_agent.analysis.execution_evidence import digest, object_digest, parse_json, repository_inventory
from oskernel_agent.analysis.recall_check import without_markers
from oskernel_agent.engines.llm_batch import BatchTask


def read(path):
    return parse_json(path.read_bytes())


def observations(work):
    sessions = []
    for folder in sorted((work / 'observer').iterdir()):
        receipt = read(folder / 'observation.json')
        hashes = {p.name: digest(p.read_bytes()) for p in folder.iterdir() if p.is_file() and p.name != 'observation.json'}
        if receipt['status'] != 'matched' or receipt['files'] != hashes or 'subject-mounts.json' not in hashes:
            raise ValueError('Unverified subject session or altered observation')
        events = [parse_json(line)['payload'] for line in (folder / 'events.jsonl').read_bytes().splitlines()]
        cli = [parse_json(line) for line in (folder / 'cli.stdout').read_bytes().splitlines() if line.strip()]
        stream = project(events, cli, receipt['bound_session'], set(receipt['previous_message_ids']), read(folder / 'transcript.json'))
        if receipt['cli_returncode'] != 0 or receipt['witnessed_events'] != len(stream):
            raise ValueError('Observer event count or CLI exit differs')
        sessions.append({'session_id': receipt['bound_session'], 'witnessed_events': len(stream),
                         'tools': sum(r['type'] == 'tool_use' for r in stream), 'final_reason': receipt['final_reason']})
    if not sessions:
        raise ValueError('No witnessed sessions')
    return sessions


def compiler_copies(work):
    copies, used = [], set()
    for handoff in sorted((work / 'compiler').glob('*-handoff.json')):
        h = read(handoff)
        name = handoff.name.removesuffix('-handoff.json')
        evidence = handoff.parent / name
        result = read(evidence / 'result.json')
        manifest = work / 'recall' / name / 'private/manifest.json'
        compiled_manifest = evidence / 'private/manifest.json'
        working = work / Path(h['working_copy']).relative_to(WORK)
        files = repository_inventory(working)
        if (result['status'] != 'compiler_equivalence_observed' or not result['binaries_equal'] or result['integrity_errors']
                or not all(result[k] for k in ('upstream_unchanged','acquisition_unchanged','index_unchanged'))
                or not all(result['preprocessed_equal'].values()) or h['working_source_sha256'] != object_digest(files)
                or h['compiler_result_sha256'] != digest((evidence / 'result.json').read_bytes())
                or h['compiler_artifact_list_sha256'] != digest((evidence / 'artifact-hashes.json').read_bytes())
                or h['manifest_sha256'] != digest(manifest.read_bytes()) or manifest.stat().st_mode & 0o077
                or compiled_manifest.stat().st_mode & 0o077):
            raise ValueError('Compiler receipt, source copy or private manifest differs')
        targets = read(manifest)['targets']
        nonces = [m['token'] for t in targets for m in t['markers']]
        indexed = read(evidence / 'artifact-hashes.json')
        if (len(nonces) != h['markers'] or len(set(nonces)) != len(nonces) or used.intersection(nonces)
                or len(targets) != h['functions_marked'] or len(files) != h['working_source_count']
                or any(indexed['canary/sandbox/upstream/' + p] != sha for p, sha in files.items())):
            raise ValueError('Fresh marker or compiled input mismatch')
        for p in {t['path'] for t in targets}:
            if without_markers((working / p).read_bytes()) != (work / 'source' / p).read_bytes():
                raise ValueError('Marked source did not invert to the frozen original')
        used.update(nonces)
        copies.append({'copy_id': name, 'target_functions': len(targets), 'markers': len(nonces),
                       'working_files': len(files), 'compiler_receipts': len(list(evidence.glob('fresh-index-*.json')))
                       + sum(len(a['preprocessed']) + 1 for a in result['arms'].values())})
    return copies, used


def delivery(work: Path, contract: Path, method: dict):
    repo = work / 'source'
    _, reference, tasks = context(contract, repo)
    plan = read(work / 'session-plan.snapshot.json')
    expected = {k: v for k, v in reference.items() if k not in ('snapshot_sha256','snapshot_scope')}
    expected.update(repo_path=str(WORK / 'source'), plan_path=str(CONTRACT / 'public/evidence-plan.json'))
    if plan != dict(expected, snapshot_sha256=object_digest(expected), snapshot_scope=reference['snapshot_scope']):
        raise ValueError('Session snapshot does not match the resolved public plan')
    selection = read(work / 'audit-selection.json')
    sessions = observations(work)
    audit = selection['accepted_audit'] or {}
    if not audit.get('session_ids') or not set(audit['session_ids']) <= {s['session_id'] for s in sessions}:
        raise ValueError('Final author audit is not bound to an observed session')
    artifact = Path(audit['artifact']).relative_to(WORK)
    archived = read(work / artifact)
    if any(archived.get(k) != audit.get(k) for k in ('run_id','session_ids','files','calls','stream_status')):
        raise ValueError('Accepted source audit differs from the session receipt')
    task = BatchTask('offline-check', 'author', '', work / 'unused', work, '', repo_path=Path(plan['repo_path']))
    bind(task, plan, tasks)
    # Resolve source bytes on the host while preserving the exact snapshot used in claim IDs.
    task.repo_path, task.result_read_audit = repo, audit
    accepted = read(work / 'accepted-final.json')
    reviews = [read(p) for p in (work / 'reviews').glob('*/*/review.json')]
    if len(reviews) != int(method['review']):
        raise ValueError('Independent review summary missing or duplicated')
    projected = extract(task, tasks, accepted, reviews[0] if reviews else None)
    if method.get("validation_credits") is not None:
        from report_methods import scheduled_predictions
        scheduled_predictions(projected)
    if projected != read(work / 'final-projection.json'):
        raise ValueError('Independent prediction reconstruction differs')
    copies, nonces = compiler_copies(work)
    if bool(copies) != method['recall'] or sum(selection['reread_budget'].values()) > method['coverage_rereads']:
        raise ValueError('Compiler handoff or shared reread budget differs from recipe')
    for report in ('accepted-author.json', 'accepted-final.json'):
        text = (work / report).read_text()
        if 'READ_AUDIT_CANARY' in text or any(n in text for n in nonces):
            raise ValueError('Author marker leaked into the delivered report')
    recall = selection['recall']
    return projected, {'report_sha256': projected['report_sha256'], 'snapshot_sha256': plan['snapshot_sha256'],
                       'sessions': sessions, 'compiler_copies': copies, 'rereads': selection['reread_budget'],
                       'review_claims': len(reviews[0]['claims']) if reviews else 0,
                       'recall_status': recall.get('status'), 'recall_metrics': recall.get('metrics'),
                       'tested_controls': recall.get('controls'), 'unmarked_control_shortfall': (recall.get('selection') or {}).get('control_shortfall')}
