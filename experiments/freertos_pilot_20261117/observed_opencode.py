#!/usr/bin/python3
"""Local pilot transport. Witness OpenCode /event before invoking the attached CLI."""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import quote

NATIVE = '/opt/pilot/native'
EVENTS = {'step-start': 'step_start', 'step-finish': 'step_finish', 'tool': 'tool_use',
          'text': 'text', 'reasoning': 'reasoning'}


def subject_mounts(args: list[str], directory: Path) -> tuple[list[str], Path | None]:
    """Only the current subject's source, public attachment, session and output are visible."""
    if 'PILOT_VENV' not in os.environ:
        return [], None
    project = Path('/home/niu/agent')
    work = Path('/tmp/freertos-pilot')
    repo = Path(os.environ['OSKERNEL_AGENT_REPO_PATH']).resolve()
    if not (repo == work / 'source' or repo.relative_to(work).match('recall/*/copy/repo')):
        raise ValueError('Unexpected subject source directory')
    cmd = ['/usr/bin/bwrap', '--unshare-all', '--share-net', '--die-with-parent', '--cap-drop', 'ALL',
           '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--tmpfs', '/home/niu']
    for name in ('/usr','/bin','/lib','/lib64','/etc/ld.so.cache','/etc/alternatives','/etc/passwd','/etc/group',
                 str(project / 'src'), os.environ['PILOT_VENV'], os.environ['PILOT_DEPS'], os.environ['PILOT_USER_SITE'], NATIVE, str(repo)):
        cmd.extend(['--ro-bind', name, name])
    for index, arg in enumerate(args):
        if arg == '--file':
            attachment = Path(args[index+1]).resolve()
            if not (attachment == work / 'public-premises.txt' or attachment.relative_to(work).match('recall/*/inputs/0-public-premises.txt')):
                raise ValueError('Unexpected subject attachment')
            cmd.extend(['--ro-bind', str(attachment), str(attachment)])
    for key in ('XDG_DATA_HOME','XDG_STATE_HOME','XDG_CONFIG_HOME'):
        path = Path(os.environ[key]).resolve()
        rel = path.relative_to(work)
        if not (rel.parts[0] == 'sessions' or (rel.parts[0] == 'recall' and rel.parts[2] in ('opencode-data','forks'))):
            raise ValueError('Unexpected subject session home')
        cmd.extend(['--bind', str(path), str(path)])
    temporary = Path(os.environ.get('TMPDIR', '/tmp')).resolve()
    if temporary != Path('/tmp'):
        temporary.relative_to('/tmp')
        cmd.extend(['--dir', str(temporary)])
    output = None
    if 'probe' not in args[args.index('--agent')+1]:
        output = Path(os.environ['OSKERNEL_AGENT_OUTPUT_PATH']).resolve().parent
        if output != work / 'author' and not output.is_relative_to(work / 'reviews'):
            raise ValueError('Unexpected subject output directory')
        stage = directory / 'outputs'
        stage.mkdir(mode=0o700)
        cmd.extend(['--bind', str(stage), str(output)])
    cmd.extend(['--chdir', os.getcwd()])
    (directory / 'subject-mounts.json').write_text(json.dumps(cmd, ensure_ascii=False))
    return cmd, output


def project(events: list, cli: list, session: str, previous_ids: set[str], transcript: list) -> list:
    if any(row['sessionID'] != session for row in cli):
        raise ValueError('CLI event belongs to a different session')
    user_messages, assistants, parts, user_parts = set(), {}, {}, {}
    idle = -1
    for index, event in enumerate(events):
        kind = event['type']
        if kind not in ('message.updated', 'session.error', 'session.status', 'message.part.updated'):
            continue
        data = event['properties']
        if kind == 'message.updated':
            info = data['info']
            if info['sessionID'] != session:
                continue
            if info['role'] == 'user':
                user_messages.add(info['id'])
            elif info['role'] == 'assistant':
                assistants[info['id']] = info
        elif kind == 'session.error' and data.get('sessionID') == session:
            raise ValueError('Observed session error')
        elif kind == 'session.status' and data['sessionID'] == session and data['status']['type'] == 'idle':
            idle = index
        elif kind == 'message.part.updated':
            part = data['part']
            if part['sessionID'] != session:
                continue
            if part['messageID'] in user_messages or part.get('type') == 'compaction' or part.get('synthetic') is True:
                user_parts.setdefault(part['messageID'], {})[part['id']] = part
            if part['type'] not in EVENTS:
                continue
            if part['type'] == 'tool' and part['state']['status'] not in ('completed', 'error'):
                continue
            if part['type'] in ('text', 'reasoning') and not part.get('time', {}).get('end'):
                continue
            parts[part['id']] = (index, part)
    if (not user_messages or not assistants or
            any(a.get('parentID') not in user_messages or a.get('error') or not a.get('time', {}).get('completed')
                for a in assistants.values())):
        raise ValueError('Unbound or unfinished assistant messages')
    after_ids = {m['info']['id'] for m in transcript}
    if (not previous_ids <= after_ids or after_ids - previous_ids != user_messages | set(assistants)
            or any(m['info']['sessionID'] != session for m in transcript)):
        raise ValueError('Session transcript delta does not match the new user and assistant messages')
    if len(user_messages) != 1:
        # OpenCode auto-compaction injects paired synthetic user messages inside a single run:
        # (1) a compaction trigger with parts=[{type:"compaction", auto:True}] answered only by
        #     mode="compaction" summary=True assistant message(s), followed by
        # (2) a synthetic continuation prompt with parts=[{type:"text", synthetic:True}].
        # Exactly one primary user message must remain; any forged or unpaired user turn fails closed.
        transcript_by_id = {m['info']['id']: m for m in transcript}
        new_order = [m['info']['id'] for m in transcript if m['info']['id'] not in previous_ids]
        primary_users, compaction_users, continuation_users = [], set(), set()
        compaction_summaries_seen = 0
        for mid in new_order:
            if mid in assistants:
                a = assistants[mid]
                if a.get('parentID') in compaction_users and a.get('mode') == 'compaction' and a.get('summary') is True:
                    compaction_summaries_seen += 1
                continue
            if mid not in user_messages:
                continue
            t_parts = transcript_by_id[mid].get('parts') or []
            e_parts = list((user_parts.get(mid) or {}).values())
            live_matches_stored = (
                bool(t_parts)
                and {p['id']: p for p in e_parts} == {p['id']: p for p in t_parts}
            )
            if live_matches_stored and all(p.get('type') == 'compaction' and p.get('auto') is True for p in t_parts):
                children = [a for a in assistants.values() if a.get('parentID') == mid]
                if not children or any(a.get('mode') != 'compaction' or a.get('summary') is not True for a in children):
                    raise ValueError('Unbound or unfinished assistant messages')
                compaction_users.add(mid)
            elif (live_matches_stored
                  and compaction_summaries_seen > len(continuation_users)
                  and all(p.get('type') == 'text' and p.get('synthetic') is True for p in t_parts)):
                continuation_users.add(mid)
            else:
                primary_users.append(mid)
        if len(primary_users) != 1 or not compaction_users:
            raise ValueError('Unbound or unfinished assistant messages')
    selected = [(i, p) for i, p in sorted(parts.values(), key=lambda v: v[0]) if p['messageID'] in assistants]
    projected = [{'type': EVENTS[p['type']], 'sessionID': session, 'part': p} for _, p in selected]
    part_by_id = {p['id']: p for _, p in selected}
    stored = {p['id']: p for m in transcript if m['info']['id'] in assistants for p in m['parts'] if p['type'] in EVENTS}
    if stored != part_by_id or any(m['info'] != assistants[m['info']['id']] for m in transcript if m['info']['id'] in assistants):
        raise ValueError('Live subscription and final host message parts differ')
    if any(row.get('type') == 'error' or row.get('part') != part_by_id.get((row.get('part') or {}).get('id')) for row in cli):
        raise ValueError('CLI evidence disagrees with independent event subscription')
    finishes = [(i, p) for i, p in selected if p['type'] == 'step-finish']
    if (len(finishes) != len(assistants) or {p['messageID'] for _, p in finishes} != set(assistants)
            or any(p['reason'] != assistants[p['messageID']].get('finish') for _, p in finishes)
            or idle <= max(i for i, _ in selected) or finishes[-1][1]['reason'] not in ('stop', 'length', 'content-filter')):
        raise ValueError('No matching terminal assistant, step finish and subsequent idle event')
    return projected


def observe(args: list[str], directory: Path) -> int:
    events, read_errors = [], []
    ready = threading.Event()
    idle_seen = threading.Event()
    server_out = directory / 'serve.stdout'
    prefix, output = subject_mounts(args, directory)
    with server_out.open('xb') as out, (directory / 'serve.stderr').open('xb') as err:
        server = subprocess.Popen([*prefix, NATIVE, 'serve', '--hostname', '127.0.0.1', '--port', '0'], stdin=subprocess.DEVNULL,
                                  stdout=out, stderr=err)
    thread = None
    result = {'status': 'unverified', 'cli_returncode': None}
    raw = b''
    try:
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            match = re.search(rb'server listening on http://127\.0\.0\.1:(\d+)', server_out.read_bytes())
            if match:
                break
            if server.poll() is not None:
                raise RuntimeError('Local OpenCode server exited before binding')
            time.sleep(.03)
        else:
            raise RuntimeError('Local OpenCode server did not become ready')
        port = int(match[1])

        def collect():
            connection = http.client.HTTPConnection('127.0.0.1', port, timeout=30)
            try:
                connection.request('GET', '/global/event', headers={'Accept': 'text/event-stream'})
                response = connection.getresponse()
                if response.status != 200 or not response.getheader('Content-Type', '').startswith('text/event-stream'):
                    raise ValueError('Event endpoint unavailable')
                with (directory / 'events.jsonl').open('xb') as log:
                    for line in response:
                        if not line.startswith(b'data: '):
                            continue
                        envelope = json.loads(line[6:])
                        value = envelope['payload']
                        log.write(line[6:])
                        log.flush()
                        events.append(value)
                        if value['type'] == 'server.connected':
                            ready.set()
                        if value['type'] == 'session.status' and value['properties']['status']['type'] == 'idle':
                            idle_seen.set()
            except (OSError, ValueError, http.client.HTTPException) as exc:
                read_errors.append(type(exc).__name__)
            finally:
                connection.close()

        thread = threading.Thread(target=collect, daemon=True)
        thread.start()
        if not ready.wait(8):
            raise RuntimeError('No independent event subscription before dispatch')
        def api(method, path):
            connection = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
            try:
                connection.request(method, path + '?directory=' + quote(os.getcwd(), safe=''),
                                   body=b'{}' if method == 'POST' else None, headers={'Content-Type': 'application/json'})
                response = connection.getresponse()
                if response.status != 200:
                    raise ValueError('Session API HTTP ' + str(response.status))
                return json.loads(response.read())
            finally:
                connection.close()

        requested = args[args.index('--session')+1] if '--session' in args else None
        session = (api('GET', '/session/' + requested) if requested else api('POST', '/session'))['id']
        if not re.fullmatch(r'ses_[A-Za-z0-9]+', session) or requested and session != requested:
            raise ValueError('Server returned an unexpected session ID')
        messages_path = '/session/' + session + '/message'
        previous_ids = {row['info']['id'] for row in api('GET', messages_path)}
        binding = [] if requested else ['--session', session]
        result.update(bound_session=session, previous_message_ids=sorted(previous_ids))
        cli = subprocess.run([*prefix, NATIVE, 'run', '--attach', f'http://127.0.0.1:{port}', '--dir', os.getcwd(), *binding, *args[1:]],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        raw = cli.stdout
        (directory / 'cli.stdout').write_bytes(raw)
        (directory / 'cli.stderr').write_bytes(cli.stderr)
        result['cli_returncode'] = cli.returncode
        if cli.returncode != 0 or not idle_seen.wait(4) or read_errors:
            raise RuntimeError('Incomplete CLI or event stream')
        lines = [json.loads(line) for line in raw.splitlines() if line.strip()]
        transcript = api('GET', messages_path)
        (directory / 'transcript.json').write_text(json.dumps(transcript, ensure_ascii=False))
        projected = project(events.copy(), lines, session, previous_ids, transcript)
        compaction_cycles = sum(
            1 for m in transcript
            if m['info']['id'] not in previous_ids
            and m['info']['role'] == 'user'
            and any(p.get('type') == 'compaction' and p.get('auto') is True for p in (m.get('parts') or []))
        )
        result.update(status='matched', session_id=session, cli_events=len(lines), witnessed_events=len(projected),
                      witnessed_tool_events=sum(r['type'] == 'tool_use' for r in projected),
                      compaction_cycles=compaction_cycles,
                      final_reason=[r['part']['reason'] for r in projected if r['type'] == 'step_finish'][-1])
        sys.stdout.buffer.write(b''.join(json.dumps(r, ensure_ascii=False).encode() + b'\n' for r in projected))
        return 0
    except (KeyError, TypeError, ValueError, OSError, RuntimeError) as exc:
        result['failure'] = f'{type(exc).__name__}: {exc}'
        sys.stdout.buffer.write(raw)
        print(result['failure'], file=sys.stderr)
        return 1
    finally:
        server.terminate()
        try:
            server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
        if thread:
            thread.join(timeout=2)
        if output is not None:
            for artifact in (directory / 'outputs').iterdir():
                if not artifact.is_file() or artifact.is_symlink():
                    raise ValueError('Unexpected subject output type')
                shutil.copyfile(artifact, output / artifact.name)
        result['files'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in directory.iterdir() if p.is_file()}
        (directory / 'observation.json').write_text(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    if sys.argv[1:2] != ['run'] or '--format' not in sys.argv or sys.argv[sys.argv.index('--format')+1] != 'json':
        sys.exit('Observed pilot requires OpenCode run --format json')
    home = Path('/tmp/freertos-pilot/observer') / uuid.uuid4().hex
    home.mkdir(mode=0o700, parents=True)
    sys.exit(observe(sys.argv[1:], home))
