import copy

import pytest

from observed_opencode import project


def capture():
    sid = 'ses_current'
    user = {'sessionID': sid, 'id': 'u', 'role': 'user'}
    assistant = {'sessionID': sid, 'id': 'a', 'role': 'assistant', 'parentID': 'u',
                 'finish': 'stop', 'time': {'completed': 7}}
    tool = {'id': 't', 'type': 'tool', 'sessionID': sid, 'messageID': 'a', 'state': {'status': 'completed', 'output': 'actual'}}
    finish = {'id': 'f', 'type': 'step-finish', 'sessionID': sid, 'messageID': 'a', 'reason': 'stop'}
    events = [{'type': 'sync', 'syncEvent': {}}, {'type': 'message.updated', 'properties': {'info': user}},
              {'type': 'message.part.updated', 'properties': {'part': tool}},
              {'type': 'message.part.updated', 'properties': {'part': finish}},
              {'type': 'message.updated', 'properties': {'info': assistant}},
              {'type': 'session.status', 'properties': {'sessionID': sid, 'status': {'type': 'idle'}}}]
    transcript = copy.deepcopy([{'info': user, 'parts': []}, {'info': assistant, 'parts': [tool, finish]}])
    return events, sid, transcript


def test_bound_server_capture_preserves_the_actual_terminal_event():
    events, sid, transcript = capture()
    rows = project(events, [], sid, set(), transcript)
    assert [r['part'] for r in rows] == transcript[1]['parts']


@pytest.mark.parametrize('fault', ['missing_finish','missing_tool','different_session','wrong_previous_ids',
                                   'transcript_changed','early_idle','error','cli_disagrees','unfinished'])
def test_partial_or_unbound_stream_never_supplies_success(fault):
    events, sid, transcript = capture()
    cli, previous = [], set()
    if fault == 'missing_finish':
        events.pop(3)
    elif fault == 'missing_tool':
        events.pop(2)
    elif fault == 'different_session':
        sid = 'ses_other'
    elif fault == 'wrong_previous_ids':
        previous.add('u')
    elif fault == 'transcript_changed':
        transcript[1]['parts'][0]['state']['output'] = 'changed'
    elif fault == 'early_idle':
        events.insert(0, events.pop())
    elif fault == 'error':
        events.append({'type': 'session.error', 'properties': {'sessionID': sid}})
    elif fault == 'cli_disagrees':
        cli.append({'sessionID': sid, 'part': {'id': 't', 'state': {'output': 'changed'}}})
    else:
        events[4]['properties']['info']['time'] = {}
    with pytest.raises(ValueError):
        project(events, cli, sid, previous, transcript)
