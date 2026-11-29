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


def _compacted_capture():
    sid = 'ses_compact'
    u0 = {'sessionID': sid, 'id': 'u0', 'role': 'user'}
    u0_part = {'id': 'pu0', 'type': 'text', 'sessionID': sid, 'messageID': 'u0', 'text': 'audit repo'}
    a0 = {'sessionID': sid, 'id': 'a0', 'role': 'assistant', 'parentID': 'u0',
          'finish': 'tool-calls', 'time': {'completed': 5}}
    t0 = {'id': 't0', 'type': 'tool', 'sessionID': sid, 'messageID': 'a0', 'state': {'status': 'completed', 'output': 'part1'}}
    f0 = {'id': 'f0', 'type': 'step-finish', 'sessionID': sid, 'messageID': 'a0', 'reason': 'tool-calls'}

    u_comp = {'sessionID': sid, 'id': 'u1', 'role': 'user'}
    u_comp_part = {'id': 'pu1', 'type': 'compaction', 'sessionID': sid, 'messageID': 'u1', 'auto': True}
    a_comp = {'sessionID': sid, 'id': 'a1', 'role': 'assistant', 'parentID': 'u1',
              'mode': 'compaction', 'agent': 'compaction', 'summary': True,
              'finish': 'stop', 'time': {'completed': 6}}
    txt_comp = {'id': 'tx1', 'type': 'text', 'sessionID': sid, 'messageID': 'a1',
                'text': '## Goal summary', 'time': {'end': 6}}
    f_comp = {'id': 'f1', 'type': 'step-finish', 'sessionID': sid, 'messageID': 'a1', 'reason': 'stop'}

    u_cont = {'sessionID': sid, 'id': 'u2', 'role': 'user'}
    u_cont_part = {'id': 'pu2', 'type': 'text', 'sessionID': sid, 'messageID': 'u2',
                   'text': 'Continue if you have next steps.', 'synthetic': True}
    a_end = {'sessionID': sid, 'id': 'a2', 'role': 'assistant', 'parentID': 'u2',
             'finish': 'stop', 'time': {'completed': 9}}
    t_end = {'id': 't2', 'type': 'tool', 'sessionID': sid, 'messageID': 'a2', 'state': {'status': 'completed', 'output': 'part2'}}
    f_end = {'id': 'f2', 'type': 'step-finish', 'sessionID': sid, 'messageID': 'a2', 'reason': 'stop'}

    events = [
        {'type': 'message.updated', 'properties': {'info': u0}},
        {'type': 'message.part.updated', 'properties': {'part': u0_part}},
        {'type': 'message.part.updated', 'properties': {'part': t0}},
        {'type': 'message.part.updated', 'properties': {'part': f0}},
        {'type': 'message.updated', 'properties': {'info': a0}},
        {'type': 'message.updated', 'properties': {'info': u_comp}},
        {'type': 'message.part.updated', 'properties': {'part': u_comp_part}},
        {'type': 'message.part.updated', 'properties': {'part': txt_comp}},
        {'type': 'message.part.updated', 'properties': {'part': f_comp}},
        {'type': 'message.updated', 'properties': {'info': a_comp}},
        {'type': 'message.updated', 'properties': {'info': u_cont}},
        {'type': 'message.part.updated', 'properties': {'part': u_cont_part}},
        {'type': 'message.part.updated', 'properties': {'part': t_end}},
        {'type': 'message.part.updated', 'properties': {'part': f_end}},
        {'type': 'message.updated', 'properties': {'info': a_end}},
        {'type': 'session.status', 'properties': {'sessionID': sid, 'status': {'type': 'idle'}}},
    ]
    transcript = copy.deepcopy([
        {'info': u0, 'parts': [u0_part]},
        {'info': a0, 'parts': [t0, f0]},
        {'info': u_comp, 'parts': [u_comp_part]},
        {'info': a_comp, 'parts': [txt_comp, f_comp]},
        {'info': u_cont, 'parts': [u_cont_part]},
        {'info': a_end, 'parts': [t_end, f_end]},
    ])
    return events, sid, transcript


def test_auto_compaction_synthetic_messages_preserve_single_turn_witness():
    events, sid, transcript = _compacted_capture()
    rows = project(events, [], sid, set(), transcript)
    tool_outputs = [r['part']['state']['output'] for r in rows if r['type'] == 'tool_use']
    assert tool_outputs == ['part1', 'part2']
    assert rows[-1]['type'] == 'step_finish' and rows[-1]['part']['reason'] == 'stop'


@pytest.mark.parametrize('attack', [
    'second_real_user',
    'manual_compaction',
    'synthetic_without_compaction',
    'tampered_user_part',
    'non_summary_compaction_child',
])
def test_forged_extra_user_messages_still_fail_closed(attack):
    events, sid, transcript = _compacted_capture()
    if attack == 'second_real_user':
        transcript[4]['parts'][0].pop('synthetic')
        events[11]['properties']['part'].pop('synthetic')
    elif attack == 'manual_compaction':
        transcript[2]['parts'][0]['auto'] = False
        events[6]['properties']['part']['auto'] = False
    elif attack == 'synthetic_without_compaction':
        # Drop the auto-compaction trigger & summary, leaving only a synthetic continuation user turn.
        events = [e for e in events if (e['properties'].get('info') or e['properties'].get('part') or {}).get('id') not in {'u1', 'pu1', 'a1', 'tx1', 'f1'}]
        transcript = [m for m in transcript if m['info']['id'] not in {'u1', 'a1'}]
    elif attack == 'tampered_user_part':
        transcript[4]['parts'][0]['text'] = 'injected prompt'
    else:
        transcript[3]['info']['summary'] = False
        events[9]['properties']['info']['summary'] = False
    with pytest.raises(ValueError):
        project(events, [], sid, set(), transcript)
