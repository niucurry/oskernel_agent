import json
import time

import pytest

from local_run import accounting
from report_contract import write_json
from study import summarize
from oskernel_agent.engines.request_budget import RequestBudget
from oskernel_agent.engines.request_recorder import completion_summary, parse_stream


@pytest.fixture
def arm(tmp_path):
    directory = tmp_path / 'author'
    budget = RequestBudget.create(directory / 'budget.jsonl', {'version':1, 'budget_id':'free-test',
        'max_requests': 2, 'max_total_tokens': 250, 'expires_at': time.time()+60,
        'models': {'fixture':{'max_prompt_tokens': 100, 'max_completion_tokens':10, 'bound_basis':'test input'}}})
    body = {'model':'fixture','max_tokens':10}
    budget.reserve(body, 'one')
    write_json(tmp_path/'rehearsal-design.json', {'methods':[{'id':'author','implementation_sha256':'test'}],
               'units':[{'id':'one'}]})
    write_json(tmp_path/'proposal.json', {'contract':'unused'})
    return directory, budget, body


def test_pending_and_damaged_artifacts_are_still_reported(arm):
    directory, budget, _ = arm
    (directory/'run').mkdir()
    (directory/'run/result.json').write_bytes(b'{')
    row = summarize('author', directory.parent, 'rehearsal', directory, budget, .4, False)
    assert row['status'] == 'failed' and row['predictions'] == {} and row['problems']
    assert not row['request_ledger_complete'] and row['charged_including_reserved'] == 110
    assert len(row['requests']) == 1 and row['requests'][0]['usage'] is None
    assert (directory/'usage.json').is_file()


def test_plain_receipts_model_and_nested_reasoning(arm):
    directory, budget, body = arm
    usage = {'prompt_tokens':4, 'completion_tokens':7,'total_tokens':11, 'completion_tokens_details':{'reasoning_tokens':3}}
    budget.settle('one',usage,'http_200')
    (directory/'requests.jsonl').write_text(json.dumps({'seq':1, 'body':body})+'\n')
    (directory/'responses.jsonl').write_text(json.dumps({'seq':1, 'forwarded':True, 'status':200, 'budget_request_id':'one',
            'returned_models':['fixture-v1'], 'usage':usage})+'\n')
    actual = accounting(directory,budget)
    assert actual['ledger_complete'] and actual['charged_tokens'] == 11
    assert actual['requests'][0]['usage']['reasoning_tokens'] == 3
    assert actual['requests'][0]['returned_models'] == ['fixture-v1']
    assert completion_summary({})['returned_models'] == []
    assert parse_stream(b'data: {"model":"x"}\ndata: {"model":"y"}\n')['returned_models'] == ['x','y']
