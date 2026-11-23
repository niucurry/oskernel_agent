"""Check public task material against the actual tool-enabled model inputs."""
from __future__ import annotations

import json
import re

from oskernel_agent.analysis.execution_evidence import object_digest


def public_inputs(requests: list[dict], plan: dict, premises: str, review_payloads: tuple[dict, ...] = ()) -> list[dict]:
    rows = []
    plan_json = json.dumps({k: plan[k] for k in ('plan_id', 'plan_sha256', 'items')}, ensure_ascii=False)
    for request in requests:
        body = request['body']
        if not body.get('tools'):
            continue
        parts = []
        for message in body['messages']:
            if message['role'] != 'user':
                continue
            content = message['content']
            parts.extend([content] if isinstance(content, str) else
                         [p['text'] for p in content if p.get('type') == 'text'])
        text = '\n'.join(parts)
        role = 'review' if '待核对数据：' in text else 'author' if 'PILOT_OUTPUT=' in text else 'auxiliary'
        attached = []
        for part in parts:
            if not re.search(r'<path>[^\n<>]*/(?:\d+-)?public-premises\.txt</path>', part):
                continue
            lines = re.findall(r'^(\d+):(?: ([^\n]*))?$', part, re.M)
            if [int(n) for n, _ in lines] == list(range(1, len(lines)+1)):
                attached.append([line for _, line in lines])
        expected = premises.splitlines()
        review_input = None
        if role == 'review':
            review_input = any(json.dumps(p, ensure_ascii=False) in text for p in review_payloads)
        rows.append({'sequence': request['seq'], 'role': role,
                     'premises_exact_lines': expected in attached,
                     'premises_lines_sha256': object_digest(expected),
                     'plan_json_exact': plan_json in text if role == 'author' else None,
                     'review_payload_exact': review_input,
                     'scopes_present': sum(i['scope'] in text for i in plan['items']) if role == 'author' else None})
    return rows
