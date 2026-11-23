"""Persistent evaluator request reservations, opt-in at one HTTP egress boundary.

Token bounds are supplied by the evaluator for the chosen provider/model. The
gate can bound dispatch only when those bounds and provider usage are reliable;
it cannot enforce a provider's billing implementation. Unknown usage keeps the
full reservation, and an observed bound violation prevents further dispatch.
"""

from __future__ import annotations

import json
import os
import time
from contextlib import contextmanager
from pathlib import Path

from ..analysis.execution_evidence import object_digest, parse_json


class BudgetRefused(RuntimeError):
    """No upstream request may be made after this exception."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _integer(value: object, minimum: int = 0) -> bool:
    return type(value) is int and value >= minimum


def validate_policy(policy: dict) -> None:
    _require(isinstance(policy, dict) and type(policy.get('version')) is int and policy['version'] == 1,
             '预算策略 version 必须为 1')
    _require(isinstance(policy.get('budget_id'), str) and bool(policy['budget_id'].strip()), '须指定 budget_id')
    _require(_integer(policy.get('max_requests')) and _integer(policy.get('max_total_tokens')), '预算必须为非负整数')
    _require(type(policy.get('expires_at')) in (int, float) and 0 < policy['expires_at'] < 1e12, '预算到期时间无效')
    models = policy.get('models')
    _require(isinstance(models, dict) and bool(models), '须固定允许的模型及用量上界')
    for model, bounds in models.items():
        _require(isinstance(model, str) and model.strip() and isinstance(bounds, dict), '模型预算无效')
        _require(_integer(bounds.get('max_prompt_tokens'), 1) and _integer(bounds.get('max_completion_tokens'), 1),
                 '每个模型须有可靠的输入和输出 token 上界')
        _require(isinstance(bounds.get('bound_basis'), str) and bool(bounds['bound_basis'].strip()),
                 '须说明上界依据；本模块不推测 tokenizer 或价格')


class RequestBudget:
    """Append-only journal, locked and fsynced before returning a reservation.

    The hash chain detects accidental edits, not a malicious same-UID writer.
    Linux flock serializes threads and processes opening the same journal. Do
    not replace/truncate the journal or point nested proxies to the same budget.
    """

    def __init__(self, path: Path, policy_sha256: str, *, clock=time.time):
        self.path = path.resolve()
        self.policy_sha256 = policy_sha256
        self.clock = clock
        self.snapshot()  # Open existing only; no implicit reset on missing data.

    @classmethod
    def create(cls, path: Path, policy: dict, *, clock=time.time) -> 'RequestBudget':
        validate_policy(policy)
        path.parent.mkdir(parents=True, exist_ok=True)
        policy_sha = object_digest(policy)
        event = {'type': 'policy', 'policy': policy, 'previous': None}
        event['sha256'] = object_digest(event)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(json.dumps(event, ensure_ascii=False) + '\n')
            handle.flush()
            os.fsync(handle.fileno())
        return cls(path, policy_sha, clock=clock)

    @contextmanager
    def _locked(self):
        import fcntl
        # r+ never creates a replacement for a deleted or missing journal.
        with self.path.open('r+', encoding='utf-8') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                data = handle.read()
                _require(data.endswith('\n'), '预算账本不完整，拒绝丢弃尾部或重置')
                events = [parse_json(line) for line in data.splitlines()]
                previous = None
                for event in events:
                    _require(isinstance(event, dict) and event.get('previous') == previous, '预算账本链断裂')
                    current = event.get('sha256')
                    _require(current == object_digest({k: v for k, v in event.items() if k != 'sha256'}),
                             '预算账本内容发生变化')
                    previous = current
                _require(bool(events) and events[0].get('type') == 'policy', '预算账本缺少固定策略')
                validate_policy(events[0]['policy'])
                _require(object_digest(events[0]['policy']) == self.policy_sha256, '预算策略与预期版本不匹配')
                yield handle, events
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)

    def _append(self, handle, events: list[dict], event: dict) -> None:
        event = dict(event, previous=events[-1]['sha256'])
        event['sha256'] = object_digest(event)
        handle.seek(0, os.SEEK_END)
        handle.write(json.dumps(event, ensure_ascii=False, allow_nan=False) + '\n')
        handle.flush()
        os.fsync(handle.fileno())
        events.append(event)

    @staticmethod
    def _state(events: list[dict]) -> dict:
        reservations = {}
        denied = 0
        for event in events[1:]:
            kind = event.get('type')
            request_id = event.get('request_id')
            if kind == 'reserved':
                _require(request_id not in reservations, '预算请求标识重复')
                reservations[request_id] = dict(event, state='pending', charged_tokens=event['reserved_tokens'])
            elif kind == 'settled':
                _require(request_id in reservations and reservations[request_id]['state'] == 'pending',
                         '预算结算缺少预留或重复结算')
                reservations[request_id].update(state=event['state'], charged_tokens=event['charged_tokens'],
                                                usage=event['usage'], outcome=event['outcome'])
            elif kind == 'denied':
                denied += 1
            else:
                raise ValueError('预算账本包含未知事件')
        policy = events[0]['policy']
        return {'policy': policy, 'reservations': reservations, 'requests_used': len(reservations),
                'charged_tokens': sum(r['charged_tokens'] for r in reservations.values()),
                'denied_requests': denied, 'halted': any(r['state'] == 'bound_violation' for r in reservations.values())}

    def snapshot(self) -> dict:
        with self._locked() as (_, events):
            state = self._state(events)
            return dict(state, policy_sha256=self.policy_sha256, journal_sha256=events[-1]['sha256'])

    def reserve(self, payload: dict, request_id: str) -> str:
        _require(isinstance(request_id, str) and bool(request_id.strip()) and len(request_id) <= 200,
                 '预算请求标识无效')
        with self._locked() as (handle, events):
            state = self._state(events)
            policy = state['policy']
            reason = None
            model = payload.get('model') if isinstance(payload, dict) else None
            bounds = policy['models'].get(model) if isinstance(model, str) else None
            outputs = [payload[k] for k in ('max_tokens', 'max_completion_tokens')
                       if isinstance(payload, dict) and k in payload]
            if request_id in state['reservations']:
                reason = 'duplicate_request_id'
            elif state['halted']:
                reason = 'previous_bound_violation'
            elif self.clock() >= policy['expires_at']:
                reason = 'budget_expired'
            elif bounds is None:
                reason = 'model_not_allowed'
            elif (not outputs or any(not _integer(v, 1) for v in outputs)
                  or len(set(outputs)) != 1 or outputs[0] > bounds['max_completion_tokens']):
                reason = 'invalid_output_limit'
            elif any(type(payload.get(k, 1)) is not int or payload.get(k, 1) != 1
                     for k in ('n', 'best_of')):
                reason = 'multiple_completions_not_allowed'
            else:
                reserve = bounds['max_prompt_tokens'] + outputs[0]
                if state['requests_used'] >= policy['max_requests']:
                    reason = 'request_budget_exhausted'
                elif state['charged_tokens'] + reserve > policy['max_total_tokens']:
                    reason = 'token_budget_exhausted'
            if reason:
                self._append(handle, events, {'type': 'denied', 'request_id': request_id,
                                             'reason': reason, 'time': self.clock()})
                raise BudgetRefused(reason)
            self._append(handle, events, {'type': 'reserved', 'request_id': request_id,
                'model': model, 'request_sha256': object_digest(payload),
                'max_prompt_tokens': bounds['max_prompt_tokens'], 'max_completion_tokens': outputs[0],
                'reserved_tokens': reserve, 'time': self.clock()})
        return request_id

    def settle(self, request_id: str, usage: dict | None, outcome: str) -> None:
        _require(isinstance(outcome, str) and bool(outcome), '须声明请求结果类型')
        with self._locked() as (handle, events):
            state = self._state(events)
            reservation = state['reservations'].get(request_id)
            _require(reservation is not None and reservation['state'] == 'pending', '请求未预留或已经结算')
            valid = (isinstance(usage, dict) and all(_integer(usage.get(k)) for k in
                     ('prompt_tokens', 'completion_tokens', 'total_tokens'))
                     and usage['prompt_tokens'] + usage['completion_tokens'] == usage['total_tokens'])
            if valid:
                bounded = (usage['prompt_tokens'] <= reservation['max_prompt_tokens']
                           and usage['completion_tokens'] <= reservation['max_completion_tokens'])
                status = 'known' if bounded else 'bound_violation'
                charged = usage['total_tokens']
                # Keep only counters, never arbitrary provider text or secrets.
                stored_usage = {k: usage[k] for k in ('prompt_tokens', 'completion_tokens', 'total_tokens')}
            else:
                status, charged, stored_usage = 'unknown', reservation['reserved_tokens'], None
            self._append(handle, events, {'type': 'settled', 'request_id': request_id,
                'state': status, 'charged_tokens': charged, 'usage': stored_usage,
                'outcome': outcome, 'time': self.clock()})
