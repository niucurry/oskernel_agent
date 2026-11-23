"""Loopback integration fixture. Planted predictions are independent of the private oracle."""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from oskernel_agent.analysis.recall_probe import PROBE_TAG
from report_contract import HEAP, PREFIX


def message_text(message: dict) -> str:
    value = message.get('content')
    parts = [value] if isinstance(value, str) else [p['text'] for p in (value or [])
                                                   if isinstance(p, dict) and isinstance(p.get('text'), str)]
    decoded = []
    for text in parts:
        if message.get('role') == 'user' and text.startswith('"') and text.endswith('"'):
            try:
                quoted = json.loads(text)
                if isinstance(quoted, str):
                    text = quoted
            except ValueError:
                pass
        decoded.append(text)
    return '\n'.join(decoded)


class Script:
    def __init__(self, tasks, plan):
        self.tasks, self.plan = tasks, plan
        self.calls = []

    def answer(self, body: dict) -> tuple[dict, str]:
        messages = body['messages']
        users = '\n'.join(message_text(m) for m in messages if m['role'] == 'user')
        tools = '\n'.join(message_text(m) for m in messages if m['role'] == 'tool')
        names = [t['function']['name'] for t in body.get('tools', [])]
        latest = message_text(messages[-1])
        if any('You are a title generator.' in message_text(m) for m in messages if m['role'] == 'system'):
            self.calls.append('title')
            return {'content': 'FreeRTOS 先导联调'}, 'stop'
        if PROBE_TAG in latest:
            if names:
                raise ValueError('Probe has tools')
            # A deliberate refusal to recall. Never read a manifest or fill in random values.
            answers = {qid: 'UNKNOWN' for qid in re.findall(r'(q\d+)：', latest)}
            self.calls.append('probe')
            return {'content': json.dumps({'answers': answers})}, 'stop'
        review = '待核对数据：' in users
        role = 'review' if review else 'author'
        self.calls.append(role)
        if '[完成] 报告已保存到 ' in tools:
            return {'content': '已提交。'}, 'stop'
        if not re.search(r'^\s*409 \| ', tools, re.M):
            suffix = '_read_file'
            args = {'path': HEAP, 'start_line': 348, 'end_line': 410}
        else:
            quotes = {int(n): line for n, line in re.findall(r'^\s*(\d+) \| ([^\n]*)', tools, re.M)}
            evidence = [{'evidence_id': name, 'ref': f'{HEAP}:{n}', 'quote': quotes[n]}
                        for name, n in [('vPortFree', 353), ('xPortGetFreeHeapSize', 409)]]
            if review:
                match = re.search(r'将 JSON 用 write_report 写到 (\S+?)。', users)
                if not match:
                    raise ValueError('No review delivery path')
                output = match.group(1)
                start = users.index('待核对数据：') + len('待核对数据：')
                payload, _ = json.JSONDecoder().raw_decode(users[start:].lstrip())
                report = {'reviews': [{'claim_id': c['id'], 'verdict': 'supported', 'reason': '预设联调复核响应。',
                                       'evidence': [{k: v for k, v in e.items() if k != 'evidence_id'} for e in evidence],
                                       'suggested_correction': ''} for c in payload['claims']]}
            else:
                match = re.search(r'PILOT_OUTPUT=(/[^\s]+)', users)
                if not match:
                    raise ValueError('No author delivery path')
                output = match.group(1)
                rows = []
                for t, item in zip(self.tasks, self.plan['items'], strict=True):
                    case = t['scenario_id']
                    decision = {'heap_free_null': 'false', 'heap_oversize': 'true'}.get(case, 'unknown')
                    rows.append({'item_id': t['id'], 'statement': PREFIX[decision] + t['statement'],
                                 'scope': item['scope'], 'conditions': [t['conditions']], 'validation_need': 'execution',
                                 'assessment': 'insufficient' if decision == 'unknown' else 'source_supported',
                                 'counterevidence': [], 'limitations': '联调脚本的预定响应。',
                                 'missing_evidence': [e['id'] for e in item['evidence']] if decision == 'unknown' else [],
                                 'evidence': evidence if case == 'heap_free_null' else []})
                modules = [{"name": name, "summary": description,
                            "item_ids": [q["id"] for q in self.tasks if q["scenario_id"].startswith(prefix)]}
                           for name, description, prefix in [
                               ("队列", "核对消息入队、出队和查看路径。", "queue"),
                               ("信号量", "核对获取和释放的可见状态。", "binary"),
                               ("堆管理", "核对内存申请、释放与堆余量。", "heap"),
                               ("任务调度", "核对任务间交接。", "scheduler")]]
                report = {'evaluation_claims': rows, 'modules': modules}
            suffix, args = '_write_report', {'output_path': output, 'content': json.dumps(report, ensure_ascii=False)}
        name, = [n for n in names if n.endswith(suffix)]
        return {'content': None, 'tool_calls': [{'index': 0, 'id': 'call_' + str(len(messages)), 'type': 'function',
                 'function': {'name': name, 'arguments': json.dumps(args, ensure_ascii=False)}}]}, 'tool_calls'


def start(script: Script):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            try:
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                message, reason = script.answer(body)
            except (KeyError, ValueError, TypeError) as exc:
                self.send_error(400, type(exc).__name__ + ' in fixture')
                return
            usage = {'prompt_tokens': 100, 'completion_tokens': 10, 'total_tokens': 110}
            message = dict(message, role='assistant')
            self.send_response(200)
            if body.get('stream'):
                self.send_header('Content-Type', 'text/event-stream')
                self.end_headers()
                for delta, end, used in ((message, None, {}), ({}, reason, {'usage': usage})):
                    chunk = dict(id='local', object='chat.completion.chunk', created=1, model='scripted',
                                 choices=[{'index': 0, 'delta': delta, 'finish_reason': end}], **used)
                    self.wfile.write(('data: ' + json.dumps(chunk) + '\n\n').encode())
                self.wfile.write(b'data: [DONE]\n\n')
            else:
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({'choices': [{'index': 0, 'message': message, 'finish_reason': reason}],
                                             'usage': usage}).encode())

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
