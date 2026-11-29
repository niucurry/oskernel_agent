"""Connect the isolated OpenCode process to the evaluator's single budgeted chat socket."""
from __future__ import annotations

import http.client
import json
import socket
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def _msg_text(msg: dict) -> str:
    content = msg.get('content')
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return '\n'.join(
            p.get('text', '') for p in content
            if isinstance(p, dict) and isinstance(p.get('text'), str)
        )
    return ''


def _is_title_request(payload: dict) -> bool:
    return any(
        m.get('role') == 'system' and 'You are a title generator.' in _msg_text(m)
        for m in (payload.get('messages') or []) if isinstance(m, dict)
    )


def _report_already_written(payload: dict) -> bool:
    return any(
        m.get('role') == 'tool' and '[完成] 报告已保存到 ' in _msg_text(m)
        for m in (payload.get('messages') or []) if isinstance(m, dict)
    )


def _is_write_report_tool(tool: object) -> bool:
    if not isinstance(tool, dict):
        return False
    fn = tool.get('function')
    name = str(fn.get('name') or '') if isinstance(fn, dict) else ''
    return name == 'write_report' or name.endswith('_write_report')


def _append_wrapup_notice(payload: dict, notice: str) -> None:
    msgs = payload.get('messages')
    if not isinstance(msgs, list) or not msgs:
        return
    last = msgs[-1]
    if not isinstance(last, dict):
        return
    content = last.get('content')
    if isinstance(content, str):
        last['content'] = content + notice
    elif isinstance(content, list):
        content.append({'type': 'text', 'text': notice})
    else:
        last['content'] = notice


def _write_synthetic_stop(handler: BaseHTTPRequestHandler, payload: dict, text: str) -> None:
    model_name = str(payload.get('model') or 'stage-capped')
    usage = {'prompt_tokens': 0, 'completion_tokens': 0, 'total_tokens': 0}
    handler.send_response(200)
    if payload.get('stream'):
        handler.send_header('Content-Type', 'text/event-stream')
        handler.end_headers()
        for delta, end, used_u in (
            ({'role': 'assistant', 'content': text}, None, {}),
            ({}, 'stop', {'usage': usage}),
        ):
            chunk = {
                'id': 'stage-cap',
                'object': 'chat.completion.chunk',
                'created': 1,
                'model': model_name,
                'choices': [{'index': 0, 'delta': delta, 'finish_reason': end}],
                **used_u,
            }
            handler.wfile.write(('data: ' + json.dumps(chunk, ensure_ascii=False) + '\n\n').encode('utf-8'))
        handler.wfile.write(b'data: [DONE]\n\n')
        handler.wfile.flush()
    else:
        handler.send_header('Content-Type', 'application/json')
        handler.end_headers()
        body = json.dumps({
            'id': 'stage-cap',
            'object': 'chat.completion',
            'model': model_name,
            'choices': [{'index': 0, 'message': {'role': 'assistant', 'content': text}, 'finish_reason': 'stop'}],
            'usage': usage,
        }, ensure_ascii=False).encode('utf-8')
        handler.wfile.write(body)
        handler.wfile.flush()


@contextmanager
def chat_endpoint(path: Path, timeout: int, *, extra_body: dict | None = None, stats: dict | None = None):
    lock = threading.Lock()
    if stats is not None:
        stats.setdefault('requests', 0)

    class Connection(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(timeout)
            self.sock.connect(str(path))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = self.headers.get('Content-Length', '')
            if self.path != '/chat/completions' or not length.isdecimal() or not 0 < int(length) <= 16_000_000:
                self.send_error(400, 'Expected a bounded chat request')
                return
            body = self.rfile.read(int(length))
            cap = None
            if stats is not None:
                with lock:
                    cap = stats.get('stage_cap')
            payload = None
            if extra_body or cap is not None:
                try:
                    payload = json.loads(body)
                except ValueError:
                    self.send_error(400, 'Expected JSON body')
                    return
                if not isinstance(payload, dict):
                    self.send_error(400, 'Expected JSON object body')
                    return
                if extra_body:
                    payload.update(extra_body)

            mutated = bool(extra_body)
            if stats is not None:
                with lock:
                    cap = stats.get('stage_cap')
                    if isinstance(cap, dict):
                        max_req = int(cap.get('max_requests') or 0)
                        reserve = max(1, int(cap.get('reserve_for_write') or 2))
                        used = int(cap.get('used') or 0)
                        if max_req > 0 and used >= max_req:
                            cap['hard_blocked'] = int(cap.get('hard_blocked') or 0) + 1
                            _write_synthetic_stop(
                                self,
                                payload or {},
                                '已达到本轮补盲模型请求上限，结束当前会话。',
                            )
                            return
                        next_num = used + 1
                        cap['used'] = next_num
                        if (
                            max_req > 0
                            and payload is not None
                            and not _is_title_request(payload)
                            and not _report_already_written(payload)
                            and next_num >= max_req - reserve + 1
                        ):
                            tools = payload.get('tools')
                            if isinstance(tools, list):
                                write_only = [t for t in tools if _is_write_report_tool(t)]
                                if write_only:
                                    payload['tools'] = write_only
                            _append_wrapup_notice(
                                payload,
                                '\n\n【宿主阶段请求预算收尾提示】本轮补盲已进入收尾预留请求，已暂停检索/读文件工具。'
                                '请立即基于本轮已读源码调用 write_report 写入增量 JSON 报告（无新发现则 findings 为 []），'
                                '切勿再尝试检索。',
                            )
                            cap['wrapup_injected'] = int(cap.get('wrapup_injected') or 0) + 1
                            mutated = True
                    stats['requests'] += 1

            if mutated and payload is not None:
                body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
            conn = Connection('localhost', timeout=timeout)
            try:
                conn.request('POST', '/chat/completions', body=body,
                             headers={'Content-Type': 'application/json', 'Accept': self.headers.get('Accept', '*/*')})
                response = conn.getresponse()
                self.send_response(response.status)
                self.send_header('Content-Type', response.getheader('Content-Type', 'application/json'))
                self.end_headers()
                while chunk := response.read1(65536):
                    self.wfile.write(chunk)
                    self.wfile.flush()
            finally:
                conn.close()

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{server.server_port}'
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
