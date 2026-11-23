"""Connect the isolated OpenCode process to the evaluator's single budgeted chat socket."""
from __future__ import annotations

import http.client
import socket
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


@contextmanager
def chat_endpoint(path: Path, timeout: int):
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
