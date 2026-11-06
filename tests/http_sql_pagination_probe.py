"""Opt-in loopback HTTP smoke test through Gunicorn and a tiny reverse proxy.

Run as a separate process with the lab dependencies and ``tests`` on PYTHONPATH.
The fixture and session are synthetic. No real MariaDB or published service is used.
"""
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = '''import os,json
import test_panel as f
from tests.test_database_read_routes import DatabaseReadRouteTests
t=DatabaseReadRouteTests(); t.setUp(); application=f.app
with t.fixture.owner_client.session_transaction() as sess: data=dict(sess)
cookie=application.session_interface.get_signing_serializer(application).dumps(data)
path=os.path.join(os.environ['SQL_ELER_HTTP_TMP'],'ready.json')
fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
with os.fdopen(fd,'w') as out: json.dump({'cookie':cookie,'id':t.database_id},out)
os.environ['FLAREBO_LAB']='0'
'''


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def main():
    with tempfile.TemporaryDirectory(prefix='sql-http-probe-') as tmp:
        os.chmod(tmp, 0o700)
        Path(tmp, 'wsgi_fixture.py').write_text(FIXTURE, encoding='utf-8')
        backend = free_port()
        env = os.environ.copy()
        env.update({'SQL_ELER_HTTP_TMP': tmp, 'FLAREBO_LAB': '1',
                    'PYTHONPATH': os.pathsep.join((tmp, str(ROOT), str(ROOT / 'tests')))})
        env.pop('SQL_ELER_REAL_E2E', None)
        process = subprocess.Popen([sys.executable, '-m', 'gunicorn', '--bind',
            '127.0.0.1:' + str(backend), '--workers', '1', '--timeout', '15',
            'wsgi_fixture:application'], cwd=tmp, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        server = None
        try:
            ready = Path(tmp, 'ready.json')
            for _ in range(100):
                if ready.exists():
                    break
                if process.poll() is not None:
                    raise RuntimeError('isolated Gunicorn exited before fixture was ready')
                time.sleep(0.1)
            else:
                raise RuntimeError('isolated Gunicorn fixture timed out')
            state = json.loads(ready.read_text(encoding='utf-8'))

            class Proxy(http.server.BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def forward(self):
                    length = int(self.headers.get('Content-Length', '0'))
                    body = self.rfile.read(length) if length else None
                    headers = {k: v for k, v in self.headers.items() if k.lower() not in ('host', 'connection')}
                    headers['X-Flarebo-Proxy'] = 'fixture-proxy'
                    conn = http.client.HTTPConnection('127.0.0.1', backend, timeout=5)
                    try:
                        conn.request(self.command, self.path, body, headers)
                        response = conn.getresponse()
                        data = response.read()
                        self.send_response(response.status)
                        self.send_header('Content-Length', str(len(data)))
                        self.end_headers()
                        self.wfile.write(data)
                    finally:
                        conn.close()

                do_GET = forward
                do_POST = forward

            server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Proxy)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            port = server.server_address[1]
            base = '/dashboard/databases/' + state['id'] + '/tables/synthetic/rows'
            cookie = '__Host-flarebo=' + state['cookie']
            headers = {'Cookie': cookie, 'X-CSRF-Token': 'client-csrf', 'Content-Type': 'application/json'}

            def call(method, path, body=None, request_headers=None):
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                try:
                    conn.request(method, path, body, request_headers or headers)
                    response = conn.getresponse()
                    status = response.status
                    response.read()
                    return status
                finally:
                    conn.close()

            initial = call('GET', base + '?column=id')
            sizes = {size: call('POST', base, json.dumps({'columns': ['id'], 'page_size': 1,
                                                          'cursor': 'a' * size})) for size in (4254, 8192)}
            oversized = call('POST', base, '{' + 'x' * 12288)
            global_limit = call('POST', '/dashboard/logout', 'csrf=client-csrf&padding=' + 'x' * 9000,
                                {'Cookie': cookie, 'Content-Type': 'application/x-www-form-urlencoded'})
            assert initial == 200 and all(status == 200 for status in sizes.values())
            assert oversized == 413 and global_limit == 413
            print(json.dumps({'proxy': 'loopback-python', 'server': 'gunicorn', 'get': initial,
                              'post_lengths': sizes, 'oversized_post': oversized,
                              'other_route_global_limit': global_limit}))
        finally:
            if server is not None:
                server.shutdown()
                server.server_close()
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == '__main__':
    main()
