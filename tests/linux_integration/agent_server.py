"""Linux-only synthetic HTTPS file-agent process used by the manual workflow."""
import json
import os
import ssl
import time
from pathlib import Path
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from file_agent_runtime import build_file_agent


class ThreadedServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True
    block_on_close = False


class QuietHandler(WSGIRequestHandler):
    def log_message(self, format, *args):
        pass


class ResponseBarrier:
    """Test-only timing gate around a real agent response, never its file read."""
    def __init__(self, app, path, ready, release):
        self.app, self.path = app, path
        self.ready, self.release = Path(ready), Path(release)

    def __call__(self, environ, start_response):
        import io
        length = int(environ.get('CONTENT_LENGTH') or '0')
        raw = environ['wsgi.input'].read(length)
        environ['wsgi.input'] = io.BytesIO(raw)
        try:
            payload = json.loads(raw).get('payload', {})
        except (ValueError, AttributeError):
            payload = {}
        result = self.app(environ, start_response)
        if payload.get('path') == self.path and payload.get('operation') == 'read':
            self.ready.write_text('read complete; response held', encoding='ascii')
            deadline = time.monotonic() + 20
            while not self.release.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
        return result


def main():
    hosting_id = os.environ['FM_HOSTING_ID']
    key = bytes.fromhex(os.environ['FM_KEY_HEX'])
    manifest = json.loads(Path(os.environ['FM_MANIFEST']).read_text(encoding='utf-8'))
    runtime = build_file_agent(hosting_id, os.environ['FM_ROOT'], os.environ['FM_AUDIT'],
                               key, manifest, os.environ['FM_NONCE_DB'])
    app = runtime.application
    if os.environ.get('FM_BARRIER_PATH'):
        app = ResponseBarrier(app, os.environ['FM_BARRIER_PATH'],
                              os.environ['FM_BARRIER_READY'], os.environ['FM_BARRIER_RELEASE'])
    server = make_server('127.0.0.1', int(os.environ['FM_PORT']), app,
                         server_class=ThreadedServer, handler_class=QuietHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(os.environ['FM_TLS_CERT'], os.environ['FM_TLS_KEY'])
    server.socket = context.wrap_socket(server.socket, server_side=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        runtime.close()


if __name__ == '__main__':
    main()
