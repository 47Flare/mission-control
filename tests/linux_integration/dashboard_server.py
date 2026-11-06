"""Synthetic dashboard process with loopback-only network access."""
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

_connect = socket.socket.connect
_connect_ex = socket.socket.connect_ex
_create_connection = socket.create_connection

sys.path[:0] = [os.environ['FM_REPO_ROOT'], os.path.join(os.environ['FM_REPO_ROOT'], 'tests')]
os.environ['FLAREBO_ADMIN_EMAIL'] = 'admin@example.test'
os.environ['FLAREBO_LAB'] = '1'
import test_panel as f


def _loopback_address(address):
    host = address[0] if isinstance(address, tuple) else address
    if host not in ('127.0.0.1', 'localhost', '::1'):
        raise OSError('Linux integration dashboard permits loopback connections only')


def _loopback_connect(sock, address):
    _loopback_address(address)
    return _connect(sock, address)


def _loopback_connect_ex(sock, address):
    try:
        return _loopback_connect(sock, address)
    except OSError:
        return 111


def _loopback_create_connection(address, *args, **kwargs):
    _loopback_address(address)
    return _create_connection(address, *args, **kwargs)


socket.socket.connect = _loopback_connect
socket.socket.connect_ex = _loopback_connect_ex
socket.create_connection = _loopback_create_connection
# Keep the fixture's subprocess guard in place. Only restore loopback sockets
# for this dedicated process; no subprocess API is needed by the dashboard.

import clients
import hosting
from flask import Response, redirect, session
from file_transport import SignedHTTPTransport
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server


class ThreadedServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True
    block_on_close = False


class QuietHandler(WSGIRequestHandler):
    def log_message(self, format, *args):
        pass


def main():
    f.prepare()
    hosting.inventory = lambda: f.SNAP
    f.app.config['SESSION_COOKIE_SECURE'] = False
    config = json.loads(Path(os.environ['FM_DASHBOARD_CONFIG']).read_text(encoding='utf-8'))
    transports = {
        ident: SignedHTTPTransport(item['endpoint'], bytes.fromhex(item['key']),
                                   timeout=5, ca_bundle=item['ca_bundle'])
        for ident, item in config['agents'].items()
    }
    f.app.config['FILES_READ_ADAPTER'] = lambda ident, actor, operation, path, **args: transports[ident](
        ident, actor, operation, path, **args)

    f.set_client_permission(f.CA, 'files')
    f.set_client_permission(f.CB, 'files')
    with f.app.app_context(), clients.connect() as db:
        delegate_user = f.user_for_client(f.CB)
        identity = db.execute("SELECT id FROM user_identities WHERE user_id=? AND provider='google'",
                              (delegate_user,)).fetchone()['id']
        db.execute('''INSERT INTO client_delegations(owner_client_id,delegate_client_id,module,can_view,can_manage,
            granted_at,granted_by,updated_at,updated_by) VALUES(?,?, 'hosting',1,0,?,?,?,?)''',
                   (f.CA, f.CB, f.NOW, 'linux-lab', f.NOW, 'linux-lab'))
        db.execute("INSERT INTO client_delegations(owner_client_id,delegate_client_id,module,can_view,can_manage,granted_at,granted_by,updated_at,updated_by) VALUES(?,?,'files',1,0,?,?,?,?)", (f.CA,f.CB,f.NOW,'linux-lab',f.NOW,'linux-lab'))
        owner_version = db.execute('SELECT session_version FROM clients WHERE id=?', (f.CA,)).fetchone()[0]

    @f.app.post('/__lab/files/<client>/<action>')
    def set_files(client, action):
        if client not in ('a','b') or action not in ('grant','revoke'):
            return 'invalid', 400
        f.set_client_permission(f.CA if client == 'a' else f.CB, 'files', action == 'grant')
        return 'ok'

    @f.app.get('/__lab/health')
    def health():
        return Response('ready', content_type='text/plain')

    @f.app.get('/__lab/session/<kind>')
    def fixture_session(kind):
        session.clear()
        if kind == 'admin':
            session.update({'admin_sub': 'synthetic-admin', 'csrf': 'lab-csrf'})
        elif kind == 'client-a':
            session.update({'client_id': f.CA, 'client_sub': 'subject-a',
                            'client_version': 1, 'csrf': 'lab-csrf'})
        elif kind == 'client-b':
            session.update({'client_id': f.CB, 'client_sub': 'subject-b',
                            'client_version': 1, 'csrf': 'lab-csrf'})
        elif kind == 'delegate':
            session.update({'user_id': delegate_user, 'identity_id': identity,
                            'context_client_id': f.CA, 'access_client_id': f.CB,
                            'client_version': owner_version, 'csrf': 'lab-csrf'})
        else:
            return 'not found', 404
        return 'ready', 200

    @f.app.post('/__lab/revoke-delegation')
    def revoke_delegation():
        with f.app.app_context(), clients.connect() as db:
            db.execute("DELETE FROM client_delegations WHERE owner_client_id=? AND delegate_client_id=? AND module='files'",
                       (f.CA, f.CB))
        return 'revoked', 200

    server = make_server('127.0.0.1', int(os.environ['FM_DASHBOARD_PORT']), f.app,
                         server_class=ThreadedServer, handler_class=QuietHandler)
    server.serve_forever()


if __name__ == '__main__':
    main()
