"""File manager route and transport tests; fixtures and file contents are synthetic."""
import base64
import hashlib
import io
import json as jsonlib
import multiprocessing
import os
import sqlite3
import tempfile
import time
import unittest

import test_panel as f
from file_paths import Denied
from file_transport import (ReadOnlyAgentProtocol, ReadOnlyAgentWSGI, SignedHTTPTransport,
                            TransportError, sign_message, verify_message)
from file_service import FileAccessContext, StorageMeasureContext
from nonce_guard import NonceGuardError, SQLiteNonceGuard
from reviewed_read import DynamicReader, ReviewedReader, StorageMeasurementReader


KEY = b'synthetic-file-agent-key-material-32-bytes'


def auth_claim(owner=f.CA, access=f.CA, delegated=False, actor_type='user', permission=None):
    return {
        'issuer': 'mission-control-core',
        'actor_type': actor_type,
        'owner_account_id': owner,
        'access_account_id': access,
        'permission': permission or ('superadmin' if actor_type == 'superadmin' else 'files:view'),
        'delegated': delegated,
    }


def payload(hosting=f.ONE, actor='user:fixture-user', op='list', path='', args=None,
            claim=None):
    return {'hosting_id': hosting, 'actor': actor, 'operation': op, 'path': path,
            'args': args or {}, 'authorization_context': claim or auth_claim()}


def _claim_nonce_worker(database, identity, nonce, issued_at, queue):
    try:
        queue.put(SQLiteNonceGuard(database).claim(identity, nonce, issued_at))
    except Exception as exc:
        queue.put('ERROR:' + type(exc).__name__)


class MemoryEngine:
    def __init__(self):
        self.content = {'public.txt': b'approved text', 'folder/page.txt': b'page',
                        'image.png': b'\x89PNG\r\n\x1a\nsynthetic'}

    def execute(self, actor, operation, path='', **kwargs):
        if operation == 'list':
            prefix = path + '/' if path else ''
            names = set()
            for name in self.content:
                if name.startswith(prefix):
                    names.add(name[len(prefix):].split('/', 1)[0])
            return [{'name': name, 'directory': any(item.startswith(prefix + name + '/') for item in self.content),
                     'size': len(self.content.get(prefix + name, b'')), 'mtime': 1}
                    for name in sorted(names)]
        if operation == 'read' and path in self.content:
            raw = self.content[path]
            return {'data': base64.b64encode(raw).decode(), 'version': hashlib.sha256(raw).hexdigest()}
        raise Denied('unavailable')


class FakeResponse:
    status_code = 200

    def __init__(self, payload):
        self.body = jsonlib.dumps(payload).encode()

    def iter_content(self, chunk_size):
        yield self.body


class InProcessWSGISession:
    def __init__(self, app):
        self.app = app

    def post(self, endpoint, json, **kwargs):
        raw = jsonlib.dumps(json).encode()
        env = {'PATH_INFO': '/v1/files', 'REQUEST_METHOD': 'POST',
               'CONTENT_TYPE': 'application/json', 'CONTENT_LENGTH': str(len(raw)),
               'wsgi.input': io.BytesIO(raw)}
        state = {}

        def start_response(status, headers):
            state.update(status=status, headers=dict(headers))

        body = b''.join(self.app(env, start_response))
        status_code = int(state['status'].split()[0])
        response = FakeResponse(jsonlib.loads(body))
        response.status_code = status_code
        return response


class FileManagerTests(unittest.TestCase):
    def setUp(self):
        f.prepare()
        self.admin = f.session_admin()
        self.a = f.session_client(f.CA, 'subject-a')
        self.b = f.session_client(f.CB, 'subject-b')
        f.set_client_permission(f.CA, 'files')
        f.set_client_permission(f.CB, 'files')
        self.engine = MemoryEngine()
        approved = {path: hashlib.sha256(content).hexdigest()
                    for path, content in self.engine.content.items()}
        self.reader = ReviewedReader(self.engine, approved)
        self.calls = []

        def adapter(ident, actor, op, path, **args):
            claim = args.pop('authorization_context')
            self.calls.append((ident, actor, op, path, args, claim))
            return self.reader.execute(actor, op, path, **args)

        f.app.config['FILES_READ_ADAPTER'] = adapter

    def tearDown(self):
        f.app.config.pop('FILES_READ_ADAPTER', None)

    def test_client_and_superadmin_scope_to_authorised_hosting(self):
        own = self.a.get('/dashboard/client/files/' + f.ONE, headers=f.H)
        self.assertEqual(own.status_code, 200)
        self.assertIn(b'public.txt', own.data)
        self.assertEqual(self.a.get('/dashboard/client/files/' + f.TWO, headers=f.H).status_code, 404)
        self.assertEqual(self.b.get('/dashboard/client/files/' + f.ONE, headers=f.H).status_code, 404)
        self.assertEqual(self.admin.get('/dashboard/files/' + f.ONE, headers=f.H).status_code, 200)
        self.assertEqual(self.admin.get('/dashboard/files/' + f.TWO, headers=f.H).status_code, 200)
        admin_claim = self.calls[-1][5]
        self.assertEqual(admin_claim['actor_type'], 'superadmin')
        self.assertEqual(admin_claim['permission'], 'superadmin')

    def test_delegated_view_and_revocation(self):
        with f.app.app_context(), f.clients.connect() as db:
            delegate_user = f.user_for_client(f.CB)
            identity = db.execute("SELECT id FROM user_identities WHERE user_id=? AND provider='google'", (delegate_user,)).fetchone()['id']
            db.execute('''INSERT INTO client_delegations(owner_client_id,delegate_client_id,module,can_view,can_manage,
                granted_at,granted_by,updated_at,updated_by) VALUES(?,?, 'hosting',1,0,?,?,?,?)''',
                       (f.CA, f.CB, f.NOW, 'fixture', f.NOW, 'fixture'))
            db.execute('''INSERT INTO client_delegations(owner_client_id,delegate_client_id,module,can_view,can_manage,
                granted_at,granted_by,updated_at,updated_by) VALUES(?,?, 'files',1,0,?,?,?,?)''',
                       (f.CA, f.CB, f.NOW, 'fixture', f.NOW, 'fixture'))
        delegated = f.app.test_client()
        with delegated.session_transaction() as sess:
            sess.update({'user_id': delegate_user, 'identity_id': identity,
                         'context_client_id': f.CA, 'access_client_id': f.CB,
                         'client_version': 1, 'csrf': 'delegate-csrf'})
        self.assertEqual(delegated.get('/dashboard/client/files/' + f.ONE, headers=f.H).status_code, 200)
        delegated_claim = self.calls[-1][5]
        self.assertEqual(delegated_claim['owner_account_id'], f.CA)
        self.assertEqual(delegated_claim['access_account_id'], f.CB)
        self.assertTrue(delegated_claim['delegated'])
        calls_before_revoke = len(self.calls)
        with f.app.app_context(), f.clients.connect() as db:
            db.execute("UPDATE client_delegations SET can_view=0 WHERE owner_client_id=? AND delegate_client_id=? AND module='files'", (f.CA, f.CB))
        self.assertEqual(delegated.get('/dashboard/client/files/' + f.ONE, headers=f.H).status_code, 403)
        self.assertEqual(len(self.calls), calls_before_revoke)

    def test_files_view_is_required_and_assignment_transfer_revokes_old_owner(self):
        f.set_client_permission(f.CA, 'files', can_view=False)
        denied = self.a.get('/dashboard/client/files/' + f.ONE, headers=f.H)
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(self.calls, [])
        f.set_client_permission(f.CA, 'files', can_view=True)
        self.assertEqual(self.a.get('/dashboard/client/files/' + f.ONE, headers=f.H).status_code, 200)
        with f.app.app_context(), f.clients.connect() as db:
            db.execute('UPDATE hosting_assignments SET client_id=? WHERE hosting_id=?', (f.CB, f.ONE))
        transferred = self.a.get('/dashboard/client/files/' + f.ONE, headers=f.H)
        self.assertIn(transferred.status_code, (403, 404))

    def test_session_revocation_during_agent_call_prevents_response(self):
        def revoke_session(ident, actor, operation, path, **args):
            with f.app.app_context(), f.clients.connect() as db:
                db.execute('UPDATE clients SET session_version=session_version+1 WHERE id=?', (f.CA,))
            return self.reader.execute(actor, operation, path, **args)
        f.app.config['FILES_READ_ADAPTER'] = revoke_session
        response = self.a.get('/dashboard/client/files/' + f.ONE + '/content?path=public.txt', headers=f.H)
        self.assertEqual(response.status_code, 403)
        self.assertNotIn(b'approved text', response.data)

    def test_agent_transport_failure_is_closed(self):
        def unavailable(*args, **kwargs):
            raise TransportError('synthetic failure')
        f.app.config['FILES_READ_ADAPTER'] = unavailable
        response = self.a.get('/dashboard/client/files/' + f.ONE, headers=f.H)
        self.assertEqual(response.status_code, 503)

    def test_path_validation_search_preview_and_download(self):
        self.assertEqual(self.a.get('/dashboard/client/files/' + f.ONE + '?q=public', headers=f.H).status_code, 200)
        self.assertEqual(self.a.get('/dashboard/client/files/' + f.ONE + '?path=../private', headers=f.H).status_code, 404)
        self.assertEqual(len(self.calls), 1)
        preview = self.a.get('/dashboard/client/files/' + f.ONE + '/content?path=public.txt&mode=preview', headers=f.H)
        self.assertEqual(preview.status_code, 200)
        self.assertIn(b'approved text', preview.data)
        download = self.a.get('/dashboard/client/files/' + f.ONE + '/content?path=public.txt', headers=f.H)
        self.assertEqual(download.data, b'approved text')
        self.assertIn('attachment;', download.headers['Content-Disposition'])
        image = self.a.get('/dashboard/client/files/' + f.ONE + '/content?path=image.png&mode=preview', headers=f.H)
        self.assertEqual(image.headers['Content-Type'], 'image/png')
        self.assertIn('sandbox', image.headers['Content-Security-Policy'])
        self.assertEqual(self.a.get('/dashboard/client/files/' + f.ONE + '/content?path=.env', headers=f.H).status_code, 404)

    def test_changed_file_loses_review_approval(self):
        self.engine.content['public.txt'] = b'changed after review'
        result = self.a.get('/dashboard/client/files/' + f.ONE + '/content?path=public.txt', headers=f.H)
        self.assertEqual(result.status_code, 404)

    def test_rechecks_assignment_after_agent_read(self):
        def remove_access(ident, actor, operation, path, **args):
            with f.app.app_context(), f.clients.connect() as db:
                db.execute('DELETE FROM hosting_assignments WHERE hosting_id=?', (ident,))
            return self.reader.execute(actor, operation, path, **args)
        f.app.config['FILES_READ_ADAPTER'] = remove_access
        result = self.a.get('/dashboard/client/files/' + f.ONE, headers=f.H)
        self.assertIn(result.status_code, (403, 404))

    def test_closed_without_adapter(self):
        f.app.config.pop('FILES_READ_ADAPTER', None)
        self.assertEqual(self.a.get('/dashboard/client/files/' + f.ONE, headers=f.H).status_code, 503)


@unittest.skipUnless(os.name == 'posix' and __import__('sys').platform.startswith('linux'), 'Linux Engine required')
class DynamicReaderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='filer-dynamic-')
        from agent import Engine
        self.Engine = Engine
        self.root = os.path.join(self.temp.name, 'root')
        os.mkdir(self.root, 0o700)
        self.engine = Engine(self.root, os.path.join(self.temp.name, 'audit'), hosting_id=f.ONE)

    def tearDown(self):
        self.engine.close()
        self.temp.cleanup()

    def put(self, path, data):
        target = os.path.join(self.root, path)
        with open(target, 'wb') as stream: stream.write(data)

    def test_allowlist_is_required_and_manifest_mode_unchanged(self):
        with self.assertRaises(ValueError): DynamicReader(self.engine, {'../escape'})
        self.put('public.txt', b'approved text')
        with self.assertRaises(Denied): DynamicReader(self.engine, {'missing.txt'}).read('missing.txt')
        reviewed = ReviewedReader(self.engine, {'public.txt': hashlib.sha256(b'approved text').hexdigest()})
        result = reviewed.execute('actor', 'read', 'public.txt')
        self.assertEqual(base64.b64decode(result['data']), b'approved text')

    def test_dynamic_reader_returns_current_bytes_and_digest(self):
        self.put('changing.txt', b'first version')
        reader = DynamicReader(self.engine, {'changing.txt'})
        first = base64.b64decode(reader.read('changing.txt')['data'])
        self.put('changing.txt', b'second version')
        result = reader.read('changing.txt'); second = base64.b64decode(result['data'])
        self.assertEqual(first, b'first version'); self.assertEqual(second, b'second version')
        self.assertEqual(result['sha256'], hashlib.sha256(second).hexdigest())

    def test_dynamic_reader_rejects_oversize_paths_and_symlinks(self):
        import stat
        self.put('large.bin', b'X' * (5 * 1024 * 1024 + 1))
        os.symlink('/etc/passwd', os.path.join(self.root, 'linked.txt'))
        reader = DynamicReader(self.engine, {'large.bin', 'linked.txt', 'escape.txt'})
        with self.assertRaises(Denied): reader.read('large.bin')
        for path in ('../etc/passwd', '/etc/passwd'):
            with self.assertRaises(Denied): reader.read(path)
        with self.assertRaises(Denied): reader.read('linked.txt')
        # Allowlisted name must still resolve inside the root; symlink cannot redirect it.
        os.symlink('/etc/passwd', os.path.join(self.root, 'escape.txt'))
        with self.assertRaises(Denied): reader.read('escape.txt')

    def test_dynamic_reader_rejects_fifo_and_unix_socket(self):
        import socket
        fifo = os.path.join(self.root, 'pipe')
        os.mkfifo(fifo)
        sock_path = os.path.join(self.root, 'local.sock')
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(sock_path)
        self.addCleanup(listener.close)
        reader = DynamicReader(self.engine, {'pipe', 'local.sock'})
        with self.assertRaises(Denied): reader.read('pipe')
        with self.assertRaises(Denied): reader.read('local.sock')

    def test_dynamic_sensitive_paths_hidden_and_refused_in_subdirectories(self):
        os.mkdir(os.path.join(self.root, 'wp-content'))
        for name in ('.env', 'wp-content/.env', 'wp-content/wp-config.php',
                     'wp-content/credentials.json', 'wp-content/private.key',
                     'wp-content/archive.zip'):
            self.put(name, b'synthetic secret')
        self.put('wp-content/readme.txt', b'public synthetic file')
        reader = DynamicReader(self.engine, {''})
        with self.assertRaises(Denied): reader.read('.env')
        for name in ('.env', 'wp-config.php', 'credentials.json', 'private.key', 'archive.zip'):
            with self.assertRaises(Denied): reader.read('wp-content/' + name)
        rows = reader.execute('synthetic', 'list', 'wp-content')
        self.assertEqual([row['name'] for row in rows], ['readme.txt'])
        with self.assertRaises(Denied):
            DynamicReader(self.engine, {''}, {'wp-content/wp-config.php'})

    def test_dynamic_reader_detects_change_during_open_descriptor_read(self):
        import os as os_module
        from unittest.mock import patch
        self.put('race.txt', b'A' * 131072)
        reader = DynamicReader(self.engine, {'race.txt'})
        real_read = os_module.read
        changed = [False]
        def controlled_read(fd, size):
            chunk = real_read(fd, size)
            if chunk and not changed[0]:
                changed[0] = True
                with open(os.path.join(self.root, 'race.txt'), 'r+b') as stream:
                    stream.truncate(65536); stream.seek(0); stream.write(b'B' * 65536); stream.flush(); os.fsync(stream.fileno())
            return chunk
        with patch('os.read', side_effect=controlled_read):
            with self.assertRaises(Denied): reader.read('race.txt')
        self.assertTrue(changed[0])

    def test_audit_uses_trusted_host_context_and_hashed_correlation(self):
        from file_agent_runtime import build_file_agent
        path = 'public-synthetic.txt'
        content = b'synthetic content must not be logged'
        self.put(path, content)
        manifest = {path: hashlib.sha256(content).hexdigest()}
        audit_path = os.path.join(self.temp.name, 'runtime-audit.jsonl')
        runtime = build_file_agent(f.ONE, self.root, audit_path, KEY, manifest,
                                   os.path.join(self.temp.name, 'audit-nonces.sqlite'))
        try:
            nonce = 'audit-correlation-synthetic'
            request = sign_message(KEY, 'request', nonce, payload(
                actor='user:synthetic-id', op='read', path=path))
            reply = runtime.application
            env = {'PATH_INFO':'/v1/files','REQUEST_METHOD':'POST','CONTENT_TYPE':'application/json',
                   'CONTENT_LENGTH':str(len(jsonlib.dumps(request).encode())),
                   'wsgi.input':io.BytesIO(jsonlib.dumps(request).encode())}
            status = {}
            body = b''.join(reply(env, lambda value, headers: status.update(value=value)))
            self.assertEqual(status['value'], '200 OK')
            result = verify_message(KEY, jsonlib.loads(body), 'response', expected_nonce=nonce)
            self.assertTrue(result['ok'])
            with open(audit_path, encoding='utf-8') as stream:
                records = [jsonlib.loads(line) for line in stream]
            self.assertEqual([record['result'] for record in records], ['started', 'ok'])
            for record in records:
                self.assertEqual(record['hosting_id'], f.ONE)
                self.assertEqual(record['account_id'], f.CA)
                self.assertEqual(record['actor'], 'user:synthetic-id')
                self.assertEqual(record['actor_source'], 'hmac_authenticated_dashboard_assertion')
                self.assertEqual(record['operation'], 'read')
                self.assertEqual(record['correlation_id'], hashlib.sha256(nonce.encode()).hexdigest())
                self.assertEqual(record['path_sha256'], hashlib.sha256(path.encode()).hexdigest())
                self.assertNotIn(path, record.values())
                self.assertNotIn(content.decode(), jsonlib.dumps(record))
                self.assertNotIn(self.root, jsonlib.dumps(record))
                self.assertIsInstance(record['timestamp'], str)
        finally:
            runtime.close()

    def test_audit_records_denied_symlink_without_disclosing_target(self):
        from file_agent_runtime import build_file_agent
        external = os.path.join(self.temp.name, 'outside-secret.txt')
        with open(external, 'wb') as stream: stream.write(b'outside synthetic secret')
        link = os.path.join(self.root, 'linked.txt')
        os.symlink(external, link)
        audit_path = os.path.join(self.temp.name, 'denied-audit.jsonl')
        runtime = build_file_agent(f.ONE, self.root, audit_path, KEY,
                                   {'linked.txt': hashlib.sha256(b'not-the-target').hexdigest()},
                                   os.path.join(self.temp.name, 'denied-nonces.sqlite'))
        try:
            nonce = 'audit-denied-synthetic'
            request = sign_message(KEY, 'request', nonce, payload(
                actor='user:synthetic-id', op='read', path='linked.txt'))
            raw = jsonlib.dumps(request).encode()
            env = {'PATH_INFO':'/v1/files','REQUEST_METHOD':'POST','CONTENT_TYPE':'application/json',
                   'CONTENT_LENGTH':str(len(raw)), 'wsgi.input':io.BytesIO(raw)}
            status = {}
            body = b''.join(runtime.application(env, lambda value, headers: status.update(value=value)))
            result = verify_message(KEY, jsonlib.loads(body), 'response', expected_nonce=nonce)
            self.assertEqual(status['value'], '200 OK')
            self.assertFalse(result['ok'])
            with open(audit_path, encoding='utf-8') as stream:
                records = [jsonlib.loads(line) for line in stream]
            self.assertEqual([record['result'] for record in records], ['started', 'error'])
            serialized = jsonlib.dumps(records)
            self.assertNotIn(external, serialized)
            self.assertNotIn('outside synthetic secret', serialized)
        finally:
            runtime.close()

    def test_direct_engine_call_records_service_identity_not_supplied_actor(self):
        self.put('local.txt', b'synthetic local operation')
        self.engine.execute('forged-client-id', 'list')
        with open(os.path.join(self.temp.name, 'audit'), encoding='utf-8') as stream:
            records = [jsonlib.loads(line) for line in stream]
        self.assertEqual([record['actor'] for record in records],
                         [f"service:{os.geteuid()}", f"service:{os.geteuid()}"])
        self.assertTrue(all(record['actor_source'] == 'agent_service_identity' for record in records))

    def test_dynamic_mode_requires_explicit_runtime_opt_in_and_uses_hmac_protocol(self):
        from file_agent_runtime import build_file_agent
        self.put('runtime.txt', b'runtime first')
        manifest = {}
        nonce_db = os.path.join(self.temp.name, 'runtime-nonces.sqlite')
        runtime = build_file_agent(f.ONE, self.root, os.path.join(self.temp.name, 'runtime-audit'),
                                   KEY, manifest, nonce_db)
        try:
            transport = SignedHTTPTransport('https://agent.synthetic/v1/files', KEY,
                session=InProcessWSGISession(runtime.application))
            with self.assertRaises(TransportError):
                transport(f.ONE, 'user:fixture-user', 'read', 'runtime.txt',
                          authorization_context=auth_claim())
        finally:
            runtime.close()
        dynamic = build_file_agent(f.ONE, self.root, os.path.join(self.temp.name, 'dynamic-audit'),
                                  KEY, manifest, os.path.join(self.temp.name, 'dynamic-nonces.sqlite'),
                                  dynamic_enabled=True, dynamic_paths={'runtime.txt'})
        try:
            signed = sign_message(KEY, 'request', 'dynamic-test-nonce', payload(
                actor='user:fixture-user', op='read', path='runtime.txt'))
            env = {'PATH_INFO':'/v1/files','REQUEST_METHOD':'POST','CONTENT_TYPE':'application/json',
                   'CONTENT_LENGTH':str(len(jsonlib.dumps(signed).encode())),
                   'wsgi.input':io.BytesIO(jsonlib.dumps(signed).encode())}
            captured = {}
            def start(status, headers): captured['status']=status
            body=b''.join(dynamic.application(env,start))
            self.assertEqual(captured['status'],'200 OK')
            envelope=jsonlib.loads(body)
            result=verify_message(KEY,envelope,'response',expected_nonce='dynamic-test-nonce')
            self.assertTrue(result['ok'])
            self.assertEqual(base64.b64decode(result['result']['data']),b'runtime first')
            self.put('runtime.txt', b'runtime second')
            signed=sign_message(KEY,'request','dynamic-test-nonce-2',payload(
                actor='user:fixture-user',op='read',path='runtime.txt'))
            raw=jsonlib.dumps(signed).encode(); env.update(CONTENT_LENGTH=str(len(raw)),**{'wsgi.input':io.BytesIO(raw)})
            body=b''.join(dynamic.application(env,start)); result=verify_message(KEY,jsonlib.loads(body),'response',expected_nonce='dynamic-test-nonce-2')
            self.assertEqual(base64.b64decode(result['result']['data']),b'runtime second')
        finally:
            dynamic.close()


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='filer-nonce-')
        self.nonce_path = os.path.join(self.temp.name, 'nonces.sqlite3')
        self.guard = SQLiteNonceGuard(self.nonce_path)
        engine = MemoryEngine()
        approved = {path: hashlib.sha256(content).hexdigest() for path, content in engine.content.items()}
        self.reader = ReviewedReader(engine, approved)
        self.protocol = ReadOnlyAgentProtocol(KEY, f.ONE, self.reader, self.guard)

    def tearDown(self):
        self.temp.cleanup()

    def test_signed_round_trip_and_tls_only_transport(self):
        transport = SignedHTTPTransport('https://agent.example.test/v1/files', KEY,
                                        session=InProcessWSGISession(ReadOnlyAgentWSGI(self.protocol)))
        result = transport(f.ONE, 'user:fixture-user', 'read', 'public.txt',
                           authorization_context=auth_claim())
        self.assertEqual(base64.b64decode(result['data']), b'approved text')
        with self.assertRaises(TransportError):
            SignedHTTPTransport('http://agent.example.test/v1/files', KEY)

    def test_dashboard_to_agent_wsgi_round_trip(self):
        endpoint = ReadOnlyAgentWSGI(self.protocol)
        transport = SignedHTTPTransport('https://agent.example.test/v1/files', KEY,
                                        session=InProcessWSGISession(endpoint))
        result = transport(f.ONE, 'user:fixture-user', 'read', 'public.txt',
                           authorization_context=auth_claim())
        self.assertEqual(base64.b64decode(result['data']), b'approved text')

    def test_core_service_measurement_round_trip_has_no_path_surface(self):
        class MeasureEngine:
            def measure_storage(self, actor, *, audit_context=None):
                self.actor = actor
                self.audit_context = audit_context
                return {"usage_bytes": 2048,
                        "measured_at": "2026-11-28T12:00:00+00:00",
                        "completeness": "complete", "error_code": None}
        engine = MeasureEngine()
        protocol = ReadOnlyAgentProtocol(
            KEY, f.ONE, StorageMeasurementReader(self.reader, engine), self.guard)
        transport = SignedHTTPTransport(
            'https://agent.example.test/v1/files', KEY,
            session=InProcessWSGISession(ReadOnlyAgentWSGI(protocol)))
        context = StorageMeasureContext(f.ONE, "registry-host-a", f.CB)
        result = transport(f.ONE, "plugin:servers-manager", "measure", "",
                           authorization_context=context.to_claim())
        self.assertEqual(result["usage_bytes"], 2048)
        self.assertEqual(engine.actor, "plugin:servers-manager")
        self.assertEqual(engine.audit_context["authorization_context"],
                         context.to_claim())
        with self.assertRaises(TransportError):
            transport(f.ONE, "plugin:servers-manager", "measure", "private/path",
                      authorization_context=context.to_claim())

    def test_signature_timestamp_replay_and_host_binding(self):
        request = sign_message(KEY, 'request', 'nonce-1', payload(args={'query': ''}))
        self.assertTrue(verify_message(KEY, request, 'request')['operation'] == 'list')
        tampered = dict(request)
        tampered['payload'] = dict(request['payload'], hosting_id=f.TWO)
        with self.assertRaises(TransportError):
            self.protocol.handle(tampered)
        self.protocol.handle(request)
        with self.assertRaises(TransportError):
            self.protocol.handle(request)
        expired = sign_message(KEY, 'request', 'old', request['payload'], timestamp=int(time.time()) - 90)
        with self.assertRaises(TransportError):
            self.protocol.handle(expired)

    def test_core_authorization_claim_is_required_and_constrained(self):
        transport = SignedHTTPTransport('https://agent.example.test/v1/files', KEY,
                                        session=InProcessWSGISession(ReadOnlyAgentWSGI(self.protocol)))
        with self.assertRaises(TransportError):
            transport(f.ONE, 'user:fixture-user', 'read', 'public.txt')
        invalid = payload(claim=auth_claim(permission='hosting:view'))
        request = sign_message(KEY, 'request', 'invalid-claim-nonce', invalid)
        with self.assertRaises(TransportError):
            self.protocol.handle(request)
        inconsistent = payload(claim=auth_claim(access=f.CB, delegated=False))
        request = sign_message(KEY, 'request', 'inconsistent-claim-nonce', inconsistent)
        with self.assertRaises(TransportError):
            self.protocol.handle(request)

    def test_nonce_guard_survives_agent_restart_and_scopes_identity(self):
        nonce = 'persistent-lab-nonce'
        issued = int(time.time())
        self.assertTrue(self.guard.claim(f.ONE, nonce, issued))
        restarted = SQLiteNonceGuard(self.nonce_path)
        self.assertFalse(restarted.claim(f.ONE, nonce, issued))
        self.assertTrue(restarted.claim(f.TWO, nonce, issued))

    def test_nonce_guard_claim_is_atomic_across_processes(self):
        issued = int(time.time())
        ctx = multiprocessing.get_context('spawn')
        results = ctx.Queue()
        workers = [ctx.Process(target=_claim_nonce_worker,
                               args=(self.nonce_path, f.ONE, 'parallel-nonce', issued, results))
                   for _ in range(2)]
        for process in workers:
            process.start()
        values = [results.get(timeout=20) for _ in workers]
        for process in workers:
            process.join(timeout=20)
            if process.is_alive():
                process.terminate()
                process.join()
                self.fail('nonce claim process timed out')
            self.assertEqual(process.exitcode, 0)
        self.assertEqual(sorted(values), [False, True])

    def test_expired_nonces_are_pruned_and_invalid_state_fails_closed(self):
        self.assertTrue(self.guard.claim(f.ONE, 'old', 1000, now=1000))
        self.assertTrue(self.guard.claim(f.ONE, 'new', 1032, now=1032))
        db = sqlite3.connect(self.nonce_path)
        try:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM consumed_nonces').fetchone()[0], 1)
        finally:
            db.close()
        with self.assertRaises(NonceGuardError):
            SQLiteNonceGuard(os.path.join(self.temp.name, 'missing', 'nonces.sqlite3'))

    def test_write_operations_cannot_cross_read_transport(self):
        transport = SignedHTTPTransport('https://agent.example.test/v1/files', KEY,
                                        session=InProcessWSGISession(ReadOnlyAgentWSGI(self.protocol)))
        with self.assertRaises(TransportError):
            transport(f.ONE, 'user:fixture-user', 'save', 'public.txt', data='x',
                      authorization_context=auth_claim())


if __name__ == '__main__':
    unittest.main(verbosity=2)

