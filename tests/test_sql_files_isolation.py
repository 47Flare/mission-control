"""Cross-module authorization using synthetic identities and resources."""
import os
import unittest
from unittest.mock import patch

import test_panel as f
import databases
import tests.test_database_authorizer as auth_fixtures
import tests.test_database_read_routes as read_fixtures
from database_provider import SqlProviderService
from sql_read_adapter import AccessDenied


class SqlFilesIsolationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = auth_fixtures.DatabaseAuthorizerTests()
        self.fixture.setUp()
        self.owner = self.fixture.owner_client
        self.ident = self.fixture.ids['authorized_a']
        f.set_client_permission(f.CA, 'files')
        f.app.config['FILES_READ_ADAPTER'] = lambda *args, **kwargs: []

    def tearDown(self):
        f.app.config.pop('FILES_READ_ADAPTER', None)

    def files(self, client, hosting=f.ONE):
        return client.get('/dashboard/client/files/' + hosting, headers=f.H).status_code

    def test_files_permission_does_not_grant_sql_and_revocation_is_independent(self):
        f.set_client_permission(f.CA, 'databases', False)
        self.assertEqual(self.files(self.owner), 200)
        with self.assertRaises(AccessDenied):
            self.fixture.resolve(self.owner, f.CA, 'authorized_a')
        f.set_client_permission(f.CA, 'databases', True)
        f.set_client_permission(f.CA, 'files', False)
        self.assertEqual(self.files(self.owner), 403)
        self.assertEqual(self.fixture.resolve(self.owner, f.CA, 'authorized_a').database_id, self.ident)
        f.set_client_permission(f.CA, 'files', True)
        f.set_client_permission(f.CA, 'databases', False)
        self.assertEqual(self.files(self.owner), 200)
        with self.assertRaises(AccessDenied):
            self.fixture.resolve(self.owner, f.CA, 'authorized_a')

    def test_database_delegation_does_not_grant_files(self):
        self.fixture._grant_delegate(True)
        client = self.fixture.delegate_client
        self.assertEqual(self.fixture.resolve(client, f.CB, 'authorized_b').owner_client_id, f.CB)
        self.assertEqual(self.files(client, f.TWO), 403)
        with f.app.app_context(), f.clients.connect() as db:
            db.execute("UPDATE client_delegations SET can_view=0,can_manage=0 WHERE owner_client_id=? AND delegate_client_id=? AND module='databases'", (f.CB, f.CA))
        with self.assertRaises(AccessDenied):
            self.fixture.resolve(client, f.CB, 'authorized_b')
        self.assertEqual(self.files(client, f.TWO), 403)

    def test_file_delegation_does_not_grant_database(self):
        self.fixture._grant_delegate(False)
        client = self.fixture.delegate_client
        f.set_client_permission(f.CA, 'files', True)
        with f.app.app_context(), f.clients.connect() as db:
            db.execute('''INSERT INTO client_delegations(owner_client_id,delegate_client_id,module,can_view,can_manage,
                granted_at,granted_by,updated_at,updated_by) VALUES(?,?, 'files',1,0,?,?,?,?)''',
                (f.CB, f.CA, f.NOW, 'fixture', f.NOW, 'fixture'))
        self.assertEqual(self.files(client, f.TWO), 200)
        with self.assertRaises(AccessDenied):
            self.fixture.resolve(client, f.CB, 'authorized_b')
        with f.app.app_context(), f.clients.connect() as db:
            db.execute("UPDATE client_delegations SET can_view=0 WHERE owner_client_id=? AND delegate_client_id=? AND module='files'", (f.CB, f.CA))
        self.assertEqual(self.files(client, f.TWO), 403)
        with self.assertRaises(AccessDenied):
            self.fixture.resolve(client, f.CB, 'authorized_b')

    def test_sql_audit_records_actor_context_operation_and_outcome(self):
        principal = self.fixture.principal(self.owner, f.CA)
        access = self.fixture.resolve(self.owner, f.CA, 'authorized_a')
        service = SqlProviderService(read_fixtures.FakeConfig(access), cursor_store={},
                                     adapter_type=read_fixtures.FakeAdapter,
                                     audit_event=databases.record_sql_audit)
        with patch.dict(os.environ, {'FLAREBO_LAB': '0'}):
            self.fixture.invoke_as(self.owner, lambda: service.read_page(principal, self.ident, 'synthetic', ('id',)))
        with f.app.app_context(), f.clients.connect() as db:
            event = db.execute("SELECT actor,action,hosting_id,detail FROM database_audit WHERE database_id=? ORDER BY rowid DESC LIMIT 1", (self.ident,)).fetchone()
        self.assertEqual(event['actor'], principal.actor_id)
        self.assertEqual(event['action'], 'sql_read_page')
        self.assertEqual(event['hosting_id'], f.ONE)
        self.assertIn('outcome=success', event['detail'])
        self.assertIn('owner='+f.CA, event['detail'])
        self.assertIn('access='+f.CA, event['detail'])
        self.assertNotIn('synthetic', event['detail'])
