import os
import unittest
from unittest.mock import patch

import test_panel as f
from tests import test_database_authorizer as fixture
from sql_read_adapter import ColumnInfo, FakeColumn, FakeReadOnlySqlAdapter, FakeTable, QueryTimeout


class LabDatabaseRouteTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture.DatabaseAuthorizerTests()
        self.fixture.setUp()
        self.a = self.fixture.ids['authorized_a']
        self.b = self.fixture.ids['authorized_b']
        column = ColumnInfo('id', 1, 'int', 'int', False, None, False)
        table = FakeTable('fixture_table', 'table', (FakeColumn(column, (1,)),))
        f.app.config['LAB_DATABASE_FIXTURES'] = {self.a: (table,), self.b: (table,)}

    def tearDown(self):
        f.app.config.pop('LAB_DATABASE_FIXTURES', None)

    def get(self, client, database_id):
        return client.get('/dashboard/lab/databases/' + database_id + '/tables', headers=f.H)

    def test_owner(self):
        response = self.get(self.fixture.owner_client, self.a)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['tables'][0]['name'], 'fixture_table')

    def test_delegate(self):
        self.fixture._grant_delegate(True)
        self.assertEqual(self.get(self.fixture.delegate_client, self.b).status_code, 200)

    def test_without_permission(self):
        user = f.user_for_client(f.CA)
        with f.app.app_context(), f.clients.connect() as db:
            db.execute("UPDATE user_client_module_permissions SET can_view=0,can_manage=0 WHERE user_id=? AND client_id=? AND module='databases'", (user, f.CA))
        self.assertEqual(self.get(self.fixture.owner_client, self.a).status_code, 403)

    def test_other_client(self):
        self.assertEqual(self.get(self.fixture.owner_client, self.b).status_code, 403)

    def test_revocation_after_data_generated(self):
        original = FakeReadOnlySqlAdapter.list_tables
        def revoke(adapter, access):
            result = original(adapter, access)
            with f.app.app_context(), f.clients.connect() as db:
                db.execute("UPDATE user_client_module_permissions SET can_view=0,can_manage=0 WHERE user_id=? AND client_id=? AND module='databases'", (f.user_for_client(f.CA), f.CA))
            return result
        with patch.object(FakeReadOnlySqlAdapter, 'list_tables', new=revoke):
            response = self.get(self.fixture.owner_client, self.a)
        self.assertEqual(response.status_code, 403)
        self.assertNotIn(b'fixture_table', response.data)

    def test_invalid_id(self):
        self.assertEqual(self.get(self.fixture.owner_client, 'invalid').status_code, 404)

    def test_provider_error_is_redacted(self):
        with patch.object(FakeReadOnlySqlAdapter, 'list_tables', side_effect=QueryTimeout('fixture-secret')):
            response = self.get(self.fixture.owner_client, self.a)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn(b'fixture-secret', response.data)

    def test_outside_lab_is_404_and_service_not_called(self):
        with patch.dict(os.environ, {'FLAREBO_LAB': '0'}), patch('lab_database_routes.DatabaseReadService') as service:
            self.assertEqual(self.get(self.fixture.owner_client, self.a).status_code, 404)
            service.assert_not_called()

    def test_disabled_states_and_http_spoofing_cannot_activate_route(self):
        client = self.fixture.admin_client
        client.set_cookie('localhost', 'FLAREBO_LAB', '1')
        for state in (None, '', '0', 'true'):
            with self.subTest(state=state), patch.dict(os.environ):
                if state is None:
                    os.environ.pop('FLAREBO_LAB', None)
                else:
                    os.environ['FLAREBO_LAB'] = state
                with patch('lab_database_routes.DatabaseReadService') as service, \
                     patch('database_read_service.FakeReadOnlySqlAdapter') as fake:
                    response = client.get('/dashboard/lab/databases/' + self.a + '/tables?FLAREBO_LAB=1',
                                          headers={**f.H, 'FLAREBO_LAB': '1', 'X-FLAREBO-LAB': '1'})
                    self.assertEqual(response.status_code, 404)
                    service.assert_not_called()
                    fake.assert_not_called()

    def test_unexpected_provider_error_is_redacted(self):
        marker = 'private-server-secret-internal-trace'
        with patch.object(FakeReadOnlySqlAdapter, 'list_tables', side_effect=RuntimeError(marker)):
            response = self.get(self.fixture.admin_client, self.a)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn(marker.encode(), response.data)
        self.assertNotIn(marker, str(response.headers))

    def test_final_revalidation_precedes_serialization(self):
        from database_authorization import MissionControlDatabaseAuthorizer
        import lab_database_routes
        events = []
        real_revalidate = MissionControlDatabaseAuthorizer.revalidate
        real_list = FakeReadOnlySqlAdapter.list_tables
        real_jsonify = lab_database_routes.jsonify
        def revalidate(authorizer, access):
            result = real_revalidate(authorizer, access)
            events.append('revalidated')
            return result
        def read(adapter, access):
            result = real_list(adapter, access)
            events.append('read complete')
            return result
        def serialize(*args, **kwargs):
            events.append('serialized')
            return real_jsonify(*args, **kwargs)
        with patch.object(MissionControlDatabaseAuthorizer, 'revalidate', new=revalidate), \
             patch.object(FakeReadOnlySqlAdapter, 'list_tables', new=read), \
             patch('lab_database_routes.jsonify', new=serialize):
            response = self.get(self.fixture.owner_client, self.a)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(events, ['revalidated', 'read complete', 'revalidated', 'serialized'])
