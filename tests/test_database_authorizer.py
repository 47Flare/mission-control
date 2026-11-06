import unittest
from dataclasses import replace
from datetime import datetime, timezone

import test_panel as f
import databases
from database_authorization import AuthenticatedPrincipal, MissionControlDatabaseAuthorizer
from sql_read_adapter import AccessDenied


class DatabaseAuthorizerTests(unittest.TestCase):
    def setUp(self):
        f.prepare()
        f.set_client_permission(f.CA, 'databases')
        f.set_client_permission(f.CB, 'databases')
        self.admin_client = f.session_admin()
        self.owner_client = f.session_client(f.CA, 'subject-a')
        self.delegate_client = None
        self.auth = MissionControlDatabaseAuthorizer()
        self.server_id = f.servers.SHARED
        with f.app.app_context(), f.clients.connect() as db:
            db.execute('DELETE FROM database_operations')
            db.execute('DELETE FROM database_privileges')
            db.execute('DELETE FROM database_users')
            db.execute('DELETE FROM database_audit')
            db.execute('DELETE FROM database_hostings')
            db.execute('DELETE FROM database_catalog')
            db.execute('DELETE FROM database_sources')
        snapshot = {'observed_at': datetime.now(timezone.utc).isoformat(), 'databases': [
            {'name': 'authorized_a', 'engine': 'MariaDB', 'version': '10.11'},
            {'name': 'authorized_b', 'engine': 'MariaDB', 'version': '10.11'},
        ]}
        with f.app.app_context():
            databases.import_metadata(self.server_id, snapshot)
        with f.app.app_context(), f.clients.connect() as db:
            self.ids = {row['name']: row['id'] for row in db.execute('SELECT id,name FROM database_catalog')}
        for name, hosting_id in (('authorized_a', f.ONE), ('authorized_b', f.TWO)):
            self.admin_client.post('/dashboard/databases/' + self.ids[name] + '/hosting', headers=f.H,
                                   data={'csrf': 'admin-csrf', 'hosting_id': hosting_id, 'action': 'show'})

    def principal(self, client, client_id):
        with client.session_transaction() as sess:
            values = dict(sess)
        # Exercise the same legacy-session upgrade used by the application.
        with f.app.test_request_context('/'):
            from flask import session
            session.update(values)
            user = f.clients.current_user()
            values.update(dict(session))
        with client.session_transaction() as sess:
            sess.update(values)
            user_id = sess['user_id']
        return AuthenticatedPrincipal('user:' + user_id, user_id)

    def invoke_as(self, client, callback):
        with client.session_transaction() as sess:
            values = dict(sess)
        with f.app.test_request_context('/'):
            from flask import session
            session.update(values)
            return callback()

    def resolve(self, client, client_id, db_name):
        principal = self.principal(client, client_id)
        return self.invoke_as(client, lambda: self.auth.resolve(principal, self.ids[db_name]))

    def test_owner_is_resolved_from_session_and_catalogue(self):
        access = self.resolve(self.owner_client, f.CA, 'authorized_a')
        self.assertEqual((access.owner_client_id, access.access_client_id), (f.CA, f.CA))
        self.assertEqual(access.server_id, self.server_id)
        self.assertEqual(access.database_name, 'authorized_a')
        self.assertFalse(hasattr(access, 'password'))

    def _grant_delegate(self, databases_view=True):
        user_id = f.user_for_client(f.CA)
        permission = {'csrf': 'admin-csrf', 'php_view': '1'}
        delegation = {'csrf': 'admin-csrf', 'delegate_client_id': f.CA, 'php_view': '1'}
        if databases_view:
            permission['databases_view'] = '1'
            delegation['databases_view'] = '1'
        self.admin_client.post('/dashboard/clients/' + f.CA + '/memberships/' + user_id + '/permissions',
                               headers=f.H, data=permission)
        self.admin_client.post('/dashboard/clients/' + f.CB + '/delegations', headers=f.H, data=delegation)
        self.delegate_client = f.session_client(f.CA, 'subject-a')
        switched = self.delegate_client.post('/dashboard/select-account', headers=f.H,
            data={'csrf': 'client-csrf', 'context_client_id': f.CB, 'access_client_id': f.CA})
        self.assertEqual(switched.status_code, 303)

    def test_explicitly_authorized_delegate_resolves_owner_context(self):
        self._grant_delegate(True)
        access = self.resolve(self.delegate_client, f.CA, 'authorized_b')
        self.assertEqual((access.owner_client_id, access.access_client_id), (f.CB, f.CA))

    def test_delegate_without_database_view_is_denied(self):
        self._grant_delegate(False)
        with self.assertRaises(AccessDenied):
            self.resolve(self.delegate_client, f.CA, 'authorized_b')

    def test_cross_client_database_is_denied(self):
        with self.assertRaises(AccessDenied):
            self.resolve(self.owner_client, f.CA, 'authorized_b')

    def test_context_switch_invalidates_old_database_scope(self):
        self._grant_delegate(True)
        old = self.resolve(self.delegate_client, f.CA, 'authorized_b')
        switched = self.delegate_client.post('/dashboard/select-account', headers=f.H,
            data={'csrf': 'client-csrf', 'context_client_id': f.CA, 'access_client_id': f.CA})
        self.assertEqual(switched.status_code, 303)
        with self.assertRaises(AccessDenied):
            self.invoke_as(self.delegate_client, lambda: self.auth.revalidate(old))

    def test_revoked_view_permission_invalidates_scope(self):
        access = self.resolve(self.owner_client, f.CA, 'authorized_a')
        user_id = f.user_for_client(f.CA)
        with f.app.app_context(), f.clients.connect() as db:
            db.execute("UPDATE user_client_module_permissions SET can_view=0,can_manage=0 WHERE user_id=? AND client_id=? AND module='databases'", (user_id, f.CA))
        with self.assertRaises(AccessDenied):
            self.invoke_as(self.owner_client, lambda: self.auth.revalidate(access))

    def test_hosting_transfer_invalidates_scope(self):
        access = self.resolve(self.owner_client, f.CA, 'authorized_a')
        with f.app.app_context(), f.clients.connect() as db:
            db.execute('UPDATE hosting_assignments SET client_id=? WHERE hosting_id=?', (f.CB, f.ONE))
        with self.assertRaises(AccessDenied):
            self.invoke_as(self.owner_client, lambda: self.auth.revalidate(access))

    def test_deleted_database_and_inconsistent_association_fail_closed(self):
        access = self.resolve(self.owner_client, f.CA, 'authorized_a')
        with f.app.app_context(), f.clients.connect() as db:
            db.execute('DELETE FROM database_hostings WHERE database_id=?', (access.database_id,))
            db.execute('DELETE FROM database_catalog WHERE id=?', (access.database_id,))
        # Resource authorization fails first, deliberately hiding whether the
        # requested catalogue row existed before its removal.
        with self.assertRaises(AccessDenied):
            self.invoke_as(self.owner_client, lambda: self.auth.revalidate(access))
        with f.app.app_context():
            databases.import_metadata(self.server_id, {'observed_at': datetime.now(timezone.utc).isoformat(),
                'databases': [{'name': 'authorized_a', 'engine': 'MariaDB', 'version': '10.11'}]})
        with f.app.app_context(), f.clients.connect() as db:
            db.execute('INSERT INTO database_hostings(database_id,hosting_id,visible) VALUES(?,?,1)',
                       (self.ids['authorized_a'], f.TWO))
        principal = AuthenticatedPrincipal('user:' + f.user_for_client(f.CA), f.user_for_client(f.CA))
        with self.assertRaises(AccessDenied):
            self.invoke_as(self.owner_client, lambda: self.auth.resolve(principal, self.ids['authorized_a']))

    def test_authorized_context_cannot_be_reused_for_another_database(self):
        # Grant A visibility to a second base solely to prove context binding, not cross-client ACL.
        self.admin_client.post('/dashboard/databases/' + self.ids['authorized_b'] + '/hosting', headers=f.H,
            data={'csrf': 'admin-csrf', 'hosting_id': f.ONE, 'action': 'show'})
        access = self.resolve(self.owner_client, f.CA, 'authorized_a')
        transplanted = replace(access, database_id=self.ids['authorized_b'])
        with self.assertRaises(AccessDenied):
            self.invoke_as(self.owner_client, lambda: self.auth.revalidate(transplanted))

    def test_superadmin_access_requires_matching_explicit_identity(self):
        principal = AuthenticatedPrincipal('superadmin:fixture-admin', superadmin=True)
        access = self.invoke_as(self.admin_client, lambda: self.auth.resolve(principal, self.ids['authorized_a']))
        self.assertEqual(access.actor_id, 'superadmin:fixture-admin')
        invalid = AuthenticatedPrincipal('superadmin:forged', superadmin=True)
        with self.assertRaises(AccessDenied):
            self.invoke_as(self.admin_client, lambda: self.auth.resolve(invalid, self.ids['authorized_a']))


if __name__ == '__main__':
    unittest.main(verbosity=2)
