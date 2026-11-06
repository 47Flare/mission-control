import unittest
from datetime import datetime, timezone

import test_panel as f
import databases


class DatabaseAuthorizationTests(unittest.TestCase):
    def setUp(self):
        f.prepare()
        f.set_client_permission(f.CA, 'databases')
        f.set_client_permission(f.CB, 'databases')
        self.admin = f.session_admin()
        self.sid = f.servers.SHARED
        self.inventory = {
            'observed_at': datetime.now(timezone.utc).isoformat(),
            'databases': [
                {'name': 'private_a', 'engine': 'MariaDB', 'version': '10.11'},
                {'name': 'private_b', 'engine': 'MariaDB', 'version': '10.11'},
            ],
        }
        f.app.config['DATABASE_INVENTORY'] = lambda _sid: self.inventory
        with f.app.app_context():
            databases.import_metadata(self.sid, self.inventory)
        self.ids = {}
        with f.app.app_context(), f.clients.connect() as db:
            for name in ('private_a', 'private_b'):
                self.ids[name] = db.execute('SELECT id FROM database_catalog WHERE name=?', (name,)).fetchone()['id']
        self.link('private_a', f.ONE)
        self.link('private_b', f.TWO)
        self.a = f.session_client(f.CA, 'subject-a')
        self.b = f.session_client(f.CB, 'subject-b')

    def link(self, name, hosting_id):
        response = self.admin.post('/dashboard/databases/' + self._id(name) + '/hosting', headers=f.H,
                                   data={'csrf': 'admin-csrf', 'hosting_id': hosting_id, 'action': 'show'})
        self.assertEqual(response.status_code, 303)

    def _id(self, name):
        if name in getattr(self, 'ids', {}):
            return self.ids[name]
        with f.app.app_context(), f.clients.connect() as db:
            row = db.execute('SELECT id FROM database_catalog WHERE name=?', (name,)).fetchone()
        return row['id'] if row else ''

    def delegate_a_to_b(self, can_view):
        user_id = f.user_for_client(f.CA)
        permission_data = {'csrf': 'admin-csrf'}
        if can_view:
            permission_data['databases_view'] = '1'
        else:
            # Establish a legitimate delegated context through another module;
            # the negative case specifically withholds databases.view.
            permission_data['php_view'] = '1'
        response = self.admin.post('/dashboard/clients/' + f.CA + '/memberships/' + user_id + '/permissions',
                                   headers=f.H, data=permission_data)
        self.assertEqual(response.status_code, 303)
        delegation_data = {'csrf': 'admin-csrf', 'delegate_client_id': f.CA}
        if can_view:
            delegation_data['databases_view'] = '1'
        else:
            delegation_data['php_view'] = '1'
        response = self.admin.post('/dashboard/clients/' + f.CB + '/delegations',
                                   headers=f.H, data=delegation_data)
        self.assertEqual(response.status_code, 303)
        return user_id

    def select_delegate_context(self, client, context_id=f.CB, access_id=f.CA):
        response = client.post('/dashboard/select-account', headers=f.H,
                               data={'csrf': 'client-csrf', 'context_client_id': context_id,
                                     'access_client_id': access_id})
        self.assertEqual(response.status_code, 303)

    def test_client_a_cannot_read_client_b_database(self):
        response = self.a.get('/dashboard/client/databases', headers=f.H)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'private_a', response.data)
        self.assertNotIn(b'private_b', response.data)

    def test_delegate_without_databases_view_is_denied(self):
        self.delegate_a_to_b(False)
        self.select_delegate_context(self.a)
        response = self.a.get('/dashboard/client/databases', headers=f.H)
        self.assertEqual(response.status_code, 403)

    def test_delegate_with_explicit_view_sees_only_selected_owner_catalogue(self):
        self.delegate_a_to_b(True)
        self.select_delegate_context(self.a)
        response = self.a.get('/dashboard/client/databases', headers=f.H)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'private_b', response.data)
        self.assertNotIn(b'private_a', response.data)

    def test_switching_context_does_not_retain_previous_catalogue(self):
        self.delegate_a_to_b(True)
        self.select_delegate_context(self.a)
        self.assertIn(b'private_b', self.a.get('/dashboard/client/databases', headers=f.H).data)
        response = self.a.post('/dashboard/select-account', headers=f.H,
                               data={'csrf': 'client-csrf', 'context_client_id': f.CA,
                                     'access_client_id': f.CA})
        self.assertEqual(response.status_code, 303)
        response = self.a.get('/dashboard/client/databases', headers=f.H)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'private_a', response.data)
        self.assertNotIn(b'private_b', response.data)

    def test_revoked_module_permission_blocks_next_catalogue_request(self):
        self.assertEqual(self.a.get('/dashboard/client/databases', headers=f.H).status_code, 200)
        user_id = f.user_for_client(f.CA)
        with f.app.app_context(), f.clients.connect() as db:
            db.execute("UPDATE user_client_module_permissions SET can_view=0,can_manage=0 WHERE user_id=? AND client_id=? AND module='databases'", (user_id, f.CA))
        self.assertEqual(self.a.get('/dashboard/client/databases', headers=f.H).status_code, 403)

    def test_transferring_hosting_hides_previous_owner_database(self):
        with f.app.app_context(), f.clients.connect() as db:
            db.execute('UPDATE hosting_assignments SET client_id=? WHERE hosting_id=?', (f.CB, f.ONE))
        self.assertNotIn(b'private_a', self.a.get('/dashboard/client/databases', headers=f.H).data)

    def test_tampered_database_id_does_not_open_admin_detail(self):
        response = self.a.get('/dashboard/databases/' + self.ids['private_a'], headers=f.H)
        self.assertEqual(response.status_code, 403)

    def test_unknown_or_inconsistent_hosting_owner_fails_closed(self):
        self.link('private_a', f.TWO)
        response = self.a.get('/dashboard/client/databases', headers=f.H)
        self.assertNotIn(b'private_a', response.data)
        with f.app.app_context(), f.clients.connect() as db:
            db.execute('DELETE FROM hosting_assignments WHERE hosting_id=?', (f.TWO,))
        response = self.a.get('/dashboard/client/databases', headers=f.H)
        self.assertNotIn(b'private_a', response.data)


if __name__ == '__main__':
    unittest.main(verbosity=2)
