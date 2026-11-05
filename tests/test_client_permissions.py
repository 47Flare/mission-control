"""Individual module permission tests; uses isolated synthetic fixtures."""
import unittest
import test_panel as f


class ClientPermissionTests(unittest.TestCase):
    def setUp(self):
        f.prepare()
        self.admin = f.session_admin()
        self.a = f.session_client(f.CA, 'subject-a')
        self.b = f.session_client(f.CB, 'subject-b')

    def test_migration_grants_only_existing_view_access_and_is_idempotent(self):
        with f.app.app_context():
            permissions = f.clients.client_permissions(f.CA)
        self.assertTrue(permissions['hosting']['view'])
        self.assertFalse(permissions['hosting']['manage'])
        f.set_client_permission(f.CA, 'php', can_manage=True)
        with f.app.app_context(), f.clients.connect() as db:
            baseline = tuple(db.execute('SELECT (SELECT COUNT(*) FROM clients), (SELECT COUNT(*) FROM assignments), (SELECT COUNT(*) FROM hosting_assignments)').fetchone())
            db.execute('DELETE FROM client_permission_migrations WHERE version=?', ('individual-client-permissions-v1',))
        with f.app.app_context():
            f.clients.migrate_client_permissions()
        with f.app.app_context(), f.clients.connect() as db:
            self.assertEqual(baseline, tuple(db.execute('SELECT (SELECT COUNT(*) FROM clients), (SELECT COUNT(*) FROM assignments), (SELECT COUNT(*) FROM hosting_assignments)').fetchone()))
        with f.app.app_context():
            self.assertTrue(f.clients.client_has_permission(f.CA, 'php', 'manage'))

    def test_new_client_defaults_to_no_module_permissions(self):
        response = self.admin.post('/dashboard/clients', headers=f.H, data={
            'csrf': 'admin-csrf', 'name': 'Novo cliente', 'email': 'novo@example.test'})
        self.assertEqual(response.status_code, 303)
        with f.app.app_context(), f.clients.connect() as db:
            ident = db.execute('SELECT id FROM clients WHERE email=?', ('novo@example.test',)).fetchone()['id']
        with f.app.app_context():
            self.assertTrue(all(not value['view'] and not value['manage']
                                for value in f.clients.client_permissions(ident).values()))

    def test_superadmin_sets_permission_manage_implies_view_and_audits_change(self):
        page = self.admin.get('/dashboard/clients/' + f.CA, headers=f.H)
        self.assertEqual(page.status_code, 200)
        self.assertIn('Permissões individuais'.encode(), page.data)
        response = self.admin.post('/dashboard/clients/' + f.CA + '/permissions', headers=f.H,
                                   data={'csrf': 'admin-csrf', 'php_manage': '1'})
        self.assertEqual(response.status_code, 303)
        with f.app.app_context():
            self.assertTrue(f.clients.client_has_permission(f.CA, 'php', 'view'))
            self.assertTrue(f.clients.client_has_permission(f.CA, 'php', 'manage'))
        with f.app.app_context(), f.clients.connect() as db:
            audit = db.execute('SELECT actor,old_view,old_manage,new_view,new_manage FROM client_permission_audit WHERE client_id=? AND module=? ORDER BY id DESC LIMIT 1', (f.CA, 'php')).fetchone()
        self.assertEqual(tuple(audit), ('superadmin', 1, 0, 1, 1))
        activity = self.admin.get('/dashboard/activity?kind=permission', headers=f.H)
        self.assertEqual(activity.status_code, 200)
        self.assertIn(b'php:', activity.data)
        self.assertIn(b'Cliente Exemplo', activity.data)

    def test_view_permission_allows_read_but_blocks_post_and_revocation_is_immediate(self):
        f.set_client_permission(f.CA, 'php')
        url = '/dashboard/client/php/' + f.ONE
        self.assertEqual(self.a.get(url, headers=f.H).status_code, 200)
        data = {'csrf': 'client-csrf', 'version': '8.2', 'memory_limit': '256',
                'max_execution_time': '60', 'upload_max_filesize': '64', 'extensions': ['curl']}
        self.assertEqual(self.a.post(url, headers=f.H, data=data).status_code, 403)

        self.admin.post('/dashboard/clients/' + f.CA + '/permissions', headers=f.H,
                        data={'csrf': 'admin-csrf'})
        self.assertEqual(self.a.get(url, headers=f.H).status_code, 403)
        dashboard = self.a.get('/dashboard/client/', headers=f.H)
        self.assertEqual(dashboard.status_code, 200)
        self.assertNotIn(b'/dashboard/client/php', dashboard.data)

    def test_manage_permission_allows_owned_php_profile_request_only(self):
        f.set_client_permission(f.CA, 'php', can_manage=True)
        url = '/dashboard/client/php/' + f.ONE
        data = {'csrf': 'client-csrf', 'version': '8.3', 'memory_limit': '512',
                'max_execution_time': '120', 'upload_max_filesize': '128', 'extensions': ['curl']}
        self.assertEqual(self.a.post(url, headers=f.H, data=data).status_code, 303)
        self.assertEqual(self.b.post(url, headers=f.H, data=data | {'csrf': 'client-csrf'}).status_code, 403)
        with f.app.app_context(), f.clients.connect() as db:
            profile = db.execute('SELECT updated_by,version FROM php_profiles WHERE hosting_id=?', (f.ONE,)).fetchone()
            audit = db.execute('SELECT actor,action FROM php_profile_audit WHERE hosting_id=? ORDER BY id DESC LIMIT 1', (f.ONE,)).fetchone()
        self.assertEqual(tuple(profile), ('client:' + f.CA, '8.3'))
        self.assertEqual(tuple(audit), ('client:' + f.CA, 'profile_saved'))

    def test_clients_cannot_escalate_or_change_superadmin_access(self):
        url = '/dashboard/clients/' + f.CA + '/permissions'
        response = self.a.post(url, headers=f.H, data={'csrf': 'client-csrf', 'php_manage': '1'})
        self.assertEqual(response.status_code, 403)
        with f.app.app_context():
            self.assertFalse(f.clients.client_has_permission(f.CA, 'php', 'manage'))
        self.assertEqual(self.admin.get('/dashboard/hosting', headers=f.H).status_code, 200)
        self.assertNotIn('fixture-admin', f.clients.CLIENT_MODULES)

    def test_permission_requires_association_even_when_granted(self):
        f.set_client_permission(f.CB, 'php', can_manage=True)
        self.assertEqual(self.b.get('/dashboard/client/php/' + f.ONE, headers=f.H).status_code, 404)
        self.assertEqual(self.b.post('/dashboard/client/php/' + f.ONE, headers=f.H,
                                     data={'csrf': 'client-csrf'}).status_code, 404)


if __name__ == '__main__':
    unittest.main(verbosity=2)
