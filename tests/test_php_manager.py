import unittest
import test_panel as f


class PhpManagerTests(unittest.TestCase):
    def setUp(self):
        f.prepare()
        with f.app.app_context(), f.clients.connect() as db:
            db.execute('DELETE FROM php_profile_audit')
            db.execute('DELETE FROM php_profiles')
        self.admin = f.session_admin()
        self.a = f.session_client(f.CA, 'subject-a')
        self.b = f.session_client(f.CB, 'subject-b')

    def test_admin_can_store_panel_profile_only(self):
        self.assertEqual(self.admin.get('/dashboard/php', headers=f.H).status_code, 200)
        page = self.admin.get('/dashboard/php/' + f.ONE, headers=f.H)
        self.assertIn('não foi confirmado no servidor'.encode(), page.data)
        self.assertIn(b'Valores iniciais sugeridos', page.data)
        saved = self.admin.post('/dashboard/php/' + f.ONE, headers=f.H, data={
            'csrf': 'admin-csrf', 'version': '8.3', 'memory_limit': '512',
            'max_execution_time': '120', 'upload_max_filesize': '128',
            'extensions': ['curl', 'intl', 'opcache']})
        self.assertEqual(saved.status_code, 303)
        page = self.admin.get('/dashboard/php/' + f.ONE, headers=f.H)
        self.assertIn(b'512', page.data)
        with f.app.app_context(), f.clients.connect() as db:
            self.assertEqual(db.execute('SELECT version FROM php_profiles WHERE hosting_id=?', (f.ONE,)).fetchone()['version'], '8.3')

    def test_validation_csrf_and_client_isolation(self):
        url = '/dashboard/php/' + f.ONE
        valid = {'version': '8.2', 'memory_limit': '256', 'max_execution_time': '60', 'upload_max_filesize': '64', 'extensions': ['curl']}
        self.assertEqual(self.admin.post(url, headers=f.H, data=valid | {'csrf': 'wrong'}).status_code, 403)
        self.assertEqual(self.admin.post(url, headers=f.H, data=valid | {'csrf': 'admin-csrf', 'memory_limit': '2'}).status_code, 400)
        self.assertEqual(self.a.post(url, headers=f.H, data=valid | {'csrf': 'client-csrf'}).status_code, 403)
        self.assertEqual(self.a.get('/dashboard/client/php', headers=f.H).status_code, 200)
        self.assertEqual(self.a.get('/dashboard/client/php/' + f.ONE, headers=f.H).status_code, 200)
        self.assertEqual(self.b.get('/dashboard/client/php/' + f.ONE, headers=f.H).status_code, 404)
        self.assertNotIn(b'/secret/a', self.a.get('/dashboard/client/php/' + f.ONE, headers=f.H).data)


if __name__ == '__main__':
    unittest.main(verbosity=2)
