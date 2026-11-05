import unittest
from unittest.mock import patch
import test_panel as f
import settings


class SettingsMailTests(unittest.TestCase):
    def setUp(self):
        f.prepare()
        self.admin=f.session_admin()
        self.client=f.session_client(f.CA,'subject-a')
        with f.app.app_context(),f.clients.connect() as db:
            db.execute('DELETE FROM settings_connection_audit')

    def test_client_cannot_read_or_test_settings(self):
        self.assertEqual(self.client.get('/dashboard/settings',headers=f.H).status_code,403)
        self.assertEqual(self.client.get('/dashboard/settings/infrastructure/mail',headers=f.H).status_code,403)
        self.assertEqual(self.client.post('/dashboard/settings/infrastructure/mail/test',headers=f.H,data={'csrf':'client-csrf'}).status_code,403)

    def test_csrf_and_sensitive_environment_are_not_exposed(self):
        self.assertEqual(self.admin.post('/dashboard/settings/infrastructure/mail/test',headers=f.H,data={'csrf':'wrong'}).status_code,403)
        with patch.dict('os.environ',{'STALWART_API_URL':'https://user:synthetic-password'+'@mx.47flare.com/?token=synthetic-token','STALWART_API_KEY':'synthetic-key'}):
            page=self.admin.get('/dashboard/settings/infrastructure/mail',headers=f.H)
        for value in (b'synthetic-password',b'synthetic-token',b'synthetic-key'):
            self.assertNotIn(value,page.data)

    def test_test_result_is_audited_without_response_contents(self):
        with patch.object(settings.email_manager,'StalwartAdapter') as factory:
            factory.return_value.list_principals.return_value=[{'name':'internal.example.test'}]
            response=self.admin.post('/dashboard/settings/infrastructure/mail/test',headers=f.H,data={'csrf':'admin-csrf'})
        self.assertEqual(response.status_code,303)
        with f.app.app_context(),f.clients.connect() as db:
            row=db.execute('SELECT * FROM settings_connection_audit').fetchone()
        self.assertEqual(row['result'],'ok')
        self.assertNotIn('internal.example.test',str(tuple(row)))
