import unittest
from unittest.mock import Mock, call, patch
import test_panel as f
import settings
import stalwart_write


class SettingsMailTests(unittest.TestCase):
    def setUp(self):
        f.prepare()
        f.app.config.pop('MAIL_CONNECTION_TEST_ENABLED',None)
        self.admin=f.session_admin()
        self.client=f.session_client(f.CA,'subject-a')
        with f.app.app_context(),f.clients.connect() as db:
            db.execute('DELETE FROM settings_connection_audit')

    def tearDown(self):
        f.app.config.pop('MAIL_CONNECTION_TEST_ENABLED',None)

    def test_client_cannot_read_or_test_settings(self):
        self.assertEqual(self.client.get('/dashboard/settings',headers=f.H).status_code,403)
        self.assertEqual(self.client.get('/dashboard/settings/infrastructure/mail',headers=f.H).status_code,403)
        self.assertEqual(self.client.post('/dashboard/settings/infrastructure/mail/test',headers=f.H,data={'csrf':'client-csrf'}).status_code,403)

    def test_csrf_and_sensitive_environment_are_not_exposed(self):
        self.assertEqual(self.admin.post('/dashboard/settings/infrastructure/mail/test',headers=f.H,data={'csrf':'wrong'}).status_code,403)
        with patch.dict('os.environ',{'STALWART_API_URL':'https://user:synthetic-password'+'@mx.47flare.com/?token=synthetic-token','STALWART_API_KEY':'synthetic-key'}):
            page=self.admin.get('/dashboard/settings/infrastructure/mail',headers=f.H)
        self.assertIn('Credencial administrativa'.encode(),page.data)
        self.assertIn('Configurada'.encode(),page.data)
        for value in (b'synthetic-password',b'synthetic-token',b'synthetic-key'):
            self.assertNotIn(value,page.data)

    def test_test_result_is_audited_without_response_contents(self):
        fake=Mock()
        fake.health.return_value={'ready':True}
        fake.diagnose_session.return_value={
            'http_status':200,'body_type':'object','root_fields':['accounts','apiUrl','capabilities'],
            'global_capabilities_type':'object',
            'global_capability_names':['urn:stalwart:jmap'],'management_global':True,
            'accounts_type':'object','account_count':1,'account_capabilities_types':['object'],
            'account_capability_entries':1,'account_capability_names':['urn:stalwart:jmap'],
            'management_in_account_capabilities':True,
            'management_available':True,
            'top_level_account_capabilities_type':'missing',
            'api_url_present':True,'api_url_valid':True,
            'api_url_matches_configured_endpoint':True,
        }
        fake.list_principals.return_value=[{'name':'internal.example.test'}]
        with patch.object(settings,'MAIL_CONNECTION_TEST_ENABLED',True),patch.object(settings,'stalwart_read_adapter',return_value=fake) as factory:
            response=self.admin.post('/dashboard/settings/infrastructure/mail/test',headers=f.H,data={'csrf':'admin-csrf'})
        self.assertEqual(response.status_code,303)
        factory.assert_called_once_with()
        fake.health.assert_called_once_with()
        fake.diagnose_session.assert_called_once_with()
        fake.list_principals.assert_has_calls([call('domain'),call('individual')])
        fake.list_principals.assert_any_call('individual')
        with f.app.app_context(),f.clients.connect() as db:
            row=db.execute('SELECT * FROM settings_connection_audit').fetchone()
        self.assertEqual(row['result'],'ok')
        self.assertEqual(row['capabilities'],'account:urn:stalwart:jmap\nglobal:urn:stalwart:jmap')
        self.assertNotIn('internal.example.test',str(tuple(row)))
        with patch.dict('os.environ',{'STALWART_API_KEY':'synthetic-key',
                                      'STALWART_API_URL':'https://mx.47flare.com'}):
            page=self.admin.get('/dashboard/settings/infrastructure/mail',headers=f.H)
        self.assertIn(b'urn:stalwart:jmap',page.data)
        self.assertIn('Diagnóstico avançado'.encode(),page.data)
        self.assertIn(b'<details class="mail-advanced">',page.data)
        self.assertNotIn(b'<details class="mail-advanced" open',page.data)
        self.assertIn('Ligação disponível'.encode(),page.data)
        self.assertIn('Validada no último teste'.encode(),page.data)

    def test_server_page_shows_clear_unconfigured_status_and_keeps_shell(self):
        with patch.dict('os.environ',{},clear=True):
            page=self.admin.get('/dashboard/settings/infrastructure/mail',headers=f.H)
        self.assertEqual(page.status_code,200)
        self.assertIn('Estado da ligação'.encode(),page.data)
        self.assertIn('Não configurado'.encode(),page.data)
        self.assertIn('Credencial administrativa'.encode(),page.data)
        self.assertIn('Não configurada'.encode(),page.data)
        self.assertIn('Endpoint configurado'.encode(),page.data)
        self.assertIn(b'class="shell"',page.data)
        self.assertIn(b'class="dock"',page.data)
        self.assertIn(b'preferences.js',page.data)

    def test_missing_flag_fails_closed_even_with_credentials(self):
        with patch.dict(settings.__dict__):
            settings.__dict__.pop('MAIL_CONNECTION_TEST_ENABLED',None)
            with patch.dict('os.environ',{'STALWART_API_URL':'https://mx.47flare.com','STALWART_API_KEY':'synthetic-admin-key','STALWART_API_KEY_ID':'synthetic-id'}),patch.object(settings,'stalwart_read_adapter',side_effect=AssertionError('network adapter must not be constructed')) as factory:
                response=self.admin.post('/dashboard/settings/infrastructure/mail/test',headers=f.H,data={'csrf':'admin-csrf','enabled':'true'})
        self.assertEqual(response.status_code,200)
        self.assertIn('Teste de ligação desativado por segurança'.encode(),response.data)
        self.assertIn('Nenhum pedido será enviado ao Stalwart'.encode(),self.admin.get('/dashboard/settings/infrastructure/mail',headers=f.H).data)
        factory.assert_not_called()
        with f.app.app_context(),f.clients.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM settings_connection_audit').fetchone()[0],0)

    def test_explicitly_closed_and_invalid_values_do_not_construct_adapter(self):
        for value in (False,None,'true',1,{},[],'1'):
            with self.subTest(value=value),patch.dict(f.app.config,{'MAIL_CONNECTION_TEST_ENABLED':value}):
                with patch.object(settings,'stalwart_read_adapter',side_effect=AssertionError('adapter must not be constructed')) as factory:
                    response=self.admin.post('/dashboard/settings/infrastructure/mail/test',headers=f.H,data={'csrf':'admin-csrf'})
                self.assertEqual(response.status_code,200)
                self.assertIn('Teste de ligação desativado'.encode(),response.data)
                factory.assert_not_called()

    def test_superadmin_closed_flag_and_get_never_contact_stalwart_or_leak_credentials(self):
        secrets={'STALWART_API_URL':'https://synthetic-user:synthetic-password@mx.47flare.com/?token=synthetic-url-token',
                 'STALWART_API_KEY':'synthetic-admin-key','STALWART_API_KEY_ID':'synthetic-id'}
        with patch.dict('os.environ',secrets),patch.object(settings,'stalwart_read_adapter',side_effect=AssertionError('must not contact Stalwart')) as factory,self.assertNoLogs(level='DEBUG'):
            page=self.admin.get('/dashboard/settings/infrastructure/mail',headers=f.H)
            response=self.admin.post('/dashboard/settings/infrastructure/mail/test',headers=f.H,data={'csrf':'admin-csrf'})
        self.assertEqual(response.status_code,200)
        self.assertIn('Configurada'.encode(),response.data)
        self.assertIn('Nenhuma consulta externa foi executada'.encode(),response.data)
        for secret in secrets.values():
            self.assertNotIn(secret.encode(),page.data)
            self.assertNotIn(secret.encode(),response.data)
        factory.assert_not_called()
        with f.app.app_context(),f.clients.connect() as db:
            rows=db.execute('SELECT tested_at,actor,result FROM settings_connection_audit').fetchall()
        self.assertEqual(rows,[])
        self.assertFalse(stalwart_write.OPERATIONAL_WRITES_ENABLED)
        self.assertFalse(stalwart_write.TEST_WRITE_AUTHORIZED)
        self.assertEqual(stalwart_write.TEST_WRITE_SCOPE,{})
        self.assertFalse(stalwart_write.C4_ATOMIC_ID_PRECONDITION_VERIFIED)
        self.assertIs(settings.MAIL_CONNECTION_TEST_ENABLED,False)

    def test_get_does_not_construct_adapter(self):
        with patch.object(settings,'stalwart_read_adapter',side_effect=AssertionError('GET page must not contact provider')) as factory:
            response=self.admin.get('/dashboard/settings/infrastructure/mail',headers=f.H)
        self.assertEqual(response.status_code,200)
        self.assertIn('desativado'.encode(),response.data.lower())
        factory.assert_not_called()

    def test_authorized_test_uses_fake_adapter_once_and_audit_excludes_secrets(self):
        secrets={'STALWART_API_URL':'https://synthetic-user:synthetic-password@mx.47flare.com/?token=synthetic-url-token',
                 'STALWART_API_KEY':'synthetic-admin-key','STALWART_API_KEY_ID':'synthetic-id'}
        fake=Mock()
        fake.health.return_value={'ready':True}
        fake.diagnose_session.return_value={
            'http_status':200,'body_type':'object','root_fields':['accounts','apiUrl','capabilities'],
            'global_capabilities_type':'object',
            'global_capability_names':['urn:stalwart:jmap'],'management_global':True,
            'accounts_type':'object','account_count':1,'account_capabilities_types':['object'],
            'account_capability_entries':1,'account_capability_names':['urn:stalwart:jmap'],
            'management_in_account_capabilities':True,
            'management_available':True,
            'top_level_account_capabilities_type':'missing',
            'api_url_present':True,'api_url_valid':True,
            'api_url_matches_configured_endpoint':True,
        }
        fake.list_principals.return_value=[{'name':'fixture.example.test'}]
        with patch.dict('os.environ',secrets),patch.object(settings,'MAIL_CONNECTION_TEST_ENABLED',True),patch.object(settings,'stalwart_read_adapter',return_value=fake) as factory:
            response=self.admin.post('/dashboard/settings/infrastructure/mail/test',headers=f.H,data={'csrf':'admin-csrf','enabled':'false'})
        self.assertEqual(response.status_code,303)
        factory.assert_called_once_with()
        fake.health.assert_called_once_with()
        fake.diagnose_session.assert_called_once_with()
        fake.list_principals.assert_has_calls([call('domain'),call('individual')])
        fake.list_principals.assert_any_call('individual')
        with f.app.app_context(),f.clients.connect() as db:
            row=db.execute('SELECT tested_at,actor,result FROM settings_connection_audit').fetchone()
        self.assertEqual(row['result'],'ok')
        for secret in secrets.values():
            self.assertNotIn(secret,str(tuple(row)))
            self.assertNotIn(secret.encode(),response.data)

    def test_missing_management_capability_is_audited_as_safe_code(self):
        from maily.errors import EmailProviderError
        fake=Mock()
        fake.health.return_value={'ready':True}
        fake.diagnose_session.return_value={
            'http_status':200,'body_type':'object','root_fields':['accounts','apiUrl','capabilities'],
            'global_capabilities_type':'object',
            'global_capability_names':['urn:ietf:params:jmap:core'],'management_global':False,
            'accounts_type':'object','account_count':1,'account_capabilities_types':['object'],
            'account_capability_entries':1,'account_capability_names':[],
            'management_in_account_capabilities':False,
            'management_available':False,
            'top_level_account_capabilities_type':'missing',
            'api_url_present':True,'api_url_valid':True,
            'api_url_matches_configured_endpoint':True,
        }
        with patch.object(settings,'MAIL_CONNECTION_TEST_ENABLED',True),\
                patch.object(settings,'stalwart_read_adapter',return_value=fake):
            response=self.admin.post('/dashboard/settings/infrastructure/mail/test',
                headers=f.H,data={'csrf':'admin-csrf'})
        self.assertEqual(response.status_code,303)
        fake.list_principals.assert_not_called()
        with f.app.app_context(),f.clients.connect() as db:
            row=db.execute('SELECT result,capabilities FROM settings_connection_audit').fetchone()
        self.assertEqual(tuple(row),('unavailable','error:jmap_management_capability_missing'))
        page=self.admin.get('/dashboard/settings/infrastructure/mail',headers=f.H)
        self.assertIn(b'jmap_management_capability_missing',page.data)

    def test_account_scoped_management_capability_allows_separate_read_queries(self):
        fake=Mock()
        fake.health.return_value={'ready':True}
        fake.diagnose_session.return_value={
            'http_status':200,'body_type':'object','root_fields':['accounts','apiUrl','capabilities'],
            'global_capabilities_type':'object','global_capability_names':['urn:ietf:params:jmap:core'],
            'management_global':False,'accounts_type':'object','account_count':1,
            'account_capabilities_types':['object'],'account_capability_entries':19,
            'account_capability_names':['urn:stalwart:jmap'],
            'management_in_account_capabilities':True,'management_available':True,
            'top_level_account_capabilities_type':'missing','api_url_present':True,
            'api_url_valid':True,'api_url_matches_configured_endpoint':True,
        }
        fake.list_principals.side_effect=lambda kind: ([{'id':'opaque'}] if kind=='domain' else [])
        with patch.object(settings,'MAIL_CONNECTION_TEST_ENABLED',True),\
                patch.object(settings,'stalwart_read_adapter',return_value=fake):
            response=self.admin.post('/dashboard/settings/infrastructure/mail/test',
                headers=f.H,data={'csrf':'admin-csrf'})
        self.assertEqual(response.status_code,303)
        fake.list_principals.assert_has_calls([call('domain'),call('individual')])
        with f.app.app_context(),f.clients.connect() as db:
            row=db.execute('SELECT result,capabilities FROM settings_connection_audit').fetchone()
        self.assertEqual(tuple(row),(
            'ok','account:urn:stalwart:jmap\nglobal:urn:ietf:params:jmap:core'))
