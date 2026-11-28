"""Dashboard lab routes are synthetic-only and share the transactional engine."""
import hashlib
import re
import unittest
from unittest.mock import patch

import test_panel as f
import clients
import email_manager as email
import mail_lab_engine as engine
import stalwart_write
from maily.services import remote_mail_operations as remote_ops


class EmailLabRoutesTests(unittest.TestCase):
    DOMAIN='mail.example.test'
    def setUp(self):
        f.prepare()
        self.original_testing=f.app.testing
        f.app.testing=True
        f.app.config['MAIL_LAB_UI']=True
        self.admin=f.session_admin()
        self.owner=f.session_client(f.CA,'subject-a')
        self.other=f.session_client(f.CB,'subject-b')
        with f.app.app_context(): remote_ops.initialise()
        with f.app.app_context(),clients.connect() as db:
            for table in ('lab_mail_credential_attempts','lab_mail_operation_audit','lab_mail_operations',
                          'lab_mail_limits','lab_mail_aliases','lab_mail_usage','email_audit',
                          'email_aliases','email_accounts','email_domains'):
                db.execute('DELETE FROM '+table)
            db.execute('DELETE FROM maily_remote_operation_events')
            db.execute('DELETE FROM maily_remote_operations')
            db.execute('INSERT INTO assignments VALUES(?,?,?)',(self.DOMAIN,f.CA,'local'))
            db.execute("INSERT INTO assignment_services VALUES(?,'email')",(self.DOMAIN,))
            db.execute("INSERT INTO email_domains VALUES(?,?, 'active',1073741824,0,?)",(self.DOMAIN,f.CA,f.NOW))
            db.execute("INSERT INTO email_accounts VALUES(?,?,?,?,'active',104857600,0,?)",
                       ('c'*32,'info@'+self.DOMAIN,self.DOMAIN,f.CA,f.NOW))
            service_id=db.execute('SELECT association_id FROM test_email_service_associations WHERE domain=?',
                                  (self.DOMAIN,)).fetchone()['association_id']
            db.execute('INSERT INTO maily_email_account_service_links(account_id,service_id) VALUES(?,?)',
                       ('c'*32,service_id))
        f.set_client_permission(f.CA,'email',True,True)
        f.set_client_permission(f.CB,'email',True,False)
        with f.app.app_context(): engine.set_limits(f.CA,3,10,1073741824)
        self.base={'csrf':'admin-csrf','client_id':f.CA,'idempotency_key':'a'*32}

    def tearDown(self):
        f.app.config['MAIL_LAB_UI']=False
        with f.app.app_context(),clients.connect() as db:
            for table in ('lab_mail_credential_attempts','lab_mail_operation_audit','lab_mail_operations',
                          'lab_mail_limits','lab_mail_aliases','lab_mail_usage'):
                db.execute('DELETE FROM '+table)
            db.execute('DELETE FROM maily_remote_operation_events')
            db.execute('DELETE FROM maily_remote_operations')
        f.app.testing=self.original_testing

    def post(self, action, **values):
        return self.admin.post('/dashboard/email/lab/operations',headers=f.H,
                               data={**self.base,'action':action,**values})

    def test_lab_links_are_only_enabled_inside_explicit_synthetic_runtime(self):
        page=self.admin.get('/dashboard/email',headers=f.H)
        self.assertEqual(page.status_code,200)
        self.assertIn(b'/dashboard/email/lab',page.data)
        with f.app.app_context():
            self.assertIs(type(email.adapter()),email.SimulatedCatalogueAdapter)
            with patch.object(email,'StalwartAdapter',side_effect=AssertionError('network provider must not be built')):
                self.assertEqual(self.admin.get('/dashboard/email/lab?client_id='+f.CA,headers=f.H).status_code,200)
        f.app.config['MAIL_LAB_UI']=False
        self.assertEqual(self.admin.get('/dashboard/email/lab',headers=f.H).status_code,404)
        f.app.config['MAIL_LAB_UI']=True
        f.app.testing=False
        self.assertEqual(self.admin.get('/dashboard/email/lab',headers=f.H).status_code,404)
        f.app.testing=True

    def test_client_scope_is_explicit_and_view_only_does_not_show_actions(self):
        self.assertEqual(self.other.get('/dashboard/client/email/lab',headers=f.H).status_code,403)
        f.set_client_permission(f.CA,'email',True,False)
        page=self.owner.get('/dashboard/client/email/lab',headers=f.H)
        self.assertEqual(page.status_code,200)
        self.assertIn(b'info@mail.example.test',page.data)
        self.assertNotIn(b'Criar caixa simulada',page.data)
        response=self.owner.post('/dashboard/client/email/lab/operations',headers=f.H,
            data={'csrf':'client-csrf','action':'create_account','domain':self.DOMAIN,
                  'local_part':'denied','quota_bytes':'100','password':'Synthetic-Only-Password-987!',
                  'password_confirmation':'Synthetic-Only-Password-987!','idempotency_key':'b'*32})
        self.assertEqual(response.status_code,403)

    def test_create_quota_password_alias_and_delete_use_journal_without_stalwart(self):
        secret='Synthetic-Only-Password-987!'
        payload={'csrf':'admin-csrf','client_id':f.CA,'action':'create_account','domain':self.DOMAIN,
            'local_part':'newbox','quota_bytes':'104857600','password':secret,
            'password_confirmation':secret,'idempotency_key':'c'*32}
        with patch.object(email,'adapter',side_effect=AssertionError('no Stalwart access')), \
             patch.object(email,'StalwartAdapter',side_effect=AssertionError('no Stalwart access')):
            created=self.admin.post('/dashboard/email/lab/operations',headers=f.H,data=payload)
            self.assertEqual(created.status_code,303)
            account=self.admin.get('/dashboard/email/lab?client_id='+f.CA,headers=f.H)
            self.assertEqual(account.status_code,200)
            self.assertIn(b'newbox@mail.example.test',account.data)
            changed=self.post('quota',idempotency_key='d'*32,address='newbox@'+self.DOMAIN,quota_bytes='157286400')
            self.assertEqual(changed.status_code,303)
            alias=self.post('alias_create',idempotency_key='e'*32,source='alias@'+self.DOMAIN,destination='newbox@'+self.DOMAIN)
            self.assertEqual(alias.status_code,303)
            password=self.post('password',idempotency_key='f'*32,address='newbox@'+self.DOMAIN,
                               password='New-Synthetic-Password-987!')
            self.assertEqual(password.status_code,303)
            remove=self.post('alias_delete',idempotency_key='1'*32,source='alias@'+self.DOMAIN,destination='newbox@'+self.DOMAIN)
            self.assertEqual(remove.status_code,303)
            delete=self.post('delete_account',idempotency_key='2'*32,address='newbox@'+self.DOMAIN,confirm_operation='yes')
            self.assertEqual(delete.status_code,303)
        with f.app.app_context(),clients.connect() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM email_accounts WHERE address=?',('newbox@'+self.DOMAIN,)).fetchone())
            tables=[row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            persisted='\n'.join(str(tuple(row)) for table in tables for row in db.execute('SELECT * FROM "'+table.replace('"','""')+'"'))
        for value in (secret,'New-Synthetic-Password-987!',hashlib.sha256(secret.encode()).hexdigest()):
            self.assertNotIn(value,persisted)
        self.assertFalse(stalwart_write.OPERATIONAL_WRITES_ENABLED)
        self.assertFalse(stalwart_write.TEST_WRITE_AUTHORIZED)
        self.assertEqual(stalwart_write.TEST_WRITE_SCOPE,{})
        self.assertFalse(stalwart_write.C4_ATOMIC_ID_PRECONDITION_VERIFIED)

    def test_admin_domain_create_and_limit_update_are_audited_without_ownership_assignment(self):
        result=self.post('create_domain',idempotency_key='3'*32,domain='new.example.test')
        self.assertEqual(result.status_code,303)
        result=self.post('set_limits',idempotency_key='4'*32,max_domains='3',max_accounts='12',total_bytes='2147483648')
        self.assertEqual(result.status_code,303)
        with f.app.app_context(),clients.connect() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM assignments WHERE domain=?',('new.example.test',)).fetchone())
            self.assertEqual(db.execute("SELECT COUNT(*) FROM email_audit WHERE action='mail_limits_set'").fetchone()[0],1)
            self.assertEqual(db.execute("SELECT state FROM lab_mail_operations WHERE action='domain_create'").fetchone()['state'],'confirmed')

    def test_remote_account_operation_is_locked_and_checks_exact_jmap_identity(self):
        payload={'csrf':'admin-csrf','action':'quota','remote_id':'acct-opaque','address':'info@'+self.DOMAIN,
                 'quota_bytes':'1048576','idempotency_key':'7'*32}
        from unittest.mock import Mock
        provider=Mock()
        provider.set_quota.return_value={'state':'confirmed'}
        with f.app.test_request_context('/dashboard/email/'+self.DOMAIN+'/accounts/operations',method='POST',data=payload), \
             patch.object(email.core.authorization,'require_superadmin'), \
             patch.object(email.core.authorization,'require_csrf'), \
             patch.object(email.core.identity,'admin_subject',return_value='test-superadmin'), \
             patch.object(email.core.identity,'csrf_token',return_value='csrf'), \
             patch.object(email,'_atlas_core_mode',return_value=False), \
             patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(stalwart_write,'JMAP_WRITE_ENABLED',False), \
             patch.object(email,'_write_adapter',side_effect=AssertionError('locked route must not build provider')):
            response=email.remote_account_operation(self.DOMAIN)
        self.assertEqual(response[1],503)

        provider.read_individual_identity.return_value={'id':'acct-opaque','emails':['info@'+self.DOMAIN],
                                                         'usedQuota':0,'quota':1048576}
        with f.app.test_request_context('/dashboard/email/'+self.DOMAIN+'/accounts/operations',method='POST',data=payload), \
             patch.object(email.core.authorization,'require_superadmin'), \
             patch.object(email.core.authorization,'require_csrf'), \
             patch.object(email.core.identity,'admin_subject',return_value='test-superadmin'), \
             patch.object(email.core.identity,'csrf_token',return_value='csrf'), \
             patch.object(email,'_atlas_core_mode',return_value=False), \
             patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True), \
             patch.object(stalwart_write,'JMAP_UPDATE_ENABLED',True), \
             patch.object(email,'_write_adapter',return_value=provider):
            response=email.remote_account_operation(self.DOMAIN)
        self.assertEqual(response.status_code,303)
        provider.set_quota.assert_called_once_with('info@'+self.DOMAIN,'acct-opaque',1048576)

    def test_remote_operation_conflict_shows_sanitized_correlation_and_phase(self):
        from unittest.mock import Mock
        payload={'csrf':'admin-csrf','action':'quota','remote_id':'acct-opaque',
                 'address':'info@'+self.DOMAIN,'quota_bytes':'1048576','idempotency_key':'6'*32}
        conflict=remote_ops.OperationConflict('idempotency_conflict')
        with f.app.test_request_context('/dashboard/email/'+self.DOMAIN+'/accounts/operations',method='POST',data=payload), \
             patch.object(email.core.authorization,'require_superadmin'), \
             patch.object(email.core.authorization,'require_csrf'), \
             patch.object(email.core.identity,'admin_subject',return_value='test-superadmin'), \
             patch.object(email.core.identity,'csrf_token',return_value='csrf'), \
             patch.object(email.core.identity,'is_superadmin',return_value=True), \
             patch.object(email,'_atlas_core_mode',return_value=False), \
             patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True), \
             patch.object(stalwart_write,'JMAP_UPDATE_ENABLED',True), \
             patch.object(email,'_write_adapter',return_value=Mock()), \
             patch.object(remote_ops,'execute',side_effect=conflict):
            response=email.remote_account_operation(self.DOMAIN)
        self.assertEqual(response[1],409)
        page=response[0]
        self.assertIn('Diagnóstico sanitizado',page)
        self.assertIn('operation_journal',page)
        self.assertIn('operation_conflict',page)
        self.assertRegex(page,r'<code>[0-9a-f]{24}</code>')

    def test_remote_operation_journal_replays_and_reconciles_without_resending(self):
        from unittest.mock import Mock
        from maily.adapters.stalwart_write import WriteUncertain
        provider=Mock()
        provider.set_quota.return_value={'id':'acct-opaque','state':'confirmed'}
        actor='superadmin-subject'
        key='9'*32
        with f.app.app_context():
            first=remote_ops.execute(provider,actor,key,'quota',self.DOMAIN,'info@'+self.DOMAIN,
                                     'acct-opaque',1048576)
            replay=remote_ops.execute(provider,actor,key,'quota',self.DOMAIN,'info@'+self.DOMAIN,
                                      'acct-opaque',1048576)
        self.assertEqual(first['state'],'confirmed')
        self.assertTrue(replay['replayed'])
        provider.set_quota.assert_called_once()
        with f.app.app_context(),self.assertRaises(remote_ops.OperationConflict):
            remote_ops.execute(provider,actor,key,'quota',self.DOMAIN,'info@'+self.DOMAIN,
                                'acct-opaque',2097152)

        pending_key='8'*32
        provider.reset_mock()
        provider.set_quota.side_effect=WriteUncertain(remote_id='acct-opaque')
        provider.read_individual_identity.return_value={'id':'acct-opaque','quota':524288,'emails':['info@'+self.DOMAIN]}
        with f.app.app_context(),self.assertRaises(remote_ops.OperationUncertain) as caught:
            remote_ops.execute(provider,actor,pending_key,'quota',self.DOMAIN,'info@'+self.DOMAIN,
                                'acct-opaque',2097152)
        with f.app.app_context(),clients.connect() as db:
            journal_id=db.execute('SELECT id FROM maily_remote_operations WHERE idempotency_key=?',
                                  (pending_key,)).fetchone()['id']
        self.assertEqual(caught.exception.operation_id, journal_id)
        with f.app.app_context(),self.assertRaises(remote_ops.OperationUncertain):
            remote_ops.execute(provider,actor,pending_key,'quota',self.DOMAIN,'info@'+self.DOMAIN,
                                'acct-opaque',2097152)
        provider.set_quota.assert_called_once()
        self.assertEqual(provider.read_individual_identity.call_count,2)

    def test_credential_reset_journals_no_secret_and_never_replays_same_key(self):
        from unittest.mock import Mock
        provider=Mock()
        provider.read_individual_identity.return_value={'id':'acct-opaque','emails':['info@'+self.DOMAIN]}
        provider.set_account_password_jmap.return_value={'id':'acct-opaque','state':'confirmed'}
        secret='Synthetic-Reset-Password-2026!'
        key='6'*32
        with f.app.app_context():
            result=remote_ops.execute_password_reset(provider,'superadmin-subject',key,self.DOMAIN,
                'info@'+self.DOMAIN,'acct-opaque',secret)
        self.assertEqual(result['state'],'accepted_unverified')
        with f.app.app_context(),self.assertRaises(remote_ops.OperationConflict):
            remote_ops.execute_password_reset(provider,'superadmin-subject',key,self.DOMAIN,
                'info@'+self.DOMAIN,'acct-opaque','Different-Password-2026!')
        provider.set_account_password_jmap.assert_called_once_with('acct-opaque',secret,domain=self.DOMAIN)
        with f.app.app_context(),clients.connect() as db:
            persisted=str(db.execute('SELECT * FROM maily_remote_operations WHERE id=?',(result['id'],)).fetchone())
        self.assertNotIn(secret,persisted)

    def test_csrf_and_client_id_spoofing_fail_closed(self):
        bad=self.admin.post('/dashboard/email/lab/operations',headers=f.H,
            data={**self.base,'csrf':'invalid','action':'create_domain','domain':'other.example.test'})
        self.assertEqual(bad.status_code,403)
        bad=self.owner.post('/dashboard/client/email/lab/operations',headers=f.H,
            data={'csrf':'client-csrf','client_id':f.CB,'action':'create_account','domain':self.DOMAIN,
                  'local_part':'cross','quota_bytes':'100','password':'Synthetic-Only-Password-987!',
                  'password_confirmation':'Synthetic-Only-Password-987!','idempotency_key':'5'*32})
        self.assertEqual(bad.status_code,303)
        with f.app.app_context(),clients.connect() as db:
            row=db.execute('SELECT client_id,address FROM lab_mail_operations').fetchone()
            self.assertEqual((row['client_id'],row['address']),(f.CA,'cross@'+self.DOMAIN))


if __name__=='__main__': unittest.main(verbosity=2)
