"""Stalwart mailbox writes exercise the shared journal with an in-memory adapter only."""
import unittest
import threading
import hashlib
from unittest.mock import Mock, patch

import test_panel as f
import clients
import email_manager
import mail_lab_engine as engine
import stalwart_write
from maily.services import remote_mail_operations


class StalwartMailboxEngineTests(unittest.TestCase):
    ADDRESS='box@mail.example.test'
    DOMAIN='mail.example.test'

    def setUp(self):
        f.prepare()
        self.ctx=f.app.app_context();self.ctx.push()
        email_manager.initialise()
        engine.initialise()
        with clients.connect() as db:
            for table in ('maily_remote_list_operation_events','maily_remote_list_operations',
                          'maily_remote_domain_mutation_events','maily_remote_domain_mutations',
                          'maily_remote_domain_deletion_events','maily_remote_domain_deletions'):
                db.execute('DELETE FROM '+table)
            for table in ('lab_mail_credential_attempts','lab_mail_operation_audit','lab_mail_operations','lab_mail_limits','lab_mail_aliases','lab_mail_usage',
                          'email_audit','email_aliases','email_accounts','email_domains'):
                db.execute('DELETE FROM '+table)
            db.execute('INSERT INTO assignments VALUES(?,?,?)',(self.DOMAIN,f.CA,'local'))
            db.execute('INSERT INTO assignment_services VALUES(?,?)',(self.DOMAIN,'email'))
            db.execute("INSERT INTO email_domains VALUES(?,?, 'active',1000,0,?)",(self.DOMAIN,f.CA,f.NOW))
        f.set_client_permission(f.CA,'email',True,True)
        self.mail_request=f.mail_client_request(f.CA);self.mail_request.__enter__()
        engine.set_limits(f.CA,1,3,1000)
        self.adapter=stalwart_write.StalwartWriteAdapter(session=Mock())
        self.adapter.create_individual=Mock(return_value={'id':77,'state':'confirmed','credential_state':'accepted'})
        self.adapter.read_individual_identity=Mock(return_value={
            'id':77,'type':'individual','emails':[self.ADDRESS],'name':self.ADDRESS,'quota':100})
        self.adapter.add_password=Mock(return_value={'id':77,'state':'accepted_unverified'})
        self.adapter.bind_credential_operation=Mock()
        self.adapter.verify_mail_auth=Mock(return_value={'imap':'verified','smtp':'verified'})
        self.provider=engine.StalwartOperationProvider(self.adapter)

    def tearDown(self):
        self.mail_request.__exit__(None,None,None)
        with clients.connect() as db:
            for table in ('lab_mail_credential_attempts','lab_mail_operation_audit','lab_mail_operations','lab_mail_limits','lab_mail_aliases','lab_mail_usage'):
                db.execute('DELETE FROM '+table)
        self.ctx.pop()

    def create(self,key='a'*32):
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True):
            return engine.create_account(self.provider,f.CA,self.ADDRESS,self.DOMAIN,100,key,password='fixture-temporary-password')

    def test_stalwart_create_confirms_remote_identity_then_updates_catalog_and_audit(self):
        op=self.create()
        self.assertEqual((op['state'],op['remote_id']),('confirmed','77'))
        self.adapter.create_individual.assert_called_once_with(self.ADDRESS,100,password='fixture-temporary-password')
        self.adapter.read_individual_identity.assert_called_once_with(self.ADDRESS)
        self.adapter.add_password.assert_not_called()
        self.adapter.verify_mail_auth.assert_called_once_with(self.ADDRESS,'fixture-temporary-password')
        with clients.connect() as db:
            account=db.execute('SELECT address,client_id,quota_bytes FROM email_accounts').fetchone()
            self.assertEqual(tuple(account),(self.ADDRESS,f.CA,100))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM email_audit WHERE action='mailbox_create_confirmed'").fetchone()[0],1)
            self.assertEqual(db.execute("SELECT state FROM lab_mail_operations WHERE id=?",(op['id'],)).fetchone()[0],'confirmed')
            tables=[r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
            persisted='\n'.join(str(tuple(row)) for table in tables for row in db.execute('SELECT * FROM "'+table+'"'))
            self.assertNotIn('fixture-temporary-password',persisted)
            self.assertNotIn(hashlib.sha256(b'fixture-temporary-password').hexdigest(),persisted)
            self.assertNotIn('pbkdf2-sha256',persisted)

    def test_domain_create_journals_once_and_leaves_core_domain_unassigned(self):
        provider=Mock()
        provider.create_domain=Mock(return_value={'id':'domain-opaque-7'})
        provider.list_principals=Mock(return_value=[{'id':'domain-opaque-7','name':'new.example.test'}])
        result=remote_mail_operations.execute_domain_create(provider,'admin@example.test','d1'*16,'new.example.test')
        replay=remote_mail_operations.execute_domain_create(provider,'admin@example.test','d1'*16,'new.example.test')
        self.assertEqual(result['state'],'confirmed')
        self.assertTrue(replay['replayed'])
        provider.create_domain.assert_called_once_with('new.example.test')
        with clients.connect() as db:
            self.assertIsNone(db.execute('SELECT client_id FROM email_domains WHERE domain=?',('new.example.test',)).fetchone()['client_id'])
            self.assertIsNone(db.execute('SELECT 1 FROM assignments WHERE domain=?',('new.example.test',)).fetchone())

    def test_uncertain_domain_create_replay_never_sends_second_create(self):
        provider=Mock()
        provider.create_domain=Mock(side_effect=stalwart_write.WriteUncertain())
        with self.assertRaises(remote_mail_operations.OperationUncertain):
            remote_mail_operations.execute_domain_create(provider,'admin@example.test','d2'*16,'uncertain.example.test')
        with self.assertRaises(remote_mail_operations.OperationUncertain):
            remote_mail_operations.execute_domain_create(provider,'admin@example.test','d2'*16,'uncertain.example.test')
        provider.create_domain.assert_called_once_with('uncertain.example.test')

    def test_domain_create_conflicts_with_existing_catalogue_domain(self):
        provider=Mock()
        provider.create_domain=Mock()
        with self.assertRaises(remote_mail_operations.OperationConflict):
            remote_mail_operations.execute_domain_create(provider,'admin@example.test','d3'*16,self.DOMAIN)
        provider.create_domain.assert_not_called()

    def test_domain_enable_is_journalled_and_replay_only_reads(self):
        before={'id':'domain-opaque-7','name':self.DOMAIN,'enable':False}
        after={**before,'enable':True}
        provider=Mock()
        provider.list_principals.side_effect=[[before],[after],[after]]
        provider.update_domain.return_value={'id':'domain-opaque-7','state':'confirmed'}
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True):
            result=remote_mail_operations.execute_domain_update(
                provider,'admin@example.test','da'*16,self.DOMAIN,'domain-opaque-7',True)
            replay=remote_mail_operations.execute_domain_update(
                provider,'admin@example.test','da'*16,self.DOMAIN,'domain-opaque-7',True)
        self.assertEqual(result['state'],'confirmed')
        self.assertTrue(replay['replayed'])
        provider.update_domain.assert_called_once_with('domain-opaque-7',True)
        self.assertEqual(provider.list_principals.call_count,2)
        with clients.connect() as db:
            self.assertEqual(db.execute('SELECT state FROM maily_remote_domain_mutations').fetchone()['state'],'confirmed')

    def test_uncertain_domain_update_replay_never_sends_second_write(self):
        before={'id':'domain-opaque-7','name':self.DOMAIN,'enable':False}
        provider=Mock()
        provider.list_principals.return_value=[before]
        provider.update_domain.side_effect=stalwart_write.WriteUncertain()
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True):
            with self.assertRaises(remote_mail_operations.OperationUncertain):
                remote_mail_operations.execute_domain_update(
                    provider,'admin@example.test','db'*16,self.DOMAIN,'domain-opaque-7',True)
            with self.assertRaises(remote_mail_operations.OperationUncertain):
                remote_mail_operations.execute_domain_update(
                    provider,'admin@example.test','db'*16,self.DOMAIN,'domain-opaque-7',True)
        provider.update_domain.assert_called_once_with('domain-opaque-7',True)

    def test_domain_delete_is_journalled_and_removes_unassigned_catalogue_row(self):
        domain='empty.example.test'
        with clients.connect() as db:
            db.execute("INSERT INTO email_domains VALUES(?,NULL,'active',0,0,?)",(domain,f.NOW))
        remote={'id':'domain-empty-1','name':domain,'enable':True}
        provider=Mock()
        provider.list_principals.side_effect=[[remote],[]]
        provider.delete_domain.return_value={'id':'domain-empty-1','state':'confirmed'}
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True):
            result=remote_mail_operations.execute_domain_delete(
                provider,'admin@example.test','dc'*16,domain,'domain-empty-1',domain)
            replay=remote_mail_operations.execute_domain_delete(
                provider,'admin@example.test','dc'*16,domain,'domain-empty-1',domain)
        self.assertEqual(result['state'],'confirmed')
        self.assertTrue(replay['replayed'])
        provider.delete_domain.assert_called_once_with(domain,'domain-empty-1',domain)
        with clients.connect() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM email_domains WHERE domain=?',(domain,)).fetchone())
            self.assertEqual(db.execute('SELECT state FROM maily_remote_domain_deletions').fetchone()['state'],'confirmed')

    def test_uncertain_domain_delete_replay_confirms_absence_without_second_delete(self):
        domain='pending.example.test'
        remote={'id':'domain-pending-1','name':domain,'enable':True}
        provider=Mock()
        provider.list_principals.side_effect=[[remote],[]]
        provider.delete_domain.side_effect=stalwart_write.WriteUncertain()
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True):
            with self.assertRaises(remote_mail_operations.OperationUncertain):
                remote_mail_operations.execute_domain_delete(
                    provider,'admin@example.test','dd'*16,domain,'domain-pending-1',domain)
            replay=remote_mail_operations.execute_domain_delete(
                provider,'admin@example.test','dd'*16,domain,'domain-pending-1',domain)
        self.assertTrue(replay['replayed'])
        provider.delete_domain.assert_called_once_with(domain,'domain-pending-1',domain)

    def test_assigned_domain_cannot_be_deleted_even_by_superadmin_operation(self):
        provider=Mock()
        with self.assertRaises(remote_mail_operations.OperationConflict):
            remote_mail_operations.execute_domain_delete(
                provider,'admin@example.test','de'*16,self.DOMAIN,'domain-opaque-7',self.DOMAIN)
        provider.delete_domain.assert_not_called()

    def test_mailing_list_create_journals_hash_only_and_replay_does_not_write(self):
        provider=Mock()
        provider.create_mailing_list.return_value={'id':'list-opaque-2'}
        provider.read_mailing_list.return_value={
            'id':'list-opaque-2','emailAddress':'news@'+self.DOMAIN,
            'domainId':'domain-opaque-7','description':'News',
            'recipients':['member.one@example.test','member.two@example.test']}
        members=['member.one@example.test','member.two@example.test']
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True):
            result=remote_mail_operations.execute_mailing_list_operation(
                provider,'admin@example.test','a1'*16,'create','domain-opaque-7',
                'news@'+self.DOMAIN,recipients=members,description='News')
            replay=remote_mail_operations.execute_mailing_list_operation(
                provider,'admin@example.test','a1'*16,'create','domain-opaque-7',
                'news@'+self.DOMAIN,recipients=members,description='News')
        self.assertEqual(result['state'],'confirmed')
        self.assertTrue(replay['replayed'])
        provider.create_mailing_list.assert_called_once_with('news@'+self.DOMAIN,members,'News')
        with clients.connect() as db:
            persisted='\n'.join(str(tuple(row)) for table in
                ('maily_remote_list_operations','maily_remote_list_operation_events')
                for row in db.execute('SELECT * FROM '+table))
        self.assertNotIn(members[0],persisted)
        self.assertNotIn(members[1],persisted)

    def test_uncertain_mailing_list_update_reconciles_without_repeating_write(self):
        provider=Mock()
        provider.set_mailing_list_recipients.side_effect=stalwart_write.WriteUncertain(remote_id='list-opaque-3')
        provider.read_mailing_list.return_value={
            'id':'list-opaque-3','emailAddress':'news@'+self.DOMAIN,
            'recipients':['old@example.test']}
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True):
            with self.assertRaises(remote_mail_operations.OperationUncertain):
                remote_mail_operations.execute_mailing_list_operation(
                    provider,'admin@example.test','a2'*16,'recipients','domain-opaque-7',
                    'news@'+self.DOMAIN,remote_id='list-opaque-3',recipients=['new@example.test'])
            with self.assertRaises(remote_mail_operations.OperationUncertain):
                remote_mail_operations.execute_mailing_list_operation(
                    provider,'admin@example.test','a2'*16,'recipients','domain-opaque-7',
                    'news@'+self.DOMAIN,remote_id='list-opaque-3',recipients=['new@example.test'])
        provider.set_mailing_list_recipients.assert_called_once()

    def test_mailing_list_delete_uses_exact_confirmation_and_replays_by_read(self):
        provider=Mock()
        provider.delete_mailing_list.return_value={'id':'list-opaque-4','state':'confirmed'}
        provider.read_mailing_list.return_value=None
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True), \
             patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True):
            result=remote_mail_operations.execute_mailing_list_operation(
                provider,'admin@example.test','a3'*16,'delete','domain-opaque-7',
                'news@'+self.DOMAIN,remote_id='list-opaque-4',confirmation='news@'+self.DOMAIN)
            replay=remote_mail_operations.execute_mailing_list_operation(
                provider,'admin@example.test','a3'*16,'delete','domain-opaque-7',
                'news@'+self.DOMAIN,remote_id='list-opaque-4',confirmation='news@'+self.DOMAIN)
        self.assertEqual(result['state'],'confirmed')
        self.assertTrue(replay['replayed'])
        provider.delete_mailing_list.assert_called_once()

    def test_remote_account_create_confirms_identity_binds_owner_and_never_stores_password(self):
        provider=Mock()
        provider.create_individual.return_value={'id':'account-opaque-9','state':'confirmed'}
        provider.read_individual_identity.return_value={
            'id':'account-opaque-9','type':'individual','emails':['newbox@'+self.DOMAIN],
            'quota':104857600,'usedQuota':0}
        secret='Synthetic-Only-Account-Password-456!'
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True),patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True),patch.object(stalwart_write,'JMAP_CREATE_ENABLED',True):
            result=remote_mail_operations.execute_account_create(provider,'client:'+f.CA,'f1'*16,
                f.CA,self.DOMAIN,'newbox@'+self.DOMAIN,104857600,secret)
            replay=remote_mail_operations.reconcile_account_create(provider,'client:'+f.CA,'f1'*16,
                f.CA,self.DOMAIN,'newbox@'+self.DOMAIN,104857600)
        self.assertEqual(result['state'],'confirmed')
        self.assertTrue(replay['replayed'])
        provider.create_individual.assert_called_once_with('newbox@'+self.DOMAIN,104857600,password=secret)
        with clients.connect() as db:
            row=db.execute('SELECT client_id,domain,quota_bytes FROM email_accounts WHERE address=?',('newbox@'+self.DOMAIN,)).fetchone()
            self.assertEqual(tuple(row),(f.CA,self.DOMAIN,104857600))
            tables=[r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
            persisted='\n'.join(str(tuple(row)) for table in tables for row in db.execute('SELECT * FROM "'+table+'"'))
            self.assertNotIn(secret,persisted)

    def test_uncertain_remote_account_create_reconcile_does_not_repeat_write(self):
        provider=Mock()
        provider.create_individual.side_effect=stalwart_write.WriteUncertain(remote_id='account-opaque-10')
        provider.read_individual_identity.side_effect=TimeoutError()
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True),patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True):
            with self.assertRaises(remote_mail_operations.OperationUncertain):
                remote_mail_operations.execute_account_create(provider,'client:'+f.CA,'f2'*16,
                    f.CA,self.DOMAIN,'retry@'+self.DOMAIN,104857600,'Synthetic-Only-Account-Password-789!')
            with self.assertRaises(remote_mail_operations.OperationUncertain):
                remote_mail_operations.reconcile_account_create(provider,'client:'+f.CA,'f2'*16,
                    f.CA,self.DOMAIN,'retry@'+self.DOMAIN,104857600)
        provider.create_individual.assert_called_once_with('retry@'+self.DOMAIN,104857600,
            password='Synthetic-Only-Account-Password-789!')

    def test_authorization_revocation_after_remote_account_create_leaves_no_local_owner(self):
        provider=Mock()
        def create_then_revoke(*args,**kwargs):
            with clients.connect() as db:
                db.execute("DELETE FROM assignment_services WHERE domain=? AND service='email'",(self.DOMAIN,))
            return {'id':'account-opaque-11','state':'confirmed'}
        provider.create_individual.side_effect=create_then_revoke
        provider.read_individual_identity.return_value={
            'id':'account-opaque-11','type':'individual','emails':['revoked@'+self.DOMAIN],
            'quota':104857600,'usedQuota':0}
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True),patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True):
            with self.assertRaises(remote_mail_operations.OperationUncertain):
                remote_mail_operations.execute_account_create(provider,'client:'+f.CA,'f3'*16,
                    f.CA,self.DOMAIN,'revoked@'+self.DOMAIN,104857600,'Synthetic-Only-Account-Password-000!')
        with clients.connect() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM email_accounts WHERE address=?',('revoked@'+self.DOMAIN,)).fetchone())

    def test_current_jmap_opaque_account_id_survives_create_credential_and_reconcile(self):
        adapter=stalwart_write.JmapWriteAdapter(session=Mock())
        adapter.create_individual=Mock(return_value={'id':'acct-opaque-7f31','state':'confirmed'})
        adapter.read_individual_identity=Mock(return_value={
            'id':'acct-opaque-7f31','type':'individual','emails':[self.ADDRESS],
            'name':self.ADDRESS,'quota':100})
        adapter.set_account_password_jmap=Mock(return_value={'id':'acct-opaque-7f31','state':'accepted_unverified'})
        adapter.verify_mail_auth=Mock(return_value={'imap':'verified','smtp':'verified'})
        provider=engine.StalwartOperationProvider(adapter)
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True):
            op=engine.create_account(provider,f.CA,self.ADDRESS,self.DOMAIN,100,'c3'*16,
                                     password='fixture-temporary-password')
            reconciled=engine.reconcile(provider,op['id'])
        self.assertEqual(op['remote_id'],'acct-opaque-7f31')
        self.assertEqual(reconciled['state'],'confirmed')
        adapter.create_individual.assert_called_once_with(
            self.ADDRESS,100,password='fixture-temporary-password')
        adapter.set_account_password_jmap.assert_not_called()
        adapter.read_individual_identity.assert_called()

    def test_restart_reconciles_partial_credential_by_read_only(self):
        self.adapter.verify_mail_auth.return_value={'imap':'verified','smtp':'uncertain'}
        op=self.create('2'*32)
        self.assertEqual((op['state'],op['remote_id']),('uncertain','77'))
        fresh=stalwart_write.StalwartWriteAdapter(session=Mock())
        fresh.read_individual_identity=Mock(return_value={'id':77,'type':'individual','emails':[self.ADDRESS],'name':self.ADDRESS,'quota':100})
        fresh.create_individual=Mock();fresh.add_password=Mock()
        provider=engine.StalwartOperationProvider(fresh)
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True):
            result=engine.reconcile(provider,op['id'])
            duplicate=engine.create_account(provider,f.CA,self.ADDRESS,self.DOMAIN,100,'2'*32,password='another-temporary-password')
        self.assertEqual(result['state'],'uncertain')
        self.assertEqual(duplicate['id'],op['id'])
        self.assertEqual(engine.quota_summary(f.CA)['reserved'],100)
        fresh.create_individual.assert_not_called();fresh.add_password.assert_not_called()

    def test_post_credential_flow_never_falls_back_to_patch_when_auth_fails(self):
        self.adapter.verify_mail_auth.return_value={'imap':'verified','smtp':'failed'}
        op=self.create('b2'*16)
        self.assertEqual((op['state'],op['resource_state'],op['credential_state'],op['imap_state'],op['smtp_state']),
                         ('uncertain','confirmed','accepted','verified','failed'))
        self.adapter.add_password.assert_not_called()
        with clients.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts').fetchone()[0],0)

    def test_restart_after_confirmed_operation_never_repeats_write(self):
        op=self.create('6'*32)
        fresh=stalwart_write.StalwartWriteAdapter(session=Mock())
        fresh.create_individual=Mock();fresh.add_password=Mock();fresh.read_individual_identity=Mock()
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True):
            result=engine.reconcile(engine.StalwartOperationProvider(fresh),op['id'])
        self.assertEqual(result['state'],'confirmed')
        fresh.create_individual.assert_not_called();fresh.add_password.assert_not_called()

    def test_journal_binding_after_restart_revalidates_identity_and_admin(self):
        from flask import session
        self.adapter.verify_mail_auth.return_value={'imap':'uncertain','smtp':'uncertain'}
        op=self.create('a1'*16)
        engine._record_credential_attempt(op['id'],'explicit-recovery','pending')
        scope={'domain':self.DOMAIN,'address':self.ADDRESS,'quota':100,'operations':frozenset({'set_credential'})}
        fresh=stalwart_write.StalwartWriteAdapter(session=Mock())
        identity={'id':77,'type':'individual','name':self.ADDRESS,'emails':[self.ADDRESS],'quota':100}
        fresh.read_individual_identity=Mock(return_value=identity)
        payload=[{'action':'addItem','field':'secrets','value':'fixture'}]
        with f.app.test_request_context(),patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True),patch.object(stalwart_write,'TEST_WRITE_AUTHORIZED',True),patch.object(stalwart_write,'TEST_WRITE_SCOPE',scope):
            with self.assertRaises(stalwart_write.EmailProviderError):fresh.bind_credential_operation(op['id'])
            session['admin_sub']='fixture-admin'
            self.assertEqual(fresh.bind_credential_operation(op['id']),77)
            fresh._authorize_real_write('PATCH','/api/principal/box%40mail.example.test',payload)
            with self.assertRaises(stalwart_write.EmailProviderError):fresh._authorize_real_write('PATCH','/api/principal/78',payload)
            for wrong in ({'id':78,'type':'individual','emails':[self.ADDRESS],'quota':100},None,
                          {'id':77,'type':'domain','emails':[self.ADDRESS],'quota':100},
                          {'id':77,'type':'individual','emails':['other@other.test'],'quota':100},
                          {'id':77,'type':'individual','name':'77','emails':[self.ADDRESS],'quota':100},
                          {'id':77,'type':'individual','name':'renamed@mail.example.test','emails':[self.ADDRESS],'quota':100},
                          {'type':'individual','name':self.ADDRESS,'emails':[self.ADDRESS],'quota':100},
                          {'id':77,'name':self.ADDRESS,'emails':[self.ADDRESS],'quota':100}):
                fresh.read_individual_identity.return_value=wrong
                with self.assertRaises(stalwart_write.EmailProviderError):fresh.bind_credential_operation(op['id'])
            fresh.read_individual_identity.return_value=identity
            with patch.object(stalwart_write,'TEST_WRITE_SCOPE',dict(scope,address='other@mail.example.test')):
                with self.assertRaises(stalwart_write.EmailProviderError):fresh.bind_credential_operation(op['id'])
            with patch.object(stalwart_write,'TEST_WRITE_AUTHORIZED',False):
                with self.assertRaises(stalwart_write.EmailProviderError):fresh.bind_credential_operation(op['id'])
            with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',False):
                with self.assertRaises(stalwart_write.EmailProviderError):fresh.bind_credential_operation(op['id'])
            with clients.connect() as db:db.execute("DELETE FROM assignment_services WHERE domain=? AND service='email'",(self.DOMAIN,))
            with self.assertRaises(stalwart_write.EmailProviderError):fresh.bind_credential_operation(op['id'])
        fresh.session.request.assert_not_called()

    def test_restart_legacy_journal_without_canonical_name_stays_uncertain(self):
        self.adapter.verify_mail_auth.return_value={'imap':'uncertain','smtp':'uncertain'}
        op=self.create('b7'*16)
        with clients.connect() as db:db.execute('UPDATE lab_mail_operations SET remote_name=NULL WHERE id=?',(op['id'],))
        fresh=stalwart_write.StalwartWriteAdapter(session=Mock())
        fresh.read_individual_identity=Mock(return_value={'id':77,'type':'individual','name':self.ADDRESS,'emails':[self.ADDRESS],'quota':100})
        fresh.add_password=Mock()
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True):
            result=engine.reconcile(engine.StalwartOperationProvider(fresh),op['id'])
        self.assertEqual(result['state'],'uncertain')
        self.assertIsNone(result['remote_name'])
        fresh.add_password.assert_not_called()

    def test_pending_credential_attempt_is_not_replayed_after_restart(self):
        self.adapter.verify_mail_auth.return_value={'imap':'uncertain','smtp':'uncertain'}
        op=self.create('a2'*16)
        first,created=engine._record_credential_attempt(op['id'],'pending-attempt','pending')
        self.assertTrue(created)
        first,created=engine._record_credential_attempt(op['id'],'pending-attempt','pending')
        self.assertFalse(created)
        with self.assertRaisesRegex(engine.LabError,'operation_pending'):
            engine._record_credential_attempt(op['id'],'different-attempt','pending')
        fresh=stalwart_write.StalwartWriteAdapter(session=Mock())
        fresh.read_individual_identity=Mock(return_value={'id':77,'type':'individual','name':self.ADDRESS,'emails':[self.ADDRESS],'quota':100})
        fresh.create_individual=Mock();fresh.add_password=Mock()
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True):
            self.assertEqual(engine.reconcile(engine.StalwartOperationProvider(fresh),op['id'])['state'],'uncertain')
        with self.assertRaisesRegex(engine.LabError,'operation_pending'):
            engine._record_credential_attempt(op['id'],'another-attempt','pending')
        fresh.create_individual.assert_not_called();fresh.add_password.assert_not_called()

    def test_explicit_admin_recovery_after_restart_uses_journal_identity_once(self):
        from flask import session
        self.adapter.verify_mail_auth.return_value={'imap':'uncertain','smtp':'uncertain'}
        op=self.create('a3'*16)
        scope={'domain':self.DOMAIN,'address':self.ADDRESS,'quota':100,'operations':frozenset({'set_credential'})}
        fresh=stalwart_write.StalwartWriteAdapter(session=Mock())
        fresh.read_individual_identity=Mock(return_value={'id':77,'type':'individual','name':self.ADDRESS,'emails':[self.ADDRESS],'quota':100})
        fresh.add_password=Mock(return_value={'state':'accepted_unverified'})
        fresh.verify_mail_auth=Mock(return_value={'imap':'verified','smtp':'verified'})
        provider=engine.StalwartOperationProvider(fresh)
        with f.app.test_request_context(),patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True),patch.object(stalwart_write,'TEST_WRITE_AUTHORIZED',True),patch.object(stalwart_write,'TEST_WRITE_SCOPE',scope):
            session['admin_sub']='fixture-admin'
            result=engine.recover_account_credential(provider,f.CA,op['id'],'new-fixture-password','explicit-new-key')
            duplicate=engine.recover_account_credential(provider,f.CA,op['id'],'new-fixture-password','explicit-new-key')
        self.assertEqual((result['state'],duplicate['id']),('confirmed',op['id']))
        fresh.add_password.assert_called_once_with(self.ADDRESS,77,'new-fixture-password')
        fresh.session.request.assert_not_called()
        with clients.connect() as db:
            for table in ('lab_mail_operations','lab_mail_credential_attempts','lab_mail_operation_audit','email_audit'):
                values=str([tuple(row) for row in db.execute('SELECT * FROM '+table)])
                self.assertNotIn('new-fixture-password',values)

    def test_restart_between_principal_and_credential_never_marks_ready(self):
        self.adapter.verify_mail_auth.return_value={'imap':'uncertain','smtp':'uncertain'}
        op=self.create('7'*32)
        with clients.connect() as db:
            db.execute("UPDATE lab_mail_operations SET state='pending',credential_state='not_started',resource_state='unknown' WHERE id=?",(op['id'],))
        fresh=stalwart_write.StalwartWriteAdapter(session=Mock())
        fresh.read_individual_identity=Mock(return_value={'id':77,'type':'individual','name':self.ADDRESS,'emails':[self.ADDRESS],'quota':100})
        fresh.create_individual=Mock();fresh.add_password=Mock()
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True):
            result=engine.reconcile(engine.StalwartOperationProvider(fresh),op['id'])
        self.assertEqual((result['state'],result['resource_state'],result['credential_state']),('uncertain','confirmed','not_started'))
        fresh.create_individual.assert_not_called();fresh.add_password.assert_not_called()
        with clients.connect() as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts').fetchone()[0],0)

    def test_restart_rejects_changed_id_missing_type_and_missing_principal(self):
        self.adapter.verify_mail_auth.return_value={'imap':'uncertain','smtp':'uncertain'}
        op=self.create('3'*32)
        fresh=stalwart_write.StalwartWriteAdapter(session=Mock())
        fresh.read_individual_identity=Mock();fresh.create_individual=Mock();fresh.add_password=Mock()
        provider=engine.StalwartOperationProvider(fresh)
        for observed in (None,{'id':78,'type':'individual','emails':[self.ADDRESS],'quota':100},
                         {'id':77,'emails':[self.ADDRESS],'quota':100}):
            fresh.read_individual_identity.return_value=observed
            with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True):
                self.assertEqual(engine.reconcile(provider,op['id'])['state'],'uncertain')
        fresh.create_individual.assert_not_called();fresh.add_password.assert_not_called()
        self.assertEqual(engine.quota_summary(f.CA)['reserved'],100)

    def test_restart_with_lost_post_id_never_claims_matching_address(self):
        self.adapter.create_individual.side_effect=stalwart_write.WriteUncertain()
        op=self.create('4'*32)
        self.assertIsNone(op['remote_id'])
        fresh=stalwart_write.StalwartWriteAdapter(session=Mock())
        fresh.read_individual_identity=Mock(return_value={'id':77,'type':'individual','emails':[self.ADDRESS],'quota':100})
        fresh.create_individual=Mock();fresh.add_password=Mock()
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True):
            self.assertEqual(engine.reconcile(engine.StalwartOperationProvider(fresh),op['id'])['state'],'uncertain')
        fresh.create_individual.assert_not_called();fresh.add_password.assert_not_called()
        self.assertEqual(engine.quota_summary(f.CA)['reserved'],100)

    def test_restart_after_revocation_does_not_confirm_resource(self):
        self.adapter.verify_mail_auth.return_value={'imap':'uncertain','smtp':'uncertain'}
        op=self.create('5'*32)
        with clients.connect() as db:
            db.execute("UPDATE lab_mail_operations SET resource_state='unknown' WHERE id=?",(op['id'],))
            db.execute("DELETE FROM assignment_services WHERE domain=? AND service='email'",(self.DOMAIN,))
        fresh=stalwart_write.StalwartWriteAdapter(session=Mock())
        fresh.read_individual_identity=Mock(return_value={'id':77,'type':'individual','emails':[self.ADDRESS],'quota':100})
        fresh.create_individual=Mock();fresh.add_password=Mock()
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True):
            result=engine.reconcile(engine.StalwartOperationProvider(fresh),op['id'])
        self.assertEqual((result['state'],result['resource_state']),('uncertain','unknown'))
        fresh.create_individual.assert_not_called();fresh.add_password.assert_not_called()

    def test_reusing_idempotency_key_with_changed_parameters_is_rejected(self):
        self.create('9'*32)
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True),self.assertRaisesRegex(engine.LabError,'idempotency_conflict'):
            engine.create_account(self.provider,f.CA,self.ADDRESS,self.DOMAIN,101,'9'*32)
        self.adapter.create_individual.assert_called_once()

    def test_concurrent_creation_cannot_spend_the_same_reserved_quota_twice(self):
        engine.set_limits(f.CA,1,3,150)
        entered=threading.Event();release=threading.Event();result=[]
        def delayed_create(address,quota,password=None):
            entered.set()
            if not release.wait(3): raise TimeoutError()
            return {'id':88,'state':'confirmed','credential_state':'accepted'}
        def read(address):return {'id':88,'type':'individual','emails':[address],'name':address,'quota':100}
        self.adapter.create_individual.side_effect=delayed_create
        self.adapter.read_individual_identity.side_effect=read
        def first():
            with f.mail_client_request(f.CA),patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True):
                result.append(engine.create_account(self.provider,f.CA,self.ADDRESS,self.DOMAIN,100,'8'*32,password='race-temporary-password')['state'])
        worker=threading.Thread(target=first);worker.start()
        try:
            self.assertTrue(entered.wait(2))
            with f.mail_client_request(f.CA),patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True),self.assertRaisesRegex(engine.LabError,'limit_exceeded'):
                engine.create_account(self.provider,f.CA,'second@mail.example.test',self.DOMAIN,100,'7'*32)
        finally:
            release.set();worker.join(4)
        self.assertFalse(worker.is_alive())
        self.assertEqual(result,['confirmed'])
        self.adapter.create_individual.assert_called_once()

    def test_post_timeout_with_known_remote_id_reconciles_without_retry(self):
        self.adapter.create_individual.side_effect=stalwart_write.WriteUncertain(remote_id=77)
        op=self.create('b'*32)
        self.assertEqual(op['state'],'confirmed')
        self.adapter.create_individual.assert_called_once()
        self.assertEqual(self.adapter.read_individual_identity.call_count,1)

    def test_post_timeout_without_remote_id_stays_uncertain_and_never_retries(self):
        self.adapter.create_individual.side_effect=stalwart_write.WriteUncertain()
        op=self.create('c'*32)
        self.assertEqual(op['state'],'uncertain')
        self.assertEqual(engine.quota_summary(f.CA)['reserved'],100)
        self.assertEqual(self.create('c'*32)['id'],op['id'])
        self.adapter.create_individual.assert_called_once()
        with clients.connect() as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts').fetchone()[0],0)

    def test_timeout_with_no_observed_principal_stays_uncertain_and_keeps_reservation(self):
        self.adapter.create_individual.side_effect=stalwart_write.WriteUncertain()
        self.adapter.read_individual_identity.return_value=None
        op=self.create('6'*32)
        self.assertEqual(op['state'],'uncertain')
        self.assertEqual(engine.quota_summary(f.CA)['reserved'],100)
        self.adapter.create_individual.assert_called_once()

    def test_mismatched_readback_cannot_confirm_or_update_catalog(self):
        self.adapter.read_individual_identity.return_value={'id':78,'emails':[self.ADDRESS],'name':self.ADDRESS,'quota':100}
        op=self.create('d'*32)
        self.assertEqual(op['state'],'uncertain')
        with clients.connect() as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts').fetchone()[0],0)

    def test_quota_mismatch_is_uncertain_and_keeps_reservation(self):
        self.adapter.read_individual_identity.return_value={'id':77,'emails':[self.ADDRESS],'name':self.ADDRESS,'quota':99}
        op=self.create('e'*32)
        self.assertEqual(op['state'],'uncertain')
        self.assertEqual(engine.quota_summary(f.CA)['reserved'],100)

    def test_revoked_domain_during_remote_call_does_not_update_catalog(self):
        def accept_then_revoke(*args,**kwargs):
            with clients.connect() as db:
                db.execute("DELETE FROM assignment_services WHERE domain=? AND service='email'",(self.DOMAIN,))
            return {'id':77,'state':'confirmed'}
        self.adapter.create_individual.side_effect=accept_then_revoke
        op=self.create('f'*32)
        self.assertEqual(op['state'],'uncertain')
        with clients.connect() as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts').fetchone()[0],0)

    def test_dashboard_client_route_runs_same_transactional_path_when_test_gate_is_open(self):
        f.app.config['STALWART_WRITE_ADAPTER']=self.adapter
        self.adapter.create_individual.return_value={'id':'acct-opaque-route','state':'confirmed'}
        self.adapter.read_individual_identity.return_value={
            'id':'acct-opaque-route','type':'individual','emails':[self.ADDRESS],'quota':100,'usedQuota':0}
        f.set_client_permission(f.CA,'email',True,True)
        client=f.session_client(f.CA,'subject-a')
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True),patch.object(stalwart_write,'JMAP_WRITE_ENABLED',True),patch.object(stalwart_write,'JMAP_CREATE_ENABLED',True):
            response=client.post('/dashboard/client/email/'+self.DOMAIN+'/accounts',headers=f.H,
                data={'csrf':'client-csrf','address':self.ADDRESS,'quota_bytes':'100','idempotency_key':'1'*32,'password':'route-temporary-password','password_confirmation':'route-temporary-password'})
        self.assertEqual(response.status_code,303)
        self.adapter.create_individual.assert_called_once_with(self.ADDRESS,100,password='route-temporary-password')

    def test_dashboard_rejects_cross_client_and_missing_csrf_before_provider_call(self):
        f.app.config['STALWART_WRITE_ADAPTER']=self.adapter
        client=f.session_client(f.CB,'subject-b')
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True):
            forbidden=client.post('/dashboard/client/email/'+self.DOMAIN+'/accounts',headers=f.H,
                data={'csrf':'client-csrf','address':self.ADDRESS,'quota_bytes':'100','idempotency_key':'2'*32,'password':'route-temporary-password','password_confirmation':'route-temporary-password'})
            csrf=f.session_client(f.CA,'subject-a').post('/dashboard/client/email/'+self.DOMAIN+'/accounts',headers=f.H,
                data={'csrf':'wrong','address':self.ADDRESS,'quota_bytes':'100','idempotency_key':'3'*32,'password':'route-temporary-password','password_confirmation':'route-temporary-password'})
        self.assertEqual((forbidden.status_code,csrf.status_code),(403,403))
        self.adapter.create_individual.assert_not_called()

    def test_operational_write_gate_is_locked_without_creating_journal_entry(self):
        with self.assertRaisesRegex(engine.LabError,'writes_disabled'):
            engine.create_account(self.provider,f.CA,self.ADDRESS,self.DOMAIN,100,'4'*32)
        self.adapter.create_individual.assert_not_called()
        with clients.connect() as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM lab_mail_operations').fetchone()[0],0)


if __name__=='__main__':
    unittest.main(verbosity=2)
