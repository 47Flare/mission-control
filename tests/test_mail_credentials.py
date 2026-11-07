"""Credential stage tests: passwords remain transient and partials require explicit recovery."""
import base64
import hashlib
import unittest
from unittest.mock import patch

import test_panel as f
import clients
import mail_lab_engine as engine
import stalwart_write


class MailCredentialTests(unittest.TestCase):
    ADDRESS='one@mail.example.test'
    DOMAIN='mail.example.test'
    PASSWORD='temporary-fixture-DoNotPersist-!'

    def setUp(self):
        f.prepare();self.ctx=f.app.app_context();self.ctx.push()
        engine.initialise()
        with clients.connect() as db:
            for table in ('lab_mail_credential_attempts','lab_mail_operation_audit','lab_mail_operations','lab_mail_limits',
                          'lab_mail_aliases','lab_mail_usage','email_audit','email_aliases','email_accounts','email_domains'):
                db.execute('DELETE FROM '+table)
            db.execute('INSERT INTO assignments VALUES(?,?,?)',(self.DOMAIN,f.CA,'local'))
            db.execute('INSERT INTO assignment_services VALUES(?,?)',(self.DOMAIN,'email'))
            db.execute("INSERT INTO email_domains VALUES(?,?, 'active',1000,0,?)",(self.DOMAIN,f.CA,f.NOW))
        f.set_client_permission(f.CA,'email',True,True)
        self.mail_request=f.mail_client_request(f.CA);self.mail_request.__enter__()
        engine.set_limits(f.CA,1,3,1000)
        self.provider=engine.SimulatedProvider()

    def tearDown(self):
        self.mail_request.__exit__(None,None,None)
        with clients.connect() as db:
            for table in ('lab_mail_credential_attempts','lab_mail_operation_audit','lab_mail_operations','lab_mail_limits',
                          'lab_mail_aliases','lab_mail_usage','email_audit','email_aliases','email_accounts','email_domains'):
                db.execute('DELETE FROM '+table)
        self.ctx.pop()

    def create(self,key='a'*32,password=None):
        return engine.create_account(self.provider,f.CA,self.ADDRESS,self.DOMAIN,100,key,
                                     password=self.PASSWORD if password is None else password)

    def persisted_values(self):
        values=[]
        with clients.connect() as db:
            tables=[r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
            for table in tables:
                columns=[r['name'] for r in db.execute('PRAGMA table_info("'+table+'")')]
                if columns:
                    sql='SELECT '+','.join('"'+c.replace('"','""')+'"' for c in columns)+' FROM "'+table+'"'
                    values.extend(str(tuple(row)) for row in db.execute(sql))
        return '\n'.join(values)

    def test_create_sets_password_checks_both_protocols_and_does_not_persist_secret(self):
        op=self.create()
        self.assertEqual((op['state'],op['resource_state'],op['credential_state'],op['imap_state'],op['smtp_state']),
                         ('confirmed','confirmed','verified','verified','verified'))
        self.assertEqual(self.provider._temporary_passwords,{})
        persisted=self.persisted_values()
        self.assertNotIn(self.PASSWORD,persisted)
        self.assertNotIn(hashlib.sha256(self.PASSWORD.encode()).hexdigest(),persisted)
        self.assertNotIn('pbkdf2-sha256',persisted)

    def test_credential_timeout_is_not_retried_by_reconcile_but_explicit_new_key_recovers(self):
        self.provider.timeout_before_credential=True
        op=self.create('b'*32)
        self.assertEqual((op['state'],op['resource_state'],op['credential_state']),('uncertain','confirmed','uncertain'))
        self.assertEqual(self.provider.password_revision.get(self.ADDRESS,0),0)
        self.assertEqual(engine.reconcile(self.provider,op['id'])['state'],'uncertain')
        self.assertEqual(self.provider.password_revision.get(self.ADDRESS,0),0)
        self.provider.timeout_before_credential=False
        recovered=engine.recover_account_credential(self.provider,f.CA,op['id'],self.PASSWORD,'recovery-1')
        self.assertEqual((recovered['state'],recovered['credential_state']),('confirmed','verified'))
        self.assertEqual(self.provider.password_revision.get(self.ADDRESS,0),0)
        self.assertNotIn(self.PASSWORD,self.persisted_values())

    def test_failure_then_fresh_explicit_attempt_recovers_without_replaying_same_key(self):
        self.provider.fail_credential=True
        op=self.create('c'*32)
        self.assertEqual((op['state'],op['credential_state']),('uncertain','failed'))
        self.assertEqual(engine.create_account(self.provider,f.CA,self.ADDRESS,self.DOMAIN,100,'c'*32,password='synthetic-different-temp')['id'],op['id'])
        self.assertEqual(len(self.provider.credential_configured),0)
        self.provider.fail_credential=False
        recovered=engine.recover_account_credential(self.provider,f.CA,op['id'],self.PASSWORD,'recovery-2')
        self.assertEqual(recovered['state'],'confirmed')

    def test_timeout_after_acceptance_can_be_confirmed_by_auth_without_second_write(self):
        self.provider.timeout_after_credential=True
        op=self.create('d'*32)
        self.assertEqual((op['state'],op['credential_state'],op['imap_state'],op['smtp_state']),
                         ('confirmed','verified','verified','verified'))
        self.assertEqual(self.provider.password_revision.get(self.ADDRESS,0),0)
        self.assertEqual(self.provider._temporary_passwords,{})

    def test_auth_failure_keeps_partial_and_never_claims_ready(self):
        self.provider.auth_failure={'smtp'}
        op=self.create('e'*32)
        self.assertEqual((op['state'],op['credential_state'],op['imap_state'],op['smtp_state']),
                         ('uncertain','accepted','verified','failed'))
        with clients.connect() as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts').fetchone()[0],0)

    def test_revoked_authorization_during_credential_call_does_not_claim_catalog(self):
        original=self.provider.set_password
        def revoke(*args,**kwargs):
            result=original(*args,**kwargs)
            with clients.connect() as db:db.execute("DELETE FROM assignment_services WHERE domain=? AND service='email'",(self.DOMAIN,))
            return result
        self.provider.set_password=revoke
        op=self.create('f'*32)
        self.assertEqual(op['state'],'uncertain')
        with clients.connect() as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts').fetchone()[0],0)

    def test_revoked_individual_permission_after_credential_acceptance_is_not_verified_or_confirmed(self):
        original=self.provider.set_password
        user_id=f.user_for_client(f.CA)
        def accept_then_revoke(*args,**kwargs):
            result=original(*args,**kwargs)
            with clients.connect() as db:
                db.execute("UPDATE user_client_module_permissions SET can_view=0,can_manage=0 WHERE user_id=? AND client_id=? AND module='email'",(user_id,f.CA))
            return result
        self.provider.set_password=accept_then_revoke
        op=self.create('permission-revoked'*2)
        self.assertEqual((op['state'],op['resource_state'],op['credential_state']),('uncertain','confirmed','accepted'))
        self.assertEqual(self.provider._temporary_passwords,{})
        self.assertNotIn('verified',op['credential_state'])
        with clients.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts WHERE address=?',(self.ADDRESS,)).fetchone()[0],0)

    def test_duplicate_request_does_not_repeat_credential_write(self):
        op=self.create('1'*32)
        before=len(self.provider.credential_configured)
        duplicate=engine.create_account(self.provider,f.CA,self.ADDRESS,self.DOMAIN,100,'1'*32,password='synthetic-other-value')
        self.assertEqual(duplicate['id'],op['id'])
        self.assertEqual(len(self.provider.credential_configured),before)
        with self.assertRaisesRegex(engine.LabError,'idempotency_conflict'):
            engine.create_account(self.provider,f.CA,self.ADDRESS,self.DOMAIN,101,'1'*32,password=self.PASSWORD)

    def test_password_hash_format_and_numeric_principal_patch_contract(self):
        encoded=stalwart_write.hash_password_ephemeral(self.PASSWORD,iterations=1000)
        _,_,params,salt,digest=encoded.split('$')
        salt_bytes=base64.b64decode(salt+'='*((4-len(salt)%4)%4))
        digest_bytes=base64.b64decode(digest+'='*((4-len(digest)%4)%4))
        self.assertEqual(params,'i=1000')
        self.assertEqual(hashlib.pbkdf2_hmac('sha256',self.PASSWORD.encode(),salt_bytes,1000,dklen=32),digest_bytes)
        adapter=stalwart_write.StalwartWriteAdapter(session=None,write_transport=stalwart_write.SimulatedWriteTransport())
        adapter.list_principals=lambda kind:[{'id':77,'emails':[self.ADDRESS]}]
        adapter._write=lambda method,path,payload: self.assertEqual((method,path,payload[0]['field'],payload[0]['action']),
            ('PATCH','/api/principal/one%40mail.example.test','secrets','addItem'))
        with patch.object(stalwart_write,'OPERATIONAL_WRITES_ENABLED',True):
            adapter.add_password_hash(self.ADDRESS,77,encoded)


if __name__=='__main__': unittest.main(verbosity=2)
