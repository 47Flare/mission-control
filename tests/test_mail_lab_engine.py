import threading
import unittest
import hashlib
import sqlite3
from contextlib import contextmanager
from unittest.mock import patch

import test_panel as f
import mail_lab_engine as engine


class MailLabEngineTests(unittest.TestCase):
    def setUp(self):
        f.prepare()
        self.ctx=f.app.app_context();self.ctx.push()
        engine.initialise()
        with f.clients.connect() as db:
            db.execute('DELETE FROM lab_mail_aliases')
            db.execute("INSERT INTO assignments VALUES(?,?,?)",('mail.example.test',f.CA,'local'))
            db.execute("INSERT INTO assignment_services VALUES(?,?)",('mail.example.test','email'))
            db.execute("INSERT INTO email_domains VALUES(?,?, 'active',1000,0,?)",('mail.example.test',f.CA,f.NOW))
        f.set_client_permission(f.CA,'email',True,True)
        self.mail_request=f.mail_client_request(f.CA);self.mail_request.__enter__()
        engine.set_limits(f.CA,1,2,100)
        self.provider=engine.SimulatedProvider()

    def tearDown(self):
        self.mail_request.__exit__(None,None,None)
        with f.clients.connect() as db:
            for table in ('lab_mail_operation_audit','lab_mail_operations','lab_mail_limits','lab_mail_aliases','lab_mail_usage'):
                db.execute('DELETE FROM '+table)
        self.ctx.pop()

    def create(self, address='one@mail.example.test', quota=60, key='key-1'):
        return engine.create_account(self.provider,f.CA,address,'mail.example.test',quota,key)

    def test_real_provider_is_rejected_even_in_lab(self):
        import email_manager
        provider=email_manager.StalwartAdapter()
        with self.assertRaisesRegex(engine.LabError,'laboratory_only'):
            engine.create_account(provider,f.CA,'never@mail.example.test','mail.example.test',10,'blocked')

    def test_existing_journal_schema_is_upgraded_without_losing_rows(self):
        db=sqlite3.connect(':memory:');db.row_factory=sqlite3.Row
        db.executescript("""CREATE TABLE clients(id TEXT PRIMARY KEY);
          CREATE TABLE email_accounts(id TEXT PRIMARY KEY);
          CREATE TABLE lab_mail_operations(id TEXT PRIMARY KEY, client_id TEXT NOT NULL,
            idem_key TEXT NOT NULL,address TEXT NOT NULL,domain TEXT NOT NULL,quota INTEGER NOT NULL,
            state TEXT NOT NULL,created_at TEXT NOT NULL,UNIQUE(client_id,idem_key));
          CREATE UNIQUE INDEX lab_mail_active_address ON lab_mail_operations(address)
            WHERE state IN ('pending','uncertain','confirmed');
          INSERT INTO lab_mail_operations VALUES('old','client','key','box@example.test','example.test',20,'confirmed','old');""")
        @contextmanager
        def connection():
            yield db
        try:
            with patch.object(f.clients,'connect',connection):engine.initialise()
            row=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',('old',)).fetchone()
            self.assertEqual((row['quota'],row['action'],row['desired']),(20,'create_account',''))
            indexes={x['name'] for x in db.execute('PRAGMA index_list(lab_mail_operations)')}
            self.assertIn('lab_mail_active_account_address',indexes)
        finally:db.close()

    def test_quota_change_timeout_reservation_and_reconciliation(self):
        self.create();self.provider.timeout_after_write=True
        op=engine.change_account(self.provider,f.CA,'one@mail.example.test','q1','quota',90)
        self.assertEqual(op['state'],'uncertain')
        self.assertEqual(engine.quota_summary(f.CA)['reserved'],30)
        self.assertEqual(engine.change_account(self.provider,f.CA,'one@mail.example.test','q1','quota',90)['id'],op['id'])
        with self.assertRaisesRegex(engine.LabError,'idempotency_conflict'):
            engine.change_account(self.provider,f.CA,'one@mail.example.test','q1','quota',95)
        self.assertEqual(engine.reconcile(self.provider,op['id'])['state'],'confirmed')
        s=engine.quota_summary(f.CA);self.assertEqual((s['allocated'],s['reserved'],s['available']),(90,0,10))

    def test_limits_cannot_drop_below_allocations_or_uncertain_reservations(self):
        self.create();self.provider.timeout_after_write=True
        op=engine.change_account(self.provider,f.CA,'one@mail.example.test','q-reserved','quota',90)
        self.assertEqual(op['state'],'uncertain')
        with self.assertRaisesRegex(engine.LabError,'limit_below_allocated'):
            engine.set_limits(f.CA,1,2,80)
        with self.assertRaisesRegex(engine.LabError,'limit_below_allocated'):
            engine.set_limits(f.CA,1,0,100)

    def test_quota_reduction_requires_fresh_known_usage(self):
        self.create()
        self.assertEqual(engine.quota_summary(f.CA)['accounts'][0]['usage_status'],'unknown')
        with self.assertRaisesRegex(engine.LabError,'usage_unknown_or_stale'):
            engine.change_account(self.provider,f.CA,'one@mail.example.test','q2','quota',40)
        with f.clients.connect() as db:
            ident=db.execute('SELECT id FROM email_accounts').fetchone()[0]
            db.execute('INSERT INTO lab_mail_usage VALUES(?,?,?)',(ident,50,'2000-01-01T00:00:00+00:00'))
        self.assertEqual(engine.quota_summary(f.CA)['accounts'][0]['usage_status'],'stale')
        with self.assertRaisesRegex(engine.LabError,'usage_unknown_or_stale'):
            engine.change_account(self.provider,f.CA,'one@mail.example.test','q2','quota',40)
        with f.clients.connect() as db:db.execute('UPDATE lab_mail_usage SET observed_at=?',(engine.now(),))
        with self.assertRaisesRegex(engine.LabError,'below_usage'):
            engine.change_account(self.provider,f.CA,'one@mail.example.test','q2','quota',40)
        self.assertEqual(engine.change_account(self.provider,f.CA,'one@mail.example.test','q3','quota',50)['state'],'confirmed')

    def test_quota_revocation_during_remote_call(self):
        self.create();original=self.provider.apply
        def revoke(*args,**kwargs):
            result=original(*args,**kwargs)
            with f.clients.connect() as db:db.execute("DELETE FROM assignment_services WHERE domain='mail.example.test' AND service='email'")
            return result
        self.provider.apply=revoke
        op=engine.change_account(self.provider,f.CA,'one@mail.example.test','q4','quota',90)
        self.assertEqual(op['state'],'uncertain')
        with f.clients.connect() as db:self.assertEqual(db.execute('SELECT quota_bytes FROM email_accounts').fetchone()[0],60)

    def test_quota_concurrent_reservations(self):
        engine.set_limits(f.CA,1,2,200)
        self.create(quota=60);self.create('two@mail.example.test',60,'second')
        barrier=threading.Barrier(2);results=[]
        def worker(address,key):
            with f.mail_client_request(f.CA):
                barrier.wait()
                try:results.append(engine.change_account(self.provider,f.CA,address,key,'quota',110)['state'])
                except engine.LabError as exc:results.append(str(exc))
        threads=[threading.Thread(target=worker,args=(a,k)) for a,k in [('one@mail.example.test','qa'),('two@mail.example.test','qb')]]
        for t in threads:t.start()
        for t in threads:t.join(5);self.assertFalse(t.is_alive())
        self.assertCountEqual(results,['confirmed','limit_exceeded'])

    def test_delete_account_confirmed_and_idempotent(self):
        self.create()
        with self.assertRaisesRegex(engine.LabError,'confirmation_required'):
            engine.delete_account(self.provider,f.CA,'one@mail.example.test','delete-1')
        op=engine.delete_account(self.provider,f.CA,'one@mail.example.test','delete-1',confirm=True)
        self.assertEqual(op['state'],'confirmed')
        self.assertEqual(engine.delete_account(self.provider,f.CA,'one@mail.example.test','delete-1',confirm=True)['id'],op['id'])
        with f.clients.connect() as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts').fetchone()[0],0)

    def test_delete_account_timeout_reconciles_without_repeat(self):
        self.create();self.provider.timeout_after_write=True
        op=engine.delete_account(self.provider,f.CA,'one@mail.example.test','delete-timeout',confirm=True)
        self.assertEqual(op['state'],'uncertain')
        self.assertEqual(engine.delete_account(self.provider,f.CA,'one@mail.example.test','delete-timeout',confirm=True)['id'],op['id'])
        self.assertEqual(engine.reconcile(self.provider,op['id'])['state'],'confirmed')

    def test_delete_checks_observed_usage_and_removes_empty_usage_row(self):
        self.create()
        with f.clients.connect() as db:
            ident=db.execute('SELECT id FROM email_accounts WHERE address=?',('one@mail.example.test',)).fetchone()[0]
            db.execute('INSERT INTO lab_mail_usage VALUES(?,?,?)',(ident,10,engine.now()))
        with self.assertRaisesRegex(engine.LabError,'resource_not_empty'):
            engine.delete_account(self.provider,f.CA,'one@mail.example.test','delete-used',confirm=True)
        self.assertIsNotNone(self.provider.read('one@mail.example.test'))
        with f.clients.connect() as db:db.execute('UPDATE lab_mail_usage SET used_bytes=0 WHERE account_id=?',(ident,))
        self.assertEqual(engine.delete_account(self.provider,f.CA,'one@mail.example.test','delete-empty',confirm=True)['state'],'confirmed')

    def alias(self, source='alias@mail.example.test', destination='one@mail.example.test', key='alias-one', delete=False):
        return engine.manage_alias(self.provider,f.CA,source,destination,key,delete)

    def test_alias_remote_unknown_cannot_be_overwritten(self):
        self.create();self.provider.aliases['alias@mail.example.test']='foreign@example.test'
        op=self.alias(key='unknown-alias')
        self.assertEqual(op['state'],'failed')
        self.assertEqual(self.provider.aliases['alias@mail.example.test'],'foreign@example.test')
        with f.clients.connect() as db:self.assertIsNone(db.execute('SELECT 1 FROM lab_mail_aliases').fetchone())

    def test_mailbox_cannot_overwrite_existing_alias(self):
        self.create();self.alias()
        with self.assertRaisesRegex(engine.LabError,'already_exists'):
            self.create('alias@mail.example.test',10,'mailbox-alias-collision')
        self.assertEqual(self.provider.read_alias('alias@mail.example.test'),'one@mail.example.test')

    def test_alias_removal_checks_remote_identity_and_can_recreate(self):
        self.create();self.alias()
        self.provider.aliases['alias@mail.example.test']='foreign@example.test'
        op=self.alias(key='remove-changed',delete=True)
        self.assertEqual(op['state'],'failed')
        self.assertEqual(self.provider.aliases['alias@mail.example.test'],'foreign@example.test')
        self.provider.aliases['alias@mail.example.test']='one@mail.example.test'
        self.assertEqual(self.alias(key='remove-verified',delete=True)['state'],'confirmed')
        self.assertEqual(self.alias(key='recreate')['state'],'confirmed')

    def test_alias_destination_transfer_during_remote_call_is_not_assigned(self):
        self.create();original=self.provider.apply
        def transfer(*args,**kwargs):
            result=original(*args,**kwargs)
            with f.clients.connect() as db:db.execute('UPDATE email_accounts SET client_id=? WHERE address=?',(f.CB,'one@mail.example.test'))
            return result
        self.provider.apply=transfer
        op=self.alias(key='transferred-destination')
        self.assertEqual(op['state'],'uncertain')
        with f.clients.connect() as db:self.assertIsNone(db.execute('SELECT 1 FROM lab_mail_aliases').fetchone())

    def test_alias_create_duplicate_and_remove_confirmed_by_read(self):
        self.create()
        op=self.alias();self.assertEqual(op['state'],'confirmed')
        self.assertEqual(self.provider.read_alias('alias@mail.example.test'),'one@mail.example.test')
        self.assertEqual(self.alias()['id'],op['id'])
        with self.assertRaisesRegex(engine.LabError,'idempotency_conflict'):
            self.alias(destination='other@mail.example.test')
        with self.assertRaisesRegex(engine.LabError,'already_exists'):
            self.alias(key='alias-duplicate')
        removed=self.alias(key='alias-remove',delete=True)
        self.assertEqual(removed['state'],'confirmed')
        self.assertIsNone(self.provider.read_alias('alias@mail.example.test'))

    def test_alias_timeout_reconciles_without_second_write(self):
        self.create();self.provider.timeout_after_write=True
        op=self.alias(key='alias-timeout');self.assertEqual(op['state'],'uncertain')
        retry=self.alias(key='alias-timeout');self.assertEqual(retry['id'],op['id'])
        self.assertEqual(engine.reconcile(self.provider,op['id'])['state'],'confirmed')
        self.assertEqual(self.provider.read_alias('alias@mail.example.test'),'one@mail.example.test')

    def test_alias_conflicts_isolation_and_revocation_fail_closed(self):
        self.create()
        with f.clients.connect() as db:
            db.execute("INSERT INTO email_accounts VALUES(?,?,?,?,'active',10,0,?)",('z'*32,'taken@mail.example.test','mail.example.test',f.CA,f.NOW))
        with self.assertRaisesRegex(engine.LabError,'already_exists'):
            self.alias(source='taken@mail.example.test',key='alias-conflict')
        with self.assertRaisesRegex(engine.LabError,'forbidden'):
            self.alias(destination='other@mail.example.test',key='alias-other-box')
        original=self.provider.apply
        def revoke(*args,**kwargs):
            result=original(*args,**kwargs)
            with f.clients.connect() as db: db.execute("DELETE FROM assignment_services WHERE domain='mail.example.test' AND service='email'")
            return result
        self.provider.apply=revoke
        op=self.alias(key='alias-revoke');self.assertEqual(op['state'],'uncertain')
        with f.clients.connect() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM lab_mail_aliases WHERE source=?',('alias@mail.example.test',)).fetchone())

    def test_alias_concurrent_creation_has_one_winner(self):
        self.create();barrier=threading.Barrier(2);results=[]
        def worker(index):
            with f.mail_client_request(f.CA):
                barrier.wait()
                try:results.append(engine.manage_alias(self.provider,f.CA,'alias@mail.example.test','one@mail.example.test','alias-'+str(index))['state'])
                except engine.LabError as exc:results.append(str(exc))
        threads=[threading.Thread(target=worker,args=(i,)) for i in range(2)]
        for thread in threads:thread.start()
        for thread in threads:thread.join(5);self.assertFalse(thread.is_alive())
        self.assertCountEqual(results,['confirmed','already_exists'])

    def test_domain_creation_confirms_by_read_without_assignment(self):
        engine.set_limits(f.CA,2,2,100)
        calls=[];read=self.provider.read_domain
        def observed(domain): calls.append(domain);return read(domain)
        self.provider.read_domain=observed
        op=engine.create_domain(self.provider,f.CA,'new.example.test','domain-one')
        self.assertEqual(op['state'],'confirmed');self.assertEqual(calls,['new.example.test','new.example.test'])
        self.assertEqual(engine.create_domain(self.provider,f.CA,'new.example.test','domain-one')['id'],op['id'])
        with self.assertRaisesRegex(engine.LabError,'idempotency_conflict'):
            engine.create_domain(self.provider,f.CA,'other.example.test','domain-one')
        with f.clients.connect() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM assignments WHERE domain=?',('new.example.test',)).fetchone())
            self.assertIsNone(db.execute('SELECT 1 FROM email_domains WHERE domain=?',('new.example.test',)).fetchone())

    def test_domain_timeout_reserves_until_read_reconciles(self):
        engine.set_limits(f.CA,2,2,100);self.provider.timeout_after_write=True
        op=engine.create_domain(self.provider,f.CA,'new.example.test','domain-timeout')
        self.assertEqual(op['state'],'uncertain')
        self.assertEqual(engine.create_domain(self.provider,f.CA,'new.example.test','domain-timeout')['id'],op['id'])
        with self.assertRaisesRegex(engine.LabError,'limit_exceeded'):
            engine.create_domain(self.provider,f.CA,'other.example.test','domain-other')
        self.assertEqual(engine.reconcile(self.provider,op['id'])['state'],'confirmed')
        self.assertEqual(self.provider.domains,{'new.example.test'})

    def test_domain_read_failure_and_revocation_fail_closed(self):
        engine.set_limits(f.CA,3,2,100)
        self.provider.read_domain=lambda domain: None
        op=engine.create_domain(self.provider,f.CA,'new.example.test','domain-unreadable')
        self.assertEqual(op['state'],'uncertain')
        self.provider.read_domain=lambda domain: domain
        with f.clients.connect() as db:db.execute('UPDATE clients SET active=0 WHERE id=?',(f.CA,))
        self.assertEqual(engine.reconcile(self.provider,op['id'])['state'],'uncertain')
        with f.clients.connect() as db:self.assertIsNone(db.execute('SELECT 1 FROM assignments WHERE domain=?',('new.example.test',)).fetchone())

    def test_domain_provider_failure_and_client_isolation(self):
        engine.set_limits(f.CA,3,2,100);engine.set_limits(f.CB,3,2,100)
        self.provider.fail=True
        op=engine.create_domain(self.provider,f.CA,'failed.example.test','domain-fail')
        self.assertEqual(op['state'],'failed')
        self.provider.fail=False
        first=engine.create_domain(self.provider,f.CA,'new.example.test','domain-ok')
        self.assertEqual(first['state'],'confirmed')
        with self.assertRaisesRegex(engine.LabError,'already_exists'):
            engine.create_domain(self.provider,f.CB,'new.example.test','other-client')

    def test_domain_concurrent_reservations_respect_limit(self):
        engine.set_limits(f.CA,2,2,100);barrier=threading.Barrier(2);results=[]
        def worker(index):
            with f.mail_client_request(f.CA):
                barrier.wait()
                try:results.append(engine.create_domain(self.provider,f.CA,f'new{index}.example.test',f'domain-{index}')['state'])
                except engine.LabError as exc:results.append(str(exc))
        threads=[threading.Thread(target=worker,args=(i,)) for i in range(2)]
        for t in threads:t.start()
        for t in threads:t.join(5);self.assertFalse(t.is_alive())
        self.assertCountEqual(results,['confirmed','limit_exceeded'])

    def test_password_and_digest_never_persist_after_timeout(self):
        self.create()
        fixture_value='synthetic-secret-for-privacy-check'
        self.provider.timeout_after_write=True
        result=engine.change_account(self.provider,f.CA,'one@mail.example.test','password-1','password',fixture_value)
        self.assertEqual(result['state'],'uncertain')
        with self.assertRaisesRegex(engine.LabError,'idempotency_key_used'):
            engine.change_account(self.provider,f.CA,'one@mail.example.test','password-1','password',fixture_value)
        self.assertEqual(self.provider.read_password_revision('one@mail.example.test'),1)
        with f.clients.connect() as db:
            tables=[r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            values=' '.join(str(tuple(row)) for table in tables for row in db.execute('SELECT * FROM "'+table.replace('"','""')+'"'))
        self.assertNotIn(fixture_value,values)
        self.assertNotIn(hashlib.sha256(fixture_value.encode()).hexdigest(),values)

    def test_password_receipt_reconciles_timeout_without_second_write(self):
        self.create();self.provider.timeout_after_write=True
        op=engine.change_account(self.provider,f.CA,'one@mail.example.test','pass-timeout','password','fixture-password-1')
        self.assertEqual(op['state'],'uncertain')
        with self.assertRaisesRegex(engine.LabError,'idempotency_key_used'):
            engine.change_account(self.provider,f.CA,'one@mail.example.test','pass-timeout','password','fixture-password-1')
        self.assertEqual(engine.reconcile(self.provider,op['id'])['state'],'confirmed')
        self.assertEqual(self.provider.read_password_revision('one@mail.example.test'),1)

    def test_password_missing_receipt_stays_uncertain(self):
        self.create();self.provider.timeout_after_write=True
        op=engine.change_account(self.provider,f.CA,'one@mail.example.test','pass-missing','password','fixture-password-2')
        self.provider.password_receipts.clear()
        self.assertEqual(engine.reconcile(self.provider,op['id'])['state'],'uncertain')
        self.assertEqual(self.provider.read_password_revision('one@mail.example.test'),1)

    def test_password_success_failure_and_reconciliation_after_revocation(self):
        self.create()
        ok=engine.change_account(self.provider,f.CA,'one@mail.example.test','pass-ok','password','fixture-password-3')
        self.assertEqual(ok['state'],'confirmed')
        self.provider.fail=True
        bad=engine.change_account(self.provider,f.CA,'one@mail.example.test','pass-fail','password','fixture-password-4')
        self.assertEqual(bad['state'],'failed')
        self.provider.fail=False;self.provider.timeout_after_write=True
        uncertain=engine.change_account(self.provider,f.CA,'one@mail.example.test','pass-revoke','password','fixture-password-5')
        with f.clients.connect() as db:db.execute("DELETE FROM assignment_services WHERE domain='mail.example.test' AND service='email'")
        self.assertEqual(engine.reconcile(self.provider,uncertain['id'])['state'],'uncertain')
        with f.clients.connect() as db:
            tables=[r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            values=' '.join(str(tuple(row)) for table in tables for row in db.execute('SELECT * FROM "'+table.replace('"','""')+'"'))
        for secret in ('fixture-password-3','fixture-password-4','fixture-password-5'):
            self.assertNotIn(secret,values)
            self.assertNotIn(hashlib.sha256(secret.encode()).hexdigest(),values)

    def test_create_idempotency_duplicate_and_quota(self):
        op=self.create();self.assertEqual(op['state'],'confirmed')
        self.assertEqual(self.create()['id'],op['id'])
        with self.assertRaisesRegex(engine.LabError,'idempotency_conflict'):self.create(quota=50)
        with self.assertRaisesRegex(engine.LabError,'already_exists'):self.create(key='other',quota=30)
        with self.assertRaisesRegex(engine.LabError,'limit_exceeded'):self.create('two@mail.example.test',50,'new')

    def test_timeout_reconcile_never_repeats_write(self):
        self.provider.timeout_after_write=True
        op=self.create();self.assertEqual(op['state'],'confirmed')
        self.assertEqual(self.create()['state'],'confirmed')
        self.assertEqual(engine.reconcile(self.provider,op['id'])['state'],'confirmed')
        self.assertEqual(len(self.provider.accounts),1)

    def test_provider_rejection_and_authorization(self):
        self.provider.fail=True
        self.assertEqual(self.create()['state'],'failed')
        with self.assertRaisesRegex(engine.LabError,'forbidden'):
            engine.create_account(self.provider,f.CB,'other@mail.example.test','mail.example.test',10,'x')

    def test_revocation_after_write_does_not_assign(self):
        original=self.provider.create
        def revoke(address,quota):
            original(address,quota)
            with f.clients.connect() as db:db.execute("DELETE FROM assignment_services WHERE domain='mail.example.test' AND service='email'")
        self.provider.create=revoke
        op=self.create();self.assertEqual(op['state'],'uncertain')
        with f.clients.connect() as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts').fetchone()[0],0)

    def test_concurrent_reservations_cannot_exceed_quota(self):
        barrier=threading.Barrier(2);results=[]
        def worker(index):
            with f.mail_client_request(f.CA):
                barrier.wait()
                try:results.append(engine.create_account(self.provider,f.CA,f'user{index}@mail.example.test','mail.example.test',60,str(index))['state'])
                except engine.LabError as exc:results.append(str(exc))
        threads=[threading.Thread(target=worker,args=(i,)) for i in range(2)]
        for t in threads:t.start()
        for t in threads:t.join(5);self.assertFalse(t.is_alive())
        self.assertCountEqual(results,['confirmed','limit_exceeded'])


if __name__ == '__main__':unittest.main()
