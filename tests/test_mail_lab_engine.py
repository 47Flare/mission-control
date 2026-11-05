import threading
import unittest

import test_panel as f
import mail_lab_engine as engine


class MailLabEngineTests(unittest.TestCase):
    def setUp(self):
        f.prepare()
        self.ctx=f.app.app_context();self.ctx.push()
        engine.initialise()
        with f.clients.connect() as db:
            db.execute("INSERT INTO assignments VALUES(?,?,?)",('mail.example.test',f.CA,'local'))
            db.execute("INSERT INTO assignment_services VALUES(?,?)",('mail.example.test','email'))
            db.execute("INSERT INTO email_domains VALUES(?,?, 'active',1000,0,?)",('mail.example.test',f.CA,f.NOW))
        engine.set_limits(f.CA,1,2,100)
        self.provider=engine.SimulatedProvider()

    def tearDown(self):
        with f.clients.connect() as db:
            for table in ('lab_mail_operation_audit','lab_mail_operations','lab_mail_limits'):
                db.execute('DELETE FROM '+table)
        self.ctx.pop()

    def create(self, address='one@mail.example.test', quota=60, key='key-1'):
        return engine.create_account(self.provider,f.CA,address,'mail.example.test',quota,key)

    def test_create_idempotency_duplicate_and_quota(self):
        op=self.create();self.assertEqual(op['state'],'confirmed')
        self.assertEqual(self.create()['id'],op['id'])
        with self.assertRaisesRegex(engine.LabError,'idempotency_conflict'):self.create(quota=50)
        with self.assertRaisesRegex(engine.LabError,'already_exists'):self.create(key='other',quota=30)
        with self.assertRaisesRegex(engine.LabError,'limit_exceeded'):self.create('two@mail.example.test',50,'new')

    def test_timeout_reconcile_never_repeats_write(self):
        self.provider.timeout_after_write=True
        op=self.create();self.assertEqual(op['state'],'uncertain')
        self.assertEqual(self.create()['state'],'uncertain')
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
            with f.app.app_context():
                barrier.wait()
                try:results.append(engine.create_account(self.provider,f.CA,f'user{index}@mail.example.test','mail.example.test',60,str(index))['state'])
                except engine.LabError as exc:results.append(str(exc))
        threads=[threading.Thread(target=worker,args=(i,)) for i in range(2)]
        for t in threads:t.start()
        for t in threads:t.join(5);self.assertFalse(t.is_alive())
        self.assertCountEqual(results,['confirmed','limit_exceeded'])


if __name__ == '__main__':unittest.main()
