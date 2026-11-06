import unittest
import test_panel as f
import mail_lab_engine as engine


class MailLabUiTests(unittest.TestCase):
    def setUp(self):
        f.prepare();self.ctx=f.app.app_context();self.ctx.push()
        engine.initialise();f.app.config['MAIL_LAB_UI']=True
        f.app.config['MAIL_LAB_PROVIDER']=engine.SimulatedProvider()
        with f.clients.connect() as db:
            db.execute("INSERT INTO assignment_services VALUES(?,?)",('loja.example','email'))
            db.execute("INSERT INTO email_domains VALUES(?,?, 'active',0,0,?)",('loja.example',f.CA,f.NOW))
        engine.set_limits(f.CA,2,2,1000)
        self.admin=f.session_admin();self.client=f.session_client(f.CA,'subject-a');self.other=f.session_client(f.CB,'subject-b')

    def tearDown(self):
        with f.clients.connect() as db:
            for table in ('lab_mail_credential_attempts','lab_mail_usage','lab_mail_aliases','lab_mail_operation_audit','lab_mail_operations','lab_mail_limits'):
                db.execute('DELETE FROM '+table)
        f.app.config.pop('MAIL_LAB_UI',None);f.app.config.pop('MAIL_LAB_PROVIDER',None);self.ctx.pop()

    def test_client_creates_simulated_account_and_password(self):
        data={'csrf':'client-csrf','action':'create','key':'a'*32,'address':'new@loja.example','quota':'100','password':'fixture-password'}
        response=self.client.post('/dashboard/client/email/lab',headers=f.H,data=data)
        self.assertEqual(response.status_code,303)
        page=self.client.get('/dashboard/client/email/lab',headers=f.H)
        self.assertIn(b'new@loja.example',page.data);self.assertNotIn(b'fixture-password',page.data)
        self.assertNotIn(b'new@loja.example',self.other.get('/dashboard/client/email/lab',headers=f.H).data)
        with f.clients.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM lab_mail_operations WHERE state='confirmed'").fetchone()[0],1)
            self.assertEqual(tuple(db.execute('SELECT credential_state,imap_state,smtp_state FROM lab_mail_operations').fetchone()),('verified','verified','verified'))
            self.assertNotIn('fixture-password',str([tuple(x) for x in db.execute('SELECT * FROM lab_mail_operations')]))

    def test_csrf_and_client_permissions(self):
        data={'csrf':'wrong','action':'create','key':'b'*32,'address':'new@loja.example','quota':'100','password':'example'}
        self.assertEqual(self.client.post('/dashboard/client/email/lab',headers=f.H,data=data).status_code,403)
        data['csrf']='client-csrf'
        response=self.other.post('/dashboard/client/email/lab',headers=f.H,data=data)
        self.assertEqual(response.status_code,200)
        with f.clients.connect() as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts').fetchone()[0],0)
        self.assertEqual(self.client.get('/dashboard/email/lab',headers=f.H).status_code,403)

    def test_creation_requires_password_before_any_operation(self):
        data={'csrf':'client-csrf','action':'create','key':'9'*32,'address':'new@loja.example','quota':'100','password':''}
        self.assertEqual(self.client.post('/dashboard/client/email/lab',headers=f.H,data=data).status_code,200)
        with f.clients.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM lab_mail_operations').fetchone()[0],0)

    def test_ui_is_unavailable_when_lab_gate_is_off(self):
        f.app.config['MAIL_LAB_UI']=False
        self.assertEqual(self.admin.get('/dashboard/email/lab',headers=f.H).status_code,404)

    def test_client_session_revocation_during_creation_does_not_assign(self):
        sim=f.app.config['MAIL_LAB_PROVIDER'];original=sim.create
        def revoke(address,quota):
            original(address,quota)
            with f.clients.connect() as db:db.execute('UPDATE clients SET session_version=session_version+1 WHERE id=?',(f.CA,))
        sim.create=revoke
        data={'csrf':'client-csrf','action':'create','key':'c'*32,'address':'new@loja.example','quota':'100','password':'fixture-password'}
        self.client.post('/dashboard/client/email/lab',headers=f.H,data=data)
        with f.clients.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts').fetchone()[0],0)
            self.assertEqual(db.execute('SELECT state FROM lab_mail_operations WHERE idem_key=?',('c'*32,)).fetchone()[0],'uncertain')

    def test_dashboard_shows_failed_and_uncertain_operation_states(self):
        sim=f.app.config['MAIL_LAB_PROVIDER'];sim.fail=True
        failed={'csrf':'client-csrf','action':'create','key':'7'*32,'address':'failed@loja.example','quota':'100','password':'fixture-failure'}
        self.assertEqual(self.client.post('/dashboard/client/email/lab',headers=f.H,data=failed).status_code,303)
        sim.fail=False;original=sim.create
        def accepted_then_revoke(address,quota):
            original(address,quota)
            with f.clients.connect() as db:db.execute("DELETE FROM assignment_services WHERE domain='loja.example' AND service='email'")
        sim.create=accepted_then_revoke
        uncertain={'csrf':'client-csrf','action':'create','key':'5'*32,'address':'uncertain@loja.example','quota':'100','password':'fixture-uncertain'}
        self.assertEqual(self.client.post('/dashboard/client/email/lab',headers=f.H,data=uncertain).status_code,303)
        page=self.client.get('/dashboard/client/email/lab',headers=f.H)
        self.assertIn(b'create_account \xc2\xb7 uncertain',page.data)
        self.assertIn(b'create_account \xc2\xb7 failed',page.data)
        self.assertNotIn(b'fixture-failure',page.data);self.assertNotIn(b'fixture-uncertain',page.data)

    def test_admin_creates_and_client_manages_quota_and_alias(self):
        data={'csrf':'admin-csrf','client_id':f.CA,'action':'create','key':'d'*32,'address':'agent@loja.example','quota':'100','password':'fixture-password'}
        self.assertEqual(self.admin.post('/dashboard/email/lab',headers=f.H,data=data).status_code,303)
        quota={'csrf':'client-csrf','action':'quota','key':'e'*32,'address':'agent@loja.example','quota':'200'}
        self.assertEqual(self.client.post('/dashboard/client/email/lab',headers=f.H,data=quota).status_code,303)
        alias={'csrf':'client-csrf','action':'alias_add','key':'f'*32,'source':'info@loja.example','destination':'agent@loja.example'}
        self.assertEqual(self.client.post('/dashboard/client/email/lab',headers=f.H,data=alias).status_code,303)
        with f.clients.connect() as db:
            self.assertEqual(db.execute('SELECT quota_bytes FROM email_accounts WHERE client_id=?',(f.CA,)).fetchone()[0],200)
            self.assertEqual(db.execute('SELECT destination FROM lab_mail_aliases WHERE client_id=?',(f.CA,)).fetchone()[0],'agent@loja.example')
