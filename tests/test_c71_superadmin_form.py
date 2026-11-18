import unittest
from unittest.mock import patch
import test_panel as f
import email_manager as email

class C71SuperadminFormTests(unittest.TestCase):
 def setUp(self):
  f.prepare()
  self.admin=f.session_admin()
  self.client=f.session_client(f.CA,'subject-a')
  self.form={'csrf':'admin-csrf','domain':email.C7_ALLOWED_DOMAIN,'local_part':'c7-smoke',
    'password':'Synthetic-Only-Password-742!','password_confirmation':'Synthetic-Only-Password-742!',
    'quota_bytes':str(email.C7_ALLOWED_QUOTA),'confirm_operation':'yes'}

 def test_live_create_form_stays_hidden_without_scoped_authorization(self):
  admin=self.admin.get('/dashboard/email',headers=f.H)
  client=self.client.get('/dashboard/client/email',headers=f.H)
  self.assertEqual(admin.status_code,200)
  self.assertNotIn(b'Criar caixa de email',admin.data)
  self.assertNotIn(b'type="password"',admin.data)
  self.assertNotIn(b'Criar caixa de email',client.data)

 def test_customer_cannot_access_admin_route(self):
  self.assertEqual(self.client.get('/dashboard/email',headers=f.H).status_code,403)
  self.assertEqual(self.client.post('/dashboard/email/create-account',headers=f.H,data=self.form).status_code,403)

 def test_csrf_domain_quota_and_confirmation_validation(self):
  bad=dict(self.form,csrf='wrong')
  self.assertEqual(self.admin.post('/dashboard/email/create-account',headers=f.H,data=bad).status_code,403)
  bad=dict(self.form,domain='client.example')
  self.assertEqual(self.admin.post('/dashboard/email/create-account',headers=f.H,data=bad).status_code,403)
  bad=dict(self.form,quota_bytes='268435457')
  self.assertEqual(self.admin.post('/dashboard/email/create-account',headers=f.H,data=bad).status_code,400)
  bad=dict(self.form,password_confirmation='Different-Synthetic-Password')
  self.assertEqual(self.admin.post('/dashboard/email/create-account',headers=f.H,data=bad).status_code,400)
  bad=dict(self.form,confirm_operation='')
  self.assertEqual(self.admin.post('/dashboard/email/create-account',headers=f.H,data=bad).status_code,400)

 def test_valid_request_is_explicitly_blocked_without_provider_or_persistence(self):
  calls=[]
  secret=self.form['password']
  with patch('email_manager.adapter',side_effect=lambda: calls.append('adapter')), patch('email_manager.inventory',side_effect=lambda *a: calls.append('inventory')):
   response=self.admin.post('/dashboard/email/create-account',headers=f.H,data=self.form)
  self.assertEqual(response.status_code,503)
  self.assertIn('Criação de caixas ainda não ativada'.encode(),response.data)
  self.assertNotIn(secret.encode(),response.data)
  self.assertEqual(calls,[])
  with f.app.app_context(),f.clients.connect() as db:
   self.assertEqual(db.execute('SELECT COUNT(*) FROM lab_mail_operations').fetchone()[0],0)
   self.assertEqual(db.execute('SELECT COUNT(*) FROM email_audit').fetchone()[0],0)

 def test_full_canonical_address_is_validation_only_when_all_write_flags_are_closed(self):
  import stalwart_write
  payload=dict(self.form,local_part=email.C7_ALLOWED_ADDRESS)
  with patch('email_manager.adapter',side_effect=AssertionError('must not contact Stalwart')):
   response=self.admin.post('/dashboard/email/create-account',headers=f.H,data=payload)
  self.assertEqual(response.status_code,503)
  self.assertIn('Criação de caixas ainda não ativada'.encode(),response.data)
  self.assertFalse(stalwart_write.OPERATIONAL_WRITES_ENABLED)
  self.assertFalse(stalwart_write.TEST_WRITE_AUTHORIZED)
  self.assertEqual(stalwart_write.TEST_WRITE_SCOPE,{})
  self.assertFalse(stalwart_write.C4_ATOMIC_ID_PRECONDITION_VERIFIED)
  self.assertNotIn(payload['password'].encode(),response.data)

 def test_divergent_full_address_remains_rejected(self):
  bad=dict(self.form,local_part='other@maily-test.47flare.com')
  self.assertEqual(self.admin.post('/dashboard/email/create-account',headers=f.H,data=bad).status_code,403)

 def test_exact_address_hotfix_normalizes_case_without_broadening_allowlist(self):
  accepted=dict(self.form,domain=email.C7_ALLOWED_DOMAIN.upper(),local_part=email.C7_ALLOWED_ADDRESS.upper())
  with patch('email_manager.adapter',side_effect=AssertionError('validation must not contact Stalwart')):
   response=self.admin.post('/dashboard/email/create-account',headers=f.H,data=accepted)
  self.assertEqual(response.status_code,503)
  self.assertIn('Criação de caixas ainda não ativada'.encode(),response.data)
  for address in ('c7-smoke@other.example','c7-smoke@@maily-test.47flare.com',
                  'other@47flare.com'):
   with self.subTest(address=address):
    self.assertEqual(self.admin.post('/dashboard/email/create-account',headers=f.H,
        data=dict(self.form,local_part=address)).status_code,403)

if __name__=='__main__':unittest.main()
