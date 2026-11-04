"""Authentication callback tests with synthetic tokens, identities and SQLite only."""
import logging,unittest,os
os.environ.setdefault('FLAREBO_ADMIN_EMAIL','admin@example.test')
from unittest.mock import patch
import test_panel as f

ADMIN_EMAIL=os.environ['FLAREBO_ADMIN_EMAIL']
class CallbackTests(unittest.TestCase):
 def setUp(self):
  f.prepare(); self.identity=f.auth.ROOT/'admin-subject';self.identity.write_text('synthetic-admin-sub')
 def tearDown(self):self.identity.unlink(missing_ok=True)
 def call(self,mode,user=None,exception=None):
  c=f.app.test_client()
  with c.session_transaction() as sess:
   if mode is not None:sess['login_mode']=mode
  with patch.object(f.auth.google,'authorize_access_token',side_effect=exception,return_value={'userinfo':user}):
   r=c.get('/auth/google/callback',headers=f.H)
  return c,r
 def test_admin_valid(self):
  c,r=self.call('admin',{'sub':'synthetic-admin-sub','email':ADMIN_EMAIL,'email_verified':True})
  self.assertEqual(r.status_code,303);self.assertEqual(r.headers['Location'],'/bo/')
  with c.session_transaction() as sess:self.assertEqual(sess.get('admin_sub'),'synthetic-admin-sub');self.assertTrue(sess.get('csrf'))
 def test_admin_configuration_absent_fails_closed(self):
  identity={'sub':'synthetic-admin-sub','email':ADMIN_EMAIL,'email_verified':True}
  for value in (None,''):
   with self.subTest(value=value),patch.dict(os.environ,{},clear=False):
    os.environ.pop('FLAREBO_ADMIN_EMAIL',None)
    if value is not None:os.environ['FLAREBO_ADMIN_EMAIL']=value
    c,r=self.call('admin',identity)
    self.assertEqual(r.status_code,403)
    with c.session_transaction() as sess:self.assertNotIn('admin_sub',sess)
 def test_admin_denied_is_not_technical_failure(self):
  c,r=self.call('admin',{'sub':'other','email':'other@example.test','email_verified':True})
  self.assertEqual(r.status_code,403);self.assertIn('Conta não autorizada.'.encode(),r.data);self.assertNotIn(b'validar',r.data)
  with c.session_transaction() as sess:self.assertNotIn('admin_sub',sess)
 def test_client_unknown(self):
  c,r=self.call('client',{'sub':'new','email':'unknown@example.test','email_verified':True,'hd':'example.test'})
  self.assertEqual(r.status_code,403);self.assertIn('Conta não autorizada.'.encode(),r.data)
  with c.session_transaction() as sess:self.assertNotIn('client_id',sess)
 def test_client_valid(self):
  c,r=self.call('client',{'sub':'subject-a','email':'subject-a@example.test','email_verified':True,'hd':'example.test'})
  self.assertEqual(r.status_code,303);self.assertEqual(r.headers['Location'],'/bo/client/')
  with c.session_transaction() as sess:self.assertEqual(sess.get('client_id'),f.CA);self.assertTrue(sess.get('csrf'))
  self.assertEqual(c.get('/bo/client/',headers=f.H).status_code,200)
 def test_technical_error_does_not_leak(self):
  secret='fixture' + '-token-should-not-appear'
  with self.assertLogs(f.app.logger,level=logging.WARNING) as captured:
   c,r=self.call('client',exception=RuntimeError(secret))
  self.assertEqual(r.status_code,503);self.assertNotIn(secret.encode(),r.data);self.assertNotIn(secret,' '.join(captured.output))
  with c.session_transaction() as sess:self.assertNotIn('client_id',sess)
 def test_missing_session(self):
  c,r=self.call(None,{'sub':'other','email':'other@example.test','email_verified':True})
  self.assertEqual(r.status_code,403);self.assertIn('Autenticação inválida'.encode(),r.data)
 def test_mismatched_bound_admin_denied(self):
  c,r=self.call('admin',{'sub':'wrong-sub','email':ADMIN_EMAIL,'email_verified':True})
  self.assertEqual(r.status_code,403);self.assertIn('Conta não autorizada.'.encode(),r.data)
if __name__=='__main__':unittest.main(verbosity=2)
