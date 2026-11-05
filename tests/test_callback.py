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
 def test_login_requires_an_explicit_click_for_each_role(self):
  from flask import redirect
  for role in ('admin','client'):
   c=f.app.test_client()
   page='/dashboard/login' if role=='admin' else '/dashboard/client/login'
   with patch.object(f.auth.google,'authorize_redirect',return_value=redirect('/synthetic-google')) as oauth:
    r=c.get(page,headers=f.H);self.assertEqual(r.status_code,200);self.assertIn(b'Continuar com Google',r.data);oauth.assert_not_called()
    r=c.get(page+'/google',headers=f.H);self.assertEqual(r.status_code,302);oauth.assert_called_once()
 def test_logout_then_dashboard_shows_login_without_oauth(self):
  c=f.session_admin()
  with patch.object(f.auth.google,'authorize_redirect') as oauth:
   self.assertEqual(c.post('/dashboard/logout',headers=f.H,data={'csrf':'admin-csrf'}).status_code,303)
   page=c.get('/dashboard/',headers=f.H,follow_redirects=True)
   self.assertEqual(page.status_code,200);self.assertIn(b'Continuar com Google',page.data);oauth.assert_not_called()
 def test_admin_valid(self):
  c,r=self.call('admin',{'sub':'synthetic-admin-sub','email':ADMIN_EMAIL,'email_verified':True})
  self.assertEqual(r.status_code,303);self.assertEqual(r.headers['Location'],'/dashboard/')
  with c.session_transaction() as sess:self.assertEqual(sess.get('admin_sub'),'synthetic-admin-sub');self.assertTrue(sess.get('csrf'))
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
  self.assertEqual(r.status_code,303);self.assertEqual(r.headers['Location'],'/dashboard/client/')
  with c.session_transaction() as sess:self.assertEqual(sess.get('client_id'),f.CA);self.assertTrue(sess.get('csrf'))
  self.assertEqual(c.get('/dashboard/client/',headers=f.H).status_code,200)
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
