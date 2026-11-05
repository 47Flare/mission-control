import unittest
import test_panel as f

class DomainManagerTests(unittest.TestCase):
 def setUp(self):
  f.prepare();self.admin=f.session_admin();self.a=f.session_client(f.CA,'subject-a');self.b=f.session_client(f.CB,'subject-b')
  with f.app.app_context(),f.clients.connect() as db:db.execute('DELETE FROM hosting_domain_settings');db.execute('DELETE FROM hosting_domain_audit')
 def test_settings_and_client_isolation(self):
  r=self.admin.post('/dashboard/domain-config/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','subdomain':'blog.loja.example','aliases':'www.loja.example, shop.loja.example','redirect_url':'https://www.loja.example/','https_mode':'force'});self.assertEqual(r.status_code,303)
  page=self.a.get('/dashboard/client/domains',headers=f.H);self.assertIn(b'blog.loja.example',page.data);self.assertNotIn(b'demo.example',page.data)
  self.assertNotIn(b'loja.example',self.b.get('/dashboard/client/domains',headers=f.H).data)
 def test_invalid_form_has_clear_error_without_saving(self):
  response=self.admin.post('/dashboard/domain-config/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','subdomain':'bad','https_mode':'observe'})
  self.assertEqual(response.status_code,400)
  self.assertIn('Dados inválidos'.encode(),response.data)
  self.assertIn(b'/dashboard/domain-config',response.data)
  with f.app.app_context(),f.clients.connect() as db:
   self.assertEqual(db.execute('SELECT COUNT(*) FROM hosting_domain_settings').fetchone()[0],0)
   self.assertEqual(db.execute('SELECT COUNT(*) FROM hosting_domain_audit').fetchone()[0],0)
 def test_rejects_invalid_and_client_post(self):
  u='/dashboard/domain-config/'+f.ONE
  self.assertEqual(self.admin.post(u,headers=f.H,data={'csrf':'admin-csrf','subdomain':'bad','aliases':'','redirect_url':'ftp://bad','https_mode':'force'}).status_code,400)
  self.assertEqual(self.a.post(u,headers=f.H,data={'csrf':'client-csrf','subdomain':'blog.loja.example','aliases':'','redirect_url':'','https_mode':'observe'}).status_code,403)
