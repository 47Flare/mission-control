import unittest
import test_panel as f

class ResourceTests(unittest.TestCase):
 def setUp(self):
  f.prepare();self.admin=f.session_admin();self.a=f.session_client(f.CA,'subject-a');self.b=f.session_client(f.CB,'subject-b')
  with f.app.app_context(),f.clients.connect() as db: db.execute('DELETE FROM hosting_resource_limits');db.execute('DELETE FROM hosting_resource_audit')
 def test_limits_are_panel_only_and_client_scoped(self):
  self.assertEqual(self.admin.get('/dashboard/resources',headers=f.H).status_code,200)
  r=self.admin.post('/dashboard/resources/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','disk_quota_gib':'20','inode_quota':'200000'});self.assertEqual(r.status_code,303)
  page=self.a.get('/dashboard/client/resources',headers=f.H);self.assertIn(b'200000',page.data);self.assertNotIn(b'demo.example',page.data)
  self.assertEqual(self.b.get('/dashboard/client/resources',headers=f.H).status_code,200);self.assertNotIn(b'loja.example',self.b.get('/dashboard/client/resources',headers=f.H).data)
 def test_rejects_bad_request_and_client_write(self):
  u='/dashboard/resources/'+f.ONE
  self.assertEqual(self.admin.post(u,headers=f.H,data={'csrf':'bad','disk_quota_gib':'10','inode_quota':'1000'}).status_code,403)
  self.assertEqual(self.admin.post(u,headers=f.H,data={'csrf':'admin-csrf','disk_quota_gib':'0','inode_quota':'1000'}).status_code,400)
  self.assertEqual(self.a.post(u,headers=f.H,data={'csrf':'client-csrf','disk_quota_gib':'10','inode_quota':'1000'}).status_code,403)
