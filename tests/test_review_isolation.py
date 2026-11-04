import unittest
import test_panel as f

class ReviewIsolation(unittest.TestCase):
 def setUp(self):
  f.prepare(); self.admin=f.session_admin(); self.b=f.session_client(f.CB,'subject-b')
 def test_reassignment_hides_previous_custom_settings(self):
  self.admin.post('/bo/resources/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','disk_quota_gib':'23','inode_quota':'234567'})
  self.admin.post('/bo/domain-config/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','subdomain':'private.loja.example','aliases':'','redirect_url':'','https_mode':'force'})
  self.admin.post('/bo/php/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','version':'8.3','memory_limit':'777','max_execution_time':'60','upload_max_filesize':'64','extensions':['curl']})
  with f.app.app_context(),f.clients.connect() as db: db.execute('UPDATE hosting_assignments SET client_id=? WHERE hosting_id=?',(f.CB,f.ONE))
  self.assertNotIn(b'234567',self.b.get('/bo/client/resources',headers=f.H).data)
  self.assertNotIn(b'private.loja.example',self.b.get('/bo/client/domains',headers=f.H).data)
  self.assertNotIn(b'777',self.b.get('/bo/client/php/'+f.ONE,headers=f.H).data)

 def test_unknown_extension_rejected(self):
  r=self.admin.post('/bo/php/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','version':'8.3','memory_limit':'256','max_execution_time':'60','upload_max_filesize':'64','extensions':['curl','unknown']})
  self.assertEqual(r.status_code,400)
