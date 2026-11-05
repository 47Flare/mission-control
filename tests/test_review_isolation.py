import unittest
import test_panel as f

class ReviewIsolation(unittest.TestCase):
 def setUp(self):
  f.prepare(); self.admin=f.session_admin(); self.b=f.session_client(f.CB,'subject-b')
 def test_reassignment_hides_previous_custom_settings(self):
  self.admin.post('/dashboard/resources/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','disk_quota_gib':'23','inode_quota':'234567'})
  self.admin.post('/dashboard/domain-config/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','subdomain':'private.loja.example','aliases':'','redirect_url':'','https_mode':'force'})
  self.admin.post('/dashboard/php/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','version':'8.3','memory_limit':'777','max_execution_time':'60','upload_max_filesize':'64','extensions':['curl']})
  with f.app.app_context(),f.clients.connect() as db: db.execute('UPDATE hosting_assignments SET client_id=? WHERE hosting_id=?',(f.CB,f.ONE))
  self.assertNotIn(b'234567',self.b.get('/dashboard/client/resources',headers=f.H).data)
  self.assertNotIn(b'private.loja.example',self.b.get('/dashboard/client/domains',headers=f.H).data)
  self.assertNotIn(b'777',self.b.get('/dashboard/client/php/'+f.ONE,headers=f.H).data)

 def test_unknown_extension_rejected(self):
  r=self.admin.post('/dashboard/php/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','version':'8.3','memory_limit':'256','max_execution_time':'60','upload_max_filesize':'64','extensions':['curl','unknown']})
  self.assertEqual(r.status_code,400)

 def test_reassignment_back_does_not_restore_visibility(self):
  url='/dashboard/resources/'+f.ONE
  self.admin.post(url,headers=f.H,data={'csrf':'admin-csrf','disk_quota_gib':'23','inode_quota':'234567'})
  for owner in (f.CB,f.CA):
   self.assertEqual(self.admin.post('/dashboard/hosting/'+f.ONE+'/assign',headers=f.H,data={'csrf':'admin-csrf','client_id':owner}).status_code,303)
  a=f.session_client(f.CA,'subject-a')
  self.assertNotIn(b'234567',a.get('/dashboard/client/resources',headers=f.H).data)

 def test_unassigned_write_does_not_reuse_previous_owner(self):
  u='/dashboard/hosting/'+f.ONE+'/assign'
  self.admin.post('/dashboard/resources/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','disk_quota_gib':'23','inode_quota':'234567'})
  self.admin.post(u,headers=f.H,data={'csrf':'admin-csrf','client_id':''})
  self.admin.post('/dashboard/resources/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','disk_quota_gib':'23','inode_quota':'345678'})
  self.admin.post(u,headers=f.H,data={'csrf':'admin-csrf','client_id':f.CA})
  self.assertNotIn(b'345678',f.session_client(f.CA,'subject-a').get('/dashboard/client/resources',headers=f.H).data)
