import sqlite3, threading, unittest
from unittest.mock import patch
import test_panel as f

class FinalReview(unittest.TestCase):
 def setUp(self):
  f.prepare(); self.admin=f.session_admin(); self.a=f.session_client(f.CA,'subject-a')

 def test_concurrent_saves_are_atomic(self):
  barrier=threading.Barrier(2); results=[]
  def write(disk, inode):
   client=f.session_admin();barrier.wait()
   try:
    response=client.post('/dashboard/resources/'+f.ONE,headers=f.H,data={'csrf':'admin-csrf','disk_quota_gib':str(disk),'inode_quota':str(inode)})
    results.append(response.status_code)
   except Exception as exc: results.append(type(exc).__name__)
  threads=[threading.Thread(target=write,args=pair) for pair in ((11,111111),(22,222222))]
  for thread in threads:thread.start()
  for thread in threads:thread.join(15)
  self.assertTrue(all(not thread.is_alive() for thread in threads));self.assertEqual(sorted(results),[303,303])
  with f.app.app_context(),f.clients.connect() as db:
   row=db.execute('SELECT disk_quota_bytes,inode_quota FROM hosting_resource_limits WHERE hosting_id=?',(f.ONE,)).fetchone()
   self.assertIn(tuple(row),((11*1024**3,111111),(22*1024**3,222222)))
   self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok')

 def test_revocation_during_inventory_read(self):
  def revoke():
   with f.app.app_context(),f.clients.connect() as db:db.execute('DELETE FROM hosting_assignments WHERE hosting_id=?',(f.ONE,))
   return f.SNAP
  for route in ('/dashboard/client/php','/dashboard/client/resources','/dashboard/client/domains'):
   f.prepare()
   with patch.dict(f.app.config,{'HOSTING_INVENTORY':revoke}):
    response=self.a.get(route,headers=f.H)
   self.assertIn(response.status_code,(200,403));self.assertNotIn(b'loja.example',response.data)

 def test_session_and_csrf_for_each_module(self):
  for route in ('/dashboard/php/'+f.ONE,'/dashboard/resources/'+f.ONE,'/dashboard/domain-config/'+f.ONE):
   self.assertEqual(self.a.post(route,headers=f.H,data={'csrf':'client-csrf'}).status_code,403)
   self.assertEqual(self.admin.post(route,headers=f.H,data={'csrf':'bad'}).status_code,403)
  with f.app.app_context(),f.clients.connect() as db:db.execute('UPDATE clients SET session_version=session_version+1 WHERE id=?',(f.CA,))
  for route in ('/dashboard/client/php','/dashboard/client/resources','/dashboard/client/domains'):
   self.assertEqual(self.a.get(route,headers=f.H).status_code,403)
