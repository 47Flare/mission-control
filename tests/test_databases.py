import json, unittest
from datetime import datetime,timedelta,timezone
import test_panel as f
import databases

class DatabaseTests(unittest.TestCase):
 def setUp(self):
  f.prepare()
  f.app.config.pop('SQL_LAB_EXECUTOR',None);f.app.config['SQL_LAB_ENABLED']=False
  with f.app.app_context(),f.clients.connect() as db:
   db.execute('DELETE FROM database_audit');db.execute('DELETE FROM database_hostings');db.execute('DELETE FROM database_catalog');db.execute('DELETE FROM database_sources')
  f.set_client_permission(f.CA,'databases')
  f.set_client_permission(f.CB,'databases')
  self.a=f.session_client(f.CA,'subject-a');self.b=f.session_client(f.CB,'subject-b');self.admin=f.session_admin()
  self.sid=f.servers.SHARED
  self.snapshot={'observed_at':datetime.now(timezone.utc).isoformat(),'databases':[{'name':'shop_a','engine':'MariaDB','version':'10.11','size_bytes':1234,'technical_user':'technical_internal'},{'name':'shop_b','engine':'MariaDB','version':'10.11','size_bytes':None,'technical_user':None}]}
  f.app.config['DATABASE_INVENTORY']=lambda sid:self.snapshot
  self.refresh()
 def refresh(self):
  with f.app.app_context():databases.import_metadata(self.sid,self.snapshot)
 def id(self,name):
  with f.app.app_context(),f.clients.connect() as db:return db.execute('SELECT id FROM database_catalog WHERE name=?',(name,)).fetchone()['id']
 def link(self,name,host,action='show'):
  return self.admin.post('/dashboard/databases/'+self.id(name)+'/hosting',headers=f.H,data={'csrf':'admin-csrf','hosting_id':host,'action':action})
 def test_admin_inventory_and_search(self):
  page=self.admin.get('/dashboard/databases?q=shop_a',headers=f.H);self.assertEqual(page.status_code,200);self.assertIn(b'shop_a',page.data);self.assertNotIn(b'shop_b',page.data)
  self.assertEqual(self.a.get('/dashboard/databases',headers=f.H).status_code,403)
  self.assertEqual(self.admin.get('/dashboard/databases?status=bogus',headers=f.H).status_code,400)
  self.assertEqual(self.admin.get('/dashboard/databases/'+self.id('shop_a'),headers=f.H).status_code,200)
 def test_client_scope_multiple_databases_and_metadata(self):
  self.link('shop_a',f.ONE);self.link('shop_b',f.ONE)
  page=self.a.get('/dashboard/client/databases',headers=f.H);self.assertEqual(page.status_code,200);self.assertIn(b'shop_a',page.data);self.assertIn(b'shop_b',page.data)
  self.assertNotIn(b'technical_internal',page.data);self.assertNotIn(b'/secret/a',page.data)
  self.assertNotIn(b'shop_a',self.b.get('/dashboard/client/databases',headers=f.H).data)
  self.assertEqual(self.b.get('/dashboard/databases/'+self.id('shop_a'),headers=f.H).status_code,403)
 def test_shared_unknown_and_revocation_fail_closed(self):
  self.link('shop_a',f.ONE);self.link('shop_a',f.TWO,'hide')
  self.assertNotIn(b'shop_a',self.a.get('/dashboard/client/databases',headers=f.H).data)
  with f.app.app_context(),f.clients.connect() as db:db.execute('DELETE FROM hosting_assignments WHERE hosting_id=?',(f.TWO,))
  self.assertNotIn(b'shop_a',self.a.get('/dashboard/client/databases',headers=f.H).data)
  self.link('shop_a',f.TWO,'remove')
  self.assertIn(b'shop_a',self.a.get('/dashboard/client/databases',headers=f.H).data)
  with f.app.app_context(),f.clients.connect() as db:db.execute('DELETE FROM hosting_assignments WHERE hosting_id=?',(f.ONE,))
  self.assertNotIn(b'shop_a',self.a.get('/dashboard/client/databases',headers=f.H).data)
 def test_stale_unavailable_preserve_existing_and_associations(self):
  self.link('shop_a',f.ONE)
  with f.app.app_context(),f.clients.connect() as db:db.execute('UPDATE database_catalog SET observed_at=? WHERE name=?',((datetime.now(timezone.utc)-timedelta(days=2)).isoformat(),'shop_a'))
  self.assertIn('Desatualizado'.encode(),self.a.get('/dashboard/client/databases',headers=f.H).data)
  with f.app.app_context(),f.clients.connect() as db:db.execute("UPDATE database_sources SET state='unavailable' WHERE server_id=?",(self.sid,))
  self.assertEqual(self.admin.post('/dashboard/databases/sources/'+self.sid+'/refresh',headers=f.H,data={'csrf':'admin-csrf'}).status_code,404)
  page=self.a.get('/dashboard/client/databases',headers=f.H);self.assertIn(b'shop_a',page.data);self.assertIn('Indisponível'.encode(),page.data)
 def test_csrf_session_and_unknown_host(self):
  url='/dashboard/databases/'+self.id('shop_a')+'/hosting'
  self.assertEqual(self.admin.post(url,headers=f.H,data={'hosting_id':f.ONE,'action':'show','csrf':'bad'}).status_code,403)
  self.assertEqual(self.a.post(url,headers=f.H,data={'hosting_id':f.ONE,'action':'show','csrf':'client-csrf'}).status_code,403)
  self.assertEqual(self.link('shop_a','f'*32).status_code,404)
  with f.app.app_context(),f.clients.connect() as db:db.execute('UPDATE clients SET active=0 WHERE id=?',(f.CA,))
  self.assertEqual(self.a.get('/dashboard/client/databases',headers=f.H).status_code,403)
  self.assertEqual(f.app.test_client().get('/dashboard/client/databases',headers=f.H).status_code,403)
 def test_inventory_rejects_secrets_and_outdated(self):
  bad={'observed_at':datetime.now(timezone.utc).isoformat(),'databases':[{'name':'invalid','engine':'MariaDB','version':'10.11','password':'fixture'}]}
  with f.app.app_context():
   with self.assertRaises(ValueError):databases.import_metadata(self.sid,bad)
   with self.assertRaises(ValueError):databases.import_metadata(self.sid,{'observed_at':(datetime.now(timezone.utc)-timedelta(days=2)).isoformat(),'databases':[]})
  self.assertNotIn(b'fixture',self.admin.get('/dashboard/databases',headers=f.H).data)
 def test_same_client_multiple_hostings(self):
  with f.app.app_context(),f.clients.connect() as db:db.execute('UPDATE hosting_assignments SET client_id=? WHERE hosting_id=?',(f.CA,f.TWO))
  self.link('shop_a',f.ONE);self.link('shop_a',f.TWO)
  page=self.a.get('/dashboard/client/databases',headers=f.H);self.assertIn(b'shop_a',page.data);self.assertIn(b'demo.example',page.data)
 def test_missing_from_new_snapshot_is_stale_and_links_preserved(self):
  self.link('shop_a',f.ONE)
  self.snapshot={'observed_at':(datetime.now(timezone.utc)+timedelta(seconds=1)).isoformat(),'databases':[self.snapshot['databases'][1]]}
  self.refresh()
  page=self.a.get('/dashboard/client/databases',headers=f.H)
  self.assertIn(b'shop_a',page.data);self.assertIn('Desatualizado'.encode(),page.data)
  self.assertEqual(self.a.get('/dashboard/client/databases/'+self.id('shop_a'),headers=f.H).status_code,404)
 def test_separate_database_server(self):
  sid='d'*32
  with f.app.app_context(),f.clients.connect() as db:db.execute("INSERT INTO servers VALUES(?,?,'external','pending','',?)",(sid,'private internal host',f.NOW))
  with f.app.app_context():databases.import_metadata(sid,self.snapshot)
  with f.app.app_context(),f.clients.connect() as db:ident=db.execute('SELECT id FROM database_catalog WHERE server_id=? AND name=?',(sid,'shop_a')).fetchone()['id']
  self.assertEqual(self.admin.post('/dashboard/databases/'+ident+'/hosting',headers=f.H,data={'csrf':'admin-csrf','hosting_id':f.ONE,'action':'show'}).status_code,303)
  page=self.a.get('/dashboard/client/databases',headers=f.H);self.assertIn(b'shop_a',page.data);self.assertNotIn(b'private internal host',page.data)

 def test_lab_operations_are_enumerated_idempotent_and_audited(self):
  calls=[]
  def executor(action,payload): calls.append((action,payload)); return True
  f.app.config.update(SQL_LAB_ENABLED=True,SQL_LAB_EXECUTOR=executor)
  ident=self.id('shop_a'); self.link('shop_a',f.ONE)
  with f.app.app_context():
   with self.assertRaises(RuntimeError): databases.perform_operation(ident,'create_user','shopuser',(), 'operation_key_0001')
   self.assertEqual(calls,[])
   with f.clients.connect() as db:
    self.assertIsNone(db.execute("SELECT state FROM database_operations WHERE idempotency_key=?",('operation_key_0001',)).fetchone())

 def test_writes_fail_closed_without_lab_or_unassigned_database(self):
  ident=self.id('shop_a')
  with f.app.app_context():
   with self.assertRaises(RuntimeError): databases.perform_operation(ident,'create_user','shopuser',(), 'operation_key_1001')
  self.link('shop_a',f.ONE)
  with f.app.app_context():
   with self.assertRaises(RuntimeError): databases.perform_operation(ident,'create_user','shopuser',(), 'operation_key_1002')
   with self.assertRaises(RuntimeError): databases.perform_operation(ident,'grant','shopuser',('ALL',), 'operation_key_1003')
  self.assertEqual(self.admin.post('/dashboard/databases/'+ident+'/operations',headers=f.H,data={'csrf':'bad','action':'create_user','username':'shopuser','idempotency_key':'operation_key_1004'}).status_code,403)

 def test_reassignment_revokes_catalogue_visibility(self):
  self.link('shop_a',f.ONE)
  self.assertIn(b'shop_a',self.a.get('/dashboard/client/databases',headers=f.H).data)
  with f.app.app_context(),f.clients.connect() as db:
   db.execute('UPDATE hosting_assignments SET client_id=? WHERE hosting_id=?',(f.CB,f.ONE))
  self.assertNotIn(b'shop_a',self.a.get('/dashboard/client/databases',headers=f.H).data)
  self.assertNotIn(b'shop_a',self.b.get('/dashboard/client/databases',headers=f.H).data)
  self.assertEqual(self.admin.post('/dashboard/databases/'+self.id('shop_a')+'/operations',headers=f.H,data={'csrf':'admin-csrf'}).status_code,503)

if __name__=='__main__':unittest.main(verbosity=2)
