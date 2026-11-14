import os
import unittest
from unittest.mock import patch
import test_panel as f
import databases
import email_manager

class CrossModuleTransfer(unittest.TestCase):
 def setUp(self):
  f.prepare();self.admin=f.session_admin();self.a=f.session_client(f.CA,'subject-a');self.b=f.session_client(f.CB,'subject-b')
  with f.app.app_context(),f.clients.connect() as db:
   for t in ('email_audit','email_aliases','email_accounts','email_domains','database_hostings','database_catalog','database_sources'):db.execute('DELETE FROM '+t)
   db.execute("INSERT INTO email_domains VALUES(?,?,'active',1000,0,?)",('loja.example',f.CA,f.NOW))
   db.execute("INSERT INTO assignment_services VALUES(?,'email')",('loja.example',))
   db.execute("INSERT INTO email_accounts VALUES(?,?,?,?,'active',500,0,?)",('c'*32,'info@loja.example','loja.example',f.CA,f.NOW))
   association=db.execute('SELECT association_id FROM test_email_service_associations WHERE domain=?',('loja.example',)).fetchone()
   db.execute('INSERT INTO maily_email_account_service_links(account_id,service_id) VALUES(?,?)',('c'*32,association['association_id']))
   db.execute("INSERT INTO database_sources VALUES(?,'available',?,?)",(f.servers.SHARED,f.NOW,f.NOW))
   db.execute("INSERT INTO database_catalog(id,server_id,name,engine,version,observed_at) VALUES(?,?,?,'MariaDB','10.11',?)",('d'*32,f.servers.SHARED,'historic_db',f.NOW))
   db.execute('INSERT INTO database_hostings VALUES(?,?,1)',('d'*32,f.ONE))
  f.set_client_permission(f.CA,'email')
  f.set_client_permission(f.CA,'databases')
  f.set_client_permission(f.CB,'email')
  f.set_client_permission(f.CB,'databases')
 def test_domain_transfer_revokes_email_even_when_reassigned_back(self):
  self.assertIn(b'info@loja.example',self.a.get('/dashboard/client/email',headers=f.H).data)
  path='/dashboard/clients/'+f.CA+'/domains/loja.example'
  self.assertEqual(self.admin.post(path,headers=f.H,data={'csrf':'admin-csrf','action':'remove'}).status_code,303)
  for client in (f.CB,f.CA):
   self.assertEqual(self.admin.post('/dashboard/clients/'+client+'/assign',headers=f.H,data={'csrf':'admin-csrf','domain':'loja.example','source':'manual','scope':'local','service':['email']}).status_code,303)
   self.assertNotIn(b'info@loja.example',f.session_client(client,'subject-a' if client==f.CA else 'subject-b').get('/dashboard/client/email',headers=f.H).data)
   self.assertEqual(self.admin.post('/dashboard/clients/'+client+'/domains/loja.example',headers=f.H,data={'csrf':'admin-csrf','action':'remove'}).status_code,303)
 def test_hosting_transfer_disables_database_visibility(self):
  self.assertIn(b'historic_db',self.a.get('/dashboard/client/databases',headers=f.H).data)
  for client in (f.CB,f.CA):
   self.assertEqual(self.admin.post('/dashboard/hosting/'+f.ONE+'/assign',headers=f.H,data={'csrf':'admin-csrf','client_id':client}).status_code,303)
   self.assertNotIn(b'historic_db',f.session_client(client,'subject-a' if client==f.CA else 'subject-b').get('/dashboard/client/databases',headers=f.H).data)
 def test_database_and_email_revocation_in_sqlite_when_owner_changes_twice(self):
  with f.app.app_context(),f.clients.connect() as db:
   db.execute('UPDATE hosting_assignments SET client_id=? WHERE hosting_id=?',(f.CB,f.ONE))
   db.execute('UPDATE hosting_assignments SET client_id=? WHERE hosting_id=?',(f.CA,f.ONE))
   db.execute('UPDATE assignments SET client_id=? WHERE domain=?',(f.CB,'loja.example'))
   db.execute('UPDATE assignments SET client_id=? WHERE domain=?',(f.CA,'loja.example'))
  self.assertNotIn(b'historic_db',self.a.get('/dashboard/client/databases',headers=f.H).data)
  self.assertNotIn(b'info@loja.example',self.a.get('/dashboard/client/email',headers=f.H).data)
 def test_simulated_operations_fail_closed_in_all_environment_modes(self):
  calls=[]
  f.app.config.update(SQL_LAB_ENABLED=True,SQL_LAB_EXECUTOR=lambda *args: calls.append(args))
  for value in ('0','1','true','production'):
   with self.subTest(lab=value),patch.dict(os.environ,{'FLAREBO_LAB':value}):
    self.assertIs(type(email_manager.adapter()),email_manager.StalwartAdapter)
    with self.assertRaises(email_manager.EmailProviderError): email_manager.adapter().execute('create_account',{})
    with self.assertRaises(RuntimeError): databases.perform_operation('d'*32,'create_user','example',(), 'operation_key_9999')
    with self.assertRaises(RuntimeError): databases.provision_database('a'*32,'example','b'*32,'operation_key_9998')
    self.assertEqual(self.admin.post('/dashboard/email/domains',headers=f.H,data={'csrf':'admin-csrf'}).status_code,503)
    self.assertEqual(self.admin.post('/dashboard/databases/provision',headers=f.H,data={'csrf':'admin-csrf'}).status_code,503)
  self.assertEqual(calls,[])
