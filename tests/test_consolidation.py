import unittest
import test_panel as f

class Consolidation(unittest.TestCase):
 def setUp(self):
  f.prepare();self.a=f.session_client(f.CA,'subject-a');self.admin=f.session_admin()
 def test_file_routes_are_read_only_and_backup_import_writes_remain_blocked(self):
  rules=list(f.app.url_map.iter_rules())
  file_rules=[r for r in rules if '/files/' in r.rule]
  self.assertEqual({r.rule for r in file_rules},{
   '/dashboard/files/<ident>','/dashboard/client/files/<ident>',
   '/dashboard/files/<ident>/content','/dashboard/client/files/<ident>/content'})
  self.assertTrue(all(r.methods.issubset({'GET','HEAD','OPTIONS'}) for r in file_rules))
  self.assertFalse(any('/databases/sources/' in r.rule for r in rules))
  backup=[r for r in rules if 'backup' in r.rule]
  self.assertEqual(len(backup),1)
  self.assertTrue(backup[0].methods.issubset({'GET','HEAD','OPTIONS'}))
  self.assertEqual(self.a.post('/dashboard/client/hosting/'+f.ONE+'/backups',headers=f.H).status_code,403)
 def test_client_title_and_links(self):
  r=self.a.get('/dashboard/client/',headers=f.H)
  self.assertIn(b'<title>\xc3\x81rea de cliente \xc2\xb7 47Flare Mission Control</title>',r.data)
  self.assertNotIn(b'/dashboard/client/databases',r.data)
 def test_entry_routes_are_separate(self):
  c=f.app.test_client()
  admin=c.get('/dashboard/',headers=f.H);customer=c.get('/dashboard/client/',headers=f.H)
  self.assertEqual(admin.status_code,302);self.assertEqual(admin.headers['Location'],'/dashboard/login')
  self.assertEqual(customer.status_code,302);self.assertEqual(customer.headers['Location'],'/dashboard/client/login')
 def test_no_session_access(self):
  c=f.app.test_client()
  for path in ('/dashboard/databases','/dashboard/client/databases','/dashboard/activity'):
   self.assertEqual(c.get(path,headers=f.H).status_code,403)

if __name__=='__main__':unittest.main(verbosity=2)
