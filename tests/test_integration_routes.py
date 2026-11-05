import unittest
import test_panel as f

class IntegrationRoutes(unittest.TestCase):
 def test_integrated_routes_and_write_guards(self):
  f.prepare()
  admin=f.session_admin(); client=f.session_client(f.CA,'subject-a')
  for path in ('/dashboard/php','/dashboard/resources','/dashboard/domain-config','/dashboard/email','/dashboard/databases'):
   self.assertEqual(admin.get(path,headers=f.H).status_code,200,path)
  for path in ('/dashboard/client/php','/dashboard/client/resources','/dashboard/client/domains','/dashboard/client/email','/dashboard/client/databases'):
   expected = 403 if path.endswith(('/email','/databases')) else 200
   self.assertEqual(client.get(path,headers=f.H).status_code,expected,path)
  self.assertEqual(admin.post('/dashboard/email/domains',headers=f.H,data={'csrf':'admin-csrf'}).status_code,503)
  self.assertEqual(admin.post('/dashboard/databases/provision',headers=f.H,data={'csrf':'admin-csrf'}).status_code,503)
  self.assertEqual(client.post('/dashboard/email/domains',headers=f.H,data={'csrf':'client-csrf'}).status_code,403)
  self.assertEqual(admin.post('/dashboard/databases/provision',headers=f.H,data={'csrf':'bad'}).status_code,403)
