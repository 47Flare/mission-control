import unittest
import test_panel as f

class IntegrationRoutes(unittest.TestCase):
 def test_integrated_routes_and_write_guards(self):
  f.prepare()
  admin=f.session_admin(); client=f.session_client(f.CA,'subject-a')
  for path in ('/bo/php','/bo/resources','/bo/domain-config','/bo/email','/bo/databases'):
   self.assertEqual(admin.get(path,headers=f.H).status_code,200,path)
  for path in ('/bo/client/php','/bo/client/resources','/bo/client/domains','/bo/client/email','/bo/client/databases'):
   self.assertEqual(client.get(path,headers=f.H).status_code,200,path)
  self.assertEqual(admin.post('/bo/email/domains',headers=f.H,data={'csrf':'admin-csrf'}).status_code,503)
  self.assertEqual(admin.post('/bo/databases/provision',headers=f.H,data={'csrf':'admin-csrf'}).status_code,503)
  self.assertEqual(client.post('/bo/email/domains',headers=f.H,data={'csrf':'client-csrf'}).status_code,403)
  self.assertEqual(admin.post('/bo/databases/provision',headers=f.H,data={'csrf':'bad'}).status_code,403)
