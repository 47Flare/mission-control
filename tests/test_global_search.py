import unittest
import test_panel as f

class GlobalSearchTests(unittest.TestCase):
 def setUp(self): f.prepare(); self.admin=f.session_admin(); self.client=f.session_client(f.CA,'subject-a')
 def test_search_available_on_module_pages(self):
  for path in ['/dashboard/hosting','/dashboard/domains','/dashboard/tickets']:
   with self.subTest(path=path):
    page=self.admin.get(path,headers=f.H); self.assertEqual(page.status_code,200); self.assertEqual(page.data.count(b'id="command-input"'),1); self.assertIn(b'id="command-results"',page.data); self.assertIn(b'Ctrl+K',page.data)
 def test_search_menu_indexes_authorized_domain_routes(self):
  page=self.admin.get('/dashboard/domains',headers=f.H)
  self.assertEqual(page.status_code,200)
  self.assertRegex(page.data,rb'data-search="[^"]*dom[^\"]*"')
  self.assertIn(b'href="/dashboard/domain-config"',page.data)
 def test_revocation_filters_search_on_other_pages(self):
  f.set_client_permission(f.CA,'hosting',True)
  page=self.client.get('/dashboard/client/history',headers=f.H); self.assertIn(b'id="command-input"',page.data); self.assertIn(b'data-search="alojamentos',page.data)
  f.set_client_permission(f.CA,'hosting',False)
  page=self.client.get('/dashboard/client/history',headers=f.H); self.assertNotIn(b'data-search="alojamentos',page.data)
