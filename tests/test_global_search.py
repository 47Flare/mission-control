import unittest
import test_panel as f

class GlobalSearchTests(unittest.TestCase):
 def setUp(self): f.prepare(); self.admin=f.session_admin(); self.client=f.session_client(f.CA,'subject-a')
 def test_search_available_on_module_pages(self):
  for path in ['/dashboard/hosting','/dashboard/domains','/dashboard/tickets','/dashboard/email','/dashboard/settings/infrastructure/mail']:
   with self.subTest(path=path):
    page=self.admin.get(path,headers=f.H); self.assertEqual(page.status_code,200); self.assertEqual(page.data.count(b'id="command-input"'),1)
 def test_revocation_filters_search_on_other_pages(self):
  f.set_client_permission(f.CA,'hosting',True)
  page=self.client.get('/dashboard/client/history',headers=f.H); self.assertIn(b'id="command-input"',page.data); self.assertIn(b'data-search="alojamentos',page.data)
  f.set_client_permission(f.CA,'hosting',False)
  page=self.client.get('/dashboard/client/history',headers=f.H); self.assertNotIn(b'data-search="alojamentos',page.data)
