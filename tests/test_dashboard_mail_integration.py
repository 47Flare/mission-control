import unittest
from unittest.mock import patch

import test_panel as f
import clients
from tool_catalog import visible_tools


class DashboardMailIntegrationTests(unittest.TestCase):
    def setUp(self):
        f.prepare()
        self.admin=f.session_admin()
        self.client=f.session_client(f.CA,'subject-a')
        self.other=f.session_client(f.CB,'subject-b')
        with f.app.app_context(),clients.connect() as db:
            db.execute('DELETE FROM dashboard_pins')
            db.execute('DELETE FROM dashboard_pin_preferences')
            db.execute("INSERT INTO assignment_services(domain,service) VALUES('loja.example','email')")
            db.execute("INSERT INTO email_domains VALUES(?,?, 'active',1000,0,?)",('loja.example',f.CA,f.NOW))
        f.set_client_permission(f.CA,'email',True)

    def test_email_tool_is_present_for_superadmin_and_search(self):
        page=self.admin.get('/dashboard/',headers=f.H)
        self.assertEqual(page.status_code,200)
        self.assertIn(b'href="/dashboard/email"',page.data)
        self.assertIn(b'id="command-input"',page.data)
        email_page=self.admin.get('/dashboard/email',headers=f.H)
        self.assertEqual(email_page.status_code,200)
        self.assertIn(b'escritas reais',email_page.data.lower())

    def test_email_tool_requires_explicit_client_service_assignment(self):
        client_page=self.client.get('/dashboard/client/',headers=f.H)
        other_page=self.other.get('/dashboard/client/',headers=f.H)
        self.assertEqual(client_page.status_code,200)
        self.assertEqual(other_page.status_code,200)
        self.assertIn(b'href="/dashboard/client/email"',client_page.data)
        self.assertIn(b'id="command-input"',client_page.data)
        self.assertNotIn(b'href="/dashboard/client/email"',other_page.data)
        self.assertIn(b'id="command-input"',other_page.data)  # Other explicitly assigned tools remain searchable.

    def test_pin_updates_are_csrf_protected_scoped_and_permission_checked(self):
        path='/dashboard/quick-actions'
        self.assertEqual(self.client.post(path,headers=f.H,data={'csrf':'wrong','tool':'/dashboard/client/email','action':'pin'}).status_code,403)
        self.assertEqual(self.client.post(path,headers=f.H,data={'csrf':'client-csrf','tool':'/dashboard/email','action':'pin'}).status_code,403)
        self.assertEqual(self.other.post(path,headers=f.H,data={'csrf':'client-csrf','tool':'/dashboard/client/email','action':'pin'}).status_code,403)
        self.assertEqual(self.client.post(path,headers=f.H,data={'csrf':'client-csrf','tool':'/dashboard/client/email','action':'pin'}).status_code,303)
        page=self.client.get('/dashboard/client/',headers=f.H)
        self.assertIn(b'aria-pressed="true"',page.data)
        self.assertEqual(self.client.post(path,headers=f.H,data={'csrf':'client-csrf','tool':'/dashboard/client/email','action':'unpin'}).status_code,303)
        with f.app.app_context(),clients.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM dashboard_pins WHERE tool_path='/dashboard/client/email'").fetchone()[0],0)

    def test_superadmin_and_client_quick_actions_are_separate(self):
        self.assertEqual(self.admin.post('/dashboard/quick-actions',headers=f.H,data={'csrf':'admin-csrf','tool':'/dashboard/email','action':'pin'}).status_code,303)
        self.assertEqual(self.client.post('/dashboard/quick-actions',headers=f.H,data={'csrf':'client-csrf','tool':'/dashboard/client/email','action':'pin'}).status_code,303)
        with f.app.app_context(),clients.connect() as db:
            rows=db.execute("SELECT principal,context_id,access_id,tool_path FROM dashboard_pins WHERE tool_path IN ('/dashboard/email','/dashboard/client/email') ORDER BY tool_path").fetchall()
            self.assertEqual(len(rows),2)
            self.assertEqual({row['tool_path'] for row in rows},{'/dashboard/email','/dashboard/client/email'})
            self.assertEqual(len({row['principal'] for row in rows}),2)

    def test_revocation_hides_email_card_search_and_old_pin(self):
        self.client.post('/dashboard/quick-actions',headers=f.H,data={'csrf':'client-csrf','tool':'/dashboard/client/email','action':'pin'})
        f.set_client_permission(f.CA,'email',False)
        page=self.client.get('/dashboard/client/',headers=f.H)
        self.assertEqual(page.status_code,200)
        self.assertNotIn(b'href="/dashboard/client/email"',page.data)
        self.assertIn(b'id="command-input"',page.data)  # Monitoring remains assigned.
        # A saved preference may remain, but it is not rendered after permission revocation.
        with f.app.app_context(),clients.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM dashboard_pins WHERE tool_path='/dashboard/client/email'").fetchone()[0],1)

    def test_client_catalog_only_contains_email_for_explicit_email_service(self):
        self.assertEqual([tool['path'] for tool in visible_tools(False,())],[])
        self.assertIn('/dashboard/client/email',[tool['path'] for tool in visible_tools(False,{'/dashboard/client/email'})])

    def test_write_routes_remain_blocked_from_integrated_interface(self):
        response=self.admin.post('/dashboard/email/test.example/accounts',headers=f.H,data={'csrf':'admin-csrf'})
        self.assertIn(response.status_code,(400,503))
        self.assertFalse(f.app.config.get('STALWART_REAL_WRITES_ENABLED',False))


if __name__=='__main__':
    unittest.main()
