import unittest
from unittest.mock import patch
import test_panel as f

class DashboardCatalogTests(unittest.TestCase):
    def setUp(self):
        f.prepare()
        self.admin=f.session_admin()
        self.client=f.session_client(f.CA, 'subject-a')

    def test_admin_catalog_and_capability_labels(self):
        with patch('auth.socket.create_connection', side_effect=OSError('fixture')):
            page=self.admin.get('/dashboard/', headers=f.H)
        self.assertEqual(page.status_code,200)
        self.assertIn('Central de ferramentas'.encode(), page.data)
        self.assertIn(b'/dashboard/tickets',page.data)
        self.assertIn('Integração parcial'.encode(),page.data)
        self.assertIn(b'File management and on-demand backups are unavailable.',page.data)

    def test_revoked_module_disappears_from_catalog(self):
        f.set_client_permission(f.CA,'hosting',True)
        page=self.client.get('/dashboard/client/',headers=f.H)
        self.assertEqual(page.status_code,200)
        self.assertIn(b'data-search="alojamentos',page.data)
        f.set_client_permission(f.CA,'hosting',False)
        page=self.client.get('/dashboard/client/',headers=f.H)
        self.assertEqual(page.status_code,200)
        self.assertNotIn(b'data-search="alojamentos',page.data)
        self.assertEqual(self.client.get('/dashboard/client/hosting',headers=f.H).status_code,403)

    def test_admin_only_tools_not_exposed_to_client(self):
        page=self.client.get('/dashboard/client/',headers=f.H)
        self.assertNotIn(b'data-search="clientes e permis',page.data)
        self.assertNotIn(b'data-search="atividade registada',page.data)
    def test_delegated_catalog_follows_context_and_revocation(self):
        user_id=f.user_for_client(f.CA)
        self.admin.post('/dashboard/clients/'+f.CA+'/memberships/'+user_id+'/permissions',headers=f.H,
                        data={'csrf':'admin-csrf','php_view':'1'})
        self.admin.post('/dashboard/clients/'+f.CB+'/delegations',headers=f.H,
                        data={'csrf':'admin-csrf','delegate_client_id':f.CA,'php_view':'1'})
        self.client.post('/dashboard/select-account',headers=f.H,
                         data={'csrf':'client-csrf','context_client_id':f.CB,'access_client_id':f.CA})
        page=self.client.get('/dashboard/client/',headers=f.H)
        self.assertEqual(page.status_code,200)
        self.assertIn(b'data-search="php manager',page.data)
        self.admin.post('/dashboard/clients/'+f.CB+'/delegations/'+f.CA,headers=f.H,data={'csrf':'admin-csrf'})
        self.assertEqual(self.client.get('/dashboard/client/',headers=f.H).status_code,302)


    def test_catalog_covers_navigation_and_registered_routes_without_duplicates(self):
        from tool_catalog import TOOLS
        admin_paths=[row[3] for row in TOOLS if row[3]]
        client_paths=[row[4] for row in TOOLS if row[4]]
        self.assertEqual(len(admin_paths),len(set(admin_paths)))
        self.assertEqual(len(client_paths),len(set(client_paths)))
        self.assertEqual(set(client_paths),{path for _,path in f.clients.CLIENT_MODULE_LINKS}|{'/dashboard/tickets'})
        adapter=f.app.url_map.bind('localhost')
        for path in admin_paths+client_paths:
            endpoint,args=adapter.match(path,method='GET')
            self.assertTrue(endpoint,path)
        expected_admin={'/dashboard/clients','/dashboard/hosting','/dashboard/php','/dashboard/resources',
                        '/dashboard/domain-config','/dashboard/servers','/dashboard/databases','/dashboard/email',
                        '/dashboard/domains','/dashboard/activity','/dashboard/tickets',
                        '/dashboard/settings/infrastructure/mail'}
        self.assertEqual(set(admin_paths),expected_admin)

    def test_ticket_creation_shortcut_requires_manage_permission(self):
        user=f.user_for_client(f.CA)
        with f.app.app_context(),f.clients.connect() as db:
            db.execute("INSERT OR REPLACE INTO user_client_ticket_permissions (user_id,client_id,can_view,can_manage,updated_at,updated_by) VALUES (?,?,1,0,?,'fixture')",(user,f.CA,f.NOW))
        page=self.client.get('/dashboard/client/',headers=f.H)
        self.assertIn(b'data-search="tickets',page.data)
        self.assertNotIn(b'href="/dashboard/tickets/new"',page.data)
        with f.app.app_context(),f.clients.connect() as db:
            db.execute('UPDATE user_client_ticket_permissions SET can_manage=1 WHERE user_id=? AND client_id=?',(user,f.CA))
        page=self.client.get('/dashboard/client/',headers=f.H)
        self.assertIn(b'href="/dashboard/tickets/new"',page.data)
    def test_catalog_destinations_respond_in_synthetic_contexts(self):
        from tool_catalog import visible_tools
        with patch('auth.socket.create_connection',side_effect=OSError('fixture')):
            for tool in visible_tools(True):
                with self.subTest(role='admin', path=tool['path']):
                    self.assertEqual(self.admin.get(tool['path'],headers=f.H).status_code,200)
        page=self.client.get('/dashboard/client/',headers=f.H)
        self.assertEqual(page.status_code,200)
        from html.parser import HTMLParser
        class CatalogLinks(HTMLParser):
            def __init__(self):
                super().__init__()
                self.paths=[]
            def handle_starttag(self,tag,attrs):
                data=dict(attrs)
                if tag=='a' and data.get('class')=='mc-card': self.paths.append(data['href'])
        parser=CatalogLinks(); parser.feed(page.get_data(as_text=True))
        self.assertTrue(parser.paths)
        for path in parser.paths:
            with self.subTest(role='client',path=path):
                self.assertEqual(self.client.get(path,headers=f.H).status_code,200)
