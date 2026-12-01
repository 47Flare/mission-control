"""Isolated regression tests; synthetic data and credentials only."""
import json,os,tempfile,unittest,socket,subprocess
from contextlib import contextmanager
if os.environ.get('FLAREBO_LAB') != '1':
    raise RuntimeError('Tests require FLAREBO_LAB=1')
os.environ['FLAREBO_ADMIN_EMAIL'] = 'admin@example.test'
def _block_external(*args, **kwargs):
    raise OSError('External connections and subprocesses are disabled in the lab')
socket.create_connection = _block_external
socket.socket.connect = _block_external
socket.socket.connect_ex = _block_external
class _BlockedPopen(subprocess.Popen):
    def __init__(self, *args, **kwargs):
        _block_external()
subprocess.Popen = _BlockedPopen
from pathlib import Path
from unittest.mock import patch
from datetime import datetime,timezone

tmp=tempfile.TemporaryDirectory(prefix='panel-mission4-')
os.environ['FLAREBO_CLIENTS_DB']=tmp.name+'/clients.sqlite'
real_text=Path.read_text;real_bytes=Path.read_bytes
def fake_text(path,*a,**kw):
    if path.name=='google-oauth.json':return json.dumps({'web':{'client_id':'fixture','client_secret':'fixture'}})
    return real_text(path,*a,**kw)
def fake_bytes(path,*a,**kw):
    if path.name=='session.key':return b'fixture-session-key-only-for-tests'
    return real_bytes(path,*a,**kw)
with patch.object(Path,'read_text',fake_text),patch.object(Path,'read_bytes',fake_bytes):
    import auth,clients,hosting,servers
auth.ROOT=Path(tmp.name);(auth.ROOT/'proxy.key').write_text('fixture-proxy')
app=auth.app;app.config['TESTING']=True
NOW=datetime.now(timezone.utc).isoformat()
ONE='1'*32;TWO='2'*32;CA='a'*32;CB='b'*32
SNAP={'collected_at':NOW,'items':[
 {'id':ONE,'domain':'loja.example','aliases':[],'site_type':'configured','root':'/secret/a','owner':'private-owner','database':'private-db','php_version':'8.2','size_bytes':2048,'nginx_active':True,'php_active':True,'php_configured':True},
 {'id':TWO,'domain':'demo.example','aliases':[],'site_type':'demo','root':'/secret/b','owner':'other-owner','database':'other-db','php_version':'8.2','size_bytes':4096,'nginx_active':True,'php_active':True,'php_configured':True}]}
CHECKS={'checked_at':NOW,'checks':[{'domain':'loja.example','scope':'local','status':'ok','checked_at':NOW,'alerts_enabled':False,'notify_scope':'admin','client_configured':False}]}
def fake_monitor(*args):
    if args[0]=='status':
        checked_at=datetime.now(timezone.utc).isoformat()
        return json.dumps({**CHECKS,'checked_at':checked_at,
            'checks':[dict(item,checked_at=checked_at) for item in CHECKS['checks']]})
    if args[0]=='history_page':return json.dumps({'total':0,'items':[]})
    if args[0]=='history':return '[]'
    if args[0]=='incident':return json.dumps({'id':'c'*32,'domain':'loja.example','status':'OFFLINE','client':'fixture','is_test':False,'first_failure_at':NOW,'confirmed_at':NOW,'recovered_at':None,'duration_seconds':None,'error':None})
    raise RuntimeError('fixture command not allowed')
app.config.update(HOSTING_INVENTORY=lambda:SNAP,MONITOR_COMMAND=fake_monitor)
auth.monitor_command=fake_monitor
H={'X-Flarebo-Proxy':'fixture-proxy'}

def prepare():
    with app.app_context(),clients.connect() as db:
        for table in ('ticket_notifications','ticket_messages','ticket_events','tickets','client_ticket_delegations','user_client_ticket_permissions'):
            db.execute('DELETE FROM '+table)
        db.execute('DELETE FROM user_access_audit')
        db.execute('DELETE FROM maily_email_account_service_links')
        db.execute('DROP TABLE IF EXISTS test_email_service_associations')
        db.executescript('''
        DROP TRIGGER IF EXISTS test_email_service_assignment_insert;
        DROP TRIGGER IF EXISTS test_email_service_assignment_update;
        DROP TRIGGER IF EXISTS test_email_service_assignment_delete;
        ''')
        db.execute('''CREATE TABLE test_email_service_associations(
            domain TEXT PRIMARY KEY,client_id TEXT NOT NULL,association_id TEXT NOT NULL)''')
        db.executescript('''
        CREATE TRIGGER test_email_service_assignment_insert AFTER INSERT ON assignments BEGIN
          INSERT INTO test_email_service_associations(domain,client_id,association_id)
          VALUES(NEW.domain,NEW.client_id,lower(hex(randomblob(16))))
          ON CONFLICT(domain) DO UPDATE SET client_id=excluded.client_id,association_id=excluded.association_id;
        END;
        CREATE TRIGGER test_email_service_assignment_update AFTER UPDATE ON assignments BEGIN
          INSERT INTO test_email_service_associations(domain,client_id,association_id)
          VALUES(NEW.domain,NEW.client_id,lower(hex(randomblob(16))))
          ON CONFLICT(domain) DO UPDATE SET client_id=excluded.client_id,association_id=excluded.association_id;
        END;
        CREATE TRIGGER test_email_service_assignment_delete AFTER DELETE ON assignments BEGIN
          DELETE FROM test_email_service_associations WHERE domain=OLD.domain;
        END;
        ''')
        db.execute('DELETE FROM client_delegations')
        db.execute('DELETE FROM user_client_module_permissions')
        db.execute('DELETE FROM user_client_memberships')
        db.execute('DELETE FROM user_email_invites')
        db.execute('DELETE FROM user_identities')
        db.execute('DELETE FROM users')
        db.execute('DELETE FROM user_access_migrations')
        db.execute('DELETE FROM client_permission_audit')
        db.execute('DELETE FROM client_module_permissions')
        db.execute('DELETE FROM client_permission_migrations')
        for table in ('email_audit','email_aliases','email_accounts','email_domains','server_audit','server_domains','server_hostings','hosting_audit','hosting_assignments','assignment_services','assignments','clients'):
            db.execute('DELETE FROM '+table)
        for ident,sub,name in ((CA,'subject-a','Cliente Exemplo'),(CB,'subject-b','Outro Exemplo')):
            db.execute('INSERT INTO clients(id,name,email,google_sub,active,session_version,created_at) VALUES(?,?,?,?,1,1,?)',(ident,name,sub+'@example.test',sub,NOW))
        db.execute('INSERT INTO assignments VALUES(?,?,?)',('loja.example',CA,'local'))
        db.execute('INSERT INTO assignment_services VALUES(?,?)',('loja.example','monitoring'))
        db.execute('INSERT INTO hosting_assignments VALUES(?,?,?)',(ONE,CA,NOW))
        db.execute('INSERT INTO hosting_assignments VALUES(?,?,?)',(TWO,CB,NOW))
        db.execute('INSERT INTO server_hostings VALUES(?,?)',(ONE,servers.SHARED))
        db.execute('INSERT INTO server_hostings VALUES(?,?)',(TWO,servers.SHARED))
        db.execute('INSERT INTO server_audit(created_at,actor,action,server_id,detail) VALUES(?,?,?,?,?)',(NOW,'superadmin','domain_assign',servers.SHARED,'loja.example'))
        db.execute('INSERT INTO hosting_audit(created_at,actor,action,hosting_id,client_id) VALUES(?,?,?,?,?)',(NOW,'superadmin','assign',ONE,CA))
    with app.app_context():
        clients.migrate_client_permissions()
        clients.migrate_user_accounts()

def session_client(ident,sub):
    c=app.test_client()
    with c.session_transaction() as s:s.update({'client_id':ident,'client_sub':sub,'client_version':1,'csrf':'client-csrf'})
    return c

@contextmanager
def mail_client_request(client_id=CA,access_client_id=None):
    """Push a synthetic Core-authenticated request for direct Maily engine tests."""
    from flask import session
    access_client_id=access_client_id or client_id
    request_context=app.test_request_context()
    request_context.push()
    try:
        with clients.connect() as db:
            account=db.execute('SELECT google_sub,session_version FROM clients WHERE id=?',(client_id,)).fetchone()
            identity=db.execute("SELECT user_id,id FROM user_identities WHERE provider='google' AND subject=?",(account['google_sub'],)).fetchone() if account else None
        if not account or not identity:
            raise RuntimeError('Synthetic client identity unavailable')
        session.update({'user_id':identity['user_id'],'identity_id':identity['id'],
                        'client_id':client_id,'context_client_id':client_id,
                        'access_client_id':access_client_id,'client_version':account['session_version'],
                        'csrf':'client-csrf'})
        yield
    finally:
        request_context.pop()

def session_admin():
    c=app.test_client()
    with c.session_transaction() as s:s.update({'admin_sub':'fixture-admin','csrf':'admin-csrf'})
    return c

def set_client_permission(client_id,module,can_view=True,can_manage=False,user_id=None):
    with app.app_context(),clients.connect() as db:
        membership=db.execute('SELECT user_id FROM user_client_memberships WHERE client_id=? AND active=1 AND (? IS NULL OR user_id=?) ORDER BY user_id LIMIT 1',(client_id,user_id,user_id)).fetchone()
        if membership:
            db.execute('''INSERT INTO user_client_module_permissions(user_id,client_id,module,can_view,can_manage,updated_at,updated_by)
                VALUES(?,?,?,?,?,?,'fixture') ON CONFLICT(user_id,client_id,module) DO UPDATE SET can_view=excluded.can_view,
                can_manage=excluded.can_manage,updated_at=excluded.updated_at,updated_by=excluded.updated_by''',
                (membership['user_id'],client_id,module,int(can_view or can_manage),int(can_manage),NOW))
        db.execute('''INSERT INTO client_module_permissions(client_id,module,can_view,can_manage,updated_at,updated_by)
            VALUES(?,?,?,?,?,'fixture') ON CONFLICT(client_id,module) DO UPDATE SET can_view=excluded.can_view,
            can_manage=excluded.can_manage,updated_at=excluded.updated_at,updated_by=excluded.updated_by''',
            (client_id,module,int(can_view or can_manage),int(can_manage),NOW))

def user_for_client(client_id):
    with app.app_context(),clients.connect() as db:
        return db.execute('SELECT user_id FROM user_client_memberships WHERE client_id=? ORDER BY user_id LIMIT 1',(client_id,)).fetchone()['user_id']

class Tests(unittest.TestCase):
 def setUp(self):prepare();self.admin=session_admin();self.a=session_client(CA,'subject-a');self.b=session_client(CB,'subject-b')
 def test_domains_route_fixture_timestamp_is_fresh_even_after_long_suite(self):
    from datetime import datetime as RealDateTime, timedelta
    future=RealDateTime.now(timezone.utc)+timedelta(minutes=5)
    class LongSuiteClock:
        @staticmethod
        def now(_tz=None):return future
        fromisoformat=staticmethod(RealDateTime.fromisoformat)
    with patch('auth.datetime',LongSuiteClock),patch('test_panel.datetime',LongSuiteClock):
        response=self.admin.get('/dashboard/domains',headers=H)
    self.assertEqual(response.status_code,200)
 def test_legacy_routes_redirect_without_losing_query(self):
    for old,new in (('/bo/','/dashboard/'),('/bo/client/','/dashboard/client/'),('/bo/client/php?x=1','/dashboard/client/php?x=1')):
     r=self.a.get(old,headers=H);self.assertEqual(r.status_code,308);self.assertEqual(r.headers['Location'],new)
    r=self.admin.post('/bo/logout',headers=H,data={'csrf':'admin-csrf'});self.assertEqual(r.status_code,307);self.assertEqual(r.headers['Location'],'/dashboard/logout')
 def test_logout_ends_session_without_immediate_google_login(self):
    for client in (self.admin,self.a):
     csrf_value='admin-csrf' if client is self.admin else 'client-csrf'
     response=client.post('/dashboard/logout',headers=H,data={'csrf':csrf_value})
     self.assertEqual(response.status_code,303);self.assertEqual(response.headers['Location'],'/')
     with client.session_transaction() as sess:
      self.assertNotIn('admin_sub',sess);self.assertNotIn('client_id',sess)
     self.assertEqual(client.get('/dashboard/',headers=H).status_code,302)
 def test_shared_dashboard_entry_routes_clients_after_backend_revalidation(self):
    response=self.a.get('/dashboard/',headers=H)
    self.assertEqual(response.status_code,303)
    self.assertEqual(response.headers['Location'],'/dashboard/client/')
    with app.app_context(),clients.connect() as db:db.execute('UPDATE clients SET session_version=session_version+1 WHERE id=?',(CA,))
    self.assertEqual(self.a.get('/dashboard/',headers=H).status_code,403)
    with self.a.session_transaction() as sess:self.assertNotIn('client_id',sess)
 def test_navigation_is_consistent(self):
    paths=('/dashboard/','/dashboard/hosting','/dashboard/servers','/dashboard/domains','/dashboard/incidents/'+'c'*32,'/dashboard/activity')
    with patch('auth.socket.create_connection',side_effect=OSError('fixture')):
     for path in paths:
      r=self.admin.get(path,headers=H);self.assertEqual(r.status_code,200,path)
      for link in (b'/dashboard/clients',b'/dashboard/hosting',b'/dashboard/php',b'/dashboard/resources',b'/dashboard/domain-config',b'/dashboard/servers',b'/dashboard/databases',b'/dashboard/email',b'/dashboard/domains',b'/dashboard/activity'):self.assertIn(link,r.data,path)
 def test_client_navigation_matches_individual_associations(self):
    a=self.a.get('/dashboard/client/',headers=H);self.assertEqual(a.status_code,200)
    self.assertIn(b'<a class="mark" href="/dashboard/"',a.data)
    menu_a=a.data.split(b'<div class="popup menu">',1)[1].split(b'\n    </div>\n  </details>',1)[0]
    for path in (b'/dashboard/client/hosting',b'/dashboard/client/php',b'/dashboard/client/resources',b'/dashboard/client/domains',b'/dashboard/client/servers',b'/dashboard/client/history'):
     self.assertIn(path,menu_a)
    for path in (b'/dashboard/client/email',b'/dashboard/client/databases'):
     self.assertNotIn(path,menu_a)
    self.assertNotIn(b'/dashboard/client/databases',a.data)
    b=self.b.get('/dashboard/client/',headers=H);self.assertEqual(b.status_code,200)
    menu_b=b.data.split(b'<div class="popup menu">',1)[1].split(b'\n    </div>\n  </details>',1)[0]
    self.assertIn(b'/dashboard/client/hosting',menu_b)
    self.assertNotIn(b'/dashboard/client/history',menu_b)
    self.assertEqual(self.b.get('/dashboard/client/history?domain=loja.example',headers=H).status_code,403)
 def test_hosting_filters(self):
    r=self.admin.get('/dashboard/hosting?type=demo',headers=H);self.assertEqual(r.status_code,200);self.assertIn(b'demo.example',r.data);self.assertNotIn(b'loja.example',r.data)
    r=self.admin.get('/dashboard/hosting?q=loja&assignment=assigned',headers=H);self.assertIn(b'loja.example',r.data);self.assertNotIn(b'demo.example',r.data)
    self.assertEqual(self.admin.get('/dashboard/hosting?type=bad',headers=H).status_code,400)
    self.assertEqual(self.admin.get('/dashboard/hosting?assignment=bad',headers=H).status_code,400)
    r=self.admin.get('/dashboard/hosting',headers=H,query_string={'q':'<script>alert(1)</script>'})
    self.assertNotIn(b'<script>alert(1)</script>',r.data);self.assertIn(b'&lt;script&gt;',r.data)
 def test_hosting_server_follows_recorded_association(self):
    other='e'*32
    with app.app_context(),clients.connect() as db:
     db.execute("INSERT INTO servers VALUES(?,?,'external','pending','',?)",(other,'Servidor Exemplo',NOW))
     db.execute('UPDATE server_hostings SET server_id=? WHERE hosting_id=?',(other,ONE))
    r=self.admin.get('/dashboard/hosting/'+ONE,headers=H);self.assertEqual(r.status_code,200);self.assertIn(b'Servidor Exemplo',r.data)
    r=self.a.get('/dashboard/client/hosting/'+ONE,headers=H);self.assertEqual(r.status_code,200);self.assertIn(b'Servidor Exemplo',r.data)
    self.assertEqual(self.b.get('/dashboard/client/hosting/'+ONE,headers=H).status_code,404)
 def test_activity_admin_only_filter_and_pagination(self):
    self.assertEqual(self.a.get('/dashboard/activity',headers=H).status_code,403)
    self.assertEqual(app.test_client().get('/dashboard/activity',headers=H).status_code,403)
    r=self.admin.get('/dashboard/activity?kind=server',headers=H);self.assertEqual(r.status_code,200);self.assertIn(b'loja.example',r.data);self.assertNotIn(b'Cliente Exemplo',r.data)
    self.assertEqual(self.admin.get('/dashboard/activity?kind=invalid',headers=H).status_code,400)
    self.assertEqual(self.admin.get('/dashboard/activity?page=0',headers=H).status_code,400)
    with app.app_context(),clients.connect() as db:
     db.executemany('INSERT INTO server_audit(created_at,actor,action,server_id,detail) VALUES(?,?,?,?,?)',[(NOW,'superadmin','edit',servers.SHARED,'')]*30)
    self.assertIn(b'Seguinte',self.admin.get('/dashboard/activity',headers=H).data)
    self.assertEqual(self.admin.get('/dashboard/activity?page=2',headers=H).status_code,200)
 def test_customer_isolation_and_safe_data(self):
    r=self.a.get('/dashboard/client/',headers=H);self.assertEqual(r.status_code,200);self.assertIn(b'loja.example',r.data);self.assertNotIn(b'demo.example',r.data)
    r=self.a.get('/dashboard/client/hosting/'+ONE,headers=H);self.assertEqual(r.status_code,200);self.assertIn(b'Sharedhost',r.data)
    for private in (b'/secret/a',b'private-owner',b'private-db',b'other-db'):self.assertNotIn(private,r.data)
    for path in ('/dashboard/client/hosting/'+TWO,'/dashboard/client/hosting/'+TWO+'/backups','/dashboard/hosting/'+TWO,'/dashboard/activity'):
     self.assertIn(self.a.get(path,headers=H).status_code,(403,404),path)
    self.assertEqual(self.b.get('/dashboard/client/hosting/'+ONE,headers=H).status_code,404)
    self.assertEqual(self.a.get('/dashboard/client/history?domain=demo.example',headers=H).status_code,404)
 def test_logout_csrf_and_assignment_revocation(self):
    self.assertEqual(self.a.post('/dashboard/logout',headers=H,data={'csrf':'wrong'}).status_code,403)
    with app.app_context(),clients.connect() as db:db.execute('DELETE FROM hosting_assignments WHERE hosting_id=?',(ONE,))
    self.assertIn(self.a.get('/dashboard/client/hosting/'+ONE,headers=H).status_code,(403,404))
    r=self.a.get('/dashboard/client/',headers=H);self.assertEqual(r.status_code,200)
    self.assertNotIn(b'href="/dashboard/client/hosting"',r.data)
 def test_inventory_down_is_not_claimed_as_server_down(self):
    with patch.dict(app.config,{'HOSTING_INVENTORY':lambda:(_ for _ in ()).throw(ValueError('fixture'))}):
     r=self.a.get('/dashboard/client/servers',headers=H);self.assertEqual(r.status_code,200);self.assertIn('Inventário indisponível'.encode(),r.data)
     self.assertEqual(self.a.get('/dashboard/client/hosting',headers=H).status_code,503)
 def test_incident_rechecks_client_after_monitor_response(self):
    def revoke_during_read(*args):
     data=fake_monitor(*args)
     with app.app_context(),clients.connect() as db:db.execute('UPDATE clients SET active=0 WHERE id=?',(CA,))
     return data
    with patch.dict(app.config,{'MONITOR_COMMAND':revoke_during_read}):
     self.assertEqual(self.a.get('/dashboard/client/incidents/'+'c'*32,headers=H).status_code,403)
 def test_server_domain_removal_when_monitor_is_down(self):
    with app.app_context(),clients.connect() as db:db.execute("INSERT INTO server_domains(domain,server_id,source) VALUES(?,?,'manual')",('outdated.example',servers.SHARED))
    with patch.dict(app.config,{'MONITOR_COMMAND':lambda *args:(_ for _ in ()).throw(OSError('fixture'))}):
     url='/dashboard/servers/'+servers.SHARED+'/domain'
     self.assertEqual(self.admin.post(url,headers=H,data={'domain':'outdated.example','action':'remove','csrf':'wrong'}).status_code,403)
     self.assertEqual(self.admin.post(url,headers=H,data={'domain':'outdated.example','action':'remove','csrf':'admin-csrf'}).status_code,303)
     self.assertEqual(self.admin.post(url,headers=H,data={'domain':'unknown.example','action':'assign','csrf':'admin-csrf'}).status_code,503)
    with app.app_context(),clients.connect() as db:self.assertIsNone(db.execute('SELECT 1 FROM server_domains WHERE domain=?',('outdated.example',)).fetchone())

if __name__=='__main__':
 try: result=unittest.main(verbosity=2,exit=False).result
 finally: tmp.cleanup()
 if not result.wasSuccessful():raise SystemExit(1)
