import re
import secrets
import subprocess
from datetime import datetime, timezone
from flask import Blueprint, abort, current_app, redirect, render_template, request, session
import clients
import hosting

bp = Blueprint('servers', __name__)
SHARED = '00000000000000000000000000047001'
ID = re.compile(r'[0-9a-f]{32}')
DOMAIN = re.compile(r'(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}\Z')

def initialise():
    with clients.connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS servers (id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('local','external')), integration TEXT NOT NULL CHECK(integration IN ('sharedhost','pending')), services TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS server_domains (domain TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id), source TEXT NOT NULL DEFAULT 'manual');
        CREATE TABLE IF NOT EXISTS server_hostings (hosting_id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id));
        CREATE TABLE IF NOT EXISTS server_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, server_id TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS backup_catalog (id TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES clients(id), hosting_id TEXT NOT NULL, server_id TEXT NOT NULL REFERENCES servers(id), created_at TEXT NOT NULL, kind TEXT NOT NULL, source_ref TEXT NOT NULL, state TEXT NOT NULL);
        ''')
        db.execute("INSERT OR IGNORE INTO servers(id,name,kind,integration,services,created_at) VALUES(?,?,?,?,?,?)",(SHARED,'Sharedhost','local','sharedhost','Web, PHP',now()))

def now(): return datetime.now(timezone.utc).isoformat()
def audit(db, server, action, detail=''):
    db.execute('INSERT INTO server_audit(created_at,actor,action,server_id,detail) VALUES(?,?,?,?,?)',(now(),'superadmin',action,server,detail))

def status(server, available):
    if server['integration'] != 'sharedhost': return 'Não integrado'
    return 'Inventário disponível' if available else 'Inventário indisponível'

def import_sharedhost(include_domains=True):
    data=hosting.inventory()
    names=set()
    for item in data['items']:
        for name in [item['domain'], *item.get('aliases',[])]:
            name=name.lower().strip()
            if DOMAIN.fullmatch(name): names.add(name)
    count=0
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        for item in data['items']:
            inserted=db.execute('INSERT OR IGNORE INTO server_hostings(hosting_id,server_id) VALUES(?,?)',(item['id'],SHARED))
            if inserted.rowcount: audit(db,SHARED,'hosting_inventory',item['domain'])
        for name in sorted(names if include_domains else ()):
            result=db.execute("INSERT OR IGNORE INTO server_domains(domain,server_id,source) VALUES(?,?,'inventory')",(name,SHARED))
            if result.rowcount:
                audit(db,SHARED,'domain_inventory',name); count+=1
    return count

@bp.post('/dashboard/servers/<ident>/sync')
def sync(ident):
    clients.admin_required(); clients.csrf_required()
    if ident != SHARED: abort(404)
    try: import_sharedhost(include_domains=False)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError): abort(503)
    return redirect('/dashboard/servers/'+ident,303)

@bp.get('/dashboard/servers')
def index():
    clients.admin_required()
    available=hosting.fetch_inventory() is not None
    with clients.connect() as db:
        servers=[dict(r) for r in db.execute('SELECT * FROM servers ORDER BY name COLLATE NOCASE')]
        for server in servers:
            server['status']=status(server,available)
            server['domains']=db.execute('SELECT count(*) FROM server_domains WHERE server_id=?',(server['id'],)).fetchone()[0]
    return render_template('servers.html',servers=servers,csrf=session['csrf'])

@bp.post('/dashboard/servers')
def create():
    clients.admin_required(); clients.csrf_required()
    name=request.form.get('name','').strip(); kind=request.form.get('kind',''); services=request.form.get('services','').strip()
    if not name or len(name)>100 or kind not in ('local','external') or len(services)>200: abort(400)
    ident=secrets.token_hex(16)
    with clients.connect() as db:
        db.execute('INSERT INTO servers VALUES(?,?,?,?,?,?)',(ident,name,kind,'pending',services,now()))
        audit(db,ident,'create')
    return redirect('/dashboard/servers/'+ident,303)

@bp.get('/dashboard/servers/<ident>')
def detail(ident):
    clients.admin_required()
    if not ID.fullmatch(ident): abort(404)
    with clients.connect() as db:
        server=db.execute('SELECT * FROM servers WHERE id=?',(ident,)).fetchone()
        if not server: abort(404)
        domains=db.execute('SELECT domain,source FROM server_domains WHERE server_id=? ORDER BY domain',(ident,)).fetchall()
        history=db.execute('SELECT * FROM server_audit WHERE server_id=? ORDER BY id DESC LIMIT 30',(ident,)).fetchall()
    data=hosting.fetch_inventory() if ident==SHARED else None
    items=data['items'] if data else []
    return render_template('server_detail.html',server=server,status=status(server,data is not None),domains=domains,items=items,history=history,csrf=session['csrf'])

@bp.post('/dashboard/servers/<ident>/edit')
def edit(ident):
    clients.admin_required(); clients.csrf_required()
    if not ID.fullmatch(ident): abort(404)
    name=request.form.get('name','').strip(); services=request.form.get('services','').strip()
    if not name or len(name)>100 or len(services)>200: abort(400)
    with clients.connect() as db:
        old=db.execute('SELECT name,services FROM servers WHERE id=?',(ident,)).fetchone()
        if not old: abort(404)
        if (name,services)!=(old['name'],old['services']):
            db.execute('UPDATE servers SET name=?,services=? WHERE id=?',(name,services,ident)); audit(db,ident,'edit')
    return redirect('/dashboard/servers/'+ident,303)

@bp.post('/dashboard/servers/<ident>/domain')
def domain(ident):
    clients.admin_required(); clients.csrf_required()
    if not ID.fullmatch(ident): abort(404)
    domain=request.form.get('domain','').strip().lower(); action=request.form.get('action','assign')
    if not DOMAIN.fullmatch(domain) or action not in ('assign','remove'): abort(400)
    # Only new associations need a domain known to monitoring or the BO.
    # Removing an existing association must remain possible when monitoring is down.
    with clients.connect() as db:
        if not db.execute('SELECT 1 FROM servers WHERE id=?',(ident,)).fetchone(): abort(404)
        known=db.execute('SELECT 1 FROM assignments WHERE domain=?',(domain,)).fetchone()
    if action=='assign' and not known:
        try:
            import json
            monitored=json.loads(current_app.config['MONITOR_COMMAND']('status'))
            known=any(x.get('domain','').lower()==domain for x in monitored.get('checks',[]))
        except Exception:
            abort(503)
    if action=='assign' and not known: abort(404)
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        old=db.execute('SELECT server_id,source FROM server_domains WHERE domain=?',(domain,)).fetchone()
        if action=='remove':
            if old and old['server_id']==ident:
                db.execute('DELETE FROM server_domains WHERE domain=?',(domain,)); audit(db,ident,'domain_remove',domain)
        elif not old or old['server_id']!=ident or old['source']!='manual':
            if old and old['server_id']!=ident: audit(db,old['server_id'],'domain_remove',domain)
            db.execute("INSERT INTO server_domains(domain,server_id,source) VALUES(?,?,'manual') ON CONFLICT(domain) DO UPDATE SET server_id=excluded.server_id,source='manual'",(domain,ident)); audit(db,ident,'domain_assign',domain)
    return redirect('/dashboard/servers/'+ident,303)

@bp.get('/dashboard/client/servers')
def client_servers():
    client=clients.current_client()
    available=hosting.fetch_inventory() is not None
    client=clients.current_client()
    with clients.connect() as db:
        rows=db.execute('''SELECT DISTINCT s.id,s.name,s.integration,s.services FROM servers s JOIN server_domains sd ON sd.server_id=s.id JOIN assignments a ON a.domain=sd.domain WHERE a.client_id=? UNION SELECT DISTINCT s.id,s.name,s.integration,s.services FROM servers s JOIN server_hostings sh ON sh.server_id=s.id JOIN hosting_assignments h ON h.hosting_id=sh.hosting_id WHERE h.client_id=? ORDER BY name''',(client['id'],client['id'])).fetchall()
    safe=[{'name':r['name'],'services':r['services'],'status':status(r,available)} for r in rows]
    return render_template('client_servers.html',servers=safe,csrf=session['csrf'])

@bp.get('/dashboard/client/hosting/<ident>/backups')
def client_backups(ident):
    client=clients.current_client()
    if not ID.fullmatch(ident): abort(404)
    with clients.connect() as db:
        owned=db.execute('SELECT 1 FROM hosting_assignments WHERE hosting_id=? AND client_id=?',(ident,client['id'])).fetchone()
    if not owned: abort(404)
    item,_=hosting.get_item(ident)
    clients.current_client()
    with clients.connect() as db:
        if not db.execute('SELECT 1 FROM hosting_assignments WHERE hosting_id=? AND client_id=?',(ident,client['id'])).fetchone(): abort(404)
    return render_template('client_backups.html',domain=item['domain'],hosting_id=ident,csrf=session['csrf'])
