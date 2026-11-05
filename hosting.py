import json
import re
import secrets
import sqlite3
import subprocess
from datetime import datetime, timezone

from flask import Blueprint, abort, current_app, redirect, render_template, request, session
import clients

bp = Blueprint('hosting', __name__)
ID_RE = re.compile(r'[0-9a-f]{32}')

def initialise():
    with clients.connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS hosting_assignments (
          hosting_id TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES clients(id),
          assigned_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS hosting_audit (
          id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
          actor TEXT NOT NULL, action TEXT NOT NULL, hosting_id TEXT NOT NULL,
          client_id TEXT, previous_client_id TEXT
        );
        ''')

def inventory():
    command = ['/usr/bin/ssh','-n','-i','/var/lib/47flare-bo/.ssh/hosting-inventory',
               '-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','StrictHostKeyChecking=yes',
               '-o','UserKnownHostsFile=/var/lib/47flare-bo/.ssh/sharedhost_known_hosts',
               '-o','ConnectTimeout=5','inventoryread@192.168.1.101','status']
    output = subprocess.run(command,capture_output=True,text=True,timeout=10,check=True).stdout
    data = json.loads(output)
    age = (datetime.now(timezone.utc)-datetime.fromisoformat(data['collected_at'])).total_seconds()
    if age < -60 or age > 2700 or not isinstance(data.get('items'),list):
        raise ValueError('Inventory stale or invalid')
    seen=set()
    for item in data['items']:
        ident=item.get('id','')
        if not ID_RE.fullmatch(ident) or ident in seen or not isinstance(item.get('domain'),str):
            raise ValueError('Invalid inventory entry')
        seen.add(ident)
    return data

def fetch_inventory():
    try:
        return current_app.config['HOSTING_INVENTORY']()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        current_app.logger.warning('Hosting inventory unavailable')
        return None

def get_item(ident):
    if not ID_RE.fullmatch(ident): abort(404)
    data=fetch_inventory()
    if data is None: abort(503)
    item=next((x for x in data['items'] if x['id']==ident),None)
    if not item: abort(404)
    return item,data['collected_at']

def size_display(value):
    if not isinstance(value,int) or value < 0: return '—'
    for unit,scale in [('GiB',1024**3),('MiB',1024**2),('KiB',1024)]:
        if value>=scale: return f'{value/scale:.1f} {unit}'
    return f'{value} B'

@bp.get('/dashboard/hosting')
def admin_list():
    clients.admin_required()
    query=request.args.get('q','').strip().lower()
    site_type=request.args.get('type','all')
    assignment=request.args.get('assignment','all')
    if len(query)>100 or site_type not in ('all','configured','demo') or assignment not in ('all','assigned','unassigned'):
        abort(400)
    data=fetch_inventory()
    with clients.connect() as db:
        assigned={row['hosting_id']:dict(row) for row in db.execute('SELECT a.hosting_id,c.id AS client_id,c.name,c.active FROM hosting_assignments a JOIN clients c ON c.id=a.client_id')}
    total=0
    if data is not None:
        total=len(data['items'])
        items=[item for item in data['items'] if (not query or query in item['domain'].lower()) and (site_type=='all' or item.get('site_type')==site_type) and (assignment=='all' or (item['id'] in assigned)==(assignment=='assigned'))]
        data={**data,'items':items}
    return render_template('hosting_list.html',data=data,assigned=assigned,total=total,query=query,site_type=site_type,assignment=assignment,csrf=session['csrf']), (503 if data is None else 200)

@bp.get('/dashboard/hosting/<ident>')
def admin_detail(ident):
    clients.admin_required()
    item,collected=get_item(ident)
    with clients.connect() as db:
        assigned=db.execute('SELECT a.client_id,c.name,c.active FROM hosting_assignments a JOIN clients c ON c.id=a.client_id WHERE a.hosting_id=?',(ident,)).fetchone()
        candidates=db.execute('SELECT id,name FROM clients WHERE active=1 ORDER BY name COLLATE NOCASE').fetchall()
        server=db.execute('SELECT s.id,s.name FROM server_hostings sh JOIN servers s ON s.id=sh.server_id WHERE sh.hosting_id=?',(ident,)).fetchone()
        audit=db.execute('''SELECT a.created_at,a.actor,a.action,old.name AS previous_name,new.name AS new_name
            FROM hosting_audit a LEFT JOIN clients old ON old.id=a.previous_client_id
            LEFT JOIN clients new ON new.id=a.client_id
            WHERE a.hosting_id=? ORDER BY a.id DESC LIMIT 20''',(ident,)).fetchall()
    return render_template('hosting_detail.html',item=item,collected=collected,assigned=assigned,candidates=candidates,server=server,audit=audit,size=size_display(item.get('size_bytes')),csrf=session['csrf'])

@bp.post('/dashboard/hosting/<ident>/assign')
def assign(ident):
    clients.admin_required()
    clients.csrf_required()
    item,_=get_item(ident)
    client_id=request.form.get('client_id','')
    if client_id and not ID_RE.fullmatch(client_id): abort(400)
    now=datetime.now(timezone.utc).isoformat()
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        previous=db.execute('SELECT client_id FROM hosting_assignments WHERE hosting_id=?',(item['id'],)).fetchone()
        old=previous['client_id'] if previous else None
        if client_id and client_id != old and not db.execute('SELECT 1 FROM clients WHERE id=? AND active=1',(client_id,)).fetchone(): abort(404)
        if old != (client_id or None):
            # Invalidate visibility even if the same owner is assigned again later.
            db.execute('DELETE FROM panel_settings_owners WHERE hosting_id=?',(ident,))
            db.execute('UPDATE database_hostings SET visible=0 WHERE hosting_id=?',(ident,))
            if client_id:
                db.execute('INSERT INTO hosting_assignments(hosting_id,client_id,assigned_at) VALUES(?,?,?) ON CONFLICT(hosting_id) DO UPDATE SET client_id=excluded.client_id,assigned_at=excluded.assigned_at',(ident,client_id,now))
            else:
                db.execute('DELETE FROM hosting_assignments WHERE hosting_id=?',(ident,))
            db.execute('INSERT INTO hosting_audit(created_at,actor,action,hosting_id,client_id,previous_client_id) VALUES(?,?,?,?,?,?)',
                       (now,'superadmin','assign' if client_id else 'unassign',ident,client_id or None,old))
    return redirect('/dashboard/hosting/'+ident,code=303)

@bp.get('/dashboard/client/hosting')
def client_list():
    client=clients.current_client()
    with clients.connect() as db:
        ids={row['hosting_id'] for row in db.execute('SELECT hosting_id FROM hosting_assignments WHERE client_id=?',(client['id'],))}
    data=fetch_inventory()
    items=[] if data is None else [item for item in data['items'] if item['id'] in ids]
    # Recheck assignments and active session after the remote read.
    client=clients.current_client()
    with clients.connect() as db:
        current={row['hosting_id'] for row in db.execute('SELECT hosting_id FROM hosting_assignments WHERE client_id=?',(client['id'],))}
    items=[{key:item.get(key) for key in ('id','domain','site_type','php_version','size_bytes','nginx_active','php_active','php_configured')} for item in items if item['id'] in current]
    for item in items:
        item['size_display']=size_display(item.get('size_bytes'))
    return render_template('client_hosting_list.html',items=items,error=data is None,csrf=session['csrf']), (503 if data is None else 200)

@bp.get('/dashboard/client/hosting/<ident>')
def client_detail(ident):
    client=clients.current_client()
    if not ID_RE.fullmatch(ident): abort(404)
    with clients.connect() as db:
        owned=db.execute('SELECT 1 FROM hosting_assignments WHERE hosting_id=? AND client_id=?',(ident,client['id'])).fetchone()
    if not owned: abort(404)
    item,collected=get_item(ident)
    client=clients.current_client()
    with clients.connect() as db:
        owned=db.execute('SELECT 1 FROM hosting_assignments WHERE hosting_id=? AND client_id=?',(ident,client['id'])).fetchone()
        server=db.execute('SELECT s.name FROM server_hostings sh JOIN servers s ON s.id=sh.server_id WHERE sh.hosting_id=?',(ident,)).fetchone()
    if not owned: abort(404)
    # Give the template an allowlisted view: never pass paths, owners, DB names or aliases.
    view={key:item.get(key) for key in ('id','domain','site_type','php_version','size_bytes','nginx_active','php_active','php_configured')}
    return render_template('client_hosting_detail.html',item=view,collected=collected,server_name=server['name'] if server else None,size=size_display(view.get('size_bytes')),csrf=session['csrf'])
