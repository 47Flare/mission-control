import json
import re
import secrets
import sqlite3
import subprocess
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, abort, current_app, redirect, render_template, request, session

bp = Blueprint('clients', __name__)
SERVICES = {'monitoring': 'Monitorização', 'hosting': 'Alojamento', 'email': 'Email', 'maintenance': 'Manutenção'}
CLIENT_MODULES = {
    'monitoring': 'Monitorização', 'hosting': 'Alojamento', 'php': 'PHP Manager',
    'resources': 'Recursos', 'domains': 'Domínios', 'servers': 'Servidores',
    'databases': 'Bases de dados', 'email': 'Email',
}
CLIENT_MODULE_LINKS = (
    ('monitoring', '/dashboard/client/history'),
    ('hosting', '/dashboard/client/hosting'),
    ('php', '/dashboard/client/php'),
    ('resources', '/dashboard/client/resources'),
    ('domains', '/dashboard/client/domains'),
    ('servers', '/dashboard/client/servers'),
    ('databases', '/dashboard/client/databases'),
    ('email', '/dashboard/client/email'),
)
DOMAIN_RE = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})')
EMAIL_RE = re.compile(r'[^\s@]+@[^\s@]+\.[^\s@]+')

@contextmanager
def connect():
    db = sqlite3.connect(current_app.config['CLIENTS_DB'], timeout=10)
    try:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA busy_timeout=10000')
        with db:
            yield db
    finally:
        db.close()

def initialise():
    with connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS clients (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
          active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)), google_sub TEXT UNIQUE,
          session_version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS assignments (
          domain TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES clients(id),
          scope TEXT NOT NULL CHECK(scope IN ('local','external'))
        );
        CREATE TABLE IF NOT EXISTS assignment_services (
          domain TEXT NOT NULL REFERENCES assignments(domain) ON DELETE CASCADE,
          service TEXT NOT NULL CHECK(service IN ('monitoring','hosting','email','maintenance')),
          PRIMARY KEY(domain,service)
        );
        CREATE TABLE IF NOT EXISTS client_module_permissions (
          client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
          module TEXT NOT NULL CHECK(module IN ('monitoring','hosting','php','resources','domains','servers','databases','email')),
          can_view INTEGER NOT NULL DEFAULT 0 CHECK(can_view IN (0,1)),
          can_manage INTEGER NOT NULL DEFAULT 0 CHECK(can_manage IN (0,1)),
          updated_at TEXT NOT NULL,
          updated_by TEXT NOT NULL,
          PRIMARY KEY(client_id,module),
          CHECK(can_manage=0 OR can_view=1)
        );
        CREATE TABLE IF NOT EXISTS client_permission_migrations (
          version TEXT PRIMARY KEY, applied_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS client_permission_audit (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          created_at TEXT NOT NULL, actor TEXT NOT NULL, client_id TEXT NOT NULL,
          module TEXT NOT NULL, old_view INTEGER NOT NULL, old_manage INTEGER NOT NULL,
          new_view INTEGER NOT NULL, new_manage INTEGER NOT NULL
        );
        ''')

def migrate_client_permissions():
    """Grant existing client accounts only the view access they already had via associations."""
    version = 'individual-client-permissions-v1'
    now = datetime.now(timezone.utc).isoformat()
    with connect() as db:
        if db.execute('SELECT 1 FROM client_permission_migrations WHERE version=?', (version,)).fetchone():
            return
        db.execute('BEGIN IMMEDIATE')
        clients_rows = db.execute('SELECT id FROM clients').fetchall()
        for client in clients_rows:
            ident = client['id']
            has_hosting = bool(db.execute('SELECT 1 FROM hosting_assignments WHERE client_id=? LIMIT 1', (ident,)).fetchone())
            has_monitoring = bool(db.execute("SELECT 1 FROM assignments a JOIN assignment_services s ON s.domain=a.domain WHERE a.client_id=? AND s.service='monitoring' LIMIT 1", (ident,)).fetchone())
            has_server = bool(db.execute('SELECT 1 FROM assignments WHERE client_id=? UNION SELECT 1 FROM hosting_assignments WHERE client_id=? LIMIT 1', (ident, ident)).fetchone())
            has_databases = bool(db.execute('''SELECT 1 FROM database_hostings h
                WHERE h.visible=1 AND EXISTS (SELECT 1 FROM hosting_assignments own WHERE own.hosting_id=h.hosting_id AND own.client_id=?)
                AND NOT EXISTS (SELECT 1 FROM database_hostings other LEFT JOIN hosting_assignments owner ON owner.hosting_id=other.hosting_id
                    WHERE other.database_id=h.database_id AND (owner.client_id IS NULL OR owner.client_id<>?)) LIMIT 1''', (ident, ident)).fetchone())
            has_email = bool(db.execute('''SELECT 1 FROM email_domains d JOIN assignments a
                ON a.domain=d.domain AND a.client_id=d.client_id WHERE d.client_id=? LIMIT 1''', (ident,)).fetchone())
            visible = {
                'monitoring': has_monitoring, 'hosting': has_hosting, 'php': has_hosting,
                'resources': has_hosting, 'domains': has_hosting, 'servers': has_server,
                'databases': has_databases, 'email': has_email,
            }
            for module, enabled in visible.items():
                if not enabled:
                    continue
                inserted = db.execute('''INSERT OR IGNORE INTO client_module_permissions
                    (client_id,module,can_view,can_manage,updated_at,updated_by) VALUES(?,?,1,0,?,'migration')''',
                    (ident,module,now)).rowcount
                if inserted:
                    db.execute('''INSERT INTO client_permission_audit
                        (created_at,actor,client_id,module,old_view,old_manage,new_view,new_manage)
                        VALUES(?, 'migration', ?, ?, 0, 0, 1, 0)''', (now,ident,module))
        db.execute('INSERT INTO client_permission_migrations(version,applied_at) VALUES(?,?)', (version, now))

def client_permissions(client_id):
    with connect() as db:
        rows = db.execute('SELECT module,can_view,can_manage FROM client_module_permissions WHERE client_id=?', (client_id,)).fetchall()
    result = {module: {'view': False, 'manage': False} for module in CLIENT_MODULES}
    for row in rows:
        result[row['module']] = {'view': bool(row['can_view'] or row['can_manage']), 'manage': bool(row['can_manage'])}
    return result

def client_has_permission(client_id, module, operation='view'):
    if module not in CLIENT_MODULES or operation not in ('view', 'manage'):
        return False
    with connect() as db:
        row = db.execute('SELECT can_view,can_manage FROM client_module_permissions WHERE client_id=? AND module=?', (client_id,module)).fetchone()
    if not row:
        return False
    return bool(row['can_manage']) if operation == 'manage' else bool(row['can_view'] or row['can_manage'])

def client_module_has_resources(client_id, module):
    with connect() as db:
        if module == 'monitoring':
            return bool(db.execute("SELECT 1 FROM assignments a JOIN assignment_services s ON s.domain=a.domain WHERE a.client_id=? AND s.service='monitoring' LIMIT 1", (client_id,)).fetchone())
        if module in ('hosting','php','resources','domains'):
            return bool(db.execute('SELECT 1 FROM hosting_assignments WHERE client_id=? LIMIT 1', (client_id,)).fetchone())
        if module == 'servers':
            return bool(db.execute('SELECT 1 FROM assignments WHERE client_id=? UNION SELECT 1 FROM hosting_assignments WHERE client_id=? LIMIT 1', (client_id,client_id)).fetchone())
    if module == 'databases':
        import databases
        return bool(databases.client_rows(client_id))
    if module == 'email':
        import email_manager
        domains, _ = email_manager.client_domains(client_id)
        return bool(domains)
    return False

def require_client_module(module, operation='view'):
    if session.get('admin_sub'):
        return None
    client = current_client()
    if not client_has_permission(client['id'], module, operation):
        abort(403)
    if not client_module_has_resources(client['id'], module):
        abort(403)
    return client

def module_for_client_path(path):
    for prefix, module in (
        ('/dashboard/client/history', 'monitoring'), ('/dashboard/client/incidents/', 'monitoring'),
        ('/dashboard/client/hosting', 'hosting'), ('/dashboard/client/php', 'php'),
        ('/dashboard/client/resources', 'resources'), ('/dashboard/client/domains', 'domains'),
        ('/dashboard/client/servers', 'servers'), ('/dashboard/client/databases', 'databases'),
        ('/dashboard/client/email', 'email'),
    ):
        if path == prefix or path.startswith(prefix.rstrip('/') + '/'):
            return module
    return None

def client_module_access_for_session(path, method):
    module = module_for_client_path(path)
    if module and session.get('client_id') and not session.get('admin_sub'):
        return require_client_module(module, 'manage' if method not in ('GET','HEAD','OPTIONS') else 'view')
    return None

def admin_required():
    if not session.get('admin_sub'):
        abort(403)

def csrf_required():
    expected = session.get('csrf')
    supplied = request.form.get('csrf', '')
    if not expected or not secrets.compare_digest(expected, supplied):
        abort(403)

def current_client():
    ident, sub, version = session.get('client_id'), session.get('client_sub'), session.get('client_version')
    if not ident or not sub or not isinstance(version, int):
        abort(403)
    with connect() as db:
        client = db.execute('SELECT * FROM clients WHERE id=? AND active=1 AND google_sub=? AND session_version=?', (ident, sub, version)).fetchone()
    if not client:
        session.clear()
        abort(403)
    return client

def bind_google(user):
    email = str(user.get('email', '')).strip().lower()
    sub = user.get('sub')
    domain = email.rsplit('@', 1)[-1] if '@' in email else ''
    if not sub or user.get('email_verified') is not True or not (domain in ('gmail.com','googlemail.com') or user.get('hd','').lower() == domain):
        return None
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        client = db.execute('SELECT * FROM clients WHERE email=? AND active=1', (email,)).fetchone()
        if not client or (client['google_sub'] and not secrets.compare_digest(client['google_sub'], sub)):
            return None
        try:
            if not client['google_sub']:
                db.execute('UPDATE clients SET google_sub=? WHERE id=?', (sub, client['id']))
        except sqlite3.IntegrityError:
            return None
        return dict(client)

def monitor():
    try:
        data = json.loads(current_app.config['MONITOR_COMMAND']('status'))
        age = (datetime.now(timezone.utc)-datetime.fromisoformat(data['checked_at'])).total_seconds()
        if age < -60 or age > 180:
            return None
        return {entry['domain']: entry for entry in data['checks']}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        current_app.logger.warning('Monitor unavailable for client management')
        return None

def admin_domain_context():
    with connect() as db:
        customers = db.execute('SELECT id,name FROM clients WHERE active=1 ORDER BY name COLLATE NOCASE').fetchall()
        assigned = {row['domain']: dict(row) for row in db.execute(
            'SELECT a.domain,c.id AS client_id,c.name,c.active FROM assignments a JOIN clients c ON c.id=a.client_id')}
    return customers, assigned

@bp.post('/dashboard/domains/assign')
def quick_assign_domain():
    admin_required()
    csrf_required()
    domain=request.form.get('domain','').strip().lower()
    client_id=request.form.get('client_id','')
    if not DOMAIN_RE.fullmatch(domain) or not re.fullmatch(r'[0-9a-f]{32}',client_id):
        abort(400)
    live=monitor()
    if live is None:
        abort(503)
    if domain not in live or live[domain].get('scope') not in ('local','external'):
        abort(400)
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not db.execute('SELECT 1 FROM clients WHERE id=? AND active=1',(client_id,)).fetchone():
            abort(404)
        existing=db.execute('SELECT client_id FROM assignments WHERE domain=?',(domain,)).fetchone()
        if existing and existing['client_id'] != client_id:
            return render_template('clients_error.html',message='Este domínio já está associado a um cliente.',csrf=session['csrf']),409
        if not existing:
            db.execute('INSERT INTO assignments(domain,client_id,scope) VALUES(?,?,?)',(domain,client_id,live[domain]['scope']))
            db.execute("INSERT INTO assignment_services(domain,service) VALUES(?,'monitoring')",(domain,))
    return redirect('/dashboard/domains#domain-'+domain,code=303)

@bp.get('/dashboard/clients')
def admin_clients():
    admin_required()
    with connect() as db:
        rows = db.execute('SELECT c.*, COUNT(a.domain) AS domains FROM clients c LEFT JOIN assignments a ON c.id=a.client_id GROUP BY c.id ORDER BY c.name COLLATE NOCASE').fetchall()
    return render_template('clients.html', clients=rows, csrf=session['csrf'])

@bp.post('/dashboard/clients')
def create_client():
    admin_required(); csrf_required()
    name = request.form.get('name','').strip()
    email = request.form.get('email','').strip().lower()
    if not name or len(name)>150 or len(email)>254 or not EMAIL_RE.fullmatch(email):
        abort(400)
    ident=uuid.uuid4().hex
    try:
        with connect() as db:
            db.execute('INSERT INTO clients(id,name,email,created_at) VALUES(?,?,?,?)', (ident,name,email,datetime.now(timezone.utc).isoformat()))
    except sqlite3.IntegrityError:
        return render_template('clients_error.html', message='Já existe um cliente com este email.', csrf=session['csrf']),409
    return redirect('/dashboard/clients/'+ident,code=303)

@bp.get('/dashboard/clients/<client_id>')
def edit_client_page(client_id):
    admin_required()
    with connect() as db:
        client=db.execute('SELECT * FROM clients WHERE id=?',(client_id,)).fetchone()
        if not client: abort(404)
        rows=db.execute('SELECT domain,scope FROM assignments WHERE client_id=? ORDER BY domain',(client_id,)).fetchall()
        services=db.execute('SELECT s.domain,s.service FROM assignment_services s JOIN assignments a ON a.domain=s.domain WHERE a.client_id=?',(client_id,)).fetchall()
        occupied={r['domain'] for r in db.execute('SELECT domain FROM assignments WHERE client_id<>?',(client_id,))}
    selected={}
    for row in services: selected.setdefault(row['domain'],[]).append(row['service'])
    live=monitor()
    choices=[] if live is None else [v for k,v in live.items() if k not in occupied and all(k!=r['domain'] for r in rows)]
    return render_template('client_edit.html', client=client, assignments=rows, selected=selected, choices=choices, monitor_unavailable=live is None, service_names=SERVICES, permissions=client_permissions(client_id), permission_modules=CLIENT_MODULES, csrf=session['csrf'])

@bp.post('/dashboard/clients/<client_id>/permissions')
def update_client_permissions(client_id):
    admin_required(); csrf_required()
    actor = 'superadmin'
    now = datetime.now(timezone.utc).isoformat()
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not db.execute('SELECT 1 FROM clients WHERE id=?', (client_id,)).fetchone():
            abort(404)
        for module in CLIENT_MODULES:
            can_view = '1' in request.form.getlist(module + '_view')
            can_manage = '1' in request.form.getlist(module + '_manage')
            can_view = can_view or can_manage
            old = db.execute('SELECT can_view,can_manage FROM client_module_permissions WHERE client_id=? AND module=?', (client_id,module)).fetchone()
            old_view, old_manage = (int(old['can_view']), int(old['can_manage'])) if old else (0,0)
            if (old_view,old_manage) == (int(can_view),int(can_manage)):
                continue
            db.execute('''INSERT INTO client_module_permissions(client_id,module,can_view,can_manage,updated_at,updated_by)
                VALUES(?,?,?,?,?,?) ON CONFLICT(client_id,module) DO UPDATE SET can_view=excluded.can_view,
                can_manage=excluded.can_manage,updated_at=excluded.updated_at,updated_by=excluded.updated_by''',
                (client_id,module,int(can_view),int(can_manage),now,actor))
            db.execute('''INSERT INTO client_permission_audit(created_at,actor,client_id,module,old_view,old_manage,new_view,new_manage)
                VALUES(?,?,?,?,?,?,?,?)''', (now,actor,client_id,module,old_view,old_manage,int(can_view),int(can_manage)))
    return redirect('/dashboard/clients/'+client_id+'#permissions', code=303)

@bp.post('/dashboard/clients/<client_id>')
def update_client(client_id):
    admin_required(); csrf_required()
    name=request.form.get('name','').strip(); email=request.form.get('email','').strip().lower()
    active=request.form.get('active')=='1'
    if not name or len(name)>150 or len(email)>254 or not EMAIL_RE.fullmatch(email): abort(400)
    try:
        with connect() as db:
            old=db.execute('SELECT * FROM clients WHERE id=?',(client_id,)).fetchone()
            if not old: abort(404)
            changed=old['email'].lower()!=email
            invalidate=changed or bool(old['active'])!=active
            db.execute('UPDATE clients SET name=?,email=?,active=?,google_sub=CASE WHEN ? THEN NULL ELSE google_sub END,session_version=session_version+? WHERE id=?', (name,email,int(active),int(changed),int(invalidate),client_id))
    except sqlite3.IntegrityError:
        return render_template('clients_error.html', message='Já existe um cliente com este email.',csrf=session['csrf']),409
    return redirect('/dashboard/clients/'+client_id,code=303)

@bp.post('/dashboard/clients/<client_id>/assign')
def assign_domain(client_id):
    admin_required(); csrf_required()
    domain=request.form.get('domain','').strip().lower()
    chosen=set(request.form.getlist('service'))
    if not DOMAIN_RE.fullmatch(domain) or not chosen.issubset(SERVICES): abort(400)
    manual=request.form.get('source') == 'manual'
    if manual:
        scope=request.form.get('scope','')
        if scope not in ('local','external'): abort(400)
    else:
        live=monitor()
        if live is None: abort(503)
        if domain not in live or live[domain].get('scope') not in ('local','external'): abort(400)
        scope=live[domain]['scope']
    try:
        with connect() as db:
            if not db.execute('SELECT 1 FROM clients WHERE id=?',(client_id,)).fetchone(): abort(404)
            db.execute('INSERT INTO assignments(domain,client_id,scope) VALUES(?,?,?)',(domain,client_id,scope))
            db.executemany('INSERT INTO assignment_services(domain,service) VALUES(?,?)',[(domain,x) for x in chosen])
    except sqlite3.IntegrityError:
        return render_template('clients_error.html', message='Este domínio já está associado a um cliente.',csrf=session['csrf']),409
    return redirect('/dashboard/clients/'+client_id,code=303)

@bp.post('/dashboard/clients/<client_id>/domains/<domain>')
def change_domain(client_id,domain):
    admin_required(); csrf_required()
    chosen=set(request.form.getlist('service')); action=request.form.get('action')
    if not DOMAIN_RE.fullmatch(domain) or not chosen.issubset(SERVICES) or action not in ('save','remove'): abort(400)
    with connect() as db:
        row=db.execute('SELECT 1 FROM assignments WHERE client_id=? AND domain=?',(client_id,domain)).fetchone()
        if not row: abort(404)
        if action=='remove':
            # Previously authorised mailbox metadata must never reappear after transfer.
            db.execute('UPDATE email_accounts SET client_id=NULL WHERE domain=?',(domain,))
            db.execute('UPDATE email_domains SET client_id=NULL WHERE domain=?',(domain,))
            db.execute('DELETE FROM assignments WHERE client_id=? AND domain=?',(client_id,domain))
        else:
            db.execute('DELETE FROM assignment_services WHERE domain=?',(domain,))
            db.executemany('INSERT INTO assignment_services(domain,service) VALUES(?,?)',[(domain,x) for x in chosen])
    return redirect('/dashboard/clients/'+client_id,code=303)

def client_resources(client):
    with connect() as db:
        rows=db.execute('SELECT domain,scope FROM assignments WHERE client_id=? ORDER BY domain',(client['id'],)).fetchall()
        items=db.execute('SELECT s.domain,s.service FROM assignment_services s JOIN assignments a ON s.domain=a.domain WHERE a.client_id=?',(client['id'],)).fetchall()
    services={}
    for item in items: services.setdefault(item['domain'],[]).append(item['service'])
    return rows,services

def client_module_links(client_id):
    """Expose only modules granted to this account and backed by its associations."""
    return [(CLIENT_MODULES[module], path) for module,path in CLIENT_MODULE_LINKS
            if client_has_permission(client_id,module,'view') and client_module_has_resources(client_id,module)]

def client_summary(client_id):
    """Counts only explicit associations; no remote inventory or private server details."""
    with connect() as db:
        hostings=db.execute('SELECT COUNT(*) FROM hosting_assignments WHERE client_id=?',(client_id,)).fetchone()[0]
        servers=db.execute('''SELECT COUNT(*) FROM (
            SELECT sd.server_id FROM server_domains sd JOIN assignments a ON a.domain=sd.domain WHERE a.client_id=?
            UNION SELECT sh.server_id FROM server_hostings sh JOIN hosting_assignments h ON h.hosting_id=sh.hosting_id WHERE h.client_id=?
        )''',(client_id,client_id)).fetchone()[0]
    return {'hostings':hostings,'servers':servers}

def client_history_page(allowed, domain='', status='all', start='', end='', page=1, page_size=10):
    if domain and domain not in allowed:
        abort(404)
    if status not in ('all','OFFLINE','RECUPERADO') or not isinstance(page, int) or page < 1 or page > 50000:
        abort(400)
    for value in (start, end):
        if value:
            try:
                if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', value): raise ValueError()
                datetime.strptime(value, '%Y-%m-%d')
            except ValueError:
                abort(400)
    if start and end and start > end:
        abort(400)
    domains = [domain] if domain else sorted(allowed)
    if any(not DOMAIN_RE.fullmatch(value) for value in domains) or len(domains) > 500:
        abort(400)
    if not domains:
        return {'total':0, 'items':[]}
    result = json.loads(current_app.config['MONITOR_COMMAND'](
        'history_page', str((page-1)*page_size), str(page_size), status, start or '-', end or '-', *domains))
    if not isinstance(result.get('total'),int) or not isinstance(result.get('items'),list):
        raise ValueError('Invalid history response')
    if any(item.get('domain') not in domains or item.get('is_test') for item in result['items']):
        raise ValueError('Unauthorised history response')
    return result

@bp.get('/dashboard/client/')
def client_dashboard():
    if not session.get('client_id'):
        return redirect('/dashboard/client/login')
    client=current_client(); rows,services=client_resources(client)
    service_modules={'monitoring':'monitoring','hosting':'hosting','email':'email'}
    current_links=client_module_links(client['id'])
    permitted_modules={module for module,path in CLIENT_MODULE_LINKS if (CLIENT_MODULES[module],path) in current_links}
    visible_services={row['domain']:[service for service in services.get(row['domain'],[])
        if service_modules.get(service) in permitted_modules] for row in rows}
    rows=[row for row in rows if visible_services.get(row['domain'])]
    live=monitor() if 'monitoring' in permitted_modules and any('monitoring' in visible_services.get(row['domain'],[]) for row in rows) else {}
    allowed={row['domain'] for row in rows if 'monitoring' in visible_services.get(row['domain'],[])}
    history=[]; history_unavailable=False
    try:
        history=client_history_page(allowed, page_size=5)['items']
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        history_unavailable=True
    client=current_client()
    current_rows,current_services=client_resources(client)
    current_modules={module for module,path in CLIENT_MODULE_LINKS if (CLIENT_MODULES[module],path) in client_module_links(client['id'])}
    current_allowed={row['domain'] for row in current_rows if 'monitoring' in current_services.get(row['domain'],[]) and 'monitoring' in current_modules}
    if not allowed.issubset(current_allowed):
        abort(403)
    summary=client_summary(client['id'])
    if 'hosting' not in current_modules: summary['hostings']=0
    if 'servers' not in current_modules: summary['servers']=0
    current_visible_services={row['domain']:[service for service in current_services.get(row['domain'],[])
        if service_modules.get(service) in current_modules] for row in current_rows}
    current_visible_rows=[row for row in current_rows if current_visible_services.get(row['domain'])]
    return render_template('client_portal.html', client=client, rows=current_visible_rows, services=current_visible_services, service_names=SERVICES, live=live, history=history, history_unavailable=history_unavailable, summary=summary, csrf=session['csrf'])

@bp.get('/dashboard/client/history')
def client_history():
    client=current_client()
    rows,services=client_resources(client)
    allowed={row['domain'] for row in rows if 'monitoring' in services.get(row['domain'],[])}
    domain=request.args.get('domain','')
    status=request.args.get('status','all')
    start=request.args.get('start','')
    end=request.args.get('end','')
    try:
        raw_page=request.args.get('page','1')
        if not re.fullmatch(r'[0-9]{1,5}',raw_page): abort(400)
        page=int(raw_page)
        result=client_history_page(allowed,domain,status,start,end,page)
        # Check ownership again after the remote read, before returning any records.
        current_rows,current_services=client_resources(current_client())
        current_allowed={row['domain'] for row in current_rows if 'monitoring' in current_services.get(row['domain'],[])}
        if not allowed.issubset(current_allowed): abort(403)
        error=False
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        result={'total':0,'items':[]}; error=True
    return render_template('client_history.html',client=client,allowed=sorted(allowed),data=result,page=page,domain=domain,status=status,start=start,end=end,error=error,csrf=session['csrf']), (503 if error else 200)

@bp.get('/dashboard/client/incidents/<incident_id>')
def client_incident(incident_id):
    if not re.fullmatch(r'[0-9a-f]{32}',incident_id): abort(404)
    if not session.get('client_id'):
        return redirect('/dashboard/client/login?next=/dashboard/client/incidents/'+incident_id)
    client=current_client()
    try: incident=json.loads(current_app.config['MONITOR_COMMAND']('incident',incident_id))
    except Exception: abort(404)
    # A session can be revoked while the external monitor is responding.
    client=current_client()
    with connect() as db:
        allowed=db.execute("SELECT 1 FROM assignments a JOIN assignment_services s ON a.domain=s.domain WHERE a.client_id=? AND a.domain=? AND s.service='monitoring'",(client['id'],incident.get('domain'))).fetchone()
    if not allowed or incident.get('is_test'): abort(404)
    return render_template('client_incident.html',incident=incident,client=client,csrf=session['csrf'])
