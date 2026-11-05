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
        ''')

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
    return render_template('client_edit.html', client=client, assignments=rows, selected=selected, choices=choices, monitor_unavailable=live is None, service_names=SERVICES, csrf=session['csrf'])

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
    """Build client navigation from the same explicit associations used by module routes."""
    rows, services = client_resources({'id': client_id})
    links = []
    monitored = any('monitoring' in services.get(row['domain'], []) for row in rows)
    if monitored:
        links.append(('Histórico de incidentes', '/dashboard/client/history'))

    with connect() as db:
        hosting_ids = {row['hosting_id'] for row in db.execute(
            'SELECT hosting_id FROM hosting_assignments WHERE client_id=?', (client_id,))}
        has_server = bool(db.execute('''SELECT 1 FROM assignments WHERE client_id=?
            UNION SELECT 1 FROM hosting_assignments WHERE client_id=? LIMIT 1''',
            (client_id, client_id)).fetchone())

    if hosting_ids:
        links.extend([
            ('Alojamentos', '/dashboard/client/hosting'),
            ('PHP Manager', '/dashboard/client/php'),
            ('Recursos', '/dashboard/client/resources'),
            ('Domínios', '/dashboard/client/domains'),
        ])
    if has_server:
        links.append(('Servidores', '/dashboard/client/servers'))

    # Use each module's own association check so hidden or cross-client links
    # cannot grant a menu entry.
    import databases
    import email_manager
    if databases.client_rows(client_id):
        links.append(('Bases de dados', '/dashboard/client/databases'))
    email_domains, _ = email_manager.client_domains(client_id)
    if email_domains:
        links.append(('Email', '/dashboard/client/email'))

    unique = []
    seen = set()
    for link in links:
        if link[1] not in seen:
            unique.append(link)
            seen.add(link[1])
    return unique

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
    live=monitor() if any('monitoring' in services.get(row['domain'],[]) for row in rows) else {}
    allowed={row['domain'] for row in rows if 'monitoring' in services.get(row['domain'],[])}
    history=[]; history_unavailable=False
    try:
        history=client_history_page(allowed, page_size=5)['items']
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        history_unavailable=True
    current_rows,current_services=client_resources(current_client())
    current_allowed={row['domain'] for row in current_rows if 'monitoring' in current_services.get(row['domain'],[])}
    if not allowed.issubset(current_allowed):
        abort(403)
    summary=client_summary(client['id'])
    return render_template('client_portal.html', client=client, rows=current_rows, services=current_services, service_names=SERVICES, live=live, history=history, history_unavailable=history_unavailable, summary=summary, csrf=session['csrf'])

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
