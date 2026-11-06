import json
import os
import clients
import hosting
import activity
import databases
import lab_database_routes
import email_manager
import settings
import servers
import php_manager
import resources
import domain_manager
import file_manager
import support
import re
import secrets
import socket
import subprocess
from datetime import datetime, timezone
from datetime import timedelta
from zoneinfo import ZoneInfo
from pathlib import Path
from flask import Flask, Request, abort, redirect, request, session, render_template, send_from_directory
from werkzeug.exceptions import HTTPException
from authlib.integrations.flask_client import OAuth

ROOT = Path('/var/lib/47flare-bo')
config = json.loads((ROOT / 'google-oauth.json').read_text())['web']
app = Flask(__name__)
class SqlContinuationRequest(Request):
    @property
    def max_content_length(self):
        if self.method == 'POST' and self.endpoint == 'databases.read_rows':
            return 12 * 1024
        return super().max_content_length

app.request_class = SqlContinuationRequest
app.secret_key = (ROOT / 'session.key').read_bytes()
app.config['CLIENTS_DB'] = os.environ.get('FLAREBO_CLIENTS_DB', str(ROOT / 'clients.sqlite3'))
app.register_blueprint(clients.bp)
app.register_blueprint(hosting.bp)
app.register_blueprint(activity.bp)
app.register_blueprint(databases.bp)
app.register_blueprint(lab_database_routes.bp)
app.register_blueprint(email_manager.bp)
app.register_blueprint(settings.bp)
app.register_blueprint(servers.bp)
app.register_blueprint(php_manager.bp)
app.register_blueprint(resources.bp)
app.register_blueprint(domain_manager.bp)
app.register_blueprint(file_manager.bp)
app.register_blueprint(support.bp)
app.config['HOSTING_INVENTORY'] = hosting.inventory
with app.app_context():
    clients.initialise()
    hosting.initialise()
    servers.initialise()
    databases.initialise()
    php_manager.initialise()
    resources.initialise()
    domain_manager.initialise()
    email_manager.initialise()
    settings.initialise()
    support.initialise()
    clients.migrate_client_permissions()
    clients.migrate_user_accounts()
    with clients.connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS dashboard_pins (
            principal TEXT NOT NULL, context_id TEXT NOT NULL, access_id TEXT NOT NULL,
            tool_path TEXT NOT NULL, position INTEGER NOT NULL,
            PRIMARY KEY(principal,context_id,access_id,tool_path))""")
        db.execute("""CREATE TABLE IF NOT EXISTS dashboard_pin_preferences (
            principal TEXT NOT NULL, context_id TEXT NOT NULL, access_id TEXT NOT NULL,
            PRIMARY KEY(principal,context_id,access_id))""")
app.config.update(
    SESSION_COOKIE_NAME='__Host-flarebo',
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=timedelta(hours=4),
    SESSION_REFRESH_EACH_REQUEST=False,
    MAX_CONTENT_LENGTH=8192,
)
oauth = OAuth(app)
google = oauth.register(
    name='google',
    client_id=config['client_id'],
    client_secret=config['client_secret'],
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={'scope': 'openid email'},
)

@app.template_filter('local_time')
def local_time(value):
    if not value:
        return '—'
    try:
        date=datetime.fromisoformat(value.replace('Z','+00:00'))
        if date.tzinfo is None:
            return value
        return date.astimezone(ZoneInfo('Europe/Lisbon')).strftime('%d/%m/%Y %H:%M:%S %Z')
    except (ValueError, AttributeError):
        return value

app.add_template_filter(support.event_label, 'event_label')

@app.context_processor
def navigation_context():
    if session.get('admin_sub'):
        return {'client_module_links': [], 'client_module_paths': set(),
                'ticket_module_access': True, 'ticket_unread_count': support.unread_count(admin=True)}
    if session.get('user_id') or session.get('client_id'):
        context=clients.current_account_context(required=False)
        links = clients.client_module_links(context['client']['id']) if context else []
        ticket_access = support.context_permission(context, 'view')
        if ticket_access:
            links = links + [('Tickets', '/dashboard/tickets')]
        return {'client_module_links': links,
                'client_module_paths': {href for _, href in links},
                'client_context': context,
                'client_context_count': len(clients.user_contexts(session['user_id'])) if session.get('user_id') else 1,
                'ticket_module_access': ticket_access,
                'ticket_unread_count': support.unread_count(context=context) if ticket_access else 0}
    return {'client_module_links': [], 'client_module_paths': set(),
            'ticket_module_access': False, 'ticket_unread_count': 0}

@app.context_processor
def dashboard_catalog_context():
    from tool_catalog import visible_tools
    if session.get('admin_sub'):
        return {'dashboard_tools': visible_tools(True), 'dashboard_can_create_ticket': True}
    if session.get('user_id') or session.get('client_id'):
        context = clients.current_account_context(required=False)
        links = clients.client_module_links(context['client']['id']) if context else []
        if support.context_permission(context, 'view'):
            links.append(('Tickets', '/dashboard/tickets'))
        return {'dashboard_tools': visible_tools(False, {path for _, path in links}),
                'dashboard_can_create_ticket': support.context_permission(context, 'manage')}
    return {'dashboard_tools': [], 'dashboard_can_create_ticket': False}

def dashboard_pin_identity():
    """Identify the authenticated actor and selected account context."""
    import hashlib
    if session.get('admin_sub'):
        return ('admin:'+hashlib.sha256(session['admin_sub'].encode()).hexdigest(), 'admin', 'admin')
    context=clients.current_account_context()
    user=clients.current_user()
    return (user['id'],context['client']['id'],context['access_client']['id'])

@app.post('/dashboard/quick-actions')
def update_dashboard_pins():
    clients.csrf_required()
    actor,owner,access=dashboard_pin_identity()
    path=request.form.get('tool','')
    action=request.form.get('action','')
    if action not in ('pin','unpin'): abort(400)
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        tools=dashboard_catalog_context()['dashboard_tools']
        allowed={tool['path'] for tool in tools}
        if path not in allowed: abort(403)
        exists=db.execute('SELECT 1 FROM dashboard_pin_preferences WHERE principal=? AND context_id=? AND access_id=?',(actor,owner,access)).fetchone()
        if not exists:
            db.execute('INSERT INTO dashboard_pin_preferences VALUES(?,?,?)',(actor,owner,access))
            db.executemany('INSERT INTO dashboard_pins VALUES(?,?,?,?,?)',[(actor,owner,access,t['path'],i) for i,t in enumerate(tools[:4])])
        if action=='pin':
            db.execute('INSERT OR IGNORE INTO dashboard_pins VALUES(?,?,?,?,COALESCE((SELECT MAX(position)+1 FROM dashboard_pins WHERE principal=? AND context_id=? AND access_id=?),0))',(actor,owner,access,path,actor,owner,access))
        else:
            db.execute('DELETE FROM dashboard_pins WHERE principal=? AND context_id=? AND access_id=? AND tool_path=?',(actor,owner,access,path))
    return redirect(request.referrer if request.referrer and request.referrer.startswith(request.host_url+'dashboard/') else '/dashboard/',code=303)

@app.context_processor
def dashboard_pin_context():
    if not (session.get('admin_sub') or session.get('user_id') or session.get('client_id')):
        return {'dashboard_pinned_paths': []}
    if not session.get('admin_sub') and not clients.current_account_context(required=False):
        return {'dashboard_pinned_paths': []}
    actor,owner,access=dashboard_pin_identity()
    tools=dashboard_catalog_context()['dashboard_tools']
    with clients.connect() as db:
        configured=db.execute('SELECT 1 FROM dashboard_pin_preferences WHERE principal=? AND context_id=? AND access_id=?',(actor,owner,access)).fetchone()
        saved=[r['tool_path'] for r in db.execute('SELECT tool_path FROM dashboard_pins WHERE principal=? AND context_id=? AND access_id=? ORDER BY position,tool_path',(actor,owner,access))] if configured else [t['path'] for t in tools[:4]]
    return {'dashboard_pinned_paths':[path for path in saved if path in {t['path'] for t in tools}]}

def _request_correlation_id():
    return request.environ.setdefault('flarebo.correlation_id',secrets.token_hex(12))

def _log_request_rejection(stage,status=403):
    # Restrict temporary diagnostics to this form route; never log headers, cookies or bodies.
    if request.path!='/dashboard/email/create-account': return
    app.logger.warning('request_rejected correlation_id=%s method=%s route=%s status=%s stage=%s',
        _request_correlation_id(),request.method,request.endpoint or 'unmatched',status,stage)

@app.before_request
def verify_proxy():
    expected = (ROOT / 'proxy.key').read_text().strip()
    supplied = request.headers.get('X-Flarebo-Proxy', '')
    if not secrets.compare_digest(expected, supplied):
        _log_request_rejection('proxy_header')
        abort(403)

@app.before_request
def legacy_dashboard_redirect():
    if request.path == '/bo' or request.path.startswith('/bo/'):
        target = '/dashboard' + request.path[3:]
        if request.query_string:
            target += '?' + request.query_string.decode('latin-1')
        return redirect(target, code=308 if request.method in ('GET', 'HEAD') else 307)

@app.before_request
def enforce_client_module_permissions():
    if session.get('admin_sub'):
        return None
    try:
        clients.client_module_access_for_session(request.path, request.method)
    except HTTPException as exc:
        if exc.code==403: _log_request_rejection('module_permission')
        raise
    return None

@app.after_request
def security_headers(response):
    correlation=request.environ.get('flarebo.correlation_id')
    if correlation: response.headers['X-Flarebo-Correlation-ID']=correlation
    response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    if request.endpoint in ('file_manager.admin_content', 'file_manager.client_content') and request.args.get('mode') == 'preview':
        response.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; sandbox; base-uri 'none'; frame-ancestors 'none'"
    else:
        response.headers['Content-Security-Policy'] = "default-src 'none'; img-src 'self'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    return response

@app.after_request
def revalidate_client_module_access(response):
    if session.get('admin_sub') or not (session.get('user_id') or session.get('client_id')):
        return response
    module = clients.module_for_client_path(request.path)
    if not module:
        return response
    operation = 'manage' if request.method not in ('GET','HEAD','OPTIONS') else 'view'
    try:
        clients.require_client_module(module, operation)
    except HTTPException:
        _log_request_rejection('module_permission_after')
        return app.response_class('', status=403)
    return response

@app.get('/dashboard/')
def dashboard():
    # Keep one stable entry point while the client workspace is unified gradually.
    # Revalidate the client session against current account state before
    # routing; never let a stale cookie reach the client portal.
    if (session.get('user_id') or session.get('client_id')) and not session.get('admin_sub'):
        clients.current_user()
        if not clients.current_account_context(required=False):
            return redirect('/dashboard/select-account',code=303)
        return redirect('/dashboard/client/',code=303)
    if not session.get('admin_sub'):
        return redirect('/dashboard/login')
    checks=[]
    for name, host, port, detail in [
        ('Alojamento partilhado','192.168.1.101',22,'Ligação SSH ao sharedhost'),
        ('Base de dados','10.50.0.10',3306,'Porta MariaDB'),
        ('Servidor de email','192.168.1.200',22,'Ligação SSH ao servidor de email'),
    ]:
        try:
            with socket.create_connection((host,port),timeout=2):
                available=True
        except OSError:
            available=False
        checks.append({'name':name,'detail':detail,'available':available})
    csrf=session.setdefault('csrf',secrets.token_urlsafe(32))
    monitor = {'available': False, 'errors': [], 'review': [], 'pending': []}
    try:
        data = json.loads(monitor_command('status'))
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(data['checked_at'])).total_seconds()
        if -60 <= age <= 180 and data['checks']:
            monitor = {'available': True,
                       'errors': [item['domain'] for item in data['checks'] if item['status'] == 'error'],
                       'review': [item['domain'] for item in data['checks'] if item['status'] not in ('ok', 'error', 'pending')],
                       'pending': [item['domain'] for item in data['checks'] if item['status'] == 'pending']}
    except (subprocess.SubprocessError, ValueError, KeyError, TypeError, OSError):
        pass
    return render_template('dashboard.html', checks=checks, csrf=csrf, monitor=monitor)

def monitor_command(*args):
    command = ['/usr/bin/ssh', '-i', '/var/lib/47flare-bo/.ssh/monitor_key',
               '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
               '-o', 'UserKnownHostsFile=/var/lib/47flare-bo/.ssh/known_hosts',
               '-o', 'ConnectTimeout=5', 'flaremon@206.166.251.42', *args]
    return subprocess.run(command, capture_output=True, text=True, timeout=12, check=True).stdout

app.config['MONITOR_COMMAND'] = monitor_command

@app.get('/dashboard/domains')
def domains():
    if not session.get('admin_sub'):
        return redirect('/dashboard/login')
    try:
        data = json.loads(monitor_command('status'))
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(data['checked_at'])).total_seconds()
        if age < -60 or age > 180:
            return render_template('domains.html', checks=[], csrf=session['csrf'], error=True), 503
        history=json.loads(monitor_command('history'))
        customers,assigned=clients.admin_domain_context()
        return render_template('domains.html', checks=data['checks'], csrf=session['csrf'], error=False, history=history, customers=customers, assigned=assigned)
    except (subprocess.SubprocessError, ValueError, KeyError, OSError):
        return render_template('domains.html', checks=[], csrf=session['csrf'], error=True), 503

@app.get('/dashboard/incidents/<incident_id>')
def incident(incident_id):
    if not re.fullmatch(r'[0-9a-f]{32}', incident_id):
        abort(404)
    if not session.get('admin_sub'):
        return redirect('/dashboard/login?next=/dashboard/incidents/' + incident_id)
    try:
        data = json.loads(monitor_command('incident', incident_id))
    except (subprocess.SubprocessError, ValueError, OSError):
        abort(404)
    return render_template('incident.html', incident=data, csrf=session.get('csrf',''))

@app.post('/dashboard/domains/alerts')
def domain_alerts():
    if not session.get('admin_sub') or not secrets.compare_digest(session.get('csrf',''),request.form.get('csrf','')):
        abort(403)
    domain=request.form.get('domain','')
    choice=request.form.get('choice','')
    if choice not in ('on','off') or not domain or any(ch not in 'abcdefghijklmnopqrstuvwxyz0123456789.-' for ch in domain):
        abort(400)
    try:
        monitor_command('alerts', domain, choice)
    except (subprocess.SubprocessError, OSError):
        abort(503)
    return redirect('/dashboard/domains',code=303)

@app.post('/dashboard/domains/recipients')
def domain_recipients():
    if not session.get('admin_sub') or not secrets.compare_digest(session.get('csrf',''),request.form.get('csrf','')):
        abort(403)
    domain=request.form.get('domain','')
    choice=request.form.get('choice','')
    if choice not in ('admin','admin_client') or not domain or any(ch not in 'abcdefghijklmnopqrstuvwxyz0123456789.-' for ch in domain):
        abort(400)
    try:
        monitor_command('recipients', domain, choice)
    except (subprocess.SubprocessError, OSError):
        abort(503)
    return redirect('/dashboard/domains',code=303)

@app.get('/dashboard/preferences.js')
def preferences_js():
    if not session.get('admin_sub'):
        clients.current_user()
    return send_from_directory('/opt/47flare-bo/static', 'preferences.js', mimetype='application/javascript')

@app.get('/dashboard/sql-browser.js')
def sql_browser_js():
    if not session.get('admin_sub'):
        clients.current_user()
    return send_from_directory(app.static_folder, 'sql_browser.js', mimetype='application/javascript')

@app.get('/dashboard/login')
def login():
    target=request.args.get('next','')
    if not re.fullmatch(r'/dashboard/incidents/[0-9a-f]{32}',target):
        target='/dashboard/'
    language=request.accept_languages.best_match(['pt','en']) or 'pt'
    return render_template('login.html',role='admin',target=target,language=language)

@app.get('/dashboard/login/google')
def google_login():
    target=request.args.get('next','')
    if not re.fullmatch(r'/dashboard/incidents/[0-9a-f]{32}',target):
        target='/dashboard/'
    session.clear()
    session.permanent=True
    session['login_target']=target
    session['login_mode']='admin'
    return google.authorize_redirect('https://47flare.com/auth/google/callback', nonce=secrets.token_urlsafe(32))

@app.get('/dashboard/client/login')
def client_login():
    target=request.args.get('next','')
    if not re.fullmatch(r'/dashboard/client/incidents/[0-9a-f]{32}',target):
        target='/dashboard/client/'
    language=request.accept_languages.best_match(['pt','en']) or 'pt'
    return render_template('login.html',role='client',target=target,language=language)

@app.get('/dashboard/client/login/google')
def client_google_login():
    target=request.args.get('next','')
    if not re.fullmatch(r'/dashboard/client/incidents/[0-9a-f]{32}',target):
        target='/dashboard/client/'
    session.clear()
    session.permanent = True
    session['client_target'] = target
    session['login_mode'] = 'client'
    return google.authorize_redirect('https://47flare.com/auth/google/callback', nonce=secrets.token_urlsafe(32))

@app.get('/auth/google/callback')
def callback():
    try:
        token = google.authorize_access_token()
        user = token.get('userinfo')
        if session.get('login_mode') == 'client':
            identity = clients.bind_google(user or {})
            if not identity:
                session.clear()
                return 'Conta não autorizada.', 403
            target = session.get('client_target','/dashboard/client/')
            if not re.fullmatch(r'/dashboard/client/incidents/[0-9a-f]{32}', target):
                target = '/dashboard/client/'
            session.clear()
            session.permanent = True
            session['user_id'] = identity['user_id']
            session['identity_id'] = identity['identity_id']
            session['csrf'] = secrets.token_urlsafe(32)
            contexts=clients.user_contexts(identity['user_id'])
            if not contexts:
                session.clear()
                return 'Conta não autorizada.',403
            if len(contexts)==1:
                clients.set_user_context(identity['user_id'],contexts[0]['context_client_id'],contexts[0]['access_client_id'])
                return redirect(target,code=303)
            session['context_target']=target
            return redirect('/dashboard/select-account',code=303)
        if session.get('login_mode') != 'admin':
            session.clear()
            return 'Autenticação inválida.', 403
        if not user or not os.environ.get('FLAREBO_ADMIN_EMAIL') or user.get('email') != os.environ['FLAREBO_ADMIN_EMAIL'] or user.get('email_verified') is not True or not user.get('sub'):
            session.clear()
            return 'Conta não autorizada.', 403
        subject=user['sub']
        identity=ROOT / 'admin-subject'
        try:
            with identity.open('x') as f:
                f.write(subject)
            identity.chmod(0o600)
        except FileExistsError:
            if not secrets.compare_digest(identity.read_text(),subject):
                session.clear()
                return 'Conta não autorizada.', 403
        target=session.get('login_target','/dashboard/')
        if not re.fullmatch(r'/dashboard/incidents/[0-9a-f]{32}',target):
            target='/dashboard/'
        session.clear()
        session.permanent=True
        session['admin_sub']=subject
        session['csrf']=secrets.token_urlsafe(32)
        return redirect(target,code=303)
    except Exception as exc:
        app.logger.warning('Authentication callback failed (%s)', type(exc).__name__)
        session.clear()
        return 'Não foi possível validar a autenticação. Tenta novamente.', 503

@app.post('/dashboard/logout')
def logout():
    if not (session.get('admin_sub') or session.get('user_id') or session.get('client_id')) or not session.get('csrf') or not secrets.compare_digest(session.get('csrf',''),request.form.get('csrf','')):
        abort(403)
    session.clear()
    return redirect('/',code=303)
