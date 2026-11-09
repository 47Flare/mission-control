import json
import os
import clients
import re
import secrets
import socket
import subprocess
from datetime import datetime, timezone
from datetime import timedelta
from zoneinfo import ZoneInfo
from pathlib import Path
from flask import abort, redirect, request, session, render_template, send_from_directory, url_for
from werkzeug.exceptions import HTTPException
from authlib.integrations.flask_client import OAuth
from core.contracts import AuthorizationRequest, Identity
from core.app import create_core_host_app
from core.authlib_google import AuthlibGoogleProvider
from core.legacy_identity import LegacyGoogleIdentityResolver
from core.oauth import CoreOAuthFlow, OAuthConfiguration, OAuthFlowError, SessionOAuthStateStore
from legacy_dashboard_composition import (
    legacy_support_context_permission,
    legacy_support_event_label,
    legacy_support_unread_count,
    mount_legacy_dashboard,
)

ROOT = Path('/var/lib/47flare-bo')
config = json.loads((ROOT / 'google-oauth.json').read_text())['web']
app = create_core_host_app(secret_key=(ROOT / 'session.key').read_bytes(),
                           import_name=__name__)
app.config['CLIENTS_DB'] = os.environ.get('FLAREBO_CLIENTS_DB', str(ROOT / 'clients.sqlite3'))
app.config['LEGACY_DASHBOARD_MODULES'] = os.environ.get('FLAREBO_LEGACY_MODULES')
if os.environ.get('FLAREBO_LAB') == '1':
    app.config['FLAREBO_LAB'] = '1'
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
google_provider = AuthlibGoogleProvider(google)
GOOGLE_CALLBACK_URL = 'https://47flare.com/auth/google/callback'


def _build_oauth_flow():
    manager = app.extensions['47flare.plugin_manager']
    return CoreOAuthFlow(
        configuration=OAuthConfiguration(
            issuer='https://accounts.google.com',
            client_id=config['client_id'],
            redirect_uri=GOOGLE_CALLBACK_URL,
            scopes=('openid', 'email'),
        ),
        provider=google_provider,
        identity_resolver=LegacyGoogleIdentityResolver(
            admin_email=lambda: os.environ.get('FLAREBO_ADMIN_EMAIL'),
            admin_subject_path=lambda: ROOT / 'admin-subject',
        ),
        state_store=SessionOAuthStateStore(max_age_seconds=3600),
        sessions=manager.services.sessions,
        identity_service=manager.services.identity,
        audit=manager.services.audit,
    )


def _oauth_flow():
    return app.extensions['47flare.identity.oauth_flow']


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

app.add_template_filter(legacy_support_event_label, 'event_label')

@app.context_processor
def navigation_context():
    if session.get('admin_sub'):
        return {'client_module_links': [], 'client_module_paths': set(),
                'ticket_module_access': dashboard_path_available('/dashboard/tickets'),
                'ticket_unread_count': (legacy_support_unread_count(admin=True)
                                        if dashboard_path_available('/dashboard/tickets') else 0)}
    if session.get('user_id') or session.get('client_id'):
        context=clients.current_account_context(required=False)
        links = clients.client_module_links(context['client']['id']) if context else []
        links = [(label, path) for label, path in links if dashboard_path_available(path)]
        ticket_access = (dashboard_path_available('/dashboard/tickets')
                         and legacy_support_context_permission(context, 'view'))
        if ticket_access:
            links = links + [('Tickets', '/dashboard/tickets')]
        return {'client_module_links': links,
                'client_module_paths': {href for _, href in links},
                'client_context': context,
                'client_context_count': len(clients.user_contexts(session['user_id'])) if session.get('user_id') else 1,
                'ticket_module_access': ticket_access,
                'ticket_unread_count': legacy_support_unread_count(context=context) if ticket_access else 0}
    return {'client_module_links': [], 'client_module_paths': set(),
            'ticket_module_access': False, 'ticket_unread_count': 0}

@app.context_processor
def dashboard_catalog_context():
    from tool_catalog import visible_tools
    if session.get('admin_sub'):
        return {'dashboard_tools': visible_tools(True, path_available=dashboard_path_available),
                'dashboard_can_create_ticket': dashboard_path_available('/dashboard/tickets')}
    if session.get('user_id') or session.get('client_id'):
        context = clients.current_account_context(required=False)
        links = clients.client_module_links(context['client']['id']) if context else []
        links = [(label, path) for label, path in links if dashboard_path_available(path)]
        if (dashboard_path_available('/dashboard/tickets')
                and legacy_support_context_permission(context, 'view')):
            links.append(('Tickets', '/dashboard/tickets'))
        return {'dashboard_tools': visible_tools(
                    False, {path for _, path in links}, path_available=dashboard_path_available),
                'dashboard_can_create_ticket': (
                    dashboard_path_available('/dashboard/tickets')
                    and legacy_support_context_permission(context, 'manage'))}
    return {'dashboard_tools': [], 'dashboard_can_create_ticket': False}


def dashboard_path_available(path):
    """Hide navigation entries whose optional blueprint is not mounted."""
    if not isinstance(path, str) or not path.startswith('/dashboard/'):
        return False
    try:
        app.url_map.bind('localhost').match(path, method='GET')
        return True
    except HTTPException:
        return False


def dashboard_plugin_admin_menu():
    """Expose registered plugin menus only to identities allowed by Core."""
    if not session.get('admin_sub'):
        return []
    manager = app.extensions.get('47flare.plugin_manager')
    if manager is None:
        return []
    identity = manager.services.identity.current_identity()
    if identity is None:
        return []
    result = []
    for item in manager.menus:
        if item['endpoint'] not in app.view_functions:
            continue
        decision = manager.services.authorization.authorize(AuthorizationRequest(
            identity=identity, permission=item['permission']))
        if decision.allowed is True:
            result.append({**item, 'href': url_for(item['endpoint'])})
    return result


@app.context_processor
def module_navigation_context():
    return {
        'dashboard_path_available': dashboard_path_available,
        'dashboard_plugin_admin_menu': dashboard_plugin_admin_menu(),
    }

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

@app.before_request
def verify_proxy():
    expected = (ROOT / 'proxy.key').read_text().strip()
    supplied = request.headers.get('X-Flarebo-Proxy', '')
    if not secrets.compare_digest(expected, supplied):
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
    clients.client_module_access_for_session(request.path, request.method)
    return None

@app.after_request
def security_headers(response):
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
    try:
        return redirect(_oauth_flow().start())
    except OAuthFlowError:
        session.clear()
        return 'Não foi possível iniciar a autenticação. Tenta novamente.', 503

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
    try:
        return redirect(_oauth_flow().start())
    except OAuthFlowError:
        session.clear()
        return 'Não foi possível iniciar a autenticação. Tenta novamente.', 503

@app.get('/auth/google/callback')
def callback():
    mode = session.get('login_mode')
    if mode not in ('admin', 'client'):
        session.clear()
        return 'Autenticação inválida.', 403
    target = (session.get('client_target', '/dashboard/client/') if mode == 'client'
              else session.get('login_target', '/dashboard/'))
    try:
        _oauth_flow().callback(state=request.args.get('state'),
                               code=request.args.get('code'))
        if mode == 'client':
            if not re.fullmatch(r'/dashboard/client/incidents/[0-9a-f]{32}', target):
                target = '/dashboard/client/'
            user = clients.current_user()
            contexts=clients.user_contexts(user['id'])
            if not contexts:
                app.extensions['47flare.core.sessions'].invalidate()
                return 'Conta não autorizada.',403
            if len(contexts)==1:
                clients.set_user_context(user['id'],contexts[0]['context_client_id'],contexts[0]['access_client_id'])
                return redirect(target,code=303)
            session['context_target']=target
            return redirect('/dashboard/select-account',code=303)
        if not re.fullmatch(r'/dashboard/incidents/[0-9a-f]{32}',target):
            target='/dashboard/'
        return redirect(target,code=303)
    except OAuthFlowError as exc:
        if exc.code == 'identity_not_authorized':
            session.clear()
            return 'Conta não autorizada.', 403
        app.logger.warning('Authentication callback failed (%s)', exc.code)
        session.clear()
        return 'Não foi possível validar a autenticação. Tenta novamente.', 503
    except Exception as exc:
        app.logger.warning('Authentication callback failed (%s)', type(exc).__name__)
        session.clear()
        return 'Não foi possível validar a autenticação. Tenta novamente.', 503


@app.post('/dashboard/logout')
def logout():
    if not (session.get('admin_sub') or session.get('user_id') or session.get('client_id')) or not session.get('csrf') or not secrets.compare_digest(session.get('csrf',''),request.form.get('csrf','')):
        abort(403)
    _oauth_flow().logout()
    return redirect('/',code=303)

# Mount retained legacy blueprints and their local initializers through the
# shared Core Plugin Manager before the WSGI application can serve requests.
mount_legacy_dashboard(app)
app.extensions['47flare.identity.oauth_provider'] = google_provider
app.extensions['47flare.identity.oauth_flow'] = _build_oauth_flow()
