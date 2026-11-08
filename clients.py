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

bp = Blueprint('client_admin', __name__)
# Client identity/context routes are required by the existing login flow. Keep
# them separately mountable from the optional Superadmin client-management UI.
portal_bp = Blueprint('clients', __name__)
SERVICES = {'monitoring': 'Monitorização', 'hosting': 'Alojamento', 'email': 'Email', 'maintenance': 'Manutenção'}
CLIENT_MODULES = {
    'monitoring': 'Monitorização', 'hosting': 'Alojamento', 'php': 'PHP Manager',
    'files': 'Gestor de ficheiros',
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
          module TEXT NOT NULL CHECK(module IN ('monitoring','hosting','files','php','resources','domains','servers','databases','email')),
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
        CREATE TABLE IF NOT EXISTS users (
          id TEXT PRIMARY KEY, active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS user_identities (
          id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),
          provider TEXT NOT NULL, subject TEXT NOT NULL, email TEXT,
          created_at TEXT NOT NULL, last_seen_at TEXT,
          UNIQUE(provider,subject)
        );
        CREATE TABLE IF NOT EXISTS user_email_invites (
          user_id TEXT NOT NULL REFERENCES users(id),
          email TEXT NOT NULL COLLATE NOCASE UNIQUE,
          created_at TEXT NOT NULL, created_by TEXT NOT NULL,
          claimed_at TEXT,
          PRIMARY KEY(user_id,email)
        );
        CREATE TABLE IF NOT EXISTS user_client_memberships (
          user_id TEXT NOT NULL REFERENCES users(id),
          client_id TEXT NOT NULL REFERENCES clients(id),
          active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
          created_at TEXT NOT NULL, created_by TEXT NOT NULL,
          revoked_at TEXT, PRIMARY KEY(user_id,client_id)
        );
        CREATE TABLE IF NOT EXISTS user_client_module_permissions (
          user_id TEXT NOT NULL, client_id TEXT NOT NULL, module TEXT NOT NULL
            CHECK(module IN ('monitoring','hosting','files','php','resources','domains','servers','databases','email')),
          can_view INTEGER NOT NULL DEFAULT 0 CHECK(can_view IN (0,1)),
          can_manage INTEGER NOT NULL DEFAULT 0 CHECK(can_manage IN (0,1)),
          updated_at TEXT NOT NULL, updated_by TEXT NOT NULL,
          PRIMARY KEY(user_id,client_id,module),
          FOREIGN KEY(user_id,client_id) REFERENCES user_client_memberships(user_id,client_id) ON DELETE CASCADE,
          CHECK(can_manage=0 OR can_view=1)
        );
        CREATE TABLE IF NOT EXISTS client_delegations (
          owner_client_id TEXT NOT NULL REFERENCES clients(id),
          delegate_client_id TEXT NOT NULL REFERENCES clients(id),
          module TEXT NOT NULL CHECK(module IN ('monitoring','hosting','files','php','resources','domains','servers','databases','email')),
          can_view INTEGER NOT NULL DEFAULT 0 CHECK(can_view IN (0,1)),
          can_manage INTEGER NOT NULL DEFAULT 0 CHECK(can_manage IN (0,1)),
          granted_at TEXT NOT NULL, granted_by TEXT NOT NULL,
          updated_at TEXT NOT NULL, updated_by TEXT NOT NULL,
          PRIMARY KEY(owner_client_id,delegate_client_id,module),
          CHECK(owner_client_id<>delegate_client_id),
          CHECK(can_manage=0 OR can_view=1)
        );
        CREATE TABLE IF NOT EXISTS user_access_audit (
          id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
          actor TEXT NOT NULL, action TEXT NOT NULL,
          user_id TEXT, client_id TEXT, related_client_id TEXT,
          module TEXT, old_view INTEGER, old_manage INTEGER,
          new_view INTEGER, new_manage INTEGER
        );
        CREATE TABLE IF NOT EXISTS user_access_migrations (
          version TEXT PRIMARY KEY, applied_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_user_memberships_client
          ON user_client_memberships(client_id,active,user_id);
        CREATE INDEX IF NOT EXISTS idx_user_email_invites_user
          ON user_email_invites(user_id,claimed_at);
        CREATE INDEX IF NOT EXISTS idx_delegations_recipient
          ON client_delegations(delegate_client_id,owner_client_id,module);
        ''')
    migrate_files_schema()

def migrate_files_schema():
    """Extend legacy module constraints atomically, preserving schema objects."""
    tables = ('client_module_permissions', 'user_client_module_permissions', 'client_delegations')
    old = "'monitoring','hosting','php','resources','domains','servers','databases','email'"
    new = "'monitoring','hosting','files','php','resources','domains','servers','databases','email'"
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        for table in tables:
            sql = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()['sql']
            if new in sql:
                continue
            if old not in sql:
                raise RuntimeError('unrecognised permission schema: ' + table)
            objects = db.execute("SELECT sql FROM sqlite_master WHERE tbl_name=? AND type IN ('index','trigger') AND sql IS NOT NULL", (table,)).fetchall()
            temp = table + '_files_upgrade'
            ddl = sql.replace('CREATE TABLE ' + table, 'CREATE TABLE ' + temp, 1).replace(old, new)
            if ddl == sql or temp not in ddl:
                raise RuntimeError('unrecognised table definition: ' + table)
            db.execute(ddl)
            db.execute('INSERT INTO ' + temp + ' SELECT * FROM ' + table)
            db.execute('DROP TABLE ' + table)
            db.execute('ALTER TABLE ' + temp + ' RENAME TO ' + table)
            for obj in objects:
                db.execute(obj['sql'])

def migrate_user_accounts():
    """Backfill one user per legacy Google identity and copy its existing grants."""
    version = 'multiuser-identities-v1'
    now = datetime.now(timezone.utc).isoformat()
    with connect() as db:
        if db.execute('SELECT 1 FROM user_access_migrations WHERE version=?', (version,)).fetchone():
            return
        db.execute('BEGIN IMMEDIATE')
        rows = db.execute('SELECT id,email,google_sub,active,created_at FROM clients WHERE google_sub IS NOT NULL').fetchall()
        for row in rows:
            identity = db.execute("SELECT id,user_id FROM user_identities WHERE provider='google' AND subject=?", (row['google_sub'],)).fetchone()
            if identity:
                user_id, identity_id = identity['user_id'], identity['id']
            else:
                user_id, identity_id = uuid.uuid4().hex, uuid.uuid4().hex
                db.execute('INSERT INTO users(id,active,created_at) VALUES(?,1,?)', (user_id, now))
                db.execute("INSERT INTO user_identities(id,user_id,provider,subject,email,created_at,last_seen_at) VALUES(?,?,'google',?,?,?,?)",
                           (identity_id,user_id,row['google_sub'],row['email'],now,now))
            db.execute('''INSERT OR IGNORE INTO user_client_memberships
                (user_id,client_id,active,created_at,created_by) VALUES(?,?,?,?, 'migration')''',
                (user_id,row['id'],int(row['active']),row['created_at'] or now))
            db.execute('''INSERT OR IGNORE INTO user_client_module_permissions
                (user_id,client_id,module,can_view,can_manage,updated_at,updated_by)
                SELECT ?,client_id,module,can_view,can_manage,updated_at,'migration'
                FROM client_module_permissions WHERE client_id=?''', (user_id,row['id']))
        db.execute('INSERT INTO user_access_migrations(version,applied_at) VALUES(?,?)', (version,now))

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
    """Legacy account-wide grant lookup retained for the migration period."""
    if module not in CLIENT_MODULES or operation not in ('view', 'manage'):
        return False
    with connect() as db:
        row = db.execute('SELECT can_view,can_manage FROM client_module_permissions WHERE client_id=? AND module=?', (client_id,module)).fetchone()
    if not row:
        return False
    return bool(row['can_manage']) if operation == 'manage' else bool(row['can_view'] or row['can_manage'])

def user_module_allowed(db, user_id, owner_client_id, access_client_id, module, operation='view'):
    """Require membership permissions and, for delegates, one direct delegation."""
    if module not in CLIENT_MODULES or operation not in ('view','manage'):
        return False
    active = db.execute('''SELECT 1 FROM user_client_memberships m
        JOIN users u ON u.id=m.user_id AND u.active=1
        JOIN clients c ON c.id=m.client_id AND c.active=1
        JOIN clients owner ON owner.id=? AND owner.active=1
        WHERE m.user_id=? AND m.client_id=? AND m.active=1''',
        (owner_client_id,user_id,access_client_id)).fetchone()
    if not active:
        return False
    grant = db.execute('''SELECT can_view,can_manage FROM user_client_module_permissions
        WHERE user_id=? AND client_id=? AND module=?''',
        (user_id,access_client_id,module)).fetchone()
    if not grant:
        return False
    user_allowed = bool(grant['can_manage']) if operation == 'manage' else bool(grant['can_view'] or grant['can_manage'])
    if not user_allowed:
        return False
    if owner_client_id == access_client_id:
        return True
    delegation = db.execute('''SELECT can_view,can_manage FROM client_delegations
        WHERE owner_client_id=? AND delegate_client_id=? AND module=?''',
        (owner_client_id,access_client_id,module)).fetchone()
    if not delegation:
        return False
    return bool(delegation['can_manage']) if operation == 'manage' else bool(delegation['can_view'] or delegation['can_manage'])

def current_client_has_permission(module, operation='view'):
    context = current_account_context()
    with connect() as db:
        return user_module_allowed(db,context['user_id'],context['client']['id'],
                                   context['access_client_id'],module,operation)

def client_module_has_resources(client_id, module):
    with connect() as db:
        if module == 'monitoring':
            return bool(db.execute("SELECT 1 FROM assignments a JOIN assignment_services s ON s.domain=a.domain WHERE a.client_id=? AND s.service='monitoring' LIMIT 1", (client_id,)).fetchone())
        if module in ('hosting','files','php','resources','domains'):
            return bool(db.execute('SELECT 1 FROM hosting_assignments WHERE client_id=? LIMIT 1', (client_id,)).fetchone())
        if module == 'servers':
            return bool(db.execute('SELECT 1 FROM assignments WHERE client_id=? UNION SELECT 1 FROM hosting_assignments WHERE client_id=? LIMIT 1', (client_id,client_id)).fetchone())
    if module in ('databases', 'email'):
        # Optional module data checks are supplied by the trusted host
        # composition. Core never imports an optional implementation to decide
        # whether its client navigation is available.
        resolver = current_app.extensions.get('47flare.client_module_resource_check')
        if not callable(resolver):
            return False
        try:
            return resolver(client_id, module) is True
        except Exception:
            return False
    return False

def require_client_module(module, operation='view'):
    if session.get('admin_sub'):
        return None
    context = current_account_context()
    client = context['client']
    with connect() as db:
        if not user_module_allowed(db,context['user_id'],client['id'],
                                   context['access_client_id'],module,operation):
            abort(403)
    if not client_module_has_resources(client['id'], module):
        abort(403)
    return client

def module_for_client_path(path):
    for prefix, module in (
        ('/dashboard/client/history', 'monitoring'), ('/dashboard/client/incidents/', 'monitoring'),
        ('/dashboard/client/hosting', 'hosting'), ('/dashboard/client/files/', 'files'), ('/dashboard/client/php', 'php'),
        ('/dashboard/client/resources', 'resources'), ('/dashboard/client/domains', 'domains'),
        ('/dashboard/client/servers', 'servers'), ('/dashboard/client/databases', 'databases'),
        ('/dashboard/client/email', 'email'),
    ):
        if path == prefix or path.startswith(prefix.rstrip('/') + '/'):
            return module
    return None

def client_module_access_for_session(path, method):
    module = module_for_client_path(path)
    if module and (session.get('user_id') or session.get('client_id')) and not session.get('admin_sub'):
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

def current_user():
    user_id, identity_id = session.get('user_id'), session.get('identity_id')
    if not user_id:
        # Upgrade signed Phase 3 sessions in place after the additive backfill.
        client_id, sub, version = session.get('client_id'), session.get('client_sub'), session.get('client_version')
        if not client_id or not sub or not isinstance(version,int):
            abort(403)
        with connect() as db:
            legacy = db.execute('''SELECT c.id,c.session_version,i.id AS identity_id,i.user_id
                FROM clients c JOIN user_identities i ON i.provider='google' AND i.subject=c.google_sub
                JOIN user_client_memberships m ON m.user_id=i.user_id AND m.client_id=c.id AND m.active=1
                WHERE c.id=? AND c.active=1 AND c.google_sub=?''',(client_id,sub)).fetchone()
        if not legacy or legacy['session_version'] != version:
            session.clear(); abort(403)
        user_id, identity_id = legacy['user_id'], legacy['identity_id']
        session['user_id'], session['identity_id'] = user_id, identity_id
        session['context_client_id'], session['access_client_id'] = client_id, client_id
    with connect() as db:
        user = db.execute('''SELECT u.id,u.active,i.id AS identity_id,i.provider
            FROM users u JOIN user_identities i ON i.user_id=u.id
            WHERE u.id=? AND i.id=? AND u.active=1''',(user_id,identity_id)).fetchone()
    if not user:
        session.clear(); abort(403)
    return user

def user_contexts(user_id):
    """Return direct memberships and one-hop delegated contexts; never traverse delegates."""
    contexts=[]
    with connect() as db:
        direct=db.execute('''SELECT c.id AS context_client_id,c.id AS access_client_id,c.name,
            0 AS delegated,'' AS access_name FROM user_client_memberships m
            JOIN clients c ON c.id=m.client_id AND c.active=1
            WHERE m.user_id=? AND m.active=1 ORDER BY c.name COLLATE NOCASE''',(user_id,)).fetchall()
        contexts.extend(dict(row) for row in direct)
        delegated=db.execute('''SELECT DISTINCT owner.id AS context_client_id,
            recipient.id AS access_client_id,owner.name,1 AS delegated,recipient.name AS access_name
            FROM user_client_memberships m
            JOIN clients recipient ON recipient.id=m.client_id AND recipient.active=1
            JOIN user_client_module_permissions up ON up.user_id=m.user_id AND up.client_id=m.client_id AND up.can_view=1
            JOIN client_delegations d ON d.delegate_client_id=m.client_id AND d.module=up.module AND d.can_view=1
            JOIN clients owner ON owner.id=d.owner_client_id AND owner.active=1
            WHERE m.user_id=? AND m.active=1 ORDER BY owner.name COLLATE NOCASE''',(user_id,)).fetchall()
        seen={(item['context_client_id'],item['access_client_id']) for item in contexts}
        for row in delegated:
            item=dict(row); key=(item['context_client_id'],item['access_client_id'])
            if key not in seen:
                contexts.append(item); seen.add(key)
        ticket_delegated=db.execute('''SELECT DISTINCT owner.id AS context_client_id,
            recipient.id AS access_client_id,owner.name,1 AS delegated,recipient.name AS access_name
            FROM user_client_memberships m
            JOIN clients recipient ON recipient.id=m.client_id AND recipient.active=1
            JOIN user_client_ticket_permissions p ON p.user_id=m.user_id AND p.client_id=m.client_id AND p.can_view=1
            JOIN client_ticket_delegations d ON d.delegate_client_id=m.client_id AND d.can_view=1
            JOIN clients owner ON owner.id=d.owner_client_id AND owner.active=1
            WHERE m.user_id=? AND m.active=1 ORDER BY owner.name COLLATE NOCASE''',(user_id,)).fetchall()
        for row in ticket_delegated:
            item=dict(row); key=(item['context_client_id'],item['access_client_id'])
            if key not in seen:
                contexts.append(item); seen.add(key)
    return contexts

def current_account_context(required=True):
    user=current_user()
    owner_id=session.get('context_client_id') or session.get('client_id')
    access_id=session.get('access_client_id') or owner_id
    if not owner_id or not access_id:
        if required: abort(403)
        return None
    matches=[item for item in user_contexts(user['id'])
             if item['context_client_id']==owner_id and item['access_client_id']==access_id]
    if not matches:
        session.pop('context_client_id',None); session.pop('access_client_id',None); session.pop('client_id',None)
        if required: abort(403)
        return None
    with connect() as db:
        client=db.execute('SELECT * FROM clients WHERE id=? AND active=1',(owner_id,)).fetchone()
        access=db.execute('SELECT * FROM clients WHERE id=? AND active=1',(access_id,)).fetchone()
    version=session.get('client_version')
    if version is not None and client and client['session_version']!=version:
        # Preserve the previous revocation contract: account-level version
        # changes invalidate the signed-in session, not just its selector.
        session.clear()
        abort(403)
    if not client or not access:
        session.pop('context_client_id',None); session.pop('access_client_id',None); session.pop('client_id',None)
        if required: abort(403)
        return None
    return {'user_id':user['id'],'client':client,'access_client_id':access_id,
            'access_client':access,'delegated':bool(matches[0]['delegated'])}

def current_client():
    context=current_account_context()
    return context['client']

def set_user_context(user_id, context_client_id, access_client_id):
    if session.get('user_id') != user_id:
        abort(403)
    previous_context = (session.get('context_client_id') or session.get('client_id'),
                        session.get('access_client_id') or session.get('client_id'))
    match=next((item for item in user_contexts(user_id)
                if item['context_client_id']==context_client_id and item['access_client_id']==access_client_id),None)
    if not match:
        abort(403)
    with connect() as db:
        owner=db.execute('SELECT id,session_version FROM clients WHERE id=? AND active=1',(context_client_id,)).fetchone()
    if not owner: abort(403)
    session['context_client_id']=context_client_id
    session['access_client_id']=access_client_id
    session['client_id']=context_client_id
    session['client_version']=owner['session_version']
    if previous_context != (context_client_id, access_client_id):
        lifecycle = current_app.extensions.get('47flare.core.sessions')
        rotate = getattr(lifecycle, 'rotate_csrf', None)
        if callable(rotate):
            rotate()
    return match

def bind_google(user):
    email = str(user.get('email', '')).strip().lower()
    sub = user.get('sub')
    domain = email.rsplit('@', 1)[-1] if '@' in email else ''
    if not sub or user.get('email_verified') is not True or not (domain in ('gmail.com','googlemail.com') or user.get('hd','').lower() == domain):
        return None
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        identity=db.execute("SELECT id,user_id FROM user_identities WHERE provider='google' AND subject=?",(sub,)).fetchone()
        if identity:
            db.execute('UPDATE user_identities SET email=?,last_seen_at=? WHERE id=?',(email,datetime.now(timezone.utc).isoformat(),identity['id']))
            if not db.execute('SELECT 1 FROM users WHERE id=? AND active=1',(identity['user_id'],)).fetchone():
                return None
            return {'user_id':identity['user_id'],'identity_id':identity['id']}
        invite=db.execute('''SELECT e.user_id,u.active FROM user_email_invites e
            JOIN users u ON u.id=e.user_id WHERE e.email=? AND e.claimed_at IS NULL''',(email,)).fetchone()
        if invite:
            if not invite['active']:
                return None
            primary=db.execute('SELECT id,google_sub FROM clients WHERE email=? AND active=1',(email,)).fetchone()
            if primary and primary['google_sub'] and not secrets.compare_digest(primary['google_sub'],sub):
                return None
            now=datetime.now(timezone.utc).isoformat()
            identity_id=uuid.uuid4().hex
            try:
                db.execute("INSERT INTO user_identities(id,user_id,provider,subject,email,created_at,last_seen_at) VALUES(?,?,'google',?,?,?,?)",
                           (identity_id,invite['user_id'],sub,email,now,now))
            except sqlite3.IntegrityError:
                return None
            db.execute('UPDATE user_email_invites SET claimed_at=? WHERE user_id=? AND email=? AND claimed_at IS NULL',
                       (now,invite['user_id'],email))
            primary_id=primary['id'] if primary else None
            if primary and not primary['google_sub']:
                db.execute('UPDATE clients SET google_sub=? WHERE id=?',(sub,primary['id']))
                db.execute('''INSERT OR IGNORE INTO user_client_module_permissions
                    (user_id,client_id,module,can_view,can_manage,updated_at,updated_by)
                    SELECT ?,client_id,module,can_view,can_manage,updated_at,'legacy-migration'
                    FROM client_module_permissions WHERE client_id=?''',(invite['user_id'],primary['id']))
            db.execute('''INSERT INTO user_access_audit(created_at,actor,action,user_id,client_id)
                VALUES(?,'google-login','identity_claimed',?,?)''',(now,invite['user_id'],primary_id))
            return {'user_id':invite['user_id'],'identity_id':identity_id}
        client=db.execute('SELECT * FROM clients WHERE email=? AND active=1',(email,)).fetchone()
        if not client or (client['google_sub'] and not secrets.compare_digest(client['google_sub'],sub)):
            return None
        now=datetime.now(timezone.utc).isoformat()
        user_id,identity_id=uuid.uuid4().hex,uuid.uuid4().hex
        try:
            db.execute('INSERT INTO users(id,active,created_at) VALUES(?,1,?)',(user_id,now))
            db.execute("INSERT INTO user_identities(id,user_id,provider,subject,email,created_at,last_seen_at) VALUES(?,?,'google',?,?,?,?)",
                       (identity_id,user_id,sub,email,now,now))
            if not client['google_sub']:
                db.execute('UPDATE clients SET google_sub=? WHERE id=?',(sub,client['id']))
            db.execute('''INSERT INTO user_client_memberships(user_id,client_id,active,created_at,created_by)
                VALUES(?,?,?,?, 'google-first-login')''',(user_id,client['id'],int(client['active']),now))
            db.execute('''INSERT OR IGNORE INTO user_client_module_permissions
                (user_id,client_id,module,can_view,can_manage,updated_at,updated_by)
                SELECT ?,client_id,module,can_view,can_manage,updated_at,'legacy-migration'
                FROM client_module_permissions WHERE client_id=?''',(user_id,client['id']))
            db.execute('''INSERT INTO user_access_audit(created_at,actor,action,user_id,client_id)
                VALUES(?, 'google-first-login', 'membership_created', ?, ?)''',(now,user_id,client['id']))
        except sqlite3.IntegrityError:
            return None
        return {'user_id':user_id,'identity_id':identity_id}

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
        member_rows=db.execute('''SELECT m.user_id,m.active,GROUP_CONCAT(DISTINCT COALESCE(i.email,e.email)) AS emails,
            COUNT(DISTINCT i.id) AS identity_count
            FROM user_client_memberships m LEFT JOIN user_identities i ON i.user_id=m.user_id
            LEFT JOIN user_email_invites e ON e.user_id=m.user_id AND e.claimed_at IS NULL
            WHERE m.client_id=? GROUP BY m.user_id,m.active ORDER BY emails COLLATE NOCASE''',(client_id,)).fetchall()
        member_permissions={}
        for member in member_rows:
            member_permissions[member['user_id']]={**{module:{'view':False,'manage':False} for module in CLIENT_MODULES},
                'tickets':{'view':False,'manage':False}}
        for grant in db.execute('SELECT user_id,module,can_view,can_manage FROM user_client_module_permissions WHERE client_id=?',(client_id,)):
            if grant['user_id'] in member_permissions:
                member_permissions[grant['user_id']][grant['module']]={'view':bool(grant['can_view'] or grant['can_manage']),'manage':bool(grant['can_manage'])}
        for grant in db.execute('SELECT user_id,can_view,can_manage FROM user_client_ticket_permissions WHERE client_id=?',(client_id,)):
            if grant['user_id'] in member_permissions:
                member_permissions[grant['user_id']]['tickets']={'view':bool(grant['can_view'] or grant['can_manage']),'manage':bool(grant['can_manage'])}
        available_users=db.execute('''SELECT u.id,GROUP_CONCAT(DISTINCT COALESCE(i.email,e.email)) AS emails
            FROM users u LEFT JOIN user_identities i ON i.user_id=u.id
            LEFT JOIN user_email_invites e ON e.user_id=u.id AND e.claimed_at IS NULL
            LEFT JOIN user_client_memberships m ON m.user_id=u.id AND m.client_id=? AND m.active=1
            WHERE u.active=1 AND m.user_id IS NULL AND (i.email IS NOT NULL OR e.email IS NOT NULL)
            GROUP BY u.id ORDER BY emails COLLATE NOCASE''',(client_id,)).fetchall()
        delegation_rows=db.execute('''SELECT d.delegate_client_id,c.name,d.module,d.can_view,d.can_manage
            FROM client_delegations d JOIN clients c ON c.id=d.delegate_client_id
            WHERE d.owner_client_id=? ORDER BY c.name COLLATE NOCASE''',(client_id,)).fetchall()
        delegations={}
        for row in delegation_rows:
            item=delegations.setdefault(row['delegate_client_id'],{'name':row['name'],'permissions':{m:{'view':False,'manage':False} for m in CLIENT_MODULES}})
            item['permissions'][row['module']]={'view':bool(row['can_view'] or row['can_manage']),'manage':bool(row['can_manage'])}
        for item in delegations.values():
            item['permissions']['tickets']={'view':False,'manage':False}
        for row in db.execute('''SELECT d.delegate_client_id,c.name,d.can_view,d.can_manage
            FROM client_ticket_delegations d JOIN clients c ON c.id=d.delegate_client_id
            WHERE d.owner_client_id=?''',(client_id,)):
            item=delegations.setdefault(row['delegate_client_id'],{'name':row['name'],'permissions':{
                **{m:{'view':False,'manage':False} for m in CLIENT_MODULES},'tickets':{'view':False,'manage':False}}})
            item['permissions']['tickets']={'view':bool(row['can_view'] or row['can_manage']),'manage':bool(row['can_manage'])}
        delegate_clients=db.execute('SELECT id,name FROM clients WHERE active=1 AND id<>? ORDER BY name COLLATE NOCASE',(client_id,)).fetchall()
    selected={}
    for row in services: selected.setdefault(row['domain'],[]).append(row['service'])
    live=monitor()
    choices=[] if live is None else [v for k,v in live.items() if k not in occupied and all(k!=r['domain'] for r in rows)]
    return render_template('client_edit.html', client=client, assignments=rows, selected=selected, choices=choices,
        monitor_unavailable=live is None, service_names=SERVICES, permission_modules={**CLIENT_MODULES,'tickets':'Tickets'},
        memberships=member_rows,member_permissions=member_permissions,available_users=available_users,
        delegations=delegations,delegate_clients=delegate_clients,csrf=session['csrf'])

@bp.post('/dashboard/clients/<client_id>/permissions')
def update_client_permissions(client_id):
    admin_required(); csrf_required()
    abort(410)

@bp.post('/dashboard/clients/<client_id>/memberships')
def add_client_membership(client_id):
    admin_required(); csrf_required()
    user_id=request.form.get('user_id','').strip()
    email=request.form.get('email','').strip().lower()
    if user_id and not re.fullmatch(r'[0-9a-f]{32}',user_id): abort(400)
    if not user_id and (not email or len(email)>254 or not EMAIL_RE.fullmatch(email)): abort(400)
    if user_id and email: abort(400)
    now=datetime.now(timezone.utc).isoformat()
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not db.execute('SELECT 1 FROM clients WHERE id=?',(client_id,)).fetchone(): abort(404)
        invite_created=False
        if not user_id:
            registered=db.execute('''SELECT DISTINCT u.id FROM users u JOIN user_identities i ON i.user_id=u.id
                WHERE u.active=1 AND lower(i.email)=? ORDER BY u.id''',(email,)).fetchall()
            invite=db.execute('''SELECT DISTINCT u.id FROM users u JOIN user_email_invites e ON e.user_id=u.id
                WHERE u.active=1 AND e.email=? ORDER BY u.id''',(email,)).fetchall()
            if len(registered)>1 or len(invite)>1 or (registered and invite and registered[0]['id']!=invite[0]['id']):
                abort(409)
            existing=registered[0] if registered else (invite[0] if invite else None)
            if existing:
                user_id=existing['id']
            else:
                user_id=uuid.uuid4().hex
                db.execute('INSERT INTO users(id,active,created_at) VALUES(?,1,?)',(user_id,now))
                db.execute('INSERT INTO user_email_invites(user_id,email,created_at,created_by) VALUES(?,?,?,\'superadmin\')',
                           (user_id,email,now))
                invite_created=True
        if not db.execute('SELECT 1 FROM users WHERE id=? AND active=1',(user_id,)).fetchone(): abort(404)
        old=db.execute('SELECT active FROM user_client_memberships WHERE user_id=? AND client_id=?',(user_id,client_id)).fetchone()
        if old and old['active'] and not invite_created:
            return redirect('/dashboard/clients/'+client_id+'#users',code=303)
        db.execute('''INSERT INTO user_client_memberships(user_id,client_id,active,created_at,created_by,revoked_at)
            VALUES(?,?,1,?,'superadmin',NULL) ON CONFLICT(user_id,client_id) DO UPDATE SET active=1,revoked_at=NULL''',
            (user_id,client_id,now))
        db.execute('''INSERT INTO user_access_audit(created_at,actor,action,user_id,client_id)
            VALUES(?,'superadmin',?,?,?)''',(now,'membership_restored' if old and not old['active'] else 'membership_added',user_id,client_id))
        if invite_created:
            db.execute('''INSERT INTO user_access_audit(created_at,actor,action,user_id,client_id)
                VALUES(?,'superadmin','invitation_created',?,?)''',(now,user_id,client_id))
    return redirect('/dashboard/clients/'+client_id+'#users',code=303)

@bp.post('/dashboard/clients/<client_id>/memberships/<user_id>/revoke')
def revoke_client_membership(client_id,user_id):
    admin_required(); csrf_required()
    now=datetime.now(timezone.utc).isoformat()
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        changed=db.execute('UPDATE user_client_memberships SET active=0,revoked_at=? WHERE client_id=? AND user_id=? AND active=1',(now,client_id,user_id)).rowcount
        if not changed: abort(404)
        db.execute('''INSERT INTO user_access_audit(created_at,actor,action,user_id,client_id)
            VALUES(?,'superadmin','membership_revoked',?,?)''',(now,user_id,client_id))
    return redirect('/dashboard/clients/'+client_id+'#users',code=303)

@bp.post('/dashboard/clients/<client_id>/memberships/<user_id>/permissions')
def set_user_client_permissions(client_id,user_id):
    admin_required(); csrf_required()
    now=datetime.now(timezone.utc).isoformat()
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not db.execute('SELECT 1 FROM user_client_memberships WHERE client_id=? AND user_id=? AND active=1',(client_id,user_id)).fetchone(): abort(404)
        for module in CLIENT_MODULES:
            view='1' in request.form.getlist(module+'_view')
            manage='1' in request.form.getlist(module+'_manage')
            view=view or manage
            old=db.execute('SELECT can_view,can_manage FROM user_client_module_permissions WHERE user_id=? AND client_id=? AND module=?',(user_id,client_id,module)).fetchone()
            old_view,old_manage=(int(old['can_view']),int(old['can_manage'])) if old else (0,0)
            if (old_view,old_manage)==(int(view),int(manage)): continue
            db.execute('''INSERT INTO user_client_module_permissions(user_id,client_id,module,can_view,can_manage,updated_at,updated_by)
                VALUES(?,?,?,?,?,?,?) ON CONFLICT(user_id,client_id,module) DO UPDATE SET can_view=excluded.can_view,
                can_manage=excluded.can_manage,updated_at=excluded.updated_at,updated_by=excluded.updated_by''',
                (user_id,client_id,module,int(view),int(manage),now,'superadmin'))
            db.execute('''INSERT INTO user_access_audit(created_at,actor,action,user_id,client_id,module,old_view,old_manage,new_view,new_manage)
                VALUES(?,'superadmin','permission_changed',?,?,?,?,?,?,?)''',
                (now,user_id,client_id,module,old_view,old_manage,int(view),int(manage)))
        view='1' in request.form.getlist('tickets_view')
        manage='1' in request.form.getlist('tickets_manage')
        view=view or manage
        old=db.execute('SELECT can_view,can_manage FROM user_client_ticket_permissions WHERE user_id=? AND client_id=?',(user_id,client_id)).fetchone()
        old_view,old_manage=(int(old['can_view']),int(old['can_manage'])) if old else (0,0)
        if (old_view,old_manage)!=(int(view),int(manage)):
            db.execute('''INSERT INTO user_client_ticket_permissions(user_id,client_id,can_view,can_manage,updated_at,updated_by)
                VALUES(?,?,?,?,?,'superadmin') ON CONFLICT(user_id,client_id) DO UPDATE SET can_view=excluded.can_view,
                can_manage=excluded.can_manage,updated_at=excluded.updated_at,updated_by=excluded.updated_by''',
                (user_id,client_id,int(view),int(manage),now))
            db.execute('''INSERT INTO user_access_audit(created_at,actor,action,user_id,client_id,module,old_view,old_manage,new_view,new_manage)
                VALUES(?,'superadmin','permission_changed',?,?,'tickets',?,?,?,?)''',
                (now,user_id,client_id,old_view,old_manage,int(view),int(manage)))
    return redirect('/dashboard/clients/'+client_id+'#users',code=303)

@bp.post('/dashboard/clients/<client_id>/delegations')
@bp.post('/dashboard/clients/<client_id>/delegations/<delegate_id>')
def update_client_delegation(client_id,delegate_id=None):
    admin_required(); csrf_required()
    delegate_id=delegate_id or request.form.get('delegate_client_id','')
    if client_id==delegate_id: abort(400)
    now=datetime.now(timezone.utc).isoformat()
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not db.execute('SELECT 1 FROM clients WHERE id=?',(client_id,)).fetchone() or not db.execute('SELECT 1 FROM clients WHERE id=? AND active=1',(delegate_id,)).fetchone(): abort(404)
        for module in CLIENT_MODULES:
            view='1' in request.form.getlist(module+'_view')
            manage='1' in request.form.getlist(module+'_manage')
            view=view or manage
            old=db.execute('SELECT can_view,can_manage FROM client_delegations WHERE owner_client_id=? AND delegate_client_id=? AND module=?',(client_id,delegate_id,module)).fetchone()
            old_view,old_manage=(int(old['can_view']),int(old['can_manage'])) if old else (0,0)
            if (old_view,old_manage)==(int(view),int(manage)): continue
            db.execute('''INSERT INTO client_delegations(owner_client_id,delegate_client_id,module,can_view,can_manage,granted_at,granted_by,updated_at,updated_by)
                VALUES(?,?,?,?,? ,?,'superadmin',?,'superadmin') ON CONFLICT(owner_client_id,delegate_client_id,module) DO UPDATE SET
                can_view=excluded.can_view,can_manage=excluded.can_manage,updated_at=excluded.updated_at,updated_by=excluded.updated_by''',
                (client_id,delegate_id,module,int(view),int(manage),now,now))
            db.execute('''INSERT INTO user_access_audit(created_at,actor,action,client_id,related_client_id,module,old_view,old_manage,new_view,new_manage)
                VALUES(?,'superadmin','delegation_changed',?,?,?,?,?,?,?)''',
                (now,client_id,delegate_id,module,old_view,old_manage,int(view),int(manage)))
        view='1' in request.form.getlist('tickets_view')
        manage='1' in request.form.getlist('tickets_manage')
        view=view or manage
        old=db.execute('SELECT can_view,can_manage FROM client_ticket_delegations WHERE owner_client_id=? AND delegate_client_id=?',
                       (client_id,delegate_id)).fetchone()
        old_view,old_manage=(int(old['can_view']),int(old['can_manage'])) if old else (0,0)
        if (old_view,old_manage)!=(int(view),int(manage)):
            db.execute('''INSERT INTO client_ticket_delegations(owner_client_id,delegate_client_id,can_view,can_manage,updated_at,updated_by)
                VALUES(?,?,?,?,?,'superadmin') ON CONFLICT(owner_client_id,delegate_client_id) DO UPDATE SET can_view=excluded.can_view,
                can_manage=excluded.can_manage,updated_at=excluded.updated_at,updated_by=excluded.updated_by''',
                (client_id,delegate_id,int(view),int(manage),now))
            db.execute('''INSERT INTO user_access_audit(created_at,actor,action,client_id,related_client_id,module,old_view,old_manage,new_view,new_manage)
                VALUES(?,'superadmin','delegation_changed',?,?,'tickets',?,?,?,?)''',
                (now,client_id,delegate_id,old_view,old_manage,int(view),int(manage)))
    return redirect('/dashboard/clients/'+client_id+'#delegations',code=303)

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
    """Expose only modules granted to this user in the selected account context."""
    context=current_account_context(required=False)
    if not context or (client_id and context['client']['id']!=client_id):
        return []
    return [(CLIENT_MODULES[module], path) for module,path in CLIENT_MODULE_LINKS
            if current_client_has_permission(module,'view') and client_module_has_resources(context['client']['id'],module)]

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

@portal_bp.get('/dashboard/client/')
def client_dashboard():
    if not (session.get('user_id') or session.get('client_id')):
        return redirect('/dashboard/client/login')
    user=current_user()
    context=current_account_context(required=False)
    if not context:
        return redirect('/dashboard/select-account')
    client=context['client']; rows,services=client_resources(client)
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

@portal_bp.get('/dashboard/select-account')
def select_account_page():
    if session.get('admin_sub'):
        return redirect('/dashboard/')
    user=current_user()
    contexts=user_contexts(user['id'])
    if not contexts:
        abort(403)
    return render_template('client_select_account.html',contexts=contexts,
                           selected=current_account_context(required=False),csrf=session['csrf'])

@portal_bp.post('/dashboard/select-account')
def select_account():
    if session.get('admin_sub'):
        abort(403)
    csrf_required()
    user=current_user()
    context_id=request.form.get('context_client_id','')
    access_id=request.form.get('access_client_id','')
    selected=set_user_context(user['id'],context_id,access_id)
    target=session.pop('context_target','/dashboard/client/')
    if not (target=='/dashboard/client/' or re.fullmatch(r'/dashboard/client/incidents/[0-9a-f]{32}',target)):
        target='/dashboard/client/'
    return redirect(target,code=303)

@portal_bp.get('/dashboard/client/history')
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

@portal_bp.get('/dashboard/client/incidents/<incident_id>')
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
