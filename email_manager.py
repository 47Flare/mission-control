"""Laboratory email catalogue and a deliberately non-networked Stalwart adapter."""
import re
import os
import sqlite3
from datetime import datetime, timedelta, timezone

from flask import Blueprint, abort, current_app, redirect, render_template, request, session

import clients

bp = Blueprint('email_manager', __name__)
DOMAIN = re.compile(r'(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})\Z')
LOCAL = re.compile(r'[a-z0-9][a-z0-9._+-]{0,63}\Z')
EMAIL = re.compile(r'[a-z0-9][a-z0-9._+-]{0,63}@[a-z0-9.-]+\Z')
ID = re.compile(r'[0-9a-f]{32}\Z')
MAX_QUOTA = 10 * 1024 ** 3
OPERATIONS = frozenset(('create_domain', 'create_account', 'suspend_account', 'reactivate_account', 'delete_account'))

class EmailProviderError(Exception): pass

class StalwartAdapter:
    """Future API boundary. Implementations receive only enumerated operations and metadata."""
    def execute(self, operation, payload):
        if operation not in OPERATIONS:
            raise ValueError('unsupported operation')
        raise EmailProviderError('Email provider is not configured')

class SimulatedStalwartAdapter(StalwartAdapter):
    """Fixture-only provider; never opens a connection or stores a password."""
    def __init__(self): self.calls=[]; self.fail=False
    def execute(self, operation, payload):
        if operation not in OPERATIONS: raise ValueError('unsupported operation')
        if self.fail: raise EmailProviderError('Simulated provider error')
        self.calls.append((operation, dict(payload)))
        return {'operation':operation, 'accepted':True}

def stamp(): return datetime.now(timezone.utc).isoformat()
def adapter():
    # No externally configured provider may be called by this unreconciled module.
    # FLAREBO_LAB alone never enables execution.
    return StalwartAdapter()

def writes_disabled():
    return render_template('email_error.html', message='Operações de email desativadas: falta confirmação e reconciliação do fornecedor.', csrf=session['csrf']), 503

def initialise():
    with clients.connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS email_domains (
          domain TEXT PRIMARY KEY, client_id TEXT REFERENCES clients(id), state TEXT NOT NULL CHECK(state IN ('active','suspended')), quota_bytes INTEGER NOT NULL CHECK(quota_bytes>=0), used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes>=0), observed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS email_accounts (
          id TEXT PRIMARY KEY, address TEXT NOT NULL UNIQUE COLLATE NOCASE, domain TEXT NOT NULL REFERENCES email_domains(domain) ON DELETE RESTRICT, client_id TEXT REFERENCES clients(id), state TEXT NOT NULL CHECK(state IN ('active','suspended','pending_delete')), quota_bytes INTEGER NOT NULL CHECK(quota_bytes>=0), used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes>=0), observed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS email_aliases (
          source TEXT PRIMARY KEY COLLATE NOCASE, account_id TEXT NOT NULL REFERENCES email_accounts(id) ON DELETE CASCADE, destination TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('alias','forward'))
        );
        CREATE TABLE IF NOT EXISTS email_audit (
          id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL, detail TEXT NOT NULL DEFAULT ''
        );
        CREATE TRIGGER IF NOT EXISTS email_owner_changed AFTER UPDATE OF client_id ON assignments WHEN OLD.client_id IS NOT NEW.client_id BEGIN UPDATE email_accounts SET client_id=NULL WHERE domain=OLD.domain; UPDATE email_domains SET client_id=NULL WHERE domain=OLD.domain; END;
        CREATE TRIGGER IF NOT EXISTS email_owner_removed AFTER DELETE ON assignments BEGIN UPDATE email_accounts SET client_id=NULL WHERE domain=OLD.domain; UPDATE email_domains SET client_id=NULL WHERE domain=OLD.domain; END;
        CREATE TRIGGER IF NOT EXISTS email_owner_added AFTER INSERT ON assignments BEGIN UPDATE email_accounts SET client_id=NULL WHERE domain=NEW.domain; UPDATE email_domains SET client_id=NULL WHERE domain=NEW.domain; END;
        ''')

def source_state(observed):
    try:
        value=datetime.fromisoformat(observed)
        if value.tzinfo is None or value>datetime.now(timezone.utc)+timedelta(minutes=1) or datetime.now(timezone.utc)-value>timedelta(hours=24): return 'stale'
    except (ValueError, TypeError): return 'stale'
    return 'available'

def audit(db, action, resource, detail=''):
    db.execute('INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)',(stamp(),'superadmin',action,resource,detail))

def validate_domain(value):
    value=value.strip().lower()
    if not DOMAIN.fullmatch(value): abort(400)
    return value

def validate_quota(value):
    if not re.fullmatch(r'\d{1,11}',value or ''): abort(400)
    quota=int(value)
    if quota>MAX_QUOTA: abort(400)
    return quota

def all_domains(q='', owner=''):
    with clients.connect() as db:
        rows=[dict(x) for x in db.execute('''SELECT d.*,c.name AS client_name,c.active AS client_active FROM email_domains d LEFT JOIN clients c ON c.id=d.client_id ORDER BY d.domain''')]
        counts={x['domain']:x['n'] for x in db.execute('SELECT domain,COUNT(*) AS n FROM email_accounts GROUP BY domain')}
    for row in rows: row['accounts']=counts.get(row['domain'],0);row['status']=source_state(row['observed_at'])
    return [x for x in rows if (not q or q in x['domain']) and (not owner or (owner=='assigned')==bool(x['client_id']))]

@bp.get('/dashboard/email')
def admin_list():
    clients.admin_required();q=request.args.get('q','').strip().lower();owner=request.args.get('owner','')
    if len(q)>100 or owner not in ('','assigned','unassigned'): abort(400)
    with clients.connect() as db: customer_rows=db.execute('SELECT id,name FROM clients WHERE active=1 ORDER BY name').fetchall()
    return render_template('email.html',domains=all_domains(q,owner),customers=customer_rows,q=q,owner=owner,csrf=session['csrf'],configured=not isinstance(adapter(),StalwartAdapter) or isinstance(adapter(),SimulatedStalwartAdapter))

@bp.post('/dashboard/email/domains')
def create_domain():
    clients.admin_required();clients.csrf_required();return writes_disabled()

@bp.get('/dashboard/email/<domain>')
def admin_domain(domain):
    clients.admin_required();domain=validate_domain(domain)
    with clients.connect() as db:
        row=db.execute('''SELECT d.*,c.name AS client_name FROM email_domains d LEFT JOIN clients c ON c.id=d.client_id WHERE d.domain=?''',(domain,)).fetchone()
        accounts=db.execute('SELECT * FROM email_accounts WHERE domain=? ORDER BY address',(domain,)).fetchall()
        aliases={x['id']:[] for x in accounts}
        for x in db.execute('SELECT * FROM email_aliases WHERE account_id IN (SELECT id FROM email_accounts WHERE domain=?) ORDER BY source',(domain,)): aliases.setdefault(x['account_id'],[]).append(x)
        audit_rows=db.execute("SELECT at,action,resource,detail FROM email_audit WHERE resource=? OR resource LIKE ? ORDER BY id DESC LIMIT 30",(domain,'%@'+domain)).fetchall()
    if not row: abort(404)
    return render_template('email_domain.html',row=dict(row),accounts=accounts,aliases=aliases,audit_rows=audit_rows,stale=source_state(row['observed_at'])!='available',csrf=session['csrf'])

@bp.post('/dashboard/email/<domain>/accounts')
def create_account(domain):
    clients.admin_required();clients.csrf_required();return writes_disabled()

@bp.post('/dashboard/email/accounts/<ident>')
def account_operation(ident):
    clients.admin_required();clients.csrf_required();return writes_disabled()

@bp.post('/dashboard/email/accounts/<ident>/aliases')
def add_alias(ident):
    clients.admin_required();clients.csrf_required();return writes_disabled()

def client_domains(client_id):
    with clients.connect() as db:
        rows=[dict(x) for x in db.execute('SELECT d.domain,d.quota_bytes,d.used_bytes,d.state,d.observed_at FROM email_domains d JOIN assignments x ON x.domain=d.domain AND x.client_id=d.client_id WHERE d.client_id=? ORDER BY d.domain',(client_id,))]
        accounts=[dict(x) for x in db.execute('''SELECT a.address,a.domain,a.state,a.quota_bytes,a.used_bytes,a.observed_at FROM email_accounts a JOIN email_domains d ON d.domain=a.domain JOIN assignments x ON x.domain=d.domain AND x.client_id=d.client_id WHERE a.client_id=? AND d.client_id=? ORDER BY a.address''',(client_id,client_id))]
    for row in rows: row['status']=source_state(row['observed_at'])
    for row in accounts: row['status']=source_state(row['observed_at'])
    return rows,accounts

@bp.get('/dashboard/client/email')
def client_list():
    client=clients.current_client(); domains,accounts=client_domains(client['id']);client=clients.current_client();now_domains,now_accounts=client_domains(client['id'])
    if {x['domain'] for x in domains}!={x['domain'] for x in now_domains} or {x['address'] for x in accounts}!={x['address'] for x in now_accounts}: abort(403)
    return render_template('client_email.html',domains=domains,accounts=accounts,csrf=session['csrf'])
