"""Isolated laboratory mailbox creation; never connects to Stalwart."""
import os
import sqlite3
import uuid
from datetime import datetime, timezone

import clients
from flask import current_app


class LabError(Exception):
    pass


class SimulatedProvider:
    def __init__(self):
        self.accounts = {}
        self.fail = False
        self.timeout_after_write = False

    def create(self, address, quota):
        if self.fail:
            raise LabError('provider_rejected')
        if address in self.accounts:
            raise LabError('already_exists')
        self.accounts[address] = quota
        if self.timeout_after_write:
            raise TimeoutError()

    def read(self, address):
        return self.accounts.get(address)


def lab_only():
    if os.environ.get('FLAREBO_LAB') != '1' or not current_app.testing:
        raise LabError('laboratory_only')

def guard(provider):
    lab_only()
    if type(provider) is not SimulatedProvider:
        raise LabError('laboratory_only')


def now():
    return datetime.now(timezone.utc).isoformat()


def initialise():
    lab_only()
    with clients.connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS lab_mail_limits (
            client_id TEXT PRIMARY KEY REFERENCES clients(id), max_domains INTEGER NOT NULL CHECK(max_domains>=0),
            max_accounts INTEGER NOT NULL CHECK(max_accounts>=0), total_bytes INTEGER NOT NULL CHECK(total_bytes>=0));
        CREATE TABLE IF NOT EXISTS lab_mail_operations (
            id TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES clients(id), idem_key TEXT NOT NULL,
            address TEXT NOT NULL COLLATE NOCASE, domain TEXT NOT NULL, quota INTEGER NOT NULL CHECK(quota>=0),
            state TEXT NOT NULL CHECK(state IN ('pending','confirmed','failed','uncertain')),
            created_at TEXT NOT NULL, UNIQUE(client_id,idem_key));
        CREATE UNIQUE INDEX IF NOT EXISTS lab_mail_active_address ON lab_mail_operations(address)
            WHERE state IN ('pending','uncertain','confirmed');
        CREATE TABLE IF NOT EXISTS lab_mail_operation_audit (
            id INTEGER PRIMARY KEY, operation_id TEXT NOT NULL, state TEXT NOT NULL, at TEXT NOT NULL);
        ''')


def authorised(db, client_id, domain):
    return db.execute('''SELECT 1 FROM clients c JOIN assignments a ON a.client_id=c.id
        JOIN assignment_services s ON s.domain=a.domain AND s.service='email'
        JOIN email_domains d ON d.domain=a.domain AND d.client_id=c.id
        WHERE c.id=? AND c.active=1 AND a.domain=?''', (client_id,domain)).fetchone() is not None


def set_limits(client_id, max_domains, max_accounts, total_bytes):
    lab_only()
    if any(type(x) is not int or x < 0 for x in (max_domains,max_accounts,total_bytes)):
        raise LabError('invalid_limits')
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('''INSERT INTO lab_mail_limits VALUES(?,?,?,?) ON CONFLICT(client_id)
            DO UPDATE SET max_domains=excluded.max_domains,max_accounts=excluded.max_accounts,total_bytes=excluded.total_bytes''',
            (client_id,max_domains,max_accounts,total_bytes))


def create_account(provider, client_id, address, domain, quota, idem_key):
    guard(provider)
    import email_manager as email
    if (not isinstance(address,str) or not email.EMAIL.fullmatch(address) or not email.DOMAIN.fullmatch(domain)
            or address.rsplit('@',1)[1] != domain or type(quota) is not int or quota <= 0
            or not isinstance(idem_key,str) or not 1 <= len(idem_key) <= 100):
        raise LabError('invalid_input')
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not authorised(db,client_id,domain): raise LabError('forbidden')
        prior=db.execute('SELECT * FROM lab_mail_operations WHERE client_id=? AND idem_key=?',(client_id,idem_key)).fetchone()
        if prior:
            if (prior['address'],prior['domain'],prior['quota']) != (address,domain,quota): raise LabError('idempotency_conflict')
            return dict(prior)
        limit=db.execute('SELECT * FROM lab_mail_limits WHERE client_id=?',(client_id,)).fetchone()
        if not limit: raise LabError('no_limits')
        domains=db.execute("SELECT COUNT(*) FROM assignments a JOIN assignment_services s ON s.domain=a.domain AND s.service='email' WHERE a.client_id=?",(client_id,)).fetchone()[0]
        local=db.execute('SELECT COUNT(*),COALESCE(SUM(quota_bytes),0) FROM email_accounts WHERE client_id=?',(client_id,)).fetchone()
        pending=db.execute("SELECT COUNT(*),COALESCE(SUM(quota),0) FROM lab_mail_operations WHERE client_id=? AND state IN ('pending','uncertain')",(client_id,)).fetchone()
        if domains>limit['max_domains'] or local[0]+pending[0]+1>limit['max_accounts'] or local[1]+pending[1]+quota>limit['total_bytes']:
            raise LabError('limit_exceeded')
        if db.execute('SELECT 1 FROM email_accounts WHERE address=? COLLATE NOCASE',(address,)).fetchone(): raise LabError('already_exists')
        ident=uuid.uuid4().hex
        try:
            db.execute('INSERT INTO lab_mail_operations VALUES(?,?,?,?,?,?,?,?)',(ident,client_id,idem_key,address,domain,quota,'pending',now()))
        except sqlite3.IntegrityError as exc:
            raise LabError('already_exists') from exc
        db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'pending',now()))
    try:
        provider.create(address,quota)
    except TimeoutError:
        return finish(ident,'uncertain')
    except LabError:
        return finish(ident,'failed')
    return reconcile(provider,ident)


def finish(ident, state):
    lab_only()
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        changed=db.execute("UPDATE lab_mail_operations SET state=? WHERE id=? AND state IN ('pending','uncertain')",(state,ident)).rowcount
        if changed: db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,state,now()))
        return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())


def reconcile(provider, ident):
    guard(provider)
    with clients.connect() as db:
        op=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
        if not op: raise LabError('not_found')
        if op['state'] in ('confirmed','failed'): return dict(op)
    try:
        observed=provider.read(op['address'])
    except Exception:
        return finish(ident,'uncertain')
    if observed != op['quota']:
        return finish(ident,'uncertain')
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        fresh=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
        if fresh['state'] in ('confirmed','failed'): return dict(fresh)
        if not authorised(db,fresh['client_id'],fresh['domain']):
            db.execute("UPDATE lab_mail_operations SET state='uncertain' WHERE id=?",(ident,))
            db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'uncertain',now()))
        else:
            db.execute("INSERT INTO email_accounts VALUES(?,?,?,?,'active',?,0,?)",(uuid.uuid4().hex,fresh['address'],fresh['domain'],fresh['client_id'],fresh['quota'],now()))
            db.execute("UPDATE lab_mail_operations SET state='confirmed' WHERE id=?",(ident,))
            db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'confirmed',now()))
        return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
