"""Transactional mailbox creation shared by the lab and locked Stalwart path."""
import os
import sqlite3
import uuid
from datetime import datetime, timezone

import clients
from flask import current_app, has_request_context, session


class LabError(Exception):
    pass


class SimulatedProvider:
    def __init__(self):
        self.accounts = {}
        self.domains = set()
        self.aliases = {}
        self.fail = False
        self.timeout_after_write = False
        self.password_changed = set()
        self.password_revision = {}
        self.password_receipts = {}
        self.fail_credential = False
        self.timeout_before_credential = False
        self.timeout_after_credential = False
        self.auth_failure = set()
        self.credential_configured = set()
        self._temporary_passwords = {}

    def create(self, address, quota):
        if self.fail:
            raise LabError('provider_rejected')
        if address in self.accounts or address in self.aliases:
            raise LabError('already_exists')
        self.accounts[address] = quota
        if self.timeout_after_write:
            raise TimeoutError()

    def read(self, address):
        return self.accounts.get(address)

    def set_password(self,address,password,operation_id=None):
        if self.fail_credential: raise LabError('credential_rejected')
        if self.timeout_before_credential: raise TimeoutError()
        self._temporary_passwords[address]=password
        self.credential_configured.add(address)
        if operation_id is not None:self.password_receipts[operation_id]=address
        if self.timeout_after_credential:raise TimeoutError()
        return {'state':'accepted'}

    def verify_mail_auth(self,address,password):
        return {protocol:('failed' if protocol in self.auth_failure else
            'verified' if address in self.credential_configured and self._temporary_passwords.get(address)==password else 'failed')
            for protocol in ('imap','smtp')}

    def clear_temporary_credential(self,address):
        self._temporary_passwords.pop(address,None)

    def apply(self, action, resource, value=None, operation_id=None):
        if self.fail: raise LabError('provider_rejected')
        if action == 'domain_create':
            if resource in self.domains: raise LabError('already_exists')
            self.domains.add(resource)
        elif action == 'account_delete': self.accounts.pop(resource, None)
        elif action == 'quota':
            if resource not in self.accounts: raise LabError('not_found')
            self.accounts[resource]=value
        elif action == 'password':
            self.password_changed.add(resource)
            self.password_revision[resource]=self.password_revision.get(resource,0)+1
            if operation_id is not None: self.password_receipts[operation_id]=resource
        elif action == 'alias':
            if resource in self.aliases or resource in self.accounts: raise LabError('already_exists')
            self.aliases[resource]=value
        elif action == 'alias_delete':
            if self.aliases.get(resource) != value or resource not in self.aliases: raise LabError('identity_mismatch')
            del self.aliases[resource]
        elif action == 'edit': self.accounts[resource]=value
        else: raise LabError('unsupported_operation')
        if self.timeout_after_write: raise TimeoutError()

    def read_password_revision(self,address):
        return self.password_revision.get(address,0)

    def read_password_receipt(self,operation_id):
        return self.password_receipts.get(operation_id)

    def read_domain(self,domain):
        return domain if domain in self.domains else None

    def read_alias(self,source):
        return self.aliases.get(source)


class StalwartOperationProvider:
    """Narrow adapter between this journal and the allowlisted Stalwart transport."""
    def __init__(self, adapter):
        import stalwart_write
        if type(adapter) is not stalwart_write.StalwartWriteAdapter:
            raise LabError('provider_not_allowed')
        self.adapter=adapter

    def create(self,address,quota,password=None):
        result=self.adapter.create_individual(address,quota,password=password)
        if not isinstance(result,dict) or result.get('state')!='confirmed' or type(result.get('id')) is not int:
            from stalwart_write import WriteUncertain
            raise WriteUncertain()
        return result

    def read(self,address):
        return self.adapter.read_individual_identity(address)

    def set_password(self,address,remote_id,password,operation_id=None):
        self.adapter.bind_credential_operation(operation_id)
        try:
            if self.adapter.add_password(address,remote_id,password).get('state')!='accepted_unverified':
                from stalwart_write import WriteUncertain
                raise WriteUncertain(remote_id=remote_id)
            return {'state':'accepted'}
        finally:
            self.adapter._credential_operation_id=None
            self.adapter._credential_principal_name=None

    def verify_mail_auth(self,address,password):
        return self.adapter.verify_mail_auth(address,password)


def lab_only():
    if os.environ.get('FLAREBO_LAB') != '1' or not current_app.testing:
        raise LabError('laboratory_only')

def guard(provider):
    if type(provider) is SimulatedProvider:
        lab_only()
        return
    if type(provider) is StalwartOperationProvider:
        import stalwart_write
        if current_app.testing:
            lab_only()
        if not stalwart_write.OPERATIONAL_WRITES_ENABLED:
            raise LabError('writes_disabled')
        return
    raise LabError('laboratory_only')


def now():
    return datetime.now(timezone.utc).isoformat()


def initialise_operations():
    """Create/migrate the shared transaction journal after email catalog tables exist."""
    with clients.connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS lab_mail_limits (
            client_id TEXT PRIMARY KEY REFERENCES clients(id), max_domains INTEGER NOT NULL CHECK(max_domains>=0),
            max_accounts INTEGER NOT NULL CHECK(max_accounts>=0), total_bytes INTEGER NOT NULL CHECK(total_bytes>=0));
        CREATE TABLE IF NOT EXISTS lab_mail_operations (
            id TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES clients(id), idem_key TEXT NOT NULL,
            address TEXT NOT NULL COLLATE NOCASE, domain TEXT NOT NULL, quota INTEGER NOT NULL CHECK(quota>=0),
            state TEXT NOT NULL CHECK(state IN ('pending','confirmed','failed','uncertain')),
            created_at TEXT NOT NULL, action TEXT NOT NULL DEFAULT 'create_account', desired TEXT NOT NULL DEFAULT '', remote_id TEXT, remote_name TEXT,
            resource_state TEXT NOT NULL DEFAULT 'unknown', credential_state TEXT NOT NULL DEFAULT 'not_started',
            imap_state TEXT NOT NULL DEFAULT 'not_tested', smtp_state TEXT NOT NULL DEFAULT 'not_tested',
            UNIQUE(client_id,idem_key));
        CREATE TABLE IF NOT EXISTS lab_mail_operation_audit (
            id INTEGER PRIMARY KEY, operation_id TEXT NOT NULL, state TEXT NOT NULL, at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS lab_mail_credential_attempts (
            id TEXT PRIMARY KEY, operation_id TEXT NOT NULL REFERENCES lab_mail_operations(id),
            client_id TEXT NOT NULL REFERENCES clients(id), idem_key TEXT NOT NULL,
            state TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(client_id,idem_key));
        CREATE TABLE IF NOT EXISTS lab_mail_aliases (
            source TEXT PRIMARY KEY COLLATE NOCASE, destination TEXT NOT NULL, client_id TEXT NOT NULL, domain TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS lab_mail_usage (
            account_id TEXT PRIMARY KEY REFERENCES email_accounts(id), used_bytes INTEGER NOT NULL CHECK(used_bytes>=0), observed_at TEXT NOT NULL);
        ''')
        cols={r['name'] for r in db.execute('PRAGMA table_info(lab_mail_operations)')}
        if 'action' not in cols: db.execute("ALTER TABLE lab_mail_operations ADD COLUMN action TEXT NOT NULL DEFAULT 'create_account'")
        if 'desired' not in cols: db.execute("ALTER TABLE lab_mail_operations ADD COLUMN desired TEXT NOT NULL DEFAULT ''")
        if 'remote_id' not in cols: db.execute('ALTER TABLE lab_mail_operations ADD COLUMN remote_id TEXT')
        if 'remote_name' not in cols: db.execute('ALTER TABLE lab_mail_operations ADD COLUMN remote_name TEXT')
        for column,default in (('resource_state','unknown'),('credential_state','not_started'),('imap_state','not_tested'),('smtp_state','not_tested')):
            if column not in cols: db.execute(f"ALTER TABLE lab_mail_operations ADD COLUMN {column} TEXT NOT NULL DEFAULT '{default}'")
        db.execute('DROP INDEX IF EXISTS lab_mail_active_address')
        db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS lab_mail_active_account_address ON lab_mail_operations(address)
            WHERE action='create_account' AND state IN ('pending','uncertain','confirmed')""")
        db.execute('DROP INDEX IF EXISTS lab_mail_active_alias_source')
        db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS lab_mail_active_alias_source ON lab_mail_operations(address)
            WHERE action IN ('alias_create','alias_delete') AND state IN ('pending','uncertain')""")


def initialise():
    lab_only()
    initialise_operations()


def authorised(db, client_id, domain):
    query='''SELECT c.google_sub,c.session_version FROM clients c JOIN assignments a ON a.client_id=c.id
        JOIN assignment_services s ON s.domain=a.domain AND s.service='email'
        JOIN email_domains d ON d.domain=a.domain AND d.client_id=c.id
        WHERE c.id=? AND c.active=1 AND a.domain=?'''
    row=db.execute(query,(client_id,domain)).fetchone()
    if not row: return False
    # Reconciliation and write authorization must have a live Core actor.
    # Background callers without a current authenticated context fail closed.
    if not has_request_context():
        return False
    if not session.get('admin_sub'):
        owner_id=session.get('context_client_id') or session.get('client_id')
        access_id=session.get('access_client_id') or owner_id
        if owner_id != client_id or session.get('client_id') != client_id:
            return False
        version=session.get('client_version')
        if version is not None and (type(version) is not int or version != row['session_version']):
            return False

        user_id=session.get('user_id')
        identity_id=session.get('identity_id')
        if user_id:
            # Match Core's current_user contract: the identity must still belong
            # to an active user. The permission helper below checks live
            # membership, individual module grants, and one-hop delegation.
            identity=db.execute('''SELECT 1 FROM users u JOIN user_identities i ON i.user_id=u.id
                WHERE u.id=? AND i.id=? AND u.active=1''',(user_id,identity_id)).fetchone()
            if not identity:
                return False
        else:
            # Signed legacy sessions are upgraded by Core from their Google
            # subject. Resolve the same identity here without trusting the
            # session's client selector as an authorization grant.
            subject=session.get('client_sub')
            if (session.get('client_id') != client_id or subject != row['google_sub']
                    or type(session.get('client_version')) is not int
                    or session['client_version'] != row['session_version']):
                return False
            identity=db.execute('''SELECT i.user_id FROM user_identities i JOIN users u ON u.id=i.user_id AND u.active=1
                WHERE i.provider='google' AND i.subject=?''',(subject,)).fetchone()
            if not identity:
                return False
            user_id=identity['user_id']

        if not isinstance(access_id,str) or not clients.user_module_allowed(
                db,user_id,client_id,access_id,'email','manage'):
            return False
    return True


def set_limits(client_id, max_domains, max_accounts, total_bytes):
    lab_only()
    if any(type(x) is not int or x < 0 for x in (max_domains,max_accounts,total_bytes)):
        raise LabError('invalid_limits')
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        allocated=db.execute('SELECT COUNT(*),COALESCE(SUM(quota_bytes),0) FROM email_accounts WHERE client_id=?',(client_id,)).fetchone()
        pending=db.execute("SELECT COUNT(*),COALESCE(SUM(quota),0) FROM lab_mail_operations WHERE client_id=? AND action='create_account' AND state IN ('pending','uncertain')",(client_id,)).fetchone()
        reserved=db.execute("SELECT COALESCE(SUM(quota),0) FROM lab_mail_operations WHERE client_id=? AND action='quota' AND state IN ('pending','uncertain')",(client_id,)).fetchone()[0]
        assigned=db.execute("SELECT COUNT(*) FROM assignments a JOIN assignment_services s ON s.domain=a.domain AND s.service='email' WHERE a.client_id=?",(client_id,)).fetchone()[0]
        unassigned=db.execute('''SELECT COUNT(*) FROM lab_mail_operations o WHERE o.client_id=? AND o.action='domain_create'
            AND o.state IN ('pending','uncertain','confirmed') AND NOT EXISTS
            (SELECT 1 FROM assignments a JOIN assignment_services s ON s.domain=a.domain AND s.service='email'
             WHERE a.client_id=o.client_id AND a.domain=o.domain)''',(client_id,)).fetchone()[0]
        if allocated[0]+pending[0]>max_accounts or allocated[1]+pending[1]+reserved>total_bytes or assigned+unassigned>max_domains:
            raise LabError('limit_below_allocated')
        db.execute('''INSERT INTO lab_mail_limits VALUES(?,?,?,?) ON CONFLICT(client_id)
            DO UPDATE SET max_domains=excluded.max_domains,max_accounts=excluded.max_accounts,total_bytes=excluded.total_bytes''',
            (client_id,max_domains,max_accounts,total_bytes))


def create_account(provider, client_id, address, domain, quota, idem_key, password=None):
    guard(provider)
    import email_manager as email
    if (not isinstance(address,str) or not email.EMAIL.fullmatch(address) or not email.DOMAIN.fullmatch(domain)
            or address.rsplit('@',1)[1] != domain or type(quota) is not int or quota <= 0
            or not isinstance(idem_key,str) or not 1 <= len(idem_key) <= 100
            or (password is not None and (not isinstance(password,str) or not password or len(password)>1024))):
        raise LabError('invalid_input')
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not authorised(db,client_id,domain): raise LabError('forbidden')
        prior=db.execute('SELECT * FROM lab_mail_operations WHERE client_id=? AND idem_key=?',(client_id,idem_key)).fetchone()
        if prior:
            if (prior['action'],prior['address'],prior['domain'],prior['quota']) != ('create_account',address,domain,quota): raise LabError('idempotency_conflict')
            return dict(prior)
        limit=db.execute('SELECT * FROM lab_mail_limits WHERE client_id=?',(client_id,)).fetchone()
        if not limit: raise LabError('no_limits')
        domains=db.execute("SELECT COUNT(*) FROM assignments a JOIN assignment_services s ON s.domain=a.domain AND s.service='email' WHERE a.client_id=?",(client_id,)).fetchone()[0]
        local=db.execute('SELECT COUNT(*),COALESCE(SUM(quota_bytes),0) FROM email_accounts WHERE client_id=?',(client_id,)).fetchone()
        pending=db.execute("SELECT COUNT(*),COALESCE(SUM(quota),0) FROM lab_mail_operations WHERE client_id=? AND action='create_account' AND state IN ('pending','uncertain')",(client_id,)).fetchone()
        reserved=db.execute("SELECT COALESCE(SUM(quota),0) FROM lab_mail_operations WHERE client_id=? AND action='quota' AND state IN ('pending','uncertain')",(client_id,)).fetchone()[0]
        if domains>limit['max_domains'] or local[0]+pending[0]+1>limit['max_accounts'] or local[1]+pending[1]+reserved+quota>limit['total_bytes']:
            raise LabError('limit_exceeded')
        if db.execute('SELECT 1 FROM email_accounts WHERE address=? COLLATE NOCASE',(address,)).fetchone(): raise LabError('already_exists')
        if db.execute('''SELECT 1 FROM lab_mail_aliases WHERE source=? COLLATE NOCASE
            UNION SELECT 1 FROM email_aliases WHERE source=? COLLATE NOCASE
            UNION SELECT 1 FROM lab_mail_operations WHERE address=? COLLATE NOCASE AND action IN ('alias_create','alias_delete') AND state IN ('pending','uncertain')''',(address,address,address)).fetchone():
            raise LabError('already_exists')
        if type(provider) is StalwartOperationProvider and password is None:
            raise LabError('credential_required')
        ident=uuid.uuid4().hex
        try:
            db.execute('INSERT INTO lab_mail_operations(id,client_id,idem_key,address,domain,quota,state,created_at) VALUES(?,?,?,?,?,?,?,?)',(ident,client_id,idem_key,address,domain,quota,'pending',now()))
        except sqlite3.IntegrityError as exc:
            raise LabError('already_exists') from exc
        db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'pending',now()))
        actor='superadmin' if has_request_context() and session.get('admin_sub') else 'client:'+client_id
        db.execute('INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)',
            (now(),actor,'mailbox_create_pending',address,'operation_id='+ident))
    try:
        if type(provider) is StalwartOperationProvider and password is not None:
            result=provider.create(address,quota,password=password)
        else:
            result=provider.create(address,quota)
        remote_id=result.get('id') if isinstance(result,dict) else None
        if remote_id is not None:
            if type(remote_id) is not int or remote_id<0:
                return finish(ident,'uncertain')
            with clients.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                db.execute("UPDATE lab_mail_operations SET remote_id=? WHERE id=? AND state='pending'",(str(remote_id),ident))
    except TimeoutError:
        finish(ident,'uncertain')
        if password is None:
            return reconcile(provider,ident)
        return _finish_credentialed_create(provider,ident,password)
    except LabError:
        return finish(ident,'failed')
    except Exception as exc:
        from stalwart_write import WriteUncertain
        from email_manager import EmailProviderError
        if isinstance(exc,WriteUncertain):
            if exc.remote_id is not None and type(exc.remote_id) is int and exc.remote_id>=0:
                with clients.connect() as db:
                    db.execute('BEGIN IMMEDIATE')
                    db.execute("UPDATE lab_mail_operations SET remote_id=? WHERE id=? AND state='pending'",(str(exc.remote_id),ident))
            finish(ident,'uncertain')
            if password is None:
                return reconcile(provider,ident)
            return _finish_credentialed_create(provider,ident,password)
        if isinstance(exc,EmailProviderError):
            return finish(ident,'failed')
        finish(ident,'uncertain')
        if password is None:
            return reconcile(provider,ident)
        return _finish_credentialed_create(provider,ident,password)
    if password is None:
        return reconcile(provider,ident)
    return _finish_credentialed_create(provider,ident,password)


def _principal_matches(provider, op, initial=False):
    try: observed=provider.read(op['address'])
    except Exception: return None
    if type(provider) is StalwartOperationProvider:
        if not op['remote_id'] or not isinstance(observed,dict): return None
        expected_name=op['remote_name'] or (op['address'] if initial else None)
        if not expected_name or observed.get('name')!=expected_name: return None
        return observed if (observed.get('id')==int(op['remote_id']) and observed.get('type')=='individual'
                           and op['address'].rsplit('@',1)[-1]==op['domain'] and op['address'] in observed.get('emails',[])
                           and observed.get('quota')==op['quota']) else None
    return observed if observed == op['quota'] else None


def _mark_resource_confirmed(ident, observed):
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        op=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
        if not op: raise LabError('not_found')
        remote_id=str(observed['id']) if isinstance(observed,dict) and type(observed.get('id')) is int else op['remote_id']
        remote_name=observed.get('name') if isinstance(observed,dict) else None
        if op['remote_name'] and remote_name and op['remote_name']!=remote_name:
            raise LabError('identity_mismatch')
        db.execute("UPDATE lab_mail_operations SET resource_state='confirmed',remote_id=COALESCE(remote_id,?),remote_name=COALESCE(remote_name,?) WHERE id=?",(remote_id,remote_name,ident))
        authorized_now=authorised(db,op['client_id'],op['domain'])
        if not authorized_now:
            db.execute("UPDATE lab_mail_operations SET state='uncertain' WHERE id=? AND state IN ('pending','uncertain')",(ident,))
            event='remote_resource_confirmed_authorization_revoked'
            if not db.execute('SELECT 1 FROM lab_mail_operation_audit WHERE operation_id=? AND state=?',(ident,event)).fetchone():
                db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,event,now()))
                actor='superadmin' if has_request_context() and session.get('admin_sub') else 'client:'+op['client_id']
                db.execute('''INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)''',
                           (now(),actor,'mailbox_remote_confirmed_unassociated',op['address'],
                            'operation_id='+ident+'; remote_id='+str(remote_id or 'unknown')+'; authorization_revoked=true'))
        else:
            db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'principal_confirmed',now()))
        return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())


def _record_credential_attempt(ident, attempt_key, state):
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        op=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
        if not op: raise LabError('not_found')
        prior=db.execute('SELECT * FROM lab_mail_credential_attempts WHERE client_id=? AND idem_key=?',(op['client_id'],attempt_key)).fetchone()
        if prior:
            if prior['operation_id']!=ident: raise LabError('idempotency_conflict')
            return dict(prior), False
        if db.execute("SELECT 1 FROM lab_mail_credential_attempts WHERE operation_id=? AND state='pending'",(ident,)).fetchone():
            raise LabError('operation_pending')
        db.execute('INSERT INTO lab_mail_credential_attempts(id,operation_id,client_id,idem_key,state,created_at) VALUES(?,?,?,?,?,?)',
                   (uuid.uuid4().hex,ident,op['client_id'],attempt_key,state,now()))
        db.execute('UPDATE lab_mail_operations SET credential_state=? WHERE id=?',(state,ident))
        return None, True


def _authorization_current(db, op):
    return authorised(db,op['client_id'],op['domain'])


def _set_credential_attempt(ident, attempt_key, state):
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('UPDATE lab_mail_credential_attempts SET state=? WHERE operation_id=? AND idem_key=?',(state,ident,attempt_key))
        db.execute('UPDATE lab_mail_operations SET credential_state=? WHERE id=?',(state,ident))
        db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'credential_'+state,now()))


def _finalize_ready_account(ident, auth_result):
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        op=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
        if not op: raise LabError('not_found')
        imap=auth_result.get('imap','uncertain');smtp=auth_result.get('smtp','uncertain')
        db.execute('UPDATE lab_mail_operations SET imap_state=?,smtp_state=? WHERE id=?',(imap,smtp,ident))
        authorized_now=_authorization_current(db,op)
        if op['resource_state']!='confirmed' or op['credential_state'] not in ('accepted','verified') or imap!='verified' or smtp!='verified' or not authorized_now:
            db.execute("UPDATE lab_mail_operations SET state='uncertain' WHERE id=?",(ident,))
            event='authorization_revoked_after_external_effect' if op['resource_state']=='confirmed' and not authorized_now else 'uncertain'
            if not db.execute('SELECT 1 FROM lab_mail_operation_audit WHERE operation_id=? AND state=?',(ident,event)).fetchone():
                db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,event,now()))
            return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
        # Catalog association and final state are committed atomically after fresh authorization.
        try:
            db.execute("INSERT INTO email_accounts VALUES(?,?,?,?,'active',?,0,?)",
                       (uuid.uuid4().hex,op['address'],op['domain'],op['client_id'],op['quota'],now()))
        except sqlite3.IntegrityError:
            db.execute("UPDATE lab_mail_operations SET state='uncertain' WHERE id=?",(ident,))
            return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
        db.execute("UPDATE lab_mail_operations SET state='confirmed',credential_state='verified' WHERE id=?",(ident,))
        db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'confirmed',now()))
        actor='superadmin' if has_request_context() and session.get('admin_sub') else 'client:'+op['client_id']
        db.execute('INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)',
                   (now(),actor,'mailbox_create_confirmed',op['address'],'operation_id='+ident+'; remote_id='+str(op['remote_id'] or 'simulated')+'; auth=imap,smtp'))
        return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())


def _run_credential_attempt(provider, ident, password, attempt_key):
    with clients.connect() as db:
        op=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
        if not op: raise LabError('not_found')
        if not _authorization_current(db,op):
            return finish(ident,'uncertain')
        if op['resource_state']!='confirmed': return finish(ident,'uncertain')
    prior,created=_record_credential_attempt(ident,attempt_key,'pending')
    if not created:
        with clients.connect() as db: return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
    try:
        # Check authoritative authorization immediately before the credential mutation.
        with clients.connect() as db:
            op=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
            if not _authorization_current(db,op):
                _set_credential_attempt(ident,attempt_key,'blocked')
                return finish(ident,'uncertain')
        if type(provider) is StalwartOperationProvider:
            provider.set_password(op['address'],int(op['remote_id']),password,ident)
        else:
            provider.set_password(op['address'],password,ident)
        _set_credential_attempt(ident,attempt_key,'accepted')
    except TimeoutError:
        _set_credential_attempt(ident,attempt_key,'uncertain')
    except Exception:
        _set_credential_attempt(ident,attempt_key,'failed')
    with clients.connect() as db:
        current=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
        still_authorized=bool(current and _authorization_current(db,current))
    if not still_authorized:
        clear=getattr(provider,'clear_temporary_credential',None)
        if clear:
            try: clear(op['address'])
            except Exception: pass
        return _finalize_ready_account(ident,{'imap':'uncertain','smtp':'uncertain'})
    try:
        auth=provider.verify_mail_auth(op['address'],password)
    except Exception:
        auth={'imap':'uncertain','smtp':'uncertain'}
    # Never retain password in the provider's test fixture or operation state after this call.
    clear=getattr(provider,'clear_temporary_credential',None)
    if clear:
        try: clear(op['address'])
        except Exception: pass
    with clients.connect() as db:
        current=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
        still_authorized=bool(current and _authorization_current(db,current))
    if not still_authorized:
        return _finalize_ready_account(ident,{'imap':'uncertain','smtp':'uncertain'})
    if auth.get('imap')=='verified' and auth.get('smtp')=='verified':
        _set_credential_attempt(ident,attempt_key,'verified')
    return _finalize_ready_account(ident,auth)


def _finish_credentialed_create(provider, ident, password):
    with clients.connect() as db:
        op=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
    if not op: raise LabError('not_found')
    observed=_principal_matches(provider,op,initial=True)
    if observed is None:
        finish(ident,'uncertain')
        return dict(_operation(ident))
    op=_mark_resource_confirmed(ident,observed)
    with clients.connect() as db:
        if not _authorization_current(db,op):
            return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
    if type(provider) is StalwartOperationProvider:
        # The credential was supplied in the creation POST. Never follow an
        # uncertain POST with a credential PATCH; only test authentication.
        with clients.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            fresh=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
            if not fresh or not _authorization_current(db,fresh) or fresh['resource_state']!='confirmed':
                db.execute("UPDATE lab_mail_operations SET state='uncertain' WHERE id=?",(ident,))
                return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
            db.execute("UPDATE lab_mail_operations SET credential_state='accepted' WHERE id=?",(ident,))
            db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'credential_accepted',now()))
        try:
            auth=provider.verify_mail_auth(op['address'],password)
        except Exception:
            auth={'imap':'uncertain','smtp':'uncertain'}
        return _finalize_ready_account(ident,auth)
    return _run_credential_attempt(provider,ident,password,op['idem_key'])


def _operation(ident):
    with clients.connect() as db:
        row=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
        return dict(row) if row else None


def recover_account_credential(provider, client_id, operation_id, password, attempt_key):
    """Explicit, new-key credential recovery. Never retries an uncertain attempt automatically."""
    guard(provider)
    if type(provider) is StalwartOperationProvider and (not has_request_context() or not session.get('admin_sub')):
        raise LabError('forbidden')
    if not isinstance(password,str) or not password or len(password)>1024 or not isinstance(attempt_key,str) or not 1<=len(attempt_key)<=100:
        raise LabError('invalid_input')
    op=_operation(operation_id)
    if not op or op['client_id']!=client_id or op['action']!='create_account': raise LabError('not_found')
    if op['state']=='confirmed': return op
    with clients.connect() as db:
        if not _authorization_current(db,op): raise LabError('forbidden')
    observed=_principal_matches(provider,op)
    if observed is None: return finish(operation_id,'uncertain')
    _mark_resource_confirmed(operation_id,observed)
    return _run_credential_attempt(provider,operation_id,password,attempt_key)


def finish(ident, state):
    lab_only()
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        changed=db.execute("UPDATE lab_mail_operations SET state=? WHERE id=? AND state IN ('pending','uncertain')",(state,ident)).rowcount
        op=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
        if changed:
            db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,state,now()))
            if op and op['action']=='create_account':
                actor='superadmin' if has_request_context() and session.get('admin_sub') else 'client:'+op['client_id']
                db.execute('INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)',
                    (now(),actor,'mailbox_create_'+state,op['address'],'operation_id='+ident))
        return dict(op)


def reconcile(provider, ident):
    guard(provider)
    with clients.connect() as db:
        op=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
        if not op: raise LabError('not_found')
        if op['state'] in ('confirmed','failed'): return dict(op)
    if op['action'] == 'password':
        try:
            receipt=provider.read_password_receipt(ident)
        except Exception:
            return finish(ident,'uncertain')
        if receipt != op['desired']:
            return finish(ident,'uncertain')
        with clients.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            fresh=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
            if fresh['state'] in ('confirmed','failed'): return dict(fresh)
            account=db.execute('SELECT 1 FROM email_accounts WHERE address=? COLLATE NOCASE AND client_id=? AND domain=?',(fresh['desired'],fresh['client_id'],fresh['domain'])).fetchone()
            state='confirmed' if account and authorised(db,fresh['client_id'],fresh['domain']) else 'uncertain'
            db.execute('UPDATE lab_mail_operations SET state=? WHERE id=?',(state,ident))
            db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,state,now()))
            return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
    if op['action'] == 'domain_create':
        try:
            observed=provider.read_domain(op['domain'])
        except Exception:
            return finish(ident,'uncertain')
        if observed != op['domain']:
            return finish(ident,'uncertain')
        with clients.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            fresh=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
            if fresh['state'] in ('confirmed','failed'): return dict(fresh)
            active=db.execute('SELECT 1 FROM clients WHERE id=? AND active=1',(fresh['client_id'],)).fetchone()
            state='confirmed' if active else 'uncertain'
            db.execute('UPDATE lab_mail_operations SET state=? WHERE id=?',(state,ident))
            db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,state,now()))
            return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
    if op['action'] in ('alias_create','alias_delete'):
        try:
            observed=provider.read_alias(op['address'])
        except Exception:
            return finish(ident,'uncertain')
        expected = op['desired'] if op['action'] == 'alias_create' else None
        if observed != expected:
            return finish(ident,'uncertain')
        with clients.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            fresh=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
            if fresh['state'] in ('confirmed','failed'): return dict(fresh)
            if not authorised(db,fresh['client_id'],fresh['domain']):
                state='uncertain'
            elif fresh['action'] == 'alias_create':
                destination=db.execute('SELECT 1 FROM email_accounts WHERE address=? COLLATE NOCASE AND client_id=? AND domain=?',
                    (fresh['desired'],fresh['client_id'],fresh['domain'])).fetchone()
                conflict=db.execute('''SELECT 1 FROM email_accounts WHERE address=? COLLATE NOCASE
                    UNION SELECT 1 FROM email_aliases WHERE source=? COLLATE NOCASE''',(fresh['address'],fresh['address'])).fetchone()
                if conflict or not destination:
                    state='uncertain'
                else:
                    try:
                        db.execute('INSERT INTO lab_mail_aliases(source,destination,client_id,domain) VALUES(?,?,?,?)',
                            (fresh['address'],fresh['desired'],fresh['client_id'],fresh['domain']))
                        state='confirmed'
                    except sqlite3.IntegrityError:
                        state='uncertain'
            else:
                owned=db.execute('SELECT 1 FROM lab_mail_aliases WHERE source=? COLLATE NOCASE AND client_id=? AND domain=? AND destination=? COLLATE NOCASE',
                    (fresh['address'],fresh['client_id'],fresh['domain'],fresh['desired'])).fetchone()
                if not owned:
                    state='uncertain'
                else:
                    db.execute('DELETE FROM lab_mail_aliases WHERE source=? COLLATE NOCASE AND client_id=?',
                        (fresh['address'],fresh['client_id']))
                    state='confirmed'
            db.execute('UPDATE lab_mail_operations SET state=? WHERE id=?',(state,ident))
            db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,state,now()))
            return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
    if op['action'] == 'quota':
        try: observed=provider.read(op['address'].split('|',1)[1])
        except Exception: return finish(ident,'uncertain')
        if observed != int(op['desired']): return finish(ident,'uncertain')
        with clients.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            fresh=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
            if fresh['state'] in ('confirmed','failed'): return dict(fresh)
            row=db.execute('SELECT * FROM email_accounts WHERE id=? AND address=? AND client_id=? AND domain=?',(fresh['address'].split('|',1)[0],fresh['address'].split('|',1)[1],fresh['client_id'],fresh['domain'])).fetchone()
            state='uncertain'
            if row and authorised(db,fresh['client_id'],fresh['domain']):
                usage_ok=True
                if int(fresh['desired']) < row['quota_bytes']:
                    import email_manager as email
                    usage=db.execute('SELECT * FROM lab_mail_usage WHERE account_id=?',(row['id'],)).fetchone()
                    usage_ok=bool(usage and email.source_state(usage['observed_at'])=='available' and usage['used_bytes'] <= int(fresh['desired']))
                if usage_ok:
                    db.execute('UPDATE email_accounts SET quota_bytes=? WHERE id=?',(int(fresh['desired']),row['id']))
                    state='confirmed'
            db.execute('UPDATE lab_mail_operations SET state=? WHERE id=?',(state,ident))
            db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,state,now()))
            return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
    if op['action'] == 'account_delete':
        account_id,address=op['desired'].split('|',1)
        try: observed=provider.read(address)
        except Exception: return finish(ident,'uncertain')
        if observed is not None: return finish(ident,'uncertain')
        with clients.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            fresh=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
            if fresh['state'] in ('confirmed','failed'): return dict(fresh)
            row=db.execute('SELECT * FROM email_accounts WHERE id=? AND client_id=? AND address=? AND domain=?',(account_id,fresh['client_id'],address,fresh['domain'])).fetchone()
            if not row or not authorised(db,fresh['client_id'],fresh['domain']): state='uncertain'
            elif db.execute('SELECT 1 FROM email_aliases WHERE account_id=?',(account_id,)).fetchone() or db.execute('SELECT 1 FROM lab_mail_aliases WHERE destination=?',(address,)).fetchone() or db.execute('SELECT 1 FROM lab_mail_usage WHERE account_id=? AND used_bytes>0',(account_id,)).fetchone(): state='uncertain'
            else:
                db.execute('DELETE FROM lab_mail_usage WHERE account_id=?',(account_id,))
                db.execute('DELETE FROM email_accounts WHERE id=?',(account_id,));state='confirmed'
            db.execute('UPDATE lab_mail_operations SET state=? WHERE id=?',(state,ident))
            db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,state,now()))
            return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
    if op['action']=='create_account' and (type(provider) is StalwartOperationProvider or op['credential_state']!='not_started'):
        # Principal reads cannot prove credentials; never promote a partial
        # credential operation or release its reservation during reconciliation.
        observed=_principal_matches(provider,op)
        if observed is not None:
            marked=_mark_resource_confirmed(ident,observed)
            with clients.connect() as db:
                if not _authorization_current(db,marked):
                    return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
        return finish(ident,'uncertain')
    if op['action'] != 'create_account':
        return finish(ident,'uncertain')
    try:
        observed=provider.read(op['address'])
    except Exception:
        return finish(ident,'uncertain')
    if type(provider) is StalwartOperationProvider:
        # A lookup by address alone is insufficient after a lost POST response:
        # only the ID returned by that POST can bind the observation to this op.
        if not op['remote_id']:
            return finish(ident,'uncertain')
        matches=(isinstance(observed,dict) and observed.get('id')==int(op['remote_id'])
                 and op['address'] in observed.get('emails',[]) and observed.get('quota')==op['quota'])
    else:
        matches=observed == op['quota']
    if not matches:
        return finish(ident,'uncertain')
    # Persist verified remote identity before attempting local association. If
    # authorization has changed, this evidence stays in the journal while the
    # operation remains uncertain and its reservation is retained.
    marked=_mark_resource_confirmed(ident,observed if isinstance(observed,dict) else {})
    with clients.connect() as db:
        if not _authorization_current(db,marked):
            return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        fresh=db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone()
        if fresh['state'] in ('confirmed','failed'): return dict(fresh)
        if not authorised(db,fresh['client_id'],fresh['domain']):
            changed=db.execute("UPDATE lab_mail_operations SET state='uncertain' WHERE id=? AND state IN ('pending','uncertain')",(ident,)).rowcount
            if changed:
                event='remote_resource_confirmed_authorization_revoked'
                if not db.execute('SELECT 1 FROM lab_mail_operation_audit WHERE operation_id=? AND state=?',(ident,event)).fetchone():
                    db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,event,now()))
                actor='superadmin' if has_request_context() and session.get('admin_sub') else 'client:'+fresh['client_id']
                db.execute('INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)',
                    (now(),actor,'mailbox_remote_confirmed_unassociated',fresh['address'],
                     'operation_id='+ident+'; remote_id='+str(fresh['remote_id'] or 'unknown')+'; authorization_revoked=true'))
        else:
            if type(provider) is StalwartOperationProvider and str(observed['id']) != fresh['remote_id']:
                db.execute("UPDATE lab_mail_operations SET state='uncertain' WHERE id=?",(ident,))
                db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'uncertain',now()))
                return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
            try:
                db.execute("INSERT INTO email_accounts VALUES(?,?,?,?,'active',?,0,?)",
                    (uuid.uuid4().hex,fresh['address'],fresh['domain'],fresh['client_id'],fresh['quota'],now()))
            except sqlite3.IntegrityError:
                changed=db.execute("UPDATE lab_mail_operations SET state='uncertain' WHERE id=? AND state IN ('pending','uncertain')",(ident,)).rowcount
                if changed:
                    db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'uncertain',now()))
                    actor='superadmin' if has_request_context() and session.get('admin_sub') else 'client:'+fresh['client_id']
                    db.execute('INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)',
                        (now(),actor,'mailbox_create_uncertain',fresh['address'],'operation_id='+ident))
                return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())
            db.execute("UPDATE lab_mail_operations SET state='confirmed',remote_id=COALESCE(remote_id,?) WHERE id=?",(str(observed['id']) if type(provider) is StalwartOperationProvider else None,ident))
            db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'confirmed',now()))
            actor='superadmin' if has_request_context() and session.get('admin_sub') else 'client:'+fresh['client_id']
            db.execute('INSERT INTO email_audit(at,actor,action,resource,detail) VALUES(?,?,?,?,?)',
                (now(),actor,'mailbox_create_confirmed',fresh['address'],
                 'operation_id='+ident+'; remote_id='+str(observed['id'])+'; quota_bytes='+str(fresh['quota'])
                 if type(provider) is StalwartOperationProvider else 'operation_id='+ident+'; simulated=true'))
        return dict(db.execute('SELECT * FROM lab_mail_operations WHERE id=?',(ident,)).fetchone())


def create_domain(provider, client_id, domain, idem_key):
    guard(provider)
    import email_manager as email
    domain=email.validate_domain(domain)
    if not isinstance(idem_key,str) or not 1 <= len(idem_key) <= 100: raise LabError('invalid_input')
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not db.execute('SELECT 1 FROM clients WHERE id=? AND active=1',(client_id,)).fetchone(): raise LabError('forbidden')
        prior=db.execute('SELECT * FROM lab_mail_operations WHERE client_id=? AND idem_key=?',(client_id,idem_key)).fetchone()
        if prior:
            if (prior['action'],prior['address'],prior['domain'],prior['quota']) != ('domain_create',domain,domain,0): raise LabError('idempotency_conflict')
            return dict(prior)
        try:
            if provider.read_domain(domain) is not None: raise LabError('already_exists')
        except LabError:
            raise
        except Exception:
            raise LabError('provider_unavailable')
        limit=db.execute('SELECT * FROM lab_mail_limits WHERE client_id=?',(client_id,)).fetchone()
        count=db.execute("SELECT COUNT(*) FROM assignments a JOIN assignment_services s ON s.domain=a.domain AND s.service='email' WHERE a.client_id=?",(client_id,)).fetchone()[0]
        reserved=db.execute('''SELECT COUNT(*) FROM lab_mail_operations o WHERE o.client_id=? AND o.action='domain_create'
            AND o.state IN ('pending','uncertain','confirmed') AND NOT EXISTS
            (SELECT 1 FROM assignments a JOIN assignment_services s ON s.domain=a.domain AND s.service='email'
             WHERE a.client_id=o.client_id AND a.domain=o.domain)''',(client_id,)).fetchone()[0]
        if not limit or count+reserved+1>limit['max_domains']: raise LabError('limit_exceeded')
        if db.execute('SELECT 1 FROM assignments WHERE domain=? UNION SELECT 1 FROM email_domains WHERE domain=?',(domain,domain)).fetchone(): raise LabError('already_exists')
        ident=uuid.uuid4().hex
        try:
            db.execute('INSERT INTO lab_mail_operations(id,client_id,idem_key,address,domain,quota,state,created_at,action,desired) VALUES(?,?,?,?,?,?,?,?,?,?)',(ident,client_id,idem_key,domain,domain,0,'pending',now(),'domain_create',domain))
        except sqlite3.IntegrityError as exc:
            raise LabError('already_exists') from exc
        db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'pending',now()))
    try: provider.apply('domain_create',domain)
    except TimeoutError: return finish(ident,'uncertain')
    except LabError: return finish(ident,'failed')
    # Re-read the provider; creation does not assign the domain to a client.
    return reconcile(provider,ident)


def quota_summary(client_id):
    lab_only()
    import email_manager as email
    with clients.connect() as db:
        limit=db.execute('SELECT total_bytes FROM lab_mail_limits WHERE client_id=?',(client_id,)).fetchone()
        if not limit: raise LabError('no_limits')
        accounts=[dict(r) for r in db.execute('''SELECT a.id,a.address,a.quota_bytes,u.used_bytes,u.observed_at AS usage_observed_at
            FROM email_accounts a LEFT JOIN lab_mail_usage u ON u.account_id=a.id
            JOIN assignments x ON x.domain=a.domain AND x.client_id=a.client_id
            JOIN assignment_services s ON s.domain=x.domain AND s.service='email'
            JOIN email_domains d ON d.domain=x.domain AND d.client_id=x.client_id WHERE a.client_id=?''',(client_id,))]
        allocated=sum(r['quota_bytes'] for r in accounts)
        reserved=db.execute("SELECT COALESCE(SUM(quota),0) FROM lab_mail_operations WHERE client_id=? AND action IN ('quota','create_account') AND state IN ('pending','uncertain')",(client_id,)).fetchone()[0]
        for row in accounts:
            row['usage_status']='unknown' if row['used_bytes'] is None else email.source_state(row['usage_observed_at'])
        return {'contracted':limit['total_bytes'],'allocated':allocated,'reserved':reserved,'available':max(0,limit['total_bytes']-allocated-reserved),'accounts':accounts}


def change_account(provider, client_id, address, idem_key, action, value):
    guard(provider)
    if action not in ('quota','password','edit'): raise LabError('unsupported_operation')
    if action == 'edit': raise LabError('unsupported_operation')
    if action == 'quota':
        import email_manager as email
        if type(value) is not int or value <= 0 or not isinstance(idem_key,str) or not 1 <= len(idem_key) <= 100: raise LabError('invalid_input')
        with clients.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM email_accounts WHERE address=? COLLATE NOCASE AND client_id=?',(address,client_id)).fetchone()
            if not row or not authorised(db,client_id,row['domain']): raise LabError('forbidden')
            prior=db.execute('SELECT * FROM lab_mail_operations WHERE client_id=? AND idem_key=?',(client_id,idem_key)).fetchone()
            if prior:
                if (prior['action'],prior['address'],prior['desired']) != ('quota',row['id']+'|'+address,str(value)): raise LabError('idempotency_conflict')
                return dict(prior)
            if db.execute("SELECT 1 FROM lab_mail_operations WHERE client_id=? AND action='quota' AND address=? AND state IN ('pending','uncertain')",(client_id,row['id']+'|'+address)).fetchone(): raise LabError('operation_pending')
            if value < row['quota_bytes']:
                usage=db.execute('SELECT * FROM lab_mail_usage WHERE account_id=?',(row['id'],)).fetchone()
                if not usage or email.source_state(usage['observed_at'])!='available': raise LabError('usage_unknown_or_stale')
                if value < usage['used_bytes']: raise LabError('below_usage')
            limit=db.execute('SELECT total_bytes FROM lab_mail_limits WHERE client_id=?',(client_id,)).fetchone()
            allocated=db.execute('SELECT COALESCE(SUM(quota_bytes),0) FROM email_accounts WHERE client_id=?',(client_id,)).fetchone()[0]
            reserved=db.execute("SELECT COALESCE(SUM(quota),0) FROM lab_mail_operations WHERE client_id=? AND action IN ('quota','create_account') AND state IN ('pending','uncertain')",(client_id,)).fetchone()[0]
            delta=max(0,value-row['quota_bytes'])
            if not limit or allocated+reserved+delta>limit['total_bytes']: raise LabError('limit_exceeded')
            ident=uuid.uuid4().hex
            db.execute("INSERT INTO lab_mail_operations(id,client_id,idem_key,address,domain,quota,state,created_at,action,desired) VALUES(?,?,?,?,?,?,'pending',?,'quota',?)",(ident,client_id,idem_key,row['id']+'|'+address,row['domain'],delta,now(),str(value)))
            db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'pending',now()))
        try: provider.apply('quota',address,value)
        except LabError: return finish(ident,'failed')
        except Exception: return finish(ident,'uncertain')
        return reconcile(provider,ident)
    if action == 'password':
        if not isinstance(value,str) or not value or not isinstance(idem_key,str) or not 1 <= len(idem_key) <= 100 or value in idem_key:
            raise LabError('invalid_input')
        with clients.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM email_accounts WHERE address=? COLLATE NOCASE AND client_id=?',(address,client_id)).fetchone()
            if not row or not authorised(db,client_id,row['domain']): raise LabError('forbidden')
            prior=db.execute('SELECT * FROM lab_mail_operations WHERE client_id=? AND idem_key=?',(client_id,idem_key)).fetchone()
            if prior:
                if prior['action'] != 'password' or prior['desired'] != address: raise LabError('idempotency_conflict')
                # No password-derived value is stored, so a repeated password cannot
                # be compared safely. Refuse replay and expose status separately.
                raise LabError('idempotency_key_used')
            ident=uuid.uuid4().hex
            db.execute('''INSERT INTO lab_mail_operations(id,client_id,idem_key,address,domain,quota,state,created_at,action,desired)
                VALUES(?,?,?,?,?,0,'pending',?,'password',?)''',(ident,client_id,idem_key,'password-operation-'+ident,row['domain'],now(),address))
            db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'pending',now()))
        try:
            provider.apply('password',address,value,operation_id=ident)
        except LabError:
            return finish(ident,'failed')
        except Exception:
            return finish(ident,'uncertain')
        return reconcile(provider,ident)
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('''SELECT a.* FROM email_accounts a JOIN assignments x ON x.domain=a.domain AND x.client_id=a.client_id
          JOIN assignment_services s ON s.domain=x.domain AND s.service='email' WHERE a.address=? COLLATE NOCASE AND a.client_id=?''',(address,client_id)).fetchone()
        if not row: raise LabError('forbidden')
        if action=='quota':
            if type(value) is not int or value<row['used_bytes']: raise LabError('invalid_quota')
            limit=db.execute('SELECT total_bytes FROM lab_mail_limits WHERE client_id=?',(client_id,)).fetchone()
            others=db.execute('SELECT COALESCE(SUM(quota_bytes),0) FROM email_accounts WHERE client_id=? AND address<>?',(client_id,address)).fetchone()[0]
            if not limit or others+value>limit['total_bytes']: raise LabError('limit_exceeded')
        digest=str(value)
        prior=db.execute('SELECT * FROM lab_mail_operations WHERE client_id=? AND idem_key=?',(client_id,idem_key)).fetchone()
        if prior:
            if (prior['address'],prior['quota'],prior['domain'])!=(address,0 if action=='password' else int(value) if action=='quota' else 0,digest): raise LabError('idempotency_conflict')
            return dict(prior)
        ident=uuid.uuid4().hex
        db.execute('''INSERT INTO lab_mail_operations(id,client_id,idem_key,address,domain,quota,state,created_at)
            VALUES(?,?,?,?,?,?,?,?)''',(ident,client_id,idem_key,address,digest,0 if action=='password' else int(value) if action=='quota' else 0,'pending',now()))
        db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'pending',now()))
    try: provider.apply(action,address,value)
    except TimeoutError: return finish(ident,'uncertain')
    except LabError: return finish(ident,'failed')
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not authorised(db,client_id,row['domain']): return finish(ident,'uncertain')
        if action=='quota': db.execute('UPDATE email_accounts SET quota_bytes=?,observed_at=? WHERE id=?',(value,now(),row['id']))
        return finish(ident,'confirmed')


def manage_alias(provider, client_id, source, destination, idem_key, delete=False):
    guard(provider)
    import email_manager as email
    if not isinstance(idem_key,str) or not 1 <= len(idem_key) <= 100: raise LabError('invalid_input')
    source=source.casefold() if isinstance(source,str) else source
    destination=destination.casefold() if isinstance(destination,str) else destination
    if not isinstance(source,str) or not isinstance(destination,str) or not email.EMAIL.fullmatch(source) or not email.EMAIL.fullmatch(destination): raise LabError('invalid_input')
    domain=source.rsplit('@',1)[1]
    action='alias_delete' if delete else 'alias_create'
    desired=destination
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not authorised(db,client_id,domain): raise LabError('forbidden')
        prior=db.execute('SELECT * FROM lab_mail_operations WHERE client_id=? AND idem_key=?',(client_id,idem_key)).fetchone()
        if prior:
            if (prior['action'],prior['address'],prior['domain'],prior['desired']) != (action,source,domain,desired):
                raise LabError('idempotency_conflict')
            return dict(prior)
        if delete:
            if not db.execute('SELECT 1 FROM lab_mail_aliases WHERE source=? COLLATE NOCASE AND client_id=? AND domain=? AND destination=? COLLATE NOCASE',
                (source,client_id,domain,destination)).fetchone(): raise LabError('forbidden')
        else:
            destination_row=db.execute('SELECT * FROM email_accounts WHERE address=? COLLATE NOCASE AND client_id=?',(destination,client_id)).fetchone()
            if not destination_row or destination_row['domain'] != domain: raise LabError('forbidden')
            conflict=db.execute('''SELECT 1 FROM email_accounts WHERE address=? COLLATE NOCASE
                UNION SELECT 1 FROM email_aliases WHERE source=? COLLATE NOCASE
                UNION SELECT 1 FROM lab_mail_aliases WHERE source=? COLLATE NOCASE
                UNION SELECT 1 FROM lab_mail_operations WHERE address=? COLLATE NOCASE AND action='create_account' AND state IN ('pending','uncertain')''',(source,source,source,source)).fetchone()
            if conflict: raise LabError('already_exists')
        ident=uuid.uuid4().hex
        try:
            db.execute('''INSERT INTO lab_mail_operations(id,client_id,idem_key,address,domain,quota,state,created_at,action,desired)
                VALUES(?,?,?,?,?,0,'pending',?,?,?)''',(ident,client_id,idem_key,source,domain,now(),action,desired))
        except sqlite3.IntegrityError as exc:
            raise LabError('already_exists') from exc
        db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'pending',now()))
    try:
        provider.apply('alias_delete' if delete else 'alias',source,destination)
    except TimeoutError:
        return finish(ident,'uncertain')
    except LabError:
        return finish(ident,'failed')
    return reconcile(provider,ident)


def delete_account(provider, client_id, address, idem_key, confirm=False):
    guard(provider)
    if confirm is not True: raise LabError('confirmation_required')
    if not isinstance(idem_key,str) or not 1 <= len(idem_key) <= 100: raise LabError('invalid_input')
    with clients.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        prior=db.execute('SELECT * FROM lab_mail_operations WHERE client_id=? AND idem_key=?',(client_id,idem_key)).fetchone()
        if prior:
            if prior['action']!='account_delete' or prior['desired'].split('|',1)[-1]!=address: raise LabError('idempotency_conflict')
            return dict(prior)
        row=db.execute('SELECT * FROM email_accounts WHERE address=? AND client_id=?',(address,client_id)).fetchone()
        if not row or not authorised(db,client_id,row['domain']): raise LabError('forbidden')
        if row['used_bytes']>0: raise LabError('resource_not_empty')
        if db.execute('SELECT 1 FROM lab_mail_usage WHERE account_id=? AND used_bytes>0',(row['id'],)).fetchone(): raise LabError('resource_not_empty')
        if db.execute('SELECT 1 FROM email_aliases WHERE account_id=?',(row['id'],)).fetchone(): raise LabError('resource_has_aliases')
        if db.execute('SELECT 1 FROM lab_mail_aliases WHERE destination=?',(address,)).fetchone(): raise LabError('resource_has_aliases')
        if db.execute("SELECT 1 FROM lab_mail_operations WHERE action='account_delete' AND desired=? AND state IN ('pending','uncertain')",(row['id']+'|'+address,)).fetchone(): raise LabError('operation_pending')
        if provider.read(address) != row['quota_bytes']: raise LabError('identity_unconfirmed')
        ident=uuid.uuid4().hex
        db.execute("INSERT INTO lab_mail_operations(id,client_id,idem_key,address,domain,quota,state,created_at,action,desired) VALUES(?,?,?,?,?,0,'pending',?,'account_delete',?)",(ident,client_id,idem_key,'delete-operation-'+ident,row['domain'],now(),row['id']+'|'+address))
        db.execute('INSERT INTO lab_mail_operation_audit(operation_id,state,at) VALUES(?,?,?)',(ident,'pending',now()))
    try: provider.apply('account_delete',address)
    except TimeoutError: return finish(ident,'uncertain')
    except LabError: return finish(ident,'failed')
    except Exception: return finish(ident,'uncertain')
    return reconcile(provider,ident)
