"""Synthetic-only Email Gateway model for G8.3-B tests.

This module is deliberately confined to tests. It has no network, Flask, IMAP,
SMTP, filesystem database-path, environment-config, or production adapter API.
"""
from dataclasses import dataclass
from contextlib import contextmanager
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from email.utils import parseaddr
import ast
import hashlib
import re
import sqlite3
import uuid
from pathlib import Path

from ticker_gateway_lab_migrations import (
    SyntheticDatabase, apply_synthetic_migrations, create_synthetic_database,
)


ROOT = Path(__file__).resolve().parents[1]
MAX_MESSAGE_BYTES = 1024 * 1024
_LAB_PROOF = object()


class LabError(Exception):
    pass


class AuthorizationError(LabError):
    pass


class InjectedInterruption(LabError):
    pass


@dataclass(frozen=True)
class LabIdentityProof:
    user_id: str
    email: str
    _authority: object


@dataclass(frozen=True)
class LabPrincipal:
    role: str
    authenticated: bool
    actor: str = 'lab-superadmin'


@dataclass(frozen=True)
class LabRequestContext:
    """Sealed context issued by this test simulator's synthetic auth source."""
    role: str
    actor: str
    user_id: str | None = None
    owner_client_id: str | None = None
    access_client_id: str | None = None
    identity_proof: LabIdentityProof | None = None
    _issuer: object = None


@dataclass(frozen=True)
class ParsedMessage:
    sender: str
    subject: str
    body: str
    message_id: str | None
    in_reply_to: str | None
    references: str | None
    auto_submitted: bool


@dataclass(frozen=True)
class SyntheticMail:
    mailbox: str
    uidvalidity: str
    uid: int
    raw: bytes
    identity_proof: LabIdentityProof | None = None


class _HTMLText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.suppressed = 0

    def handle_starttag(self, tag, _attrs):
        if tag.lower() in {'script', 'style', 'iframe', 'object'}:
            self.suppressed += 1

    def handle_endtag(self, tag):
        if tag.lower() in {'script', 'style', 'iframe', 'object'} and self.suppressed:
            self.suppressed -= 1

    def handle_data(self, data):
        if not self.suppressed:
            self.parts.append(data)


def parse_message(raw):
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_MESSAGE_BYTES:
        raise LabError('invalid synthetic message size')
    message = BytesParser(policy=policy.default).parsebytes(raw)
    from_headers = message.get_all('From', [])
    sender = (parseaddr(str(from_headers[0]).strip())[1].strip() if len(from_headers) == 1
              else '[ambiguous sender]' if from_headers else '[missing sender]')
    subject = str(message.get('Subject', '')).strip()[:180]
    plain = []
    html = []
    if message.is_multipart():
        parts = message.walk()
    else:
        parts = (message,)
    for part in parts:
        if part.is_multipart() or part.get_content_disposition() == 'attachment':
            continue
        content_type = part.get_content_type().lower()
        if content_type not in ('text/plain', 'text/html'):
            continue
        try:
            value = part.get_content()
        except (LookupError, UnicodeError, AttributeError):
            continue
        if not isinstance(value, str):
            continue
        if content_type == 'text/plain':
            plain.append(value)
        else:
            html.append(value)
    body = '\n'.join(plain).strip()
    if not body and html:
        parser = _HTMLText()
        parser.feed('\n'.join(html))
        body = ' '.join(' '.join(parser.parts).split())
    body = body[:6000]
    if not body:
        body = '[sem conteúdo textual; anexo não processado no laboratório]'
    auto_header = str(message.get('Auto-Submitted', 'no')).strip().lower()
    precedence = str(message.get('Precedence', '')).strip().lower()
    automation_headers = any(str(message.get(name, '')).strip()
                             for name in ('X-Autoreply', 'X-Autorespond', 'X-Loop'))
    auto_submitted = (auto_header not in ('', 'no') or precedence in {'bulk', 'list', 'junk'}
                      or automation_headers)
    return ParsedMessage(
        sender=sender,
        subject=subject,
        body=body,
        message_id=_header(message, 'Message-ID'),
        in_reply_to=_header(message, 'In-Reply-To'),
        references=_header(message, 'References'),
        auto_submitted=auto_submitted,
    )


def _header(message, name):
    value = str(message.get(name, '')).strip()
    return value[:2000] or None


def _load_core_permission():
    """Compile just the current pure authorization function; never import Flask."""
    source = (ROOT / 'support.py').read_text(encoding='utf-8')
    tree = ast.parse(source, filename='support.py')
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_permission_in_db')
    namespace = {}
    exec(compile(ast.Module(body=[node], type_ignores=[]), 'support.py:_permission_in_db', 'exec'), namespace)
    return namespace['_permission_in_db']


_core_permission = _load_core_permission()


def _extract_initialise_sql(module_path, function_name):
    source = Path(module_path).read_text(encoding='utf-8')
    tree = ast.parse(source, filename=str(module_path))
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == function_name)
    values = [n.args[0].value for n in ast.walk(fn)
              if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
              and n.func.attr == 'executescript' and n.args
              and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str)]
    if len(values) != 1:
        raise RuntimeError(f'expected one DDL script in {module_path}:{function_name}')
    return values[0]


def create_core_synthetic_database(storage='memory'):
    """Make the current Core and Support DDL inside a harness-owned SQLite DB."""
    lab = create_synthetic_database(storage=storage)
    try:
        with lab.connect() as db:
            db.executescript(_extract_initialise_sql(ROOT / 'clients.py', 'initialise'))
            db.executescript(_extract_initialise_sql(ROOT / 'support.py', 'initialise'))
            _seed_core(db)
        apply_synthetic_migrations(lab)
        with lab.connect() as db:
            _seed_contacts(db)
        return lab
    except Exception:
        lab.close()
        raise


def _seed_core(db):
    for client_id in ('owner-a', 'owner-b', 'delegate-c'):
        db.execute('INSERT INTO clients(id,name,email,created_at) VALUES(?,?,?,?)',
                   (client_id, client_id, f'{client_id}@example.test', 'synthetic'))
    for user_id, email in (('user-a', 'alice@example.test'), ('user-c', 'carol@example.test'),
                           ('user-b', 'bob@example.test')):
        db.execute('INSERT INTO users(id,active,created_at) VALUES(?,1,?)', (user_id, 'synthetic'))
        db.execute('INSERT INTO user_identities(id,user_id,provider,subject,email,created_at) VALUES(?,?,?,?,?,?)',
                   (f'ident-{user_id}', user_id, 'lab', user_id, email, 'synthetic'))
    for user_id, client_id in (('user-a', 'owner-a'), ('user-c', 'delegate-c'), ('user-b', 'owner-b')):
        db.execute('''INSERT INTO user_client_memberships
            (user_id,client_id,active,created_at,created_by) VALUES(?,?,1,'synthetic','fixture')''',
                   (user_id, client_id))
        db.execute('''INSERT INTO user_client_ticket_permissions
            (user_id,client_id,can_view,can_manage,updated_at,updated_by) VALUES(?,?,1,1,'synthetic','fixture')''',
                   (user_id, client_id))
    db.execute('''INSERT INTO client_ticket_delegations
        (owner_client_id,delegate_client_id,can_view,can_manage,updated_at,updated_by)
        VALUES('owner-a','delegate-c',1,1,'synthetic','fixture')''')


def _seed_contacts(db):
    db.execute('''INSERT INTO support_email_contacts
        (id,client_id,email,verified_at,verification_method,can_open_tickets,can_reply_tickets,created_at,created_by)
        VALUES('contact-a','owner-a','alice@example.test','synthetic','lab-proof',1,1,'synthetic','fixture')''')
    db.execute('''INSERT INTO support_email_contacts
        (id,client_id,email,verified_at,verification_method,can_open_tickets,can_reply_tickets,created_at,created_by)
        VALUES('contact-c','owner-a','carol@example.test','synthetic','lab-proof',1,1,'synthetic','fixture')''')
    db.execute('''INSERT INTO support_email_contacts
        (id,client_id,email,verified_at,verification_method,can_open_tickets,can_reply_tickets,created_at,created_by)
        VALUES('contact-b','owner-b','bob@example.test','synthetic','lab-proof',1,1,'synthetic','fixture')''')
    db.execute('''INSERT INTO support_email_contacts
        (id,client_id,email,can_open_tickets,can_reply_tickets,created_at,created_by)
        VALUES('contact-unverified','owner-a','new@example.test',1,1,'synthetic','fixture')''')


def _now():
    return '2026-11-07T00:00:00+00:00'


def _source_key(mailbox, uidvalidity, uid):
    stable = f'{mailbox}\0{uidvalidity}\0{uid}'.encode('utf-8')
    return hashlib.sha256(stable).hexdigest()


class FakeSMTP:
    """Outcome-scripted SMTP fake; it has no socket or network code."""
    OUTCOMES = {'accepted', 'rejected', 'timeout_before', 'timeout_after', 'unknown'}

    def __init__(self, outcome='accepted'):
        if outcome not in self.OUTCOMES:
            raise ValueError('unsupported synthetic SMTP outcome')
        self.outcome = outcome
        self.calls = []

    def submit(self, payload):
        self.calls.append(payload)
        if self.outcome in ('accepted', 'timeout_after'):
            if self.outcome == 'timeout_after':
                raise TimeoutError('synthetic timeout after possible acceptance')
            return 'accepted'
        if self.outcome == 'rejected':
            return 'rejected'
        if self.outcome == 'timeout_before':
            raise ConnectionError('synthetic timeout before submission')
        return 'unknown'


class GatewayLab:
    """Explicitly enabled test-only gateway. It never owns real transport."""
    def __init__(self, database, *, enabled=False):
        if not isinstance(database, SyntheticDatabase):
            raise TypeError('GatewayLab requires harness-owned synthetic SQLite')
        self.database = database
        self.enabled = bool(enabled)
        self._context_issuer = object()
        self._issued_contexts = {}

    @contextmanager
    def _connect(self):
        with self.database.connect() as db:
            db.row_factory = sqlite3.Row
            yield db

    @staticmethod
    def attest_identity(user_id, email):
        """Create a synthetic trust signal; message headers cannot create one."""
        return LabIdentityProof(user_id, email.strip().casefold(), _LAB_PROOF)

    def synthetic_client_context(self, identity_proof, owner_client_id, access_client_id=None):
        """Issue a client context from a synthetic identity-provider attestation."""
        if (not isinstance(identity_proof, LabIdentityProof)
                or identity_proof._authority is not _LAB_PROOF):
            raise AuthorizationError('trusted synthetic identity attestation required')
        return self._issue_context(
            role='client', actor=identity_proof.user_id, user_id=identity_proof.user_id,
            owner_client_id=owner_client_id,
            access_client_id=access_client_id or owner_client_id,
            identity_proof=identity_proof,
        )

    def synthetic_superadmin_context(self, actor='lab-superadmin'):
        """Issue an explicitly synthetic Superadmin context for test fixtures only."""
        return self._issue_context(role='superadmin', actor=actor)

    def _issue_context(self, **claims):
        context = LabRequestContext(**claims, _issuer=self._context_issuer)
        self._issued_contexts[id(context)] = context
        return context

    def _is_issued_context(self, context):
        return (isinstance(context, LabRequestContext)
                and context._issuer is self._context_issuer
                and self._issued_contexts.get(id(context)) is context)

    def _authorize_web_reply(self, db, context, ticket):
        if not self._is_issued_context(context):
            return False
        if context.role == 'superadmin':
            return True
        if context.role != 'client' or not context.identity_proof:
            return False
        proof = context.identity_proof
        if (proof._authority is not _LAB_PROOF or proof.user_id != context.user_id
                or context.owner_client_id != ticket['owner_client_id']
                or not context.access_client_id):
            return False
        identity = db.execute('''SELECT 1 FROM users u JOIN user_identities i ON i.user_id=u.id
            WHERE u.id=? AND u.active=1 AND lower(i.email)=?''',
                              (context.user_id, proof.email.casefold())).fetchone()
        if not identity:
            return False
        core_context = {'user_id': context.user_id,
                        'client': {'id': context.owner_client_id},
                        'access_client_id': context.access_client_id}
        return _core_permission(db, core_context, 'manage')

    def poll(self, items, *, fail_before=None):
        if not self.enabled:
            return {'status': 'disabled', 'processed': 0, 'duplicates': 0, 'triage': 0}
        processed = duplicates = triage = 0
        items = sorted(items, key=lambda item: (item.mailbox, item.uidvalidity, item.uid))
        for item in items:
            if item.uid <= 0 or not item.mailbox or not item.uidvalidity:
                raise LabError('invalid synthetic mailbox identity')
            if fail_before == (item.mailbox, item.uidvalidity, item.uid):
                raise InjectedInterruption('synthetic interruption before durable message commit')
            source = _source_key(item.mailbox, item.uidvalidity, item.uid)
            with self._connect() as db:
                db.execute('BEGIN IMMEDIATE')
                try:
                    found = db.execute('''SELECT state FROM ticket_email_ingest_sources
                        WHERE mailbox=? AND uidvalidity=? AND uid=?''',
                        (item.mailbox, item.uidvalidity, item.uid)).fetchone()
                    if found:
                        db.execute('''INSERT OR IGNORE INTO ticket_email_imap_items
                            (mailbox,uidvalidity,uid,source_key,triage_id,outcome,processed_at)
                            VALUES(?,?,?,?,NULL,'duplicate',?)''',
                            (item.mailbox, item.uidvalidity, item.uid, source, _now()))
                        duplicates += 1
                        db.commit()
                        continue
                    parsed = parse_message(item.raw)
                    result = self._process_one(db, parsed, item, source)
                    db.execute('''INSERT INTO ticket_email_ingest_sources
                        (mailbox,uidvalidity,uid,source_key,message_id,state,triage_id,first_seen_at)
                        VALUES(?,?,?,?,?,?,?,?)''',
                        (item.mailbox, item.uidvalidity, item.uid, source, parsed.message_id,
                         result['state'], result.get('triage_id'), _now()))
                    db.execute('''INSERT INTO ticket_email_imap_items
                        (mailbox,uidvalidity,uid,source_key,triage_id,outcome,processed_at)
                        VALUES(?,?,?,?,?,?,?)''',
                        (item.mailbox, item.uidvalidity, item.uid, source,
                         result.get('triage_id'), result['outcome'], _now()))
                    self._advance_cursor(db, item)
                    db.commit()
                    processed += 1
                    triage += int(result['state'] == 'triage')
                except Exception:
                    if db.in_transaction:
                        db.rollback()
                    raise
        return {'status': 'ok', 'processed': processed, 'duplicates': duplicates, 'triage': triage}

    def _advance_cursor(self, db, item):
        row = db.execute('SELECT uidvalidity,last_uid FROM ticket_email_imap_state WHERE mailbox=?',
                         (item.mailbox,)).fetchone()
        last_uid = item.uid if row is None or row['uidvalidity'] != item.uidvalidity else max(row['last_uid'], item.uid)
        db.execute('''INSERT INTO ticket_email_imap_state(mailbox,uidvalidity,last_uid,updated_at)
            VALUES(?,?,?,?) ON CONFLICT(mailbox) DO UPDATE SET
            uidvalidity=excluded.uidvalidity,last_uid=excluded.last_uid,updated_at=excluded.updated_at''',
                   (item.mailbox, item.uidvalidity, last_uid, _now()))

    def _process_one(self, db, parsed, item, source):
        triage_reason = 'identity_unverified'
        # Poll accepts an explicit proof through the item wrapper only for tests.
        proof = getattr(item, 'identity_proof', None)
        identity = self._resolve_identity(db, parsed.sender, proof)
        if parsed.auto_submitted:
            triage_reason = 'automatic_message'
        elif identity is not None:
            candidates, contradictory = self._ticket_candidates(db, parsed)
            if contradictory or len(candidates) > 1:
                triage_reason = 'contradictory_ticket_references'
            elif candidates:
                ticket = db.execute('SELECT id,owner_client_id,status FROM tickets WHERE id=?',
                                    (candidates[0],)).fetchone()
                if ticket and ticket['status'] != 'closed' and ticket['owner_client_id'] == identity['client_id'] \
                        and identity['can_reply'] and self._identity_has_permission(db, identity, 'manage'):
                    self._attach_inbound(db, ticket['id'], parsed, identity['user_id'], source)
                    return {'state': 'associated', 'outcome': 'triage'}
                triage_reason = 'ticket_not_authorized_or_closed'
            elif identity['can_open'] and self._identity_has_permission(db, identity, 'manage'):
                ticket_id = uuid.uuid4().hex
                db.execute('''INSERT INTO tickets(id,owner_client_id,subject,service,priority,status,
                    created_by_user_id,created_at,updated_at)
                    VALUES(?,?,?,'other','normal','open',?,?,?)''',
                           (ticket_id, identity['client_id'], parsed.subject, identity['user_id'], _now(), _now()))
                self._attach_inbound(db, ticket_id, parsed, identity['user_id'], source)
                return {'state': 'associated', 'outcome': 'triage'}
            else:
                triage_reason = 'contact_not_authorized_to_open'
        triage_id = self._store_triage(db, parsed, source, triage_reason)
        return {'state': 'triage', 'outcome': 'triage', 'triage_id': triage_id}

    def _resolve_identity(self, db, sender, proof):
        if not isinstance(proof, LabIdentityProof) or proof._authority is not _LAB_PROOF:
            return None
        email = sender.strip().casefold()
        if not email or email != proof.email:
            return None
        user = db.execute('''SELECT u.id FROM users u JOIN user_identities i ON i.user_id=u.id
            WHERE u.id=? AND u.active=1 AND lower(i.email)=?''', (proof.user_id, email)).fetchone()
        if not user:
            return None
        contacts = db.execute('''SELECT c.client_id,c.can_open_tickets,c.can_reply_tickets
            FROM support_email_contacts c JOIN clients a ON a.id=c.client_id AND a.active=1
            WHERE lower(c.email)=? AND c.verified_at IS NOT NULL AND c.revoked_at IS NULL''', (email,)).fetchall()
        if len(contacts) != 1:
            return None
        return {'user_id': proof.user_id, 'email': email, 'client_id': contacts[0]['client_id'],
                'can_open': bool(contacts[0]['can_open_tickets']),
                'can_reply': bool(contacts[0]['can_reply_tickets'])}

    def _identity_has_permission(self, db, identity, operation):
        access = db.execute('''SELECT m.client_id FROM user_client_memberships m
            WHERE m.user_id=? AND m.active=1 AND m.client_id=?
            UNION
            SELECT d.delegate_client_id FROM client_ticket_delegations d
            JOIN user_client_memberships m ON m.client_id=d.delegate_client_id AND m.user_id=? AND m.active=1
            WHERE d.owner_client_id=? AND d.can_manage=1''',
            (identity['user_id'], identity['client_id'], identity['user_id'], identity['client_id'])).fetchall()
        for row in access:
            context = {'user_id': identity['user_id'], 'client': {'id': identity['client_id']},
                       'access_client_id': row['client_id']}
            if _core_permission(db, context, operation):
                return True
        return False

    def _ticket_candidates(self, db, parsed):
        identifiers = set()
        for value in (parsed.in_reply_to, parsed.references):
            identifiers.update(re.findall(r'<[^<>\s]{1,500}>', value or ''))
        rows = []
        if identifiers:
            placeholders = ','.join('?' for _ in identifiers)
            rows = db.execute(f'''SELECT DISTINCT m.ticket_id FROM ticket_email_messages e
                JOIN ticket_messages m ON m.id=e.ticket_message_id
                WHERE e.message_id IN ({placeholders})''', tuple(sorted(identifiers))).fetchall()
        candidates = {row['ticket_id'] for row in rows}
        public = re.findall(r'\b47FL-(\d{6})\b', parsed.subject, flags=re.I)
        for value in set(public):
            row = db.execute('SELECT ticket_id FROM ticket_public_numbers WHERE number=?', (int(value),)).fetchone()
            if row:
                candidates.add(row['ticket_id'])
        # A syntactically supplied but unknown Message-ID never proves a ticket.
        return sorted(candidates), False

    def _store_triage(self, db, parsed, source, reason):
        db.execute('''INSERT INTO ticket_email_triage
            (source_key,message_id,reason,sender,subject,body,state,created_at)
            VALUES(?,?,?,?,?,?,'pending',?)''',
                   (source, parsed.message_id, reason, parsed.sender, parsed.subject, parsed.body, _now()))
        triage_id = db.execute('SELECT last_insert_rowid()').fetchone()[0]
        db.execute('''INSERT INTO ticket_triage_headers(triage_id,in_reply_to,message_references)
            VALUES(?,?,?)''', (triage_id, parsed.in_reply_to, parsed.references))
        return triage_id

    def _attach_inbound(self, db, ticket_id, parsed, user_id, source):
        db.execute('''INSERT INTO ticket_messages(ticket_id,author_kind,author_user_id,body,created_at)
            VALUES(?,'client',?,?,?)''', (ticket_id, user_id, parsed.body, _now()))
        message_row_id = db.execute('SELECT last_insert_rowid()').fetchone()[0]
        db.execute('''INSERT INTO ticket_email_messages
            (ticket_message_id,message_id,in_reply_to,message_references,direction,delivery_status,created_at)
            VALUES(?,?,?,?, 'inbound','received',?)''',
                   (message_row_id, parsed.message_id, parsed.in_reply_to, parsed.references, _now()))
        db.execute('UPDATE tickets SET updated_at=? WHERE id=?', (_now(), ticket_id))
        db.execute('''INSERT INTO ticket_events(ticket_id,actor_kind,actor_user_id,action,new_value,created_at)
            VALUES(?,'client',?,'reply',? ,?)''', (ticket_id, user_id, source, _now()))
        event_id = db.execute('SELECT last_insert_rowid()').fetchone()[0]
        ticket = db.execute('SELECT owner_client_id FROM tickets WHERE id=?', (ticket_id,)).fetchone()
        db.execute('''INSERT INTO ticket_notifications
            (event_id,ticket_id,recipient_kind,recipient_id,owner_client_id,created_at)
            VALUES(?,?,'superadmin','lab-superadmin',?,?)''', (event_id, ticket_id, ticket['owner_client_id'], _now()))

    def triage_queue(self, principal):
        _require_superadmin(principal)
        with self._connect() as db:
            rows = db.execute('''SELECT id,source_key,sender,subject,reason,created_at
                FROM ticket_email_triage WHERE state='pending' ORDER BY id''').fetchall()
            return [dict(row) for row in rows]

    def decide_triage(self, principal, triage_id, action, *, owner_client_id=None, ticket_id=None):
        _require_superadmin(principal)
        if action not in ('associate', 'create', 'reject', 'archive'):
            raise LabError('invalid triage action')
        with self._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                triage = db.execute('SELECT * FROM ticket_email_triage WHERE id=? AND state=\'pending\'',
                                    (triage_id,)).fetchone()
                if not triage:
                    raise LabError('triage item is absent or already resolved')
                source = triage['source_key']
                headers = db.execute('SELECT in_reply_to,message_references FROM ticket_triage_headers WHERE triage_id=?',
                                     (triage_id,)).fetchone()
                if action in ('associate', 'create'):
                    event_action = action
                    account = db.execute('SELECT id FROM clients WHERE id=? AND active=1',
                                         (owner_client_id,)).fetchone()
                    if not account:
                        raise LabError('owner account is unavailable')
                    if action == 'associate':
                        ticket = db.execute('''SELECT id,owner_client_id,status FROM tickets WHERE id=?''',
                                            (ticket_id,)).fetchone()
                        if not ticket or ticket['owner_client_id'] != owner_client_id or ticket['status'] == 'closed':
                            raise LabError('ticket does not belong to selected account or is closed')
                    else:
                        ticket_id = uuid.uuid4().hex
                        db.execute('''INSERT INTO tickets(id,owner_client_id,subject,service,priority,status,
                            created_by_admin,created_at,updated_at)
                            VALUES(?,?,?,'other','normal','open',1,?,?)''',
                                   (ticket_id, owner_client_id, triage['subject'][:180] or 'Email de suporte', _now(), _now()))
                    db.execute('''INSERT INTO ticket_messages(ticket_id,author_kind,body,created_at)
                        VALUES(?,'client',?,?)''', (ticket_id, triage['body'] or 'Mensagem sem texto', _now()))
                    message_row_id = db.execute('SELECT last_insert_rowid()').fetchone()[0]
                    db.execute('''INSERT INTO ticket_email_messages
                        (ticket_message_id,message_id,in_reply_to,message_references,direction,delivery_status,created_at)
                        VALUES(?,?,?,?, 'inbound','received',?)''',
                               (message_row_id, triage['message_id'], headers['in_reply_to'] if headers else None,
                                headers['message_references'] if headers else None, _now()))
                    ticket_event_action = 'created' if action == 'create' else 'reply'
                    db.execute('''INSERT INTO ticket_events(ticket_id,actor_kind,action,new_value,created_at)
                        VALUES(?,'superadmin',?,?,?)''', (ticket_id, ticket_event_action, source, _now()))
                    event_id = db.execute('SELECT last_insert_rowid()').fetchone()[0]
                    db.execute('''INSERT INTO ticket_notifications
                        (event_id,ticket_id,recipient_kind,recipient_id,owner_client_id,created_at)
                        VALUES(?,?,'superadmin',?,?,?)''',
                               (event_id, ticket_id, principal.actor, owner_client_id, _now()))
                    db.execute('UPDATE ticket_email_ingest_sources SET state=\'associated\' WHERE source_key=?', (source,))
                    db.execute('UPDATE ticket_email_imap_items SET outcome=\'triage\' WHERE source_key=?', (source,))
                    decision_ticket, decision_owner = ticket_id, owner_client_id
                else:
                    event_action = action
                    db.execute('UPDATE ticket_email_ingest_sources SET state=\'failed\' WHERE source_key=?', (source,))
                    db.execute('UPDATE ticket_email_imap_items SET outcome=\'triage\' WHERE source_key=?', (source,))
                    decision_ticket = decision_owner = None
                db.execute('''INSERT INTO ticket_triage_decisions
                    (triage_id,action,ticket_id,owner_client_id,actor,created_at)
                    VALUES(?,?,?,?,?,?)''', (triage_id, action, decision_ticket, decision_owner, principal.actor, _now()))
                db.execute('UPDATE ticket_email_triage SET state=? WHERE id=?',
                           ('discarded' if action in ('reject', 'archive') else 'resolved', triage_id))
                db.execute('''INSERT INTO ticket_email_gateway_audit(source_key,action,ticket_id,detail,created_at)
                    VALUES(?,?,?,?,?)''', (f'triage:{source}', f'triage_{event_action}', decision_ticket,
                                          'synthetic superadmin decision', _now()))
                db.commit()
                return {'ticket_id': decision_ticket, 'public_number': self.public_number(db, decision_ticket) if decision_ticket else None}
            except Exception:
                if db.in_transaction:
                    db.rollback()
                raise

    @staticmethod
    def public_number(db, ticket_id):
        row = db.execute('SELECT number FROM ticket_public_numbers WHERE ticket_id=?', (ticket_id,)).fetchone()
        return f'47FL-{row[0]:06d}' if row else None

    def record_web_reply(self, context, ticket_id, body, *, recipient=None, fail_enqueue=False):
        """Authorize in the write transaction, commit the reply, then enqueue separately."""
        if not body.strip() or len(body) > 6000:
            raise LabError('invalid web reply')
        if isinstance(context, LabRequestContext) and context.role == 'client' and recipient is not None:
            raise AuthorizationError('client replies cannot choose an email recipient')
        message_id = f'<{uuid.uuid4().hex}@47flare.test>'
        author_kind = None
        with self._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                ticket = db.execute('SELECT owner_client_id,status FROM tickets WHERE id=?', (ticket_id,)).fetchone()
                if not ticket or ticket['status'] == 'closed':
                    raise LabError('ticket is absent or closed')
                if not self._authorize_web_reply(db, context, ticket):
                    raise AuthorizationError('authenticated ticket manage permission required')
                author_kind = context.role
                db.execute('''INSERT INTO ticket_messages
                    (ticket_id,author_kind,author_user_id,body,created_at) VALUES(?,?,?,?,?)''',
                           (ticket_id, author_kind, context.user_id, body, _now()))
                message_row_id = db.execute('SELECT last_insert_rowid()').fetchone()[0]
                db.execute('''INSERT INTO ticket_events
                    (ticket_id,actor_kind,actor_user_id,action,new_value,created_at)
                    VALUES(?,?,?,'reply',?,?)''',
                           (ticket_id, author_kind, context.user_id, message_id, _now()))
                event_id = db.execute('SELECT last_insert_rowid()').fetchone()[0]
                if author_kind == 'superadmin':
                    db.execute('''INSERT INTO ticket_notifications
                        (event_id,ticket_id,recipient_kind,recipient_id,owner_client_id,created_at)
                        VALUES(?,?,'client',?,?,?)''',
                               (event_id, ticket_id, ticket['owner_client_id'], ticket['owner_client_id'], _now()))
                else:
                    db.execute('''INSERT INTO ticket_notifications
                        (event_id,ticket_id,recipient_kind,recipient_id,owner_client_id,created_at)
                        VALUES(?,?,'superadmin',?,?,?)''',
                               (event_id, ticket_id, context.actor, ticket['owner_client_id'], _now()))
                db.execute('UPDATE tickets SET updated_at=? WHERE id=?', (_now(), ticket_id))
                db.commit()
            except Exception:
                if db.in_transaction:
                    db.rollback()
                raise
        if author_kind == 'client':
            return {'message_id': message_id, 'queued': False, 'reason': 'client_web_reply'}
        if not self.enabled:
            return {'message_id': message_id, 'queued': False, 'reason': 'gateway_disabled'}
        try:
            if fail_enqueue:
                raise sqlite3.OperationalError('synthetic outbox enqueue failure')
            with self._connect() as db:
                db.execute('BEGIN IMMEDIATE')
                try:
                    authorization = db.execute('''SELECT 1 FROM support_email_contacts c
                        JOIN tickets t ON t.owner_client_id=c.client_id
                        WHERE t.id=? AND t.status<>'closed' AND lower(c.email)=lower(?)
                          AND c.verified_at IS NOT NULL AND c.revoked_at IS NULL AND c.can_reply_tickets=1''',
                                               (ticket_id, recipient)).fetchone()
                    if not authorization:
                        raise AuthorizationError('recipient is not authorized for this ticket')
                    prior = db.execute('''SELECT e.message_id FROM ticket_email_messages e
                        JOIN ticket_messages m ON m.id=e.ticket_message_id WHERE m.ticket_id=?
                        AND e.direction='inbound' AND e.message_id IS NOT NULL ORDER BY e.id DESC LIMIT 1''',
                                       (ticket_id,)).fetchone()
                    refs = db.execute('''SELECT group_concat(message_id,' ') FROM (
                        SELECT e.message_id FROM ticket_email_messages e JOIN ticket_messages m
                        ON m.id=e.ticket_message_id WHERE m.ticket_id=? AND e.message_id IS NOT NULL
                        ORDER BY e.id)''', (ticket_id,)).fetchone()[0]
                    db.execute('''INSERT INTO ticket_email_messages
                        (ticket_message_id,message_id,in_reply_to,message_references,direction,delivery_status,created_at)
                        SELECT id,?,?,?,'outbound','pending',? FROM ticket_messages WHERE id=?''',
                               (message_id, prior['message_id'] if prior else None, refs, _now(), message_row_id))
                    public_number = db.execute('SELECT number FROM ticket_public_numbers WHERE ticket_id=?', (ticket_id,)).fetchone()[0]
                    db.execute('''INSERT INTO ticket_email_outbox
                        (ticket_message_id,ticket_id,request_key,public_number,state,created_at,updated_at)
                        VALUES(?,?,?,?,'pending',?,?)''',
                               (message_row_id, ticket_id, message_id, public_number, _now(), _now()))
                    outbox_id = db.execute('SELECT last_insert_rowid()').fetchone()[0]
                    db.execute('''INSERT INTO ticket_email_outbox_recipients
                        (outbox_id,email,state,created_at,updated_at) VALUES(?,?,'pending',?,?)''',
                               (outbox_id, recipient, _now(), _now()))
                    db.execute('''INSERT INTO ticket_email_outbox_events
                        (outbox_id,old_state,new_state,created_at) VALUES(?,NULL,'pending',?)''', (outbox_id, _now()))
                    db.commit()
                    return {'message_id': message_id, 'queued': True, 'outbox_id': outbox_id}
                except Exception:
                    if db.in_transaction:
                        db.rollback()
                    raise
        except Exception as exc:
            # A separate best-effort audit transaction cannot undo the web reply.
            with self._connect() as db:
                db.execute('''INSERT OR IGNORE INTO ticket_email_gateway_audit
                    (source_key,action,ticket_id,detail,created_at) VALUES(?,?,?,?,?)''',
                           (f'enqueue-failure:{message_id}', 'enqueue_failed', ticket_id,
                            type(exc).__name__, _now()))
            return {'message_id': message_id, 'queued': False, 'reason': 'enqueue_failed'}

    def add_internal_note(self, principal, ticket_id, body):
        _require_superadmin(principal)
        with self._connect() as db:
            db.execute('''INSERT INTO ticket_internal_notes(ticket_id,body,created_at)
                VALUES(?,?,?)''', (ticket_id, body, _now()))

    def client_visible_messages(self, user_id, owner_id, access_id, ticket_id):
        """Synthetic client projection: Core view permission, public messages only."""
        with self._connect() as db:
            context = {'user_id': user_id, 'client': {'id': owner_id}, 'access_client_id': access_id}
            ticket = db.execute('SELECT owner_client_id FROM tickets WHERE id=?', (ticket_id,)).fetchone()
            if not ticket or ticket['owner_client_id'] != owner_id or not _core_permission(db, context, 'view'):
                raise AuthorizationError('ticket unavailable')
            rows = db.execute('''SELECT id,author_kind,body,created_at FROM ticket_messages
                WHERE ticket_id=? ORDER BY id''', (ticket_id,)).fetchall()
            return [dict(row) for row in rows]

    def dispatch_one(self, outbox_id, smtp):
        if not self.enabled:
            return 'disabled'
        attempt_key = uuid.uuid4().hex
        with self._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row = db.execute('''SELECT o.id,o.ticket_id,o.state,r.email,r.state AS recipient_state,
                    m.id AS message_row,m.author_kind,m.body,t.owner_client_id,t.status
                    FROM ticket_email_outbox o JOIN ticket_email_outbox_recipients r ON r.outbox_id=o.id
                    JOIN ticket_messages m ON m.id=o.ticket_message_id JOIN tickets t ON t.id=o.ticket_id
                    WHERE o.id=? ORDER BY r.email LIMIT 1''', (outbox_id,)).fetchone()
                if not row or row['state'] != 'pending' or row['recipient_state'] != 'pending' \
                        or row['author_kind'] != 'superadmin' or row['status'] == 'closed':
                    db.rollback()
                    return 'not_sendable'
                contact = db.execute('''SELECT 1 FROM support_email_contacts WHERE client_id=?
                    AND lower(email)=lower(?) AND verified_at IS NOT NULL AND revoked_at IS NULL
                    AND can_reply_tickets=1''', (row['owner_client_id'], row['email'])).fetchone()
                if not contact:
                    db.rollback()
                    return 'recipient_revoked'
                previous = db.execute('''SELECT 1 FROM ticket_email_delivery_attempts
                    WHERE outbox_id=? AND recipient=?''', (outbox_id, row['email'])).fetchone()
                if previous:
                    db.rollback()
                    return 'already_attempted'
                db.execute('''INSERT INTO ticket_email_delivery_attempts
                    (outbox_id,recipient,attempt_key,state,created_at,updated_at)
                    VALUES(?,?,?,'claimed',?,?)''', (outbox_id, row['email'], attempt_key, _now(), _now()))
                attempt_id = db.execute('SELECT last_insert_rowid()').fetchone()[0]
                db.execute('''INSERT INTO ticket_email_outbox_events
                    (outbox_id,old_state,new_state,created_at) VALUES(?,'pending','pending',?)''', (outbox_id, _now()))
                db.commit()
                payload = {'to': row['email'], 'body': row['body'], 'ticket_id': row['ticket_id']}
            except Exception:
                if db.in_transaction:
                    db.rollback()
                raise
        try:
            result = smtp.submit(payload)
        except (TimeoutError, ConnectionError):
            result = 'uncertain' if smtp.outcome in ('timeout_after', 'unknown') else 'rejected'
        if result not in ('accepted', 'rejected', 'uncertain'):
            result = 'uncertain'
        self._delivery_outcome(outbox_id, attempt_id, result)
        return result

    def recover_interrupted_claims(self):
        """After restart, conservatively mark every outstanding claim uncertain."""
        if not self.enabled:
            return 0
        with self._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                rows = db.execute("SELECT id,outbox_id FROM ticket_email_delivery_attempts WHERE state='claimed'").fetchall()
                for row in rows:
                    db.execute("UPDATE ticket_email_delivery_attempts SET state='uncertain',updated_at=? WHERE id=?",
                               (_now(), row['id']))
                    db.execute("UPDATE ticket_email_messages SET delivery_status='unknown' WHERE ticket_message_id=(SELECT ticket_message_id FROM ticket_email_outbox WHERE id=?)",
                               (row['outbox_id'],))
                    db.execute('''INSERT INTO ticket_email_outbox_events
                        (outbox_id,old_state,new_state,failure_code,created_at)
                        VALUES(?,'pending','pending','interrupted_unknown',?)''', (row['outbox_id'], _now()))
                    db.execute('''INSERT OR IGNORE INTO ticket_email_gateway_audit
                        (source_key,action,ticket_id,detail,created_at)
                        VALUES(?, 'smtp_interrupted_uncertain', NULL, 'possible submission; automatic retry blocked', ?)''',
                               (f'interrupted:{row["id"]}', _now()))
                db.commit()
                return len(rows)
            except Exception:
                if db.in_transaction:
                    db.rollback()
                raise

    def _delivery_outcome(self, outbox_id, attempt_id, outcome):
        with self._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row = db.execute('SELECT recipient FROM ticket_email_delivery_attempts WHERE id=? AND outbox_id=?',
                                 (attempt_id, outbox_id)).fetchone()
                if not row:
                    raise LabError('attempt not found')
                if outcome == 'accepted':
                    db.execute("UPDATE ticket_email_delivery_attempts SET state='accepted',updated_at=? WHERE id=?", (_now(), attempt_id))
                    db.execute("UPDATE ticket_email_outbox_recipients SET state='sent',updated_at=? WHERE outbox_id=? AND email=?", (_now(), outbox_id, row['recipient']))
                    db.execute("UPDATE ticket_email_outbox SET state='sent',updated_at=? WHERE id=?", (_now(), outbox_id))
                    db.execute("UPDATE ticket_email_messages SET delivery_status='sent' WHERE ticket_message_id=(SELECT ticket_message_id FROM ticket_email_outbox WHERE id=?)", (outbox_id,))
                    new_state, detail = 'sent', 'smtp_accepted_not_delivery_confirmed'
                elif outcome == 'rejected':
                    db.execute("UPDATE ticket_email_delivery_attempts SET state='rejected',updated_at=? WHERE id=?", (_now(), attempt_id))
                    db.execute("UPDATE ticket_email_outbox_recipients SET state='failed',failure_code='rejected',updated_at=? WHERE outbox_id=? AND email=?", (_now(), outbox_id, row['recipient']))
                    db.execute("UPDATE ticket_email_outbox SET state='failed',failure_code='rejected',updated_at=? WHERE id=?", (_now(), outbox_id))
                    db.execute("UPDATE ticket_email_messages SET delivery_status='failed' WHERE ticket_message_id=(SELECT ticket_message_id FROM ticket_email_outbox WHERE id=?)", (outbox_id,))
                    new_state, detail = 'failed', 'smtp_rejected_or_not_submitted'
                else:
                    db.execute("UPDATE ticket_email_delivery_attempts SET state='uncertain',updated_at=? WHERE id=?", (_now(), attempt_id))
                    db.execute("UPDATE ticket_email_messages SET delivery_status='unknown' WHERE ticket_message_id=(SELECT ticket_message_id FROM ticket_email_outbox WHERE id=?)", (outbox_id,))
                    new_state, detail = 'pending', 'submission_result_unknown_no_retry'
                db.execute('''INSERT INTO ticket_email_outbox_events
                    (outbox_id,old_state,new_state,failure_code,created_at) VALUES(?,?,?,?,?)''',
                           (outbox_id, 'pending', new_state, None if outcome == 'accepted' else outcome, _now()))
                db.execute('''INSERT OR IGNORE INTO ticket_email_gateway_audit
                    (source_key,action,ticket_id,detail,created_at)
                    SELECT ?,?,?,?,? FROM ticket_email_outbox WHERE id=?''',
                           (f'attempt:{attempt_id}', f'smtp_{outcome}', None, detail, _now(), outbox_id))
                db.commit()
            except Exception:
                if db.in_transaction:
                    db.rollback()
                raise

    def reconcile(self, principal, attempt_id, decision, evidence):
        _require_superadmin(principal)
        if decision not in ('accepted', 'rejected', 'unknown') or not evidence.strip() or len(evidence) > 500:
            raise LabError('invalid reconciliation decision')
        with self._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                attempt = db.execute('SELECT * FROM ticket_email_delivery_attempts WHERE id=?', (attempt_id,)).fetchone()
                if not attempt or attempt['state'] not in ('uncertain', 'claimed'):
                    raise LabError('attempt is not reconcilable')
                db.execute('''INSERT INTO ticket_email_reconciliation
                    (attempt_id,decision,evidence,actor,created_at) VALUES(?,?,?,?,?)''',
                           (attempt_id, decision, evidence.strip(), principal.actor, _now()))
                # A reconciliation may settle history but never creates another attempt.
                if decision == 'accepted':
                    self._set_reconciled_state(db, attempt, 'accepted')
                elif decision == 'rejected':
                    self._set_reconciled_state(db, attempt, 'rejected')
                db.execute('''INSERT INTO ticket_email_gateway_audit
                    (source_key,action,ticket_id,detail,created_at)
                    VALUES(?,?,?,?,?)''', (f'reconcile:{attempt_id}:{uuid.uuid4().hex}',
                                            f'reconciled_{decision}', None, 'synthetic administrative decision', _now()))
                db.commit()
                return decision
            except Exception:
                if db.in_transaction:
                    db.rollback()
                raise

    @staticmethod
    def _set_reconciled_state(db, attempt, state):
        outbox_id, recipient = attempt['outbox_id'], attempt['recipient']
        db.execute('UPDATE ticket_email_delivery_attempts SET state=?,updated_at=? WHERE id=?', (state, _now(), attempt['id']))
        if state == 'accepted':
            db.execute("UPDATE ticket_email_outbox_recipients SET state='sent',updated_at=? WHERE outbox_id=? AND email=?", (_now(), outbox_id, recipient))
            db.execute("UPDATE ticket_email_outbox SET state='sent',updated_at=? WHERE id=?", (_now(), outbox_id))
            db.execute("UPDATE ticket_email_messages SET delivery_status='sent' WHERE ticket_message_id=(SELECT ticket_message_id FROM ticket_email_outbox WHERE id=?)", (outbox_id,))
            new_state = 'sent'
        else:
            db.execute("UPDATE ticket_email_outbox_recipients SET state='failed',failure_code='admin_reconciled_rejected',updated_at=? WHERE outbox_id=? AND email=?", (_now(), outbox_id, recipient))
            db.execute("UPDATE ticket_email_outbox SET state='failed',failure_code='admin_reconciled_rejected',updated_at=? WHERE id=?", (_now(), outbox_id))
            db.execute("UPDATE ticket_email_messages SET delivery_status='failed' WHERE ticket_message_id=(SELECT ticket_message_id FROM ticket_email_outbox WHERE id=?)", (outbox_id,))
            new_state = 'failed'
        db.execute('''INSERT INTO ticket_email_outbox_events
            (outbox_id,old_state,new_state,created_at) VALUES(?,'pending',?,?)''', (outbox_id, new_state, _now()))


def _require_superadmin(principal):
    if not isinstance(principal, LabPrincipal) or not principal.authenticated or principal.role != 'superadmin':
        raise AuthorizationError('authenticated Superadmin required')
