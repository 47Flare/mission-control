"""Account-scoped ticket domain and repository contracts."""
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol, Sequence


STATUSES = ('open', 'in_progress', 'waiting_customer', 'resolved', 'closed')
PRIORITIES = ('low', 'normal', 'high', 'urgent')
MAX_SUBJECT = 180
MAX_BODY = 6000


def _now():
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class TicketActor:
    user_id: str
    account_id: str
    is_superadmin: bool = False


@dataclass(frozen=True)
class Ticket:
    id: str
    number: int
    owner_account_id: str
    subject: str
    service: str
    priority: str
    status: str
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class TicketMessage:
    id: int
    ticket_id: str
    author_id: str
    body: str
    internal: bool
    created_at: str
    message_id: str | None = None
    in_reply_to: str | None = None
    references: tuple[str, ...] = ()


class TicketAuthorizationPort(Protocol):
    """Core authorization is evaluated for every operation."""
    def authorize_ticket(self, actor: TicketActor, permission: str,
                         owner_account_id: str | None = None) -> bool: ...


class TicketRepository(Protocol):
    def create_ticket(self, owner_account_id: str, subject: str, service: str,
                      priority: str, actor: TicketActor, body: str,
                      message_id: str | None = None, in_reply_to: str | None = None,
                      references: tuple[str, ...] = ()) -> Ticket: ...
    def get_ticket(self, ticket_id: str) -> Ticket | None: ...
    def list_tickets(self, owner_account_id: str | None = None,
                     status: str | None = None, priority: str | None = None,
                     query: str | None = None, limit: int = 100) -> Sequence[Ticket]: ...
    def messages(self, ticket_id: str, include_internal: bool) -> Sequence[TicketMessage]: ...
    def add_message(self, ticket_id: str, actor: TicketActor, body: str,
                    internal: bool = False, message_id: str | None = None,
                    in_reply_to: str | None = None,
                    references: tuple[str, ...] = ()) -> TicketMessage: ...
    def update_ticket(self, ticket_id: str, actor: TicketActor, status: str | None = None,
                      priority: str | None = None) -> Ticket: ...
    def ingest_new_ticket(self, source_key: str, owner_account_id: str, subject: str,
                          body: str, actor: TicketActor, message_id: str | None,
                          in_reply_to: str | None, references: tuple[str, ...]) -> Ticket | None: ...


class TicketService:
    """Domain use cases; repository and Core authorization are injected."""
    def __init__(self, repository: TicketRepository, authorization: TicketAuthorizationPort):
        self.repository = repository
        self.authorization = authorization

    @staticmethod
    def _text(value, maximum):
        if not isinstance(value, str):
            raise ValueError('text_required')
        value = value.strip()
        if not value or len(value) > maximum:
            raise ValueError('text_length_invalid')
        return value

    def create(self, actor: TicketActor, owner_account_id: str, subject: str,
               body: str, service: str = 'other', priority: str = 'normal',
               message_id: str | None = None, in_reply_to: str | None = None,
               references: tuple[str, ...] = ()) -> Ticket:
        if not owner_account_id or (not actor.is_superadmin and actor.account_id != owner_account_id):
            raise PermissionError('account_scope_denied')
        if not self.authorization.authorize_ticket(actor, 'ticker:admin' if actor.is_superadmin else 'ticker:create', owner_account_id):
            raise PermissionError('authorization_denied')
        subject, body = self._text(subject, MAX_SUBJECT), self._text(body, MAX_BODY)
        if priority not in PRIORITIES:
            raise ValueError('invalid_priority')
        if not isinstance(service, str) or not service or len(service) > 64:
            raise ValueError('invalid_service')
        return self.repository.create_ticket(owner_account_id, subject, service, priority, actor, body,
                                             message_id, in_reply_to, tuple(references))

    def get(self, actor: TicketActor, ticket_id: str):
        ticket = self.repository.get_ticket(ticket_id)
        if ticket is None:
            return None
        permission = 'ticker:admin' if actor.is_superadmin else 'ticker:view'
        if (not actor.is_superadmin and actor.account_id != ticket.owner_account_id) or not self.authorization.authorize_ticket(actor, permission, ticket.owner_account_id):
            raise PermissionError('authorization_denied')
        return ticket

    def list(self, actor: TicketActor, *, status=None, priority=None, query=None, limit=100):
        permission = 'ticker:admin' if actor.is_superadmin else 'ticker:view'
        if status is not None and status not in STATUSES:
            raise ValueError('invalid_status')
        if priority is not None and priority not in PRIORITIES:
            raise ValueError('invalid_priority')
        if not self.authorization.authorize_ticket(actor, permission, None if actor.is_superadmin else actor.account_id):
            raise PermissionError('authorization_denied')
        return self.repository.list_tickets(None if actor.is_superadmin else actor.account_id,
                                            status, priority, query, max(1, min(int(limit), 200)))

    def inbound(self, identity: TicketActor, parsed, envelope):
        """Process a verified inbound envelope once; unknown identity remains triage."""
        source_key = envelope.origin.source_key
        repository = self.repository
        try:
            if getattr(parsed, 'auto_submitted', False):
                if not repository.reserve_email_origin(source_key):
                    return {'status': 'duplicate', 'source_key': source_key}
                repository.complete_email_origin(source_key, 'triage')
                return {'status': 'triage', 'reason': 'automatic_message', 'source_key': source_key}
            match = repository.find_thread_ticket(parsed.references, parsed.in_reply_to)
            if match is None:
                if not self.authorization.authorize_ticket(identity, 'ticker:create', identity.account_id):
                    if not repository.reserve_email_origin(source_key):
                        return {'status': 'duplicate', 'source_key': source_key}
                    repository.complete_email_origin(source_key, 'triage')
                    return {'status': 'triage', 'reason': 'identity_not_authorized', 'source_key': source_key}
                ticket = repository.ingest_new_ticket(source_key, identity.account_id,
                    parsed.subject[:MAX_SUBJECT] or 'Email support', parsed.text[:MAX_BODY] or '[empty message]',
                    identity, parsed.message_id, parsed.in_reply_to, parsed.references)
                if ticket is None:
                    return {'status': 'duplicate', 'source_key': source_key}
                return {'status': 'created', 'source_key': source_key, 'ticket_id': ticket.id}
            if match.owner_account_id != identity.account_id or not self.authorization.authorize_ticket(identity, 'ticker:reply', match.owner_account_id):
                if not repository.reserve_email_origin(source_key):
                    return {'status': 'duplicate', 'source_key': source_key}
                repository.complete_email_origin(source_key, 'triage')
                return {'status': 'triage', 'reason': 'ticket_not_authorized', 'source_key': source_key}
            if not repository.ingest_inbound_reply(source_key, match.id, identity, parsed):
                return {'status': 'duplicate', 'source_key': source_key}
            return {'status': 'associated', 'source_key': source_key, 'ticket_id': match.id}
        except Exception:
            raise

    def messages(self, actor: TicketActor, ticket_id: str):
        ticket = self.get(actor, ticket_id)
        if ticket is None:
            return None
        return self.repository.messages(ticket_id, include_internal=actor.is_superadmin)

    def reply(self, actor: TicketActor, ticket_id: str, body: str, *, internal=False,
              message_id=None, in_reply_to=None, references=()):
        ticket = self.get(actor, ticket_id)
        if ticket is None:
            return None
        if ticket.status == 'closed':
            raise ValueError('ticket_closed')
        if internal and not actor.is_superadmin:
            raise PermissionError('internal_note_forbidden')
        permission = 'ticker:admin' if actor.is_superadmin else 'ticker:reply'
        if not self.authorization.authorize_ticket(actor, permission, ticket.owner_account_id):
            raise PermissionError('authorization_denied')
        body = self._text(body, MAX_BODY)
        return self.repository.add_message(ticket_id, actor, body, internal,
                                           message_id, in_reply_to, tuple(references))

    def update(self, actor: TicketActor, ticket_id: str, *, status=None, priority=None):
        if not actor.is_superadmin:
            raise PermissionError('admin_only')
        ticket = self.get(actor, ticket_id)
        if ticket is None:
            return None
        if not self.authorization.authorize_ticket(actor, 'ticker:manage', ticket.owner_account_id):
            raise PermissionError('authorization_denied')
        if status is not None and status not in STATUSES:
            raise ValueError('invalid_status')
        if priority is not None and priority not in PRIORITIES:
            raise ValueError('invalid_priority')
        return self.repository.update_ticket(ticket_id, actor, status, priority)

    def deliver_public_reply(self, actor: TicketActor, ticket_id: str, message_id: int,
                             recipient: str, sender_identity: str, transport):
        """Deliver an existing public message. Internal notes are rejected before I/O."""
        from .models import OutboundMessage, SubmissionResult
        ticket = self.get(actor, ticket_id)
        if ticket is None:
            return None
        messages = self.repository.messages(ticket_id, include_internal=True)
        message = next((item for item in messages if item.id == int(message_id)), None)
        if message is None or message.internal:
            raise PermissionError('message_not_deliverable')
        if not self.authorization.authorize_ticket(actor, 'ticker:manage', ticket.owner_account_id):
            raise PermissionError('authorization_denied')
        thread = tuple(item.message_id for item in messages
                       if not item.internal and item.message_id and item.id != message.id)
        outbound = OutboundMessage(
            outbox_id=f'{ticket.id}:{message.id}', idempotency_key=f'{ticket.id}:{message.id}',
            ticket_id=ticket.id, account_id=ticket.owner_account_id,
            author_kind='superadmin' if actor.is_superadmin else 'client',
            recipient=recipient, sender_identity=sender_identity,
            subject=f'Re: [47FL-{ticket.number:06d}] {ticket.subject}', body=message.body,
            message_id=message.message_id or f'<ticker-{ticket.id}-{message.id}@47flare.invalid>',
            in_reply_to=message.in_reply_to,
            references=tuple(message.references) or thread,
            public_ticket_number=f'47FL-{ticket.number:06d}')
        if message.author_id != actor.user_id and not actor.is_superadmin:
            raise PermissionError('delivery_actor_mismatch')
        result = transport.submit(outbound, outbound.idempotency_key)
        if result not in (SubmissionResult.ACCEPTED, SubmissionResult.REJECTED, SubmissionResult.UNKNOWN):
            raise ValueError('invalid_submission_result')
        self.repository.record_event(ticket.id, actor,
            'smtp_accepted_not_delivery' if result == SubmissionResult.ACCEPTED else
            'smtp_rejected' if result == SubmissionResult.REJECTED else 'smtp_result_uncertain',
            new_value=outbound.idempotency_key)
        return result


class SQLiteTicketRepository:
    """Dedicated SQLite store. Caller supplies a plugin-owned path explicitly."""
    def __init__(self, path):
        if not path:
            raise ValueError('dedicated_store_path_required')
        self.path = str(path)

    def _connect(self):
        import sqlite3
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA busy_timeout=10000')
        return db

    def initialize(self):
        """Explicit setup hook; never invoked by plugin import/register."""
        db = self._connect()
        try:
            db.executescript('''
            PRAGMA journal_mode=DELETE;
            CREATE TABLE IF NOT EXISTS ticker_tickets (
              id TEXT PRIMARY KEY, number INTEGER NOT NULL UNIQUE,
              owner_account_id TEXT NOT NULL, subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 180),
              service TEXT NOT NULL, priority TEXT NOT NULL CHECK(priority IN ('low','normal','high','urgent')),
              status TEXT NOT NULL CHECK(status IN ('open','in_progress','waiting_customer','resolved','closed')),
              created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ticker_messages (
              id INTEGER PRIMARY KEY AUTOINCREMENT, ticket_id TEXT NOT NULL REFERENCES ticker_tickets(id) ON DELETE RESTRICT,
              author_id TEXT NOT NULL, body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 6000),
              internal INTEGER NOT NULL CHECK(internal IN (0,1)), created_at TEXT NOT NULL,
              message_id TEXT, in_reply_to TEXT, references_json TEXT NOT NULL DEFAULT '[]',
              UNIQUE(message_id)
            );
            CREATE TABLE IF NOT EXISTS ticker_email_origins (
              source_key TEXT PRIMARY KEY, ticket_id TEXT REFERENCES ticker_tickets(id) ON DELETE RESTRICT,
              outcome TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ticker_email_cursors (
              mailbox TEXT PRIMARY KEY, uidvalidity TEXT NOT NULL, last_uid INTEGER NOT NULL CHECK(last_uid >= 0),
              updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ticker_events (
              id INTEGER PRIMARY KEY AUTOINCREMENT, ticket_id TEXT NOT NULL REFERENCES ticker_tickets(id) ON DELETE RESTRICT,
              actor_id TEXT NOT NULL, action TEXT NOT NULL, old_value TEXT, new_value TEXT, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ticker_tickets_owner_updated ON ticker_tickets(owner_account_id,updated_at DESC);
            CREATE INDEX IF NOT EXISTS ticker_messages_ticket ON ticker_messages(ticket_id,id);
            CREATE INDEX IF NOT EXISTS ticker_events_ticket ON ticker_events(ticket_id,id);
            ''')
        finally:
            db.close()

    @staticmethod
    def _ticket(row):
        return Ticket(row['id'], row['number'], row['owner_account_id'], row['subject'], row['service'],
                      row['priority'], row['status'], row['created_at'], row['updated_at']) if row else None

    def create_ticket(self, owner_account_id, subject, service, priority, actor, body,
                      message_id=None, in_reply_to=None, references=()):
        import json, uuid
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            number = db.execute('SELECT COALESCE(MAX(number),0)+1 FROM ticker_tickets').fetchone()[0]
            ticket_id, now = uuid.uuid4().hex, _now()
            db.execute('INSERT INTO ticker_tickets VALUES(?,?,?,?,?,?,?,?,?,?)',
                       (ticket_id, number, owner_account_id, subject, service, priority, 'open', actor.user_id, now, now))
            db.execute('''INSERT INTO ticker_messages(ticket_id,author_id,body,internal,created_at,message_id,in_reply_to,references_json)
                          VALUES(?,?,?,0,?,?,?,?)''',
                       (ticket_id, actor.user_id, body, now, message_id, in_reply_to, json.dumps(list(references))))
            db.execute('INSERT INTO ticker_events(ticket_id,actor_id,action,new_value,created_at) VALUES(?,?,\'created\',\'open\',?)', (ticket_id, actor.user_id, now))
            row = db.execute('SELECT * FROM ticker_tickets WHERE id=?', (ticket_id,)).fetchone()
            db.commit()
            return self._ticket(row)
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def ingest_new_ticket(self, source_key, owner_account_id, subject, body, actor, message_id, in_reply_to, references):
        import json, uuid
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            try:
                db.execute('INSERT INTO ticker_email_origins(source_key,outcome,created_at) VALUES(?,?,?)',
                           (source_key, 'processing', _now()))
            except Exception as exc:
                if 'UNIQUE' in str(exc): db.rollback(); return None
                raise
            number = db.execute('SELECT COALESCE(MAX(number),0)+1 FROM ticker_tickets').fetchone()[0]
            ticket_id, now = uuid.uuid4().hex, _now()
            db.execute('INSERT INTO ticker_tickets VALUES(?,?,?,?,?,?,?,?,?,?)',
                       (ticket_id, number, owner_account_id, subject, 'other', 'normal', 'open', actor.user_id, now, now))
            db.execute('''INSERT INTO ticker_messages(ticket_id,author_id,body,internal,created_at,message_id,in_reply_to,references_json)
                          VALUES(?,?,?,0,?,?,?,?)''',
                       (ticket_id, actor.user_id, body, now, message_id, in_reply_to, json.dumps(list(references))))
            db.execute('INSERT INTO ticker_events(ticket_id,actor_id,action,new_value,created_at) VALUES(?,?,\'created\',\'open\',?)',
                       (ticket_id, actor.user_id, now))
            db.execute('UPDATE ticker_email_origins SET outcome=?,ticket_id=? WHERE source_key=?', ('created', ticket_id, source_key))
            row = db.execute('SELECT * FROM ticker_tickets WHERE id=?', (ticket_id,)).fetchone()
            db.commit(); return self._ticket(row)
        except Exception:
            db.rollback(); raise
        finally: db.close()

    def get_ticket(self, ticket_id):
        db = self._connect()
        try:
            return self._ticket(db.execute('SELECT * FROM ticker_tickets WHERE id=?', (ticket_id,)).fetchone())
        finally: db.close()

    def list_tickets(self, owner_account_id=None, status=None, priority=None, query=None, limit=100):
        clauses, args = [], []
        if owner_account_id is not None: clauses.append('owner_account_id=?'); args.append(owner_account_id)
        if status is not None: clauses.append('status=?'); args.append(status)
        if priority is not None: clauses.append('priority=?'); args.append(priority)
        if query:
            clauses.append('(subject LIKE ? OR id LIKE ? OR CAST(number AS TEXT) LIKE ?)')
            args.extend([f'%{query}%'] * 3)
        sql = 'SELECT * FROM ticker_tickets' + (' WHERE ' + ' AND '.join(clauses) if clauses else '') + ' ORDER BY updated_at DESC LIMIT ?'
        args.append(max(1, min(int(limit), 200)))
        db = self._connect()
        try:
            return tuple(self._ticket(row) for row in db.execute(sql, args).fetchall())
        finally: db.close()

    def messages(self, ticket_id, include_internal=False):
        import json
        sql = 'SELECT * FROM ticker_messages WHERE ticket_id=?' + ('' if include_internal else ' AND internal=0') + ' ORDER BY id'
        db = self._connect()
        try: rows = db.execute(sql, (ticket_id,)).fetchall()
        finally: db.close()
        return tuple(TicketMessage(row['id'], row['ticket_id'], row['author_id'], row['body'], bool(row['internal']),
                                   row['created_at'], row['message_id'], row['in_reply_to'], tuple(json.loads(row['references_json']))) for row in rows)

    def events(self, ticket_id):
        db = self._connect()
        try:
            return tuple(dict(row) for row in db.execute(
                'SELECT * FROM ticker_events WHERE ticket_id=? ORDER BY id', (ticket_id,)).fetchall())
        finally: db.close()

    def record_event(self, ticket_id, actor, action, old_value=None, new_value=None):
        db = self._connect()
        try:
            db.execute('INSERT INTO ticker_events(ticket_id,actor_id,action,old_value,new_value,created_at) VALUES(?,?,?,?,?,?)',
                       (ticket_id, actor.user_id, action, old_value, new_value, _now()))
        finally: db.close()

    def add_message(self, ticket_id, actor, body, internal=False, message_id=None, in_reply_to=None, references=()):
        import json
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            ticket = db.execute('SELECT * FROM ticker_tickets WHERE id=?', (ticket_id,)).fetchone()
            if not ticket: raise LookupError('ticket_not_found')
            now = _now()
            cur = db.execute('''INSERT INTO ticker_messages(ticket_id,author_id,body,internal,created_at,message_id,in_reply_to,references_json)
                                VALUES(?,?,?,?,?,?,?,?)''', (ticket_id, actor.user_id, body, int(internal), now, message_id, in_reply_to, json.dumps(list(references))))
            db.execute('UPDATE ticker_tickets SET updated_at=? WHERE id=?', (now, ticket_id))
            db.execute('INSERT INTO ticker_events(ticket_id,actor_id,action,created_at) VALUES(?,?,?,?)', (ticket_id, actor.user_id, 'internal_note' if internal else 'reply', now))
            db.commit()
            return TicketMessage(cur.lastrowid, ticket_id, actor.user_id, body, internal, now, message_id, in_reply_to, tuple(references))
        except Exception:
            db.rollback(); raise
        finally:
            db.close()

    def find_by_message_id(self, message_id):
        db = self._connect()
        try:
            row = db.execute('''SELECT t.* FROM ticker_tickets t JOIN ticker_messages m ON m.ticket_id=t.id
                                WHERE m.message_id=? LIMIT 1''', (message_id,)).fetchone()
            return self._ticket(row)
        finally: db.close()

    def find_thread_ticket(self, references=(), in_reply_to=None):
        candidates = tuple(dict.fromkeys(([in_reply_to] if in_reply_to else []) + list(reversed(references))))
        for message_id in candidates:
            match = self.find_by_message_id(message_id)
            if match is not None: return match
        return None

    def reserve_email_origin(self, source_key):
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            try:
                db.execute('INSERT INTO ticker_email_origins(source_key,outcome,created_at) VALUES(?,?,?)',
                           (source_key, 'processing', _now()))
            except Exception as exc:
                if 'UNIQUE' in str(exc):
                    db.rollback(); return False
                raise
            db.commit(); return True
        finally: db.close()

    def complete_email_origin(self, source_key, outcome, ticket_id=None):
        db = self._connect()
        try:
            db.execute('UPDATE ticker_email_origins SET outcome=?,ticket_id=? WHERE source_key=?',
                       (outcome, ticket_id, source_key))
        finally: db.close()

    def ingest_inbound_reply(self, source_key, ticket_id, actor, parsed):
        """Atomically reserve an inbound UID, append its public reply and mark outcome."""
        import json
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            try:
                db.execute('INSERT INTO ticker_email_origins(source_key,outcome,created_at) VALUES(?,?,?)',
                           (source_key, 'processing', _now()))
            except Exception as exc:
                if 'UNIQUE' in str(exc): db.rollback(); return False
                raise
            now = _now()
            db.execute('''INSERT INTO ticker_messages(ticket_id,author_id,body,internal,created_at,message_id,in_reply_to,references_json)
                          VALUES(?,?,?,0,?,?,?,?)''',
                       (ticket_id, actor.user_id, parsed.text[:MAX_BODY] or '[empty message]', now,
                        parsed.message_id, parsed.in_reply_to, json.dumps(list(parsed.references))))
            db.execute('UPDATE ticker_tickets SET updated_at=? WHERE id=?', (now, ticket_id))
            db.execute('UPDATE ticker_email_origins SET outcome=?,ticket_id=? WHERE source_key=?', ('associated', ticket_id, source_key))
            db.execute('INSERT INTO ticker_events(ticket_id,actor_id,action,created_at) VALUES(?,?,?,?)',
                       (ticket_id, actor.user_id, 'email_reply', now))
            db.commit(); return True
        except Exception:
            db.rollback(); raise
        finally: db.close()

    def cursor(self, mailbox):
        db = self._connect()
        try:
            row = db.execute('SELECT uidvalidity,last_uid FROM ticker_email_cursors WHERE mailbox=?', (mailbox,)).fetchone()
            return (row['uidvalidity'], row['last_uid']) if row else (None, 0)
        finally: db.close()

    def advance_cursor(self, mailbox, uidvalidity, last_uid):
        db = self._connect()
        try:
            db.execute('''INSERT INTO ticker_email_cursors(mailbox,uidvalidity,last_uid,updated_at) VALUES(?,?,?,?)
                          ON CONFLICT(mailbox) DO UPDATE SET uidvalidity=excluded.uidvalidity,last_uid=excluded.last_uid,updated_at=excluded.updated_at''',
                       (mailbox, uidvalidity, int(last_uid), _now()))
        finally: db.close()

    def update_ticket(self, ticket_id, actor, status=None, priority=None):
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT * FROM ticker_tickets WHERE id=?', (ticket_id,)).fetchone()
            if not row: return None
            now = _now()
            for field, value in (('status', status), ('priority', priority)):
                old = row[field]
                if value is not None and value != old:
                    db.execute(f'UPDATE ticker_tickets SET {field}=?,updated_at=? WHERE id=?', (value, now, ticket_id))
                    db.execute('INSERT INTO ticker_events(ticket_id,actor_id,action,old_value,new_value,created_at) VALUES(?,?,?,?,?,?)',
                               (ticket_id, actor.user_id, field + '_changed', old, value, now))
            row = db.execute('SELECT * FROM ticker_tickets WHERE id=?', (ticket_id,)).fetchone()
            db.commit(); return self._ticket(row)
        except Exception:
            db.rollback(); raise
        finally:
            db.close()
