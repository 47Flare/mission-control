"""Account-scoped ticket domain and repository contracts."""
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from collections.abc import Mapping
from typing import Protocol, Sequence
import hashlib
import sqlite3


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
    assignee_ref: str | None = None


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
    def authorize_email_recipient(self, actor: TicketActor, owner_account_id: str,
                                  recipient: str, sender_identity: str) -> bool: ...


class TicketRepository(Protocol):
    def create_ticket(self, owner_account_id: str, subject: str, service: str,
                      priority: str, actor: TicketActor, body: str,
                      message_id: str | None = None, in_reply_to: str | None = None,
                      references: tuple[str, ...] = ()) -> Ticket: ...
    def get_ticket(self, ticket_id: str) -> Ticket | None: ...
    def get_ticket_by_number(self, number: int, owner_account_id: str) -> Ticket | None: ...
    def list_tickets(self, owner_account_id: str | None = None,
                     status: str | None = None, priority: str | None = None,
                     query: str | None = None, limit: int = 100,
                     include_internal_search: bool = False) -> Sequence[Ticket]: ...
    def messages(self, ticket_id: str, include_internal: bool) -> Sequence[TicketMessage]: ...
    def add_message(self, ticket_id: str, actor: TicketActor, body: str,
                    internal: bool = False, message_id: str | None = None,
                    in_reply_to: str | None = None,
                    references: tuple[str, ...] = ()) -> TicketMessage: ...
    def update_ticket(self, ticket_id: str, actor: TicketActor, status: str | None = None,
                      priority: str | None = None) -> Ticket: ...
    def set_assignee(self, ticket_id: str, actor: TicketActor,
                     assignee_ref: str | None) -> tuple[Ticket | None, str | None]: ...
    def ingest_new_ticket(self, source_key: str, owner_account_id: str, subject: str,
                          body: str, actor: TicketActor, message_id: str | None,
                          in_reply_to: str | None, references: tuple[str, ...]) -> Ticket | None: ...
    def enqueue_public_message(self, ticket_id: str, message_id: int, recipient: str,
                               sender_identity: str, idempotency_key: str) -> int: ...
    def bind_resource_reference(self, resource_id: str, resource_type: str,
                                owner_account_id: str, ticket_id: str) -> bool: ...
    def resolve_resource_reference(self, resource_id: str, resource_type: str,
                                   owner_account_id: str) -> str | None: ...


class TicketService:
    """Domain use cases; repository and Core authorization are injected."""
    def __init__(self, repository: TicketRepository, authorization: TicketAuthorizationPort,
                 resource_registry=None, account_context_resolver=None, audit_sink=None):
        self.repository = repository
        self.authorization = authorization
        self.resource_registry = resource_registry
        self.account_context_resolver = account_context_resolver
        self.audit_sink = audit_sink
        self.resource_registration_status = 'unavailable' if resource_registry is None else 'ready'

    def _audit(self, actor, event, result, operation, ticket=None, *, permission=None,
               state=None, category='operations', severity='info'):
        """Send bounded metadata to the Core sink; never include ticket/message text or IDs."""
        if self.audit_sink is None:
            return
        metadata = {'operation': operation}
        if permission:
            metadata['permission'] = permission
        if ticket is not None:
            metadata.update({
                'resource_type': 'ticket',
                'resource_hash': 'sha256/' + hashlib.sha256(ticket.id.encode('utf-8')).hexdigest(),
            })
        if state:
            metadata['state'] = state
        context = None
        if actor is not None and actor.is_superadmin and ticket is not None:
            resolver = self.account_context_resolver
            if callable(resolver):
                context = resolver(ticket.owner_account_id)
        fields = {'category': category, 'result': result, 'severity': severity,
                  'metadata': metadata}
        self.audit_sink.emit(event, fields, context=context)

    def _denied(self, actor, operation, permission, ticket=None):
        # Core is responsible for route-policy refusals. This covers additional
        # ownership and use-case checks that occur after a plugin route is entered.
        self._audit(actor, 'ticket.operation_denied', 'denied', operation, ticket,
                    permission=permission, category='authorization', severity='warning')

    def _register_resource(self, actor, ticket, *, client_permission='ticker:create'):
        """Index ticket and public thread refs; private rows remain authoritative."""
        if self.resource_registry is None:
            self.resource_registration_status = 'unavailable'
            return False
        try:
            if actor.is_superadmin:
                if not callable(self.account_context_resolver):
                    return False
                account = self.account_context_resolver(ticket.owner_account_id)
                if account is None:
                    self.resource_registration_status = 'account_context_denied'
                    return False
                services = self.resource_registry.own_services(context=account)
            else:
                services = self.resource_registry.own_services(permission=client_permission)
            service = next((item for item in services
                            if item.get('status') == 'active'), None)
            if service is None:
                self.resource_registration_status = 'active_service_unavailable'
                return False
            ticket_ref = self.resource_registry.register(
                ticket.owner_account_id, service['id'], 'ticket', ticket.id,
                {'number': ticket.number, 'status': ticket.status,
                 'priority': ticket.priority})
            messages = self.repository.messages(ticket.id, include_internal=False)
            thread_ref = self.resource_registry.register(
                ticket.owner_account_id, service['id'], 'ticket_thread',
                'thread:' + ticket.id,
                {'ticket_number': ticket.number, 'public_message_count': len(messages)})
            ticket_ref_id = (ticket_ref.get('id') if isinstance(ticket_ref, Mapping)
                             else getattr(ticket_ref, 'id', None))
            thread_ref_id = (thread_ref.get('id') if isinstance(thread_ref, Mapping)
                             else getattr(thread_ref, 'id', None))
            if not isinstance(ticket_ref_id, str) or not isinstance(thread_ref_id, str):
                raise RuntimeError('registry_reference_id_unavailable')
            self.repository.bind_resource_reference(ticket_ref_id, 'ticket',
                                                    ticket.owner_account_id, ticket.id)
            self.repository.bind_resource_reference(thread_ref_id, 'ticket_thread',
                                                    ticket.owner_account_id, ticket.id)
            self.resource_registry.relate(ticket_ref_id, 'ticker.ticket.has_thread', thread_ref_id)
            self.resource_registration_status = 'registered'
            return True
        except Exception:
            # Registry outages must not expose or corrupt private ticket data.
            self.resource_registration_status = 'registry_unavailable'
            return False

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
            self._denied(actor, 'create', 'ticker:create')
            raise PermissionError('account_scope_denied')
        create_permission = 'ticker:admin' if actor.is_superadmin else 'ticker:create'
        if not self.authorization.authorize_ticket(actor, create_permission, owner_account_id):
            self._denied(actor, 'create', create_permission)
            raise PermissionError('authorization_denied')
        subject, body = self._text(subject, MAX_SUBJECT), self._text(body, MAX_BODY)
        if priority not in PRIORITIES:
            raise ValueError('invalid_priority')
        if not isinstance(service, str) or not service or len(service) > 64:
            raise ValueError('invalid_service')
        ticket = self.repository.create_ticket(owner_account_id, subject, service, priority, actor, body,
                                               message_id, in_reply_to, tuple(references))
        self._audit(actor, 'ticket.created', 'created', 'create', ticket,
                    permission=create_permission, state=ticket.status)
        self._register_resource(actor, ticket)
        return ticket

    def get(self, actor: TicketActor, ticket_id: str):
        ticket = self.repository.get_ticket(ticket_id)
        if ticket is None:
            return None
        permission = 'ticker:admin' if actor.is_superadmin else 'ticker:view'
        if (not actor.is_superadmin and actor.account_id != ticket.owner_account_id) or not self.authorization.authorize_ticket(actor, permission, ticket.owner_account_id):
            self._denied(actor, 'view', permission, ticket)
            raise PermissionError('authorization_denied')
        self._register_resource(actor, ticket, client_permission='ticker:view')
        return ticket

    @staticmethod
    def _identity_ref(user_id):
        return hashlib.sha256(str(user_id).encode('utf-8')).hexdigest()

    def list(self, actor: TicketActor, *, status=None, priority=None, query=None, limit=100, account_id=None, assignee=None):
        permission = 'ticker:admin' if actor.is_superadmin else 'ticker:view'
        if status is not None and status not in STATUSES:
            raise ValueError('invalid_status')
        if priority is not None and priority not in PRIORITIES:
            raise ValueError('invalid_priority')
        if not self.authorization.authorize_ticket(actor, permission, None if actor.is_superadmin else actor.account_id):
            raise PermissionError('authorization_denied')
        if account_id is not None and not actor.is_superadmin:
            raise PermissionError('account_filter_admin_only')
        if account_id is not None and not self.authorization.authorize_ticket(actor,'ticker:manage',account_id):
            raise PermissionError('authorization_denied')
        assignee_ref = None
        unassigned = False
        if assignee is not None:
            if not actor.is_superadmin or not self.authorization.authorize_ticket(actor, 'ticker:manage'):
                self._denied(actor, 'filter_assignee', 'ticker:manage')
                raise PermissionError('admin_only')
            if assignee == 'mine':
                assignee_ref = self._identity_ref(actor.user_id)
            elif assignee == 'unassigned':
                unassigned = True
            else:
                raise ValueError('invalid_assignee_filter')
        rows=self.repository.list_tickets(account_id if actor.is_superadmin and account_id else None if actor.is_superadmin else actor.account_id,
                                            status, priority, query, max(1, min(int(limit), 200)),actor.is_superadmin,
                                            assignee_ref=assignee_ref, unassigned=unassigned)
        if actor.is_superadmin:
            rows=tuple(ticket for ticket in rows if self.authorization.authorize_ticket(actor,'ticker:manage',ticket.owner_account_id))
        for ticket in rows:
            self._register_resource(actor, ticket, client_permission='ticker:view')
        return rows

    def assign_to_self(self, actor, ticket_id):
        if not actor.is_superadmin or not self.authorization.authorize_ticket(actor, 'ticker:manage'):
            self._denied(actor, 'assign', 'ticker:manage')
            raise PermissionError('admin_only')
        ticket = self.get(actor, ticket_id)
        if ticket is None:
            return None
        if not self.authorization.authorize_ticket(actor, 'ticker:manage', ticket.owner_account_id):
            self._denied(actor, 'assign', 'ticker:manage', ticket)
            raise PermissionError('authorization_denied')
        updated, previous = self.repository.set_assignee(ticket_id, actor, self._identity_ref(actor.user_id))
        if updated is None:
            return None
        if previous != updated.assignee_ref:
            self._audit(actor, 'ticket.assigned' if previous is None else 'ticket.reassigned',
                        'updated', 'assign_to_self', updated, permission='ticker:manage',
                        state=updated.status, category='administration')
        return updated

    def unassign(self, actor, ticket_id):
        if not actor.is_superadmin or not self.authorization.authorize_ticket(actor, 'ticker:manage'):
            self._denied(actor, 'unassign', 'ticker:manage')
            raise PermissionError('admin_only')
        ticket = self.get(actor, ticket_id)
        if ticket is None:
            return None
        if not self.authorization.authorize_ticket(actor, 'ticker:manage', ticket.owner_account_id):
            self._denied(actor, 'unassign', 'ticker:manage', ticket)
            raise PermissionError('authorization_denied')
        updated, previous = self.repository.set_assignee(ticket_id, actor, None)
        if updated is None:
            return None
        if previous is not None:
            self._audit(actor, 'ticket.unassigned', 'updated', 'unassign', updated,
                        permission='ticker:manage', state=updated.status, category='administration')
        return updated

    def inbound(self, identity: TicketActor, parsed, envelope):
        """Process a verified inbound envelope once; unknown identity remains triage."""
        source_key = envelope.origin.source_key
        repository = self.repository
        try:
            if getattr(parsed, 'auto_submitted', False):
                repository.place_in_triage(envelope, parsed, 'automatic_or_loop_message')
                return {'status': 'triage', 'reason': 'automatic_message', 'source_key': source_key}
            matches=repository.find_thread_matches(parsed.references,parsed.in_reply_to)
            if len(matches)>1:
                repository.place_in_triage(envelope,parsed,'ambiguous_thread')
                return {'status':'triage','reason':'ambiguous_thread','source_key':source_key}
            match=matches[0] if matches else None
            if match is None:
                if not self.authorization.authorize_ticket(identity, 'ticker:create', identity.account_id):
                    repository.place_in_triage(envelope, parsed, 'identity_not_authorized')
                    return {'status': 'triage', 'reason': 'identity_not_authorized', 'source_key': source_key}
                ticket = repository.ingest_new_ticket(source_key, identity.account_id,
                    parsed.subject[:MAX_SUBJECT] or 'Email support', parsed.text[:MAX_BODY] or '[empty message]',
                    identity, parsed.message_id, parsed.in_reply_to, parsed.references)
                if ticket is None:
                    return {'status': 'duplicate', 'source_key': source_key}
                self._register_resource(identity, ticket)
                return {'status': 'created', 'source_key': source_key, 'ticket_id': ticket.id}
            if match.owner_account_id != identity.account_id or not self.authorization.authorize_ticket(identity, 'ticker:reply', match.owner_account_id):
                repository.place_in_triage(envelope, parsed, 'ticket_not_authorized')
                return {'status': 'triage', 'reason': 'ticket_not_authorized', 'source_key': source_key}
            if not repository.ingest_inbound_reply(source_key, match.id, identity, parsed):
                return {'status': 'duplicate', 'source_key': source_key}
            return {'status': 'associated', 'source_key': source_key, 'ticket_id': match.id}
        except Exception:
            raise

    def inbound_unverified(self, parsed, envelope, reason='identity_unverified'):
        return self.repository.place_in_triage(envelope, parsed, reason)

    def messages(self, actor: TicketActor, ticket_id: str):
        ticket = self.get(actor, ticket_id)
        if ticket is None:
            return None
        return self.repository.messages(ticket_id, include_internal=actor.is_superadmin)

    def events(self, actor:TicketActor, ticket_id:str):
        ticket=self.get(actor,ticket_id)
        if ticket is None: return None
        return self.repository.events(ticket_id,include_internal=actor.is_superadmin)

    def reply(self, actor: TicketActor, ticket_id: str, body: str, *, internal=False,
              message_id=None, in_reply_to=None, references=()):
        ticket = self.get(actor, ticket_id)
        if ticket is None:
            return None
        if ticket.status == 'closed':
            raise ValueError('ticket_closed')
        if internal and not actor.is_superadmin:
            self._denied(actor, 'add_internal_note', 'ticker:manage', ticket)
            raise PermissionError('internal_note_forbidden')
        permission = 'ticker:admin' if actor.is_superadmin else 'ticker:reply'
        if not self.authorization.authorize_ticket(actor, permission, ticket.owner_account_id):
            self._denied(actor, 'reply', permission, ticket)
            raise PermissionError('authorization_denied')
        body = self._text(body, MAX_BODY)
        message = self.repository.add_message(ticket_id, actor, body, internal,
                                              message_id, in_reply_to, tuple(references))
        event = 'ticket.internal_note_added' if internal else 'ticket.reply_added'
        result = 'created'
        self._audit(actor, event, result, 'add_internal_note' if internal else 'reply', ticket,
                    permission=permission, state=ticket.status,
                    category='administration' if internal else 'operations')
        self._register_resource(actor, ticket, client_permission='ticker:reply')
        return message

    def update(self, actor: TicketActor, ticket_id: str, *, status=None, priority=None):
        if not actor.is_superadmin:
            self._denied(actor, 'update', 'ticker:manage')
            raise PermissionError('admin_only')
        ticket = self.get(actor, ticket_id)
        if ticket is None:
            return None
        if not self.authorization.authorize_ticket(actor, 'ticker:manage', ticket.owner_account_id):
            self._denied(actor, 'update', 'ticker:manage', ticket)
            raise PermissionError('authorization_denied')
        if status is not None and status not in STATUSES:
            raise ValueError('invalid_status')
        if priority is not None and priority not in PRIORITIES:
            raise ValueError('invalid_priority')
        updated = self.repository.update_ticket(ticket_id, actor, status, priority)
        if updated.status != ticket.status:
            self._audit(actor, 'ticket.state_changed', 'updated', 'change_state', updated,
                        permission='ticker:manage', state=updated.status, category='administration')
            if updated.status == 'closed':
                self._audit(actor, 'ticket.closed', 'updated', 'close', updated,
                            permission='ticker:manage', state=updated.status,
                            category='administration')
        if updated.priority != ticket.priority:
            self._audit(actor, 'ticket.priority_changed', 'updated', 'change_priority', updated,
                        permission='ticker:manage', category='administration')
        self._register_resource(actor, updated)
        return updated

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
        recipient_check=getattr(self.authorization,'authorize_email_recipient',None)
        if not callable(recipient_check) or not recipient_check(actor,ticket.owner_account_id,recipient,sender_identity):
            raise PermissionError('recipient_not_authorized')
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
        return self.repository.enqueue_public_message(ticket.id, message.id, recipient,
                                                       sender_identity, outbound.idempotency_key)

    def list_triage(self, actor):
        if not actor.is_superadmin or not self.authorization.authorize_ticket(actor, 'ticker:manage'):
            raise PermissionError('authorization_denied')
        return self.repository.list_triage()

    def triage_candidates(self, actor, query=''):
        if not actor.is_superadmin or not self.authorization.authorize_ticket(actor,'ticker:manage'):
            raise PermissionError('authorization_denied')
        return tuple(ticket for ticket in self.repository.triage_candidates(query)
                     if self.authorization.authorize_ticket(actor,'ticker:manage',ticket.owner_account_id))

    def resolve_triage(self, actor, triage_id, action, ticket_id=None):
        if not actor.is_superadmin or not self.authorization.authorize_ticket(actor, 'ticker:manage'):
            raise PermissionError('authorization_denied')
        if action == 'associate':
            ticket = self.get(actor, ticket_id)
            if ticket is None: raise LookupError('ticket_not_found')
            if not self.authorization.authorize_ticket(actor, 'ticker:manage', ticket.owner_account_id):
                raise PermissionError('authorization_denied')
        triage=self.repository.triage_record(triage_id)
        if triage is None: raise LookupError('triage_not_found')
        return self.repository.resolve_triage(triage_id, actor, action, ticket_id)

    def dispatch_outbox(self, actor, outbox_id, transport):
        if not actor.is_superadmin or not self.authorization.authorize_ticket(actor, 'ticker:manage'):
            raise PermissionError('authorization_denied')
        item, attempt = self.repository.claim_outbox(outbox_id)
        if item is None: return attempt
        ticket = self.get(actor, item['ticket_id'])
        if ticket is None:
            self.repository.cancel_outbox_claim(item['id'],attempt)
            return 'ticket_unavailable'
        if not self.authorization.authorize_ticket(actor,'ticker:manage',ticket.owner_account_id):
            self.repository.cancel_outbox_claim(item['id'],attempt)
            raise PermissionError('authorization_denied')
        recipient_check=getattr(self.authorization,'authorize_email_recipient',None)
        if not callable(recipient_check) or not recipient_check(actor,ticket.owner_account_id,item['recipient'],item['sender_identity']):
            self.repository.cancel_outbox_claim(item['id'],attempt)
            raise PermissionError('recipient_not_authorized')
        messages = self.repository.messages(ticket.id, include_internal=False)
        message = next((entry for entry in messages if entry.id == item['message_id']), None)
        if message is None:
            self.repository.cancel_outbox_claim(item['id'],attempt)
            return 'message_not_deliverable'
        thread = tuple(entry.message_id for entry in messages if entry.message_id and entry.id != message.id)
        from .models import OutboundMessage, SubmissionResult
        outbound = OutboundMessage(str(item['id']),item['idempotency_key'],ticket.id,ticket.owner_account_id,
            'superadmin',item['recipient'],item['sender_identity'],
            f'Re: [47FL-{ticket.number:06d}] {ticket.subject}',message.body,
            message.message_id or f'<ticker-{ticket.id}-{message.id}@47flare.invalid>',
            message.in_reply_to,tuple(message.references) or thread,f'47FL-{ticket.number:06d}')
        # Revalidate the exact account and recipient after payload construction,
        # immediately before crossing the external transport boundary.
        if not self.authorization.authorize_ticket(actor, 'ticker:manage', ticket.owner_account_id):
            self.repository.cancel_outbox_claim(item['id'], attempt)
            raise PermissionError('authorization_denied')
        if not callable(recipient_check) or not recipient_check(
                actor, ticket.owner_account_id, item['recipient'], item['sender_identity']):
            self.repository.cancel_outbox_claim(item['id'], attempt)
            raise PermissionError('recipient_not_authorized')
        try:
            result = transport.submit(outbound, attempt)
        except Exception:
            result = SubmissionResult.UNKNOWN
        return self.repository.finish_outbox(item['id'], attempt, result)

    def reconcile_outbox(self, actor, outbox_id, decision, evidence):
        if not actor.is_superadmin or not self.authorization.authorize_ticket(actor, 'ticker:manage'):
            raise PermissionError('authorization_denied')
        item=self.repository.outbox_item(outbox_id)
        if item is None: raise LookupError('outbox_not_found')
        ticket=self.get(actor,item['ticket_id'])
        if ticket is None or not self.authorization.authorize_ticket(actor,'ticker:manage',ticket.owner_account_id):
            raise PermissionError('authorization_denied')
        return self.repository.reconcile_outbox(outbox_id, actor, decision, evidence)


class SQLiteTicketRepository:
    """Repository over Core-scoped storage; path support remains for isolated tests."""
    def __init__(self, storage):
        if storage is None:
            raise ValueError('plugin_storage_required')
        self.storage = storage
        self.path = str(storage) if isinstance(storage, (str, bytes)) or hasattr(storage, '__fspath__') else None

    def _connect(self):
        import sqlite3
        if self.path is None:
            db = self.storage.connect()
        else:
            db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
            db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA busy_timeout=10000')
        return db

    def initialize(self):
        """Apply explicit, versioned plugin-owned migrations atomically."""
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS ticker_schema_migrations '
                       '(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)')
            current = db.execute('SELECT COALESCE(MAX(version),0) FROM ticker_schema_migrations').fetchone()[0]
            if current > 4:
                raise RuntimeError('ticker_schema_version_newer_than_plugin')
            if current < 1:
                schema = '''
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
              message_id TEXT, in_reply_to TEXT, references_json TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS ticker_email_origins (
              source_key TEXT PRIMARY KEY, ticket_id TEXT REFERENCES ticker_tickets(id) ON DELETE RESTRICT,
              outcome TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ticker_email_cursors (
              mailbox TEXT PRIMARY KEY, uidvalidity TEXT NOT NULL, last_uid INTEGER NOT NULL CHECK(last_uid >= 0),
              updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ticker_email_triage (
              id INTEGER PRIMARY KEY AUTOINCREMENT, source_key TEXT NOT NULL UNIQUE,
              mailbox TEXT NOT NULL, uidvalidity TEXT NOT NULL, uid INTEGER NOT NULL,
              sender TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
              message_id TEXT, in_reply_to TEXT, references_json TEXT NOT NULL,
              status TEXT NOT NULL CHECK(status IN ('pending','associated','rejected','archived')),
              reason TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
              resolved_by TEXT, resolved_ticket_id TEXT
            );
            CREATE TABLE IF NOT EXISTS ticker_email_triage_events (
              id INTEGER PRIMARY KEY AUTOINCREMENT, triage_id INTEGER NOT NULL REFERENCES ticker_email_triage(id) ON DELETE RESTRICT,
              actor_id TEXT NOT NULL, action TEXT NOT NULL, ticket_id TEXT, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ticker_outbox (
              id INTEGER PRIMARY KEY AUTOINCREMENT, idempotency_key TEXT NOT NULL UNIQUE,
              ticket_id TEXT NOT NULL REFERENCES ticker_tickets(id) ON DELETE RESTRICT,
              message_id INTEGER NOT NULL REFERENCES ticker_messages(id) ON DELETE RESTRICT,
              recipient TEXT NOT NULL, sender_identity TEXT NOT NULL,
              state TEXT NOT NULL CHECK(state IN ('pending','sending','accepted','rejected','uncertain','reconciled')),
              attempts INTEGER NOT NULL DEFAULT 0, lease_token TEXT, lease_until TEXT,
              smtp_reference TEXT, last_error TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
              UNIQUE(message_id)
            );
            CREATE TABLE IF NOT EXISTS ticker_outbox_attempts (
              id INTEGER PRIMARY KEY AUTOINCREMENT, outbox_id INTEGER NOT NULL REFERENCES ticker_outbox(id) ON DELETE RESTRICT,
              attempt_token TEXT NOT NULL UNIQUE, state TEXT NOT NULL,
              started_at TEXT NOT NULL, finished_at TEXT, detail TEXT
            );
            CREATE TABLE IF NOT EXISTS ticker_events (
              id INTEGER PRIMARY KEY AUTOINCREMENT, ticket_id TEXT NOT NULL REFERENCES ticker_tickets(id) ON DELETE RESTRICT,
              actor_id TEXT NOT NULL, action TEXT NOT NULL, old_value TEXT, new_value TEXT, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ticker_tickets_owner_updated ON ticker_tickets(owner_account_id,updated_at DESC);
            CREATE INDEX IF NOT EXISTS ticker_messages_ticket ON ticker_messages(ticket_id,id);
            CREATE INDEX IF NOT EXISTS ticker_messages_message_id ON ticker_messages(message_id);
            CREATE INDEX IF NOT EXISTS ticker_events_ticket ON ticker_events(ticket_id,id);
            '''
                statement = ''
                for line in schema.splitlines():
                    statement += line + '\n'
                    if sqlite3.complete_statement(statement):
                        sql = statement.strip()
                        if sql:
                            db.execute(sql)
                        statement = ''
                if statement.strip():
                    raise RuntimeError('ticker_migration_incomplete_statement')
                db.execute('INSERT INTO ticker_schema_migrations(version,applied_at) VALUES(1,?)', (_now(),))
                current = 1
            if current < 2:
                db.execute('ALTER TABLE ticker_tickets ADD COLUMN assignee_ref TEXT')
                db.execute('CREATE INDEX ticker_tickets_assignee_updated ON ticker_tickets(assignee_ref,updated_at DESC)')
                db.execute('INSERT INTO ticker_schema_migrations(version,applied_at) VALUES(2,?)', (_now(),))
                current = 2
            if current < 3:
                db.execute('''CREATE TABLE ticker_assistant_idempotency (
                    actor_ref TEXT NOT NULL, account_id TEXT NOT NULL, action_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL, payload_hash TEXT NOT NULL,
                    result_json TEXT NOT NULL, created_at TEXT NOT NULL,
                    PRIMARY KEY(actor_ref,account_id,action_id,idempotency_key)
                )''')
                db.execute('INSERT INTO ticker_schema_migrations(version,applied_at) VALUES(3,?)', (_now(),))
                current = 3
            if current < 4:
                db.execute('''CREATE TABLE ticker_resource_refs (
                    resource_id TEXT PRIMARY KEY,
                    resource_type TEXT NOT NULL CHECK(resource_type IN ('ticket','ticket_thread')),
                    owner_account_id TEXT NOT NULL,
                    ticket_id TEXT NOT NULL REFERENCES ticker_tickets(id) ON DELETE RESTRICT,
                    created_at TEXT NOT NULL,
                    UNIQUE(owner_account_id,resource_type,ticket_id)
                )''')
                db.execute('CREATE INDEX ticker_resource_refs_ticket '
                           'ON ticker_resource_refs(owner_account_id,ticket_id,resource_type)')
                db.execute('INSERT INTO ticker_schema_migrations(version,applied_at) VALUES(4,?)', (_now(),))
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _ticket(row):
        return Ticket(row['id'], row['number'], row['owner_account_id'], row['subject'], row['service'],
                      row['priority'], row['status'], row['created_at'], row['updated_at'],
                      row['assignee_ref'] if 'assignee_ref' in row.keys() else None) if row else None

    def create_ticket(self, owner_account_id, subject, service, priority, actor, body,
                      message_id=None, in_reply_to=None, references=()):
        import json, uuid
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            number = db.execute('SELECT COALESCE(MAX(number),0)+1 FROM ticker_tickets').fetchone()[0]
            ticket_id, now = uuid.uuid4().hex, _now()
            db.execute('INSERT INTO ticker_tickets(id,number,owner_account_id,subject,service,priority,status,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)',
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
            db.execute('INSERT INTO ticker_tickets(id,number,owner_account_id,subject,service,priority,status,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)',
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

    def get_ticket_by_number(self, number, owner_account_id):
        """Resolve a public ticket number only within its trusted account scope."""
        db = self._connect()
        try:
            row = db.execute(
                'SELECT * FROM ticker_tickets WHERE number=? AND owner_account_id=?',
                (int(number), str(owner_account_id))).fetchone()
            return self._ticket(row)
        finally:
            db.close()

    def list_tickets(self, owner_account_id=None, status=None, priority=None, query=None, limit=100,
                     include_internal_search=False, assignee_ref=None, unassigned=False):
        clauses, args = [], []
        if owner_account_id is not None: clauses.append('owner_account_id=?'); args.append(owner_account_id)
        if status is not None: clauses.append('status=?'); args.append(status)
        if priority is not None: clauses.append('priority=?'); args.append(priority)
        if assignee_ref is not None: clauses.append('assignee_ref=?'); args.append(assignee_ref)
        if unassigned: clauses.append('assignee_ref IS NULL')
        if query:
            clauses.append('(subject LIKE ? OR id LIKE ? OR CAST(number AS TEXT) LIKE ? OR EXISTS(SELECT 1 FROM ticker_messages sm WHERE sm.ticket_id=ticker_tickets.id AND sm.body LIKE ?'+('' if include_internal_search else ' AND sm.internal=0')+'))')
            args.extend([f'%{query}%'] * 4)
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

    def events(self, ticket_id, include_internal=False):
        db = self._connect()
        try:
            query='SELECT * FROM ticker_events WHERE ticket_id=?'+('' if include_internal else " AND action!='internal_note'")+' ORDER BY id'
            return tuple(dict(row) for row in db.execute(query,(ticket_id,)).fetchall())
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
            rows = db.execute('''SELECT DISTINCT t.* FROM ticker_tickets t JOIN ticker_messages m ON m.ticket_id=t.id
                                WHERE m.message_id=? LIMIT 2''', (message_id,)).fetchall()
            if len(rows)>1: return None
            row=rows[0] if rows else None
            return self._ticket(row)
        finally: db.close()

    def place_in_triage(self, envelope, parsed, reason):
        import json
        key = envelope.origin.source_key
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT OR IGNORE INTO ticker_email_origins(source_key,outcome,created_at) VALUES(?,?,?)',
                       (key, 'triage', _now()))
            sender = parsed.sender if parsed else '[unparseable]'
            subject = parsed.subject if parsed else '[unparseable message]'
            body = parsed.text if parsed else ''
            message_id = parsed.message_id if parsed else None
            in_reply_to = parsed.in_reply_to if parsed else None
            references = json.dumps(list(parsed.references)) if parsed else '[]'
            db.execute('''INSERT OR IGNORE INTO ticker_email_triage
                (source_key,mailbox,uidvalidity,uid,sender,subject,body,message_id,in_reply_to,references_json,status,reason,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,'pending',?,?,?)''',
                (key,envelope.origin.mailbox,envelope.origin.uidvalidity,envelope.origin.uid,
                 sender,subject,body,message_id,in_reply_to,references,str(reason)[:120],_now(),_now()))
            db.commit()
            return db.execute('SELECT id FROM ticker_email_triage WHERE source_key=?',(key,)).fetchone()['id']
        except Exception:
            db.rollback(); raise
        finally: db.close()

    def list_triage(self, status='pending', limit=100):
        db = self._connect()
        try:
            return tuple(dict(row) for row in db.execute(
                'SELECT id,source_key,sender,subject,body,message_id,in_reply_to,references_json,status,reason,created_at FROM ticker_email_triage WHERE status=? ORDER BY id LIMIT ?',
                (status,max(1,min(int(limit),200)))).fetchall())
        finally: db.close()

    def resolve_triage(self, triage_id, actor, action, ticket_id=None):
        import json
        if action not in ('associate','reject','archive'):
            raise ValueError('invalid_triage_action')
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT * FROM ticker_email_triage WHERE id=? AND status=\'pending\'',(triage_id,)).fetchone()
            if row is None:
                db.rollback(); return False
            outcome = {'associate':'associated','reject':'rejected','archive':'archived'}[action]
            if action == 'associate':
                ticket = db.execute('SELECT * FROM ticker_tickets WHERE id=?',(ticket_id,)).fetchone()
                if ticket is None: raise LookupError('ticket_not_found')
                # The caller has already performed current Core authorization for this ticket.
                db.execute('''INSERT INTO ticker_messages(ticket_id,author_id,body,internal,created_at,message_id,in_reply_to,references_json)
                              VALUES(?,?,?,0,?,?,?,?)''',
                    (ticket_id,actor.user_id,row['body'] or '[empty message]',_now(),row['message_id'],row['in_reply_to'],row['references_json']))
                db.execute('UPDATE ticker_tickets SET updated_at=? WHERE id=?',(_now(),ticket_id))
            db.execute('UPDATE ticker_email_triage SET status=?,updated_at=?,resolved_by=?,resolved_ticket_id=? WHERE id=?',
                       (outcome,_now(),actor.user_id,ticket_id if action=='associate' else None,triage_id))
            db.execute('UPDATE ticker_email_origins SET outcome=?,ticket_id=? WHERE source_key=?',
                       (outcome,ticket_id if action=='associate' else None,row['source_key']))
            db.execute('INSERT INTO ticker_email_triage_events(triage_id,actor_id,action,ticket_id,created_at) VALUES(?,?,?,?,?)',
                       (triage_id,actor.user_id,action,ticket_id,_now()))
            db.execute('INSERT INTO ticker_events(ticket_id,actor_id,action,new_value,created_at) VALUES(?,?,?,?,?)',
                       (ticket_id or 'triage',actor.user_id,'email_triage_'+action,str(triage_id),_now())) if ticket_id else None
            db.commit(); return True
        except Exception:
            db.rollback(); raise
        finally: db.close()

    def triage_record(self, triage_id):
        db=self._connect()
        try:
            row=db.execute('SELECT * FROM ticker_email_triage WHERE id=?',(triage_id,)).fetchone()
            return dict(row) if row else None
        finally: db.close()

    def triage_candidates(self, query='', limit=50):
        db=self._connect()
        try:
            term='%'+str(query)[:100]+'%'
            return tuple(self._ticket(row) for row in db.execute('''SELECT * FROM ticker_tickets
                WHERE subject LIKE ? OR id LIKE ? OR CAST(number AS TEXT) LIKE ?
                ORDER BY updated_at DESC LIMIT ?''',(term,term,term,max(1,min(int(limit),100)))).fetchall())
        finally: db.close()

    def enqueue_public_message(self, ticket_id, message_id, recipient, sender_identity, idempotency_key):
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            message = db.execute('SELECT internal FROM ticker_messages WHERE id=? AND ticket_id=?',
                                 (message_id,ticket_id)).fetchone()
            if message is None or message['internal']:
                raise PermissionError('message_not_deliverable')
            existing=db.execute('SELECT id,ticket_id,message_id,recipient,sender_identity FROM ticker_outbox WHERE idempotency_key=?',(idempotency_key,)).fetchone()
            if existing:
                if (existing['ticket_id'],existing['message_id'],existing['recipient'],existing['sender_identity']) != (ticket_id,message_id,recipient,sender_identity):
                    raise ValueError('outbox_idempotency_conflict')
                db.commit(); return existing['id']
            db.execute('''INSERT OR IGNORE INTO ticker_outbox
                (idempotency_key,ticket_id,message_id,recipient,sender_identity,state,created_at,updated_at)
                VALUES(?,?,?,?,?,'pending',?,?)''',
                (idempotency_key,ticket_id,message_id,recipient,sender_identity,_now(),_now()))
            row = db.execute('SELECT id FROM ticker_outbox WHERE idempotency_key=?',(idempotency_key,)).fetchone()
            db.commit(); return row['id']
        except Exception:
            db.rollback(); raise
        finally: db.close()

    def claim_outbox(self, outbox_id):
        import uuid
        db=self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM ticker_outbox WHERE id=?',(outbox_id,)).fetchone()
            if row is None: db.rollback(); return None,'not_found'
            if row['state'] in ('uncertain','accepted','rejected','reconciled','sending'):
                db.rollback(); return None,row['state']
            token=uuid.uuid4().hex; now_dt=datetime.now(timezone.utc); now=now_dt.isoformat()
            lease_until=(now_dt+timedelta(minutes=2)).isoformat()
            updated=db.execute("UPDATE ticker_outbox SET state='sending',attempts=attempts+1,lease_token=?,lease_until=?,updated_at=? WHERE id=? AND state='pending'",
                       (token,lease_until,now,outbox_id))
            if updated.rowcount != 1: db.rollback(); return None,'busy'
            db.execute('INSERT INTO ticker_outbox_attempts(outbox_id,attempt_token,state,started_at) VALUES(?,?,\'sending\',?)',
                       (outbox_id,token,now))
            claimed=dict(db.execute('SELECT * FROM ticker_outbox WHERE id=?',(outbox_id,)).fetchone())
            db.commit(); return claimed,token
        except Exception:
            db.rollback(); raise
        finally: db.close()

    def finish_outbox(self, outbox_id, attempt_token, result):
        from .models import SubmissionResult
        state={SubmissionResult.ACCEPTED:'accepted',SubmissionResult.REJECTED:'rejected',SubmissionResult.UNKNOWN:'uncertain'}.get(result)
        if state is None: raise ValueError('invalid_submission_result')
        db=self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT state,lease_token FROM ticker_outbox WHERE id=?',(outbox_id,)).fetchone()
            if row is None or row['state']!='sending' or row['lease_token']!=attempt_token:
                db.rollback(); return 'stale_attempt'
            now=_now()
            db.execute('UPDATE ticker_outbox SET state=?,lease_until=NULL,updated_at=? WHERE id=?',(state,now,outbox_id))
            db.execute('UPDATE ticker_outbox_attempts SET state=?,finished_at=? WHERE attempt_token=?',(state,now,attempt_token))
            db.commit(); return state
        except Exception:
            db.rollback(); raise
        finally: db.close()

    def cancel_outbox_claim(self, outbox_id, attempt_token):
        db=self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT state,lease_token FROM ticker_outbox WHERE id=?',(outbox_id,)).fetchone()
            if row is None or row['state']!='sending' or row['lease_token']!=attempt_token:
                db.rollback(); return False
            now=_now()
            db.execute("UPDATE ticker_outbox SET state='pending',lease_token=NULL,lease_until=NULL,updated_at=? WHERE id=?",(now,outbox_id))
            db.execute("UPDATE ticker_outbox_attempts SET state='cancelled',finished_at=?,detail='authorization_revoked_before_smtp' WHERE attempt_token=?",(now,attempt_token))
            db.commit(); return True
        except Exception:
            db.rollback(); raise
        finally: db.close()

    def recover_outbox_after_restart(self):
        """A crash during SMTP is ambiguous; never turn sending back into pending."""
        db=self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            now=_now()
            rows=db.execute("SELECT id,lease_token FROM ticker_outbox WHERE state='sending' AND lease_until<=?",(now,)).fetchall()
            for row in rows:
                db.execute("UPDATE ticker_outbox SET state='uncertain',lease_until=NULL,updated_at=? WHERE id=?",
                           (now,row['id']))
                db.execute("UPDATE ticker_outbox_attempts SET state='uncertain',finished_at=?,detail='process_restart_during_submission' WHERE attempt_token=?",
                           (now,row['lease_token']))
            db.commit(); return len(rows)
        except Exception:
            db.rollback(); raise
        finally: db.close()

    def reconcile_outbox(self, outbox_id, actor, decision, evidence):
        import uuid
        if decision not in ('accepted','rejected') or not isinstance(evidence,str) or not evidence.strip() or len(evidence)>500:
            raise ValueError('invalid_reconciliation')
        db=self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT state FROM ticker_outbox WHERE id=?',(outbox_id,)).fetchone()
            if row is None: raise LookupError('outbox_not_found')
            if row['state']!='uncertain': raise ValueError('outbox_not_uncertain')
            now=_now()
            db.execute("UPDATE ticker_outbox SET state='reconciled',smtp_reference=?,last_error=?,updated_at=? WHERE id=?",
                       (decision, evidence.strip(), now,outbox_id))
            db.execute('INSERT INTO ticker_outbox_attempts(outbox_id,attempt_token,state,started_at,finished_at,detail) VALUES(?,?,?,?,?,?)',
                       (outbox_id,'reconcile-'+str(outbox_id)+'-'+str(uuid.uuid4().hex),decision,now,now,evidence.strip()))
            db.commit(); return 'reconciled_'+decision
        except Exception:
            db.rollback(); raise
        finally: db.close()

    def list_outbox(self, states=None, limit=100):
        db=self._connect()
        try:
            sql='SELECT id,idempotency_key,ticket_id,message_id,recipient,state,attempts,created_at,updated_at,last_error FROM ticker_outbox'
            args=[]
            if states:
                values=tuple(states); sql+=' WHERE state IN ('+','.join('?' for _ in values)+')'; args.extend(values)
            sql+=' ORDER BY id LIMIT ?'; args.append(max(1,min(int(limit),200)))
            return tuple(dict(row) for row in db.execute(sql,args).fetchall())
        finally: db.close()

    def outbox_item(self, outbox_id):
        db=self._connect()
        try:
            row=db.execute('SELECT * FROM ticker_outbox WHERE id=?',(outbox_id,)).fetchone()
            return dict(row) if row else None
        finally: db.close()

    def find_thread_ticket(self, references=(), in_reply_to=None):
        matches=self.find_thread_matches(references,in_reply_to)
        return matches[0] if len(matches)==1 else None

    def find_thread_matches(self, references=(), in_reply_to=None):
        candidates = tuple(dict.fromkeys(([in_reply_to] if in_reply_to else []) + list(reversed(references))))
        matches={}
        for message_id in candidates:
            for match in self.find_all_by_message_id(message_id): matches[match.id]=match
        return tuple(matches.values())

    def find_all_by_message_id(self,message_id):
        db=self._connect()
        try:
            rows=db.execute('''SELECT DISTINCT t.* FROM ticker_tickets t JOIN ticker_messages m ON m.ticket_id=t.id
                               WHERE m.message_id=? LIMIT 10''',(message_id,)).fetchall()
            return tuple(self._ticket(row) for row in rows)
        finally: db.close()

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

    def set_assignee(self, ticket_id, actor, assignee_ref):
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT * FROM ticker_tickets WHERE id=?', (ticket_id,)).fetchone()
            if not row:
                db.rollback()
                return None, None
            previous = row['assignee_ref']
            if previous != assignee_ref:
                now = _now()
                db.execute('UPDATE ticker_tickets SET assignee_ref=?,updated_at=? WHERE id=?',
                           (assignee_ref, now, ticket_id))
                action = 'assigned' if previous is None and assignee_ref is not None else (
                    'unassigned' if assignee_ref is None else 'reassigned')
                db.execute('INSERT INTO ticker_events(ticket_id,actor_id,action,old_value,new_value,created_at) VALUES(?,?,?,?,?,?)',
                           (ticket_id, actor.user_id, action,
                            'unassigned' if previous is None else 'assigned',
                            'unassigned' if assignee_ref is None else 'assigned', now))
            row = db.execute('SELECT * FROM ticker_tickets WHERE id=?', (ticket_id,)).fetchone()
            db.commit()
            return self._ticket(row), previous
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def run_assistant_once(self, actor_id, account_id, action_id, idempotency_key,
                           payload, operation):
        """Commit a plugin action's effect and replay record in one transaction."""
        import json, re
        if (not isinstance(idempotency_key, str)
                or re.fullmatch(r'[A-Za-z0-9_-]{16,128}', idempotency_key) is None):
            raise ValueError('invalid_assistant_idempotency_key')
        canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                               separators=(',', ':'), allow_nan=False)
        payload_hash = hashlib.sha256(canonical.encode('utf-8')).hexdigest()
        actor_ref = hashlib.sha256(str(actor_id).encode('utf-8')).hexdigest()
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('''SELECT payload_hash,result_json FROM ticker_assistant_idempotency
                WHERE actor_ref=? AND account_id=? AND action_id=? AND idempotency_key=?''',
                (actor_ref, str(account_id), str(action_id), idempotency_key)).fetchone()
            if row is not None:
                if row['payload_hash'] != payload_hash:
                    raise ValueError('assistant_idempotency_conflict')
                result = json.loads(row['result_json'])
                db.commit()
                return result, False
            result = operation(db)
            encoded = json.dumps(result, ensure_ascii=False, sort_keys=True,
                                 separators=(',', ':'), allow_nan=False)
            if len(encoded.encode('utf-8')) > 16_384:
                raise ValueError('assistant_result_too_large')
            db.execute('''INSERT INTO ticker_assistant_idempotency
                (actor_ref,account_id,action_id,idempotency_key,payload_hash,result_json,created_at)
                VALUES(?,?,?,?,?,?,?)''',
                (actor_ref, str(account_id), str(action_id), idempotency_key,
                 payload_hash, encoded, _now()))
            db.commit()
            return result, True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def bind_resource_reference(self, resource_id, resource_type, owner_account_id, ticket_id):
        """Persist only public Registry IDs returned for this plugin's own records."""
        if resource_type not in ('ticket', 'ticket_thread'):
            raise ValueError('ticker_resource_type_invalid')
        if any(not isinstance(value, str) or not value or len(value) > 255
               for value in (resource_id, owner_account_id, ticket_id)):
            raise ValueError('ticker_resource_reference_invalid')
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            ticket = db.execute('SELECT owner_account_id FROM ticker_tickets WHERE id=?',
                                (ticket_id,)).fetchone()
            if ticket is None or ticket['owner_account_id'] != owner_account_id:
                raise PermissionError('ticker_resource_account_mismatch')
            db.execute('''INSERT INTO ticker_resource_refs
                (resource_id,resource_type,owner_account_id,ticket_id,created_at)
                VALUES(?,?,?,?,?)
                ON CONFLICT(owner_account_id,resource_type,ticket_id) DO UPDATE SET
                    resource_id=excluded.resource_id,created_at=excluded.created_at''',
                (resource_id, resource_type, owner_account_id, ticket_id, _now()))
            db.commit()
            return True
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def resolve_resource_reference(self, resource_id, resource_type, owner_account_id):
        """Resolve a host-authorized Registry reference only within active account scope."""
        if resource_type not in ('ticket', 'ticket_thread'):
            return None
        db = self._connect()
        try:
            row = db.execute('''SELECT ticket_id FROM ticker_resource_refs
                WHERE resource_id=? AND resource_type=? AND owner_account_id=?''',
                (resource_id, resource_type, owner_account_id)).fetchone()
            return row['ticket_id'] if row else None
        finally:
            db.close()
