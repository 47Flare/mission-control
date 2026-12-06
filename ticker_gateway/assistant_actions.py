"""Protocol-neutral handlers for the Atlas ``assistant_actions`` contract.

The host owns discovery, approval, identity, account context, authorization,
confirmation tickets and audit. Ticker owns only named ticket operations and
their transactional idempotency records. No email transport is called here.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import uuid

from .tickets import MAX_BODY, MAX_SUBJECT, PRIORITIES, STATUSES, TicketActor


def _now():
    return datetime.now(timezone.utc).isoformat()


def _json_text(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False)


class TicketAssistantActions:
    """Adapt trusted broker principals to existing Ticker domain use cases."""

    def __init__(self, service, gateway=None, *, action_context_provider=None,
                 request_factory=None, require_action_context=False):
        if service is None:
            raise ValueError('ticket_service_required')
        self.service = service
        self.gateway = gateway
        self.action_context_provider = action_context_provider
        self.request_factory = request_factory
        self.require_action_context = bool(require_action_context)
        from importlib.resources import files
        self.manifest = json.loads(files(__package__).joinpath('manifest.json')
                                   .read_text(encoding='utf-8'))
        self.manifest_services = set(self.manifest.get('services', ()))
        self.actions_by_id = {item['id']: item
                              for item in self.manifest.get('assistant_actions', ())}

    def _require_action_actor(self, actor, action_id):
        if not actor.is_superadmin:
            return
        action_service = self.actions_by_id.get(action_id, {}).get('service')
        if not action_service or action_service not in self.manifest_services:
            # Superadmin resource grants are family-bound to a canonical service.
            # A role alone cannot substitute for that grant.
            raise PermissionError('superadmin_service_grant_unavailable')

    def _authorize_action(self, actor, permission, *, resource_id=None,
                          resource_type=None, account_id=None,
                          assistant_action_context=None, action_id=None):
        """Validate the ephemeral broker lease or a legacy request-scoped view."""
        context = assistant_action_context
        if context is not None:
            require_current = getattr(context, 'require_current', None)
            if not callable(require_current):
                return False
            try:
                current = require_current()
                if current is False:
                    return False
                declaration = self.actions_by_id.get(action_id) if action_id else None
                if declaration is None or declaration.get('capability') != permission:
                    return False
                expected_context = {
                    'plugin_id': self.manifest.get('name'),
                    'action_id': self.manifest.get('name') + '.' + action_id,
                    'action_version': declaration.get('version'),
                    'capability': permission,
                    'scope': declaration.get('scope'),
                    'service_key': declaration.get('service'),
                    'resource_type': resource_type or declaration.get('resource_type'),
                    'resource_id': resource_id,
                }
                for field, expected in expected_context.items():
                    if getattr(context, field, object()) != expected:
                        return False
                context_client = getattr(context, 'client', None)
                expected_account = account_id or actor.account_id
                if (context_client is None
                        or getattr(context_client, 'access_account_id', None)
                           != expected_account):
                    return False
                refs = tuple(getattr(context, 'resource_refs', ()))
                if resource_id is None and refs:
                    return False
                if resource_id is not None and (resource_type, resource_id) not in refs:
                    return False
                return True
            except Exception:
                return False
        if callable(self.action_context_provider):
            try:
                context = self.action_context_provider()
            except Exception:
                context = None
        if self.require_action_context and context is None:
            return False
        if context is not None:
            identity = getattr(context, 'identity', None)
            client = getattr(context, 'client', None)
            if (identity is None or client is None
                    or identity.subject_id != actor.user_id
                    or identity.role != ('superadmin' if actor.is_superadmin else 'client')
                    or client.access_account_id != actor.account_id):
                return False
            if not callable(self.request_factory) or not callable(getattr(context, 'authorize', None)):
                return False
            target_id = resource_id or actor.account_id
            target_type = resource_type or 'account'
            try:
                request = self.request_factory(
                    identity=identity, permission=permission, client=client,
                    resource_id=target_id, resource_type=target_type)
                decision = context.authorize(request)
                return getattr(decision, 'allowed', False) is True
            except Exception:
                return False
        return bool(self.service.authorization.authorize_ticket(
            actor, permission, account_id or actor.account_id))

    @staticmethod
    def actor(principal, client=None):
        identity = getattr(principal, 'identity', None)
        # Core's action broker supplies its host-minted active account context
        # as a separate handler argument; it is not necessarily copied onto
        # the OAuth principal object.
        if client is None:
            client = getattr(principal, 'client', None)
        if identity is None or getattr(identity, 'authenticated', False) is not True:
            raise PermissionError('authenticated_identity_required')
        subject_id = getattr(identity, 'subject_id', None)
        if not isinstance(subject_id, str) or not subject_id:
            raise PermissionError('authenticated_identity_required')
        active_account = getattr(client, 'access_account_id', None) if client is not None else None
        role = str(getattr(identity, 'role', '')).lower()
        if not active_account:
            raise PermissionError('active_account_required')
        return TicketActor(subject_id, str(active_account), role == 'superadmin')

    @staticmethod
    def summary(ticket):
        return {
            'number': ticket.number,
            # The Core candidate's strict result schema reserves "subject" as
            # an authority field; expose the same display text as "title".
            'title': ticket.subject,
            'service': ticket.service,
            'status': ticket.status,
            'priority': ticket.priority,
            'updated_at': ticket.updated_at,
            'assigned': ticket.assignee_ref is not None,
        }

    def handlers(self):
        return {
            'ticket.list': self.list_tickets,
            'ticket.get': self.read_ticket,
            'ticket.history': self.history,
            'ticket.thread': self.thread,
            'ticket.create': self.create_ticket,
            'ticket.reply': self.reply,
            'ticket.update': self.update,
            'ticket.assign_to_self': self.assign_to_self,
            'ticket.unassign': self.unassign,
        }

    def list_tickets(self, *, parameters, principal, client=None, resource_id=None,
                     idempotency_key=None, assistant_action_context=None):
        actor = self.actor(principal, client)
        self._require_action_actor(actor, 'ticket.list')
        status, priority, query = (parameters.get('status'), parameters.get('priority'),
                                   parameters.get('query'))
        if status is not None and status not in STATUSES:
            raise ValueError('invalid_status')
        if priority is not None and priority not in PRIORITIES:
            raise ValueError('invalid_priority')
        if query is not None and (not isinstance(query, str) or len(query) > 120):
            raise ValueError('invalid_query')
        limit = max(1, min(int(parameters.get('limit', 50)), 50))
        if not self._authorize_action(actor, 'ticker:view',
                                       assistant_action_context=assistant_action_context,
                                       action_id='ticket.list'):
            raise PermissionError('authorization_denied')
        # The broker-selected account is the entire listing scope, including for
        # administrators. Cross-account discovery requires a separate Core grant.
        rows = self.service.repository.list_tickets(
            owner_account_id=actor.account_id, status=status, priority=priority,
            query=query, limit=limit, include_internal_search=False)
        return {'tickets': [self.summary(ticket) for ticket in rows]}

    def read_ticket(self, *, parameters, principal, client=None, resource_id=None,
                    idempotency_key=None, assistant_action_context=None):
        actor = self.actor(principal, client)
        self._require_action_actor(actor, 'ticket.get')
        ticket = self._authorized_account_ticket(
            actor, parameters, 'ticker:view', action_id='ticket.get',
            assistant_action_context=assistant_action_context)
        if ticket is None:
            raise LookupError('ticket_not_found')
        return self.summary(ticket)

    def history(self, *, parameters, principal, client=None, resource_id=None,
                idempotency_key=None, assistant_action_context=None):
        actor = self.actor(principal, client)
        self._require_action_actor(actor, 'ticket.history')
        ticket = self._authorized_account_ticket(
            actor, parameters, 'ticker:view', action_id='ticket.history',
            assistant_action_context=assistant_action_context)
        if ticket is None:
            raise LookupError('ticket_not_found')
        events = self.service.repository.events(ticket.id, include_internal=False)
        limit = max(1, min(int(parameters.get('limit', 50)), 100))
        return {'events': [
            {key: event[key] for key in ('action', 'old_value', 'new_value', 'created_at')
             if event.get(key) is not None}
            for event in events[-limit:]
        ]}

    def thread(self, *, parameters, principal, client=None, resource_id=None,
               idempotency_key=None, assistant_action_context=None):
        actor = self.actor(principal, client)
        self._require_action_actor(actor, 'ticket.thread')
        ticket = self._authorized_account_ticket(
            actor, parameters, 'ticker:view', action_id='ticket.thread',
            assistant_action_context=assistant_action_context)
        if ticket is None:
            raise LookupError('ticket_not_found')
        messages = self.service.repository.messages(ticket.id, include_internal=False)
        limit = max(1, min(int(parameters.get('limit', 30)), 50))
        # Never pass internal notes to the assistant, even for an administrative principal.
        return {'messages': [
            {'author': 'self' if item.author_id == actor.user_id else 'other',
             'body': item.body[:4096], 'created_at': item.created_at,
             'truncated': len(item.body) > 4096}
            for item in messages if not item.internal
        ][-limit:]}

    def create_ticket(self, *, parameters, principal, client=None, resource_id=None,
                      idempotency_key=None, assistant_action_context=None):
        actor = self.actor(principal, client)
        self._require_action_actor(actor, 'ticket.create')
        subject = self.service._text(parameters.get('title'), MAX_SUBJECT)
        body = self.service._text(parameters.get('body'), MAX_BODY)
        service_name = parameters.get('service', 'other')
        priority = parameters.get('priority', 'normal')
        if not isinstance(service_name, str) or not service_name or len(service_name) > 64:
            raise ValueError('invalid_service')
        if priority not in PRIORITIES:
            raise ValueError('invalid_priority')
        if not actor.account_id or not self._authorize_action(
                actor, 'ticker:create', assistant_action_context=assistant_action_context,
                action_id='ticket.create'):
            raise PermissionError('authorization_denied')
        payload = {'subject': subject, 'body': body, 'service': service_name,
                   'priority': priority, 'resource_id': None}

        def operation(db):
            if not self._authorize_action(
                    actor, 'ticker:create', account_id=actor.account_id,
                    assistant_action_context=assistant_action_context,
                    action_id='ticket.create'):
                raise PermissionError('authorization_revoked')
            number = db.execute('SELECT COALESCE(MAX(number),0)+1 FROM ticker_tickets').fetchone()[0]
            ticket_id, now = uuid.uuid4().hex, _now()
            db.execute('''INSERT INTO ticker_tickets
                (id,number,owner_account_id,subject,service,priority,status,created_by,created_at,updated_at)
                VALUES(?,?,?,?,?,?,'open',?,?,?)''',
                (ticket_id, number, actor.account_id, subject, service_name, priority,
                 actor.user_id, now, now))
            db.execute('''INSERT INTO ticker_messages
                (ticket_id,author_id,body,internal,created_at,references_json)
                VALUES(?,?,?,0,?,'[]')''', (ticket_id, actor.user_id, body, now))
            db.execute('''INSERT INTO ticker_events(ticket_id,actor_id,action,new_value,created_at)
                VALUES(?,?,'created','open',?)''', (ticket_id, actor.user_id, now))
            return {'ticket_id': ticket_id, 'number': number, 'status': 'open'}

        result, executed = self._once(actor, 'ticket.create', idempotency_key, payload, operation)
        ticket = self.service.repository.get_ticket(result['ticket_id'])
        if executed:
            self.service._audit(actor, 'ticket.created', 'created', 'assistant_create', ticket,
                                permission='ticker:create', state='open')
        if ticket is not None:
            self.service._register_resource(actor, ticket)
        return {'number': result['number'], 'status': result['status']}

    def reply(self, *, parameters, principal, client=None, resource_id=None,
              idempotency_key=None, assistant_action_context=None):
        actor = self.actor(principal, client)
        self._require_action_actor(actor, 'ticket.reply')
        if actor.is_superadmin:
            raise PermissionError('client_reply_only')
        ticket = self._authorized_account_ticket(
            actor, parameters, 'ticker:reply', action_id='ticket.reply',
            assistant_action_context=assistant_action_context)
        if ticket is None:
            raise LookupError('ticket_not_found')
        if ticket.status == 'closed':
            raise ValueError('ticket_closed')
        permission = 'ticker:reply'
        if not self._authorize_action(
                actor, permission, account_id=ticket.owner_account_id,
                assistant_action_context=assistant_action_context,
                action_id='ticket.reply'):
            raise PermissionError('authorization_denied')
        body = self.service._text(parameters.get('body'), MAX_BODY)
        payload = {'ticket_number': ticket.number, 'body': body}

        def operation(db):
            row = db.execute('SELECT owner_account_id,status FROM ticker_tickets WHERE id=?',
                             (ticket.id,)).fetchone()
            if row is None or row['owner_account_id'] != ticket.owner_account_id:
                raise PermissionError('ticket_unavailable')
            if not self._authorize_action(actor, permission,
                                          account_id=ticket.owner_account_id,
                                          assistant_action_context=assistant_action_context,
                                          action_id='ticket.reply'):
                raise PermissionError('authorization_revoked')
            if row['status'] == 'closed':
                raise ValueError('ticket_closed')
            now = _now()
            cursor = db.execute('''INSERT INTO ticker_messages
                (ticket_id,author_id,body,internal,created_at,references_json)
                VALUES(?,?,?,0,?,'[]')''', (ticket.id, actor.user_id, body, now))
            db.execute('UPDATE ticker_tickets SET updated_at=? WHERE id=?', (now, ticket.id))
            db.execute('INSERT INTO ticker_events(ticket_id,actor_id,action,created_at) VALUES(?,?,\'reply\',?)',
                       (ticket.id, actor.user_id, now))
            return {'ticket_id': ticket.id, 'message_id': cursor.lastrowid,
                    'number': ticket.number, 'created_at': now,
                    'delivery': 'dashboard_thread_only'}

        result, executed = self._once(actor, 'ticket.reply', idempotency_key, payload, operation,
                                      account_id=ticket.owner_account_id)
        updated_ticket = self.service.repository.get_ticket(ticket.id)
        if executed:
            self.service._audit(actor, 'ticket.reply_added', 'created', 'assistant_reply', ticket,
                                permission=permission, state=ticket.status)
        if updated_ticket is not None:
            self.service._register_resource(actor, updated_ticket, client_permission='ticker:reply')
        return {'number': result['number'], 'created_at': result['created_at'],
                'delivery': result['delivery']}

    def reply_to_customer(self, *, parameters, principal, client=None, resource_id=None,
                          idempotency_key=None, assistant_action_context=None):
        """Commit an admin reply, then idempotently enqueue it via the gateway."""
        actor = self.actor(principal, client)
        self._require_action_actor(actor, 'ticket.reply_to_customer')
        if not actor.is_superadmin or not resource_id:
            raise PermissionError('administrative_ticket_required')
        ticket = self._authorized_ticket(
            actor, resource_id, 'ticker:admin', 'ticket',
            assistant_action_context=assistant_action_context,
            action_id='ticket.reply_to_customer')
        if ticket is None:
            raise LookupError('ticket_not_found')
        if ticket.status == 'closed':
            raise ValueError('ticket_closed')
        if not self._authorize_action(actor, 'ticker:admin', resource_id=resource_id,
                                      resource_type='ticket',
                                      account_id=ticket.owner_account_id,
                                      assistant_action_context=assistant_action_context,
                                      action_id='ticket.reply_to_customer'):
            raise PermissionError('authorization_denied')
        body = self.service._text(parameters.get('body'), MAX_BODY)
        payload = {'resource_id': ticket.id, 'body': body}

        def operation(db):
            row = db.execute('SELECT owner_account_id,status FROM ticker_tickets WHERE id=?',
                             (ticket.id,)).fetchone()
            if row is None or row['owner_account_id'] != ticket.owner_account_id:
                raise PermissionError('ticket_unavailable')
            if not self._authorize_action(actor, 'ticker:admin', resource_id=resource_id,
                                          resource_type='ticket',
                                          account_id=ticket.owner_account_id,
                                          assistant_action_context=assistant_action_context,
                                          action_id='ticket.reply_to_customer'):
                raise PermissionError('authorization_revoked')
            if row['status'] == 'closed':
                raise ValueError('ticket_closed')
            now = _now()
            cursor = db.execute('''INSERT INTO ticker_messages
                (ticket_id,author_id,body,internal,created_at,references_json)
                VALUES(?,?,?,0,?,'[]')''', (ticket.id, actor.user_id, body, now))
            db.execute('UPDATE ticker_tickets SET updated_at=? WHERE id=?', (now, ticket.id))
            db.execute('''INSERT INTO ticker_events(ticket_id,actor_id,action,created_at)
                VALUES(?,?,'reply',?)''', (ticket.id, actor.user_id, now))
            return {'ticket_id': ticket.id, 'message_id': cursor.lastrowid,
                    'number': ticket.number, 'created_at': now}

        result, executed = self._once(actor, 'ticket.reply_to_customer', idempotency_key,
                                      payload, operation, account_id=ticket.owner_account_id)
        updated_ticket = self.service.repository.get_ticket(ticket.id)
        if executed:
            self.service._audit(actor, 'ticket.reply_added', 'created',
                                'assistant_customer_reply', ticket,
                                permission='ticker:admin', state=ticket.status)
        if updated_ticket is not None:
            self.service._register_resource(actor, updated_ticket, client_permission='ticker:admin')

        queue_status = 'unavailable'
        prepare = getattr(self.gateway, 'prepare_public_reply', None)
        if callable(prepare):
            try:
                if not self._authorize_action(actor, 'ticker:admin',
                                              resource_id=resource_id,
                                              resource_type='ticket',
                                              account_id=ticket.owner_account_id,
                                              assistant_action_context=assistant_action_context,
                                              action_id='ticket.reply_to_customer'):
                    return {'number': result['number'], 'created_at': result['created_at'],
                            'email_queue_status': 'authorization_revoked'}
                # Retry enqueue after committed action replay; the gateway queue
                # owns the stable message idempotency and cannot double-enqueue.
                queue_status = str(prepare(str(result['message_id'])))[:32]
            except Exception:
                queue_status = 'enqueue_failed'
        return {'number': result['number'], 'created_at': result['created_at'],
                'email_queue_status': queue_status}

    def update(self, *, parameters, principal, client=None, resource_id=None,
               idempotency_key=None, assistant_action_context=None):
        actor = self.actor(principal, client)
        self._require_action_actor(actor, 'ticket.update')
        if not actor.is_superadmin or not resource_id:
            raise PermissionError('administrative_ticket_required')
        ticket = self._authorized_ticket(
            actor, resource_id, 'ticker:manage', 'ticket',
            assistant_action_context=assistant_action_context, action_id='ticket.update')
        if ticket is None:
            raise LookupError('ticket_not_found')
        if not self._authorize_action(actor, 'ticker:manage', resource_id=resource_id,
                                      resource_type='ticket',
                                      account_id=ticket.owner_account_id,
                                      assistant_action_context=assistant_action_context,
                                      action_id='ticket.update'):
            raise PermissionError('authorization_denied')
        status, priority = parameters.get('status'), parameters.get('priority')
        if status is None and priority is None:
            raise ValueError('ticket_update_empty')
        if status is not None and status not in STATUSES:
            raise ValueError('invalid_status')
        if priority is not None and priority not in PRIORITIES:
            raise ValueError('invalid_priority')
        payload = {'resource_id': ticket.id, 'status': status, 'priority': priority}

        def operation(db):
            row = db.execute('SELECT status,priority,owner_account_id FROM ticker_tickets WHERE id=?',
                             (ticket.id,)).fetchone()
            if row is None or row['owner_account_id'] != ticket.owner_account_id:
                raise PermissionError('ticket_unavailable')
            if not self._authorize_action(actor, 'ticker:manage', resource_id=resource_id,
                                          resource_type='ticket',
                                          account_id=ticket.owner_account_id,
                                          assistant_action_context=assistant_action_context,
                                          action_id='ticket.update'):
                raise PermissionError('authorization_revoked')
            new_status = status if status is not None else row['status']
            new_priority = priority if priority is not None else row['priority']
            now = _now()
            for field, old_value, new_value in (
                    ('status', row['status'], new_status),
                    ('priority', row['priority'], new_priority)):
                if old_value != new_value:
                    db.execute(f'UPDATE ticker_tickets SET {field}=?,updated_at=? WHERE id=?',
                               (new_value, now, ticket.id))
                    db.execute('''INSERT INTO ticker_events
                        (ticket_id,actor_id,action,old_value,new_value,created_at) VALUES(?,?,?,?,?,?)''',
                        (ticket.id, actor.user_id, field + '_changed', old_value, new_value, now))
            return {'ticket_id': ticket.id, 'status': new_status, 'priority': new_priority,
                    'changed_status': row['status'] != new_status,
                    'changed_priority': row['priority'] != new_priority}

        result, executed = self._once(actor, 'ticket.update', idempotency_key, payload, operation,
                                      account_id=ticket.owner_account_id)
        if executed:
            if result['changed_status']:
                self.service._audit(actor, 'ticket.state_changed', 'updated', 'assistant_update', ticket,
                                    permission='ticker:manage', state=result['status'],
                                    category='administration')
                if result['status'] == 'closed':
                    self.service._audit(actor, 'ticket.closed', 'updated', 'assistant_update', ticket,
                                        permission='ticker:manage', state='closed',
                                        category='administration')
            if result['changed_priority']:
                self.service._audit(actor, 'ticket.priority_changed', 'updated', 'assistant_update', ticket,
                                    permission='ticker:manage', category='administration')
        updated = self.service.repository.get_ticket(ticket.id)
        if updated is not None:
            self.service._register_resource(actor, updated, client_permission='ticker:manage')
        return {'number': ticket.number, 'status': result['status'],
                'priority': result['priority']}

    def assign_to_self(self, *, parameters, principal, client=None, resource_id=None,
                       idempotency_key=None, assistant_action_context=None):
        return self._set_assignee(parameters, principal, client, resource_id,
                                  idempotency_key, assistant_action_context, assign=True)

    def unassign(self, *, parameters, principal, client=None, resource_id=None,
                 idempotency_key=None, assistant_action_context=None):
        return self._set_assignee(parameters, principal, client, resource_id,
                                  idempotency_key, assistant_action_context, assign=False)

    def _set_assignee(self, parameters, principal, client, resource_id,
                      idempotency_key, assistant_action_context, *, assign):
        actor = self.actor(principal, client)
        action_id = 'ticket.assign_to_self' if assign else 'ticket.unassign'
        self._require_action_actor(actor, action_id)
        if not actor.is_superadmin or not resource_id:
            raise PermissionError('administrative_ticket_required')
        ticket = self._authorized_ticket(
            actor, resource_id, 'ticker:manage', 'ticket',
            assistant_action_context=assistant_action_context, action_id=action_id)
        if ticket is None:
            raise LookupError('ticket_not_found')
        if not self._authorize_action(actor, 'ticker:manage', resource_id=resource_id,
                                      resource_type='ticket',
                                      account_id=ticket.owner_account_id,
                                      assistant_action_context=assistant_action_context,
                                      action_id=action_id):
            raise PermissionError('authorization_denied')
        next_ref = self.service._identity_ref(actor.user_id) if assign else None
        payload = {'resource_id': ticket.id, 'assignee_ref': next_ref}

        def operation(db):
            row = db.execute('SELECT assignee_ref,owner_account_id FROM ticker_tickets WHERE id=?',
                             (ticket.id,)).fetchone()
            if row is None or row['owner_account_id'] != ticket.owner_account_id:
                raise PermissionError('ticket_unavailable')
            if not self._authorize_action(actor, 'ticker:manage', resource_id=resource_id,
                                          resource_type='ticket',
                                          account_id=ticket.owner_account_id,
                                          assistant_action_context=assistant_action_context,
                                          action_id=action_id):
                raise PermissionError('authorization_revoked')
            previous = row['assignee_ref']
            now = _now()
            if previous != next_ref:
                db.execute('UPDATE ticker_tickets SET assignee_ref=?,updated_at=? WHERE id=?',
                           (next_ref, now, ticket.id))
                event = ('assigned' if previous is None else 'reassigned') if assign else 'unassigned'
                db.execute('''INSERT INTO ticker_events
                    (ticket_id,actor_id,action,old_value,new_value,created_at) VALUES(?,?,?,?,?,?)''',
                    (ticket.id, actor.user_id, event,
                     'unassigned' if previous is None else 'assigned',
                     'assigned' if assign else 'unassigned', now))
            else:
                event = None
            return {'ticket_id': ticket.id, 'assigned': assign,
                    'audit_event': event}

        result, executed = self._once(actor, action_id, idempotency_key, payload,
                                      operation, account_id=ticket.owner_account_id)
        if executed and result['audit_event']:
            self.service._audit(actor, 'ticket.' + result['audit_event'], 'updated',
                                'assistant_assignment', ticket, permission='ticker:manage',
                                state=ticket.status, category='administration')
        return {'number': ticket.number, 'assigned': result['assigned']}

    def _once(self, actor, action_id, idempotency_key, payload, operation, *, account_id=None):
        repository = self.service.repository
        once = getattr(repository, 'run_assistant_once', None)
        if not callable(once):
            raise RuntimeError('durable_assistant_idempotency_unavailable')
        return once(actor.user_id, account_id or actor.account_id, action_id,
                    idempotency_key, payload, operation)

    def _authorized_ticket(self, actor, resource_id, permission, resource_type, *,
                           assistant_action_context=None, action_id=None):
        resolver = getattr(self.service.repository, 'resolve_resource_reference', None)
        if not callable(resolver):
            return None
        ticket_id = resolver(resource_id, resource_type, actor.account_id)
        if ticket_id is None:
            return None
        ticket = self.service.repository.get_ticket(ticket_id)
        if ticket is None:
            return None
        if not actor.is_superadmin and actor.account_id != ticket.owner_account_id:
            raise PermissionError('authorization_denied')
        if not self._authorize_action(actor, permission, resource_id=resource_id,
                                      resource_type=resource_type,
                                      account_id=ticket.owner_account_id,
                                      assistant_action_context=assistant_action_context,
                                      action_id=action_id):
            raise PermissionError('authorization_denied')
        return ticket

    def _authorized_account_ticket(self, actor, parameters, permission, *, action_id,
                                   assistant_action_context=None):
        """Resolve public number inside the broker-selected account; never trust a ref from input."""
        number = parameters.get('ticket_number')
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise ValueError('invalid_ticket_number')
        if not self._authorize_action(
                actor, permission, account_id=actor.account_id,
                assistant_action_context=assistant_action_context, action_id=action_id):
            raise PermissionError('authorization_denied')
        ticket = self.service.repository.get_ticket_by_number(number, actor.account_id)
        if ticket is None:
            return None
        if ticket.owner_account_id != actor.account_id:
            raise LookupError('ticket_not_found')
        return ticket


ACTION_IDS = (
    'ticket.list', 'ticket.get', 'ticket.history', 'ticket.thread', 'ticket.create',
    'ticket.reply', 'ticket.update',
    'ticket.assign_to_self', 'ticket.unassign',
)


def register_assistant_actions(context, service, gateway=None):
    """Register declared account actions and wait for Core's ephemeral lease.

    Atlas permits client/account-scoped actions without a service association.
    Resource-scoped actions require a service; Superadmin handlers independently
    fail closed until an action has a canonical service for family-bound grants.
    The broker must pass ``assistant_action_context`` to each invocation; Ticker
    never retains a Core authorization context between requests.
    """
    register = getattr(context, 'register_assistant_action', None)
    if not callable(register) or service is None:
        return ()
    from importlib.resources import files
    manifest = json.loads(files(__package__).joinpath('manifest.json').read_text(encoding='utf-8'))
    manifest_services = set(manifest.get('services', ()))
    declared = {item['id']: item for item in manifest.get('assistant_actions', ())}
    core_services = getattr(context, 'services', None)

    handlers = TicketAssistantActions(
        service, gateway, require_action_context=True).handlers()
    accepted = []
    for action_id in ACTION_IDS:
        action = declared.get(action_id, {})
        action_service = action.get('service')
        if action_service:
            if action_service not in manifest_services:
                continue
            if (isinstance(core_services, dict) and action_service not in core_services):
                continue
            if (core_services is not None and not isinstance(core_services, dict)
                    and getattr(core_services, action_service, None) is None):
                continue
        elif action.get('scope') != 'account':
            continue
        if register(action_id, handlers[action_id]) is True:
            accepted.append(action_id)
    return tuple(accepted)
