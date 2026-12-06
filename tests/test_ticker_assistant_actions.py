"""Synthetic tests for protocol-neutral ticket assistant handlers.

Direct calls with the synthetic authorization port verify local domain behavior;
they do not imply Core catalog execution. The Core vertical records its separate
fail-closed result when the current host does not expose a public action context.
"""
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

from ticker_gateway.assistant_actions import TicketAssistantActions, register_assistant_actions
from ticker_gateway.tickets import SQLiteTicketRepository, TicketActor, TicketService


class Authorization:
    def __init__(self):
        self.denied = set()

    def authorize_ticket(self, actor, permission, owner_account_id=None):
        return (actor.user_id, permission, owner_account_id) not in self.denied

    def authorize_email_recipient(self, *_args):
        return False


def principal(user_id, account_id, role='client'):
    return SimpleNamespace(
        identity=SimpleNamespace(authenticated=True, subject_id=user_id, role=role),
        client=SimpleNamespace(access_account_id=account_id),
    )


class SyntheticActionLease:
    """Structural fixture for the Core-owned, ephemeral handler kwarg."""
    def __init__(self, *, action_id, action_version, capability, scope, account_id,
                 service_key=None, resource_type=None, resource_id=None,
                 resource_refs=(), allowed_calls=None):
        self.plugin_id = 'ticker'
        self.action_id = 'ticker.' + action_id
        self.action_version = action_version
        self.capability = capability
        self.scope = scope
        self.client = SimpleNamespace(access_account_id=account_id)
        self.service_key = service_key
        self.resource_type = resource_type
        self.resource_id = resource_id
        self.resource_refs = resource_refs
        self.allowed_calls = allowed_calls
        self.calls = 0

    def require_current(self):
        self.calls += 1
        if self.allowed_calls is not None and self.calls > self.allowed_calls:
            raise PermissionError('synthetic_action_lease_expired')


def action_lease(actions, action_id, account_id, **kwargs):
    declaration = actions.actions_by_id[action_id]
    return SyntheticActionLease(
        action_id=action_id, action_version=declaration['version'],
        capability=declaration['capability'], scope=declaration['scope'],
        account_id=account_id, service_key=declaration.get('service'),
        resource_type=declaration.get('resource_type'), **kwargs)


class AssistantActionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repo = SQLiteTicketRepository(os.path.join(self.temp.name, 'ticker.sqlite3'))
        self.repo.initialize()
        self.authorization = Authorization()
        self.service = TicketService(self.repo, self.authorization)
        self.actions = TicketAssistantActions(self.service)
        self.client_a = principal('client-a', 'account-a')
        self.client_b = principal('client-b', 'account-b')
        self.admin = principal('admin-1', 'account-a', 'superadmin')

    def tearDown(self):
        self.temp.cleanup()

    def test_create_list_get_reply_history_and_isolation(self):
        created = self.actions.create_ticket(
            parameters={'title': 'synthetic', 'body': 'fixture body'},
            principal=self.client_a, idempotency_key='create-key-000001')
        ticket_id = self.repo.list_tickets(owner_account_id='account-a')[0].id
        self.repo.bind_resource_reference('reg-ticket-a', 'ticket', 'account-a', ticket_id)
        self.repo.bind_resource_reference('reg-thread-a', 'ticket_thread', 'account-a', ticket_id)
        self.assertNotIn('ticket_id', created)
        self.assertEqual(len(self.actions.list_tickets(
            parameters={}, principal=self.client_a,
            client=SimpleNamespace(access_account_id='account-a'))['tickets']), 1)
        self.assertEqual(self.actions.read_ticket(
            parameters={'ticket_number': created['number']},
            principal=self.client_a)['number'], created['number'])
        reply = self.actions.reply(
            parameters={'ticket_number': created['number'], 'body': 'synthetic reply'},
            principal=self.client_a, idempotency_key='reply-key-000001')
        self.assertEqual(reply['delivery'], 'dashboard_thread_only')
        self.assertEqual(len(self.actions.history(
            parameters={'ticket_number': created['number']},
            principal=self.client_a)['events']), 2)
        self.assertEqual(len(self.actions.thread(
            parameters={'ticket_number': created['number']},
            principal=self.client_a)['messages']), 2)
        with self.assertRaises(LookupError):
            self.actions.read_ticket(parameters={'ticket_number': created['number']},
                                     principal=self.client_b)
        with self.assertRaises(LookupError):
            self.actions.reply(parameters={'ticket_number': created['number'],
                                           'body': 'cross account'},
                               principal=self.client_b,
                               idempotency_key='reply-key-000002')

    def test_core_supplied_client_context_is_used_when_principal_has_none(self):
        # Atlas' broker passes the host-minted ClientContext separately from
        # the OAuth principal. The action must not require a plugin-local copy.
        identity_only = SimpleNamespace(identity=self.client_a.identity)
        result = self.actions.create_ticket(
            parameters={'title': 'broker account context', 'body': 'synthetic'},
            principal=identity_only,
            client=SimpleNamespace(access_account_id='account-a'),
            idempotency_key='broker-context-key-0001')
        self.assertEqual(result['status'], 'open')
        self.assertEqual(self.repo.list_tickets(owner_account_id='account-a')[0].subject,
                         'broker account context')

    def test_registered_handler_fails_closed_without_live_core_action_context(self):
        actions = TicketAssistantActions(
            self.service, action_context_provider=lambda: None,
            request_factory=lambda **fields: SimpleNamespace(**fields),
            require_action_context=True)
        with self.assertRaisesRegex(PermissionError, 'authorization_denied'):
            actions.list_tickets(parameters={}, principal=self.client_a)
        with self.assertRaisesRegex(PermissionError, 'authorization_denied'):
            actions.create_ticket(
                parameters={'title': 'must not persist', 'body': 'no Core lease'},
                principal=self.client_a,
                idempotency_key='no-core-context-create-001')
        self.assertEqual(self.repo.list_tickets(owner_account_id='account-a'), ())

    def test_account_read_actions_use_ephemeral_core_handler_lease(self):
        ticket = self.service.create(TicketActor('client-a', 'account-a'), 'account-a',
                                     'lease read', 'first public message')
        self.service.reply(TicketActor('admin-1', 'account-a', True), ticket.id,
                           'private note', internal=True)
        actions = TicketAssistantActions(self.service, require_action_context=True)
        leases = []
        def lease_for(action_id):
            lease = action_lease(actions, action_id, 'account-a')
            leases.append(lease)
            return lease
        self.assertEqual(len(actions.list_tickets(
            parameters={}, principal=self.client_a,
            assistant_action_context=lease_for('ticket.list'))['tickets']), 1)
        self.assertEqual(actions.read_ticket(
            parameters={'ticket_number': ticket.number}, principal=self.client_a,
            assistant_action_context=lease_for('ticket.get'))['number'], ticket.number)
        self.assertEqual(len(actions.history(
            parameters={'ticket_number': ticket.number}, principal=self.client_a,
            assistant_action_context=lease_for('ticket.history'))['events']), 1)
        thread = actions.thread(
            parameters={'ticket_number': ticket.number}, principal=self.client_a,
            assistant_action_context=lease_for('ticket.thread'))
        self.assertEqual([item['body'] for item in thread['messages']],
                         ['first public message'])
        self.assertEqual([lease.calls for lease in leases], [1, 1, 1, 1])

    def test_create_and_reply_revalidate_ephemeral_lease_and_receipt_replay(self):
        actions = TicketAssistantActions(self.service, require_action_context=True)
        create_lease = action_lease(actions, 'ticket.create', 'account-a')
        args = dict(parameters={'title': 'lease write', 'body': 'opening'},
                    principal=self.client_a,
                    idempotency_key='lease-create-replay-0001',
                    assistant_action_context=create_lease)
        created = actions.create_ticket(**args)
        self.assertEqual(create_lease.calls, 2)  # preflight and inside transaction
        replay_args = dict(args, assistant_action_context=action_lease(
            actions, 'ticket.create', 'account-a'))
        replayed_create = actions.create_ticket(**replay_args)
        self.assertEqual(replayed_create, created)
        self.assertEqual(create_lease.calls, 2)
        self.assertEqual(replay_args['assistant_action_context'].calls, 1)
        ticket = self.repo.get_ticket_by_number(created['number'], 'account-a')

        reply_lease = action_lease(actions, 'ticket.reply', 'account-a')
        reply_args = dict(
            parameters={'ticket_number': ticket.number, 'body': 'public answer'},
            principal=self.client_a, idempotency_key='lease-reply-replay-0001',
            assistant_action_context=reply_lease)
        first = actions.reply(**reply_args)
        self.assertEqual(reply_lease.calls, 3)
        replay_reply = dict(reply_args, assistant_action_context=action_lease(
            actions, 'ticket.reply', 'account-a'))
        self.assertEqual(actions.reply(**replay_reply), first)
        self.assertEqual(reply_lease.calls, 3)
        self.assertEqual(replay_reply['assistant_action_context'].calls, 2)
        self.assertEqual([item.body for item in self.repo.messages(
            ticket.id, include_internal=False)], ['opening', 'public answer'])

    def test_expired_ephemeral_lease_rolls_back_write(self):
        actions = TicketAssistantActions(self.service, require_action_context=True)
        with self.assertRaisesRegex(PermissionError, 'authorization_revoked'):
            actions.create_ticket(
                parameters={'title': 'expired lease', 'body': 'must rollback'},
                principal=self.client_a,
                idempotency_key='lease-expiry-create-0001',
                assistant_action_context=action_lease(
                    actions, 'ticket.create', 'account-a', allowed_calls=1))
        self.assertEqual(self.repo.list_tickets(owner_account_id='account-a'), ())

    def test_core_reply_rechecks_permission_inside_atomic_write(self):
        ticket = self.service.create(TicketActor('client-a', 'account-a'), 'account-a',
                                     'synthetic', 'initial')
        checks = []
        context = SimpleNamespace(
            identity=SimpleNamespace(subject_id='client-a', account_id='account-a',
                                     role='client', authenticated=True),
            client=SimpleNamespace(access_account_id='account-a'),
            authorize=lambda request: (checks.append(request) or SimpleNamespace(
                allowed=(len(checks) < 3 and request.permission == 'ticker:reply'
                         and request.resource_id == 'account-a'
                         and request.resource_type == 'account'))))
        actions = TicketAssistantActions(
            self.service, action_context_provider=lambda: context,
            request_factory=lambda **fields: SimpleNamespace(**fields),
            require_action_context=True)
        identity_only = SimpleNamespace(identity=context.identity)
        with self.assertRaisesRegex(PermissionError, 'authorization_revoked'):
            actions.reply(
                          principal=identity_only, client=context.client,
                          parameters={'ticket_number': ticket.number, 'body': 'must not be committed'},
                          idempotency_key='revoked-during-write-001')
        self.assertEqual(len(checks), 3)
        self.assertEqual([item.body for item in self.repo.messages(
            ticket.id, include_internal=False)], ['initial'])

    def test_admin_update_and_assignment_accept_broker_client_context(self):
        ticket = self.service.create(TicketActor('client-a', 'account-a'), 'account-a',
                                     'synthetic', 'initial')
        self.repo.bind_resource_reference('reg-ticket-a', 'ticket', 'account-a', ticket.id)
        context = SimpleNamespace(
            identity=SimpleNamespace(subject_id='admin-1', account_id='account-a',
                                     role='superadmin', authenticated=True),
            client=SimpleNamespace(access_account_id='account-a'),
            authorize=lambda _request: SimpleNamespace(allowed=True))
        actions = TicketAssistantActions(
            self.service, action_context_provider=lambda: context,
            request_factory=lambda **fields: SimpleNamespace(**fields),
            require_action_context=True)
        # A synthetic canonical service is test-only. Production manifest still
        # has no Ticker service key or Superadmin grant.
        actions.manifest_services.add('synthetic-test-service')
        for action_id in ('ticket.update', 'ticket.assign_to_self'):
            actions.actions_by_id[action_id] = {'service': 'synthetic-test-service'}
        identity_only = SimpleNamespace(identity=context.identity)
        updated = actions.update(
            parameters={'status': 'in_progress', 'priority': 'high'},
            principal=identity_only, client=context.client, resource_id='reg-ticket-a',
            idempotency_key='admin-update-key-0001')
        self.assertEqual(updated['status'], 'in_progress')
        self.assertEqual(updated['priority'], 'high')
        event_count = len(self.repo.events(ticket.id, include_internal=True))
        replayed_update = actions.update(
            parameters={'status': 'in_progress', 'priority': 'high'},
            principal=identity_only, client=context.client, resource_id='reg-ticket-a',
            idempotency_key='admin-update-key-0001')
        self.assertEqual(replayed_update, updated)
        self.assertEqual(len(self.repo.events(ticket.id, include_internal=True)), event_count)
        assigned = actions.assign_to_self(
            parameters={'target': 'self'}, principal=identity_only, client=context.client,
            resource_id='reg-ticket-a', idempotency_key='admin-assign-key-0001')
        self.assertTrue(assigned['assigned'])
        event_count = len(self.repo.events(ticket.id, include_internal=True))
        replayed_assignment = actions.assign_to_self(
            parameters={'target': 'self'}, principal=identity_only, client=context.client,
            resource_id='reg-ticket-a', idempotency_key='admin-assign-key-0001')
        self.assertEqual(replayed_assignment, assigned)
        self.assertEqual(len(self.repo.events(ticket.id, include_internal=True)), event_count)
        self.assertIsNotNone(self.repo.get_ticket(ticket.id).assignee_ref)

    def test_internal_notes_are_never_returned_to_assistant_thread(self):
        ticket = self.service.create(TicketActor('client-a', 'account-a'), 'account-a',
                                     'synthetic', 'public')
        self.repo.bind_resource_reference('reg-ticket-a', 'ticket', 'account-a', ticket.id)
        self.repo.bind_resource_reference('reg-thread-a', 'ticket_thread', 'account-a', ticket.id)
        self.service.reply(TicketActor('admin-1', 'account-a', True), ticket.id,
                           'private note', internal=True)
        with self.assertRaises(PermissionError):
            self.actions.thread(parameters={}, principal=self.admin, resource_id='reg-thread-a')
        result = self.actions.thread(
            parameters={'ticket_number': self.repo.list_tickets(owner_account_id='account-a')[0].number},
            principal=self.client_a)
        self.assertEqual([item['body'] for item in result['messages']], ['public'])

    def test_concurrent_replay_commits_one_reply_and_rejects_changed_payload(self):
        ticket = self.service.create(TicketActor('client-a', 'account-a'), 'account-a',
                                     'synthetic', 'initial')
        self.repo.bind_resource_reference('reg-ticket-a', 'ticket', 'account-a', ticket.id)
        def invoke(_):
            return self.actions.reply(
                                      parameters={'ticket_number': ticket.number, 'body': 'one reply'},
                                      principal=self.client_a,
                                      idempotency_key='concurrent-key-0001')
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(invoke, range(16)))
        self.assertEqual(len({result['created_at'] for result in results}), 1)
        self.assertEqual(len(self.repo.messages(ticket.id, include_internal=True)), 2)
        self.assertEqual(self.repo.list_outbox(), ())
        with self.assertRaisesRegex(ValueError, 'assistant_idempotency_conflict'):
            self.actions.reply(
                               parameters={'ticket_number': ticket.number, 'body': 'different'},
                               principal=self.client_a,
                               idempotency_key='concurrent-key-0001')

    def test_unknown_handler_result_replay_does_not_duplicate_committed_reply(self):
        ticket = self.service.create(TicketActor('client-a', 'account-a'), 'account-a',
                                     'synthetic', 'initial')
        self.repo.bind_resource_reference('reg-ticket-a', 'ticket', 'account-a', ticket.id)

        class CommitThenLoseResult:
            def __init__(self, base):
                self.base = base
                self.lose_once = True
            def __getattr__(self, name):
                return getattr(self.base, name)
            def run_assistant_once(self, *args, **kwargs):
                result = self.base.run_assistant_once(*args, **kwargs)
                if self.lose_once:
                    self.lose_once = False
                    raise TimeoutError('synthetic_result_unknown_after_commit')
                return result

        self.service.repository = CommitThenLoseResult(self.repo)
        kwargs = dict(parameters={'ticket_number': ticket.number,
                                  'body': 'one committed reply'}, principal=self.client_a,
                      idempotency_key='unknown-result-key-0001')
        with self.assertRaisesRegex(TimeoutError, 'synthetic_result_unknown_after_commit'):
            self.actions.reply(**kwargs)
        replay = self.actions.reply(**kwargs)
        self.assertEqual(replay['delivery'], 'dashboard_thread_only')
        self.assertEqual([item.body for item in self.repo.messages(
            ticket.id, include_internal=False)], ['initial', 'one committed reply'])
        self.assertEqual(len(self.repo.list_outbox()), 0)

    def test_existing_outbox_dispatch_retries_once_and_rechecks_ticket_authorization(self):
        from ticker_gateway.models import SubmissionResult
        self.authorization.authorize_email_recipient = lambda *_args: True
        ticket = self.service.create(TicketActor('client-a', 'account-a'), 'account-a',
                                     'synthetic', 'initial')
        self.repo.bind_resource_reference('reg-ticket-a', 'ticket', 'account-a', ticket.id)
        message = self.service.reply(TicketActor('admin-1', 'account-a', True), ticket.id,
                                     'public answer')
        outbox_id = self.service.deliver_public_reply(
            TicketActor('admin-1', 'account-a', True), ticket.id, message.id,
            'client@example.test', 'support@example.test', None)

        class FakeMailer:
            def __init__(self):
                self.calls = []
            def submit(self, outbound, attempt):
                self.calls.append((outbound, attempt))
                return SubmissionResult.ACCEPTED

        mailer = FakeMailer()
        admin = TicketActor('admin-1', 'account-a', True)
        self.assertEqual(self.service.dispatch_outbox(admin, outbox_id, mailer), 'accepted')
        self.assertEqual(self.service.dispatch_outbox(admin, outbox_id, mailer), 'accepted')
        self.assertEqual(len(mailer.calls), 1)

        second = self.service.reply(admin, ticket.id, 'second public answer')
        second_outbox = self.service.deliver_public_reply(
            admin, ticket.id, second.id, 'client@example.test', 'support@example.test', None)
        class RevokeBeforeTransport(Authorization):
            def __init__(self):
                super().__init__()
                self.account_checks = 0
            def authorize_ticket(self, actor, permission, owner_account_id=None):
                if permission == 'ticker:manage' and owner_account_id == 'account-a':
                    self.account_checks += 1
                    return self.account_checks == 1
                return super().authorize_ticket(actor, permission, owner_account_id)
            def authorize_email_recipient(self, *_args):
                return True
        self.service.authorization = RevokeBeforeTransport()
        with self.assertRaises(PermissionError):
            self.service.dispatch_outbox(admin, second_outbox, mailer)
        self.assertEqual(self.service.authorization.account_checks, 2)
        self.assertEqual(len(mailer.calls), 1)
        self.assertEqual(self.repo.outbox_item(second_outbox)['state'], 'pending')

    def test_reply_action_keeps_dashboard_route_semantics_and_confirmation_metadata(self):
        import json
        from pathlib import Path
        manifest = json.loads((Path(__file__).parents[1] / 'ticker_gateway' / 'manifest.json')
                              .read_text(encoding='utf-8'))
        reply_action = next(action for action in manifest['assistant_actions']
                            if action['id'] == 'ticket.reply')
        self.assertEqual(reply_action['effect'], 'write')
        self.assertEqual(reply_action['risk'], 'medium')
        self.assertIs(reply_action['confirmation_required'], True)
        ticket = self.service.create(TicketActor('client-a', 'account-a'), 'account-a',
                                     'synthetic', 'initial')
        self.repo.bind_resource_reference('reg-ticket-a', 'ticket', 'account-a', ticket.id)
        result = self.actions.reply(
                                    parameters={'ticket_number': ticket.number,
                                                'body': 'dashboard response'},
                                    principal=self.client_a,
                                    idempotency_key='dashboard-key-00001')
        self.assertEqual(result['delivery'], 'dashboard_thread_only')
        self.assertEqual([m.body for m in self.repo.messages(ticket.id, include_internal=False)],
                         ['initial', 'dashboard response'])
        self.assertEqual(self.repo.list_outbox(), ())

    def test_authorization_revocation_is_checked_before_idempotent_replay(self):
        ticket = self.service.create(TicketActor('client-a', 'account-a'), 'account-a',
                                     'synthetic', 'initial')
        self.repo.bind_resource_reference('reg-ticket-a', 'ticket', 'account-a', ticket.id)
        kwargs = dict(parameters={'ticket_number': ticket.number, 'body': 'reply'},
                      principal=self.client_a, idempotency_key='revocation-key-0001')
        self.actions.reply(**kwargs)
        self.authorization.denied.add(('client-a', 'ticker:reply', 'account-a'))
        with self.assertRaises(PermissionError):
            self.actions.reply(**kwargs)

    def test_registry_reference_is_account_and_type_scoped_and_local_ids_are_rejected(self):
        ticket = self.service.create(TicketActor('client-a', 'account-a'), 'account-a',
                                     'synthetic', 'initial')
        self.repo.bind_resource_reference('reg-ticket-a', 'ticket', 'account-a', ticket.id)
        self.repo.bind_resource_reference('reg-thread-a', 'ticket_thread', 'account-a', ticket.id)
        self.assertIsNone(self.repo.resolve_resource_reference('reg-ticket-a', 'ticket', 'account-b'))
        self.assertIsNone(self.repo.resolve_resource_reference('reg-thread-a', 'ticket', 'account-a'))
        with self.assertRaises(ValueError):
            self.actions.read_ticket(parameters={'ticket_number': ticket.id},
                                     principal=self.client_a)

    def test_action_context_revalidates_exact_resource_before_public_reply_enqueue(self):
        ticket = self.service.create(TicketActor('client-a', 'account-a'), 'account-a',
                                     'synthetic', 'initial')
        self.repo.bind_resource_reference('reg-ticket-a', 'ticket', 'account-a', ticket.id)
        checks = []
        context_state = {'allowed': True}
        context = SimpleNamespace(
            identity=SimpleNamespace(subject_id='admin-1', role='superadmin', authenticated=True),
            client=SimpleNamespace(access_account_id='account-a'),
            authorize=lambda request: (checks.append(request) or SimpleNamespace(
                allowed=context_state['allowed'] and request.permission == 'ticker:admin'
                and request.resource_id == 'reg-ticket-a'
                and request.resource_type == 'ticket')))
        class FakeQueue:
            def __init__(self): self.ids = set(); self.calls = []
            def prepare_public_reply(self, message_id):
                self.calls.append(message_id)
                if message_id in self.ids:
                    return 'duplicate'
                self.ids.add(message_id)
                return 'pending'
        queue = FakeQueue()
        actions = TicketAssistantActions(
            self.service, queue, action_context_provider=lambda: context,
            request_factory=lambda **fields: SimpleNamespace(**fields),
            require_action_context=True)
        # This is test-only host composition; production manifest/catalog stays
        # service-less and does not declare this administrative action.
        actions.manifest_services.add('synthetic-test-only-service')
        actions.actions_by_id['ticket.reply_to_customer'] = {
            'service': 'synthetic-test-only-service'}
        result1 = actions.reply_to_customer(
            parameters={'body': 'public answer'}, principal=self.admin,
            resource_id='reg-ticket-a', idempotency_key='admin-reply-key-0001')
        result2 = actions.reply_to_customer(
            parameters={'body': 'public answer'}, principal=self.admin,
            resource_id='reg-ticket-a', idempotency_key='admin-reply-key-0001')
        self.assertIn(result1['email_queue_status'], {'pending', 'duplicate'})
        self.assertIn(result2['email_queue_status'], {'pending', 'duplicate'})
        self.assertEqual(len(queue.ids), 1)
        self.assertEqual(len(queue.calls), 2)
        self.assertEqual(queue.calls[0], queue.calls[1])
        self.assertGreaterEqual(len(checks), 6)
        self.assertEqual(len(self.repo.messages(ticket.id, include_internal=False)), 2)

        # A permission change before the atomic mutation must prevent both the
        # reply commit and any attempt to enqueue external mail.
        class RevokeBeforeEnqueue:
            def __init__(self): self.calls = 0
            def authorize(self, request):
                self.calls += 1
                return SimpleNamespace(allowed=self.calls < 3)
        revoked = RevokeBeforeEnqueue()
        context.authorize = revoked.authorize
        with self.assertRaisesRegex(PermissionError, 'authorization_revoked'):
            actions.reply_to_customer(
                parameters={'body': 'reply after revoke'}, principal=self.admin,
                resource_id='reg-ticket-a', idempotency_key='admin-reply-key-0002')
        self.assertEqual(len(queue.calls), 2)
        self.assertEqual(len(self.repo.messages(ticket.id, include_internal=False)), 2)

    def test_superadmin_role_alone_does_not_bypass_core_authorization(self):
        with self.assertRaisesRegex(PermissionError, 'superadmin_service_grant_unavailable'):
            self.actions.list_tickets(parameters={}, principal=self.admin)

    def test_registration_allows_service_less_account_actions_only(self):
        class OldContext:
            pass
        self.assertEqual(register_assistant_actions(OldContext(), self.service), ())

        class HostContext:
            def __init__(self):
                self.registered = {}
            def register_assistant_action(self, action_id, handler):
                self.registered[action_id] = handler
                return action_id in {'ticket.list', 'ticket.get', 'ticket.history',
                                     'ticket.thread', 'ticket.create', 'ticket.reply'}
        context = HostContext()
        self.assertEqual(register_assistant_actions(context, self.service),
                         ('ticket.list', 'ticket.get', 'ticket.history', 'ticket.thread',
                          'ticket.create', 'ticket.reply'))
        self.assertEqual(set(context.registered), {
            'ticket.list', 'ticket.get', 'ticket.history', 'ticket.thread',
            'ticket.create', 'ticket.reply'})

    def test_plugin_does_not_register_actions_when_disabled(self):
        from ticker_gateway.configuration import TickerConfig
        from ticker_gateway.plugin import TickerPlugin

        class Context:
            settings = None
            preferences = None
            def __init__(self):
                self.registrations = []
                self.services = SimpleNamespace(identity=SimpleNamespace(
                    current_identity=lambda: None), audit=None, plugin_ports={})
            def add_permission(self, _permission):
                pass
            def add_blueprint(self, *_args, **_kwargs):
                pass
            def add_menu_item(self, _item):
                pass
            def register_assistant_action(self, action_id, _handler):
                self.registrations.append(action_id)
                return True

        context = Context()
        plugin = TickerPlugin(config=TickerConfig(enabled=False), ticket_service=self.service)
        plugin.register(context)
        self.assertEqual(context.registrations, [])
        self.assertEqual(plugin.assistant_actions_registered, ())

        context = Context()
        plugin = TickerPlugin(config=TickerConfig(enabled=True), ticket_service=self.service)
        plugin.register(context)
        expected = ['ticket.list', 'ticket.get', 'ticket.history', 'ticket.thread',
                    'ticket.create', 'ticket.reply']
        self.assertEqual(context.registrations, expected)
        self.assertEqual(plugin.assistant_actions_registered, tuple(expected))

    def test_manifest_uses_candidate_operation_scopes_strict_schemas_and_no_fabricated_service(self):
        import json
        from pathlib import Path
        from ticker_gateway.assistant_actions import ACTION_IDS
        manifest = json.loads((Path(__file__).parents[1] / 'ticker_gateway' / 'manifest.json')
                              .read_text(encoding='utf-8'))
        self.assertEqual(manifest['services'], [])
        self.assertEqual(len(manifest['assistant_actions']), 9)
        for action in manifest['assistant_actions']:
            self.assertIn(action['operation'], {'read', 'create', 'write', 'admin'})
            self.assertIn(action['oauth_scope'], {'mcp:read', 'mcp:write', 'mcp:admin'})
            self.assertIn('result_schema', action)
            self.assertIs(action['parameters']['additionalProperties'], False)
            self.assertIs(action['result_schema']['additionalProperties'], False)
            self.assertNotIn('service', action)  # Atlas has not published a Ticker service key.
            self.assertNotIn('confirmation_class', action)
            self.assertNotIn('ticket_id', action['result_schema'].get('properties', {}))
            self.assertNotIn('message_id', action['result_schema'].get('properties', {}))
        account_actions = {action['id'] for action in manifest['assistant_actions']
                           if action['scope'] == 'account'}
        self.assertEqual(account_actions, {
            'ticket.list', 'ticket.get', 'ticket.history', 'ticket.thread',
            'ticket.create', 'ticket.reply'})
        self.assertNotIn('ticket.reply_to_customer', {item['id'] for item in manifest['assistant_actions']})
        declared_ids = {item['id'] for item in manifest['assistant_actions']}
        self.assertEqual(set(ACTION_IDS), declared_ids)
        self.assertEqual(set(TicketAssistantActions(self.service).handlers()), declared_ids)


if __name__ == '__main__':
    unittest.main()
