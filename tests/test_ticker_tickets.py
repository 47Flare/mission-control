import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

from ticker_gateway.tickets import SQLiteTicketRepository, TicketActor, TicketService
from ticker_gateway.models import EmailOrigin, InboundEnvelope
from ticker_gateway.parsing import parse_email


class Authorization:
    def __init__(self): self.denied = set()
    def authorize_ticket(self, actor, permission, owner_account_id=None):
        return (actor.user_id, permission, owner_account_id) not in self.denied
    def authorize_email_recipient(self,actor,owner_account_id,recipient,sender_identity): return True


class TicketDomainTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repository = SQLiteTicketRepository(os.path.join(self.temp.name, 'ticker.sqlite3'))
        self.repository.initialize()
        self.auth = Authorization()
        self.service = TicketService(self.repository, self.auth)
        self.client = TicketActor('client-user', 'acct-a')
        self.admin = TicketActor('admin-user', 'admin-account', True)

    def tearDown(self): self.temp.cleanup()

    def test_create_number_history_internal_notes_status_and_thread(self):
        first = self.service.create(self.client, 'acct-a', 'Cannot sign in', 'Please help')
        second = self.service.create(self.client, 'acct-a', 'Billing question', 'Invoice')
        self.assertEqual((first.number, second.number), (1, 2))
        self.assertEqual(first.status, 'open')
        self.service.reply(self.admin, first.id, 'We are looking into this', message_id='<reply-1@example.test>')
        self.service.reply(self.admin, first.id, 'Staff only', internal=True)
        self.assertEqual(len(self.service.messages(self.client, first.id)), 2)
        self.assertEqual(len(self.service.messages(self.admin, first.id)), 3)
        self.assertIn('internal_note', [event['action'] for event in self.repository.events(first.id,include_internal=True)])
        self.assertNotIn('internal_note', [event['action'] for event in self.service.events(self.client,first.id)])
        updated = self.service.update(self.admin, first.id, status='waiting_customer', priority='high')
        self.assertEqual((updated.status, updated.priority), ('waiting_customer', 'high'))

    def test_core_audit_events_are_sanitized_and_cover_ticket_changes(self):
        class Audit:
            def __init__(self): self.events = []
            def emit(self, event, fields, *, context=None):
                self.events.append((event, fields, context))
        audit = Audit()
        resolved = object()
        service = TicketService(self.repository, self.auth, audit_sink=audit,
                                account_context_resolver=lambda account_id: resolved)
        ticket = service.create(self.client, 'acct-a', 'Private subject', 'Private body')
        service.reply(self.client, ticket.id, 'Private reply')
        service.reply(self.admin, ticket.id, 'Private internal note', internal=True)
        service.update(self.admin, ticket.id, status='closed', priority='urgent')
        names = [entry[0] for entry in audit.events]
        self.assertEqual(names, ['ticket.created', 'ticket.reply_added',
                                 'ticket.internal_note_added', 'ticket.state_changed',
                                 'ticket.closed', 'ticket.priority_changed'])
        serialized = repr(audit.events)
        for secret_text in ('Private subject', 'Private body', 'Private reply', 'Private internal note'):
            self.assertNotIn(secret_text, serialized)
        for _event, fields, _context in audit.events:
            metadata = fields['metadata']
            self.assertNotIn(ticket.id, repr(metadata))
            self.assertRegex(metadata['resource_hash'], r'^sha256/[a-f0-9]{64}$')
        admin_event = next(entry for entry in audit.events if entry[0] == 'ticket.closed')
        self.assertIs(admin_event[2], resolved)

    def test_authorization_refusal_emits_only_safe_core_audit_metadata(self):
        class Audit:
            def __init__(self): self.events = []
            def emit(self, event, fields, *, context=None): self.events.append((event, fields))
        audit = Audit()
        self.auth.denied.add((self.client.user_id, 'ticker:create', 'acct-a'))
        service = TicketService(self.repository, self.auth, audit_sink=audit)
        with self.assertRaises(PermissionError):
            service.create(self.client, 'acct-a', 'Private', 'Private body')
        self.assertEqual(audit.events[0][0], 'ticket.operation_denied')
        self.assertEqual(audit.events[0][1]['result'], 'denied')
        self.assertEqual(audit.events[0][1]['metadata'],
                         {'operation': 'create', 'permission': 'ticker:create'})

    def test_core_durable_audit_failure_is_sanitized_but_not_transactional(self):
        class UnavailableAudit:
            def emit(self, _event, _fields, *, context=None):
                raise RuntimeError('plugin_audit_unavailable')
        service = TicketService(self.repository, self.auth, audit_sink=UnavailableAudit())
        with self.assertRaisesRegex(RuntimeError, '^plugin_audit_unavailable$'):
            service.create(self.client, 'acct-a', 'Synthetic subject', 'Synthetic body')
        # Core and plugin stores have no shared transaction in the public contract.
        self.assertEqual(len(self.repository.list_tickets(owner_account_id='acct-a')), 1)

    def test_resource_registry_uses_own_service_and_safe_metadata(self):
        class Registry:
            def __init__(self): self.calls = []; self.relations = []
            def own_services(self, **kwargs):
                self.lookup = kwargs
                return ({'id':'service-public-id','status':'active'},)
            def register(self, *args):
                self.calls.append(args)
                return SimpleNamespace(id='registry-reference-' + str(len(self.calls)))
            def relate(self, *args): self.relations.append(args)
        registry = Registry()
        service = TicketService(self.repository, self.auth, resource_registry=registry)
        ticket = service.create(self.client, 'acct-a', 'Safe summary', 'private body')
        self.assertEqual(registry.lookup, {'permission':'ticker:create'})
        self.assertEqual(registry.calls[0][:4], ('acct-a','service-public-id','ticket',ticket.id))
        self.assertEqual(registry.calls[0][4], {'number':ticket.number,'status':'open','priority':'normal'})
        self.assertEqual(registry.calls[1][:4], ('acct-a','service-public-id','ticket_thread','thread:'+ticket.id))
        self.assertEqual(registry.calls[1][4], {'ticket_number':ticket.number,'public_message_count':1})
        self.assertEqual(registry.relations,
                         [('registry-reference-1','ticker.ticket.has_thread','registry-reference-2')])
        self.assertNotIn('private body', repr(registry.calls))
        self.assertEqual(self.repository.resolve_resource_reference(
            'registry-reference-1','ticket','acct-a'),ticket.id)
        self.assertEqual(self.repository.resolve_resource_reference(
            'registry-reference-2','ticket_thread','acct-a'),ticket.id)
        self.assertEqual(service.resource_registration_status, 'registered')

    def test_resource_registry_missing_service_fails_closed_without_fabricating_id(self):
        class Registry:
            def own_services(self, **kwargs): return ()
            def register(self, *args): raise AssertionError('must not register without service')
        service = TicketService(self.repository, self.auth, resource_registry=Registry())
        ticket = service.create(self.client, 'acct-a', 'Ticket without association', 'body')
        self.assertIsNotNone(self.repository.get_ticket(ticket.id))
        self.assertEqual(service.resource_registration_status, 'active_service_unavailable')

    def test_plugin_storage_handle_migrations_are_versioned_and_restart_safe(self):
        class PluginStorage:
            def __init__(self, path): self.path = path
            def connect(self):
                db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
                db.row_factory = sqlite3.Row
                db.execute('PRAGMA foreign_keys=ON')
                return db
        storage = PluginStorage(os.path.join(self.temp.name,'host-plugin.sqlite3'))
        first = SQLiteTicketRepository(storage)
        first.initialize()
        first.initialize()
        ticket = TicketService(first, self.auth).create(self.client,'acct-a','Restart','persists')
        restarted = SQLiteTicketRepository(storage)
        restarted.initialize()
        self.assertEqual(restarted.get_ticket(ticket.id).number, ticket.number)
        db = restarted._connect()
        try:
            versions = db.execute('SELECT version FROM ticker_schema_migrations').fetchall()
        finally:
            db.close()
        self.assertEqual([row['version'] for row in versions], [1, 2, 3, 4])

    def test_plugin_storage_migration_failure_rolls_back_partial_schema(self):
        class PluginStorage:
            def __init__(self, path, fail=False): self.path, self.fail = path, fail
            def connect(self):
                db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
                db.row_factory = sqlite3.Row
                if self.fail:
                    db.set_authorizer(lambda action, name, *_args:
                        sqlite3.SQLITE_DENY if action == sqlite3.SQLITE_CREATE_TABLE
                        and name == 'ticker_messages' else sqlite3.SQLITE_OK)
                return db
        path=os.path.join(self.temp.name,'migration-failure.sqlite3')
        with self.assertRaises(sqlite3.DatabaseError):
            SQLiteTicketRepository(PluginStorage(path,fail=True)).initialize()
        db=sqlite3.connect(path)
        try:
            tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        finally:
            db.close()
        self.assertEqual(tables,set())
        recovered=SQLiteTicketRepository(PluginStorage(path))
        recovered.initialize()
        db=recovered._connect()
        try:
            self.assertEqual(db.execute('SELECT version FROM ticker_schema_migrations ORDER BY version DESC').fetchone()[0],4)
        finally:
            db.close()

    def test_existing_schema_v1_migrates_to_v2_without_losing_tickets(self):
        ticket=self.service.create(self.client,'acct-a','Pre-upgrade ticket','Preserved')
        db=self.repository._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DROP TABLE ticker_assistant_idempotency')
            db.execute('DROP TABLE ticker_resource_refs')
            db.execute('DROP INDEX ticker_tickets_assignee_updated')
            db.execute('ALTER TABLE ticker_tickets DROP COLUMN assignee_ref')
            db.execute('DELETE FROM ticker_schema_migrations WHERE version=2')
            db.execute('DELETE FROM ticker_schema_migrations WHERE version=3')
            db.execute('DELETE FROM ticker_schema_migrations WHERE version=4')
            db.commit()
        finally:
            db.close()
        self.repository.initialize()
        restored=self.repository.get_ticket(ticket.id)
        self.assertEqual((restored.subject,restored.assignee_ref),('Pre-upgrade ticket',None))
        db=self.repository._connect()
        try:
            self.assertEqual(db.execute('SELECT MAX(version) FROM ticker_schema_migrations').fetchone()[0],4)
        finally:
            db.close()

    def test_account_isolation_and_authorization_are_rechecked(self):
        ticket = self.service.create(self.client, 'acct-a', 'Private', 'Details')
        other = TicketActor('other-user', 'acct-b')
        with self.assertRaises(PermissionError): self.service.get(other, ticket.id)
        self.auth.denied.add(('client-user', 'ticker:reply', 'acct-a'))
        with self.assertRaises(PermissionError): self.service.reply(self.client, ticket.id, 'reply')

    def test_admin_assignment_takeover_unassign_and_self_filter_are_audited(self):
        class Audit:
            def __init__(self): self.events=[]
            def emit(self,event,fields,*,context=None): self.events.append((event,fields))
        audit=Audit()
        service=TicketService(self.repository,self.auth,audit_sink=audit)
        ticket=service.create(self.client,'acct-a','Assignment','Private body')
        assigned=service.assign_to_self(self.admin,ticket.id)
        self.assertEqual(assigned.assignee_ref,service._identity_ref(self.admin.user_id))
        self.assertEqual([item.id for item in service.list(self.admin,assignee='mine')],[ticket.id])
        self.assertEqual(service.list(self.admin,assignee='unassigned'),())
        second_admin=TicketActor('second-admin','admin-account',True)
        reassigned=service.assign_to_self(second_admin,ticket.id)
        self.assertEqual(reassigned.assignee_ref,service._identity_ref(second_admin.user_id))
        self.assertEqual([item.id for item in service.list(self.admin,assignee='mine')],[])
        self.assertEqual([item['action'] for item in service.events(self.admin,ticket.id)][-2:],['assigned','reassigned'])
        service.unassign(self.admin,ticket.id)
        self.assertIsNone(self.repository.get_ticket(ticket.id).assignee_ref)
        self.assertEqual([item.id for item in service.list(self.admin,assignee='unassigned')],[ticket.id])
        self.assertEqual([event for event,_fields in audit.events],
                         ['ticket.created','ticket.assigned','ticket.reassigned','ticket.unassigned'])
        self.assertNotIn(self.admin.user_id,repr(audit.events))
        self.assertNotIn('Private body',repr(audit.events))

    def test_clients_cannot_assign_or_filter_administrative_assignees(self):
        ticket=self.service.create(self.client,'acct-a','Client ticket','Details')
        with self.assertRaises(PermissionError): self.service.assign_to_self(self.client,ticket.id)
        with self.assertRaises(PermissionError): self.service.unassign(self.client,ticket.id)
        with self.assertRaises(PermissionError): self.service.list(self.client,assignee='mine')
        self.assertIsNone(self.repository.get_ticket(ticket.id).assignee_ref)

    def test_assignee_filter_and_assignment_never_cross_account_scope(self):
        ticket_a=self.service.create(self.client,'acct-a','A ticket','Details')
        client_b=TicketActor('client-b','acct-b')
        ticket_b=self.service.create(client_b,'acct-b','B ticket','Details')
        self.service.assign_to_self(self.admin,ticket_a.id)
        self.assertEqual([ticket.id for ticket in self.service.list(client_b)],[ticket_b.id])
        self.assertNotIn(ticket_a.id,[ticket.id for ticket in self.service.list(client_b)])

    def test_superadmin_requires_registered_admin_and_manage_grants_for_queries_and_actions(self):
        ticket = self.service.create(self.client, 'acct-a', 'Admin access', 'Details')
        self.assertEqual(self.service.get(self.admin, ticket.id).id, ticket.id)
        self.assertEqual([item.id for item in self.service.list(self.admin)], [ticket.id])
        self.service.reply(self.admin, ticket.id, 'Public answer')
        self.service.reply(self.admin, ticket.id, 'Internal note', internal=True)
        self.assertEqual(self.service.update(self.admin, ticket.id, status='waiting_customer', priority='high').priority, 'high')

        self.auth.denied.add(('admin-user', 'ticker:admin', 'acct-a'))
        with self.assertRaises(PermissionError): self.service.get(self.admin, ticket.id)
        with self.assertRaises(PermissionError): self.service.reply(self.admin, ticket.id, 'Must be denied')

        self.auth.denied.remove(('admin-user', 'ticker:admin', 'acct-a'))
        self.auth.denied.add(('admin-user', 'ticker:manage', 'acct-a'))
        with self.assertRaises(PermissionError): self.service.update(self.admin, ticket.id, status='open')

    def test_rejects_internal_client_note_invalid_values_and_closed_ticket(self):
        ticket = self.service.create(self.client, 'acct-a', 'Subject', 'Details')
        with self.assertRaises(PermissionError): self.service.reply(self.client, ticket.id, 'secret', internal=True)
        with self.assertRaises(ValueError): self.service.update(self.admin, ticket.id, status='unknown')
        self.service.update(self.admin, ticket.id, status='closed')
        with self.assertRaises(ValueError): self.service.reply(self.client, ticket.id, 'after close')

    def test_message_id_is_unique_and_thread_metadata_is_persisted(self):
        ticket = self.service.create(self.client, 'acct-a', 'Thread', 'Start')
        self.service.reply(self.admin, ticket.id, 'First', message_id='<m1@example.test>')
        other = self.service.create(self.client, 'acct-a', 'Other thread', 'Start',
                                    message_id='<m1@example.test>')
        self.assertNotEqual(ticket.id,other.id)
        found = self.repository.find_by_message_id('<m1@example.test>')
        self.assertIsNone(found)
        self.assertEqual(len(self.repository.find_all_by_message_id('<m1@example.test>')),2)
        raw=b'From: client@example.test\r\nSubject: Re: Thread\r\nMessage-ID: <reply-ambiguous@example.test>\r\nIn-Reply-To: <m1@example.test>\r\n\r\nFollow up'
        envelope=InboundEnvelope(EmailOrigin('INBOX','9',88),raw)
        result=self.service.inbound(self.client,parse_email(raw),envelope)
        self.assertEqual(result['status'],'triage')
        self.assertEqual(result['reason'],'ambiguous_thread')

    def test_internal_note_cannot_be_sent_and_public_reply_can(self):
        ticket = self.service.create(self.client, 'acct-a', 'Mail', 'Initial')
        public = self.service.reply(self.admin, ticket.id, 'Public response', message_id='<public@example.test>')
        private = self.service.reply(self.admin, ticket.id, 'Private note', internal=True)
        queued = self.service.deliver_public_reply(self.admin, ticket.id, public.id,
                         'customer@example.test', 'support@example.test', object())
        self.assertIsInstance(queued,int)
        with self.assertRaises(PermissionError):
            self.service.deliver_public_reply(self.admin, ticket.id, private.id,
                         'customer@example.test', 'support@example.test', object())
        self.assertEqual(len(self.repository.list_outbox()),1)

    def test_inbound_threading_and_origin_deduplication(self):
        ticket = self.service.create(self.client, 'acct-a', 'Email thread', 'First message',
                                     message_id='<root@example.test>')
        raw = (b'From: client@example.test\r\nSubject: Re: Email thread\r\n'
               b'Message-ID: <reply@example.test>\r\nIn-Reply-To: <root@example.test>\r\n\r\nFollow up')
        envelope = InboundEnvelope(EmailOrigin('INBOX', '9', 44), raw)
        parsed = parse_email(raw)
        first = self.service.inbound(self.client, parsed, envelope)
        duplicate = self.service.inbound(self.client, parsed, envelope)
        self.assertEqual(first['status'], 'associated')
        self.assertEqual(duplicate['status'], 'duplicate')
        self.assertEqual(len(self.service.messages(self.client, ticket.id)), 2)

    def test_outbox_is_idempotent_and_internal_notes_are_never_queued(self):
        ticket=self.service.create(self.client,'acct-a','Outbox','Initial')
        public=self.service.reply(self.admin,ticket.id,'Public')
        internal=self.service.reply(self.admin,ticket.id,'Private',internal=True)
        first=self.repository.enqueue_public_message(ticket.id,public.id,'c@example.test','support@example.test','key-public')
        again=self.repository.enqueue_public_message(ticket.id,public.id,'c@example.test','support@example.test','key-public')
        self.assertEqual(first,again)
        with self.assertRaises(PermissionError):
            self.repository.enqueue_public_message(ticket.id,internal.id,'c@example.test','support@example.test','key-private')

    def test_outbox_atomic_claim_only_one_concurrent_dispatcher(self):
        ticket=self.service.create(self.client,'acct-a','Race','Initial')
        message=self.service.reply(self.admin,ticket.id,'Public')
        outbox=self.repository.enqueue_public_message(ticket.id,message.id,'c@example.test','support@example.test','race-key')
        with ThreadPoolExecutor(max_workers=8) as pool:
            claims=list(pool.map(lambda _:self.repository.claim_outbox(outbox),range(8)))
        self.assertEqual(sum(item[0] is not None for item in claims),1)

    def test_expired_sending_becomes_uncertain_and_reconciliation_never_requeues(self):
        ticket=self.service.create(self.client,'acct-a','Recovery','Initial')
        message=self.service.reply(self.admin,ticket.id,'Public')
        outbox=self.repository.enqueue_public_message(ticket.id,message.id,'c@example.test','support@example.test','recover-key')
        claimed,token=self.repository.claim_outbox(outbox)
        db=sqlite3.connect(self.repository.path)
        try:
            db.execute("UPDATE ticker_outbox SET lease_until='2000-01-01T00:00:00+00:00' WHERE id=?",(outbox,))
            db.commit()
        finally: db.close()
        self.assertEqual(self.repository.recover_outbox_after_restart(),1)
        self.assertIsNone(self.repository.claim_outbox(outbox)[0])
        self.assertEqual(self.service.reconcile_outbox(self.admin,outbox,'accepted','provider log confirms acceptance'),'reconciled_accepted')
        self.assertEqual(self.repository.claim_outbox(outbox)[1],'reconciled')

    def test_dispatch_outbox_submits_once_and_persists_accepted_state(self):
        from ticker_gateway.models import SubmissionResult
        ticket=self.service.create(self.client,'acct-a','Dispatch','Initial')
        message=self.service.reply(self.admin,ticket.id,'Public',message_id='<public-1@example.test>')
        outbox=self.service.deliver_public_reply(self.admin,ticket.id,message.id,'c@example.test','support@example.test',None)
        class Transport:
            def __init__(self): self.calls=[]
            def submit(self,message,attempt): self.calls.append((message,attempt)); return SubmissionResult.ACCEPTED
        transport=Transport()
        self.assertEqual(self.service.dispatch_outbox(self.admin,outbox,transport),'accepted')
        self.assertEqual(self.service.dispatch_outbox(self.admin,outbox,transport),'accepted')
        self.assertEqual(len(transport.calls),1)

    def test_email_recipient_must_be_authorized_before_enqueue(self):
        class RejectRecipient(Authorization):
            def authorize_email_recipient(self,*args): return False
        ticket=self.service.create(self.client,'acct-a','Recipient','Initial')
        message=self.service.reply(self.admin,ticket.id,'Public')
        self.service.authorization=RejectRecipient()
        with self.assertRaises(PermissionError):
            self.service.deliver_public_reply(self.admin,ticket.id,message.id,'external@example.test','support@example.test',None)
        self.assertEqual(self.repository.list_outbox(),())

    def test_unknown_sender_triage_is_private_and_resolution_is_admin_only(self):
        raw=(b'From: unknown@example.test\r\nSubject: private request\r\nMessage-ID: <unknown@example.test>\r\n\r\nSecret content')
        envelope=InboundEnvelope(EmailOrigin('INBOX','1',99),raw)
        parsed=parse_email(raw)
        triage_id=self.repository.place_in_triage(envelope,parsed,'identity_unverified')
        with self.assertRaises(PermissionError): self.service.list_triage(self.client)
        rows=self.service.list_triage(self.admin)
        self.assertEqual(rows[0]['sender'],'unknown@example.test')
        self.assertEqual(rows[0]['status'],'pending')
        with self.assertRaises(PermissionError): self.service.resolve_triage(self.client,triage_id,'archive')
        self.assertTrue(self.service.resolve_triage(self.admin,triage_id,'archive'))
        self.assertFalse(self.service.resolve_triage(self.admin,triage_id,'reject'))

    def test_email_templates_thread_public_messages_and_reject_internal(self):
        from ticker_gateway.email_templates import public_reply,ticket_confirmation
        ticket=self.service.create(self.client,'acct-a','Template subject','Initial')
        public=self.service.reply(self.admin,ticket.id,'Public answer',message_id='<answer@example.test>',in_reply_to='<customer@example.test>')
        rendered=public_reply(ticket,public,('<root@example.test>','<customer@example.test>'))
        self.assertEqual(rendered.in_reply_to,'<customer@example.test>')
        self.assertIn('<root@example.test>',rendered.references)
        self.assertIn('47FL-000001',ticket_confirmation(ticket).subject)
        internal=self.service.reply(self.admin,ticket.id,'Never mail',internal=True)
        with self.assertRaises(PermissionError): public_reply(ticket,internal)

    def test_client_search_cannot_match_internal_note_content(self):
        ticket=self.service.create(self.client,'acct-a','Question','Public body')
        self.service.reply(self.admin,ticket.id,'classified phrase',internal=True)
        self.assertEqual(self.service.list(self.client,query='classified phrase'),())
        self.assertEqual(self.service.list(self.admin,query='classified phrase')[0].id,ticket.id)


if __name__ == '__main__': unittest.main()
