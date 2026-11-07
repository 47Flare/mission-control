"""G8.3-B adversarial tests; every database and transport is synthetic."""
from email.message import EmailMessage
import ast
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from ticker_gateway_lab import (
    AuthorizationError, FakeSMTP, GatewayLab, InjectedInterruption, LabError,
    SyntheticMail, create_core_synthetic_database, parse_message,
)


class FakeCoreAuthorizationAdapter:
    """Test fixture only; arbitrary code in this process is not a trust boundary."""
    def __init__(self):
        self.superadmin_enabled = True
        self.web_actor = None
        self.inbound_attestations = {}
        self.web_authorization_in_transaction = False

    def set_web_client(self, user_id='user-a', email='alice@example.test',
                       owner_client_id='owner-a', access_client_id=None):
        self.web_actor = {'role': 'client', 'actor': user_id, 'user_id': user_id,
                          'email': email, 'owner_client_id': owner_client_id,
                          'access_client_id': access_client_id or owner_client_id}

    def set_web_superadmin(self, actor='fixture-superadmin'):
        self.web_actor = {'role': 'superadmin', 'actor': actor}

    def attest_inbound_fixture(self, item, user_id, email):
        self.inbound_attestations[(item.mailbox, item.uidvalidity, item.uid)] = (user_id, email.casefold())

    def resolve_inbound_identity(self, db, sender, item):
        identity = self.inbound_attestations.get((item.mailbox, item.uidvalidity, item.uid))
        if not identity or identity[1] != sender.strip().casefold():
            return None
        user_id, email = identity
        active = db.execute('''SELECT 1 FROM users u JOIN user_identities i ON i.user_id=u.id
            WHERE u.id=? AND u.active=1 AND lower(i.email)=?''', (user_id, email)).fetchone()
        contacts = db.execute('''SELECT c.client_id,c.can_open_tickets,c.can_reply_tickets
            FROM support_email_contacts c JOIN clients a ON a.id=c.client_id AND a.active=1
            WHERE lower(c.email)=? AND c.verified_at IS NOT NULL AND c.revoked_at IS NULL''', (email,)).fetchall()
        if not active or len(contacts) != 1:
            return None
        return {'user_id': user_id, 'email': email, 'client_id': contacts[0]['client_id'],
                'can_open': bool(contacts[0]['can_open_tickets']),
                'can_reply': bool(contacts[0]['can_reply_tickets'])}

    def authorize_web_reply(self, db, _ticket):
        self.web_authorization_in_transaction = db.in_transaction
        return self.web_actor

    def authorize_superadmin(self, _db, _operation, _resource_id=None):
        if self.superadmin_enabled:
            return {'role': 'superadmin', 'actor': 'fixture-superadmin'}
        return None


def raw_message(sender='unknown@example.test', subject='Apoio sintético', body='Pedido de ajuda',
                message_id='<lab-1@example.test>', in_reply_to=None, references=None, extra=None):
    message = EmailMessage()
    message['From'] = sender
    message['To'] = 'support@example.test'
    message['Subject'] = subject
    if message_id is not None:
        message['Message-ID'] = message_id
    if in_reply_to:
        message['In-Reply-To'] = in_reply_to
    if references:
        message['References'] = references
    for name, value in (extra or {}).items():
        message[name] = value
    message.set_content(body)
    return message.as_bytes()


class GatewayLabTests(unittest.TestCase):
    def setUp(self):
        self.db = create_core_synthetic_database()
        self.authorization = FakeCoreAuthorizationAdapter()
        self.gateway = GatewayLab(self.db, enabled=True, authorization_adapter=self.authorization)
        self.disabled = GatewayLab(self.db, authorization_adapter=self.authorization)

    def tearDown(self):
        self.db.close()

    @contextmanager
    def conn(self):
        with self.db.connect() as db:
            db.row_factory = sqlite3.Row
            yield db

    def item(self, uid, raw=None, mailbox='INBOX', validity='10', fixture_identity=None):
        item = SyntheticMail(mailbox, validity, uid, raw or raw_message())
        if fixture_identity:
            self.authorization.attest_inbound_fixture(item, *fixture_identity)
        return item

    def seed_ticket(self, ticket_id='ticket-a', owner='owner-a', status='open', message_id='<parent@example.test>', database=None):
        with (database or self.db).connect() as db:
            db.row_factory = sqlite3.Row
            db.execute('''INSERT INTO tickets(id,owner_client_id,subject,service,priority,status,created_at,updated_at)
                VALUES(?,?,?,'other','normal',?,?,?)''', (ticket_id, owner, 'Pedido existente', status, 'lab', 'lab'))
            db.execute('''INSERT INTO ticket_messages(ticket_id,author_kind,body,created_at)
                VALUES(?,'client','Original','lab')''', (ticket_id,))
            message_row = db.execute('SELECT last_insert_rowid()').fetchone()[0]
            db.execute('''INSERT INTO ticket_email_messages
                (ticket_message_id,message_id,direction,delivery_status,created_at)
                VALUES(?,?,'inbound','received','lab')''', (message_row, message_id))
            number = db.execute('SELECT number FROM ticket_public_numbers WHERE ticket_id=?', (ticket_id,)).fetchone()[0]
            return number

    def fixture_identity(self, user='user-a', email='alice@example.test'):
        return user, email

    def enable_fake_superadmin(self, gateway=None):
        self.authorization.set_web_superadmin()

    def configure_fake_client_actor(self, user='user-a', owner='owner-a', access=None, email='alice@example.test'):
        self.authorization.set_web_client(user, email, owner, access)

    @staticmethod
    def ticket_write_counts(db, ticket_id):
        related_counts = tuple(db.execute(f'SELECT COUNT(*) FROM {table} WHERE ticket_id=?', (ticket_id,)).fetchone()[0]
                               for table in ('ticket_messages', 'ticket_events', 'ticket_notifications'))
        outbox_count = db.execute('SELECT COUNT(*) FROM ticket_email_outbox WHERE ticket_id=?',
                                  (ticket_id,)).fetchone()[0]
        updated = db.execute('SELECT updated_at FROM tickets WHERE id=?', (ticket_id,)).fetchone()[0]
        return related_counts + (outbox_count, updated)

    def test_owner_with_core_manage_permission_can_write_client_reply(self):
        self.seed_ticket()
        self.configure_fake_client_actor()
        result = self.gateway.record_web_reply('ticket-a', 'Resposta do proprietário')
        self.assertTrue(self.authorization.web_authorization_in_transaction)
        self.assertEqual(result['reason'], 'client_web_reply')
        with self.conn() as db:
            row = db.execute('''SELECT author_kind,author_user_id FROM ticket_messages
                WHERE ticket_id='ticket-a' ORDER BY id DESC LIMIT 1''').fetchone()
            self.assertEqual(tuple(row), ('client', 'user-a'))
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_outbox').fetchone()[0], 0)

    def test_other_account_actor_is_denied_without_writes(self):
        self.seed_ticket()
        self.configure_fake_client_actor('user-b', 'owner-b', 'owner-b', 'bob@example.test')
        with self.conn() as db:
            before = self.ticket_write_counts(db, 'ticket-a')
        with self.assertRaises(AuthorizationError):
            self.gateway.record_web_reply('ticket-a', 'Não autorizado')
        with self.conn() as db:
            self.assertEqual(self.ticket_write_counts(db, 'ticket-a'), before)

    def test_delegated_actor_can_reply_through_core_permission(self):
        self.seed_ticket()
        self.configure_fake_client_actor('user-c', 'owner-a', 'delegate-c', 'carol@example.test')
        self.gateway.record_web_reply('ticket-a', 'Resposta delegada')
        with self.conn() as db:
            row = db.execute('''SELECT author_kind,author_user_id FROM ticket_messages
                WHERE ticket_id='ticket-a' ORDER BY id DESC LIMIT 1''').fetchone()
            self.assertEqual(tuple(row), ('client', 'user-c'))

    def test_revoked_delegate_is_denied_without_writes(self):
        self.seed_ticket()
        self.configure_fake_client_actor('user-c', 'owner-a', 'delegate-c', 'carol@example.test')
        with self.conn() as db:
            db.execute("DELETE FROM client_ticket_delegations WHERE owner_client_id='owner-a' AND delegate_client_id='delegate-c'")
            before = self.ticket_write_counts(db, 'ticket-a')
        with self.assertRaises(AuthorizationError):
            self.gateway.record_web_reply('ticket-a', 'Delegação revogada')
        with self.conn() as db:
            self.assertEqual(self.ticket_write_counts(db, 'ticket-a'), before)

    def test_permission_revoked_immediately_before_write_is_rechecked(self):
        self.seed_ticket()
        self.configure_fake_client_actor()
        with self.conn() as db:
            db.execute("UPDATE user_client_ticket_permissions SET can_manage=0 WHERE user_id='user-a' AND client_id='owner-a'")
            before = self.ticket_write_counts(db, 'ticket-a')
        with self.assertRaises(AuthorizationError):
            self.gateway.record_web_reply('ticket-a', 'Grant revogado')
        with self.conn() as db:
            self.assertEqual(self.ticket_write_counts(db, 'ticket-a'), before)

    def test_membership_revocation_before_write_is_rechecked(self):
        self.seed_ticket()
        self.configure_fake_client_actor()
        with self.conn() as db:
            db.execute("UPDATE user_client_memberships SET active=0,revoked_at='now' WHERE user_id='user-a' AND client_id='owner-a'")
            before = self.ticket_write_counts(db, 'ticket-a')
        with self.assertRaises(AuthorizationError):
            self.gateway.record_web_reply('ticket-a', 'Membership revogada')
        with self.conn() as db:
            self.assertEqual(self.ticket_write_counts(db, 'ticket-a'), before)

    def test_view_only_permission_cannot_write_reply(self):
        self.seed_ticket()
        self.configure_fake_client_actor()
        with self.conn() as db:
            db.execute("UPDATE user_client_ticket_permissions SET can_manage=0 WHERE user_id='user-a' AND client_id='owner-a'")
            before = self.ticket_write_counts(db, 'ticket-a')
        with self.assertRaises(AuthorizationError):
            self.gateway.record_web_reply('ticket-a', 'Só leitura')
        with self.conn() as db:
            self.assertEqual(self.ticket_write_counts(db, 'ticket-a'), before)

    def test_fake_core_adapter_authorizes_superadmin_and_enqueue(self):
        self.seed_ticket()
        self.enable_fake_superadmin()
        result = self.gateway.record_web_reply('ticket-a', 'Resposta Superadmin sintética',
                                               recipient='alice@example.test')
        self.assertTrue(result['queued'])
        with self.conn() as db:
            row = db.execute('''SELECT author_kind,author_user_id FROM ticket_messages
                WHERE ticket_id='ticket-a' ORDER BY id DESC LIMIT 1''').fetchone()
            self.assertEqual(tuple(row), ('superadmin', None))
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_outbox WHERE ticket_id=\'ticket-a\'').fetchone()[0], 1)

    def test_no_adapter_and_caller_supplied_identity_are_denied(self):
        self.seed_ticket()
        self.assertFalse(hasattr(GatewayLab, 'attest_identity'))
        self.assertFalse(hasattr(GatewayLab, 'synthetic_client_context'))
        self.assertFalse(hasattr(GatewayLab, 'synthetic_superadmin_context'))
        no_adapter = GatewayLab(self.db, enabled=True)
        with self.conn() as db:
            before = self.ticket_write_counts(db, 'ticket-a')
        with self.assertRaises(AuthorizationError):
            no_adapter.record_web_reply('ticket-a', 'Sem adaptador')
        with self.assertRaises(TypeError):
            self.gateway.record_web_reply('ticket-a', 'Identidade fabricada', superadmin=True)
        with self.assertRaises(TypeError):
            self.gateway.record_web_reply('ticket-a', 'Contexto fornecido', context={'role': 'superadmin'})
        self.authorization.web_actor = {'role': 'superadmin'}
        with self.assertRaises(AuthorizationError):
            self.gateway.record_web_reply('ticket-a', 'Superadmin incompleto')
        with self.conn() as db:
            self.assertEqual(self.ticket_write_counts(db, 'ticket-a'), before)

    def test_missing_identity_is_fail_closed_without_writes(self):
        self.seed_ticket()
        with self.conn() as db:
            before = self.ticket_write_counts(db, 'ticket-a')
        with self.assertRaises(AuthorizationError):
            no_adapter = GatewayLab(self.db, enabled=True)
            no_adapter.record_web_reply('ticket-a', 'Sem identidade')
        with self.conn() as db:
            self.assertEqual(self.ticket_write_counts(db, 'ticket-a'), before)

    def test_parser_preserves_threading_and_sanitizes_html_without_network(self):
        message = EmailMessage()
        message['From'] = 'alice@example.test'
        message['To'] = 'support@example.test'
        message['Subject'] = 'HTML synthetic'
        message['Message-ID'] = '<html@test>'
        message['In-Reply-To'] = '<parent@test>'
        message['References'] = '<root@test> <parent@test>'
        message.set_content('<b>Ajuda</b><script>não guardar</script>', subtype='html')
        parsed = parse_message(message.as_bytes())
        self.assertEqual(parsed.message_id, '<html@test>')
        self.assertEqual(parsed.in_reply_to, '<parent@test>')
        self.assertEqual(parsed.references, '<root@test> <parent@test>')
        self.assertIn('Ajuda', parsed.body)
        self.assertNotIn('não guardar', parsed.body)

    def test_gateway_disabled_is_a_noop(self):
        result = self.disabled.poll([self.item(1)])
        self.assertEqual(result['status'], 'disabled')
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_ingest_sources').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_outbox').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_imap_state').fetchone()[0], 0)

    def test_missing_inbound_adapter_keeps_message_in_triage(self):
        gateway = GatewayLab(self.db, enabled=True)
        result = gateway.poll([SyntheticMail('INBOX', '10', 1,
                                              raw_message(sender='alice@example.test'))])
        self.assertEqual(result['triage'], 1)
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM tickets').fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT reason FROM ticket_email_triage").fetchone()[0],
                             'identity_unverified')

    def test_simulator_has_no_real_transport_or_network_imports(self):
        source = Path(__file__).with_name('ticker_gateway_lab.py').read_text(encoding='utf-8')
        modules = set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                modules.update(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules.add(node.module.split('.')[0])
        self.assertFalse(modules & {'imaplib', 'smtplib', 'socket', 'requests', 'urllib', 'subprocess'})
        self.assertFalse((Path(__file__).resolve().parents[1] / 'support_gateway.py').exists())

    def test_spoofed_from_and_authentication_results_only_go_to_triage(self):
        raw = raw_message(sender='alice@example.test', extra={
            'Authentication-Results': 'stalwart.invalid; dkim=pass; spf=pass; dmarc=pass'})
        result = self.gateway.poll([self.item(1, raw)])
        self.assertEqual(result['triage'], 1)
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM tickets').fetchone()[0], 0)
            row = db.execute('SELECT reason FROM ticket_email_triage').fetchone()
            self.assertEqual(row['reason'], 'identity_unverified')

    def test_ambiguous_verified_address_is_triaged(self):
        with self.conn() as db:
            db.execute('''INSERT INTO support_email_contacts
                (id,client_id,email,verified_at,verification_method,can_open_tickets,can_reply_tickets,created_at,created_by)
                VALUES('contact-duplicate','owner-b','alice@example.test','synthetic','lab-proof',1,1,'lab','fixture')''')
        self.gateway.poll([self.item(1, raw_message(sender='alice@example.test'), fixture_identity=self.fixture_identity())])
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM tickets').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_triage').fetchone()[0], 1)

    def test_authenticated_new_message_creates_ticket_and_public_number(self):
        result = self.gateway.poll([self.item(1, raw_message(sender='Alice <alice@example.test>'),
                                               fixture_identity=self.fixture_identity())])
        self.assertEqual(result['triage'], 0)
        with self.conn() as db:
            ticket = db.execute('SELECT id,owner_client_id FROM tickets').fetchone()
            self.assertEqual(ticket['owner_client_id'], 'owner-a')
            public = self.gateway.public_number(db, ticket['id'])
            self.assertRegex(public, r'^47FL-\d{6}$')
            self.assertEqual(db.execute('SELECT direction FROM ticket_email_messages WHERE ticket_message_id>0').fetchone()[0],
                             'inbound')

    def test_verified_delegated_identity_uses_core_permission_and_revocation(self):
        self.gateway.poll([self.item(1, raw_message(sender='carol@example.test'),
                                     fixture_identity=self.fixture_identity('user-c', 'carol@example.test'))])
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM tickets WHERE owner_client_id=\'owner-a\'').fetchone()[0], 1)
            db.execute("UPDATE client_ticket_delegations SET can_manage=0 WHERE owner_client_id='owner-a' AND delegate_client_id='delegate-c'")
        self.gateway.poll([self.item(2, raw_message(sender='carol@example.test', message_id='<after-revoke@test>'),
                                     fixture_identity=self.fixture_identity('user-c', 'carol@example.test'))])
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM tickets WHERE owner_client_id=\'owner-a\'').fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT reason FROM ticket_email_triage ORDER BY id DESC LIMIT 1').fetchone()[0],
                             'contact_not_authorized_to_open')

    def test_verified_reference_to_other_account_stays_triaged(self):
        self.seed_ticket('private-b', 'owner-b', 'open', '<private-b@test>')
        self.gateway.poll([self.item(1, raw_message(sender='alice@example.test', in_reply_to='<private-b@test>'),
                                     fixture_identity=self.fixture_identity())])
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_triage').fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_messages WHERE ticket_id=\'private-b\'').fetchone()[0], 1)

    def test_contradictory_references_stay_triaged(self):
        self.seed_ticket('ticket-a', 'owner-a', 'open', '<a@test>')
        self.seed_ticket('ticket-b', 'owner-a', 'open', '<b@test>')
        self.gateway.poll([self.item(1, raw_message(sender='alice@example.test', references='<a@test> <b@test>'),
                                     fixture_identity=self.fixture_identity())])
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT reason FROM ticket_email_triage').fetchone()[0],
                             'contradictory_ticket_references')

    def test_closed_ticket_reference_stays_triaged(self):
        self.seed_ticket('closed-a', 'owner-a', 'closed', '<closed@test>')
        self.gateway.poll([self.item(1, raw_message(sender='alice@example.test', in_reply_to='<closed@test>'),
                                     fixture_identity=self.fixture_identity())])
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT reason FROM ticket_email_triage').fetchone()[0],
                             'ticket_not_authorized_or_closed')

    def test_repeated_uid_is_idempotent_but_message_id_is_not_identity(self):
        first = self.item(1, raw_message(message_id='<reused@test>'))
        self.assertEqual(self.gateway.poll([first])['processed'], 1)
        self.assertEqual(self.gateway.poll([first])['duplicates'], 1)
        self.assertEqual(self.gateway.poll([self.item(2, raw_message(message_id='<reused@test>'))])['processed'], 1)
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_ingest_sources').fetchone()[0], 2)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_triage').fetchone()[0], 2)

    def test_same_uid_other_mailbox_and_uidvalidity_reset_are_distinct(self):
        self.gateway.poll([self.item(5, mailbox='INBOX-A', validity='1')])
        self.gateway.poll([self.item(5, mailbox='INBOX-B', validity='1')])
        self.gateway.poll([self.item(5, mailbox='INBOX-A', validity='2')])
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_ingest_sources').fetchone()[0], 3)
            state = db.execute("SELECT uidvalidity,last_uid FROM ticket_email_imap_state WHERE mailbox='INBOX-A'").fetchone()
            self.assertEqual(tuple(state), ('2', 5))

    def test_interruption_does_not_advance_cursor_and_resume_is_safe(self):
        items = [self.item(1), self.item(2), self.item(3)]
        with self.assertRaises(InjectedInterruption):
            self.gateway.poll(items, fail_before=('INBOX', '10', 2))
        with self.conn() as db:
            cursor = db.execute("SELECT last_uid FROM ticket_email_imap_state WHERE mailbox='INBOX'").fetchone()
            self.assertEqual(cursor[0], 1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_ingest_sources').fetchone()[0], 1)
        result = self.gateway.poll(items[1:])
        self.assertEqual(result['processed'], 2)

    def test_auto_submitted_and_unverified_contact_are_triaged(self):
        self.gateway.poll([self.item(1, raw_message(sender='alice@example.test', extra={'Auto-Submitted': 'auto-replied'}),
                                     fixture_identity=self.fixture_identity()),
                           self.item(2, raw_message(sender='new@example.test'),
                                     fixture_identity=self.fixture_identity('user-a', 'new@example.test'))])
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM tickets').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_triage').fetchone()[0], 2)

    def test_triage_requires_superadmin_and_invalid_association_is_atomic(self):
        self.gateway.poll([self.item(1)])
        queue = self.gateway.triage_queue()
        triage_id = queue[0]['id']
        self.authorization.superadmin_enabled = False
        with self.assertRaises(AuthorizationError):
            self.gateway.triage_queue()
        self.authorization.superadmin_enabled = True
        with self.assertRaises(LabError):
            self.gateway.decide_triage(triage_id, 'associate', owner_client_id='owner-b', ticket_id='missing')
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT state FROM ticket_email_triage WHERE id=?', (triage_id,)).fetchone()[0], 'pending')
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_triage_decisions').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_messages').fetchone()[0], 0)

    def test_triage_association_preserves_threading_and_account_isolation(self):
        self.seed_ticket('ticket-a', 'owner-a', 'open', '<existing@test>')
        self.gateway.poll([self.item(1, raw_message(in_reply_to='<existing@test>', references='<root@test> <existing@test>'))])
        triage_id = self.gateway.triage_queue()[0]['id']
        with self.assertRaises(LabError):
            self.gateway.decide_triage(triage_id, 'associate', owner_client_id='owner-b', ticket_id='ticket-a')
        decision = self.gateway.decide_triage(triage_id, 'associate', owner_client_id='owner-a', ticket_id='ticket-a')
        self.assertEqual(decision['ticket_id'], 'ticket-a')
        self.assertEqual(decision['public_number'], '47FL-000001')
        with self.conn() as db:
            headers = db.execute('''SELECT e.in_reply_to,e.message_references FROM ticket_email_messages e
                JOIN ticket_messages m ON m.id=e.ticket_message_id WHERE m.ticket_id='ticket-a' ORDER BY e.id DESC LIMIT 1''').fetchone()
            self.assertEqual(tuple(headers), ('<existing@test>', '<root@test> <existing@test>'))
            self.assertEqual(db.execute('SELECT state FROM ticket_email_triage WHERE id=?', (triage_id,)).fetchone()[0], 'resolved')

    def test_triage_create_reject_archive_are_audited(self):
        results = []
        for uid, action in ((1, 'create'), (2, 'reject'), (3, 'archive')):
            self.gateway.poll([self.item(uid, raw_message(message_id=f'<triage-{uid}@test>'))])
            triage_id = self.gateway.triage_queue()[-1]['id']
            results.append(self.gateway.decide_triage(triage_id, action,
                                                       owner_client_id='owner-a' if action == 'create' else None))
        self.assertRegex(results[0]['public_number'], r'^47FL-\d{6}$')
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_gateway_audit').fetchone()[0], 3)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM ticket_email_triage WHERE state='discarded'").fetchone()[0], 2)

    def test_web_reply_survives_outbox_failure_and_client_projection_hides_private_data(self):
        self.seed_ticket()
        self.enable_fake_superadmin()
        result = self.gateway.record_web_reply('ticket-a', 'Resposta pública',
                                               recipient='alice@example.test', fail_enqueue=True)
        self.assertFalse(result['queued'])
        self.gateway.add_internal_note('ticket-a', 'Nota privada')
        visible = self.gateway.client_visible_messages('user-a', 'owner-a', 'owner-a', 'ticket-a')
        self.assertEqual([item['body'] for item in visible], ['Original', 'Resposta pública'])
        with self.conn() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM ticket_messages WHERE ticket_id='ticket-a'").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM ticket_events WHERE ticket_id='ticket-a'").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM ticket_notifications WHERE ticket_id='ticket-a'").fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_outbox').fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT action FROM ticket_email_gateway_audit WHERE action='enqueue_failed'").fetchone()[0], 'enqueue_failed')

    def test_gateway_off_web_reply_does_not_enqueue(self):
        self.seed_ticket()
        self.enable_fake_superadmin(self.disabled)
        result = self.disabled.record_web_reply('ticket-a', 'Resposta web',
                                                recipient='alice@example.test')
        self.assertEqual(result['reason'], 'gateway_disabled')
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_messages').fetchone()[0], 2)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_outbox').fetchone()[0], 0)

    def test_disabled_dispatch_never_calls_transport(self):
        queued = self._queued_reply()
        smtp = FakeSMTP('accepted')
        self.assertEqual(self.disabled.dispatch_one(queued['outbox_id'], smtp), 'disabled')
        self.assertEqual(smtp.calls, [])

    def _queued_reply(self, ticket_id='ticket-a'):
        self.seed_ticket(ticket_id)
        self.enable_fake_superadmin()
        return self.gateway.record_web_reply(ticket_id,
                                             'Resposta pública com saída sintética',
                                             recipient='alice@example.test')

    def test_fake_smtp_outcomes_and_uncertain_never_retry(self):
        for index, outcome, expected in ((1, 'accepted', 'accepted'), (2, 'rejected', 'rejected'),
                                         (3, 'timeout_before', 'rejected'), (4, 'timeout_after', 'uncertain'),
                                         (5, 'unknown', 'uncertain')):
            ticket = f'ticket-{index}'
            queued = self._queued_reply(ticket)
            transport = FakeSMTP(outcome)
            self.assertEqual(self.gateway.dispatch_one(queued['outbox_id'], transport), expected)
            if expected == 'uncertain':
                self.assertEqual(self.gateway.dispatch_one(queued['outbox_id'], FakeSMTP('accepted')), 'already_attempted')
            with self.conn() as db:
                row = db.execute('''SELECT a.state,o.state,e.delivery_status FROM ticket_email_delivery_attempts a
                    JOIN ticket_email_outbox o ON o.id=a.outbox_id
                    JOIN ticket_email_messages e ON e.ticket_message_id=o.ticket_message_id
                    WHERE o.id=?''', (queued['outbox_id'],)).fetchone()
                if expected == 'uncertain':
                    self.assertEqual(tuple(row), ('uncertain', 'pending', 'unknown'))
                elif expected == 'accepted':
                    self.assertEqual(tuple(row), ('accepted', 'sent', 'sent'))
                else:
                    self.assertEqual(tuple(row), ('rejected', 'failed', 'failed'))

    def test_internal_note_is_not_an_outbox_candidate(self):
        self.seed_ticket()
        self.gateway.add_internal_note('ticket-a', 'Nunca enviar esta nota')
        self.enable_fake_superadmin()
        reply = self.gateway.record_web_reply('ticket-a', 'Mensagem pública',
                                              recipient='alice@example.test')
        smtp = FakeSMTP('accepted')
        self.assertEqual(self.gateway.dispatch_one(reply['outbox_id'], smtp), 'accepted')
        self.assertEqual(smtp.calls[0]['body'], 'Mensagem pública')
        self.assertNotIn('Nunca enviar', smtp.calls[0]['body'])
        with self.conn() as db:
            queued_body = db.execute('''SELECT m.body FROM ticket_email_outbox o
                JOIN ticket_messages m ON m.id=o.ticket_message_id''').fetchone()[0]
            self.assertEqual(queued_body, 'Mensagem pública')

    def test_concurrent_dispatch_reserves_once(self):
        with create_core_synthetic_database(storage='temporary') as lab:
            adapter = FakeCoreAuthorizationAdapter()
            gateway = GatewayLab(lab, enabled=True, authorization_adapter=adapter)
            self.seed_ticket(database=lab)
            adapter.set_web_superadmin()
            queued = gateway.record_web_reply('ticket-a',
                                              'Resposta concorrente', recipient='alice@example.test')
            smtp = FakeSMTP('accepted')
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _: gateway.dispatch_one(queued['outbox_id'], smtp), range(2)))
            self.assertEqual(len(smtp.calls), 1)
            self.assertIn('accepted', results)
            self.assertTrue(set(results) - {'accepted'} <= {'already_attempted', 'not_sendable'})

    def test_revoked_recipient_is_rechecked_before_smtp(self):
        queued = self._queued_reply()
        with self.conn() as db:
            db.execute("UPDATE support_email_contacts SET revoked_at='now' WHERE id='contact-a'")
        smtp = FakeSMTP('accepted')
        self.assertEqual(self.gateway.dispatch_one(queued['outbox_id'], smtp), 'recipient_revoked')
        self.assertEqual(smtp.calls, [])

    def test_uncertain_reconciliation_requires_admin_and_does_not_resend(self):
        queued = self._queued_reply()
        self.gateway.dispatch_one(queued['outbox_id'], FakeSMTP('timeout_after'))
        with self.conn() as db:
            attempt_id = db.execute('SELECT id FROM ticket_email_delivery_attempts WHERE outbox_id=?',
                                    (queued['outbox_id'],)).fetchone()[0]
        self.authorization.superadmin_enabled = False
        with self.assertRaises(AuthorizationError):
            self.gateway.reconcile(attempt_id, 'accepted', 'synthetic evidence')
        self.authorization.superadmin_enabled = True
        self.assertEqual(self.gateway.reconcile(attempt_id, 'accepted', 'operator confirmed in fake transport log'), 'accepted')
        self.assertEqual(self.gateway.dispatch_one(queued['outbox_id'], FakeSMTP('accepted')), 'not_sendable')
        with self.conn() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_reconciliation').fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM ticket_email_delivery_attempts WHERE outbox_id=?',
                                        (queued['outbox_id'],)).fetchone()[0], 1)

    def test_restart_converts_claimed_attempt_to_uncertain_and_blocks_retry(self):
        queued = self._queued_reply()
        with self.conn() as db:
            recipient = db.execute('SELECT email FROM ticket_email_outbox_recipients WHERE outbox_id=?',
                                   (queued['outbox_id'],)).fetchone()[0]
            db.execute('''INSERT INTO ticket_email_delivery_attempts
                (outbox_id,recipient,attempt_key,state,created_at,updated_at)
                VALUES(?,?,?,'claimed','lab','lab')''', (queued['outbox_id'], recipient, 'interrupted-claim'))
            attempt_id = db.execute('SELECT last_insert_rowid()').fetchone()[0]
        restarted = GatewayLab(self.db, enabled=True)
        self.assertEqual(restarted.recover_interrupted_claims(), 1)
        smtp = FakeSMTP('accepted')
        self.assertEqual(restarted.dispatch_one(queued['outbox_id'], smtp), 'already_attempted')
        self.assertEqual(smtp.calls, [])
        with self.conn() as db:
            state = db.execute('SELECT state FROM ticket_email_delivery_attempts WHERE id=?', (attempt_id,)).fetchone()[0]
            self.assertEqual(state, 'uncertain')

    def test_client_cannot_read_triage_or_foreign_ticket_projection(self):
        self.seed_ticket('private-b', 'owner-b')
        self.gateway.poll([self.item(1)])
        self.authorization.superadmin_enabled = False
        with self.assertRaises(AuthorizationError):
            self.gateway.triage_queue()
        self.authorization.superadmin_enabled = True
        with self.assertRaises(AuthorizationError):
            self.gateway.client_visible_messages('user-a', 'owner-a', 'owner-a', 'private-b')


if __name__ == '__main__':
    unittest.main()
