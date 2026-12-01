"""Synthetic contract tests for the modular, transport-neutral Ticker gateway."""
from contextlib import contextmanager
from email.message import EmailMessage
import sqlite3
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from ticker_gateway.models import (AuthenticatedIdentity, EmailOrigin, InboundEnvelope,
                                   OutboundMessage, SubmissionResult, TicketMatch)
from ticker_gateway.parsing import MalformedEmail, parse_email
from ticker_gateway.service import EmailGateway
from ticker_gateway_lab_migrations import create_synthetic_database


TRUSTED_LAB_SIGNAL = object()


def raw_email(sender='alice@example.test', subject='Pedido', body='Preciso de ajuda',
              message_id='<in-1@example.test>', in_reply_to=None, references=None):
    message = EmailMessage()
    message['From'] = sender
    message['To'] = 'support@example.test'
    message['Subject'] = subject
    if message_id:
        message['Message-ID'] = message_id
    if in_reply_to:
        message['In-Reply-To'] = in_reply_to
    if references:
        message['References'] = references
    message.set_content(body)
    return message.as_bytes()


class SQLiteUnitOfWork:
    def __init__(self, connection, store):
        self.db, self.store = connection, store

    def reserve_inbound(self, source_key, message_id):
        try:
            self.db.execute('INSERT INTO gateway_ingest(source_key,message_id,state) VALUES(?,? ,\'processing\')',
                            (source_key, message_id))
            return True
        except sqlite3.IntegrityError:
            return False

    def finish_inbound(self, source_key, outcome, ticket_id):
        self.db.execute('UPDATE gateway_ingest SET state=?,ticket_id=? WHERE source_key=?',
                        (outcome, ticket_id, source_key))

    def place_in_triage(self, source_key, parsed, reason, raw_sha256):
        self.db.execute('INSERT INTO gateway_triage(source_key,reason,raw_sha256) VALUES(?,?,?)',
                        (source_key, reason, raw_sha256))

    def enqueue_public_reply(self, message, idempotency_key):
        if self.store.fail_enqueue:
            raise sqlite3.OperationalError('synthetic enqueue failure')
        try:
            self.db.execute('INSERT INTO gateway_outbox(outbox_id,state) VALUES(?,\'pending\')',
                            (message.outbox_id,))
        except sqlite3.IntegrityError:
            return False
        self.store.outbound.append(message)
        return True

    def reserve_outbound(self, outbox_id, idempotency_key):
        if self.db.execute('SELECT 1 FROM gateway_attempts WHERE outbox_id=?', (outbox_id,)).fetchone():
            return None
        attempt_id = f'attempt-{outbox_id}'
        try:
            self.db.execute('INSERT INTO gateway_attempts(outbox_id,attempt_id,idempotency_key,state) VALUES(?,?,?,\'claimed\')',
                            (outbox_id, attempt_id, idempotency_key))
        except sqlite3.IntegrityError:
            return None
        self.db.execute('UPDATE gateway_outbox SET state=\'processing\' WHERE outbox_id=?', (outbox_id,))
        return attempt_id

    def finish_outbound(self, outbox_id, attempt_id, state, failure_code=None):
        self.db.execute('UPDATE gateway_attempts SET state=? WHERE attempt_id=?', (state, attempt_id))
        self.db.execute('UPDATE gateway_outbox SET state=?,failure_code=? WHERE outbox_id=?',
                        (state, failure_code, outbox_id))

    def audit(self, action, reference, detail):
        self.db.execute('INSERT INTO gateway_audit(action,reference,detail) VALUES(?,?,?)',
                        (action, reference, detail))

    def reconcile_uncertain(self, attempt_id, decision, evidence, administrator):
        row = self.db.execute('SELECT state FROM gateway_attempts WHERE attempt_id=?', (attempt_id,)).fetchone()
        if not row or row[0] != 'uncertain':
            raise ValueError('attempt is not uncertain')
        self.db.execute('UPDATE gateway_attempts SET state=? WHERE attempt_id=?',
                        (decision, attempt_id))
        self.audit('reconcile_evidence', attempt_id, f'{administrator}:{len(evidence)}')


class SQLiteStore:
    def __init__(self, database):
        self.database = database
        self.outbound = []
        self.fail_enqueue = False
        with database.connect() as db:
            db.executescript('''
                CREATE TABLE gateway_ingest(source_key TEXT PRIMARY KEY,message_id TEXT,state TEXT,ticket_id TEXT);
                CREATE TABLE gateway_triage(id INTEGER PRIMARY KEY,source_key TEXT,reason TEXT,raw_sha256 TEXT);
                CREATE TABLE gateway_outbox(outbox_id TEXT PRIMARY KEY,state TEXT,failure_code TEXT);
                CREATE TABLE gateway_attempts(outbox_id TEXT UNIQUE,attempt_id TEXT UNIQUE,
                    idempotency_key TEXT UNIQUE,state TEXT);
                CREATE TABLE gateway_audit(id INTEGER PRIMARY KEY,action TEXT,reference TEXT,detail TEXT);
            ''')

    @contextmanager
    def transaction(self):
        with self.database.connect() as db:
            db.row_factory = sqlite3.Row
            db.execute('BEGIN IMMEDIATE')
            try:
                yield SQLiteUnitOfWork(db, self)
                db.commit()
            except Exception:
                if db.in_transaction:
                    db.rollback()
                raise

    def pending_outbound(self, _uow):
        return list(self.outbound)

    def add_outbound(self, message):
        self.outbound.append(message)
        with self.database.connect() as db:
            db.execute('INSERT INTO gateway_outbox(outbox_id,state) VALUES(? ,\'pending\')', (message.outbox_id,))


class FakeCore:
    def __init__(self):
        self.identity = AuthenticatedIdentity('user-a', 'alice@example.test', 'account-a')
        self.allowed_tickets = {'ticket-a': 'account-a'}
        self.can_open = True
        self.can_send = True
        self.last_write_auth_transaction = False
        self.can_reconcile = True

    def authenticate_inbound(self, parsed, envelope, uow):
        self.last_write_auth_transaction = uow.db.in_transaction
        if (envelope.authentication_evidence is TRUSTED_LAB_SIGNAL and
                parsed.sender == self.identity.email):
            return self.identity
        return None

    def may_open_ticket(self, identity, uow):
        self.last_write_auth_transaction = uow.db.in_transaction
        return self.can_open and identity.account_id == 'account-a'

    def may_reply_to_ticket(self, identity, ticket_id, owner_account_id, uow):
        self.last_write_auth_transaction = uow.db.in_transaction
        return (self.allowed_tickets.get(ticket_id) == owner_account_id == identity.account_id)

    def may_send_to_recipient(self, ticket_id, account_id, recipient, author_kind, uow):
        self.last_write_auth_transaction = uow.db.in_transaction
        return self.can_send and author_kind == 'superadmin' and account_id == 'account-a' and recipient == 'alice@example.test'

    def may_reconcile_delivery(self, administrator, attempt_id, uow):
        self.last_write_auth_transaction = uow.db.in_transaction
        return self.can_reconcile and administrator == 'lab-superadmin'


class FakeSupport:
    def __init__(self):
        self.matches = []
        self.created = []
        self.appended = []
        self.public_replies = {}

    def find_ticket_matches(self, parsed, _uow):
        return list(self.matches)

    def create_ticket_from_email(self, identity, parsed, _uow):
        ticket_id = f'ticket-new-{len(self.created) + 1}'
        public_number = f'47FL-{len(self.created) + 1:06d}'
        self.created.append((ticket_id, identity, parsed))
        return ticket_id, public_number

    def append_inbound_message(self, ticket_id, identity, parsed, envelope, uow):
        self.appended.append((ticket_id, identity, parsed, envelope.origin.source_key))

    def public_reply_for_delivery(self, message_id, _uow):
        return self.public_replies.get(message_id)


class FakeMailService:
    def __init__(self, result='accepted', sender='support@47flare.test'):
        self.result = result
        self.sender = sender
        self.calls = []

    def sender_identity_for(self, account_id, purpose, _uow):
        return self.sender if account_id == 'account-a' and purpose == 'support_reply' else None

    def submit(self, message, attempt_id):
        self.calls.append((message, attempt_id))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class ModularGatewayTests(unittest.TestCase):
    def setUp(self):
        self.db = create_synthetic_database()
        self.store = SQLiteStore(self.db)
        self.core = FakeCore()
        self.support = FakeSupport()
        self.mail = FakeMailService()
        self.gateway = EmailGateway(store=self.store, core=self.core, support=self.support,
                                    mail_service=self.mail, automatic_processing=True,
                                    automatic_delivery=True, enabled=True)

    def tearDown(self):
        self.db.close()

    def envelope(self, uid=1, raw=None, authenticated=True, mailbox='INBOX', uidvalidity='100'):
        return InboundEnvelope(EmailOrigin(mailbox, uidvalidity, uid), raw or raw_email(),
                               TRUSTED_LAB_SIGNAL if authenticated else None)

    def triage_count(self):
        with self.db.connect() as db:
            return db.execute('SELECT COUNT(*) FROM gateway_triage').fetchone()[0]

    def test_default_policy_stores_for_triage_without_processing_or_delivery(self):
        default_gateway = EmailGateway(store=self.store, core=self.core, support=self.support,
                                       mail_service=self.mail, enabled=True)
        result = default_gateway.ingest(self.envelope())
        self.assertEqual((result.status, result.reason), ('triage', 'automatic_processing_disabled'))
        self.assertEqual(self.support.created, [])
        self.assertEqual(default_gateway.dispatch_one('none'), 'disabled')
        self.assertEqual(self.mail.calls, [])

    def test_unknown_identity_and_spoofed_from_stay_in_triage(self):
        result = self.gateway.ingest(self.envelope(authenticated=False))
        self.assertEqual((result.status, result.reason), ('triage', 'identity_unverified'))
        self.assertEqual(self.support.created, [])
        self.assertEqual(self.triage_count(), 1)

    def test_authenticated_new_message_creates_ticket_and_public_number(self):
        result = self.gateway.ingest(self.envelope())
        self.assertEqual((result.status, result.ticket_id, result.public_ticket_number),
                         ('created', 'ticket-new-1', '47FL-000001'))
        self.assertEqual(len(self.support.appended), 1)
        self.assertTrue(self.core.last_write_auth_transaction)

    def test_only_thread_match_with_current_account_authorization_is_associated(self):
        self.support.matches = [TicketMatch('ticket-a', 'account-a', 'message_thread')]
        result = self.gateway.ingest(self.envelope())
        self.assertEqual((result.status, result.ticket_id), ('associated', 'ticket-a'))
        self.assertEqual(self.support.created, [])
        self.assertTrue(self.core.last_write_auth_transaction)

    def test_public_number_hint_and_cross_account_match_go_to_triage(self):
        self.support.matches = [TicketMatch('private-ticket', 'account-b', 'public_number')]
        result = self.gateway.ingest(self.envelope())
        self.assertEqual((result.status, result.reason), ('triage', 'ticket_not_authorized'))
        self.assertEqual(self.support.appended, [])
        self.assertEqual(self.support.created, [])

    def test_ambiguous_thread_stays_in_triage(self):
        self.support.matches = [TicketMatch('ticket-a', 'account-a', 'message_thread'),
                                TicketMatch('ticket-b', 'account-a', 'message_thread')]
        result = self.gateway.ingest(self.envelope())
        self.assertEqual((result.status, result.reason), ('triage', 'ambiguous_thread'))

    def test_duplicate_origin_is_idempotent_even_when_message_id_reused(self):
        first = self.gateway.ingest(self.envelope(uid=1))
        duplicate = self.gateway.ingest(self.envelope(uid=1, raw=raw_email(message_id='<different@test>')))
        second_origin = self.gateway.ingest(self.envelope(uid=2, raw=raw_email(message_id='<in-1@example.test>')))
        self.assertEqual(first.status, 'created')
        self.assertEqual(duplicate.status, 'duplicate')
        self.assertEqual(second_origin.status, 'created')
        self.assertEqual(len(self.support.created), 2)

    def test_malformed_message_is_triaged_without_leaking_body_into_error(self):
        malformed = b'not an RFC message body that may contain private data'
        result = self.gateway.ingest(self.envelope(raw=malformed))
        self.assertEqual(result.status, 'triage')
        self.assertEqual(result.reason, 'malformed_headers_or_mime')
        self.assertEqual(self.triage_count(), 1)
        with self.db.connect() as db:
            stored = db.execute('SELECT reason,raw_sha256 FROM gateway_triage').fetchone()
            self.assertEqual(stored[0], result.reason)
            self.assertEqual(len(stored[1]), 64)

    def test_auto_submitted_message_is_triaged(self):
        message = EmailMessage()
        message['From'] = 'alice@example.test'
        message['To'] = 'support@example.test'
        message['Auto-Submitted'] = 'auto-replied'
        message.set_content('Resposta automática')
        result = self.gateway.ingest(self.envelope(raw=message.as_bytes()))
        self.assertEqual(result.reason, 'automatic_message')
        self.assertEqual(self.support.created, [])

    def test_attachment_is_described_and_never_written_by_parser(self):
        message = EmailMessage()
        message['From'] = 'alice@example.test'
        message['To'] = 'support@example.test'
        message['Subject'] = 'Com anexo'
        message.set_content('Texto')
        message.add_attachment(b'synthetic bytes', maintype='application', subtype='octet-stream',
                               filename='..\\private\\sample.bin')
        parsed = parse_email(message.as_bytes())
        self.assertEqual(parsed.attachments[0].filename, 'sample.bin')
        self.assertEqual(parsed.attachments[0].size, len(b'synthetic bytes'))
        self.assertEqual(len(parsed.attachments[0].sha256), 64)
        self.assertEqual(parsed.text, 'Texto')

    def test_message_size_and_mime_defects_are_rejected(self):
        with self.assertRaises(MalformedEmail):
            parse_email(b'x' * (4 * 1024 * 1024 + 1))
        with self.assertRaises(MalformedEmail):
            parse_email(b'From: \xff\n\n')

    def test_competing_ingest_reserves_source_once(self):
        with create_synthetic_database(storage='temporary') as lab:
            with lab.connect() as db:
                db.execute('PRAGMA journal_mode=WAL')
            store = SQLiteStore(lab)
            core, support = FakeCore(), FakeSupport()
            gateway = EmailGateway(store=store, core=core, support=support,
                                   automatic_processing=True, enabled=True)
            barrier = threading.Barrier(2)
            def ingest_one():
                barrier.wait()
                return gateway.ingest(InboundEnvelope(EmailOrigin('INBOX', '100', 42), raw_email(), TRUSTED_LAB_SIGNAL))
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _n: ingest_one(), range(2)))
            self.assertEqual(sorted(item.status for item in results), ['created', 'duplicate'])
            self.assertEqual(len(support.created), 1)

    def outbound_fixture(self, author='superadmin'):
        message = OutboundMessage('out-1', 'key-1', 'ticket-a', 'account-a', author,
                                  'alice@example.test', 'caller-controlled@example.test',
                                  '[47FL-000001] Resposta', 'Resposta pública', '<out-1@test>',
                                  '<in-1@test>', ('<in-1@test>',), '47FL-000001')
        self.store.add_outbound(message)

    def support_reply(self, message_id='reply-1', author='superadmin'):
        message = OutboundMessage('out-' + message_id, 'idempotency-' + message_id,
                                  'ticket-a', 'account-a', author, 'alice@example.test',
                                  'from-flask-form-is-ignored', '[47FL-000001] Resposta',
                                  'Resposta pública', f'<{message_id}@test>', '<in-1@test>',
                                  ('<in-1@test>',), '47FL-000001')
        self.support.public_replies[message_id] = message
        return message

    def test_committed_public_reply_queues_once_and_internal_note_is_excluded(self):
        message = self.support_reply()
        self.assertEqual(self.gateway.prepare_public_reply('reply-1'), 'pending')
        self.assertEqual(self.gateway.prepare_public_reply('reply-1'), 'duplicate')
        self.assertEqual(self.store.outbound, [message])
        self.support_reply('note-1', author='internal_note')
        self.assertEqual(self.gateway.prepare_public_reply('note-1'), 'not_sendable')
        self.assertEqual(len(self.store.outbound), 1)

    def test_enqueue_failure_preserves_committed_support_reply_and_audits(self):
        message = self.support_reply()
        self.store.fail_enqueue = True
        self.assertEqual(self.gateway.prepare_public_reply('reply-1'), 'enqueue_failed')
        self.assertIs(self.support.public_replies['reply-1'], message)
        self.assertEqual(self.store.outbound, [])
        with self.db.connect() as db:
            self.assertEqual(db.execute("SELECT action FROM gateway_audit WHERE action='outbound_enqueue_failed'").fetchone()[0],
                             'outbound_enqueue_failed')

    def test_maily_controls_sender_and_accepted_submission_is_not_delivery_proof(self):
        self.outbound_fixture()
        self.assertEqual(self.gateway.dispatch_one('out-1'), 'sent')
        sent, attempt_id = self.mail.calls[0]
        self.assertEqual(sent.sender_identity, 'support@47flare.test')
        with self.db.connect() as db:
            self.assertEqual(db.execute('SELECT state FROM gateway_attempts WHERE attempt_id=?',
                                        (attempt_id,)).fetchone()[0], 'sent')

    def test_internal_note_and_revoked_recipient_never_reach_mail_service(self):
        self.outbound_fixture(author='internal_note')
        self.assertEqual(self.gateway.dispatch_one('out-1'), 'not_sendable')
        self.store.outbound.clear()
        self.store.add_outbound(OutboundMessage('out-2', 'key-2', 'ticket-a', 'account-a', 'superadmin',
            'alice@example.test', 'ignored', 'subject', 'body', '<out-2@test>', None, (), '47FL-000002'))
        self.core.can_send = False
        self.assertEqual(self.gateway.dispatch_one('out-2'), 'recipient_revoked')
        self.assertEqual(self.mail.calls, [])

    def test_recipient_revoked_after_reservation_never_reaches_transport(self):
        self.outbound_fixture()
        class RevokeAfterReservation(FakeCore):
            def __init__(inner_self):
                super().__init__()
                inner_self.checks = 0
            def may_send_to_recipient(inner_self, *args):
                inner_self.checks += 1
                return inner_self.checks == 1
        self.gateway.core = RevokeAfterReservation()
        self.assertEqual(self.gateway.dispatch_one('out-1'), 'recipient_revoked')
        self.assertEqual(self.gateway.core.checks, 2)
        self.assertEqual(self.mail.calls, [])
        with self.db.connect() as db:
            row = db.execute("SELECT state,failure_code FROM gateway_outbox WHERE outbox_id='out-1'").fetchone()
            self.assertEqual(row[0], 'failed')
            self.assertEqual(row[1], 'recipient_revoked_before_transport')

    def test_uncertain_submit_is_audited_and_never_retried(self):
        self.outbound_fixture()
        self.mail.result = TimeoutError('synthetic unknown submission outcome')
        self.assertEqual(self.gateway.dispatch_one('out-1'), 'uncertain')
        self.mail.result = SubmissionResult.ACCEPTED.value
        self.assertEqual(self.gateway.dispatch_one('out-1'), 'already_attempted')
        self.assertEqual(len(self.mail.calls), 1)
        with self.db.connect() as db:
            self.assertEqual(db.execute('SELECT state FROM gateway_outbox WHERE outbox_id=\'out-1\'').fetchone()[0],
                             'uncertain')

    def test_explicit_transport_rejection_sets_failed(self):
        self.outbound_fixture()
        self.mail.result = SubmissionResult.REJECTED.value
        self.assertEqual(self.gateway.dispatch_one('out-1'), 'failed')
        with self.db.connect() as db:
            self.assertEqual(db.execute('SELECT state FROM gateway_outbox WHERE outbox_id=\'out-1\'').fetchone()[0],
                             'failed')

    def test_uncertain_reconciliation_requires_core_and_never_submits_again(self):
        self.outbound_fixture()
        self.mail.result = SubmissionResult.UNKNOWN.value
        self.gateway.dispatch_one('out-1')
        self.core.can_reconcile = False
        with self.assertRaises(PermissionError):
            self.gateway.reconcile_uncertain('client-user', 'attempt-out-1', 'accepted', 'lab evidence')
        self.core.can_reconcile = True
        self.assertEqual(self.gateway.reconcile_uncertain('lab-superadmin', 'attempt-out-1',
                                                          'accepted', 'synthetic evidence'), 'accepted')
        self.assertEqual(len(self.mail.calls), 1)
        with self.db.connect() as db:
            self.assertEqual(db.execute('SELECT state FROM gateway_attempts WHERE attempt_id=\'attempt-out-1\'').fetchone()[0],
                             'accepted')


if __name__ == '__main__':
    unittest.main()
