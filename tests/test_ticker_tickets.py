import os
import tempfile
import unittest

from ticker_gateway.tickets import SQLiteTicketRepository, TicketActor, TicketService
from ticker_gateway.models import EmailOrigin, InboundEnvelope
from ticker_gateway.parsing import parse_email


class Authorization:
    def __init__(self): self.denied = set()
    def authorize_ticket(self, actor, permission, owner_account_id=None):
        return (actor.user_id, permission, owner_account_id) not in self.denied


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
        self.assertIn('internal_note', [event['action'] for event in self.repository.events(first.id)])
        updated = self.service.update(self.admin, first.id, status='waiting_customer', priority='high')
        self.assertEqual((updated.status, updated.priority), ('waiting_customer', 'high'))

    def test_account_isolation_and_authorization_are_rechecked(self):
        ticket = self.service.create(self.client, 'acct-a', 'Private', 'Details')
        other = TicketActor('other-user', 'acct-b')
        with self.assertRaises(PermissionError): self.service.get(other, ticket.id)
        self.auth.denied.add(('client-user', 'ticker:reply', 'acct-a'))
        with self.assertRaises(PermissionError): self.service.reply(self.client, ticket.id, 'reply')

    def test_rejects_internal_client_note_invalid_values_and_closed_ticket(self):
        ticket = self.service.create(self.client, 'acct-a', 'Subject', 'Details')
        with self.assertRaises(PermissionError): self.service.reply(self.client, ticket.id, 'secret', internal=True)
        with self.assertRaises(ValueError): self.service.update(self.admin, ticket.id, status='unknown')
        self.service.update(self.admin, ticket.id, status='closed')
        with self.assertRaises(ValueError): self.service.reply(self.client, ticket.id, 'after close')

    def test_message_id_is_unique_and_thread_metadata_is_persisted(self):
        ticket = self.service.create(self.client, 'acct-a', 'Thread', 'Start')
        self.service.reply(self.admin, ticket.id, 'First', message_id='<m1@example.test>')
        with self.assertRaises(Exception):
            self.service.reply(self.admin, ticket.id, 'Duplicate', message_id='<m1@example.test>')
        found = self.repository.find_by_message_id('<m1@example.test>')
        self.assertEqual(found.id, ticket.id)

    def test_internal_note_cannot_be_sent_and_public_reply_can(self):
        class Transport:
            def __init__(self): self.messages = []
            def submit(self, message, attempt_id):
                self.messages.append(message)
                from ticker_gateway.models import SubmissionResult
                return SubmissionResult.ACCEPTED
        ticket = self.service.create(self.client, 'acct-a', 'Mail', 'Initial')
        public = self.service.reply(self.admin, ticket.id, 'Public response', message_id='<public@example.test>')
        private = self.service.reply(self.admin, ticket.id, 'Private note', internal=True)
        transport = Transport()
        from ticker_gateway.models import SubmissionResult
        self.assertEqual(self.service.deliver_public_reply(self.admin, ticket.id, public.id,
                         'customer@example.test', 'support@example.test', transport), SubmissionResult.ACCEPTED)
        with self.assertRaises(PermissionError):
            self.service.deliver_public_reply(self.admin, ticket.id, private.id,
                         'customer@example.test', 'support@example.test', transport)
        self.assertEqual(len(transport.messages), 1)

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


if __name__ == '__main__': unittest.main()
