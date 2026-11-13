import unittest
from email.message import EmailMessage

from ticker_gateway.imap_smtp import IMAPSettings, IMAPTransport, SMTPSettings, SMTPTransport
from ticker_gateway.models import OutboundMessage, SubmissionResult


class FakeIMAP:
    def __init__(self, *args, **kwargs): self.logged_out = False
    def login(self, user, password): self.credentials = (user, password)
    def select(self, mailbox, readonly=True): return 'OK', [b'2']
    def response(self, key): return 'UIDVALIDITY', [b'77']
    def uid(self, command, *args):
        if command == 'search': return 'OK', [b'1 2 3']
        if command == 'fetch': return 'OK', [(b'1 RFC822', b'From: a@example.test\r\nSubject: hello\r\n\r\nbody')]
    def logout(self): self.logged_out = True


class FakeSMTP:
    def __init__(self, *args, **kwargs): self.sent = []
    def ehlo(self): pass
    def starttls(self, **kwargs): pass
    def login(self, user, password): pass
    def send_message(self, message): self.sent.append(message); return {}
    def quit(self): pass


class TransportTests(unittest.TestCase):
    def test_imap_fetches_bounded_page_and_resets_uid_on_uidvalidity_change(self):
        transport = IMAPTransport(IMAPSettings('imap.example.test', 'u', 'synthetic'), client_factory=FakeIMAP)
        result = transport.fetch_page('INBOX', '77', 0, 2)
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0].origin.uidvalidity, '77')
        self.assertEqual(result[0].origin.uid, 1)

    def test_smtp_acceptance_and_thread_headers(self):
        made = []
        def factory(*args, **kwargs):
            client = FakeSMTP(*args, **kwargs); made.append(client); return client
        transport = SMTPTransport(SMTPSettings('smtp.example.test', 'u', 'synthetic', 'support@example.test', tls_mode='starttls'), client_factory=factory)
        message = OutboundMessage('o1', 'key', 't1', 'a1', 'superadmin', 'to@example.test', 'from@example.test',
                                  'Re: help', 'answer', '<m2@example.test>', '<m1@example.test>', ('<m0@example.test>', '<m1@example.test>'), '47FL-000001')
        result = transport.submit(message, 'attempt-1')
        self.assertEqual(result, SubmissionResult.ACCEPTED)
        submitted = made[0].sent[0]
        self.assertEqual(submitted['In-Reply-To'], '<m1@example.test>')
        self.assertIn('<m0@example.test>', submitted['References'])

    def test_invalid_tls_mode_is_rejected(self):
        with self.assertRaises(ValueError): IMAPSettings('host', 'u', 'p', tls_mode='disabled')

    def test_smtp_connection_loss_after_submission_is_uncertain(self):
        class UncertainSMTP(FakeSMTP):
            def send_message(self, message): raise OSError('synthetic disconnect')
        transport = SMTPTransport(SMTPSettings('smtp.example.test', 'u', 'synthetic', 'support@example.test'),
                                  client_factory=UncertainSMTP)
        message = OutboundMessage('o2', 'key2', 't2', 'a1', 'superadmin', 'to@example.test', 'from@example.test',
                                  'Subject', 'Body', '<m3@example.test>', None, (), '47FL-000002')
        self.assertEqual(transport.submit(message, 'attempt-2'), SubmissionResult.UNKNOWN)


if __name__ == '__main__': unittest.main()
