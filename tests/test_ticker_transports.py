import unittest
from types import SimpleNamespace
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
        self.assertNotIn('synthetic-secret',repr(IMAPSettings('host','u','synthetic-secret')))

    def test_smtp_connection_loss_after_submission_is_uncertain(self):
        class UncertainSMTP(FakeSMTP):
            def send_message(self, message): raise OSError('synthetic disconnect')
        transport = SMTPTransport(SMTPSettings('smtp.example.test', 'u', 'synthetic', 'support@example.test'),
                                  client_factory=UncertainSMTP)
        message = OutboundMessage('o2', 'key2', 't2', 'a1', 'superadmin', 'to@example.test', 'from@example.test',
                                  'Subject', 'Body', '<m3@example.test>', None, (), '47FL-000002')
        self.assertEqual(transport.submit(message, 'attempt-2'), SubmissionResult.UNKNOWN)

    def test_imap_poll_stops_at_transient_failure_and_resumes_same_uid(self):
        envelope=SimpleNamespace(origin=SimpleNamespace(mailbox='INBOX',uidvalidity='88',uid=7,source_key='source-7'),
            raw=b'From: client@example.test\r\nSubject: Resume\r\nMessage-ID: <resume@example.test>\r\n\r\nBody')
        class Repository:
            def __init__(self): self.saved=('87',99); self.advances=[]
            def cursor(self,mailbox): return self.saved
            def advance_cursor(self,mailbox,validity,uid): self.saved=(validity,uid); self.advances.append((validity,uid))
            def place_in_triage(self,*args): self.advances.append(('triage',))
        class TicketService:
            def __init__(self): self.fail=True; self.calls=0
            def inbound(self,*args):
                self.calls+=1
                if self.fail: raise OSError('temporary storage outage')
                return {'status':'associated'}
            def inbound_unverified(self,*args): return None
        class PageTransport(IMAPTransport):
            def __init__(self): self.settings=SimpleNamespace(mailbox='INBOX')
            def fetch_page_with_cursor(self,*args): return '88',(envelope,)
        repo=Repository(); service=TicketService(); transport=PageTransport()
        identity=SimpleNamespace(user_id='u',account_id='a')
        transport.poll_once(repo,service,lambda *_:identity)
        self.assertEqual(repo.saved,('88',0))
        self.assertEqual(service.calls,1)
        service.fail=False
        outcomes=transport.poll_once(repo,service,lambda *_:identity)
        self.assertEqual(outcomes[0]['status'],'associated')
        self.assertEqual(repo.saved,('88',7))

    def test_malformed_and_auto_reply_messages_are_safe_to_triage(self):
        from ticker_gateway.parsing import parse_email,MalformedEmail
        raw=b'From: daemon@example.test\r\nSubject: Automatic reply: ticket\r\nAuto-Submitted: auto-replied\r\n\r\nLoop'
        self.assertTrue(parse_email(raw).auto_submitted)
        with self.assertRaises(MalformedEmail): parse_email(b'not an email')


if __name__ == '__main__': unittest.main()
