import os
import tempfile
import unittest
from types import SimpleNamespace

from flask import Flask

from ticker_gateway.ticket_routes import create_ticket_blueprint
from ticker_gateway.tickets import SQLiteTicketRepository, TicketActor, TicketService


class AllowAll:
    def authorize_ticket(self, actor, permission, owner_account_id=None): return True


class TicketCoreRouteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        repo = SQLiteTicketRepository(os.path.join(self.tmp.name, 'tickets.sqlite3'))
        repo.initialize()
        self.service = TicketService(repo, AllowAll())
        self.identity = SimpleNamespace(subject_id='u1', account_id='acct1', role='client', authenticated=True)
        app = Flask(__name__)
        app.secret_key = 'test-secret-key-that-is-long-enough-123456'
        class CSRF:
            def token(self): return 't' * 40
        app.extensions['47flare.csrf'] = CSRF()
        app.jinja_env.globals['core_csrf_token'] = app.extensions['47flare.csrf'].token
        app.register_blueprint(create_ticket_blueprint(self.service, lambda: self.identity))
        self.client = app.test_client()

    def tearDown(self): self.tmp.cleanup()

    def test_client_can_create_view_and_reply_with_csrf_form(self):
        response = self.client.post('/ticker/', data={'subject':'Help','body':'Need help','csrf_token':'t' * 40})
        self.assertEqual(response.status_code, 303)
        detail = self.client.get(response.headers['Location'])
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b'Need help', detail.data)
        self.assertIn(b'name="csrf_token"', detail.data)

    def test_client_cannot_view_another_account_ticket(self):
        ticket = self.service.create(TicketActor('other', 'acct2'), 'acct2', 'Private', 'Body')
        self.assertEqual(self.client.get('/ticker/' + ticket.id).status_code, 404)

    def test_superadmin_note_never_shown_to_client(self):
        ticket = self.service.create(TicketActor('u1', 'acct1'), 'acct1', 'Subject', 'Public')
        self.identity = SimpleNamespace(subject_id='admin', account_id=None, role='superadmin', authenticated=True)
        self.service.reply(TicketActor('admin', 'root', True), ticket.id, 'private note', internal=True)
        self.identity = SimpleNamespace(subject_id='u1', account_id='acct1', role='client', authenticated=True)
        response = self.client.get('/ticker/' + ticket.id)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b'private note', response.data)


if __name__ == '__main__': unittest.main()
