import os
import tempfile
import unittest
from types import SimpleNamespace

from flask import Flask
from jinja2 import ChoiceLoader, DictLoader

from ticker_gateway.ticket_routes import create_ticket_blueprint
from ticker_gateway.tickets import SQLiteTicketRepository, TicketActor, TicketService


class AllowAll:
    def authorize_ticket(self, actor, permission, owner_account_id=None): return True


class TicketCoreRouteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        repo = SQLiteTicketRepository(os.path.join(self.tmp.name, 'tickets.sqlite3'))
        repo.initialize()
        self.repo=repo
        self.service = TicketService(repo, AllowAll())
        self.identity = SimpleNamespace(subject_id='u1', account_id='acct1', role='client', authenticated=True)
        app = Flask(__name__)
        app.secret_key = 'test-secret-key-that-is-long-enough-123456'
        # Contract fixture for the Core-owned shell partial used by the plugin.
        app.jinja_loader = ChoiceLoader([DictLoader({'_nav.html': '''<nav class="dock"><a href="/dashboard/">Mission Control</a><div class="command-search">Search{% for tool in dashboard_shell_tools|default(dashboard_tools|default([])) %}<a href="{{ tool.path }}">{{ tool.name[0] }}</a>{% endfor %}</div></nav>'''}), app.jinja_loader])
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

    def test_ticket_page_uses_shell_navigation_without_exposing_admin_tools_to_clients(self):
        client_page = self.client.get('/ticker/')
        self.assertEqual(client_page.status_code, 200)
        self.assertIn(b'class="dock"', client_page.data)
        self.assertIn(b'class="command-search"', client_page.data)
        self.assertNotIn(b'Advanced email triage', client_page.data)

        self.identity = SimpleNamespace(subject_id='admin', account_id=None, role='superadmin', authenticated=True)
        admin_page = self.client.get('/ticker/')
        self.assertEqual(admin_page.status_code, 200)
        self.assertIn(b'Advanced email triage', admin_page.data)
        self.assertIn(b'Email gateway status', admin_page.data)

        class ViewOnly(AllowAll):
            def authorize_ticket(self, actor, permission, owner_account_id=None):
                return permission != 'ticker:manage'
        self.service.authorization = ViewOnly()
        restricted_admin_page = self.client.get('/ticker/')
        self.assertEqual(restricted_admin_page.status_code, 200)
        self.assertNotIn(b'Advanced email triage', restricted_admin_page.data)

    def test_superadmin_note_never_shown_to_client(self):
        ticket = self.service.create(TicketActor('u1', 'acct1'), 'acct1', 'Subject', 'Public')
        self.identity = SimpleNamespace(subject_id='admin', account_id=None, role='superadmin', authenticated=True)
        self.service.reply(TicketActor('admin', 'root', True), ticket.id, 'private note', internal=True)
        self.identity = SimpleNamespace(subject_id='u1', account_id='acct1', role='client', authenticated=True)
        response = self.client.get('/ticker/' + ticket.id)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b'private note', response.data)

    def test_superadmin_can_post_public_reply_through_authorized_route(self):
        ticket = self.service.create(TicketActor('u1', 'acct1'), 'acct1', 'Subject', 'Public')
        self.identity = SimpleNamespace(subject_id='admin', account_id=None, role='superadmin', authenticated=True)
        response = self.client.post(f'/ticker/{ticket.id}/reply', data={'body':'Public staff response'})
        self.assertEqual(response.status_code,303)
        self.identity = SimpleNamespace(subject_id='u1', account_id='acct1', role='client', authenticated=True)
        self.assertIn(b'Public staff response', self.client.get('/ticker/' + ticket.id).data)

    def test_client_cannot_use_internal_note_or_ticket_management_actions(self):
        ticket = self.service.create(TicketActor('u1', 'acct1'), 'acct1', 'Subject', 'Public')
        note = self.client.post(f'/ticker/{ticket.id}/note', data={'body':'private'})
        update = self.client.post(f'/ticker/{ticket.id}/update', data={'status':'closed','priority':'high'})
        self.assertEqual(note.status_code, 403)
        self.assertEqual(update.status_code, 403)

    def test_assignment_routes_are_admin_only_and_render_safe_assignee_label(self):
        ticket=self.service.create(TicketActor('u1','acct1'),'acct1','Assign me','Details')
        denied=self.client.post(f'/ticker/{ticket.id}/assign',data={'assignee':'forged-admin'})
        self.assertEqual(denied.status_code,403)
        self.assertIsNone(self.repo.get_ticket(ticket.id).assignee_ref)
        self.identity=SimpleNamespace(subject_id='admin',account_id=None,role='superadmin',authenticated=True)
        assigned=self.client.post(f'/ticker/{ticket.id}/assign',data={'assignee':'forged-admin'})
        self.assertEqual(assigned.status_code,303)
        page=self.client.get('/ticker/'+ticket.id)
        self.assertEqual(page.status_code,200)
        self.assertIn(b'Assignee: Me',page.data)
        self.assertNotIn(b'forged-admin',page.data)
        self.assertIn(ticket.id,[row.id for row in self.service.list(
            TicketActor('admin','',True),assignee='mine')])
        self.assertEqual(self.client.post(f'/ticker/{ticket.id}/unassign').status_code,303)
        self.assertIsNone(self.repo.get_ticket(ticket.id).assignee_ref)

    def test_superadmin_triage_and_outbox_pages_are_available_only_to_admin(self):
        raw=b'From: unknown@example.test\r\nSubject: unknown\r\n\r\nprivate'
        from ticker_gateway.models import EmailOrigin,InboundEnvelope
        from ticker_gateway.parsing import parse_email
        self.repo.place_in_triage(InboundEnvelope(EmailOrigin('INBOX','1',8),raw),parse_email(raw),'identity_unverified')
        self.assertEqual(self.client.get('/ticker/triage').status_code,403)
        self.identity=SimpleNamespace(subject_id='admin',account_id=None,role='superadmin',authenticated=True)
        triage=self.client.get('/ticker/triage')
        self.assertEqual(triage.status_code,200)
        self.assertIn(b'unknown@example.test',triage.data)
        self.assertIn(b'Internal tool for messages without a safe match',triage.data)
        self.assertIn(b'IMAP intake and automatic workers are disabled',triage.data)
        self.assertEqual(self.client.get('/ticker/outbox').status_code,200)


if __name__ == '__main__': unittest.main()
