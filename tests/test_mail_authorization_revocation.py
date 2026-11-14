"""Revocation races for the Maily transaction journal; synthetic providers only."""
import unittest
from unittest.mock import Mock, patch

from flask import session

import test_panel as f
import clients
import email_manager
import mail_lab_engine as engine
import stalwart_write
from maily.services.mail_authorization import authorised


class MailAuthorizationRevocationTests(unittest.TestCase):
    ADDRESS = 'race@mail.example.test'
    DOMAIN = 'mail.example.test'

    def setUp(self):
        f.prepare()
        self.app_context = f.app.app_context()
        self.app_context.push()
        email_manager.initialise()
        engine.initialise()
        with clients.connect() as db:
            for table in ('lab_mail_credential_attempts', 'lab_mail_operation_audit', 'lab_mail_operations',
                          'lab_mail_limits', 'lab_mail_aliases', 'lab_mail_usage', 'email_audit',
                          'email_aliases', 'email_accounts', 'email_domains'):
                db.execute('DELETE FROM ' + table)
            db.execute('INSERT INTO assignments VALUES(?,?,?)', (self.DOMAIN, f.CA, 'local'))
            db.execute('INSERT INTO assignment_services VALUES(?,?)', (self.DOMAIN, 'email'))
            db.execute("INSERT INTO email_domains VALUES(?,?, 'active',1000,0,?)", (self.DOMAIN, f.CA, f.NOW))
            identity = db.execute("SELECT i.user_id,i.id FROM user_identities i WHERE i.subject='subject-a'").fetchone()
            self.user_id, self.identity_id = identity['user_id'], identity['id']
        f.set_client_permission(f.CA, 'email', True, True, user_id=self.user_id)
        engine.set_limits(f.CA, 1, 3, 1000)
        self.request_context = f.app.test_request_context()
        self.request_context.push()
        session.update({'user_id': self.user_id, 'identity_id': self.identity_id,
                        'client_id': f.CA, 'context_client_id': f.CA, 'access_client_id': f.CA,
                        'client_version': 1, 'csrf': 'synthetic-csrf'})
        self.provider = engine.SimulatedProvider()

    def tearDown(self):
        self.request_context.pop()
        with clients.connect() as db:
            for table in ('lab_mail_credential_attempts', 'lab_mail_operation_audit', 'lab_mail_operations',
                          'lab_mail_limits', 'lab_mail_aliases', 'lab_mail_usage'):
                db.execute('DELETE FROM ' + table)
        self.app_context.pop()

    def create(self, provider=None, key='revocation-key'):
        return engine.create_account(provider or self.provider, f.CA, self.ADDRESS,
                                     self.DOMAIN, 100, key)

    def revoke_user_grant(self):
        with clients.connect() as db:
            db.execute("UPDATE user_client_module_permissions SET can_view=0,can_manage=0 WHERE user_id=? AND client_id=? AND module='email'",
                       (self.user_id, f.CA))

    def operation(self):
        with clients.connect() as db:
            return dict(db.execute('SELECT * FROM lab_mail_operations ORDER BY created_at DESC LIMIT 1').fetchone())

    def test_individual_manage_permission_remains_valid_through_confirmation(self):
        op = self.create()
        self.assertEqual((op['state'], op['resource_state']), ('confirmed', 'confirmed'))
        with clients.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts WHERE address=?', (self.ADDRESS,)).fetchone()[0], 1)

    def test_live_account_and_service_authorization_uses_core_ports_only(self):
        class MailyCatalogueOnly:
            def __init__(self):
                self.queries = []
            def execute(self, sql, params):
                self.queries.append((sql, params))
                if 'FROM email_domains' not in sql:
                    raise AssertionError('Maily queried a Core-owned table')
                class Row:
                    def fetchone(self):
                        return {'domain': params[0]}
                return Row()

        catalogue = MailyCatalogueOnly()
        self.assertTrue(authorised(catalogue, f.CA, self.DOMAIN))
        self.assertEqual(len(catalogue.queries), 1)

    def test_core_email_assignment_is_authoritative_when_local_owner_cache_is_empty(self):
        with clients.connect() as db:
            db.execute('UPDATE email_domains SET client_id=NULL WHERE domain=?',(self.DOMAIN,))
        op=self.create(key='core-assignment-source')
        self.assertEqual((op['state'],op['resource_state']),('confirmed','confirmed'))
        with clients.connect() as db:
            account=db.execute('SELECT client_id FROM email_accounts WHERE address=?',(self.ADDRESS,)).fetchone()
            self.assertEqual(account['client_id'],f.CA)

    def test_individual_permission_revoked_before_write_is_denied_without_journal_or_provider_call(self):
        self.revoke_user_grant()
        with self.assertRaisesRegex(engine.LabError, 'forbidden'):
            self.create()
        self.assertNotIn(self.ADDRESS, self.provider.accounts)
        with clients.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM lab_mail_operations').fetchone()[0], 0)

    def test_missing_or_divergent_live_actor_context_fails_closed(self):
        with f.app.test_request_context():
            with clients.connect() as db:
                self.assertFalse(engine.authorised(db, f.CA, self.DOMAIN))
        with f.mail_client_request(f.CB):
            with self.assertRaisesRegex(engine.LabError, 'forbidden'):
                self.create(key='wrong-owner')
        self.assertEqual(self.provider.accounts, {})

    def test_individual_permission_revoked_during_provider_call_keeps_remote_evidence_unassociated(self):
        provider = self.provider
        original = provider.create
        calls = []

        def accept_then_revoke(address, quota):
            calls.append((address, quota))
            original(address, quota)
            self.revoke_user_grant()

        provider.create = accept_then_revoke
        op = self.create(provider)
        self.assertEqual((op['state'], op['resource_state']), ('uncertain', 'confirmed'))
        with clients.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts WHERE address=?', (self.ADDRESS,)).fetchone()[0], 0)
            events = {r['state'] for r in db.execute('SELECT state FROM lab_mail_operation_audit WHERE operation_id=?', (op['id'],))}
        self.assertIn('remote_resource_confirmed_authorization_revoked', events)
        with self.assertRaisesRegex(engine.LabError, 'forbidden'):
            self.create(provider)
        self.assertEqual(len(calls), 1)
        self.assertEqual(engine.reconcile(provider, op['id'])['state'], 'uncertain')
        with clients.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM email_audit WHERE action='mailbox_remote_confirmed_unassociated' AND resource=?", (self.ADDRESS,)).fetchone()[0], 1)

    def test_revoked_delegation_during_provider_call_keeps_operation_uncertain(self):
        f.set_client_permission(f.CB, 'email', True, True)
        with clients.connect() as db:
            delegate = db.execute("SELECT i.user_id,i.id FROM user_identities i WHERE i.subject='subject-b'").fetchone()
            db.execute("INSERT INTO client_delegations(owner_client_id,delegate_client_id,module,can_view,can_manage,granted_at,granted_by,updated_at,updated_by) VALUES(?,?, 'email',1,1,?,'fixture',?,'fixture')",
                       (f.CA, f.CB, f.NOW, f.NOW))
        session.update({'user_id': delegate['user_id'], 'identity_id': delegate['id'],
                        'client_id': f.CA, 'context_client_id': f.CA, 'access_client_id': f.CB,
                        'client_version': 1})
        original = self.provider.create

        def accept_then_revoke(address, quota):
            original(address, quota)
            with clients.connect() as db:
                db.execute("UPDATE client_delegations SET can_manage=0 WHERE owner_client_id=? AND delegate_client_id=? AND module='email'", (f.CA, f.CB))

        self.provider.create = accept_then_revoke
        op = self.create()
        self.assertEqual((op['state'], op['resource_state']), ('uncertain', 'confirmed'))
        with clients.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts WHERE address=?', (self.ADDRESS,)).fetchone()[0], 0)

    def test_membership_revocation_during_provider_call_blocks_local_confirmation(self):
        original = self.provider.create

        def accept_then_remove_membership(address, quota):
            original(address, quota)
            with clients.connect() as db:
                db.execute('UPDATE user_client_memberships SET active=0 WHERE user_id=? AND client_id=?', (self.user_id, f.CA))

        self.provider.create = accept_then_remove_membership
        op = self.create()
        self.assertEqual((op['state'], op['resource_state']), ('uncertain', 'confirmed'))

    def test_session_version_revocation_during_provider_call_blocks_confirmation(self):
        original = self.provider.create

        def accept_then_revoke_session(address, quota):
            original(address, quota)
            with clients.connect() as db:
                db.execute('UPDATE clients SET session_version=session_version+1 WHERE id=?', (f.CA,))

        self.provider.create = accept_then_revoke_session
        op = self.create()
        self.assertEqual((op['state'], op['resource_state']), ('uncertain', 'confirmed'))

    def test_domain_ownership_change_during_provider_call_preserves_remote_result_only(self):
        original = self.provider.create

        def accept_then_transfer(address, quota):
            original(address, quota)
            with clients.connect() as db:
                db.execute('UPDATE assignments SET client_id=? WHERE domain=?', (f.CB, self.DOMAIN))

        self.provider.create = accept_then_transfer
        op = self.create()
        self.assertEqual((op['state'], op['resource_state']), ('uncertain', 'confirmed'))
        with clients.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts WHERE address=?', (self.ADDRESS,)).fetchone()[0], 0)

    def test_service_revocation_during_provider_call_preserves_remote_result(self):
        original = self.provider.create

        def accept_then_remove_service(address, quota):
            original(address, quota)
            with clients.connect() as db:
                db.execute("DELETE FROM assignment_services WHERE domain=? AND service='email'", (self.DOMAIN,))

        self.provider.create = accept_then_remove_service
        op = self.create()
        self.assertEqual((op['state'], op['resource_state']), ('uncertain', 'confirmed'))

    def test_lost_external_result_is_uncertain_and_idempotent_retry_does_not_repeat_write(self):
        provider = engine.SimulatedProvider()
        calls = []
        def timeout_before_write(address, quota):
            calls.append((address, quota))
            raise TimeoutError()
        provider.create = timeout_before_write
        first = self.create(provider, 'same-key')
        second = self.create(provider, 'same-key')
        self.assertEqual((first['state'], second['state'], len(calls)), ('uncertain', 'uncertain', 1))
        self.assertEqual(engine.quota_summary(f.CA)['reserved'], 100)

    def test_reconciliation_read_failure_keeps_uncertain_state_and_reservation(self):
        provider = engine.SimulatedProvider()
        calls = []
        def accept_then_timeout(address, quota):
            calls.append((address, quota))
            provider.accounts[address] = quota
            raise TimeoutError()
        provider.create = accept_then_timeout
        provider.read = lambda address: (_ for _ in ()).throw(OSError('synthetic read failure'))
        op = self.create(provider)
        self.assertEqual(op['state'], 'uncertain')
        self.assertEqual(engine.quota_summary(f.CA)['reserved'], 100)
        self.assertEqual(self.create(provider)['id'], op['id'])
        self.assertEqual(len(calls), 1)

    def test_http_403_and_journal_explain_confirmed_remote_effect_after_permission_revocation(self):
        adapter = stalwart_write.StalwartWriteAdapter(session=Mock())
        adapter.create_individual = Mock(side_effect=self._accept_then_revoke)
        adapter.read_individual_identity = Mock(return_value={
            'id': 'acct-opaque-revoked', 'type': 'individual', 'emails': [self.ADDRESS], 'name': self.ADDRESS, 'quota': 100}
        )
        adapter.verify_mail_auth = Mock(return_value={'imap': 'verified', 'smtp': 'verified'})
        f.app.config['STALWART_WRITE_ADAPTER'] = adapter
        client = f.session_client(f.CA, 'subject-a')
        with patch.object(stalwart_write, 'OPERATIONAL_WRITES_ENABLED', True), \
             patch.object(stalwart_write, 'JMAP_WRITE_ENABLED', True):
            response = client.post('/dashboard/client/email/' + self.DOMAIN + '/accounts', headers=f.H,
                data={'csrf': 'client-csrf', 'address': self.ADDRESS, 'quota_bytes': '100',
                      'idempotency_key': 'a' * 32, 'password': 'synthetic-temporary-password',
                      'password_confirmation': 'synthetic-temporary-password'})
        # Core's after-request permission revalidation returns 403. The journal
        # must therefore preserve the independently verified remote outcome
        # and its unassociated/uncertain status rather than claiming success.
        self.assertEqual(response.status_code, 403)
        with clients.connect() as db:
            op=dict(db.execute('SELECT * FROM maily_remote_account_creates ORDER BY created_at DESC LIMIT 1').fetchone())
        self.assertEqual((op['state'], op['remote_id']), ('uncertain', 'acct-opaque-revoked'))
        adapter.create_individual.assert_called_once()
        adapter.verify_mail_auth.assert_not_called()
        with clients.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM email_accounts WHERE address=?', (self.ADDRESS,)).fetchone()[0], 0)
            audit = db.execute("SELECT action,detail FROM email_audit WHERE resource=? ORDER BY id DESC LIMIT 1", (self.ADDRESS,)).fetchone()
            self.assertEqual(audit['action'], 'mailbox_remote_confirmed_unassociated')
            self.assertIn('authorization_revoked=true', audit['detail'])

    def _accept_then_revoke(self, *args, **kwargs):
        self.revoke_user_grant()
        return {'id': 'acct-opaque-revoked', 'state': 'confirmed'}


if __name__ == '__main__':
    unittest.main(verbosity=2)
