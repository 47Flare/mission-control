from __future__ import annotations

import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from flask import Flask, session

from core.local_auth import LocalAuthStore
from core.standalone import create_standalone_app, initialize_standalone_instance
from core.standalone_google import _clear_pending_google_authorizations, _load_google_bootstrap


class StandaloneGoogleConfigurationTests(unittest.TestCase):
    def test_google_bootstrap_callback_and_subsequent_login(self):
        from core.oauth import VerifiedOAuthIdentity
        from urllib.parse import urlencode
        with tempfile.TemporaryDirectory(prefix='atlas-google-admin-') as temp:
            root = Path(temp) / 'instance'
            initialize_standalone_instance(root)
            admin = LocalAuthStore(root / 'standalone.sqlite3').bootstrap_admin('owner@example.test', 'Synthetic-Google-Passphrase-2031!')
            (root / 'google-oauth.json').write_text(json.dumps({'client_id':'synthetic-client-id.apps.googleusercontent.com','client_secret':'Synthetic-OAuth-Client-Secret-Not-Real-2031!','redirect_uri':'https://mc.47flare.com/auth/google/callback'}), encoding='utf-8')
            config = root / 'google-bootstrap.json'
            config.write_text(json.dumps({'admin_user_id':admin,'google_subject':'subject-approved'}), encoding='utf-8')
            config.chmod(0o600)
            app = create_standalone_app(root)
            client = app.test_client()
            flow = app.extensions['47flare.identity.google_oidc']
            verified = VerifiedOAuthIdentity('https://accounts.google.com', 'subject-approved', 'n'*43, True, ('synthetic-client-id.apps.googleusercontent.com',), 'owner@example.test')
            with patch.object(flow, 'verify_callback', return_value=verified):
                first = client.get('/auth/google/callback?' + urlencode({'state':'s'*43,'code':'synthetic'}))
                self.assertEqual(first.status_code, 303)
                with client.session_transaction() as sess:
                    self.assertEqual(sess['standalone_admin_id'], admin)
                    sess.clear()
                second = client.get('/auth/google/callback?' + urlencode({'state':'t'*43,'code':'synthetic'}))
                self.assertEqual(second.status_code, 303)
                with client.session_transaction() as sess:
                    self.assertEqual(sess['standalone_admin_id'], admin)

    def test_bootstrap_config_is_explicit_and_rejects_invalid_subject(self):
        with tempfile.TemporaryDirectory(prefix='atlas-google-bootstrap-') as temp:
            root = Path(temp)
            self.assertIsNone(_load_google_bootstrap(root))
            path = root / 'google-bootstrap.json'
            path.write_text(json.dumps({'admin_user_id':'admin-1','google_subject':'subject-1'}), encoding='utf-8')
            path.chmod(0o600)
            self.assertEqual(_load_google_bootstrap(root)['admin_user_id'], 'admin-1')
            path.write_text(json.dumps({'admin_user_id':'admin-1','google_subject':'é'}), encoding='utf-8')
            with self.assertRaisesRegex(RuntimeError, 'google_bootstrap_configuration_invalid'):
                _load_google_bootstrap(root)

    def test_google_invite_http_requires_csrf_and_binds_state_to_invite(self):
        from core.administration import AdministrationStore
        from core.oauth import VerifiedOAuthIdentity
        from urllib.parse import urlencode
        with tempfile.TemporaryDirectory(prefix='atlas-google-invite-') as temp:
            root = Path(temp) / 'instance'
            initialize_standalone_instance(root)
            LocalAuthStore(root / 'standalone.sqlite3').bootstrap_admin('owner@example.test', 'Synthetic-Google-Passphrase-2031!')
            (root / 'google-oauth.json').write_text(json.dumps({'client_id':'synthetic-client-id.apps.googleusercontent.com','client_secret':'Synthetic-OAuth-Client-Secret-Not-Real-2031!','redirect_uri':'https://mc.47flare.com/auth/google/callback'}), encoding='utf-8')
            app = create_standalone_app(root)
            store = AdministrationStore(root / 'standalone.sqlite3')
            account = store.mutate('test-admin', 'account_create', {'name':'Synthetic'})
            user = store.mutate('test-admin', 'user_create', {'display_name':'Synthetic','email':'client@example.test'})
            store.mutate('test-admin', 'membership_add', {'user_id':user,'account_id':account,'role':'member'})
            token = store.issue_activation(user, 'test-admin')
            client = app.test_client()
            self.assertEqual(client.post('/dashboard/activate/google', data={'token':token}).status_code, 400)
            page = client.get('/dashboard/activate')
            self.assertEqual(page.status_code, 200)
            with client.session_transaction() as sess:
                csrf = sess['_core_csrf_token']
            flow = app.extensions['47flare.identity.google_oidc']
            state = 's' * 43
            identity = VerifiedOAuthIdentity('https://accounts.google.com', 'synthetic-subject', 'n' * 43, True, ('synthetic-client-id.apps.googleusercontent.com',), 'client@example.test')
            with patch.object(flow, 'start', return_value='https://accounts.google.com/auth?' + urlencode({'state':state})), patch.object(flow, 'verify_callback', return_value=identity):
                start = client.post('/dashboard/activate/google', data={'csrf':csrf,'token':token})
                self.assertEqual(start.status_code, 302)
                response = client.get('/auth/google/callback?' + urlencode({'state':state,'code':'synthetic'}))
                self.assertEqual(response.status_code, 303)
            self.assertEqual(store.resolve_google_subject('synthetic-subject')['user_id'], user)
            self.assertEqual(client.get('/dashboard/client/').status_code, 200)

    def test_new_google_flow_clears_stale_authlib_transactions(self):
        app = Flask("standalone-google-state-cleanup")
        app.secret_key = "synthetic-test-key-only"
        with app.test_request_context("/"):
            session["_state_core_google_old-state"] = {"data": {}, "exp": 9999999999}
            session["unrelated_session_value"] = "preserved"
            _clear_pending_google_authorizations()
            self.assertNotIn("_state_core_google_old-state", session)
            self.assertEqual(session["unrelated_session_value"], "preserved")

    def test_private_google_config_enables_oidc_routes_but_not_email_autolinking(self):
        with tempfile.TemporaryDirectory(prefix="atlas-google-") as temp:
            root = Path(temp) / "instance"
            initialize_standalone_instance(root)
            auth = LocalAuthStore(root / "standalone.sqlite3")
            admin_id = auth.bootstrap_admin("owner@example.test", "Synthetic-Google-Passphrase-2031!")
            config = {
                "client_id": "synthetic-client-id.apps.googleusercontent.com",
                "client_secret": "Synthetic-OAuth-Client-Secret-Not-Real-2031!",
                "redirect_uri": "https://mc.47flare.com/auth/google/callback",
            }
            (root / "google-oauth.json").write_text(json.dumps(config), encoding="utf-8")
            app = create_standalone_app(root)
            self.assertTrue(app.extensions["47flare.google_oidc.enabled"])
            paths = {rule.rule for rule in app.url_map.iter_rules()}
            self.assertIn("/dashboard/login/google", paths)
            self.assertIn("/dashboard/client/login/google", paths)
            self.assertIn("/dashboard/account/google/link", paths)
            self.assertIn("/auth/google/callback", paths)
            with app.test_request_context("/"):
                self.assertIsNone(app.extensions["47flare.plugin_manager"].services.identity.current_identity())
            store = app.extensions["47flare.client_access"].store
            self.assertIsNone(store.resolve_google_subject("synthetic-unlinked-google-sub"))
            page = app.test_client().get("/dashboard/login")
            self.assertEqual(page.status_code, 200)
            self.assertIn(b"/dashboard/login/google", page.data)
            self.assertNotIn(b"name=\"login_as\"", page.data)
            self.assertNotIn(b"?as=", page.data)
            self.assertNotIn(admin_id.encode(), page.data)
            legacy = app.test_client().get("/dashboard/client/login/google")
            self.assertEqual(legacy.status_code, 303)
            self.assertEqual(legacy.headers["Location"], "/dashboard/login/google")

    def test_google_callback_invalid_state_logs_only_session_presence_flags(self):
        with tempfile.TemporaryDirectory(prefix="atlas-google-state-diag-") as temp:
            root = Path(temp) / "instance"
            initialize_standalone_instance(root)
            auth = LocalAuthStore(root / "standalone.sqlite3")
            admin_id = auth.bootstrap_admin(
                "owner@example.test", "Synthetic-Google-Passphrase-2031!")
            config = {
                "client_id": "synthetic-client-id.apps.googleusercontent.com",
                "client_secret": "Synthetic-OAuth-Client-Secret-Not-Real-2031!",
                "redirect_uri": "https://mc.47flare.com/auth/google/callback",
            }
            (root / "google-oauth.json").write_text(json.dumps(config), encoding="utf-8")
            app = create_standalone_app(root)
            client = app.test_client()
            with client.session_transaction() as browser_session:
                browser_session["standalone_admin_id"] = admin_id
                browser_session["standalone_session_version"] = 1
                browser_session["standalone_google_link_user_id"] = admin_id
                browser_session["standalone_google_link_role"] = "superadmin"

            with self.assertLogs(app.logger, level="WARNING") as captured:
                response = client.get(
                    "/auth/google/callback?state=" + "s" * 40 + "&code=synthetic-code")

            self.assertEqual(response.status_code, 403)
            self.assertIn("state_failure=session_binding_missing", captured.output[0])
            self.assertIn("session_cookie_present=True", captured.output[0])
            self.assertIn("admin_session_present=True", captured.output[0])
            self.assertIn("link_context_present=True", captured.output[0])
            self.assertIn("session_binding_present=False", captured.output[0])
            self.assertIn("legacy_binding_count=0", captured.output[0])
            self.assertNotIn(admin_id, captured.output[0])
            self.assertNotIn("synthetic-code", captured.output[0])


if __name__ == "__main__":
    unittest.main()
