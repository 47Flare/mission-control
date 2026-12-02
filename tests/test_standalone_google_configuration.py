from __future__ import annotations

import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from flask import Flask, session

from core.local_auth import LocalAuthStore
from core.standalone import create_standalone_app, initialize_standalone_instance
from core.standalone_google import _clear_pending_google_authorizations


class StandaloneGoogleConfigurationTests(unittest.TestCase):
    def test_google_login_start_logs_only_sanitized_provider_diagnostics(self):
        import requests
        import secrets

        with tempfile.TemporaryDirectory(prefix="atlas-google-start-diagnostic-") as temp:
            root = Path(temp) / "instance"
            initialize_standalone_instance(root)
            LocalAuthStore(root / "standalone.sqlite3").bootstrap_admin(
                "owner@example.test", secrets.token_urlsafe(24))
            (root / "google-oauth.json").write_text(json.dumps({
                "client_id": "synthetic-client-id.apps.googleusercontent.com",
                "client_secret": secrets.token_urlsafe(32),
                "redirect_uri": "https://mc.47flare.com/auth/google/callback",
            }), encoding="utf-8")
            app = create_standalone_app(root)
            observed = []

            def timeout_request(_session, method, _url, *args, **kwargs):
                observed.append((method, kwargs.get("timeout")))
                raise requests.Timeout("synthetic upstream timeout")

            with patch("requests.sessions.Session.request", autospec=True,
                       side_effect=timeout_request), \
                    self.assertLogs(app.logger, level="WARNING") as captured:
                response = app.test_client().get("/dashboard/login/google")

            self.assertEqual(response.status_code, 503)
            self.assertTrue(any("Google login start failed (provider_error; "
                                "provider_type=Timeout; provider_code=unspecified)" in line
                                for line in captured.output))
            self.assertNotIn("synthetic upstream timeout", "\n".join(captured.output))
            self.assertNotIn(b"synthetic upstream timeout", response.data)
            self.assertEqual(len(observed), 1)

    def _google_test_app(self, temp):
        root = Path(temp) / "instance"
        initialize_standalone_instance(root)
        LocalAuthStore(root / "standalone.sqlite3").bootstrap_admin(
            "owner@example.test", "Synthetic-Google-Passphrase-2031!")
        (root / "google-oauth.json").write_text(json.dumps({
            "client_id": "synthetic-client-id.apps.googleusercontent.com",
            "client_secret": "Synthetic-OAuth-Client-Secret-Not-Real-2031!",
            "redirect_uri": "https://mc.47flare.com/auth/google/callback",
        }), encoding="utf-8")
        return create_standalone_app(root)

    def test_google_discovery_timeout_returns_controlled_error_instead_of_worker_hang(self):
        import requests

        with tempfile.TemporaryDirectory(prefix="atlas-google-timeout-") as temp:
            app = self._google_test_app(temp)
            client = app.test_client()
            observed = []
            with client.session_transaction() as browser_session:
                browser_session["standalone_admin_id"] = "synthetic-existing-admin"
                browser_session["standalone_session_version"] = 1
                browser_session["csrf"] = "synthetic-csrf-value"
                browser_session["dashboard_preference"] = "dark"

            def timeout_request(_session, method, url, *args, **kwargs):
                # Do not retain or print the URL. The test only checks that
                # the real Authlib session supplies a finite network timeout.
                observed.append((method, kwargs.get("timeout")))
                raise requests.Timeout("synthetic upstream timeout")

            with patch("requests.sessions.Session.request", autospec=True,
                       side_effect=timeout_request):
                response = client.get("/dashboard/login/google")

            self.assertEqual(response.status_code, 503)
            self.assertEqual(observed, [("GET", (0.5, 4.0))])
            self.assertNotIn(b"synthetic upstream timeout", response.data)
            self.assertNotIn(b"client_secret", response.data)
            with client.session_transaction() as browser_session:
                self.assertEqual(browser_session["standalone_admin_id"],
                                 "synthetic-existing-admin")
                self.assertEqual(browser_session["standalone_session_version"], 1)
                self.assertEqual(browser_session["csrf"], "synthetic-csrf-value")
                self.assertEqual(browser_session["dashboard_preference"], "dark")
                self.assertFalse(any(key.startswith("_state_core_google_")
                                     for key in browser_session))

    def test_google_login_uses_bounded_real_authlib_discovery_and_builds_redirect(self):
        import requests
        from urllib.parse import parse_qs, urlsplit

        with tempfile.TemporaryDirectory(prefix="atlas-google-discovery-") as temp:
            app = self._google_test_app(temp)
            client = app.test_client()
            observed = []

            def discovery_response(_session, method, url, *args, **kwargs):
                observed.append((method, kwargs.get("timeout")))
                response = requests.Response()
                response.status_code = 200
                response.url = "https://accounts.google.com/.well-known/openid-configuration"
                response._content = json.dumps({
                    "issuer": "https://accounts.google.com",
                    "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
                    "token_endpoint": "https://oauth2.googleapis.com/token",
                    "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
                    "response_types_supported": ["code"],
                    "subject_types_supported": ["public"],
                    "id_token_signing_alg_values_supported": ["RS256"],
                    "token_endpoint_auth_methods_supported": ["client_secret_post"],
                }).encode("utf-8")
                response.encoding = "utf-8"
                return response

            with patch("requests.sessions.Session.request", autospec=True,
                       side_effect=discovery_response):
                response = client.get("/dashboard/login/google")

            self.assertEqual(response.status_code, 302)
            self.assertEqual(observed, [("GET", (0.5, 4.0))])
            destination = urlsplit(response.headers["Location"])
            self.assertEqual(destination.scheme, "https")
            self.assertEqual(destination.hostname, "accounts.google.com")
            parameters = parse_qs(destination.query)
            self.assertEqual(len(parameters.get("state", [])), 1)
            self.assertEqual(len(parameters.get("nonce", [])), 1)
            self.assertEqual(parameters.get("client_id"),
                             ["synthetic-client-id.apps.googleusercontent.com"])

    def test_google_callback_bounds_token_and_jwks_requests_and_fails_closed(self):
        import requests
        from urllib.parse import parse_qs, urlsplit

        with tempfile.TemporaryDirectory(prefix="atlas-google-jwks-timeout-") as temp:
            app = self._google_test_app(temp)
            client = app.test_client()
            flow = app.extensions["47flare.identity.google_oidc"]
            remote = flow.provider._remote
            remote.server_metadata.update({
                "_loaded_at": 1,
                "issuer": "https://accounts.google.com",
                "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
                "token_endpoint": "https://oauth2.googleapis.com/token",
                "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
                "id_token_signing_alg_values_supported": ["RS256"],
            })
            start = client.get("/dashboard/login/google")
            self.assertEqual(start.status_code, 302)
            state = parse_qs(urlsplit(start.headers["Location"]).query)["state"][0]
            observed = []

            def token_then_jwks_timeout(_session, method, url, *args, **kwargs):
                del url  # The test never stores or prints an OAuth endpoint or value.
                observed.append((method, kwargs.get("timeout")))
                if method == "POST":
                    response = requests.Response()
                    response.status_code = 200
                    response.headers["Content-Type"] = "application/json"
                    response.url = "https://oauth2.googleapis.com/token"
                    response._content = json.dumps({
                        "access_token": "synthetic-access-token",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "id_token": "synthetic.header.payload",
                    }).encode("utf-8")
                    response.encoding = "utf-8"
                    return response
                raise requests.Timeout("synthetic JWKS timeout")

            with patch("requests.sessions.Session.request", autospec=True,
                       side_effect=token_then_jwks_timeout):
                callback = client.get("/auth/google/callback", query_string={
                    "state": state, "code": "synthetic-authorization-code"})

            self.assertEqual(callback.status_code, 503)
            self.assertEqual(observed, [
                ("POST", (0.5, 4.0)), ("GET", (0.5, 4.0)),
            ])
            self.assertNotIn(b"synthetic-access-token", callback.data)
            self.assertNotIn(b"synthetic-authorization-code", callback.data)

    def test_google_failure_account_selection_and_superadmin_retry_do_not_mix_sessions(self):
        from core.oauth import OAuthFlowError, VerifiedOAuthIdentity
        from urllib.parse import urlencode

        with tempfile.TemporaryDirectory(prefix="atlas-google-session-recovery-") as temp:
            app = self._google_test_app(temp)
            browser = app.test_client()
            store = app.extensions["47flare.administration.store"]
            admin_id = app.extensions["47flare.local_auth_store"].authenticate(
                "owner@example.test", "Synthetic-Google-Passphrase-2031!",
                "127.0.0.1").subject_id
            account_a = store.mutate("owner@example.test", "account_create", {
                "name": "Synthetic Recovery A"})
            account_b = store.mutate("owner@example.test", "account_create", {
                "name": "Synthetic Recovery B"})
            user_id = store.mutate("owner@example.test", "user_create", {
                "display_name": "Synthetic Recovery Client",
                "email": "recovery-client@example.test"})
            for account_id in (account_a, account_b):
                store.mutate("owner@example.test", "membership_add", {
                    "user_id": user_id, "account_id": account_id, "role": "manager"})
            activation = store.issue_activation(user_id, "owner@example.test")
            self.assertTrue(store.activate_client(
                activation, "Synthetic-Recovery-Passphrase-2031!"))

            flow = app.extensions["47flare.identity.google_oidc"]
            client_identity = VerifiedOAuthIdentity(
                "https://accounts.google.com", "synthetic-recovery-client-subject",
                "c" * 43, True, ("synthetic-client-id.apps.googleusercontent.com",),
                "recovery-client@example.test")
            with patch.object(flow, "verify_callback", return_value=client_identity):
                first_login = browser.get("/auth/google/callback?" + urlencode({
                    "state": "s" * 43, "code": "synthetic-client-code"}))
            self.assertEqual(first_login.status_code, 303)
            self.assertEqual(first_login.headers["Location"], "/dashboard/select-account")
            dashboard_without_context = browser.get("/dashboard/")
            self.assertEqual(dashboard_without_context.status_code, 303)
            self.assertEqual(dashboard_without_context.headers["Location"],
                             "/dashboard/select-account")

            chooser = browser.get("/dashboard/select-account")
            self.assertEqual(chooser.status_code, 200)
            self.assertEqual(store.client_identity_label(user_id),
                             "recovery-client@example.test")
            with browser.session_transaction() as browser_session:
                csrf = browser_session["csrf"]
            selected = browser.post("/dashboard/select-account", data={
                "csrf": csrf, "context_client_id": account_a,
                "access_client_id": account_a})
            self.assertEqual(selected.status_code, 303)
            with browser.session_transaction() as browser_session:
                self.assertEqual(browser_session["standalone_client_id"], user_id)
                self.assertEqual(browser_session["standalone_client_account_id"], account_a)

            # A stale/back-button callback is rejected, but it cannot change
            # the signed-in identity or selected account. The login entry
            # keeps the identity explicit and exposes the account chooser.
            with patch.object(flow, "verify_callback", side_effect=OAuthFlowError(
                    "invalid_state", diagnostic_reason="session_binding_missing")):
                failed_callback = browser.get("/auth/google/callback?" + urlencode({
                    "state": "x" * 43, "code": "synthetic-stale-code"}))
            self.assertEqual(failed_callback.status_code, 403)
            login_again = browser.get("/dashboard/login")
            self.assertEqual(login_again.status_code, 303)
            self.assertEqual(login_again.headers["Location"], "/dashboard/select-account")
            with browser.session_transaction() as browser_session:
                self.assertEqual(browser_session["standalone_client_id"], user_id)
                self.assertEqual(browser_session["standalone_client_account_id"], account_a)
            self.assertEqual(browser.get("/dashboard/").status_code, 200)
            self.assertEqual(browser.get("/dashboard/select-account").status_code, 200)

            # The signed-in identity remains explicit until a CSRF-protected
            # logout. Only then can the browser start a different identity.
            with browser.session_transaction() as browser_session:
                csrf = browser_session["csrf"]
            logout_client = browser.post("/dashboard/logout", data={"csrf": csrf})
            self.assertEqual(logout_client.status_code, 303)
            self.assertEqual(browser.get("/dashboard/login").status_code, 200)
            self.assertIn(browser.get("/dashboard/").status_code, {302, 303})

            store.set_superadmin_email(admin_id, "owner@example.test",
                                       expected_login="owner@example.test")
            admin_identity = VerifiedOAuthIdentity(
                "https://accounts.google.com", "synthetic-recovery-admin-subject",
                "a" * 43, True, ("synthetic-client-id.apps.googleusercontent.com",),
                "owner@example.test")
            with patch.object(flow, "verify_callback", return_value=admin_identity):
                retry = browser.get("/auth/google/callback?" + urlencode({
                    "state": "r" * 43, "code": "synthetic-admin-code"}))
            self.assertEqual(retry.status_code, 303)
            self.assertEqual(retry.headers["Location"], "/dashboard/")
            with browser.session_transaction() as browser_session:
                self.assertEqual(browser_session["standalone_admin_id"], admin_id)
                self.assertNotIn("standalone_client_id", browser_session)
                self.assertNotIn("standalone_client_account_id", browser_session)
            self.assertEqual(browser.get("/dashboard/").status_code, 200)

            with browser.session_transaction() as browser_session:
                csrf = browser_session["csrf"]
            logout = browser.post("/dashboard/logout", data={"csrf": csrf})
            self.assertEqual(logout.status_code, 303)
            self.assertIn(browser.get("/dashboard/").status_code, {302, 303})
            self.assertEqual(browser.get("/dashboard/login").status_code, 200)

    def test_login_experience_keeps_core_auth_contract_and_registers_recovery_api(self):
        with tempfile.TemporaryDirectory(prefix="atlas-login-ui-") as temp:
            root = Path(temp) / "instance"
            initialize_standalone_instance(root)
            LocalAuthStore(root / "standalone.sqlite3").bootstrap_admin(
                "owner@example.test", "Synthetic-Login-Passphrase-2031!")
            (root / "google-oauth.json").write_text(json.dumps({
                "client_id": "synthetic-client-id.apps.googleusercontent.com",
                "client_secret": "Synthetic-OAuth-Client-Secret-Not-Real-2031!",
                "redirect_uri": "https://mc.47flare.com/auth/google/callback",
            }), encoding="utf-8")
            app = create_standalone_app(root)
            page = app.test_client().get("/dashboard/login")
            self.assertEqual(page.status_code, 200)
            self.assertIn(b"47Flare Mission Control", page.data)
            self.assertIn(b'action="/dashboard/login"', page.data)
            self.assertIn(b'name="csrf_token"', page.data)
            self.assertIn(b'autocomplete="username"', page.data)
            self.assertIn(b'autocomplete="current-password"', page.data)
            self.assertIn(b'href="/dashboard/login/google"', page.data)
            self.assertIn("Continuar com Google".encode(), page.data)
            self.assertIn(b"google-g.png", page.data)
            self.assertIn(b".auth-shell", page.data)
            self.assertIn("Esqueceste-te da password?".encode(), page.data)
            self.assertIn(b'href="/dashboard/forgot-password"', page.data)
            self.assertNotIn(b"/auth/login.php", page.data)
            self.assertNotIn(b"/dashboard/\"", page.data)
            rules = {rule.rule for rule in app.url_map.iter_rules()}
            self.assertIn("/auth/password-reset/csrf", rules)
            self.assertIn("/auth/password-recovery", rules)
            self.assertIn("/auth/password-reset", rules)
            for asset in ("standalone-login.js", "google-g.png"):
                with app.test_client().get("/static/" + asset) as response:
                    self.assertEqual(response.status_code, 200)

    def test_login_copy_supports_english_and_generic_invalid_credentials(self):
        with tempfile.TemporaryDirectory(prefix="atlas-login-copy-") as temp:
            root = Path(temp) / "instance"
            initialize_standalone_instance(root)
            LocalAuthStore(root / "standalone.sqlite3").bootstrap_admin(
                "owner@example.test", "Synthetic-Login-Passphrase-2031!")
            (root / "google-oauth.json").write_text(json.dumps({
                "client_id": "synthetic-client-id.apps.googleusercontent.com",
                "client_secret": "Synthetic-OAuth-Client-Secret-Not-Real-2031!",
                "redirect_uri": "https://mc.47flare.com/auth/google/callback",
            }), encoding="utf-8")
            app = create_standalone_app(root)
            english = app.test_client().get(
                "/dashboard/login", headers={"Accept-Language": "en"})
            self.assertIn(b"Continue with Google", english.data)
            self.assertIn(b"Forgot your password?", english.data)
            with app.test_request_context("/", headers={"Accept-Language": "en"}):
                from core.local_auth import _invalid_credentials
                from core.csrf import SessionCSRF
                response = _invalid_credentials(SessionCSRF())
            self.assertEqual(response.status_code, 401)
            self.assertIn(b"Invalid credentials or account unavailable.", response.data)
            self.assertNotIn(b"owner@example.test", response.data)

    def test_active_clients_link_by_verified_email_keep_account_scope_and_relogin_by_subject(self):
        from core.administration import AdministrationStore
        from core.oauth import VerifiedOAuthIdentity
        from urllib.parse import urlencode

        with tempfile.TemporaryDirectory(prefix="atlas-google-client-") as temp:
            root = Path(temp) / "instance"
            initialize_standalone_instance(root)
            auth = LocalAuthStore(root / "standalone.sqlite3")
            auth.bootstrap_admin("owner@example.test", "Synthetic-Google-Passphrase-2031!")
            (root / "google-oauth.json").write_text(json.dumps({
                "client_id": "synthetic-client-id.apps.googleusercontent.com",
                "client_secret": "Synthetic-OAuth-Client-Secret-Not-Real-2031!",
                "redirect_uri": "https://mc.47flare.com/auth/google/callback",
            }), encoding="utf-8")
            app = create_standalone_app(root)
            store = AdministrationStore(root / "standalone.sqlite3")
            account_a = store.mutate("owner@example.test", "account_create", {
                "name": "Synthetic Google A"})
            account_b = store.mutate("owner@example.test", "account_create", {
                "name": "Synthetic Google B"})

            def active_client(email, name, account):
                user_id = store.mutate("owner@example.test", "user_create", {
                    "display_name": name, "email": email})
                store.mutate("owner@example.test", "membership_add", {
                    "user_id": user_id, "account_id": account, "role": "member"})
                token = store.issue_activation(user_id, "owner@example.test")
                self.assertTrue(store.activate_client(
                    token, "Synthetic-Activation-Passphrase-2031!"))
                server_id = store.mutate("owner@example.test", "server_create", {
                    "account_id": account, "name": name + " server"})
                store.mutate("owner@example.test", "permission_grant", {
                    "user_id": user_id, "account_id": account,
                    "capability": "servers:view", "resource_id": "*"})
                return user_id, server_id

            user_a, server_a = active_client(
                "client-a@example.test", "Client A", account_a)
            _user_b, server_b = active_client(
                "client-b@example.test", "Client B", account_b)
            flow = app.extensions["47flare.identity.google_oidc"]
            identity_a = VerifiedOAuthIdentity(
                "https://accounts.google.com", "client-google-sub-a", "n" * 43,
                True, ("synthetic-client-id.apps.googleusercontent.com",),
                "client-a@example.test")
            identity_b = VerifiedOAuthIdentity(
                "https://accounts.google.com", "client-google-sub-b", "m" * 43,
                True, ("synthetic-client-id.apps.googleusercontent.com",),
                "client-b@example.test")
            browser_a, browser_b = app.test_client(), app.test_client()

            with patch.object(flow, "verify_callback", return_value=identity_a):
                first_login = browser_a.get("/auth/google/callback?" + urlencode({
                    "state": "s" * 43, "code": "synthetic-client-a"}))
            self.assertEqual(first_login.status_code, 303)
            self.assertEqual(first_login.headers["Location"], "/dashboard/client/")
            db = store._connect()
            try:
                db.execute("DELETE FROM core_authentication_methods WHERE provider='google' AND user_id=?",
                           (user_a,))
            finally:
                db.close()
            self.assertIsNone(store.resolve_google_subject("client-google-sub-a"))
            self.assertEqual(browser_a.get("/dashboard/client/").status_code, 200)
            self.assertIn(b"Associar conta Google", browser_a.get("/dashboard/client/").data)
            self.assertEqual(app.test_client().post(
                "/dashboard/account/google/link").status_code, 401)
            self.assertEqual(browser_a.post(
                "/dashboard/account/google/link").status_code, 400)
            with browser_a.session_transaction() as browser_session:
                csrf_token = browser_session["csrf"]
            link_state = "v" * 43
            with patch.object(flow, "start", return_value="https://accounts.google.com/auth?state=" + link_state), \
                    patch.object(flow, "verify_callback", return_value=identity_a):
                link_start = browser_a.post("/dashboard/account/google/link", data={
                    "csrf": csrf_token})
                self.assertEqual(link_start.status_code, 302)
                self.assertIn("state=" + link_state, link_start.location)
                linked = browser_a.get("/auth/google/callback?" + urlencode({
                    "state": link_state, "code": "synthetic-link-confirmation"}))
            self.assertEqual(linked.status_code, 303)
            self.assertEqual(linked.location, "/dashboard/client/?google=linked")
            self.assertEqual(store.resolve_google_subject("client-google-sub-a"), {
                "user_id": user_a, "role": "client"})
            dashboard_after_link = browser_a.get("/dashboard/client/")
            self.assertIn("A tua conta Google já está associada.".encode(),
                          dashboard_after_link.data)
            self.assertNotIn(b"Associar conta Google", dashboard_after_link.data)
            resources = browser_a.get("/dashboard/client/resources")
            self.assertEqual(resources.status_code, 200)
            self.assertIn(b"Client A server", resources.data)
            self.assertNotIn(b"Client B server", resources.data)
            self.assertEqual(browser_a.get(
                "/dashboard/client/resources/" + server_b).status_code, 404)
            self.assertEqual(browser_a.get("/dashboard/admin/core").status_code, 403)

            with browser_a.session_transaction() as values:
                csrf = values["csrf"]
            self.assertEqual(browser_a.post("/dashboard/select-account", data={
                "csrf": csrf, "context_client_id": account_b,
                "access_client_id": account_b}).status_code, 403)
            self.assertEqual(browser_a.post("/dashboard/logout", data={
                "csrf": csrf}).status_code, 303)
            self.assertNotEqual(browser_a.get("/dashboard/client/").status_code, 200)

            # A second authorization resolves by the stored subject, not email
            # linking, and restores the same client permissions and account.
            with patch.object(flow, "verify_callback", return_value=identity_a):
                second_login = browser_a.get("/auth/google/callback?" + urlencode({
                    "state": "t" * 43, "code": "synthetic-client-a-2"}))
            self.assertEqual(second_login.status_code, 303)
            self.assertEqual(browser_a.get("/dashboard/client/resources").status_code, 200)

            with patch.object(flow, "verify_callback", return_value=identity_b):
                client_b_login = browser_b.get("/auth/google/callback?" + urlencode({
                    "state": "u" * 43, "code": "synthetic-client-b"}))
            self.assertEqual(client_b_login.status_code, 303)
            self.assertEqual(browser_b.get("/dashboard/client/resources/" + server_a).status_code,
                             404)

            # A previously linked subject cannot be rebound to another
            # account by changing the verified email claim; unknown Google
            # identities remain unassociated and receive no session.
            conflict_identity = VerifiedOAuthIdentity(
                "https://accounts.google.com", "client-google-sub-b", "q" * 43,
                True, ("synthetic-client-id.apps.googleusercontent.com",),
                "client-a@example.test")
            unknown_identity = VerifiedOAuthIdentity(
                "https://accounts.google.com", "unknown-google-sub", "r" * 43,
                True, ("synthetic-client-id.apps.googleusercontent.com",),
                "unknown-client@example.test")
            for candidate in (conflict_identity, unknown_identity):
                browser = app.test_client()
                with patch.object(flow, "verify_callback", return_value=candidate):
                    denied = browser.get("/auth/google/callback?" + urlencode({
                        "state": "w" * 43, "code": "synthetic-client-denied"}))
                self.assertEqual(denied.status_code, 403)
                self.assertNotEqual(browser.get("/dashboard/client/").status_code, 200)

            store.mutate("owner@example.test", "user_disable", {"id": user_a})
            self.assertNotEqual(browser_a.get("/dashboard/client/").status_code, 200)
            with patch.object(flow, "verify_callback", return_value=identity_a):
                disabled_login = browser_a.get("/auth/google/callback?" + urlencode({
                    "state": "v" * 43, "code": "synthetic-client-disabled"}))
            self.assertEqual(disabled_login.status_code, 403)

    def test_google_invitation_email_subject_expiry_replay_and_conflict_rules(self):
        import hashlib
        import sqlite3
        from core.administration import AdministrationStore

        with tempfile.TemporaryDirectory(prefix="atlas-google-invite-cases-") as temp:
            root = Path(temp) / "instance"
            initialize_standalone_instance(root)
            auth = LocalAuthStore(root / "standalone.sqlite3")
            auth.bootstrap_admin("owner@example.test", "Synthetic-Google-Passphrase-2031!")
            store = AdministrationStore(root / "standalone.sqlite3")
            account = store.mutate("owner@example.test", "account_create", {
                "name": "Synthetic invite account"})

            def pending_client(email, name):
                user_id = store.mutate("owner@example.test", "user_create", {
                    "display_name": name, "email": email})
                store.mutate("owner@example.test", "membership_add", {
                    "user_id": user_id, "account_id": account, "role": "member"})
                token = store.issue_activation(user_id, "owner@example.test")
                return user_id, token, hashlib.sha256(token.encode("ascii")).hexdigest()

            user_a, token_a, digest_a = pending_client(
                "invite-a@example.test", "Invite A")
            self.assertIsNone(store.activate_client_google(
                digest_a, "invite-google-sub-a", "someone-else@example.test"))
            snapshot = store.snapshot()
            self.assertEqual(next(row for row in snapshot["users"]
                                  if row["id"] == user_a)["status"], "pending")

            # The same still-valid invite activates only when the verified
            # provider email is the invited address.
            self.assertEqual(store.activate_client_google(
                digest_a, "invite-google-sub-a", "invite-a@example.test"), user_a)
            self.assertIsNone(store.activate_client_google(
                digest_a, "invite-google-sub-a", "invite-a@example.test"))
            self.assertEqual(store.resolve_google_subject("invite-google-sub-a"), {
                "user_id": user_a, "role": "client"})

            user_b, _token_b, digest_b = pending_client(
                "invite-b@example.test", "Invite B")
            self.assertIsNone(store.activate_client_google(
                digest_b, "invite-google-sub-a", "invite-b@example.test"))

            user_expired, _token_expired, digest_expired = pending_client(
                "invite-expired@example.test", "Expired Invite")
            db = sqlite3.connect(root / "standalone.sqlite3")
            try:
                db.execute("UPDATE core_activation_tokens SET expires_at=? WHERE token_hash=?",
                           ("2000-01-01T00:00:00+00:00", digest_expired))
                db.commit()
            finally:
                db.close()
            self.assertIsNone(store.activate_client_google(
                digest_expired, "invite-google-sub-expired",
                "invite-expired@example.test"))
            snapshot = store.snapshot()
            statuses = {row["id"]: row["status"] for row in snapshot["users"]}
            self.assertEqual(statuses[user_b], "pending")
            self.assertEqual(statuses[user_expired], "pending")

    def test_google_verified_email_callback_and_subsequent_login(self):
        from core.oauth import VerifiedOAuthIdentity
        from urllib.parse import urlencode
        with tempfile.TemporaryDirectory(prefix='atlas-google-admin-') as temp:
            root = Path(temp) / 'instance'
            initialize_standalone_instance(root)
            admin = LocalAuthStore(root / 'standalone.sqlite3').bootstrap_admin('owner@example.test', 'Synthetic-Google-Passphrase-2031!')
            (root / 'google-oauth.json').write_text(json.dumps({'client_id':'synthetic-client-id.apps.googleusercontent.com','client_secret':'Synthetic-OAuth-Client-Secret-Not-Real-2031!','redirect_uri':'https://mc.47flare.com/auth/google/callback'}), encoding='utf-8')
            app = create_standalone_app(root)
            app.extensions['47flare.client_access'].store.set_superadmin_email(admin, 'owner@example.test', expected_login='owner@example.test')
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

    def test_private_google_config_enables_oidc_routes_without_linking_unknown_users(self):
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
