"""Synthetic HTTP contract tests for Core-mounted authentication routes."""
from __future__ import annotations

from urllib.parse import parse_qs, urlsplit
import unittest

from flask import Flask, abort, session
from jinja2 import DictLoader

from core.auth_routes import create_auth_blueprint
from core.contracts import Identity
from core.csrf import SessionCSRF
from core.oauth import (CoreOAuthFlow, OAuthConfiguration, OAuthFlowError,
                       VerifiedOAuthIdentity)


class _StateStore:
    def __init__(self):
        self.pending = {}

    def store(self, state, nonce):
        self.pending[state] = nonce

    def consume(self, state):
        return self.pending.pop(state, None)


class _Provider:
    def __init__(self):
        self.starts = 0
        self.exchanges = 0
        self.fail_start = False
        self.fail_exchange = False

    def authorization_url(self, configuration, state, nonce):
        self.starts += 1
        if self.fail_start:
            raise RuntimeError("synthetic provider start failure")
        self.nonce = nonce
        return "https://provider.example.invalid/authorize?state=" + state

    def exchange_and_validate(self, _code, configuration, nonce):
        self.exchanges += 1
        if self.fail_exchange:
            raise RuntimeError("synthetic provider exchange failure")
        return VerifiedOAuthIdentity(
            configuration.issuer, "synthetic-google-subject", nonce, True,
            (configuration.client_id,), "user@example.test", "example.test")


class _Audit:
    def emit(self, _event, _fields):
        pass


class _IdentityService:
    def current_identity(self):
        if session.get("admin_sub"):
            return Identity(session["admin_sub"], None, "superadmin")
        if session.get("user_id"):
            return Identity("synthetic-google-subject", None, "client")
        return None


class _Sessions:
    def __init__(self, csrf):
        self.csrf = csrf

    def establish(self, identity):
        session.clear()
        session.permanent = True
        if identity.role == "superadmin":
            session["admin_sub"] = identity.subject_id
        else:
            session["user_id"] = "synthetic-user-id"
            session["identity_id"] = "synthetic-identity-id"
        self.csrf.rotate()

    def invalidate(self):
        session.clear()
        self.csrf.rotate()


class _Accounts:
    def __init__(self, contexts):
        self.available = contexts
        self.selected = None

    def contexts(self):
        return list(self.available)

    def current_context(self):
        return self.selected

    def select(self, context_client_id, access_client_id):
        selected = next((item for item in self.available
                         if item["context_client_id"] == context_client_id
                         and item["access_client_id"] == access_client_id), None)
        if selected is None:
            abort(403)
        self.selected = selected
        session["context_client_id"] = context_client_id
        session["access_client_id"] = access_client_id
        return selected


class CoreAuthRoutesTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask("synthetic-core-auth-routes")
        self.app.secret_key = "synthetic-core-auth-route-key-at-least-32-bytes"
        self.app.config.update(TESTING=True)
        self.csrf = SessionCSRF(session_token_key="csrf", form_token_fields=("csrf",))
        self.app.extensions["47flare.csrf"] = self.csrf
        self.identity = _IdentityService()
        self.sessions = _Sessions(self.csrf)
        self.provider = _Provider()
        self.store = _StateStore()
        self.accounts = _Accounts([
            {"context_client_id": "account-a", "access_client_id": "account-a",
             "name": "Conta A", "delegated": False, "access_name": ""},
            {"context_client_id": "account-b", "access_client_id": "account-b",
             "name": "Conta B", "delegated": False, "access_name": ""},
        ])
        configuration = OAuthConfiguration(
            issuer="https://issuer.example.invalid",
            client_id="synthetic-client",
            redirect_uri="https://app.example.invalid/auth/google/callback",
        )

        def resolve(verified):
            if session.get("login_mode") == "admin":
                return Identity(verified.subject_id, None, "superadmin")
            if session.get("login_mode") == "client":
                return Identity(verified.subject_id, None, "client")
            return None

        self.flow = CoreOAuthFlow(
            configuration=configuration, provider=self.provider,
            identity_resolver=resolve, state_store=self.store,
            sessions=self.sessions, identity_service=self.identity, audit=_Audit())
        bp = create_auth_blueprint(
            oauth_flow=self.flow, identity_service=self.identity,
            sessions=self.sessions, csrf=self.csrf, account_selection=self.accounts,
            login_renderer=lambda role, target, language: f"{role}|{target}|{language}",
            account_selection_renderer=lambda contexts, selected, token:
                f"selection|{len(contexts)}|{token}")
        self.app.register_blueprint(bp)
        self.client = self.app.test_client()

    def _begin_and_callback(self, path):
        started = self.client.get(path)
        self.assertEqual(started.status_code, 302)
        state = parse_qs(urlsplit(started.headers["Location"]).query)["state"][0]
        return self.client.get("/auth/google/callback", query_string={
            "state": state, "code": "synthetic-code"})

    def test_legacy_urls_methods_and_explicit_login_start_are_preserved(self):
        rules = {(rule.rule, method) for rule in self.app.url_map.iter_rules()
                 for method in rule.methods}
        for route, method in (
                ("/dashboard/login", "GET"),
                ("/dashboard/login/google", "GET"),
                ("/dashboard/client/login", "GET"),
                ("/dashboard/client/login/google", "GET"),
                ("/auth/google/callback", "GET"),
                ("/dashboard/select-account", "GET"),
                ("/dashboard/select-account", "POST"),
                ("/dashboard/logout", "POST")):
            self.assertIn((route, method), rules)
        page = self.client.get("/dashboard/login")
        self.assertIn(b"admin|/dashboard/|pt", page.data)
        self.assertEqual(self.provider.starts, 0)
        self.assertEqual(self.client.get("/dashboard/login/google?next=https://evil.test").status_code, 302)
        self.assertEqual(self.provider.starts, 1)

    def test_admin_callback_keeps_safe_target_and_rotates_csrf_after_establish(self):
        started = self.client.get(
            "/dashboard/login/google?next=/dashboard/incidents/" + "a" * 32)
        state = parse_qs(urlsplit(started.headers["Location"]).query)["state"][0]
        response = self.client.get("/auth/google/callback", query_string={
            "state": state, "code": "synthetic-code"})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["Location"], "/dashboard/incidents/" + "a" * 32)
        with self.client.session_transaction() as browser_session:
            self.assertEqual(browser_session.get("admin_sub"), "synthetic-google-subject")
            self.assertNotIn("login_mode", browser_session)
            self.assertGreaterEqual(len(browser_session.get("csrf", "")), 32)
        self.assertEqual(self.provider.exchanges, 1)

    def test_client_callback_selects_from_live_port_and_csrf_protects_selection(self):
        response = self._begin_and_callback(
            "/dashboard/login/google?as=client&next=/dashboard/client/incidents/" + "b" * 32)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["Location"], "/dashboard/select-account")
        with self.client.session_transaction() as browser_session:
            token = browser_session["csrf"]
            self.assertEqual(browser_session["context_target"],
                             "/dashboard/client/incidents/" + "b" * 32)
        page = self.client.get("/dashboard/select-account")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"selection|2|", page.data)
        denied = self.client.post("/dashboard/select-account", data={
            "csrf": token, "context_client_id": "foreign", "access_client_id": "foreign"})
        self.assertEqual(denied.status_code, 403)
        selected = self.client.post("/dashboard/select-account", data={
            "csrf": token, "context_client_id": "account-a", "access_client_id": "account-a"})
        self.assertEqual(selected.status_code, 303)
        self.assertEqual(selected.headers["Location"],
                         "/dashboard/client/incidents/" + "b" * 32)

    def test_logout_requires_current_identity_and_csrf(self):
        self.assertEqual(self._begin_and_callback("/dashboard/login/google").status_code, 303)
        with self.client.session_transaction() as browser_session:
            token = browser_session["csrf"]
        self.assertEqual(self.client.post("/dashboard/logout", data={"csrf": "wrong"}).status_code, 403)
        response = self.client.post("/dashboard/logout", data={"csrf": token})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["Location"], "/")
        with self.client.session_transaction() as browser_session:
            self.assertNotIn("admin_sub", browser_session)

    def test_client_routes_fail_closed_without_account_selection_port(self):
        with self.assertRaisesRegex(ValueError, "account-selection port"):
            create_auth_blueprint(
                oauth_flow=self.flow, identity_service=self.identity,
                sessions=self.sessions, csrf=self.csrf)
        admin_only = create_auth_blueprint(
            oauth_flow=self.flow, identity_service=self.identity,
            sessions=self.sessions, csrf=self.csrf, include_client_routes=False,
            login_renderer=lambda role, target, language: "ok")
        app = Flask("synthetic-admin-only-auth")
        app.secret_key = "synthetic-admin-only-auth-key-at-least-32-bytes"
        app.register_blueprint(admin_only)
        paths = {rule.rule for rule in app.url_map.iter_rules()}
        self.assertIn("/dashboard/login/google", paths)
        self.assertNotIn("/dashboard/client/login/google", paths)
        self.assertNotIn("/dashboard/select-account", paths)

    def test_default_login_template_is_modular_and_host_overridable(self):
        app = Flask("synthetic-modular-login-template")
        app.secret_key = "synthetic-modular-login-template-key-32-bytes"
        app.jinja_loader = DictLoader({
            "modular_login.html": "{{ role }}|{{ target }}|{{ language }}",
        })
        app.register_blueprint(create_auth_blueprint(
            oauth_flow=self.flow, identity_service=self.identity,
            sessions=self.sessions, csrf=self.csrf,
            account_selection=self.accounts))
        response = app.test_client().get("/dashboard/login")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"admin|/dashboard/|pt", response.data)

    def test_factory_rejects_identity_or_session_authority_mismatches(self):
        with self.assertRaisesRegex(ValueError, "share one identity service"):
            create_auth_blueprint(
                oauth_flow=self.flow, identity_service=_IdentityService(),
                sessions=self.sessions, csrf=self.csrf,
                account_selection=self.accounts)
        with self.assertRaisesRegex(ValueError, "share one session lifecycle"):
            create_auth_blueprint(
                oauth_flow=self.flow, identity_service=self.identity,
                sessions=_Sessions(self.csrf), csrf=self.csrf,
                account_selection=self.accounts)

    def test_login_start_and_provider_failure_preserve_existing_authentication(self):
        with self.client.session_transaction() as browser_session:
            browser_session["admin_sub"] = "existing-admin"
            browser_session["csrf"] = "c" * 43
            browser_session["dashboard_preference"] = "dark"
        started = self.client.get("/dashboard/login/google")
        self.assertEqual(started.status_code, 302)
        with self.client.session_transaction() as browser_session:
            self.assertEqual(browser_session["admin_sub"], "existing-admin")
            self.assertEqual(browser_session["dashboard_preference"], "dark")
            state = next(iter(self.store.pending))
        self.provider.fail_exchange = True
        failed = self.client.get("/auth/google/callback", query_string={
            "state": state, "code": "synthetic-code"})
        self.assertEqual(failed.status_code, 503)
        with self.client.session_transaction() as browser_session:
            self.assertEqual(browser_session["admin_sub"], "existing-admin")
            self.assertEqual(browser_session["dashboard_preference"], "dark")
            self.assertNotIn("login_mode", browser_session)

    def test_provider_start_failure_and_invalid_callback_keep_session_and_csrf(self):
        with self.client.session_transaction() as browser_session:
            browser_session["admin_sub"] = "existing-admin"
            browser_session["csrf"] = "d" * 43
            browser_session["dashboard_preference"] = "light"
        self.provider.fail_start = True
        failed_start = self.client.get("/dashboard/login/google")
        self.assertEqual(failed_start.status_code, 503)
        with self.client.session_transaction() as browser_session:
            self.assertEqual(browser_session["admin_sub"], "existing-admin")
            self.assertEqual(browser_session["csrf"], "d" * 43)
            self.assertEqual(browser_session["dashboard_preference"], "light")
            self.assertNotIn("login_mode", browser_session)
        invalid = self.client.get("/auth/google/callback", query_string={
            "state": "invalid-state", "code": "synthetic-code"})
        self.assertEqual(invalid.status_code, 403)
        with self.client.session_transaction() as browser_session:
            self.assertEqual(browser_session["admin_sub"], "existing-admin")
            self.assertEqual(browser_session["csrf"], "d" * 43)
            self.assertEqual(browser_session["dashboard_preference"], "light")


if __name__ == "__main__":
    unittest.main(verbosity=2)
