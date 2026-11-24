"""Synthetic identity, session and OAuth contracts for the modular Core."""
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import unittest
from urllib.parse import parse_qs, urlsplit

from core.audit_sqlite_lab import SQLiteLabAuditSink
from core.contracts import (AuthorizationDecision, CoreConfig, CoreServices, Identity)
from core.dashboard import create_modular_dashboard_app
from core.oauth import (CoreOAuthFlow, OAuthConfiguration, OAuthFlowError,
                        SessionOAuthStateStore, VerifiedOAuthIdentity)
from core.oauth_lab import SQLiteLabOAuthStateStore
from core.session_lab import SyntheticSessionLifecycle


class _Authorization:
    def authorize(self, _request):
        return AuthorizationDecision(False, "synthetic_denied")


class _Provider:
    def __init__(self):
        self.identity = None
        self.last_nonce = None
        self.calls = []

    def authorization_url(self, _configuration, state, nonce):
        self.last_nonce = nonce
        self.calls.append("authorization_url")
        return "https://oauth.example.invalid/authorize?state=" + state

    def exchange_and_validate(self, code, _configuration, nonce):
        self.calls.append(("exchange", code))
        if self.identity is None:
            return VerifiedOAuthIdentity("https://issuer.example.invalid", "user-1",
                                          nonce, True, ("synthetic-client-id",))
        return self.identity(nonce)


class _FailingStateStore:
    def __init__(self, operation):
        self.operation = operation

    def store(self, _state, _nonce):
        if self.operation == "store":
            raise OSError("synthetic private storage detail")

    def consume(self, _state):
        if self.operation == "consume":
            raise OSError("synthetic private storage detail")
        return None


class _AccountSelection:
    def contexts(self):
        return [{"context_client_id": "synthetic-account",
                 "access_client_id": "synthetic-account"}]

    def current_context(self):
        return self.contexts()[0]

    def select(self, context_client_id, access_client_id):
        if (context_client_id, access_client_id) != (
                "synthetic-account", "synthetic-account"):
            raise PermissionError("synthetic account denied")
        return self.current_context()


class CoreIdentityOAuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="core-oauth-lab-")
        self.root = Path(self.temp.name)
        self.clock_value = [datetime(2026, 11, 8, tzinfo=timezone.utc).timestamp()]
        self.sessions = SyntheticSessionLifecycle(
            ttl_seconds=60, clock=lambda: self.clock_value[0])
        self.provider = _Provider()
        self.sink = SQLiteLabAuditSink("audit.sqlite", lab_root=self.root)
        config = OAuthConfiguration(
            issuer="https://issuer.example.invalid",
            client_id="synthetic-client-id",
            redirect_uri="https://dashboard.example.invalid/auth/callback",
        )
        self.flow = CoreOAuthFlow(
            configuration=config,
            provider=self.provider,
            identity_resolver=lambda verified: Identity(
                verified.subject_id, "synthetic-account", "client", True),
            state_store=SessionOAuthStateStore(clock=lambda: self.clock_value[0]),
            sessions=self.sessions,
            identity_service=self.sessions,
            audit=self.sink,
        )
        services = CoreServices(
            identity=self.sessions, authorization=_Authorization(), audit=self.sink,
            sessions=self.sessions,
        )
        self.app = create_modular_dashboard_app(
            secret_key="synthetic-oauth-session-key-32-bytes-minimum",
            services=services, enabled_plugins=(), oauth_flow=self.flow,
        )

    def tearDown(self):
        self.temp.cleanup()

    def _audit_rows(self):
        with closing(sqlite3.connect(self.root / "audit.sqlite")) as db:
            return db.execute(
                "SELECT event, fields_json FROM core_lab_audit ORDER BY id"
            ).fetchall()

    def test_modular_app_exposes_injected_flow_without_auth_import_or_routes(self):
        self.assertIs(self.app.extensions["47flare.identity.oauth_flow"], self.flow)
        paths = {rule.rule for rule in self.app.url_map.iter_rules()}
        self.assertIn("/dashboard/login", paths)
        self.assertIn("/dashboard/login/google", paths)
        self.assertIn("/auth/google/callback", paths)
        self.assertNotIn("/dashboard/client/login", paths)
        self.assertNotIn("/dashboard/select-account", paths)
        self.assertEqual(self.app.extensions["47flare.dashboard.bootstrap"], "modular-core")
        previous_auth = sys.modules.pop("auth", None)
        try:
            services = self.app.extensions["47flare.plugin_manager"].services
            create_modular_dashboard_app(
                secret_key="synthetic-oauth-session-key-32-bytes-minimum",
                services=services, enabled_plugins=(),
            )
            self.assertNotIn("auth", sys.modules)
        finally:
            if previous_auth is not None:
                sys.modules["auth"] = previous_auth

    def test_injected_flow_mounts_admin_routes_and_uses_modular_template(self):
        template_folder = str(Path(__file__).resolve().parents[1] / "templates")
        app = create_modular_dashboard_app(
            secret_key="synthetic-oauth-session-key-32-bytes-minimum",
            services=self.app.extensions["47flare.plugin_manager"].services,
            enabled_plugins=(), oauth_flow=self.flow,
            template_folder=template_folder,
        )
        response = app.test_client().get(
            "/dashboard/login?next=/dashboard/incidents/" + "a" * 32)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"/dashboard/login/google?next=", response.data)
        self.assertIn(b"/dashboard/incidents/", response.data)

    def test_injected_flow_mounts_client_routes_only_with_account_port(self):
        template_folder = str(Path(__file__).resolve().parents[1] / "templates")
        app = create_modular_dashboard_app(
            secret_key="synthetic-oauth-session-key-32-bytes-minimum",
            services=self.app.extensions["47flare.plugin_manager"].services,
            enabled_plugins=(), oauth_flow=self.flow,
            account_selection=_AccountSelection(), template_folder=template_folder,
        )
        response = app.test_client().get("/dashboard/login?as=client")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"/dashboard/login/google?", response.data)
        self.assertNotIn(b"?as=", response.data)

    def test_injected_core_logout_uses_shared_csrf_guard(self):
        client = self.app.test_client()
        with client.session_transaction() as state:
            state[self.sessions.IDENTITY_KEY] = {
                "subject_id": "synthetic-admin", "account_id": None,
                "role": "superadmin",
            }
            state[self.sessions.EXPIRY_KEY] = self.clock_value[0] + 60
            state["csrf"] = "synthetic-csrf-token-value-with-sufficient-length"
        denied = client.post("/dashboard/logout", data={"csrf": "wrong"})
        self.assertEqual(denied.status_code, 403)
        accepted = client.post("/dashboard/logout", data={
            "csrf": "synthetic-csrf-token-value-with-sufficient-length"})
        self.assertEqual(accepted.status_code, 303)
        with client.session_transaction() as state:
            self.assertNotIn(self.sessions.IDENTITY_KEY, state)

    def test_auth_routes_remain_opt_in_without_injected_flow(self):
        services = self.app.extensions["47flare.plugin_manager"].services
        app = create_modular_dashboard_app(
            secret_key="synthetic-oauth-session-key-32-bytes-minimum",
            services=services, enabled_plugins=(),
        )
        paths = {rule.rule for rule in app.url_map.iter_rules()}
        self.assertNotIn("/dashboard/login", paths)
        self.assertNotIn("/auth/google/callback", paths)

    def test_dashboard_factory_separates_host_and_plugin_configuration(self):
        app = create_modular_dashboard_app(
            secret_key="synthetic-oauth-session-key-32-bytes-minimum",
            services=self.app.extensions["47flare.plugin_manager"].services,
            enabled_plugins=(),
            host_config={"SESSION_COOKIE_NAME": "synthetic-dashboard-session",
                         "FLAREBO_LAB": "1"},
            config=CoreConfig({"sample-plugin": {"mode": "synthetic"}}),
        )
        self.assertEqual(app.config["SESSION_COOKIE_NAME"],
                         "synthetic-dashboard-session")
        self.assertEqual(app.config["FLAREBO_LAB"], "1")
        self.assertEqual(
            app.extensions["47flare.plugin_manager"].config.for_plugin("sample-plugin"),
            {"mode": "synthetic"},
        )

    def test_synthetic_login_renew_expire_logout_and_revocation(self):
        with self.app.test_request_context("/"):
            csrf_before = self.app.extensions["47flare.csrf"].token()
            url = self.flow.start()
            state = parse_qs(urlsplit(url).query)["state"][0]
            identity = self.flow.callback(state=state, code="synthetic-code")
            self.assertEqual(identity.subject_id, "user-1")
            self.assertEqual(self.sessions.current_identity(), identity)
            csrf_login = self.app.extensions["47flare.csrf"].token()
            self.assertNotEqual(csrf_before, csrf_login)

            expiry_before = __import__("flask").session[self.sessions.EXPIRY_KEY]
            self.clock_value[0] += 20
            self.assertTrue(self.flow.renew())
            self.assertGreater(__import__("flask").session[self.sessions.EXPIRY_KEY], expiry_before)
            self.assertNotEqual(self.app.extensions["47flare.csrf"].token(), csrf_login)

            self.sessions.revoke("user-1")
            self.assertIsNone(self.sessions.current_identity())
            self.assertFalse(self.flow.renew())
            self.flow.logout()
            self.assertIsNone(self.sessions.current_identity())

            # A new synthetic login expires strictly at the configured deadline.
            identity = Identity("user-2", "synthetic-account", "client", True)
            self.sessions.establish(identity)
            self.clock_value[0] = __import__("flask").session[self.sessions.EXPIRY_KEY]
            self.assertIsNone(self.sessions.current_identity())

    def test_state_is_single_use_and_bad_provider_identity_is_rejected(self):
        with self.app.test_request_context("/"):
            url = self.flow.start()
            state = parse_qs(urlsplit(url).query)["state"][0]
            self.flow.callback(state=state, code="synthetic-code")
            with self.assertRaisesRegex(OAuthFlowError, "invalid_state"):
                self.flow.callback(state=state, code="replay")

        cases = (
            lambda nonce: VerifiedOAuthIdentity("https://wrong.invalid", "user-2", nonce, True,
                                                ("synthetic-client-id",)),
            lambda nonce: VerifiedOAuthIdentity("https://issuer.example.invalid", "user-2", "wrong", True,
                                                ("synthetic-client-id",)),
            lambda nonce: VerifiedOAuthIdentity("https://issuer.example.invalid", "user-2", nonce, False,
                                                ("synthetic-client-id",)),
            lambda nonce: VerifiedOAuthIdentity("https://issuer.example.invalid", "user-2", nonce, True,
                                                ("wrong-client-id",)),
            lambda nonce: {"iss": "https://issuer.example.invalid", "sub": "user-2",
                           "nonce": nonce, "email_verified": True},
        )
        for invalid_identity in cases:
            with self.subTest(invalid_identity=invalid_identity), self.app.test_request_context("/"):
                self.provider.identity = invalid_identity
                url = self.flow.start()
                state = parse_qs(urlsplit(url).query)["state"][0]
                with self.assertRaisesRegex(OAuthFlowError, "invalid_identity"):
                    self.flow.callback(state=state, code="synthetic-code")
                self.assertIsNone(self.sessions.current_identity())
        self.provider.identity = None

    def test_identity_service_failure_is_sanitized_and_audited(self):
        flow = CoreOAuthFlow(
            configuration=self.flow.configuration,
            provider=self.provider,
            identity_resolver=lambda _verified: (_ for _ in ()).throw(
                RuntimeError("synthetic database detail")),
            state_store=SessionOAuthStateStore(clock=lambda: self.clock_value[0]),
            sessions=self.sessions, identity_service=self.sessions, audit=self.sink,
        )
        with self.app.test_request_context("/"):
            url = flow.start()
            state = parse_qs(urlsplit(url).query)["state"][0]
            with self.assertRaisesRegex(OAuthFlowError, "identity_service_unavailable") as error:
                flow.callback(state=state, code="synthetic-code")
            self.assertNotIn("database detail", str(error.exception))
        audit = json.dumps(self._audit_rows())
        self.assertIn("identity_service_unavailable", audit)
        self.assertNotIn("database detail", audit)

    def test_expired_state_and_provider_failures_are_sanitized_and_audited(self):
        with self.app.test_request_context("/"):
            url = self.flow.start()
            state = parse_qs(urlsplit(url).query)["state"][0]
            self.clock_value[0] += 301
            with self.assertRaisesRegex(OAuthFlowError, "invalid_state"):
                self.flow.callback(state=state, code="secret-looking-code")

            url = self.flow.start()
            state = parse_qs(urlsplit(url).query)["state"][0]
            self.provider.exchange_and_validate = lambda *_args: (_ for _ in ()).throw(
                RuntimeError("provider failure with synthetic secret"))
            with self.assertRaisesRegex(OAuthFlowError, "provider_error") as error:
                self.flow.callback(state=state, code="another-code")
            self.assertNotIn("synthetic secret", str(error.exception))

        rows = self._audit_rows()
        serialized = json.dumps(rows)
        self.assertIn("auth.oauth_started", serialized)
        self.assertIn("auth.oauth_failed", serialized)
        self.assertNotIn("secret-looking-code", serialized)
        self.assertNotIn("synthetic secret", serialized)

    def test_configuration_and_authorization_url_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            OAuthConfiguration("http://issuer.invalid", "client", "https://app.invalid/cb")
        with self.app.test_request_context("/"):
            self.provider.authorization_url = lambda *_args: "http://provider.invalid/"
            with self.assertRaisesRegex(OAuthFlowError, "invalid_authorization_url"):
                self.flow.start()
            self.assertIsNone(self.sessions.current_identity())

    def test_authorization_url_must_preserve_the_stored_state_exactly_once(self):
        self.provider.authorization_url = lambda *_args: (
            "https://oauth.example.invalid/authorize?state=not-the-stored-state")
        with self.app.test_request_context("/"):
            with self.assertRaisesRegex(OAuthFlowError, "authorization_state_mismatch"):
                self.flow.start()
        serialized = json.dumps(self._audit_rows())
        self.assertIn("authorization_state_mismatch", serialized)
        self.assertNotIn("not-the-stored-state", serialized)

    def test_oauth_state_store_failures_are_sanitized_and_audited(self):
        for operation in ("store", "consume"):
            flow = CoreOAuthFlow(
                configuration=self.flow.configuration,
                provider=self.provider,
                identity_resolver=self.flow.identity_resolver,
                state_store=_FailingStateStore(operation),
                sessions=self.sessions,
                identity_service=self.sessions,
                audit=self.sink,
            )
            with self.subTest(operation=operation), self.app.test_request_context(
                    "/auth/callback"):
                with self.assertRaisesRegex(OAuthFlowError, "state_store_unavailable") as error:
                    if operation == "store":
                        flow.start()
                    else:
                        flow.callback(state="synthetic-state", code="synthetic-code")
                self.assertNotIn("private storage detail", str(error.exception))
        serialized = json.dumps(self._audit_rows())
        self.assertIn("state_store_unavailable", serialized)
        self.assertNotIn("private storage detail", serialized)

    def test_audit_records_no_raw_identity_or_provider_material(self):
        with self.app.test_request_context("/"):
            url = self.flow.start()
            state = parse_qs(urlsplit(url).query)["state"][0]
            self.flow.callback(state=state, code="synthetic-code")
            self.flow.logout()
        rows = self._audit_rows()
        payload = json.dumps(rows)
        self.assertIn("actor_hash", payload)
        self.assertNotIn("user-1", payload)
        self.assertNotIn("synthetic-code", payload)
        self.assertNotIn("nonce", payload)

    def test_sqlite_lab_state_consumption_is_atomic_across_concurrent_connections(self):
        store = SQLiteLabOAuthStateStore("oauth-state.sqlite", lab_root=self.root,
                                         clock=lambda: self.clock_value[0])
        state, nonce = "s" * 48, "n" * 48
        store.store(state, nonce)
        barrier = Barrier(12)

        def consume_once():
            independent_store = SQLiteLabOAuthStateStore(
                "oauth-state.sqlite", lab_root=self.root,
                clock=lambda: self.clock_value[0])
            barrier.wait(timeout=5)
            return independent_store.consume(state)

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(lambda _index: consume_once(), range(12)))
        self.assertEqual(results.count(nonce), 1)
        self.assertEqual(results.count(None), 11)
        self.assertIsNone(store.consume(state))

    def test_sqlite_lab_state_expires_and_survives_store_reconstruction(self):
        store = SQLiteLabOAuthStateStore("oauth-expiry.sqlite", lab_root=self.root,
                                         clock=lambda: self.clock_value[0],
                                         max_age_seconds=30)
        store.store("x" * 48, "y" * 48)
        reopened = SQLiteLabOAuthStateStore("oauth-expiry.sqlite", lab_root=self.root,
                                            clock=lambda: self.clock_value[0],
                                            max_age_seconds=30)
        self.assertEqual(reopened.consume("x" * 48), "y" * 48)
        reopened.store("z" * 48, "w" * 48)
        self.clock_value[0] += 31
        self.assertIsNone(reopened.consume("z" * 48))
        self.assertIsNone(reopened.consume("z" * 48))

    def test_core_oauth_callback_rejects_concurrent_replay_before_provider_call(self):
        store = SQLiteLabOAuthStateStore("oauth-callback.sqlite", lab_root=self.root,
                                         clock=lambda: self.clock_value[0])
        state, nonce = "q" * 48, "r" * 48
        store.store(state, nonce)
        flow = CoreOAuthFlow(
            configuration=self.flow.configuration,
            provider=self.provider,
            identity_resolver=self.flow.identity_resolver,
            state_store=store,
            sessions=self.sessions,
            identity_service=self.sessions,
            audit=self.sink,
        )
        barrier = Barrier(2)

        def callback():
            with self.app.test_request_context("/auth/callback"):
                barrier.wait(timeout=5)
                try:
                    return flow.callback(state=state, code="synthetic-one-time-code").subject_id
                except OAuthFlowError as exc:
                    return exc.code

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _index: callback(), range(2)))
        self.assertCountEqual(results, ["user-1", "invalid_state"])
        self.assertEqual(self.provider.calls.count(("exchange", "synthetic-one-time-code")), 1)

    def test_sqlite_lab_oauth_state_is_discarded_if_provider_start_fails(self):
        store = SQLiteLabOAuthStateStore("oauth-start.sqlite", lab_root=self.root,
                                         clock=lambda: self.clock_value[0])
        flow = CoreOAuthFlow(
            configuration=self.flow.configuration,
            provider=self.provider,
            identity_resolver=self.flow.identity_resolver,
            state_store=store,
            sessions=self.sessions,
            identity_service=self.sessions,
            audit=self.sink,
        )
        self.provider.authorization_url = lambda *_args: (_ for _ in ()).throw(
            RuntimeError("synthetic provider failure"))
        with self.app.test_request_context("/auth/start"):
            with self.assertRaisesRegex(OAuthFlowError, "provider_error"):
                flow.start()
        with closing(sqlite3.connect(store.path)) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM core_lab_oauth_state").fetchone()[0], 0)

    def test_provider_failure_exposes_only_safe_diagnostic_labels(self):
        class ProviderFailure(Exception):
            error = "invalid_client"

        state, nonce = "p" * 48, "n" * 48
        self.provider.exchange_and_validate = lambda *_args: (_ for _ in ()).throw(
            ProviderFailure("secret-like response body must not escape"))
        with self.app.test_request_context("/auth/google/callback"):
            self.flow.state_store.store(state, nonce)
            with self.assertRaises(OAuthFlowError) as raised:
                self.flow.verify_callback(state=state, code="synthetic-one-time-code")
        self.assertEqual(raised.exception.code, "provider_error")
        self.assertEqual(raised.exception.diagnostic_type, "ProviderFailure")
        self.assertEqual(raised.exception.diagnostic_provider_code, "invalid_client")
        self.assertNotIn("secret-like", str(raised.exception))
        rows = self._audit_rows()
        self.assertNotIn("secret-like", json.dumps(rows))

    def test_unknown_provider_error_code_is_not_logged(self):
        class ProviderFailure(Exception):
            error = "an_untrusted_description with sensitive details"

        state, nonce = "u" * 48, "v" * 48
        self.provider.exchange_and_validate = lambda *_args: (_ for _ in ()).throw(
            ProviderFailure("do not persist"))
        with self.app.test_request_context("/auth/google/callback"):
            self.flow.state_store.store(state, nonce)
            with self.assertRaises(OAuthFlowError) as raised:
                self.flow.verify_callback(state=state, code="synthetic-one-time-code")
        self.assertEqual(raised.exception.diagnostic_provider_code, None)
        self.assertNotIn("sensitive details", json.dumps(self._audit_rows()))

if __name__ == "__main__":
    unittest.main(verbosity=2)
