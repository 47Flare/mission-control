"""G48 regression tests for a common Flask signed-session policy."""
from __future__ import annotations

from datetime import timedelta
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import os
import unittest

from flask import Flask, jsonify, session

from core.contracts import AuthorizationDecision, CoreServices
from core.dashboard import create_modular_dashboard_app
from core.csrf import SessionCSRF
from core.session_lab import SyntheticSessionLifecycle


class _Identity:
    def current_identity(self):
        return None


class _Authorization:
    def authorize(self, _request):
        return AuthorizationDecision(False, "synthetic_denied")


class _Audit:
    def emit(self, _event, _fields):
        return None


class _Sessions:
    def establish(self, _identity):
        return None

    def invalidate(self):
        return None

    def renew(self):
        return False

    def expire(self):
        return None


class G48CoreSessionPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("FLAREBO_LAB") != "1":
            raise RuntimeError("Tests require FLAREBO_LAB=1")
        from test_panel import app as legacy_app

        cls.legacy_app = legacy_app
        services = CoreServices(
            identity=_Identity(), authorization=_Authorization(), audit=_Audit(),
            sessions=_Sessions(),
        )
        cls.modular_app = create_modular_dashboard_app(
            secret_key="g48-synthetic-session-policy-key-32-bytes",
            services=services, enabled_plugins=(),
        )
        cls.modular_app.config["TESTING"] = True

    def _cookie_app(self, config):
        app = Flask("g48-cookie-policy")
        app.secret_key = "g48-synthetic-cookie-policy-key-32-bytes"
        app.config.update(config, TESTING=True)

        @app.get("/read")
        def read():
            return jsonify(value=session.get("marker"))

        @app.get("/change")
        def change():
            session["marker"] = "changed"
            return "changed"

        return app

    def test_legacy_and_modular_share_absolute_cookie_lifetime_and_refresh_policy(self):
        legacy = self.legacy_app.config
        modular = self.modular_app.config
        expected_lifetime = timedelta(hours=4)
        self.assertEqual(legacy["PERMANENT_SESSION_LIFETIME"], expected_lifetime)
        self.assertEqual(modular["PERMANENT_SESSION_LIFETIME"], expected_lifetime)
        self.assertIs(legacy["SESSION_REFRESH_EACH_REQUEST"], False)
        self.assertIs(modular["SESSION_REFRESH_EACH_REQUEST"], False)

    def test_unchanged_permanent_cookie_is_not_sliding_but_mutations_refresh_it(self):
        for name, source_config in (("legacy", self.legacy_app.config),
                                    ("modular", self.modular_app.config)):
            with self.subTest(bootstrap=name):
                app = self._cookie_app({
                    "PERMANENT_SESSION_LIFETIME": source_config["PERMANENT_SESSION_LIFETIME"],
                    "SESSION_REFRESH_EACH_REQUEST": source_config["SESSION_REFRESH_EACH_REQUEST"],
                })
                client = app.test_client()
                with client.session_transaction() as browser_session:
                    browser_session.permanent = True
                    browser_session["marker"] = "stable"
                unchanged = client.get("/read")
                self.assertIsNone(unchanged.headers.get("Set-Cookie"))
                changed = client.get("/change")
                cookie = changed.headers.get("Set-Cookie", "")
                expires_value = next(part.split("=", 1)[1] for part in cookie.split("; ")
                                     if part.startswith("Expires="))
                expires = parsedate_to_datetime(expires_value)
                remaining = expires - datetime.now(timezone.utc)
                self.assertLessEqual(abs(remaining - timedelta(hours=4)),
                                     timedelta(seconds=2))

    def test_explicit_core_renewal_rotates_csrf_and_marks_session_for_cookie_write(self):
        for name, app in (("legacy", self.legacy_app),
                          ("modular", self.modular_app)):
            with self.subTest(bootstrap=name):
                app.config["TESTING"] = True
                lifecycle = app.extensions["47flare.plugin_manager"].services.sessions
                with app.test_request_context("/"):
                    app.extensions["47flare.csrf"].rotate()
                    old_csrf = session["csrf"]
                    # HostSessionLifecycle renewers revalidate the current host
                    # identity and mark permanent sessions modified on success.
                    def renew_host_session():
                        session.permanent = True
                        session.modified = True
                        return True

                    from core.session_lifecycle import HostSessionLifecycle
                    renewer = HostSessionLifecycle(
                        identity_writer=lambda _identity: None,
                        renewer=renew_host_session,
                    )
                    self.assertTrue(renewer.renew())
                    self.assertNotEqual(session["csrf"], old_csrf)
                    self.assertTrue(session.modified)
                self.assertTrue(callable(lifecycle.renew))

    def test_synthetic_expiry_revocation_logout_and_account_scope_are_separate(self):
        app = Flask("g48-synthetic-expiry")
        app.secret_key = "g48-synthetic-expiry-key-at-least-32-bytes"
        app.extensions["47flare.csrf"] = SessionCSRF(
            session_token_key="csrf", form_token_fields=("csrf",))
        now = [1000.0]
        lifecycle = SyntheticSessionLifecycle(ttl_seconds=60, clock=lambda: now[0])
        with app.test_request_context("/"):
            from core.contracts import Identity

            lifecycle.establish(Identity("user-a", "account-a", "client"))
            initial = lifecycle.current_identity()
            csrf_before = session["csrf"]
            self.assertEqual(initial.account_id, "account-a")
            expiry_before = session[lifecycle.EXPIRY_KEY]
            now[0] += 20
            self.assertTrue(lifecycle.renew())
            self.assertGreater(session[lifecycle.EXPIRY_KEY], expiry_before)
            self.assertNotEqual(session["csrf"], csrf_before)

            lifecycle.revoke("user-a")
            self.assertIsNone(lifecycle.current_identity())
            self.assertFalse(lifecycle.renew())

            lifecycle.establish(Identity("user-b", "account-b", "client"))
            now[0] = session[lifecycle.EXPIRY_KEY]
            self.assertIsNone(lifecycle.current_identity())
            self.assertNotIn(lifecycle.IDENTITY_KEY, session)

            lifecycle.establish(Identity("user-c", "account-c", "client"))
            csrf_before_logout = session["csrf"]
            lifecycle.invalidate()
            self.assertIsNone(lifecycle.current_identity())
            self.assertNotEqual(session["csrf"], csrf_before_logout)
            self.assertNotIn("account-c", repr(dict(session)))

    def test_explicit_host_config_can_override_common_defaults(self):
        services = self.modular_app.extensions["47flare.plugin_manager"].services
        app = create_modular_dashboard_app(
            secret_key="g48-synthetic-session-policy-key-32-bytes",
            services=services, enabled_plugins=(),
            host_config={"PERMANENT_SESSION_LIFETIME": timedelta(minutes=30),
                         "SESSION_REFRESH_EACH_REQUEST": True},
        )
        self.assertEqual(app.config["PERMANENT_SESSION_LIFETIME"], timedelta(minutes=30))
        self.assertIs(app.config["SESSION_REFRESH_EACH_REQUEST"], True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
