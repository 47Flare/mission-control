"""Contracts for shared host lifecycle and the injected Authlib provider."""
import unittest
from urllib.parse import parse_qs, urlsplit

from flask import Flask, redirect, session

from core.authlib_google import AuthlibGoogleProvider
from core.contracts import Identity
from core.oauth import (CoreOAuthFlow, OAuthConfiguration, SessionOAuthStateStore,
                        VerifiedOAuthIdentity)
from core.session_lifecycle import HostSessionLifecycle


class _Remote:
    def __init__(self):
        self.calls = []

    def authorize_redirect(self, uri, **kwargs):
        self.calls.append(("start", uri, kwargs))
        self.nonce = kwargs["nonce"]
        return redirect("https://provider.invalid/auth?state=" + kwargs["state"])

    def authorize_access_token(self, **kwargs):
        self.calls.append(("callback", kwargs))
        return {"id_token": "synthetic-signed-id-token",
                "userinfo": {"iss": "https://issuer.invalid", "sub": "synthetic-user",
                             "aud": "synthetic-client", "nonce": self.nonce,
                             "email_verified": True}}


class CoreHostAdapterTests(unittest.TestCase):
    def test_host_lifecycle_writes_canonical_identity_and_rotates_csrf(self):
        app = Flask("synthetic-host-lifecycle")
        app.secret_key = "synthetic-host-lifecycle-key-at-least-32-bytes"

        def write(identity):
            session.clear()
            session["admin_sub" if identity.role == "superadmin" else "user_id"] = identity.subject_id

        lifecycle = HostSessionLifecycle(identity_writer=write)
        with app.test_request_context("/"):
            session["csrf"] = "old"
            lifecycle.establish(Identity("synthetic-admin", None, "superadmin"))
            self.assertEqual(session["admin_sub"], "synthetic-admin")
            self.assertNotEqual(session["csrf"], "old")
            lifecycle.invalidate()
            self.assertNotIn("admin_sub", session)
            self.assertTrue(session["csrf"])

    def test_establish_restores_session_when_host_writer_fails(self):
        app = Flask("synthetic-host-lifecycle-failure")
        app.secret_key = "synthetic-host-lifecycle-key-at-least-32-bytes"
        lifecycle = HostSessionLifecycle(identity_writer=lambda _identity: (_ for _ in ()).throw(
            RuntimeError("synthetic failure")))
        with app.test_request_context("/"):
            session.update(user_id="before", csrf="synthetic-csrf")
            with self.assertRaises(RuntimeError):
                lifecycle.establish(Identity("after", None, "client"))
            self.assertEqual(session.get("user_id"), "before")
            self.assertEqual(session.get("csrf"), "synthetic-csrf")

    def test_renew_restores_session_if_csrf_rotation_fails(self):
        app = Flask("synthetic-host-renew-failure")
        app.secret_key = "synthetic-host-lifecycle-key-at-least-32-bytes"

        class BrokenCSRF:
            def rotate(self):
                raise RuntimeError("synthetic csrf failure")

        app.extensions["47flare.csrf"] = BrokenCSRF()
        lifecycle = HostSessionLifecycle(identity_writer=lambda _identity: None,
                                         renewer=lambda: session.update(renewed=True) or True)
        with app.test_request_context("/"):
            session.update(user_id="before", csrf="old")
            with self.assertRaises(RuntimeError):
                lifecycle.renew()
            self.assertEqual(dict(session), {"user_id": "before", "csrf": "old"})

    def test_injected_authlib_adapter_runs_only_synthetic_protocol_calls(self):
        remote = _Remote()
        provider = AuthlibGoogleProvider(remote)
        self.assertEqual(remote.calls, [])
        app = Flask("synthetic-authlib-adapter")
        app.secret_key = "synthetic-host-lifecycle-key-at-least-32-bytes"
        lifecycle = HostSessionLifecycle(identity_writer=lambda identity: session.update(
            user_id=identity.subject_id))
        remote.nonce = None
        config = OAuthConfiguration("https://issuer.invalid", "synthetic-client",
                                    "https://dashboard.invalid/callback")
        flow = CoreOAuthFlow(
            configuration=config,
            provider=provider,
            identity_resolver=lambda verified: Identity(verified.subject_id, None, "client"),
            state_store=SessionOAuthStateStore(), sessions=lifecycle,
            identity_service=type("IdentityService", (), {"current_identity": lambda _self: None})(),
            audit=type("Audit", (), {"emit": lambda *_args: None})(),
        )
        with app.test_request_context("/"):
            url = flow.start()
            state = parse_qs(urlsplit(url).query)["state"][0]
            remote.nonce = session[SessionOAuthStateStore.KEY]["nonce"]
            saved_session = dict(session)
        with app.test_request_context(
                "/auth/callback?state=" + state + "&code=synthetic-code"):
            session.update(saved_session)
            identity = flow.callback(state=state, code="synthetic-code")
            self.assertEqual(identity.subject_id, "synthetic-user")
            self.assertEqual(session["user_id"], "synthetic-user")
        self.assertEqual([item[0] for item in remote.calls], ["start", "callback"])
        callback_kwargs = remote.calls[-1][1]
        self.assertNotIn("code", callback_kwargs)
        self.assertIn("claims_options", callback_kwargs)

    def test_authlib_adapter_rejects_code_not_bound_to_request(self):
        remote = _Remote()
        provider = AuthlibGoogleProvider(remote)
        config = OAuthConfiguration("https://issuer.invalid", "synthetic-client",
                                    "https://dashboard.invalid/callback")
        app = Flask("synthetic-authlib-code-binding")
        with app.test_request_context("/auth/callback?code=code-from-request"):
            with self.assertRaisesRegex(ValueError, "does not match callback request"):
                provider.exchange_and_validate("different-code", config, "n" * 32)
        self.assertEqual(remote.calls, [])

    def test_authlib_adapter_rejects_invalid_remote_shape(self):
        with self.assertRaisesRegex(ValueError, "authorize_redirect"):
            AuthlibGoogleProvider(object())

    def test_authlib_adapter_rejects_unverified_claims_without_id_token(self):
        class UnverifiedRemote(_Remote):
            def authorize_access_token(self, **kwargs):
                return {"userinfo": {"iss": "https://issuer.invalid",
                                      "sub": "attacker", "nonce": "n" * 32,
                                      "aud": "synthetic-client",
                                      "email_verified": True}}

        provider = AuthlibGoogleProvider(UnverifiedRemote())
        config = OAuthConfiguration("https://issuer.invalid", "synthetic-client",
                                    "https://dashboard.invalid/callback")
        app = Flask("synthetic-authlib-unverified-claims")
        with app.test_request_context("/?code=synthetic-code"):
            with self.assertRaisesRegex(ValueError, "validated identity claims"):
                provider.exchange_and_validate("synthetic-code", config, "n" * 32)

    def test_authlib_adapter_rejects_wrong_audience(self):
        class WrongAudienceRemote(_Remote):
            def authorize_access_token(self, **kwargs):
                return {"id_token": "synthetic", "userinfo": {
                    "iss": "https://issuer.invalid", "sub": "attacker",
                    "aud": "another-client", "nonce": "n" * 32,
                    "email_verified": True}}

        provider = AuthlibGoogleProvider(WrongAudienceRemote())
        config = OAuthConfiguration("https://issuer.invalid", "synthetic-client",
                                    "https://dashboard.invalid/callback")
        app = Flask("synthetic-authlib-wrong-audience")
        with app.test_request_context("/?code=synthetic-code"):
            with self.assertRaisesRegex(ValueError, "invalid identity claims"):
                provider.exchange_and_validate("synthetic-code", config, "n" * 32)

    def test_legacy_and_lab_lifecycles_reuse_the_shared_transition_methods(self):
        from core.lab_auth import LabSessionLifecycle
        from core.legacy_adapters import LegacySessionLifecycle

        self.assertIs(LegacySessionLifecycle.establish, HostSessionLifecycle.establish)
        self.assertIs(LabSessionLifecycle.establish, HostSessionLifecycle.establish)
        self.assertIs(LegacySessionLifecycle.invalidate, HostSessionLifecycle.invalidate)
        self.assertIs(LabSessionLifecycle.invalidate, HostSessionLifecycle.invalidate)


if __name__ == "__main__":
    unittest.main(verbosity=2)

