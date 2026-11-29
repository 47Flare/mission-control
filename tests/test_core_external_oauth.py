"""Security journeys for the Core OAuth boundary and external MCP adapter."""
from __future__ import annotations

from hashlib import sha256
import re
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import parse_qs, urlsplit

from flask import Flask

from core.contracts import AuthorizationDecision, Identity
from core.external_oauth import OAuthStore, register_external_oauth


class _IdentityService:
    def __init__(self):
        self.identity = Identity("user-1", None, "client", True)
    def current_identity(self):
        return self.identity


class _Store:
    def __init__(self):
        self.allowed = True
        self.session_valid = True

    def client_contexts(self, subject):
        return ([{"account_id": "account-a", "name": "Account A"},
                 {"account_id": "account-b", "name": "Account B"}]
                if subject == "user-1" else [])

    def client_identity(self, subject, version, account_id=None):
        return subject if subject == "user-1" and version == 4 else None

    def validate_client_session_hash(self, subject, version, session_hash, *, max_age_seconds=None):
        return (subject == "user-1" and version == 4 and self.session_valid
                and re.fullmatch(r"[0-9a-f]{64}", session_hash or "") is not None)

    def account_is_active(self, account_id):
        return account_id in {"account-a", "account-b"}

    def resource_services_for_account(self, account_id):
        if not self.account_is_active(account_id):
            return []
        return [{"id": "service-a", "name": "Service A", "service_type": "hosting",
                 "plugin_id": "hosting", "status": "active", "catalog_status": "active"}]

    def has_permission(self, subject, account_id, permission, resource_id=None):
        return (self.allowed and subject == "user-1" and account_id == "account-a"
                and permission == "servers:view")

    def permission_details_for_user(self, account_id, subject, capabilities):
        return [{"capability": cap, "effective": self.has_permission(
            subject, account_id, cap)} for cap in capabilities]


class _AuthStore:
    def __init__(self): self.admin_version = None
    def get_active_admin(self, subject):
        return ({"admin_id": subject, "role": "superadmin",
                 "session_version": self.admin_version}
                if subject == "admin-1" and self.admin_version else None)


class _LocalAuthorization:
    def __init__(self): self.allow_admin = False
    def authorize_admin_subject(self, subject_id, session_version, request):
        return AuthorizationDecision(self.allow_admin and subject_id == "admin-1"
            and session_version == 7 and request.permission == "admin:accounts:view",
            "admin_only")


class _AccountDirectory:
    def __init__(self): self.accounts = []
    def for_plugin(self, plugin_id, permissions=()):
        accounts = self.accounts
        class Directory:
            def list_active(self):
                return list(accounts)
        return Directory()


class _Registry:
    def for_plugin(self, plugin_id, manifest, **kwargs):
        class View:
            _readable_types = frozenset(kwargs["readable_types"])
            _permissions = frozenset(manifest.permissions)

            def discover(self, resource_type, *, permission, context=None):
                identity = kwargs["identity"].current_identity()
                if identity.role == "superadmin":
                    permission = "admin:accounts:view"
                decision = kwargs["authorization"].authorize(type("Request", (), {
                    "identity": identity, "permission": permission,
                    "client": context, "resource_id": None,
                    "resource_type": resource_type})())
                if not decision.allowed:
                    return ()
                return (type("Resource", (), {"id": "resource-a", "type": resource_type,
                    "account_id": context.access_account_id, "provider_id": "hosting",
                    "service_id": "service-a", "status": "active", "metadata": {},
                    "revision": 1})(),)
        return View()


class _Audit:
    def __init__(self): self.events = []
    def emit(self, event, fields): self.events.append((event, dict(fields)))


class CoreExternalOAuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.root = self.temp.name
        self.store = _Store()
        self.audit = _Audit()
        self.identity_service = _IdentityService()
        self.auth_store = _AuthStore()
        self.local_authorization = _LocalAuthorization()
        self.account_directory = _AccountDirectory()
        self.app = Flask(__name__)
        self.app.secret_key = "test-only-cookie-secret"
        self.app.testing = True
        self.adapter = register_external_oauth(
            self.app, root=self.root, issuer="https://core.test",
            rate_key=b"r" * 32, introspection_secret="i" * 40,
            identity_service=self.identity_service, sessions=object(), store=self.store,
            auth_store=self.auth_store, local_authorization=self.local_authorization,
            plugin_manager=type("Manager", (), {"sources": {}, "states": {},
                "permissions": {"servers:view"}})(), resource_registry=_Registry(),
            account_directory=self.account_directory, account_context=object(), audit=self.audit)
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session["standalone_client_version"] = 4
            session["standalone_client_session_id"] = "s" * 48

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def _challenge(verifier):
        import base64
        return base64.urlsafe_b64encode(sha256(verifier.encode("ascii")).digest()).decode().rstrip("=")

    def _authorize(self, redirect_uri, challenge, *, account_id="account-a",
                   account_ids=None):
        client = self.client.post("/oauth/register", json={
            "client_name": "Interop Test", "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]})
        self.assertEqual(client.status_code, 201)
        client_id = client.json["client_id"]
        query = {"response_type": "code", "client_id": client_id,
                 "redirect_uri": redirect_uri, "scope": "mcp:read", "state": "state-123",
                 "code_challenge": challenge, "code_challenge_method": "S256",
                 "resource": "https://core.test/mcp"}
        authorize = self.client.get("/oauth/authorize", query_string=query)
        self.assertEqual(authorize.status_code, 200)
        match = re.search(rb'name=csrf value="([^"]+)"', authorize.data)
        self.assertIsNotNone(match, authorize.get_data(as_text=True))
        form = dict(query, csrf=match.group(1).decode(), decision="allow",
                    account_id=account_ids or [account_id])
        consent = self.client.post("/oauth/authorize", data=form)
        self.assertEqual(consent.status_code, 302)
        callback = parse_qs(urlsplit(consent.headers["Location"]).query)
        self.assertEqual(callback.get("state"), ["state-123"])
        return client_id, callback["code"][0]

    def _token(self, client_id, code, verifier):
        response = self.client.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": client_id,
            "code": code, "redirect_uri": "http://127.0.0.1/callback",
            "code_verifier": verifier, "resource": "https://core.test/mcp"})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        return response.json

    def test_authlib_pkce_rotation_live_authorization_isolation_and_revoke(self):
        verifier = "v" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
                                          self._challenge(verifier))
        tokens = self._token(client_id, code, verifier)
        self.assertTrue(tokens["access_token"])
        self.assertTrue(tokens["refresh_token"])
        self.assertEqual(tokens["token_type"].lower(), "bearer")

        with open(self.root + "/external-oauth.sqlite3", "rb") as database:
            raw_db = database.read()
        self.assertNotIn(tokens["access_token"].encode(), raw_db)
        self.assertNotIn(tokens["refresh_token"].encode(), raw_db)

        identity = self.client.post("/oauth/mcp/v1/tools/current_identity",
            headers={"Authorization": "Bearer " + tokens["access_token"]}, json={})
        self.assertEqual(identity.status_code, 200)
        self.assertEqual(identity.json["account_ids"], ["account-a"])

        denied = self.client.post("/oauth/mcp/v1/tools/available_services",
            headers={"Authorization": "Bearer " + tokens["access_token"]},
            json={"account_id": "account-b"})
        self.assertEqual(denied.status_code, 403)
        resources = self.client.post("/oauth/mcp/v1/tools/authorized_resources",
            headers={"Authorization": "Bearer " + tokens["access_token"]},
            json={"account_id": "account-a", "resource_type": "core.server",
                  "permission": "servers:view"})
        self.assertEqual(resources.status_code, 200)
        self.assertEqual(resources.json[0]["account_id"], "account-a")
        accounts = self.client.post("/oauth/mcp/v1/tools/available_accounts",
            headers={"Authorization": "Bearer " + tokens["access_token"]}, json={})
        self.assertEqual(accounts.json, [{"account_id": "account-a", "name": "Account A"}])

        self.store.allowed = False
        services = self.client.post("/oauth/mcp/v1/tools/available_services",
            headers={"Authorization": "Bearer " + tokens["access_token"]},
            json={"account_id": "account-a"})
        self.assertEqual(services.status_code, 200)
        self.assertEqual(services.json, [])
        self.store.allowed = True

        refresh = self.client.post("/oauth/token", data={
            "grant_type": "refresh_token", "client_id": client_id,
            "refresh_token": tokens["refresh_token"]})
        self.assertEqual(refresh.status_code, 200, refresh.get_data(as_text=True))
        self.assertNotEqual(refresh.json["refresh_token"], tokens["refresh_token"])

        reuse = self.client.post("/oauth/token", data={
            "grant_type": "refresh_token", "client_id": client_id,
            "refresh_token": tokens["refresh_token"]})
        self.assertEqual(reuse.status_code, 400)
        after_reuse = self.client.post("/oauth/mcp/v1/tools/current_identity",
            headers={"Authorization": "Bearer " + refresh.json["access_token"]}, json={})
        self.assertEqual(after_reuse.status_code, 401)

    def test_multiple_account_consent_and_client_logout_take_effect(self):
        verifier = "m" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a", "account-b"])
        tokens = self._token(client_id, code, verifier)
        accounts = self.client.post("/oauth/mcp/v1/tools/available_accounts",
            headers={"Authorization": "Bearer " + tokens["access_token"]}, json={})
        self.assertEqual({item["account_id"] for item in accounts.json},
                         {"account-a", "account-b"})
        account_b = self.client.post("/oauth/mcp/v1/tools/available_services",
            headers={"Authorization": "Bearer " + tokens["access_token"]},
            json={"account_id": "account-b"})
        self.assertEqual(account_b.json, [])
        self.store.session_valid = False
        logged_out = self.client.post("/oauth/mcp/v1/tools/current_identity",
            headers={"Authorization": "Bearer " + tokens["access_token"]}, json={})
        self.assertEqual(logged_out.status_code, 401)

    def test_superadmin_must_explicitly_consent_to_account_context(self):
        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        self.local_authorization.allow_admin = True
        self.account_directory.accounts = [
            {"id": "account-a", "name": "Account A"},
            {"id": "account-b", "name": "Account B"}]
        verifier = "p" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a"])
        tokens = self._token(client_id, code, verifier)
        identity = self.client.post("/oauth/mcp/v1/tools/current_identity",
            headers={"Authorization": "Bearer " + tokens["access_token"]}, json={})
        self.assertEqual(identity.status_code, 200)
        self.assertEqual(identity.json["role"], "superadmin")
        services = self.client.post("/oauth/mcp/v1/tools/available_services",
            headers={"Authorization": "Bearer " + tokens["access_token"]},
            json={"account_id": "account-a"})
        self.assertEqual(services.status_code, 200)
        denied = self.client.post("/oauth/mcp/v1/tools/available_services",
            headers={"Authorization": "Bearer " + tokens["access_token"]},
            json={"account_id": "account-b"})
        self.assertEqual(denied.status_code, 403)

    def test_bad_pkce_scope_and_unregistered_redirect_are_rejected(self):
        with self.assertRaises(ValueError):
            OAuthStore(__import__("pathlib").Path(self.root) / "bad.sqlite3",
                       rate_key=b"r" * 32).create_client("Bad", ["https://evil.test/cb"] * 2)
        verifier = "x" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
                                          self._challenge(verifier))
        response = self.client.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": client_id,
            "code": code, "redirect_uri": "http://127.0.0.1/callback",
            "code_verifier": "y" * 48})
        self.assertEqual(response.status_code, 400)

        bad = self.client.post("/oauth/register", json={
            "client_name": "Bad Redirect", "redirect_uris": ["https://evil.test/callback"]})
        self.assertEqual(bad.status_code, 201)
        invalid_authorize = self.client.get("/oauth/authorize", query_string={
            "response_type": "code", "client_id": bad.json["client_id"],
            "redirect_uri": "https://other.test/callback", "scope": "mcp:read",
            "code_challenge": self._challenge(verifier), "code_challenge_method": "S256"})
        self.assertEqual(invalid_authorize.status_code, 400)

        wrong_resource = self.client.get("/oauth/authorize", query_string={
            "response_type": "code", "client_id": client_id,
            "redirect_uri": "http://127.0.0.1/callback", "scope": "mcp:read",
            "code_challenge": self._challenge(verifier), "code_challenge_method": "S256",
            "resource": "https://other.test/mcp"})
        self.assertEqual(wrong_resource.status_code, 400)

    def test_metadata_introspection_and_revocation_are_private_and_immediate(self):
        metadata = self.client.get("/.well-known/oauth-authorization-server")
        self.assertEqual(metadata.status_code, 200)
        self.assertEqual(metadata.json["code_challenge_methods_supported"], ["S256"])
        self.assertNotIn("plain", metadata.json["code_challenge_methods_supported"])
        wrong = self.client.post("/oauth/introspect", data={"token": "unknown"})
        self.assertEqual(wrong.status_code, 401)

        verifier = "z" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
                                          self._challenge(verifier))
        tokens = self._token(client_id, code, verifier)
        active = self.client.post("/oauth/introspect", data={"token": tokens["access_token"]},
            headers={"Authorization": "Bearer " + "i" * 40})
        self.assertTrue(active.json["active"])
        self.client.post("/oauth/revoke", data={"client_id": client_id,
                                                "token": tokens["access_token"]})
        inactive = self.client.post("/oauth/introspect", data={"token": tokens["access_token"]},
            headers={"Authorization": "Bearer " + "i" * 40})
        self.assertFalse(inactive.json["active"])


if __name__ == "__main__":
    unittest.main()
