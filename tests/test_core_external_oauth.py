"""Security journeys for the Core OAuth boundary and external MCP adapter."""
from __future__ import annotations

from hashlib import sha256
import re
import sqlite3
import threading
import time
from tempfile import TemporaryDirectory
from pathlib import Path
import unittest
import warnings
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

from flask import Flask, Response, request

from core.account_directory import OAuthAccountResolver
from core.assistant_actions import ActionDenied, ConfirmationBinding
from core.authorization_coordinator import CoreAuthorizationCoordinator
from core.contracts import (AuthorizationDecision, AuthorizationRequest,
                            ClientContext, Identity)
from core.external_oauth import (MCPReadAdapter, OAuthStore,
                                 _oauth_flow_correlation_id,
                                 _safe_authorization_response_fields,
                                 register_external_oauth)
from core.dashboard_shell import install_modular_dashboard_shell
from core.local_auth import _LocalAuthorization as CoreLocalAuthorization


class _IdentityService:
    def __init__(self):
        self.identity = Identity("user-1", None, "client", True)
    def current_identity(self):
        return self.identity


class _Store:
    def __init__(self):
        self.allowed = True
        self.session_valid = True
        self.inactive_accounts = set()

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
        return (account_id in {"account-a", "account-b"}
                and account_id not in self.inactive_accounts)

    def active_account_matches_exact(self, name):
        rows = {
            "Patricia Example": ({"id": "account-a", "name": name},),
            "Destination Example": ({"id": "account-b", "name": name},),
            "Duplicate Example": (
                {"id": "account-a", "name": name},
                {"id": "account-b", "name": name}),
        }
        return rows.get(name, ())

    def active_account_target_summary(self, account_id):
        rows = {"account-a": {"id": "account-a", "name": "Patricia Example",
                              "revision": "account-rev-a"},
                "account-b": {"id": "account-b", "name": "Destination Example",
                              "revision": "account-rev-b"}}
        return dict(rows[account_id]) if self.account_is_active(account_id) else None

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


class _AdminRowWithoutGet(dict):
    """Match sqlite3.Row's indexed access and catch dict-only assumptions."""
    def get(self, *_args, **_kwargs):
        raise AssertionError("sqlite_admin_row_has_no_get")


class _AdminCoreAuthorization:
    def __init__(self, auth_store): self.auth_store = auth_store
    def authorize(self, request_):
        identity = request_.identity
        allowed = (request_.permission == "admin:core" and identity.role == "superadmin"
                   and identity.authenticated is True
                   and self.auth_store.get_active_admin(identity.subject_id) is not None)
        return AuthorizationDecision(allowed, "admin_only")


class _TestCsrf:
    def token(self): return "synthetic-csrf-token"
    def validate_current_request(self):
        return request.form.get("csrf") == self.token()


class _LocalAuthorization:
    def __init__(self):
        self.allow_admin = False
        self.allowed_admin_accounts = {"account-a", "account-b"}
    def authorize_admin_subject(self, subject_id, session_version, request):
        return AuthorizationDecision(self.allow_admin and subject_id == "admin-1"
            and session_version == 7 and request.permission in {
                "admin:accounts:view", "admin:resources:authorize", "servers:view"}
            and (getattr(getattr(request, "client", None), "access_account_id", None) is None
                 or getattr(request.client, "access_account_id", None)
                 in self.allowed_admin_accounts),
            "admin_only")


class _AccountDirectory:
    def __init__(self):
        self.accounts = []
        self.fail_list_active = False
        self.list_active_calls = 0

    def active_summary(self, account_id):
        return next((row for row in self.accounts
                     if row.get("id", row.get("account_id")) == account_id), None)

    def for_plugin(self, plugin_id, permissions=()):
        accounts = self.accounts
        directory = self
        class Directory:
            def list_active(self):
                directory.list_active_calls += 1
                if directory.fail_list_active:
                    raise PermissionError("superadmin_required")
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

            def get(self, resource_id, *, permission, context=None):
                if resource_id != "db-a" or context is None:
                    return None
                identity = kwargs["identity"].current_identity()
                decision = kwargs["authorization"].authorize(type("Request", (), {
                    "identity": identity, "permission": permission,
                    "client": context, "resource_id": resource_id,
                    "resource_type": "database"})())
                if not decision.allowed:
                    return None
                return type("Resource", (), {"id": "db-a", "type": "database",
                    "account_id": "account-a", "provider_id": "fixture",
                    "service_id": "fixture-service-a", "status": "active",
                    "metadata": {"name": "synthetic-db"}, "revision": 1})()
        return View()


class _Audit:
    def __init__(self): self.events = []
    def emit(self, event, fields): self.events.append((event, dict(fields)))


class _MemoryClientStorage:
    def __init__(self):
        self.tokens = None
        self.client_info = None

    async def get_tokens(self): return self.tokens
    async def set_tokens(self, tokens): self.tokens = tokens
    async def get_client_info(self): return self.client_info
    async def set_client_info(self, client_info): self.client_info = client_info


class CoreExternalOAuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.root = self.temp.name
        self.authorization_coordinator = CoreAuthorizationCoordinator(
            Path(self.root) / "authorization-coordinator.sqlite3")
        self.store = _Store()
        self.audit = _Audit()
        self.identity_service = _IdentityService()
        self.auth_store = _AuthStore()
        self.local_authorization = _LocalAuthorization()
        self.account_directory = _AccountDirectory()
        self.oauth_account_resolver = OAuthAccountResolver(
            self.local_authorization, self.account_directory.active_summary,
            self.store.account_is_active)
        self.app = Flask(__name__)
        self.app.secret_key = "test-only-cookie-secret"
        self.app.testing = True
        manager = type("Manager", (), {"sources": {}, "states": {},
            "permissions": {"servers:view"}})()
        manager.services = type("Services", (), {
            "identity": self.identity_service,
            "authorization": _AdminCoreAuthorization(self.auth_store)})()
        self.app.extensions["47flare.plugin_manager"] = manager
        self.adapter = register_external_oauth(
            self.app, root=self.root, issuer="https://core.test",
            rate_key=b"r" * 32, introspection_secret="i" * 40,
            identity_service=self.identity_service, sessions=object(), store=self.store,
            auth_store=self.auth_store, local_authorization=self.local_authorization,
            plugin_manager=manager, resource_registry=_Registry(),
            account_directory=self.account_directory,
            oauth_account_resolver=self.oauth_account_resolver,
            account_context=self._account_context, audit=self.audit,
            csrf=_TestCsrf(),
            authorization_coordinator=self.authorization_coordinator)
        install_modular_dashboard_shell(self.app)

        @self.app.get("/test/unrelated")
        def unrelated_page():
            return "ok"

        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session["standalone_client_version"] = 4
            session["standalone_client_session_id"] = "s" * 48

    def tearDown(self):
        self.temp.cleanup()

    def _account_context(self, account_id):
        if (self.store.account_is_active(account_id)
                and self.local_authorization.allow_admin
                and account_id in self.local_authorization.allowed_admin_accounts):
            return ClientContext(account_id, account_id, delegated=True)
        return None

    @staticmethod
    def _resource_source(name, resource_types, readable_types=(),
                         resource_relations=(), readable_relations=()):
        from types import SimpleNamespace
        return SimpleNamespace(
            manifest=SimpleNamespace(
                name=name, resource_types=tuple(resource_types),
                resource_relations=tuple(resource_relations),
                permissions=(name + ":view",), services=()),
            resource_read_types=tuple(readable_types),
            resource_read_relations=tuple(readable_relations))

    def test_mcp_registry_ignores_unapproved_provider_type_declarations(self):
        from types import SimpleNamespace

        class Registry:
            def for_plugin(self, plugin_id, manifest, **kwargs):
                self.manifest = manifest
                self.kwargs = kwargs
                return object()

        registry = Registry()
        manager = SimpleNamespace(
            sources={
                "servers-manager": self._resource_source("servers-manager", ({
                    "id": "database", "version": "1.0.0",
                    "metadata": {"name": "string"}},)),
                "sql-manager": self._resource_source("sql-manager", ({
                    "id": "database", "version": "1.0.0",
                    "metadata": {"database_name": "string", "server_id": "string"}},),
                    readable_types=("database",)),
            },
            states={"servers-manager": "enabled", "sql-manager": "enabled"})
        adapter = MCPReadAdapter.__new__(MCPReadAdapter)
        adapter.plugin_manager = manager
        adapter.resource_registry = registry
        adapter.identity_service = object()
        adapter.client_context = object()
        adapter.authorization = object()
        adapter._resolve_admin_context = lambda _account_id: None

        adapter._resource_view()

        self.assertEqual(registry.kwargs["readable_types"], ("database",))
        self.assertEqual(len(registry.manifest.resource_types), 1)
        self.assertEqual(registry.manifest.resource_types[0]["metadata"], {
            "database_name": "string", "server_id": "string"})

    def test_mcp_registry_keeps_rejecting_conflicting_readable_types(self):
        from types import SimpleNamespace

        manager = SimpleNamespace(sources={
            "provider-a": self._resource_source("provider-a", ({
                "id": "shared.resource", "version": "1.0.0",
                "metadata": {"name": "string"}},), readable_types=("shared.resource",)),
            "provider-b": self._resource_source("provider-b", ({
                "id": "shared.resource", "version": "1.0.0",
                "metadata": {"label": "string"}},), readable_types=("shared.resource",)),
        }, states={"provider-a": "enabled", "provider-b": "enabled"})
        adapter = MCPReadAdapter.__new__(MCPReadAdapter)
        adapter.plugin_manager = manager

        with self.assertRaisesRegex(RuntimeError, "mcp_resource_type_conflict"):
            adapter._resource_view()

    def test_action_registry_view_uses_only_consumer_host_read_scopes(self):
        from types import SimpleNamespace

        class Registry:
            def for_plugin(self, plugin_id, manifest, **kwargs):
                self.plugin_id = plugin_id
                self.manifest = manifest
                self.kwargs = kwargs
                return object()

        site = {"id": "site", "version": "1.0.0",
                "metadata": {"name": "string"}}
        archive = {"id": "backup.archive", "version": "1.0.0",
                   "metadata": {"name": "string"}}
        consumer = self._resource_source(
            "backup-manager", (archive,), readable_types=("site",))
        provider = self._resource_source(
            "servers-manager", (site, {"id": "database", "version": "1.0.0",
                "metadata": {"database_name": "string"}}))
        manager = SimpleNamespace(
            sources={"backup-manager": consumer, "servers-manager": provider},
            states={"backup-manager": "enabled", "servers-manager": "enabled"})
        registry = Registry()
        adapter = MCPReadAdapter.__new__(MCPReadAdapter)
        adapter.plugin_manager = manager
        adapter.resource_registry = registry
        adapter.identity_service = object()
        adapter.client_context = object()
        adapter.authorization = object()
        adapter._resolve_admin_context = lambda _account_id: None

        adapter._action_resource_view(SimpleNamespace(
            id="backup-manager.archives.create", resource_type="site"))

        self.assertEqual(registry.plugin_id, "backup-manager")
        self.assertEqual(registry.kwargs["readable_types"], ("site",))
        self.assertEqual(registry.kwargs["readable_providers"], None)
        self.assertEqual(registry.kwargs["readable_relations"], ())
        self.assertEqual({item["id"] for item in registry.manifest.resource_types},
                         {"site"})
        self.assertEqual({item["id"] for item in registry.manifest.resource_relations},
                         set())
        self.assertEqual(registry.manifest.permissions, ("backup-manager:view",))

    def test_action_registry_view_fails_closed_for_missing_or_conflicting_host_schema(self):
        from types import SimpleNamespace

        class Registry:
            def for_plugin(self, *_args, **_kwargs):
                raise AssertionError("must not construct an incomplete view")

        consumer = self._resource_source(
            "backup-manager", (), readable_types=("site",))
        missing_manager = SimpleNamespace(
            sources={"backup-manager": consumer},
            states={"backup-manager": "enabled"})
        adapter = MCPReadAdapter.__new__(MCPReadAdapter)
        adapter.plugin_manager = missing_manager
        adapter.resource_registry = Registry()
        with self.assertRaisesRegex(
                RuntimeError, "assistant_action_resource_schema_unavailable"):
            adapter._action_resource_view(SimpleNamespace(
                id="backup-manager.archives.create", resource_type="site"))

        denied_consumer = self._resource_source("backup-manager", (), readable_types=())
        adapter.plugin_manager = SimpleNamespace(
            sources={"backup-manager": denied_consumer,
                     "provider": self._resource_source("provider", ({
                         "id": "site", "version": "1.0.0",
                         "metadata": {"name": "string"}},))},
            states={"backup-manager": "enabled", "provider": "enabled"})
        with self.assertRaisesRegex(
                RuntimeError, "assistant_action_resource_type_not_approved"):
            adapter._action_resource_view(SimpleNamespace(
                id="backup-manager.archives.create", resource_type="site"))

        consumer = self._resource_source("backup-manager", (), readable_types=("site",))
        provider_a = self._resource_source("provider-a", ({
            "id": "site", "version": "1.0.0", "metadata": {"name": "string"}},))
        provider_b = self._resource_source("provider-b", ({
            "id": "site", "version": "1.0.0", "metadata": {"label": "string"}},))
        conflict_manager = SimpleNamespace(
            sources={"backup-manager": consumer, "provider-a": provider_a,
                     "provider-b": provider_b},
            states={"backup-manager": "enabled", "provider-a": "enabled",
                    "provider-b": "enabled"})
        adapter.plugin_manager = conflict_manager
        with self.assertRaisesRegex(RuntimeError, "mcp_resource_type_conflict"):
            adapter._action_resource_view(SimpleNamespace(
                id="backup-manager.archives.create", resource_type="site"))

    def test_action_registry_view_restricts_manifest_only_type_to_own_provider(self):
        from types import SimpleNamespace

        class Registry:
            def for_plugin(self, _plugin_id, manifest, **kwargs):
                self.manifest = manifest
                self.kwargs = kwargs
                return object()

        consumer = self._resource_source("backup-manager", ({
            "id": "site", "version": "1.0.0", "metadata": {"name": "string"}},))
        provider = self._resource_source("servers-manager", ({
            "id": "site", "version": "1.0.0", "metadata": {"label": "string"}},))
        adapter = MCPReadAdapter.__new__(MCPReadAdapter)
        adapter.plugin_manager = SimpleNamespace(
            sources={"backup-manager": consumer, "servers-manager": provider},
            states={"backup-manager": "enabled", "servers-manager": "enabled"})
        adapter.resource_registry = Registry()
        adapter.identity_service = object()
        adapter.client_context = object()
        adapter.authorization = object()
        adapter._resolve_admin_context = lambda _account_id: None

        adapter._action_resource_view(SimpleNamespace(
            id="backup-manager.site.inspect", resource_type="site"))
        self.assertEqual(adapter.resource_registry.kwargs["readable_providers"],
                         ("backup-manager",))
        self.assertEqual(adapter.resource_registry.manifest.resource_types[0]["metadata"],
                         {"name": "string"})

    def test_action_registry_view_host_approval_allows_cross_provider_type(self):
        from types import SimpleNamespace

        class Registry:
            def for_plugin(self, _plugin_id, _manifest, **kwargs):
                self.kwargs = kwargs
                return object()

        consumer = self._resource_source("backup-manager", ())
        consumer.resource_read_types = ("site",)
        provider = self._resource_source("servers-manager", ({
            "id": "site", "version": "1.0.0", "metadata": {"name": "string"}},))
        adapter = MCPReadAdapter.__new__(MCPReadAdapter)
        adapter.plugin_manager = SimpleNamespace(
            sources={"backup-manager": consumer, "servers-manager": provider},
            states={"backup-manager": "enabled", "servers-manager": "enabled"})
        adapter.resource_registry = Registry()
        adapter.identity_service = object()
        adapter.client_context = object()
        adapter.authorization = object()
        adapter._resolve_admin_context = lambda _account_id: None

        adapter._action_resource_view(SimpleNamespace(
            id="backup-manager.site.inspect", resource_type="site"))
        self.assertIsNone(adapter.resource_registry.kwargs["readable_providers"])

    @staticmethod
    def _challenge(verifier):
        import base64
        return base64.urlsafe_b64encode(sha256(verifier.encode("ascii")).digest()).decode().rstrip("=")

    def _authorize(self, redirect_uri, challenge, *, account_id="account-a",
                   account_ids=None, scope="mcp:read"):
        client = self.client.post("/oauth/register", json={
            "client_name": "Interop Test", "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]})
        self.assertEqual(client.status_code, 201)
        client_id = client.json["client_id"]
        query = {"response_type": "code", "client_id": client_id,
                 "redirect_uri": redirect_uri, "scope": scope, "state": "state-123",
                 "code_challenge": challenge, "code_challenge_method": "S256",
                 "resource": "https://core.test/mcp"}
        authorize = self.client.get("/oauth/authorize", query_string=query)
        self.assertEqual(authorize.status_code, 200, authorize.get_data(as_text=True))
        for requested_scope in scope.split():
            self.assertIn(requested_scope, authorize.get_data(as_text=True))
        self.assertIn(redirect_uri, authorize.get_data(as_text=True))
        match = re.search(rb'name=csrf value="([^"]+)"', authorize.data)
        self.assertIsNotNone(match, authorize.get_data(as_text=True))
        form = dict(query, csrf=match.group(1).decode(), decision="allow",
                    account_id=account_ids or [account_id])
        consent = self.client.post("/oauth/authorize", data=form)
        self.assertEqual(consent.status_code, 302)
        callback = parse_qs(urlsplit(consent.headers["Location"]).query)
        self.assertEqual(callback.get("state"), ["state-123"])
        return client_id, callback["code"][0]

    def test_browser_consent_post_does_not_duplicate_oauth_query(self):
        verifier = "b" * 48
        redirect_uri = "http://127.0.0.1/callback"
        client = self.client.post("/oauth/register", json={
            "client_name": "Browser Consent Regression",
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]})
        self.assertEqual(client.status_code, 201)
        query = {"response_type": "code", "client_id": client.json["client_id"],
                 "redirect_uri": redirect_uri, "scope": "mcp:read",
                 "state": "browser-state", "code_challenge": self._challenge(verifier),
                 "code_challenge_method": "S256",
                 "resource": "https://core.test/mcp"}

        page = self.client.get("/oauth/authorize", query_string=query)
        self.assertEqual(page.status_code, 200)
        csrf = re.search(rb'name=csrf value="([^\"]+)"', page.data).group(1).decode()
        form = dict(query, csrf=csrf, decision="allow", account_id=["account-a"])

        # A form with no action POSTs back to the document URL, preserving the
        # OAuth query while also submitting its hidden OAuth fields in the body.
        duplicated = self.client.post("/oauth/authorize", query_string=query, data=form)
        self.assertEqual(duplicated.status_code, 400)

        page = self.client.get("/oauth/authorize", query_string=query)
        self.assertEqual(page.status_code, 200)
        action = re.search(rb'<form method=post action="([^\"]+)"', page.data)
        self.assertIsNotNone(action)
        self.assertEqual(action.group(1), b"/oauth/authorize")
        csrf = re.search(rb'name=csrf value="([^\"]+)"', page.data).group(1).decode()
        form["csrf"] = csrf
        consent = self.client.post(action.group(1).decode(), data=form)
        self.assertEqual(consent.status_code, 302)
        callback = parse_qs(urlsplit(consent.headers["Location"]).query)
        self.assertEqual(callback.get("state"), ["browser-state"])
        self.assertEqual(callback.get("iss"), ["https://core.test"])

    def test_consent_csp_allows_only_the_validated_redirect_origin(self):
        callback = "http://127.0.0.1:53179/callback"
        other_callback = "https://other.example/oauth/callback"
        registration = self.client.post("/oauth/register", json={
            "client_name": "Scoped CSP Test",
            "redirect_uris": [callback, other_callback],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]})
        self.assertEqual(registration.status_code, 201)
        query = {"response_type": "code", "client_id": registration.json["client_id"],
                 "redirect_uri": callback, "scope": "mcp:read", "state": "csp-state",
                 "code_challenge": self._challenge("z" * 48),
                 "code_challenge_method": "S256", "resource": "https://core.test/mcp"}

        consent = self.client.get("/oauth/authorize", query_string=query)
        self.assertEqual(consent.status_code, 200)
        csp = consent.headers["Content-Security-Policy"]
        self.assertIn("form-action 'self' http://127.0.0.1:53179;", csp)
        self.assertNotIn("https://other.example", csp)
        self.assertIn("default-src 'none'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)

        unrelated = self.client.get("/test/unrelated")
        self.assertEqual(unrelated.status_code, 200)
        unrelated_csp = unrelated.headers["Content-Security-Policy"]
        self.assertIn("form-action 'self';", unrelated_csp)
        self.assertNotIn("127.0.0.1:53179", unrelated_csp)

    def test_authorization_response_diagnostic_contains_no_oauth_values(self):
        verifier = "s" * 48
        with self.assertLogs(self.app.logger, level="INFO") as captured:
            client_id, code = self._authorize(
                "http://127.0.0.1:53179/callback", self._challenge(verifier))

        output = "\n".join(captured.output)
        self.assertIn("mcp_oauth_authorization_response", output)
        self.assertIn("response_status=302", output)
        self.assertIn("callback_scheme=http", output)
        self.assertIn("callback_host=127.0.0.1", output)
        self.assertIn("callback_port=53179", output)
        self.assertIn("callback_path=/callback", output)
        self.assertIn("query_keys=code,iss,state", output)
        self.assertIn("code_present=True", output)
        self.assertIn("state_matches=True", output)
        self.assertIn("issuer_matches=True", output)
        self.assertNotIn(client_id, output)
        self.assertNotIn(code, output)
        self.assertNotIn("state-123", output)
        self.assertNotIn("https://core.test", output)

    def test_oauth_flow_correlation_spans_consent_code_response_and_token_exchange(self):
        verifier = "v" * 48
        state = "synthetic-high-entropy-state-7c3e1a"
        expected_flow = _oauth_flow_correlation_id(state)
        redirect_uri = "http://127.0.0.1:53179/callback"
        registration = self.client.post("/oauth/register", json={
            "client_name": "47Flare MCP DEV validation correlation",
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]})
        self.assertEqual(registration.status_code, 201)
        client_id = registration.json["client_id"]
        query = {"response_type": "code", "client_id": client_id,
                 "redirect_uri": redirect_uri, "scope": "mcp:read", "state": state,
                 "code_challenge": self._challenge(verifier),
                 "code_challenge_method": "S256", "resource": "https://core.test/mcp"}
        page = self.client.get("/oauth/authorize", query_string=query)
        self.assertEqual(page.status_code, 200)
        csrf = re.search(rb'name=csrf value="([^\"]+)"', page.data).group(1).decode()
        consent = self.client.post("/oauth/authorize", data=dict(
            query, csrf=csrf, decision="allow", account_id=["account-a"]))
        self.assertEqual(consent.status_code, 302)
        self.assertEqual(consent.headers["X-47Flare-Correlation-ID"], expected_flow)
        callback = parse_qs(urlsplit(consent.headers["Location"]).query)
        code = callback["code"][0]
        token = self.client.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": client_id,
            "code": code, "redirect_uri": redirect_uri,
            "code_verifier": verifier})
        self.assertEqual(token.status_code, 200, token.get_data(as_text=True))
        self.assertEqual(token.headers["X-47Flare-Correlation-ID"], expected_flow)
        stages = {
            "auth.oauth_consent_post_received": "consent_post_received",
            "auth.oauth_client_validation": "client_validated",
            "auth.oauth_consent_validation": "consent_validated",
            "auth.oauth_authorization_code_issued": "authorization_code_issued",
            "auth.oauth_http_response_built": "http_response_built",
            "auth.oauth_token_exchange": "token_exchange",
        }
        captured = {}
        for event, fields in self.audit.events:
            if event in stages and fields.get("correlation_id") == expected_flow:
                captured[event] = fields
        self.assertEqual(set(captured), set(stages))
        self.assertEqual({event: fields["metadata"]["oauth_stage"]
                          for event, fields in captured.items()}, stages)
        response_metadata = captured["auth.oauth_http_response_built"]["metadata"]
        self.assertEqual(response_metadata["status_code"], 302)
        self.assertEqual(response_metadata["redirect_target"], "loopback_callback")
        self.assertEqual(captured["auth.oauth_token_exchange"]["result"], "allowed")
        serialized = repr(captured)
        for secret_value in (state, verifier, code, client_id, callback["iss"][0]):
            self.assertNotIn(secret_value, serialized)

    def test_authorization_metadata_and_denial_redirect_advertise_issuer(self):
        metadata = self.client.get("/.well-known/oauth-authorization-server")
        self.assertEqual(metadata.status_code, 200)
        self.assertIs(metadata.json["authorization_response_iss_parameter_supported"], True)

        client = self.client.post("/oauth/register", json={
            "client_name": "Issuer Error Response Test",
            "redirect_uris": ["http://127.0.0.1/callback"],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]})
        self.assertEqual(client.status_code, 201)
        query = {"response_type": "code", "client_id": client.json["client_id"],
                 "redirect_uri": "http://127.0.0.1/callback", "scope": "mcp:read",
                 "state": "denied-state", "code_challenge": self._challenge("d" * 48),
                 "code_challenge_method": "S256", "resource": "https://core.test/mcp"}
        page = self.client.get("/oauth/authorize", query_string=query)
        csrf = re.search(rb'name=csrf value="([^\"]+)"', page.data).group(1).decode()
        with self.assertLogs(self.app.logger, level="INFO") as captured:
            denied = self.client.post("/oauth/authorize", data=dict(
                query, csrf=csrf, decision="deny"))
        self.assertEqual(denied.status_code, 302)
        callback = parse_qs(urlsplit(denied.headers["Location"]).query)
        self.assertEqual(callback.get("error"), ["access_denied"])
        self.assertEqual(callback.get("state"), ["denied-state"])
        self.assertEqual(callback.get("iss"), ["https://core.test"])
        output = "\n".join(captured.output)
        self.assertIn("response_status=302", output)
        self.assertIn("query_keys=error,iss,state", output)
        self.assertIn("state_matches=True", output)
        self.assertIn("issuer_matches=True", output)
        self.assertIn("error_present=True", output)
        self.assertIn("code_present=False", output)
        self.assertNotIn("denied-state", output)
        self.assertNotIn("access_denied", output)
        self.assertNotIn("https://core.test", output)

    def test_authorization_response_diagnostic_redacts_external_and_invalid_locations(self):
        external = Response(status=302, headers={
            "Location": "https://private.example/user/callback?code=secret-code"
            "&state=secret-state&iss=https%3A%2F%2Fprivate.example"})
        fields = _safe_authorization_response_fields(
            external, expected_state="secret-state",
            expected_issuer="https://private.example")
        self.assertEqual(fields["callback_scheme"], "https")
        self.assertEqual(fields["callback_host"], "https_external")
        self.assertEqual(fields["callback_path"], "other")
        self.assertEqual(fields["query_keys"], "code,iss,state")
        self.assertTrue(fields["state_matches"])
        self.assertTrue(fields["issuer_matches"])
        self.assertNotIn("private.example", repr(fields))
        self.assertNotIn("secret-code", repr(fields))
        self.assertNotIn("secret-state", repr(fields))

        malformed = Response(status=302, headers={"Location": "http://[invalid"})
        invalid_fields = _safe_authorization_response_fields(malformed)
        self.assertEqual(invalid_fields["callback_scheme"], "invalid")
        self.assertEqual(invalid_fields["query_keys"], "none")

    def test_consent_csrf_rejection_audits_only_allowlisted_reason(self):
        client = self.client.post("/oauth/register", json={
            "client_name": "Consent CSRF Diagnostic Test",
            "redirect_uris": ["http://127.0.0.1/callback"],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]})
        query = {"response_type": "code", "client_id": client.json["client_id"],
                 "redirect_uri": "http://127.0.0.1/callback", "scope": "mcp:read",
                 "state": "csrf-state", "code_challenge": self._challenge("c" * 48),
                 "code_challenge_method": "S256", "resource": "https://core.test/mcp"}
        page = self.client.get("/oauth/authorize", query_string=query)
        csrf = re.search(rb'name=csrf value="([^\"]+)"', page.data).group(1).decode()
        response = self.client.post("/oauth/authorize", data=dict(
            query, csrf=csrf + "x", decision="allow", account_id=["account-a"]))
        self.assertEqual(response.status_code, 400)
        consent_denial = next((fields for event, fields in self.audit.events
                               if event == "oauth.consent"
                               and fields.get("reason_code") == "csrf_mismatch"), None)
        self.assertIsNotNone(consent_denial)
        stage_denial = next((fields for event, fields in self.audit.events
                             if event == "auth.oauth_consent_validation"
                             and fields.get("result") == "denied"), None)
        self.assertIsNotNone(stage_denial)
        self.assertEqual(stage_denial["reason_code"], "csrf_mismatch")
        response_built = next((fields for event, fields in self.audit.events
                               if event == "auth.oauth_http_response_built"
                               and fields.get("metadata", {}).get("status_code") == 400), None)
        self.assertIsNotNone(response_built)
        self.assertNotIn(csrf, repr(self.audit.events))

    def test_admin_test_client_cleanup_revokes_grants_and_preserves_other_clients(self):
        verifier = "t" * 48
        redirect_uri = "http://127.0.0.1/callback"
        registration = self.client.post("/oauth/register", json={
            "client_name": "47Flare MCP DEV validation cleanup test",
            "redirect_uris": [redirect_uri], "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]})
        self.assertEqual(registration.status_code, 201)
        client_id = registration.json["client_id"]
        query = {"response_type": "code", "client_id": client_id,
                 "redirect_uri": redirect_uri, "scope": "mcp:read",
                 "state": "cleanup-state", "code_challenge": self._challenge(verifier),
                 "code_challenge_method": "S256", "resource": "https://core.test/mcp"}
        page = self.client.get("/oauth/authorize", query_string=query)
        csrf_value = re.search(rb'name=csrf value="([^\"]+)"', page.data).group(1).decode()
        consent = self.client.post("/oauth/authorize", data=dict(
            query, csrf=csrf_value, decision="allow", account_id=["account-a"]))
        code = parse_qs(urlsplit(consent.headers["Location"]).query)["code"][0]
        tokens = self._token(client_id, code, verifier)

        self.assertEqual(self.client.get(
            "/dashboard/admin/core/mcp-oauth-test-clients").status_code, 403)
        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        cleanup_page = self.client.get("/dashboard/admin/core/mcp-oauth-test-clients")
        self.assertEqual(cleanup_page.status_code, 200)
        self.assertIn("47Flare MCP DEV validation cleanup test",
                      cleanup_page.get_data(as_text=True))
        self.assertNotIn(tokens["access_token"], cleanup_page.get_data(as_text=True))

        revoked = self.client.post(
            f"/dashboard/admin/core/mcp-oauth-test-clients/{client_id}/revoke",
            data={"csrf": "synthetic-csrf-token"})
        self.assertEqual(revoked.status_code, 303)
        self.assertEqual(revoked.headers["Location"],
                         "/dashboard/admin/core/mcp-oauth-test-clients?revoked=1")
        store = self.app.extensions["47flare.external_oauth.store"]
        self.assertIsNone(store.client(client_id))
        self.assertTrue(store.token(tokens["access_token"], "access").revoked)
        self.assertTrue(store.token(tokens["refresh_token"], "refresh").revoked)
        db = store._connect()
        try:
            self.assertTrue(db.execute(
                "SELECT consumed FROM oauth_codes WHERE client_id=?", (client_id,)
            ).fetchone()[0])
        finally:
            db.close()
        unauthorized = self.client.post("/oauth/mcp/v1/tools/current_identity",
            headers={"Authorization": "Bearer " + tokens["access_token"]}, json={})
        self.assertEqual(unauthorized.status_code, 401)

        ordinary = self.client.post("/oauth/register", json={
            "client_name": "Ordinary MCP client",
            "redirect_uris": [redirect_uri], "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]})
        ordinary_id = ordinary.json["client_id"]
        refused = self.client.post(
            f"/dashboard/admin/core/mcp-oauth-test-clients/{ordinary_id}/revoke",
            data={"csrf": "synthetic-csrf-token"})
        self.assertEqual(refused.status_code, 404)
        self.assertIsNotNone(store.client(ordinary_id))

    def test_invalid_browser_authorization_logs_only_exception_type(self):
        client = self.client.post("/oauth/register", json={
            "client_name": "Sanitized Diagnostic Test",
            "redirect_uris": ["http://127.0.0.1/callback"],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]})
        self.assertEqual(client.status_code, 201)
        query = {"response_type": "code", "client_id": client.json["client_id"],
                 "redirect_uri": "http://127.0.0.1/callback", "scope": "mcp:read",
                 "state": "sanitized-state", "code_challenge": self._challenge("v" * 48),
                 "code_challenge_method": "S256",
                 "resource": "https://core.test/mcp"}
        server = self.app.extensions["47flare.external_oauth.server"]
        with patch.object(server, "get_consent_grant",
                          side_effect=ValueError("never-log-this-secret")):
            with self.assertLogs(level="WARNING") as captured:
                response = self.client.get("/oauth/authorize", query_string=query)
        self.assertEqual(response.status_code, 400)
        output = "\n".join(captured.output)
        self.assertIn("exception_type=ValueError", output)
        self.assertNotIn("never-log-this-secret", output)
        self.assertNotIn("sanitized-state", output)

    def _token(self, client_id, code, verifier):
        response = self.client.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": client_id,
            "code": code, "redirect_uri": "http://127.0.0.1/callback",
            "code_verifier": verifier, "resource": "https://core.test/mcp"})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        return response.json

    def _prepare_exact_superadmin_lookup(self, verifier="z" * 48):
        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        self.local_authorization.allow_admin = True
        self.account_directory.accounts = [{"id": "account-a", "name": "Synthetic Account A"}]
        self.account_directory.accounts = [
            {"id": "account-a", "name": "Patricia Example"},
            {"id": "account-b", "name": "Other Example"}]
        self.adapter.configure_action_runtime(self.root, b"l" * 32)
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a"])
        self._token(client_id, code, verifier)
        page = self.client.get("/dashboard/admin/core/mcp-account-context")
        csrf = re.search(rb'name="csrf" value="([^\"]+)"', page.data).group(1).decode()
        found = self.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "lookup": "1", "account_name": "Patricia Example"})
        self.assertEqual(found.status_code, 200, found.get_data(as_text=True))
        selector = re.search(rb'name="selector" value="([0-9a-f]{64})"',
                             found.data).group(1).decode()
        family = self.adapter.oauth_store.active_families_for_subject(
            "admin-1", "superadmin", 7)[0]
        return client_id, csrf, selector, family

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
        self.assertEqual(identity.json, {"role": "client", "account_selected": True})

        denied = self.client.post("/oauth/mcp/v1/tools/available_services",
            headers={"Authorization": "Bearer " + tokens["access_token"]},
            json={"account_id": "account-b"})
        self.assertEqual(denied.status_code, 403)
        resources = self.client.post("/oauth/mcp/v1/tools/authorized_resources",
            headers={"Authorization": "Bearer " + tokens["access_token"]},
            json={"account_id": "account-a", "resource_type": "core.server",
                  "permission": "servers:view"})
        self.assertEqual(resources.status_code, 200)
        self.assertNotIn("account_id", resources.json[0])
        accounts = self.client.post("/oauth/mcp/v1/tools/available_accounts",
            headers={"Authorization": "Bearer " + tokens["access_token"]}, json={})
        self.assertEqual(accounts.json, [{"selected": True}])

        self.store.allowed = False
        services = self.client.post("/oauth/mcp/v1/tools/available_services",
            headers={"Authorization": "Bearer " + tokens["access_token"]},
            json={"account_id": "account-a"})
        self.assertEqual(services.status_code, 200)
        revoked_permissions = self.client.post("/oauth/mcp/v1/tools/effective_permissions",
            headers={"Authorization": "Bearer " + tokens["access_token"]},
            json={"account_id": "account-a"})
        self.assertEqual(revoked_permissions.status_code, 200)
        self.assertEqual(revoked_permissions.json, [])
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

    def test_protocol_neutral_action_runtime_catalog_call_and_correlation(self):
        from contextvars import copy_context
        from types import SimpleNamespace

        manager = self.app.extensions["47flare.plugin_manager"]
        metadata = {
            "id": "fixture.lookup", "name": {"pt": "Consultar", "en": "Lookup"},
            "description": {"pt": "Consulta sintética", "en": "Synthetic lookup"},
            "result": {"pt": "Resultado", "en": "Result"}, "version": "1.0.0",
            "parameters": {"type": "object", "properties": {
                "query": {"type": "string", "minLength": 1, "maxLength": 80}},
                "required": ["query"], "additionalProperties": False},
            "result_schema": {"type": "object", "properties": {
                "found": {"type": "boolean"}}, "required": ["found"],
                "additionalProperties": False},
            "capability": "servers:view", "scope": "account", "resource_type": None,
            "risk": "low", "effect": "read", "operation": "read",
            "oauth_scope": "mcp:read", "confirmation_required": False, "service": None,
        }
        source = SimpleNamespace(
            manifest=SimpleNamespace(name="fixture", permissions=("servers:view",),
                                     resource_types=(), services=(), resource_relations=()),
            assistant_action_catalog_enabled=False,
            approved_assistant_actions=("fixture.lookup",))
        manager.sources = {"fixture": source}
        manager.states = {"fixture": "enabled"}
        manager.permissions = {"servers:view"}
        manager.assistant_actions = {"fixture.fixture.lookup": metadata}
        observed_contexts = []
        copied_contexts = []
        action_contexts = []

        def lookup_handler(parameters, *, assistant_action_context, **_kwargs):
            observed_contexts.append((self.adapter.client_context(),
                                      self.adapter.identity_service.current_identity()))
            self.assertTrue(assistant_action_context.require_current())
            self.assertEqual(assistant_action_context.plugin_id, "fixture")
            self.assertEqual(assistant_action_context.capability, "servers:view")
            action_contexts.append(assistant_action_context)
            copied_contexts.append(copy_context())
            if parameters.get("query") == "raise":
                raise RuntimeError("synthetic handler failure")
            return {"found": True}

        manager.assistant_action_handlers = {
            "fixture.fixture.lookup": lookup_handler}
        self.adapter.configure_action_runtime(self.root, b"r" * 32)
        self.assertIn("fixture.fixture.lookup", self.adapter.action_runtime.broker.actions)

        verifier = "k" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
                                          self._challenge(verifier), scope="mcp:read")
        tokens = self._token(client_id, code, verifier)
        headers = {"Authorization": "Bearer " + tokens["access_token"]}
        catalog = self.client.get("/oauth/mcp/v1/actions", headers=headers)
        self.assertEqual(catalog.status_code, 200)
        self.assertIn("actions", catalog.json, catalog.get_json())
        self.assertEqual([row["id"] for row in catalog.json["actions"]],
                         ["fixture.fixture.lookup"])

        result = self.client.post("/oauth/mcp/v1/actions/fixture.fixture.lookup",
            headers=headers, json={"parameters": {"query": "synthetic"},
                "idempotency_key": "core_runtime_request_0001"})
        self.assertEqual(result.status_code, 200, result.get_json())
        self.assertEqual(result.json["status"], "completed")
        self.assertEqual(result.json["result"], {"found": True})
        self.assertEqual(len(observed_contexts), 1)
        action_client, action_identity = observed_contexts[0]
        self.assertEqual(action_client, ClientContext("account-a", "account-a"))
        self.assertEqual(action_identity.role, "client")
        self.assertEqual(action_identity.account_id, "account-a")
        self.assertEqual(len(action_contexts), 1)
        with self.assertRaises(ActionDenied):
            action_contexts[0].require_current()
        with self.assertRaises(ActionDenied):
            copied_contexts[0].run(action_contexts[0].require_current)
        # The account binding exists only for the handler lease.
        self.assertIsNone(self.adapter.client_context())
        self.assertIsNone(self.adapter.identity_service.current_identity())
        self.assertIsNone(copied_contexts[0].run(self.adapter.client_context))
        self.assertIsNone(copied_contexts[0].run(
            self.adapter.identity_service.current_identity))
        stale_identity = Identity("user-1", "account-a", "client", True)
        stale_client = ClientContext("account-a", "account-a")
        stale_decision = copied_contexts[0].run(
            self.adapter.authorization.authorize,
            AuthorizationRequest(identity=stale_identity, permission="servers:view",
                client=stale_client, resource_id="synthetic", resource_type="core.server"))
        self.assertFalse(stale_decision.allowed)
        with self.assertRaises(Exception):
            copied_contexts[0].run(self.adapter.resource_view.discover,
                "core.server", permission="servers:view", context=stale_client)
        failed = self.client.post("/oauth/mcp/v1/actions/fixture.fixture.lookup",
            headers=headers, json={"parameters": {"query": "raise"},
                "idempotency_key": "core_runtime_request_0002"})
        self.assertEqual(failed.status_code, 502)
        self.assertEqual(len(copied_contexts), 2)
        self.assertEqual(len(action_contexts), 2)
        with self.assertRaises(ActionDenied):
            action_contexts[1].require_current()
        with self.assertRaises(ActionDenied):
            copied_contexts[1].run(action_contexts[1].require_current)
        self.assertIsNone(copied_contexts[1].run(self.adapter.client_context))
        self.assertIsNone(copied_contexts[1].run(
            self.adapter.identity_service.current_identity))
        correlation_id = result.json["correlation_id"]
        self.assertRegex(correlation_id, r"^[0-9a-f]{32}$")
        self.assertTrue(any(event == "assistant_action_executed"
                            and fields.get("correlation_id") == correlation_id
                            for event, fields in self.audit.events))

    def test_account_context_selection_is_session_csrf_bound_to_active_oauth_family(self):
        manager = self.app.extensions["47flare.plugin_manager"]
        manager.assistant_actions = {}
        manager.assistant_action_handlers = {}
        self.adapter.configure_action_runtime(self.root, b"a" * 32)
        verifier = "q" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a", "account-b"])
        self._token(client_id, code, verifier)
        page = self.client.get("/dashboard/assistant-actions/account-context")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Account A", page.data)
        self.assertIn(b"Account B", page.data)
        self.assertNotIn(b"account-a", page.data)
        self.assertNotIn(b"account-b", page.data)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        selectors = re.findall(rb'<option value="([0-9a-f]{64})">', page.data)
        family_selector = re.search(
            rb'name="family" value="([0-9a-f]{64})"', page.data).group(1).decode()
        self.assertEqual(len(selectors), 2)
        family = self.adapter.oauth_store.active_families_for_subject(
            "user-1", "client", 4)[0]
        account_b_selector = selectors[1].decode()
        selected = self.client.post("/dashboard/assistant-actions/account-context", data={
            "csrf": csrf, "family": family_selector, "account": account_b_selector,
        })
        self.assertEqual(selected.status_code, 303)
        self.assertEqual(self.adapter.action_store.selected_oauth_account_context(
            family_id=family["family_id"], client_id=client_id,
            actor_id="user-1", session_version=4, require_audit=False), "account-b")
        self.adapter.oauth_store.revoke_family(family["family_id"])
        self.assertFalse(self.adapter.oauth_store.family_is_active(
            family["family_id"], client_id))

    def test_exact_superadmin_account_lookup_binds_only_unique_consented_account(self):
        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        self.local_authorization.allow_admin = True
        self.account_directory.accounts = [
            {"id": "account-a", "name": "Patricia Example"},
            {"id": "account-b", "name": "Other Example"}]
        self.adapter.configure_action_runtime(self.root, b"l" * 32)
        verifier = "z" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a"])
        self._token(client_id, code, verifier)
        page = self.client.get("/dashboard/admin/core/mcp-account-context")
        self.assertEqual(page.status_code, 200)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        found = self.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "lookup": "1", "account_name": "Patricia Example"})
        self.assertEqual(found.status_code, 200, self.audit.events)
        self.assertIn(b"Correspond\xc3\xaancia \xc3\xbanica", found.data)
        self.assertIn(b"Patricia Example", found.data)
        self.assertNotIn(b"account-a", found.data)
        self.assertNotIn(b"family_id", found.data)
        selector = re.search(rb'name="selector" value="([0-9a-f]{64})"',
                             found.data).group(1).decode()
        family = self.adapter.oauth_store.active_families_for_subject(
            "admin-1", "superadmin", 7)[0]
        selected = self.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "select": "1", "selector": selector,
            "account_name": "Patricia Example"})
        self.assertEqual(selected.status_code, 303)
        self.assertEqual(self.adapter.action_store.selected_oauth_account_context(
            family_id=family["family_id"], client_id=client_id,
            actor_id="admin-1", session_version=7, require_audit=True), "account-a")
        self.assertFalse(any("account-a" in repr(fields) or
                             family["family_id"] in repr(fields)
                             for event, fields in self.audit.events
                             if event == "assistant_action_account_context_lookup"))
        outcomes = [fields["outcome"] for event, fields in self.audit.events
                    if event == "assistant_action_account_context_lookup"]
        self.assertIn("selection_attempted", outcomes)
        self.assertIn("selection_bound", outcomes)
        with self.client.session_transaction() as session:
            self.assertNotIn("mcp_account_lookup_nonce", session)
        replay = self.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "select": "1", "selector": selector,
            "account_name": "Patricia Example"})
        self.assertEqual(replay.status_code, 404)
        selected_page = self.client.get(
            "/dashboard/admin/core/mcp-account-context?selected=1")
        self.assertIn(b"Contexto selecionado", selected_page.data)
        self.adapter.oauth_store.revoke_family(family["family_id"])
        stale_success = self.client.get(
            "/dashboard/admin/core/mcp-account-context?selected=1")
        self.assertNotIn(b"Contexto selecionado", stale_success.data)
        self.assertIn("Não foi possível confirmar um contexto MCP ativo",
                      stale_success.get_data(as_text=True))

    def test_exact_account_lookup_accepts_sqlite_row_admin_record(self):
        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        self.local_authorization.allow_admin = True
        self.adapter.configure_action_runtime(self.root, b"w" * 32)
        row = _AdminRowWithoutGet({"admin_id": "admin-1", "role": "superadmin",
                                   "session_version": 7})
        with patch.object(self.auth_store, "get_active_admin", return_value=row):
            response = self.client.get("/dashboard/admin/core/mcp-account-context")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Pesquisa apenas por nome exato", response.data)

    def test_exact_account_lookup_requires_live_superadmin_authority_and_csrf(self):
        client = self.client
        self.assertEqual(client.get(
            "/dashboard/admin/core/mcp-account-context").status_code, 403)
        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        self.local_authorization.allow_admin = False
        self.assertEqual(client.get(
            "/dashboard/admin/core/mcp-account-context").status_code, 403)
        self.local_authorization.allow_admin = True
        self.adapter.configure_action_runtime(self.root, b"c" * 32)
        page = client.get("/dashboard/admin/core/mcp-account-context")
        self.assertEqual(page.status_code, 200)
        no_csrf = client.post("/dashboard/admin/core/mcp-account-context", data={
            "lookup": "1", "account_name": "Patricia Example"})
        self.assertEqual(no_csrf.status_code, 400)

    def test_exact_account_lookup_revalidates_family_and_account_before_binding(self):
        client_id, csrf, selector, family = self._prepare_exact_superadmin_lookup()
        self.adapter.oauth_store.revoke_family(family["family_id"])
        revoked = self.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "select": "1", "selector": selector,
            "account_name": "Patricia Example"})
        self.assertEqual(revoked.status_code, 403)
        self.assertIsNone(self.adapter.action_store.selected_oauth_account_context(
            family_id=family["family_id"], client_id=client_id,
            actor_id="admin-1", session_version=7))

    def test_exact_account_lookup_revalidates_account_before_binding(self):
        client_id, csrf, selector, family = self._prepare_exact_superadmin_lookup(
            verifier="q" * 48)
        self.store.inactive_accounts.add("account-a")
        inactive = self.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "select": "1", "selector": selector,
            "account_name": "Patricia Example"})
        self.assertEqual(inactive.status_code, 403)
        self.assertIsNone(self.adapter.action_store.selected_oauth_account_context(
            family_id=family["family_id"], client_id=client_id,
            actor_id="admin-1", session_version=7))

    def test_exact_account_lookup_revalidates_admin_permission_before_binding(self):
        client_id, csrf, selector, family = self._prepare_exact_superadmin_lookup()
        self.local_authorization.allow_admin = False
        denied = self.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "select": "1", "selector": selector,
            "account_name": "Patricia Example"})
        self.assertEqual(denied.status_code, 403)
        self.assertIsNone(self.adapter.action_store.selected_oauth_account_context(
            family_id=family["family_id"], client_id=client_id,
            actor_id="admin-1", session_version=7))

    def test_exact_account_lookup_audit_failure_keeps_durable_outbox_before_use(self):
        client_id, csrf, selector, family = self._prepare_exact_superadmin_lookup()
        emit = self.audit.emit
        durable_seen = []

        def fail_success_event(event, fields):
            if (event == "assistant_action_account_context_lookup"
                    and fields.get("outcome") == "selection_bound"):
                durable_seen.append((
                    self.adapter.action_store.selected_oauth_account_context(
                        family_id=family["family_id"], client_id=client_id,
                        actor_id="admin-1", session_version=7, require_audit=True),
                    self.adapter.action_store.pending_oauth_account_context_audit()))
                raise RuntimeError("synthetic audit sink failure")
            emit(event, fields)

        with patch.object(self.audit, "emit", side_effect=fail_success_event):
            response = self.client.post("/dashboard/admin/core/mcp-account-context", data={
                "csrf": csrf, "select": "1", "selector": selector,
                "account_name": "Patricia Example"})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(durable_seen[0][0], "account-a")
        self.assertEqual(len(durable_seen[0][1]), 1)
        self.assertEqual(durable_seen[0][1][0]["outcome"], "selection_bound")
        self.assertEqual(self.adapter.action_store.selected_oauth_account_context(
            family_id=family["family_id"], client_id=client_id,
            actor_id="admin-1", session_version=7, require_audit=True), "account-a")
        self.assertEqual(len(self.adapter.action_store.pending_oauth_account_context_audit()), 1)
        retried = self.client.get("/dashboard/admin/core/mcp-account-context?selected=1")
        self.assertEqual(retried.status_code, 200)
        self.assertIn(b"Contexto selecionado", retried.data)
        self.assertEqual(self.adapter.action_store.pending_oauth_account_context_audit(), ())

    def test_exact_superadmin_account_lookup_ambiguous_and_missing_consent_fail_closed(self):
        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        self.local_authorization.allow_admin = True
        self.local_authorization.allowed_admin_accounts = {"account-a", "account-b"}
        self.account_directory.accounts = [
            {"id": "account-a", "name": "Duplicate Example"},
            {"id": "account-b", "name": "Duplicate Example"}]
        self.adapter.configure_action_runtime(self.root, b"m" * 32)
        verifier = "y" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a", "account-b"])
        self._token(client_id, code, verifier)
        page = self.client.get("/dashboard/admin/core/mcp-account-context")
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        ambiguous = self.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "lookup": "1", "account_name": "Duplicate Example"})
        self.assertEqual(ambiguous.status_code, 200)
        self.assertIn(b"mais do que uma conta", ambiguous.data)
        self.assertNotIn(b"account-a", ambiguous.data)
        self.assertNotIn(b"account-b", ambiguous.data)
        self.assertNotIn(b'name="selector"', ambiguous.data)

        no_match = self.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "lookup": "1", "account_name": "No Match"})
        self.assertEqual(no_match.status_code, 200)
        self.assertIn(b"N\xc3\xa3o foi encontrada", no_match.data)

    def test_exact_lookup_never_binds_an_account_missing_from_existing_consent(self):
        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        self.local_authorization.allow_admin = True
        self.local_authorization.allowed_admin_accounts = {"account-a", "account-b"}
        self.account_directory.accounts = [
            {"id": "account-a", "name": "Patricia Example"},
            {"id": "account-b", "name": "Other Example"}]
        self.adapter.configure_action_runtime(self.root, b"n" * 32)
        verifier = "x" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-b"])
        self._token(client_id, code, verifier)
        page = self.client.get("/dashboard/admin/core/mcp-account-context")
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        result = self.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "lookup": "1", "account_name": "Patricia Example"})
        self.assertEqual(result.status_code, 200, self.audit.events)
        self.assertIn(b"nenhuma fam\xc3\xadlia MCP ativa j\xc3\xa1 consentiu", result.data)
        self.assertNotIn(b'account-a', result.data)
        self.assertNotIn(b'name="selector"', result.data)

    def test_client_write_confirmation_and_execution_revalidate_live_oauth_context(self):
        from types import SimpleNamespace
        manager = self.app.extensions["47flare.plugin_manager"]
        action_id = "fixture.fixture.create"
        metadata = {
            "id": "fixture.create", "name": {"pt": "Criar teste", "en": "Create test"},
            "description": {"pt": "Cria recurso descartável", "en": "Creates disposable resource"},
            "result": {"pt": "Resultado", "en": "Result"}, "version": "1.0.0",
            "parameters": {"type": "object", "properties": {
                "label": {"type": "string", "minLength": 1, "maxLength": 40},
                "operator_note": {"type": "string", "minLength": 1,
                                  "maxLength": 80, "writeOnly": True}},
                "required": ["label"], "additionalProperties": False},
            "result_schema": {"type": "object", "properties": {
                "created": {"type": "boolean"}}, "required": ["created"],
                "additionalProperties": False},
            "capability": "servers:view", "scope": "account", "resource_type": None,
            "risk": "low", "effect": "write", "operation": "create",
            "oauth_scope": "mcp:write", "confirmation_required": True, "service": None,
        }
        source = SimpleNamespace(
            manifest=SimpleNamespace(name="fixture", permissions=("servers:view",),
                resource_types=(), services=(), resource_relations=()),
            assistant_action_catalog_enabled=False,
            approved_assistant_actions=("fixture.create",))
        manager.sources = {"fixture": source}
        manager.states = {"fixture": "enabled"}
        manager.permissions = {"servers:view"}
        manager.assistant_actions = {action_id: metadata}
        calls = []
        manager.assistant_action_handlers = {action_id:
            lambda **kwargs: calls.append(kwargs) or {"created": True}}
        self.adapter.configure_action_runtime(self.root, b"w" * 32)
        verifier = "v" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), scope="mcp:read mcp:write")
        tokens = self._token(client_id, code, verifier)
        headers = {"Authorization": "Bearer " + tokens["access_token"]}
        requested = self.client.post("/oauth/mcp/v1/actions/" + action_id,
            headers=headers, json={"parameters": {"label": "synthetic-disposable",
                "operator_note": "SYNTH_WRITEONLY_CONFIRM_74bd"},
                "idempotency_key": "confirm_flow_request_0001"})
        self.assertEqual(requested.status_code, 202, requested.get_json())
        operation_id = requested.json["operation_id"]
        page = self.client.get("/dashboard/assistant-actions/" + operation_id + "/confirm")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"synthetic-disposable", page.data)
        self.assertIn("[valor sensível omitido]".encode(), page.data)
        self.assertNotIn(b"SYNTH_WRITEONLY_CONFIRM_74bd", page.data)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        approved = self.client.post("/dashboard/assistant-actions/" + operation_id + "/confirm",
                                    data={"csrf": csrf})
        self.assertEqual(approved.status_code, 303)
        self.assertEqual(calls, [])
        completed = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": operation_id})
        self.assertEqual(completed.status_code, 200, completed.get_json())
        self.assertEqual(completed.json["status"], "completed")
        self.assertNotIn(b"SYNTH_WRITEONLY_CONFIRM_74bd", completed.data)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["client"].access_account_id, "account-a")
        audit_text = repr(self.audit.events)
        self.assertNotIn("SYNTH_WRITEONLY_CONFIRM_74bd", audit_text)
        replay = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": operation_id})
        self.assertEqual(replay.status_code, 403)
        self.assertEqual(len(calls), 1)

        def request_pending(label, key):
            response = self.client.post("/oauth/mcp/v1/actions/" + action_id,
                headers=headers, json={"parameters": {"label": label},
                    "idempotency_key": key})
            self.assertEqual(response.status_code, 202, response.get_json())
            return response.json["operation_id"]

        hidden_by_permission = "never-render-after-permission-revoke"
        permission_operation = request_pending(
            hidden_by_permission, "confirm_permission_revoke_01")
        self.store.allowed = False
        permission_page = self.client.get(
            "/dashboard/assistant-actions/" + permission_operation + "/confirm")
        self.assertEqual(permission_page.status_code, 404)
        self.assertNotIn(hidden_by_permission.encode(), permission_page.data)
        self.store.allowed = True

        hidden_by_account = "never-render-after-account-disable"
        inactive_operation = request_pending(
            hidden_by_account, "confirm_account_disable_001")
        with patch.object(self.store, "account_is_active", return_value=False):
            inactive_page = self.client.get(
                "/dashboard/assistant-actions/" + inactive_operation + "/confirm")
        self.assertEqual(inactive_page.status_code, 404)
        self.assertNotIn(hidden_by_account.encode(), inactive_page.data)

        hidden_by_family = "never-render-after-family-revoke"
        revoked_operation = request_pending(
            hidden_by_family, "confirm_family_revoke_0001")
        before_revoke_page = self.client.get(
            "/dashboard/assistant-actions/" + revoked_operation + "/confirm")
        self.assertEqual(before_revoke_page.status_code, 200)
        revoke_csrf = re.search(rb'name="csrf" value="([^"]+)"',
                                before_revoke_page.data).group(1).decode()
        revoke_approval = self.client.post(
            "/dashboard/assistant-actions/" + revoked_operation + "/confirm",
            data={"csrf": revoke_csrf})
        self.assertEqual(revoke_approval.status_code, 303)
        family = next(row for row in self.adapter.oauth_store.active_families_for_subject(
            "user-1", "client", 4) if row["client_id"] == client_id)
        self.adapter.oauth_store.revoke_family(family["family_id"])
        revoked_page = self.client.get(
            "/dashboard/assistant-actions/" + revoked_operation + "/confirm")
        self.assertEqual(revoked_page.status_code, 404)
        self.assertNotIn(hidden_by_family.encode(), revoked_page.data)
        revoked_execution = self.client.post(
            "/oauth/mcp/v1/actions/execute-approved", headers=headers,
            json={"operation_id": revoked_operation})
        self.assertEqual(revoked_execution.status_code, 401)
        self.assertEqual(len(calls), 1)

    def test_superadmin_action_preflight_confirmation_and_family_bound_execution(self):
        from pathlib import Path
        from types import SimpleNamespace
        from core.contracts import ClientContext
        from core.resource_authorization import (
            AssistantActionTargetPolicy, PluginResourceAuthorizationPolicy, ResourceOperationPolicy,
            SQLiteResourceAuthorizationProvider)

        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        self.local_authorization.allow_admin = True
        self.account_directory.accounts = [{"id": "account-a", "name": "Account A"}]
        with self.client.session_transaction() as browser_session:
            browser_session["standalone_session_version"] = 7
            browser_session["standalone_gateway_binding"] = "synthetic-admin-session"

        action_id = "fixture.fixture.create"
        read_action_id = "fixture.fixture.lookup"
        associate_action_id = "fixture.fixture.associate"
        metadata = {
            "id": "fixture.create", "name": {"pt": "Criar", "en": "Create"},
            "description": {"pt": "Teste", "en": "Test"},
            "result": {"pt": "Resultado", "en": "Result"}, "version": "1.0.0",
            "parameters": {"type": "object", "properties": {
                "label": {"type": "string", "minLength": 1, "maxLength": 40}},
                "required": ["label"], "additionalProperties": False},
            "result_schema": {"type": "object", "properties": {
                "created": {"type": "boolean"}}, "required": ["created"],
                "additionalProperties": False},
            "capability": "servers:view", "scope": "account", "resource_type": None,
            "risk": "medium", "effect": "write", "operation": "create",
            "oauth_scope": "mcp:write", "confirmation_required": True,
            "service": "fixture.service",
        }
        read_metadata = {
            "id": "fixture.lookup", "name": {"pt": "Consultar", "en": "Read"},
            "description": {"pt": "Consulta", "en": "Read"},
            "result": {"pt": "Encontrado", "en": "Found"}, "version": "1.0.0",
            "parameters": {"type": "object", "properties": {
                "include": {"type": "boolean"}},
                "required": [], "additionalProperties": False},
            "result_schema": {"type": "object", "properties": {
                "found": {"type": "boolean"}}, "required": ["found"],
                "additionalProperties": False},
            "capability": "servers:view", "scope": "account", "resource_type": None,
            "risk": "low", "effect": "read", "operation": "read",
            "oauth_scope": "mcp:read", "confirmation_required": False,
            "service": "fixture.service",
        }
        associate_metadata = {
            "id": "fixture.associate", "name": {"pt": "Associar recurso", "en": "Associate resource"},
            "description": {"pt": "Liga recurso existente", "en": "Attach existing resource"},
            "result": {"pt": "Associação registada", "en": "Association recorded"},
            "version": "1.0.0",
            "parameters": {"type": "object", "properties": {
                "resource_ref": {"type": "string", "format": "resource_ref",
                                  "resource_type": "database", "minLength": 1,
                                  "maxLength": 256}},
                "required": ["resource_ref"], "additionalProperties": False},
            "result_schema": {"type": "object", "properties": {
                "status": {"type": "string", "enum": ["associated",
                    "already_associated"], "minLength": 1, "maxLength": 32}},
                "required": ["status"],
                "additionalProperties": False},
            "capability": "servers:view", "scope": "resource",
            "resource_type": "database", "risk": "critical", "effect": "write",
            "operation": "admin", "oauth_scope": "mcp:admin",
            "confirmation_required": True, "service": "fixture.service",
        }
        source = SimpleNamespace(
            manifest=SimpleNamespace(name="fixture", permissions=("servers:view",),
                resource_types=({"id": "database", "version": "1.0.0",
                    "metadata": {"name": "string"}},),
                services=("fixture.service",), resource_relations=()),
            assistant_action_catalog_enabled=False,
            approved_assistant_actions=("fixture.create", "fixture.associate"))
        manager = self.app.extensions["47flare.plugin_manager"]
        manager.sources, manager.states = {"fixture": source}, {"fixture": "enabled"}
        manager.permissions = {"servers:view"}
        manager.assistant_actions = {action_id: metadata, read_action_id: read_metadata,
                                     associate_action_id: associate_metadata}
        calls = []

        manager.assistant_action_handlers = {
            action_id: lambda **kwargs: calls.append(kwargs) or {"created": True},
            read_action_id: lambda **_kwargs: {"found": True},
            associate_action_id: lambda **kwargs: (
                calls.append(kwargs) or kwargs["resource_account_edge_command"].apply()),
        }
        manager.services.authorization = self.local_authorization
        self.store.resource_service_id_for_key = lambda account, _key, _plugin: (
            "fixture-service-a" if account == "account-a" else None)
        self.store.resource_service_is_active = lambda account, service, _plugin: (
            account == "account-a" and service == "fixture-service-a")

        account_policy = PluginResourceAuthorizationPolicy("fixture", "fixture.service", "account", {
            "create": ResourceOperationPolicy("servers:view", ("servers:view",),
                ("POST",), max_ttl_seconds=300,
                assistant_action_versions={action_id: "1.0.0"}),
            "read": ResourceOperationPolicy("servers:view", ("servers:view",),
                ("GET",), max_ttl_seconds=300,
                assistant_action_versions={read_action_id: "1.0.0"}),
        })
        database_policy = PluginResourceAuthorizationPolicy("fixture", "fixture.service", "database", {
            "admin": ResourceOperationPolicy("servers:view", ("servers:view",),
                ("POST",), max_ttl_seconds=300,
                assistant_action_versions={associate_action_id: "1.0.0"},
                assistant_action_target_slots={associate_action_id:
                    ("source", "destination")},
                assistant_action_policy_revisions={associate_action_id:
                    "fixture-association-v1"},
                assistant_action_target_bindings={associate_action_id:
                    AssistantActionTargetPolicy(
                        command_plugin_id="fixture",
                        command_service_key="fixture.service",
                        capability="servers:view", oauth_scope="mcp:admin",
                        target_provider_id="fixture",
                        target_resource_type="database",
                        target_service_key="fixture.service",
                        relation_type="servers-manager.inventory-account-association.v1",
                        confirmation_class="privileged")}),
        })

        class ProviderIdentity:
            @staticmethod
            def current_identity():
                from flask import session
                return (Identity("admin-1", None, "superadmin", True)
                        if session.get("standalone_session_version") == 7 else None)

        provider = SQLiteResourceAuthorizationProvider(
            Path(self.root) / "resource-auth-test.sqlite3", policies={
                "fixture": (account_policy, database_policy)},
            identity=ProviderIdentity(),
            account_context_resolver=lambda account: (ClientContext(account, account, True)
                if account in {"account-a", "account-b"} else None),
            account_is_active=self.store.account_is_active,
            services_for_account=lambda account: ([{"id": "fixture-service-" + account[-1],
                "plugin_id": "fixture", "service_key": "fixture.service",
                "status": "active", "catalog_status": "active"}]
                if account in {"account-a", "account-b"} else []),
            service_is_active=lambda account, service, plugin: (
                account in {"account-a", "account-b"}
                and service == "fixture-service-" + account[-1]
                and plugin == "fixture"),
            plugin_is_active=lambda plugin: manager.states.get(plugin) == "enabled",
            resource_is_active=lambda **values: (
                values["account_id"] == "account-a" and values["resource_id"] == "db-a"
                and values["service_id"] == "fixture-service-a"
                and values["resource_type"] == "database"),
            admin_authorize=lambda identity, context, _policy, _operation, _resource: (
                self.local_authorization.authorize_admin_subject(
                    identity.subject_id, 7, type("Request", (), {
                        "permission": "admin:resources:authorize",
                        "client": context})()).allowed),
            admin_authorization_is_live=lambda **_values: False,
            assistant_action_admin_authorization_is_live=lambda **values: (
                values["actor_id"] == "admin-1" and values["session_version"] == 7
                and values["account_id"] in {"account-a", "account-b"}
                and self.auth_store.get_active_admin("admin-1").get("session_version") == 7),
            assistant_action_targets_are_live=lambda **values: (
                values["targets"].for_slot("source").resource_id == "db-a"
                and values["targets"].for_slot("source").account_id == "account-a"
                and values["targets"].for_slot("destination").account_id == "account-b"),
            plugin_permission_is_declared=lambda plugin, permission: (
                plugin == "fixture" and permission == "servers:view"),
            audit=lambda event, fields: self.audit.emit(event, fields),
            oauth_family_is_active=lambda family, client: (
                self.adapter.oauth_store.family_is_active(family, client)))
        self.adapter.resource_authorization = provider
        backing_registry = self.adapter.resource_registry

        class HostEdgeRegistry:
            def __init__(self):
                self.receipts = {}
                self.apply_count = 0

            def for_plugin(self, *args, **kwargs):
                return backing_registry.for_plugin(*args, **kwargs)

            def resolve_active_resource_metadata(self, **values):
                if (values.get("resource_id") == "db-a"
                        and values.get("resource_type") == "database"
                        and values.get("account_id") == "account-a"
                        and values.get("plugin_id") == "fixture"
                        and values.get("allowed_metadata_keys") ==
                            ("database_name", "name", "display_name", "label")):
                    return {"name": "patricia-db-synthetic"}
                return None

            def build_host_account_edge_handoff(self, **values):
                return SimpleNamespace(**values)

            def host_account_edge_command(self, handoff, *, authorizer,
                                          relation_is_allowed):
                registry = self

                class Capability:
                    active = True

                    def apply(self):
                        if not self.active:
                            raise PermissionError("edge_capability_closed")
                        if not authorizer(handoff) or not relation_is_allowed(handoff):
                            raise PermissionError("edge_command_denied")
                        registry.apply_count += 1
                        result = {"status": "associated"}
                        registry.receipts[handoff.command_id] = (
                            handoff.binding_digest, handoff.action_id,
                            handoff.action_version, handoff.policy_revision, result)
                        return result

                    def close(self):
                        self.active = False

                return Capability()

            def resolve_host_account_edge_receipt(self, *, command_id,
                    binding_digest, action_id, action_version, policy_revision):
                row = self.receipts.get(command_id)
                if row is None:
                    return {"status": "pending", "binding_digest": binding_digest}
                if (row[0] != binding_digest or row[1] != action_id
                        or row[2] != action_version or row[3] != policy_revision):
                    return {"status": "conflict", "binding_digest": binding_digest}
                return {"status": "completed", "binding_digest": binding_digest,
                        "result": row[4]}

        host_registry = HostEdgeRegistry()
        self.adapter.resource_registry = host_registry
        self.adapter.oauth_store.assistant_action_family_revoker = (
            provider.revoke_assistant_action_family_internal)
        self.adapter.configure_action_runtime(self.root, b"s" * 32)
        self.local_authorization.allowed_admin_accounts = {"account-a", "account-b"}
        self.account_directory.accounts = [
            {"id": "account-a", "name": "Patricia Example"},
            {"id": "account-b", "name": "Destination Example"}]
        self.store.resource_service_id_for_key = lambda account, _key, _plugin: (
            "fixture-service-" + account[-1]
            if account in {"account-a", "account-b"} else None)
        self.store.resource_service_is_active = lambda account, service, _plugin: (
            account in {"account-a", "account-b"}
            and service == "fixture-service-" + account[-1])

        def action_grant_count():
            db = provider._connect()
            try:
                return db.execute(
                    "SELECT COUNT(*) FROM assistant_action_resource_authorizations "
                    "WHERE revoked_at IS NULL"
                ).fetchone()[0]
            finally:
                db.close()

        verifier = "z" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a", "account-b"],
            scope="mcp:read mcp:write mcp:admin")
        tokens = self._token(client_id, code, verifier)
        account_page = self.client.get("/dashboard/admin/core/mcp-account-context")
        account_csrf = re.search(rb'name="csrf" value="([^"]+)"',
                                  account_page.data).group(1).decode()
        lookup = self.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": account_csrf, "lookup": "1", "account_name": "Patricia Example"})
        self.assertEqual(lookup.status_code, 200)
        account_selector_match = re.search(
            rb'name="selector" value="([0-9a-f]{64})"', lookup.data)
        self.assertIsNotNone(account_selector_match, lookup.get_data(as_text=True))
        account_selector = account_selector_match.group(1).decode()
        selected = self.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": account_csrf, "select": "1", "selector": account_selector,
            "account_name": "Patricia Example"})
        self.assertEqual(selected.status_code, 303)
        headers = {"Authorization": "Bearer " + tokens["access_token"]}
        catalog = self.client.get("/oauth/mcp/v1/actions", headers=headers)
        self.assertEqual(catalog.status_code, 200, catalog.get_json())
        self.assertEqual({row["id"] for row in catalog.json["actions"]},
                         {action_id, read_action_id, associate_action_id})
        read_result = self.client.post("/oauth/mcp/v1/actions/" + read_action_id,
            headers=headers, json={"parameters": {"include": True},
                "idempotency_key": "superadmin_read_request_0001"})
        self.assertEqual(read_result.status_code, 200, read_result.get_json())
        self.assertEqual(read_result.json["status"], "completed")
        self.assertEqual(read_result.json["result"], {"found": True})
        self.assertEqual(action_grant_count(), 0)
        requested = self.client.post("/oauth/mcp/v1/actions/" + action_id,
            headers=headers, json={"parameters": {"label": "synthetic-superadmin"},
                "idempotency_key": "superadmin_action_request_01"})
        self.assertEqual(requested.status_code, 202, requested.get_json())
        operation_id = requested.json["operation_id"]
        self.assertEqual(calls, [])
        self.assertEqual(action_grant_count(), 0)
        page = self.client.get("/dashboard/assistant-actions/" + operation_id + "/confirm")
        self.assertEqual(page.status_code, 200)
        self.assertEqual(action_grant_count(), 0)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        approved = self.client.post("/dashboard/assistant-actions/" + operation_id + "/confirm",
                                    data={"csrf": csrf})
        self.assertEqual(approved.status_code, 303)
        self.assertEqual(calls, [])
        # A Superadmin's one-account consent cannot replace an explicit
        # audited account binding after a confirmation has been approved.
        family = next(row for row in self.adapter.oauth_store.active_families_for_subject(
            "admin-1", "superadmin", 7) if row["client_id"] == client_id)
        db = self.adapter.action_store._connect()
        try:
            db.execute("DELETE FROM assistant_action_account_contexts "
                       "WHERE family_hash=? AND client_hash=?",
                (self.adapter.action_store._mac("oauth-family", family["family_id"]),
                 self.adapter.action_store._mac("oauth-client", client_id)))
            db.commit()
        finally:
            db.close()
        self.assertIsNone(self.adapter.action_store.selected_oauth_account_context(
            family_id=family["family_id"], client_id=client_id,
            actor_id="admin-1", session_version=7, require_audit=True))
        unbound = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": operation_id})
        self.assertIn(unbound.status_code, (401, 403), unbound.get_json())
        self.assertEqual(calls, [])
        self.assertTrue(self.adapter.action_store.select_oauth_account_context(
            family_id=family["family_id"], client_id=client_id,
            actor_id="admin-1", session_version=7, account_id="account-a",
            expires_at=int(time.time()) + 300,
            audit_correlation_id="d" * 32))
        # The OAuth MCP routes drain the durable audit outbox before dispatch.
        executed = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": operation_id})
        self.assertEqual(executed.status_code, 200, executed.get_json())
        self.assertEqual(executed.json["status"], "completed")
        self.assertEqual(len(calls), 1)

        self.assertEqual(action_grant_count(), 1)
        # A declaration without the Core Registry command factory/receipt policy
        # is deliberately hidden and cannot reach a plugin handler.
        associate_request = self.client.post(
            "/oauth/mcp/v1/actions/" + associate_action_id, headers=headers,
            json={"resource_id": "db-a", "parameters": {"resource_ref": "db-a"},
                  "idempotency_key": "target_association_request_01"})
        self.assertEqual(associate_request.status_code, 202, associate_request.get_json())
        association_operation_id = associate_request.json["operation_id"]
        association_page = self.client.get(
            "/dashboard/assistant-actions/" + association_operation_id + "/confirm")
        self.assertEqual(association_page.status_code, 200)
        destination_csrf = re.search(rb'name="csrf" value="([^"]+)"',
                                     association_page.data).group(1).decode()
        selected_destination = self.client.post(
            "/dashboard/assistant-actions/" + association_operation_id + "/confirm",
            data={"csrf": destination_csrf, "destination_name": "Destination Example"})
        self.assertEqual(selected_destination.status_code, 303)
        association_page = self.client.get(
            "/dashboard/assistant-actions/" + association_operation_id + "/confirm")
        self.assertEqual(association_page.status_code, 200)
        self.assertIn(b"patricia-db-synthetic", association_page.data)
        self.assertIn(b"fixture.fixture.associate", association_page.data)
        self.assertIn(b"action_version", association_page.data)
        self.assertIn(b"1.0.0", association_page.data)
        self.assertIn(b"database", association_page.data)
        self.assertIn(b"db-a", association_page.data)
        self.assertIn(b"Patricia Example", association_page.data)
        self.assertIn(b"account-a", association_page.data)
        self.assertIn(b"Destination Example", association_page.data)
        self.assertIn(b"account-b", association_page.data)
        # This is a presentation/CSRF regression with a synthetic fixture policy;
        # the relation identifier matches the reviewed host-owned contract.
        self.assertIn(b"servers-manager.inventory-account-association.v1",
                      association_page.data)
        self.assertIn(b"acesso ao recurso", association_page.data)
        association_csrf = re.search(rb'name="csrf" value="([^"]+)"',
                                     association_page.data).group(1).decode()
        approved_association = self.client.post(
            "/dashboard/assistant-actions/" + association_operation_id + "/confirm",
            data={"csrf": association_csrf,
                  # Once the target is bound, a second destination selector is ignored.
                  "destination_name": "Patricia Example"})
        self.assertEqual(approved_association.status_code, 303)
        approved_page = self.client.get(
            "/dashboard/assistant-actions/" + association_operation_id +
            "/confirm?confirmed=1")
        self.assertEqual(approved_page.status_code, 200)
        self.assertIn("Confirmação registada".encode(), approved_page.data)
        self.assertNotIn(b"account-b", approved_page.data)
        self.assertNotIn(b"db-a", approved_page.data)
        replay_approval = self.client.post(
            "/dashboard/assistant-actions/" + association_operation_id + "/confirm",
            data={"csrf": association_csrf, "destination_name": "Patricia Example"})
        self.assertEqual(replay_approval.status_code, 404)
        approved_payload = self.adapter.action_store.approved_pending_for_execution(
            association_operation_id, actor_id="admin-1", session_version=7)
        self.assertIsNotNone(approved_payload)
        self.assertEqual(approved_payload["destination_label"], "Destination Example")
        self.assertEqual(approved_payload["authorized_targets"][1]["account_id"],
                         "account-b")
        self.assertEqual(host_registry.apply_count, 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(action_grant_count(), 1)
        family = next(row for row in self.adapter.oauth_store.active_families_for_subject(
            "admin-1", "superadmin", 7) if row["client_id"] == client_id)
        self.adapter.oauth_store.revoke_family(family["family_id"])
        self.assertFalse(provider.revalidate_assistant_action_grant(
            principal=SimpleNamespace(identity=Identity("admin-1", None, "superadmin", True),
                oauth_family_id=family["family_id"], client_id=client_id,
            session_version=7, oauth_scopes=frozenset({"mcp:read", "mcp:write", "mcp:admin"}),
            account_ids=("account-a", "account-b")),
            action=type("Action", (), {"id": action_id, "version": "1.0.0",
                "operation": "create", "capability": "servers:view",
                "oauth_scope": "mcp:write", "scope": "account",
                "resource_type": None, "service": "fixture.service"})(),
            client_context=ClientContext("account-a", "account-a", True)))
        self.assertEqual(action_grant_count(), 0)
        revoked_call = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": operation_id})
        self.assertEqual(revoked_call.status_code, 401)
        revoked_read = self.client.post("/oauth/mcp/v1/actions/" + read_action_id,
            headers=headers, json={"parameters": {"include": True},
                "idempotency_key": "superadmin_read_after_revoke_01"})
        self.assertEqual(revoked_read.status_code, 401)
        self.assertEqual(len(calls), 1)

    def test_core_customer_creation_http_confirmation_and_receipt_recovery(self):
        from core.administration import AdministrationStore
        from core.external_oauth import _ExternalAuthorization
        from core.assistant_core_actions import CUSTOMER_CREATE_ID
        from core.local_auth import LocalAuthStore

        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        self.local_authorization.allow_admin = True
        self.account_directory.accounts = [{"id": "account-a", "name": "Synthetic Account A"}]
        with self.client.session_transaction() as browser_session:
            browser_session["standalone_session_version"] = 7
            browser_session["standalone_gateway_binding"] = "synthetic-admin-session"

        administration = AdministrationStore(Path(self.root) / "customer-create.sqlite3")
        LocalAuthStore(administration.path).initialize_schema()
        administration.initialize_schema()
        administration.create_package("admin-1", "MCP Synthetic Package", "", [])
        self.adapter.store = administration
        self.adapter.authorization = _ExternalAuthorization(
            administration, self.local_authorization,
            self.app.extensions["47flare.plugin_manager"])

        def admin_authorization(subject, version, request_):
            return AuthorizationDecision(
                subject == "admin-1" and version == 7
                and request_.identity.role == "superadmin"
                and request_.permission in {"admin:accounts:view", "admin:core"},
                "synthetic_admin_policy")

        self.local_authorization.authorize_admin_subject = admin_authorization
        self.adapter.configure_action_runtime(self.root, b"c" * 32,
            core_customer_create_policy={
                "action_id": CUSTOMER_CREATE_ID, "version": "1.0.0",
                "confirmation_class": "privileged", "revision": "synthetic-core-policy-v1",
            })

        verifier = "q" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a"],
            scope="mcp:read mcp:admin")
        tokens = self._token(client_id, code, verifier)
        headers = {"Authorization": "Bearer " + tokens["access_token"]}

        catalog = self.client.get("/oauth/mcp/v1/actions", headers=headers)
        self.assertEqual(catalog.status_code, 200, catalog.get_json())
        action_ids = {row["id"] for row in catalog.json["actions"]}
        self.assertEqual(action_ids, {"core.packages.search", CUSTOMER_CREATE_ID})
        searched = self.client.post("/oauth/mcp/v1/actions/core.packages.search",
            headers=headers, json={"parameters": {"query": "Synthetic", "limit": 10,
                "offset": 0}, "idempotency_key": "core-package-search-request-01"})
        self.assertEqual(searched.status_code, 200, searched.get_json())
        self.assertEqual(searched.json["result"]["items"], [{
            "package_name": "MCP Synthetic Package", "package_version": 1,
        }])
        self.assertNotIn("package_id", str(searched.json))

        request_body = {"parameters": {
            "account_name": "MCP Synthetic Customer",
            "display_name": "Synthetic Contact",
            "email": "mcp-synthetic@example.test",
            "package_name": "MCP Synthetic Package",
            "package_version": 1,
        }, "idempotency_key": "core-customer-create-request-01"}
        requested = self.client.post("/oauth/mcp/v1/actions/" + CUSTOMER_CREATE_ID,
            headers=headers, json=request_body)
        self.assertEqual(requested.status_code, 202, requested.get_json())
        operation_id = requested.json["operation_id"]
        self.assertEqual(administration.snapshot()["accounts"], [])

        page = self.client.get("/dashboard/assistant-actions/" + operation_id + "/confirm")
        self.assertEqual(page.status_code, 200, page.get_data(as_text=True))
        self.assertIn(b"cria uma conta de cliente", page.data)
        self.assertIn(b"MCP Synthetic Package", page.data)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        approved = self.client.post(
            "/dashboard/assistant-actions/" + operation_id + "/confirm",
            data={"csrf": csrf})
        self.assertEqual(approved.status_code, 303)

        broker = self.adapter.action_runtime.broker
        original_handler = broker.handlers[CUSTOMER_CREATE_ID]
        dispatches = []

        def commit_then_lose_response(**kwargs):
            result = original_handler(**kwargs)
            dispatches.append(result)
            if len(dispatches) == 1:
                raise RuntimeError("synthetic response lost after Core commit")
            return result

        broker.handlers[CUSTOMER_CREATE_ID] = commit_then_lose_response
        first = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": operation_id})
        self.assertEqual(first.status_code, 503, first.get_json())
        self.assertEqual(len(administration.snapshot()["accounts"]), 1)
        resolver = broker.receipt_resolvers[CUSTOMER_CREATE_ID]
        receipts = []
        def capture_receipt(**kwargs):
            receipt = resolver(**kwargs)
            receipts.append(receipt)
            return receipt
        broker.receipt_resolvers[CUSTOMER_CREATE_ID] = capture_receipt
        authorization_claim = self.authorization_coordinator.claim_for_request(operation_id)
        recovered = self.client.post("/oauth/mcp/v1/actions/execute-approved",
            headers=headers, json={"operation_id": operation_id})
        self.assertEqual(recovered.status_code, 200, recovered.get_json())
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0]["status"], "completed")
        self.assertEqual(receipts[0]["binding_digest"],
                         authorization_claim.binding_digest)
        self.assertEqual(recovered.json["result"], dispatches[0])
        self.assertEqual(len(dispatches), 1)
        snapshot = administration.snapshot()
        self.assertEqual(len(snapshot["accounts"]), 1)
        self.assertEqual(len(snapshot["users"]), 1)
        self.assertEqual(snapshot["memberships"][0]["role"], "manager")
        self.assertEqual(snapshot["account_packages"][0]["package_version"], 1)
        self.assertTrue({"account.created", "membership.created", "package.assigned"}
            .issubset({row["event"] for row in snapshot["audit"]}))

    def test_action_runtime_startup_quarantines_stale_execution_and_audits_count(self):
        self.adapter.configure_action_runtime(self.root, b"w" * 32)
        binding = ConfirmationBinding(
            actor_id="user-1", account_id="account-a",
            action_id="fixture.fixture.create", action_version="1.0.0",
            parameters_hash="a" * 64, resource_id=None,
            idempotency_key="startup_stale_execution_001", client_id="client-a",
            session_version=4, oauth_scope_hash=None, resource_revision=None,
            oauth_family_id="family-a")
        claim = self.adapter.action_store.claim(
            binding, confirmation_token=None, confirmation_required=False)
        db = sqlite3.connect(self.adapter.action_store.path)
        try:
            db.execute("UPDATE assistant_action_invocations SET updated_at=0 WHERE operation_id=?",
                       (claim.operation_id,))
            db.commit()
        finally:
            db.close()
        self.adapter.configure_action_runtime(self.root, b"w" * 32)

        self.assertEqual(self.adapter.action_store.receipt(binding).state, "uncertain")
        event = next(fields for name, fields in self.audit.events
                     if name == "assistant_action_stale_executions_quarantined")
        self.assertEqual(event, {"count": 1, "reason_code": "execution_lease_expired"})

    def test_multiple_account_consent_and_client_logout_take_effect(self):
        verifier = "m" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a", "account-b"])
        tokens = self._token(client_id, code, verifier)
        accounts = self.client.post("/oauth/mcp/v1/tools/available_accounts",
            headers={"Authorization": "Bearer " + tokens["access_token"]}, json={})
        self.assertEqual(accounts.json, [])
        account_b = self.client.post("/oauth/mcp/v1/tools/available_services",
            headers={"Authorization": "Bearer " + tokens["access_token"]},
            json={"account_id": "account-b"})
        self.assertEqual(account_b.status_code, 403)
        self.store.session_valid = False
        logged_out = self.client.post("/oauth/mcp/v1/tools/current_identity",
            headers={"Authorization": "Bearer " + tokens["access_token"]}, json={})
        self.assertEqual(logged_out.status_code, 401)

    def test_account_search_is_limited_to_consented_ids_and_admin_scope(self):
        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        self.local_authorization.allow_admin = True
        self.account_directory.accounts = [
            {"id": "account-a", "name": "Patricia Example"},
            {"id": "account-b", "name": "Patricia Services"},
        ]
        verifier = "z" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a", "account-b"])
        tokens = self._token(client_id, code, verifier)
        headers = {"Authorization": "Bearer " + tokens["access_token"]}

        denied = self.client.post("/oauth/mcp/v1/tools/search_accounts",
            headers=headers, json={"query": "Patricia"})
        self.assertEqual(denied.status_code, 403)

        # A fresh OAuth family receives only the explicitly requested admin scope.
        self.client.post("/oauth/revoke", data={"client_id": client_id,
            "token": tokens["access_token"]})
        admin_client, admin_code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a", "account-b"],
            scope="mcp:read mcp:admin")
        admin_tokens = self._token(admin_client, admin_code, verifier)
        result = self.client.post("/oauth/mcp/v1/tools/search_accounts",
            headers={"Authorization": "Bearer " + admin_tokens["access_token"]},
            json={"query": "Patricia", "page_size": 1})
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json["items"], [{"display_name": "Patricia Example"}])
        self.assertEqual(result.json["next_cursor"], "1")
        serialized = result.get_data(as_text=True)
        self.assertNotIn("account-a", serialized)
        self.assertNotIn("account-b", serialized)

        self.local_authorization.allow_admin = False
        revoked = self.client.post("/oauth/mcp/v1/tools/search_accounts",
            headers={"Authorization": "Bearer " + admin_tokens["access_token"]},
            json={"query": "Patricia"})
        self.assertEqual(revoked.status_code, 403)

    def test_account_entitlements_requires_live_admin_permission_and_hides_internal_ids(self):
        from core.external_oauth import _OAUTH_PRINCIPAL, _RequestPrincipal
        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        self.local_authorization.allow_admin = True
        self.local_authorization.allowed_admin_accounts.add("account-a")
        self.store.account_package_entitlements = lambda account_id: (
            {"package_name": "Synthetic plan", "version": 2,
             "entitlements": ({"capability": "servers:view", "resource_type": "*"},),
             "features": ()},)
        principal = _RequestPrincipal(
            Identity("admin-1", None, "superadmin", True), 7, "s" * 64,
            ("account-a",), "client-a", "mcp:read mcp:admin", "2099-01-01T00:00:00Z",
            "f" * 32, None)
        token = _OAUTH_PRINCIPAL.set(principal)
        try:
            rows = self.adapter._account_entitlements(principal.identity, "account-a")
            self.assertEqual(rows[0]["package_name"], "Synthetic plan")
            self.assertNotIn("account_id", repr(rows))
            self.assertNotIn("package_id", repr(rows))
            self.local_authorization.allow_admin = False
            with self.assertRaises(PermissionError):
                self.adapter._account_entitlements(principal.identity, "account-a")
        finally:
            _OAUTH_PRINCIPAL.reset(token)

    def test_superadmin_session_revocation_invalidates_consent_account_reads(self):
        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        self.local_authorization.allow_admin = True
        self.account_directory.accounts = [
            {"id": "account-a", "name": "Account A"},
            {"id": "account-b", "name": "Account B"}]
        list_calls_before_mcp = self.account_directory.list_active_calls
        self.account_directory.list_active_calls = 0
        verifier = "p" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
            self._challenge(verifier), account_ids=["account-a"])
        tokens = self._token(client_id, code, verifier)
        list_calls_before_mcp = self.account_directory.list_active_calls
        self.account_directory.fail_list_active = True
        identity = self.client.post("/oauth/mcp/v1/tools/current_identity",
            headers={"Authorization": "Bearer " + tokens["access_token"]}, json={})
        self.assertEqual(identity.status_code, 200)
        self.assertEqual(identity.json["role"], "superadmin")
        self.assertEqual(identity.json["account_selected"], False)
        accounts = self.client.post("/oauth/mcp/v1/tools/available_accounts",
            headers={"Authorization": "Bearer " + tokens["access_token"]}, json={})
        self.assertEqual(accounts.status_code, 200)
        self.assertEqual(accounts.json, [])
        self.local_authorization.allowed_admin_accounts.clear()
        self.assertEqual(self.account_directory.list_active_calls, list_calls_before_mcp)
        self.auth_store.admin_version = 8
        revoked_accounts = self.client.post("/oauth/mcp/v1/tools/available_accounts",
            headers={"Authorization": "Bearer " + tokens["access_token"]}, json={})
        self.assertEqual(revoked_accounts.status_code, 401)
        self.auth_store.admin_version = 7
        services = self.client.post("/oauth/mcp/v1/tools/available_services",
            headers={"Authorization": "Bearer " + tokens["access_token"]},
            json={"account_id": "account-a"})
        self.assertEqual(services.status_code, 403)
        denied = self.client.post("/oauth/mcp/v1/tools/available_services",
            headers={"Authorization": "Bearer " + tokens["access_token"]},
            json={"account_id": "account-b"})
        self.assertEqual(denied.status_code, 403)

    def test_superadmin_consent_shows_accounts_allowed_by_global_core_policy(self):
        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        self.local_authorization.allow_admin = True
        self.account_directory.accounts = [
            {"id": "account-a", "name": "Account A"},
            {"id": "account-b", "name": "Account B"}]
        registration = self.client.post("/oauth/register", json={
            "client_name": "Consent Destination Test",
            "redirect_uris": ["https://client.example/callback"]})
        self.assertEqual(registration.status_code, 201)
        query = {"response_type": "code", "client_id": registration.json["client_id"],
            "redirect_uri": "https://client.example/callback", "scope": "mcp:read",
            "state": "safe-state", "code_challenge": self._challenge("w" * 48),
            "code_challenge_method": "S256", "resource": "https://core.test/mcp"}
        page = self.client.get("/oauth/authorize", query_string=query)
        self.assertEqual(page.status_code, 200)
        html = page.get_data(as_text=True)
        self.assertIn("Consent Destination Test", html)
        self.assertIn("https://client.example/callback", html)
        self.assertIn("Account A", html)
        self.assertIn("Account B", html)
        csrf = re.search(rb'name=csrf value="([^\"]+)"', page.data).group(1).decode()
        allowed = self.client.post("/oauth/authorize", data=dict(query, csrf=csrf,
            decision="allow", account_id=["account-b"]))
        self.assertEqual(allowed.status_code, 302)
        self.assertTrue(allowed.headers["Location"].startswith(
            "https://client.example/callback?"))
        audit_text = repr(self.audit.events)
        self.assertNotIn("client.example/callback", audit_text)
        self.assertNotIn("safe-state", audit_text)
        self.assertNotIn("account-b", audit_text)

    def test_oauth_account_resolver_is_consent_scoped_and_fails_closed(self):
        self.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        self.auth_store.admin_version = 7
        self.local_authorization.allow_admin = True
        self.account_directory.accounts = [
            {"id": "account-a", "name": "Account A"},
            {"id": "account-b", "name": "Account B"}]
        rows = self.oauth_account_resolver.list_consented_accounts(
            Identity("admin-1", None, "superadmin", True), 7, ("account-a",))
        self.assertEqual(rows, ({"account_id": "account-a", "name": "Account A"},))
        self.assertNotIn("Account B", repr(rows))
        self.assertEqual(self.account_directory.list_active_calls, 0)

        class IdentityProvider:
            store = self.auth_store
            @staticmethod
            def current_identity(): return None

        actual_resolver = OAuthAccountResolver(
            CoreLocalAuthorization(IdentityProvider()),
            self.account_directory.active_summary,
            lambda account_id: account_id == "account-a")
        # A-only consent cannot enumerate B even though Core's real policy
        # authorizes the active Superadmin for canonical admin:* permissions.
        self.auth_store.admin_version = None
        with self.assertRaisesRegex(PermissionError, "mcp_admin_permission_denied"):
            actual_resolver.list_consented_accounts(
                Identity("admin-1", None, "superadmin", True), 7, ("account-a",))
        self.auth_store.admin_version = 7
        rows = actual_resolver.list_consented_accounts(
            Identity("admin-1", None, "superadmin", True), 7,
            ("account-a", "account-b"))
        self.assertEqual(rows, ({"account_id": "account-a", "name": "Account A"},))

        unavailable_auth_resolver = OAuthAccountResolver(
            object(), self.account_directory.active_summary,
            self.store.account_is_active)
        with self.assertRaisesRegex(PermissionError,
                                    "mcp_account_directory_unavailable"):
            unavailable_auth_resolver.list_consented_accounts(
                Identity("admin-1", None, "superadmin", True), 7,
                ("account-a",))

        def unavailable_summary(account_id):
            raise RuntimeError("synthetic storage unavailable")
        self.oauth_account_resolver = OAuthAccountResolver(
            CoreLocalAuthorization(IdentityProvider()), unavailable_summary,
            self.store.account_is_active)
        with self.assertRaisesRegex(PermissionError, "mcp_account_directory_unavailable"):
            self.oauth_account_resolver.list_consented_accounts(
                Identity("admin-1", None, "superadmin", True), 7, ("account-a",))

    def test_fallback_adapter_audit_hashes_actor_and_omits_raw_subject(self):
        from types import SimpleNamespace
        subject = "sensitive-superadmin-subject"
        self.adapter._audit(SimpleNamespace(identity=Identity(subject, None,
            "superadmin", True)), "available_accounts", None, "allowed")
        event, fields = self.audit.events[-1]
        self.assertEqual(event, "mcp.tool.available_accounts")
        self.assertEqual(fields["actor_hash"], sha256(subject.encode()).hexdigest())
        self.assertNotIn(subject, repr(fields))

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
        valid_retry = self.client.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": client_id,
            "code": code, "redirect_uri": "http://127.0.0.1/callback",
            "code_verifier": verifier})
        self.assertEqual(valid_retry.status_code, 200)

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

        invalid_scope = self.client.get("/oauth/authorize", query_string={
            "response_type": "code", "client_id": client_id,
            "redirect_uri": "http://127.0.0.1/callback", "scope": "mcp:root",
            "code_challenge": self._challenge(verifier), "code_challenge_method": "S256"})
        self.assertEqual(invalid_scope.status_code, 400)

    def test_write_scope_is_explicitly_shown_and_preserved_in_token(self):
        verifier = "w" * 48
        redirect_uri = "http://127.0.0.1/callback"
        client_id, code = self._authorize(redirect_uri, self._challenge(verifier),
                                          scope="mcp:read mcp:write")
        token = self._token(client_id, code, verifier)
        self.assertEqual(set(token["scope"].split()), {"mcp:read", "mcp:write"})
        token_row = self.app.extensions["47flare.external_oauth.store"].token(
            token["access_token"], "access")
        self.assertEqual(set(token_row.row["scope"].split()), {"mcp:read", "mcp:write"})

    def test_concurrent_refresh_replay_revokes_the_entire_family_atomically(self):
        verifier = "c" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
                                          self._challenge(verifier))
        tokens = self._token(client_id, code, verifier)
        barrier = threading.Barrier(3)
        results = []
        failures = []

        def refresh_once():
            client = self.app.test_client()
            barrier.wait(timeout=5)
            try:
                response = client.post("/oauth/token", data={
                    "grant_type": "refresh_token", "client_id": client_id,
                    "refresh_token": tokens["refresh_token"]})
                results.append((response.status_code, response.get_json(silent=True)))
            except Exception as exc:  # surfaced after joining so thread errors fail the test
                failures.append(type(exc).__name__)

        threads = [threading.Thread(target=refresh_once) for _ in range(2)]
        for thread in threads:
            thread.start()
        barrier.wait(timeout=5)
        for thread in threads:
            thread.join(timeout=10)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(failures, [])
        self.assertEqual(sorted(status for status, _ in results), [200, 400])
        winning_tokens = next(body for status, body in results if status == 200)
        introspection = self.client.post("/oauth/introspect", data={
            "token": winning_tokens["access_token"]},
            headers={"Authorization": "Bearer " + "i" * 40})
        self.assertFalse(introspection.json["active"])
        family_rows = self.app.extensions["47flare.external_oauth.store"]._connect()
        try:
            self.assertEqual(family_rows.execute(
                "SELECT COUNT(*) FROM oauth_tokens WHERE revoked=0").fetchone()[0], 0)
        finally:
            family_rows.close()

    def test_concurrent_authorization_code_exchange_claims_once_and_replay_revokes(self):
        verifier = "k" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
                                          self._challenge(verifier))
        barrier = threading.Barrier(3)
        responses = []
        failures = []

        def exchange_once():
            client = self.app.test_client()
            barrier.wait(timeout=5)
            try:
                response = client.post("/oauth/token", data={
                    "grant_type": "authorization_code", "client_id": client_id,
                    "code": code, "redirect_uri": "http://127.0.0.1/callback",
                    "code_verifier": verifier, "resource": "https://core.test/mcp"})
                responses.append((response.status_code, response.get_json(silent=True)))
            except Exception as exc:
                failures.append(type(exc).__name__)

        threads = [threading.Thread(target=exchange_once) for _ in range(2)]
        for thread in threads:
            thread.start()
        barrier.wait(timeout=5)
        for thread in threads:
            thread.join(timeout=10)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(failures, [])
        statuses = [status for status, _ in responses]
        self.assertTrue(all(status in {200, 400} for status in statuses), statuses)
        self.assertLessEqual(statuses.count(200), 1, statuses)
        self.assertGreaterEqual(statuses.count(400), 1, statuses)
        tokens = next((body for status, body in responses if status == 200), None)

        db = sqlite3.connect(self.root + "/external-oauth.sqlite3")
        try:
            active_families = db.execute(
                "SELECT COUNT(DISTINCT family_id) FROM oauth_tokens WHERE revoked=0").fetchone()[0]
            self.assertLessEqual(active_families, 1)
            linked = db.execute("SELECT COUNT(*) FROM oauth_tokens "
                "WHERE authorization_code_hash=?",
                (sha256(code.encode()).hexdigest(),)).fetchone()[0]
            self.assertEqual(linked, 2 if tokens is not None else 0)
        finally:
            db.close()

        replay = self.client.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": client_id,
            "code": code, "redirect_uri": "http://127.0.0.1/callback",
            "code_verifier": verifier, "resource": "https://core.test/mcp"})
        self.assertEqual(replay.status_code, 400)
        if tokens is not None:
            inactive = self.client.post("/oauth/introspect", data={
                "token": tokens["access_token"]},
                headers={"Authorization": "Bearer " + "i" * 40})
            self.assertFalse(inactive.json["active"])
        else:
            db = sqlite3.connect(self.root + "/external-oauth.sqlite3")
            try:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM oauth_tokens").fetchone()[0], 0)
            finally:
                db.close()

    def test_authorization_code_replay_between_claim_and_save_blocks_first_issuer(self):
        verifier = "j" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
                                          self._challenge(verifier))
        store = self.app.extensions["47flare.external_oauth.store"]
        original_save = store.save_token
        claimed = threading.Event()
        release = threading.Event()
        results = []

        def pause_after_claim(*args, **kwargs):
            claimed.set()
            if not release.wait(timeout=5):
                raise TimeoutError("test did not release token save")
            return original_save(*args, **kwargs)

        store.save_token = pause_after_claim
        def first_exchange():
            response = self.app.test_client().post("/oauth/token", data={
                "grant_type": "authorization_code", "client_id": client_id,
                "code": code, "redirect_uri": "http://127.0.0.1/callback",
                "code_verifier": verifier})
            results.append(response.status_code)

        thread = threading.Thread(target=first_exchange)
        thread.start()
        self.assertTrue(claimed.wait(timeout=5))
        try:
            replay = self.client.post("/oauth/token", data={
                "grant_type": "authorization_code", "client_id": client_id,
                "code": code, "redirect_uri": "http://127.0.0.1/callback",
                "code_verifier": verifier})
            self.assertEqual(replay.status_code, 400)
        finally:
            release.set()
            thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(results, [400])
        db = sqlite3.connect(self.root + "/external-oauth.sqlite3")
        try:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM oauth_tokens").fetchone()[0], 0)
        finally:
            db.close()

    def test_expired_access_and_refresh_tokens_are_denied(self):
        verifier = "e" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
                                          self._challenge(verifier))
        tokens = self._token(client_id, code, verifier)
        db = sqlite3.connect(self.root + "/external-oauth.sqlite3")
        try:
            db.execute("UPDATE oauth_tokens SET expires_at=? WHERE token_hash IN (?,?)",
                (int(time.time()) - 1, __import__("hashlib").sha256(
                    tokens["access_token"].encode()).hexdigest(),
                 __import__("hashlib").sha256(
                    tokens["refresh_token"].encode()).hexdigest()))
            db.commit()
        finally:
            db.close()
        inactive = self.client.post("/oauth/introspect", data={
            "token": tokens["access_token"]},
            headers={"Authorization": "Bearer " + "i" * 40})
        self.assertFalse(inactive.json["active"])
        refresh = self.client.post("/oauth/token", data={
            "grant_type": "refresh_token", "client_id": client_id,
            "refresh_token": tokens["refresh_token"]})
        self.assertEqual(refresh.status_code, 400)

    def test_expired_and_revoked_records_are_cleaned_after_retention(self):
        verifier = "r" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
                                          self._challenge(verifier))
        tokens = self._token(client_id, code, verifier)
        db = sqlite3.connect(self.root + "/external-oauth.sqlite3")
        old = int(time.time()) - 100 * 86400
        try:
            db.execute("UPDATE oauth_tokens SET expires_at=?,created_at=?",
                       (old, old))
            db.execute("UPDATE oauth_codes SET expires_at=?", (old,))
            db.execute("UPDATE oauth_limits SET window_started=?", (old,))
            db.execute("UPDATE oauth_clients SET last_used_at=?", (old,))
            db.commit()
        finally:
            db.close()
        store = self.app.extensions["47flare.external_oauth.store"]
        store.cleanup(now=int(time.time()))
        db = sqlite3.connect(self.root + "/external-oauth.sqlite3")
        try:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM oauth_tokens").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM oauth_codes").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM oauth_limits").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()[0], 0)
        finally:
            db.close()

    def test_authorization_code_tombstone_is_retained_while_refresh_token_exists(self):
        verifier = "t" * 48
        client_id, code = self._authorize("http://127.0.0.1/callback",
                                          self._challenge(verifier))
        tokens = self._token(client_id, code, verifier)
        db = sqlite3.connect(self.root + "/external-oauth.sqlite3")
        try:
            db.execute("UPDATE oauth_codes SET expires_at=?",
                       (int(time.time()) - 2 * 86400,))
            db.commit()
        finally:
            db.close()
        self.app.extensions["47flare.external_oauth.store"].cleanup()
        db = sqlite3.connect(self.root + "/external-oauth.sqlite3")
        try:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM oauth_codes").fetchone()[0], 1)
        finally:
            db.close()
        refreshed = self.client.post("/oauth/token", data={
            "grant_type": "refresh_token", "client_id": client_id,
            "refresh_token": tokens["refresh_token"]})
        self.assertEqual(refreshed.status_code, 200, refreshed.get_data(as_text=True))

    def test_rate_limit_is_atomic_scoped_and_expires_with_its_window(self):
        now = [1000]
        store = OAuthStore(__import__("pathlib").Path(self.root) / "ratelimit.sqlite3",
                           rate_key=b"q" * 32, clock=lambda: now[0])
        store.initialize_schema()
        self.assertTrue(store.allow("token", "ip-a:client-a", limit=2, window=10))
        self.assertTrue(store.allow("token", "ip-a:client-a", limit=2, window=10))
        self.assertFalse(store.allow("token", "ip-a:client-a", limit=2, window=10))
        self.assertTrue(store.allow("token", "ip-a:client-b", limit=2, window=10))
        self.assertTrue(store.allow("token", "ip-b:client-a", limit=2, window=10))
        now[0] += 10
        self.assertTrue(store.allow("token", "ip-a:client-a", limit=2, window=10))
        with self.assertRaises(ValueError):
            store.allow("token", "ip-a:client-a", limit=0, window=10)

    def test_schema_v2_is_upgraded_additively_to_v5(self):
        path = __import__("pathlib").Path(self.root) / "upgrade.sqlite3"
        db = sqlite3.connect(path)
        try:
            db.executescript("""
                CREATE TABLE oauth_clients(client_id TEXT PRIMARY KEY, client_name TEXT NOT NULL,
                    redirect_uris TEXT NOT NULL, created_at INTEGER NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1);
                CREATE TABLE oauth_codes(expires_at INTEGER NOT NULL);
                CREATE TABLE oauth_tokens(family_id TEXT, token_kind TEXT, expires_at INTEGER,
                    revoked INTEGER, created_at INTEGER, client_id TEXT);
                CREATE TABLE oauth_limits(window_started INTEGER);
                PRAGMA user_version=2;
            """)
        finally:
            db.close()
        store = OAuthStore(path, rate_key=b"u" * 32)
        store.initialize_schema()
        db = sqlite3.connect(path)
        try:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 5)
            self.assertIn("last_used_at", {row[1] for row in db.execute(
                "PRAGMA table_info(oauth_clients)")})
            self.assertIn("authorization_code_hash", {row[1] for row in db.execute(
                "PRAGMA table_info(oauth_tokens)")})
            self.assertIn("flow_correlation_id", {row[1] for row in db.execute(
                "PRAGMA table_info(oauth_codes)")})
        finally:
            db.close()

    def test_registration_abuse_is_limited_per_ip_and_oversized_body_is_rejected(self):
        payload = {"client_name": "Rate Test",
                   "redirect_uris": ["https://client.example/callback"]}
        statuses = [self.client.post("/oauth/register", json=payload).status_code
                    for _ in range(8)]
        self.assertEqual(statuses, [201] * 8)
        limited = self.client.post("/oauth/register", json=payload)
        self.assertEqual(limited.status_code, 429)
        other_ip = self.client.post("/oauth/register", json=payload,
                                    environ_overrides={"REMOTE_ADDR": "192.0.2.20"})
        self.assertEqual(other_ip.status_code, 201)
        oversized = self.client.post("/oauth/register", data="x" * 17000,
                                     content_type="application/json",
                                     environ_overrides={"REMOTE_ADDR": "192.0.2.21"})
        self.assertEqual(oversized.status_code, 413)

    def test_independent_mcp_client_completes_oauth_and_reads_through_real_core_adapter(self):
        try:
            import httpx2
            from mcp import Client
            from mcp.client.auth import AuthorizationCodeResult, OAuthClientProvider
            from mcp.client.streamable_http import streamable_http_client
            from mcp.server.auth.provider import AccessToken
            from mcp.server.transport_security import TransportSecuritySettings
            from mcp.shared.auth import OAuthClientMetadata
            from pydantic import AnyUrl
            with warnings.catch_warnings():
                warnings.filterwarnings("ignore", message="starlette.middleware.wsgi is deprecated")
                from starlette.middleware.wsgi import WSGIMiddleware
        except ImportError as exc:
            self.skipTest(f"MCP SDK test dependency unavailable: {type(exc).__name__}")

        from mission_control_mcp.server import (CoreReadClient, CoreTokenVerifier,
            Settings, create_server)
        from types import SimpleNamespace

        issuer = "https://core.test"
        settings = Settings(public_url=issuer, core_url=issuer, issuer_url=issuer,
                            introspection_secret="i" * 40)
        manager = self.app.extensions["47flare.plugin_manager"]
        action = {
            "id": "fixture.lookup", "name": {"pt": "Consultar", "en": "Lookup"},
            "description": {"pt": "Consulta sintética", "en": "Synthetic lookup"},
            "result": {"pt": "Resultado", "en": "Result"}, "version": "1.0.0",
            "parameters": {"type": "object", "properties": {
                "query": {"type": "string", "minLength": 1, "maxLength": 80}},
                "required": ["query"], "additionalProperties": False},
            "result_schema": {"type": "object", "properties": {
                "found": {"type": "boolean"}}, "required": ["found"],
                "additionalProperties": False},
            "capability": "servers:view", "scope": "account", "resource_type": None,
            "risk": "low", "effect": "read", "operation": "read",
            "oauth_scope": "mcp:read", "confirmation_required": False, "service": None,
        }
        manager.sources = {"fixture": SimpleNamespace(
            manifest=SimpleNamespace(name="fixture", permissions=("servers:view",),
                resource_types=(), services=(), resource_relations=()),
            assistant_action_catalog_enabled=False,
            approved_assistant_actions=("fixture.lookup",))}
        manager.states = {"fixture": "enabled"}
        manager.assistant_actions = {"fixture.fixture.lookup": action}
        manager.assistant_action_handlers = {"fixture.fixture.lookup":
            lambda **kwargs: {"found": kwargs["parameters"]["query"] == "synthetic"}}
        self.adapter.configure_action_runtime(self.root, b"r" * 32)

        from mission_control_mcp.server import get_access_token
        from mission_control_mcp.action_protocol import action_tool_name
        class LiveCoreActions:
            async def list_actions(_self):
                access = get_access_token()
                response = self.client.get(
                    "/oauth/mcp/v1/actions",
                    headers={"Authorization": "Bearer " + access.token})
                if response.status_code != 200:
                    raise AssertionError("Core action catalog was unavailable")
                return response.get_json()["actions"]

            async def call_action(_self, action_id, arguments):
                access = get_access_token()
                response = self.client.post(
                    "/oauth/mcp/v1/actions/" + action_id,
                    headers={"Authorization": "Bearer " + access.token}, json=arguments)
                return response.get_json()

            async def execute_approved(_self, operation_id):
                raise AssertionError("No confirmation operation in the read test")

        server = create_server(settings, action_client=LiveCoreActions())
        mcp_app = server.streamable_http_app(transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=["core.test"], allowed_origins=[issuer]))
        flask_app = WSGIMiddleware(self.app)

        async def combined(scope, receive, send):
            if scope["type"] == "http" and scope.get("path") == "/mcp":
                await mcp_app(scope, receive, send)
            else:
                await flask_app(scope, receive, send)

        provider_state = {}
        storage = _MemoryClientStorage()
        core_results = []

        async def verify_with_live_core(_verifier, token):
            response = self.client.post("/oauth/introspect", data={"token": token},
                headers={"Authorization": "Bearer " + "i" * 40})
            data = response.get_json(silent=True) or {}
            if response.status_code != 200 or data.get("active") is not True:
                return None
            provider_state["client_id"] = data["client_id"]
            return AccessToken(token=token, client_id=data["client_id"],
                scopes=data["scope"].split(), expires_at=data["exp"],
                resource=data["aud"], subject=data["sub"], claims=data)

        async def read_from_live_core(_core, tool_name, arguments):
            response = self.client.post("/oauth/mcp/v1/tools/" + tool_name,
                headers={"Authorization": "Bearer " + provider_state["access_token"]},
                json=arguments)
            if response.status_code != 200:
                raise PermissionError("Core adapter denied MCP tool")
            output = response.get_json()
            core_results.append(output)
            return output

        async def run_client():
            async def redirect_handler(url):
                provider_state["authorize_url"] = url

            async def callback_handler():
                query = parse_qs(urlsplit(provider_state["authorize_url"]).query)
                authorize_params = {key: values[0] for key, values in query.items()}
                consent_page = self.client.get("/oauth/authorize", query_string=authorize_params)
                if consent_page.status_code != 200:
                    raise AssertionError("Core consent page was not reachable")
                csrf_match = re.search(rb'name=csrf value="([^\"]+)"', consent_page.data)
                if csrf_match is None:
                    raise AssertionError("Core consent CSRF field missing")
                form = dict(authorize_params, csrf=csrf_match.group(1).decode(),
                            decision="allow", account_id=["account-a"])
                consent = self.client.post("/oauth/authorize", data=form)
                if consent.status_code != 302:
                    raise AssertionError("Core consent did not issue an authorization code")
                code = parse_qs(urlsplit(consent.headers["Location"]).query)["code"][0]
                return AuthorizationCodeResult(code=code, state=authorize_params["state"],
                                                iss=issuer)

            provider = OAuthClientProvider(server_url=settings.resource_uri,
                client_metadata=OAuthClientMetadata(client_name="Core MCP interop test",
                    redirect_uris=[AnyUrl("http://127.0.0.1:3434/callback")],
                    scope="mcp:read"), storage=storage,
                redirect_handler=redirect_handler, callback_handler=callback_handler)
            async with mcp_app.router.lifespan_context(mcp_app):
                async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=combined),
                    base_url=issuer, auth=provider, follow_redirects=False) as http_client:
                    transport = streamable_http_client(settings.resource_uri,
                                                       http_client=http_client)
                    async with Client(transport) as client:
                        tools = await client.list_tools()
                        provider_state["access_token"] = storage.tokens.access_token
                        results = {
                            "current_identity": await client.call_tool("current_identity", {}),
                            "available_accounts": await client.call_tool("available_accounts", {}),
                            "available_services": await client.call_tool("available_services", {"account_id": "account-a"}),
                            "effective_permissions": await client.call_tool("effective_permissions", {"account_id": "account-a"}),
                            "authorized_resources": await client.call_tool("authorized_resources", {"account_id": "account-a", "resource_type": "core.server", "permission": "servers:view"}),
                        }
                        denied_b = await client.call_tool("available_services", {"account_id": "account-b"})
                        action_result = await client.call_tool(action_tool_name("fixture.fixture.lookup"), {
                            "parameters": {"query": "synthetic"}, "idempotency_key": "integration_request_0001"})
                        self.client.post("/oauth/revoke", data={"client_id": provider_state["client_id"], "token": provider_state["access_token"]})
                        revoked = await client.call_tool("current_identity", {})
                        return ([item.name for item in tools.tools], results, denied_b, revoked, action_result)

        from unittest.mock import patch
        with patch.object(CoreTokenVerifier, "verify_token", new=verify_with_live_core), \
             patch.object(CoreReadClient, "call", new=read_from_live_core):
            names, results, denied_b, revoked, action_result = __import__("asyncio").run(run_client())
        self.assertEqual(names, ["current_identity", "available_accounts", "available_services",
            "effective_permissions", "account_entitlements", "authorized_resources",
            "search_accounts", "search_resources",
            "resolve_resource_reference",
            action_tool_name("fixture.fixture.lookup")])
        self.assertTrue(all(not result.is_error for result in results.values()))
        # The public identity tool intentionally returns presence/role only;
        # subject and consented account IDs remain private to Core.
        self.assertEqual(core_results[0], {"account_selected": True, "role": "client"})
        self.assertEqual(core_results[1], [{"selected": True}])
        self.assertEqual([item["id"] for item in core_results[2]], ["service-a"])
        # A model-supplied foreign account selector is ignored; the selected
        # OAuth context remains account-a rather than enumerating account-b.
        self.assertFalse(denied_b.is_error)
        self.assertEqual([item["id"] for item in core_results[5]], ["service-a"])
        self.assertTrue(revoked.is_error)
        self.assertFalse(action_result.is_error)
        self.assertIn('"found":true', action_result.content[0].text)
        self.assertTrue(any(event == "assistant_action_executed" for event, _fields in self.audit.events))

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
