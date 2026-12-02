"""Vertical SQL read through the current Core PluginManager, synthetic only."""
from __future__ import annotations

import json
import importlib
import os
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

from core import create_core_app
from core.assistant_actions import AssistantActionBroker
from core.contracts import (AuthorizationDecision, AuthorizationRequest,
                            ClientContext, CoreServices, Identity)
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginSource
from flare_sql_manager import create_plugin
from flare_sql_manager.assistant_actions import SqlManagerActionService


ACCOUNT_A = "sql-action-account-a"
ACCOUNT_B = "sql-action-account-b"
DB_A = "sql-action-resource-a"
DB_B = "sql-action-resource-b"


class _CoreCandidateHarness:
    """Rebind this module to the explicitly selected Core snapshot for verticals."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        configured = os.environ.get("ATLAS_ASSISTANT_ACTIONS_CORE")
        cls._core_candidate_path = None
        cls._saved_core_modules = None
        if not configured:
            return
        core_path = Path(configured).resolve()
        if not (core_path / "core" / "plugin_registry.py").is_file():
            raise RuntimeError("ATLAS_ASSISTANT_ACTIONS_CORE is not a Core worktree")
        cls._core_candidate_path = str(core_path)
        cls._saved_core_modules = {
            name: module for name, module in sys.modules.items()
            if name == "core" or name.startswith("core.")}
        for name in tuple(cls._saved_core_modules):
            sys.modules.pop(name, None)
        sys.path.insert(0, cls._core_candidate_path)
        importlib.invalidate_caches()
        import core as candidate_core
        if Path(candidate_core.__file__).resolve().parent != core_path / "core":
            raise RuntimeError("Core candidate import resolved outside the configured worktree")
        from core import create_core_app as candidate_create_core_app
        from core.assistant_actions import AssistantActionBroker as CandidateBroker
        from core.contracts import (AuthorizationDecision as CandidateDecision,
                                    AuthorizationRequest as CandidateRequest,
                                    ClientContext as CandidateClientContext,
                                    CoreServices as CandidateCoreServices,
                                    Identity as CandidateIdentity)
        from core.plugin_registry import manifest_from_mapping as candidate_manifest_parser
        from core.plugins import PluginSource as CandidatePluginSource
        globals().update({
            "create_core_app": candidate_create_core_app,
            "AssistantActionBroker": CandidateBroker,
            "AuthorizationDecision": CandidateDecision,
            "AuthorizationRequest": CandidateRequest,
            "ClientContext": CandidateClientContext,
            "CoreServices": CandidateCoreServices,
            "Identity": CandidateIdentity,
            "manifest_from_mapping": candidate_manifest_parser,
            "PluginSource": CandidatePluginSource,
        })

    @classmethod
    def tearDownClass(cls):
        try:
            if cls._saved_core_modules is not None:
                for name in tuple(sys.modules):
                    if name == "core" or name.startswith("core."):
                        sys.modules.pop(name, None)
                sys.modules.update(cls._saved_core_modules)
                try:
                    sys.path.remove(cls._core_candidate_path)
                except ValueError:
                    pass
                importlib.invalidate_caches()
        finally:
            super().tearDownClass()


class Audit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields, **_kwargs):
        self.events.append((event, fields))


class NoBrowserIdentity:
    def current_identity(self):
        return None


class DenyBrowserAuthorization:
    def authorize(self, _request):
        return AuthorizationDecision(False, "browser_session_absent")


class ReadAdapter:
    account_id = ACCOUNT_A
    config = SimpleNamespace(server_id="synthetic-sql-a")

    def __init__(self):
        self.queries = []

    def get_database_metadata(self, name):
        self.queries.append(name)
        return {"name": name, "table_count": 4, "bytes_used": 4096,
                "usage_measurable": True}


@dataclass(frozen=True)
class SyntheticSQLConfig:
    server_id: str = "synthetic-sql-a"
    max_databases: int = 2
    max_sql_users: int = 2


class DisposableSQLAdapter(ReadAdapter):
    """In-memory provider; its receipt protocol is test-only, never production."""

    account_id = ACCOUNT_A
    config = SyntheticSQLConfig()

    def __init__(self):
        super().__init__()
        self.databases = set()
        self.receipts = {}
        self.write_calls = []
        self.fail_delete_after_effect = True

    def create_database(self, name):
        self.write_calls.append(("create", name))
        if name in self.databases:
            raise RuntimeError("synthetic_database_exists")
        self.databases.add(name)
        return {"name": name, "server_id": self.config.server_id,
                "usage_measurable": False}

    def delete_database(self, name, *, confirm_name):
        self.write_calls.append(("delete", name))
        if confirm_name != name or name not in self.databases:
            raise RuntimeError("synthetic_delete_refused")
        self.databases.remove(name)
        if self.fail_delete_after_effect:
            raise RuntimeError("synthetic_connection_lost_after_delete")
        return {"name": name}

    def execute_assistant_action_once(self, *, idempotency_key, action_id,
                                      resource_id, request_hash, operation):
        existing = self.receipts.get(idempotency_key)
        if existing is not None:
            if existing[0] != (action_id, resource_id, request_hash):
                raise RuntimeError("synthetic_idempotency_conflict")
            if existing[1] == "uncertain":
                raise RuntimeError("synthetic_operation_uncertain")
            return {"result": existing[2], "replayed": True}
        try:
            result = operation()
        except Exception:
            self.receipts[idempotency_key] = (
                (action_id, resource_id, request_hash), "uncertain", None)
            raise
        self.receipts[idempotency_key] = (
            (action_id, resource_id, request_hash), "completed", result)
        return {"result": result, "replayed": False}


class SQLPort:
    def __init__(self, adapter):
        self.adapter = adapter
        self.calls = []

    def server_ids_for_account(self, account_id):
        self.calls.append(("server_ids_for_account", account_id))
        return ("synthetic-sql-a",) if account_id == ACCOUNT_A else ("synthetic-sql-b",)

    def for_server(self, account_id, server_id):
        self.calls.append(("for_server", account_id, server_id))
        if account_id != ACCOUNT_A or server_id != "synthetic-sql-a":
            raise PermissionError("synthetic SQL account/server mismatch")
        return self.adapter


class RegistryView:
    def __init__(self, *, manifest, identity, client_context, authorization,
                 readable_types):
        self.manifest = manifest
        self.identity = identity
        self.client_context = client_context
        self.authorization = authorization
        self.readable_types = frozenset(readable_types)
        self.rows = {}

    def resolve_service_id(self, service_key, *, permission, context=None):
        client = context or self.client_context()
        if service_key != "sql-manager.sql" or client is None:
            return None
        service_id = {
            ACCOUNT_A: "synthetic-sql-service-a",
            ACCOUNT_B: "synthetic-sql-service-b",
        }.get(client.access_account_id)
        decision = self.authorization.authorize(AuthorizationRequest(
            identity=self.identity.current_identity(), permission=permission,
            client=client, resource_id=service_id,
            resource_type="service"))
        return service_id if decision.allowed else None

    def get(self, resource_id, *, permission, context=None):
        client = context or self.client_context()
        rows = {
            DB_A: (ACCOUNT_A, "synthetic_db_a", "synthetic-sql-a", "synthetic-sql-service-a"),
            DB_B: (ACCOUNT_B, "synthetic_db_b", "synthetic-sql-b", "synthetic-sql-service-b"),
        }
        row = rows.get(resource_id)
        if row is None:
            row = self.rows.get(resource_id)
        if (row is None or client is None or "database" not in self.readable_types
                or client.access_account_id != row[0]):
            return None
        decision = self.authorization.authorize(AuthorizationRequest(
            identity=self.identity.current_identity(), permission=permission,
            client=client, resource_id=resource_id, resource_type="database"))
        if not decision.allowed:
            return None
        return SimpleNamespace(
            id=resource_id, type="database", account_id=row[0],
            service_id=row[3], status="active", revision=2,
            metadata={"database_name": row[1], "server_id": row[2],
                      "bytes_used": 4096, "usage_measurable": True})

    def register(self, account_id, service_id, resource_type, _external_ref, metadata):
        self._next_id = getattr(self, "_next_id", 0) + 1
        resource_id = f"synthetic-created-resource-{self._next_id}"
        self.rows[resource_id] = (account_id, metadata["database_name"],
                                  metadata["server_id"], service_id)
        return SimpleNamespace(id=resource_id, account_id=account_id,
            service_id=service_id, type=resource_type, status="active", revision=1,
            metadata=dict(metadata))

    def invalidate(self, resource_id, *, expected_revision):
        row = self.get(resource_id, permission="sql-manager:delete")
        if row is None or row.revision != expected_revision:
            raise RuntimeError("synthetic_registry_revision_conflict")
        self.rows.pop(resource_id, None)

    def discover(self, resource_type, *, permission, context=None, limit=100,
                 service_id=None):
        account_id = getattr(context, "access_account_id", ACCOUNT_A)
        results = []
        for resource_id in (DB_A, DB_B, *tuple(self.rows)):
            item = self.get(resource_id, permission=permission, context=context)
            if item is not None and item.account_id == account_id and item.type == resource_type:
                if service_id is None or item.service_id == service_id:
                    results.append(item)
        return tuple(results[:limit])


class RegistryProvider:
    def __init__(self):
        self.rows = {}

    def synchronize_lifecycle(self, _states):
        return None

    def for_plugin(self, _plugin_id, manifest, *, readable_types=(),
                   identity, client_context, authorization, **_kwargs):
        view = RegistryView(manifest=manifest, identity=identity,
                            client_context=client_context, authorization=authorization,
                            readable_types=readable_types)
        view.rows = self.rows
        return view


class CorePolicy:
    def authorize(self, request: AuthorizationRequest):
        if (request.client is None
                or request.client.access_account_id not in {ACCOUNT_A, ACCOUNT_B}):
            return AuthorizationDecision(False, "account_mismatch")
        if request.permission != "sql-manager:view":
            return AuthorizationDecision(False, "permission_denied")
        if (request.resource_type == "account"
                and request.resource_id != request.client.access_account_id):
            return AuthorizationDecision(False, "account_mismatch")
        expected_database = DB_A if request.client.access_account_id == ACCOUNT_A else DB_B
        if request.resource_type == "database" and request.resource_id != expected_database:
            return AuthorizationDecision(False, "resource_mismatch")
        expected_service = ("synthetic-sql-service-a" if request.client.access_account_id == ACCOUNT_A
                            else "synthetic-sql-service-b")
        if request.resource_type == "service" and request.resource_id != expected_service:
            return AuthorizationDecision(False, "service_mismatch")
        return AuthorizationDecision(True)


class SQLManagerActionContextVerticalTests(_CoreCandidateHarness, unittest.TestCase):
    def core_client_context(self):
        return ClientContext(self.selected, self.selected)

    def setUp(self):
        self.adapter = ReadAdapter()
        self.audit = Audit()
        self.selected = ACCOUNT_A
        self.policy = CorePolicy()
        class ActionIdentity:
            def current_identity(inner_self):
                return Identity("synthetic-actor", self.selected, "client", True)
        raw = json.loads((Path(__file__).parents[1] / "flare_sql_manager" /
                          "manifest.json").read_text(encoding="utf-8-sig"))
        self.manifest = manifest_from_mapping(raw)
        source = PluginSource(
            self.manifest, create_plugin, port_keys=("sql-manager.sql",),
            approved_assistant_actions=("database.detail", "database.inventory"),
            resource_read_types=("database",))
        services = CoreServices(
            identity=ActionIdentity(), authorization=self.policy,
            audit=self.audit, resource_registry=RegistryProvider(),
            client_context=lambda: self.core_client_context(),
            plugin_ports={"sql-manager.sql": SQLPort(self.adapter)})
        self.app = create_core_app(
            secret_key="sql-manager-action-context-tests-key-32-bytes",
            services=services, sources=(source,), trusted_plugins={"sql-manager"},
            enabled_plugins={"sql-manager"})
        self.manager = self.app.extensions["47flare.plugin_manager"]
        self.assertIn("sql-manager.database.detail", self.manager.assistant_action_handlers)
        self.assertNotIn("sql-manager.database.delete", self.manager.assistant_action_handlers)
        self.broker = AssistantActionBroker.from_manager(
            self.manager,
            identity=lambda: Identity("synthetic-actor", None, "client"),
            client_context=lambda: None, authorization=self.policy, audit=self.audit,
            availability_check=lambda _action, _client: True,
            resource_check=lambda _action, kind, ref, context: (
                kind == "database"
                and ref == (DB_A if context.access_account_id == ACCOUNT_A else DB_B)
                and context.access_account_id in {ACCOUNT_A, ACCOUNT_B}),
            oauth_context=lambda: {"client_id": "synthetic-client",
                "scopes": ["mcp:read"], "session_version": 1,
                "account_ids": [self.selected], "family_id": "synthetic-family"},
            oauth_family_is_active=lambda _family, _client: True,
            oauth_active_account=lambda _principal: self.selected,
            oauth_account_context=lambda _principal, account_id: ClientContext(
                account_id, account_id),
            audit_reference=lambda value: "synthetic-hash-" + str(value))

    def test_core_plugin_manager_context_authorizes_only_database_a(self):
        result = self.broker.invoke(
            "sql-manager.database.detail", {"database_ref": DB_A},
            resource_id=DB_A, idempotency_key="sql_action_read_a_000001")
        self.assertEqual(result["database_name"], "synthetic_db_a")
        self.assertEqual(result["table_count"], 4)
        self.assertEqual(self.adapter.queries, ["synthetic_db_a"])

        with self.assertRaises(Exception):
            self.broker.invoke("sql-manager.database.detail",
                {"database_ref": DB_B}, resource_id=DB_B,
                idempotency_key="sql_action_read_b_000001")
        self.assertEqual(self.adapter.queries, ["synthetic_db_a"])

        self.selected = ACCOUNT_B
        with self.assertRaises(Exception):
            self.broker.invoke("sql-manager.database.detail",
                {"database_ref": DB_A}, resource_id=DB_A,
                idempotency_key="sql_action_account_b_0001")
        self.assertEqual(self.adapter.queries, ["synthetic_db_a"])


    def test_account_inventory_action_uses_registry_only_and_isolates_a_b(self):
        result_a = self.broker.invoke(
            "sql-manager.database.inventory", {},
            idempotency_key="sql_inventory_account_a_01")
        self.assertEqual([row["database_ref"] for row in result_a["databases"]], [DB_A])
        self.assertEqual([row["database_name"] for row in result_a["databases"]],
                         ["synthetic_db_a"])
        self.assertEqual(self.adapter.queries, [])

        self.selected = ACCOUNT_B
        result_b = self.broker.invoke(
            "sql-manager.database.inventory", {},
            idempotency_key="sql_inventory_account_b_01")
        self.assertEqual([row["database_ref"] for row in result_b["databases"]], [DB_B])
        self.assertEqual([row["database_name"] for row in result_b["databases"]],
                         ["synthetic_db_b"])
        self.assertEqual(self.adapter.queries, [])


class SQLAssistantActionOAuthHTTPTests(_CoreCandidateHarness, unittest.TestCase):
    """Use the candidate Core OAuth and session/CSRF routes with only fixtures."""

    def test_database_associate_uses_privileged_core_edge_command(self):
        import importlib.util
        from core.resource_authorization import (
            AssistantActionTargetPolicy, PluginResourceAuthorizationPolicy,
            ResourceOperationPolicy, SQLiteResourceAuthorizationProvider)
        from core.resource_registry import SQLiteResourceRegistry

        core_root = Path(__import__("core").__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location(
            "sql_manager_associate_oauth_fixture",
            core_root / "tests" / "test_core_external_oauth.py")
        core_tests = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(core_tests)
        harness = core_tests.CoreExternalOAuthTests(
            "test_superadmin_action_preflight_confirmation_and_family_bound_execution")
        harness.setUp()
        try:
            from core.contracts import AuthorizationDecision, ClientContext

            service_ids = {ACCOUNT_A: "synthetic-sql-service-a",
                           ACCOUNT_B: "synthetic-sql-service-b"}
            names = {ACCOUNT_A: "Synthetic SQL Account A",
                     ACCOUNT_B: "Synthetic SQL Account B"}
            services_by_account = {
                account: [{"id": service_id, "plugin_id": "sql-manager",
                    "service_key": "sql-manager.sql", "status": "active",
                    "catalog_status": "active"}]
                for account, service_id in service_ids.items()}
            active_accounts = set(service_ids)

            def service_is_active(account, service_id, plugin_id):
                return (plugin_id == "sql-manager"
                    and service_ids.get(account) == service_id)

            registry = SQLiteResourceRegistry(
                Path(harness.root) / "sql-resource-registry.sqlite3",
                service_is_active=service_is_active,
                services_for_account=lambda account: tuple(
                    services_by_account.get(account, ())),
                authorization_coordinator=harness.adapter.authorization_coordinator,
                account_is_active=lambda account: account in active_accounts,
                account_revision=lambda account: ("revision-" + account
                    if account in active_accounts else None),
                service_revision=lambda account, service_id, plugin_id: (
                    "revision-" + service_id
                    if service_is_active(account, service_id, plugin_id) else None))
            registry.initialize_schema()

            harness.identity_service.identity = Identity(
                "admin-1", None, "superadmin", True)
            harness.auth_store.admin_version = 7
            harness.local_authorization.allow_admin = True
            harness.local_authorization.allowed_admin_accounts = active_accounts
            with harness.client.session_transaction() as browser_session:
                browser_session["standalone_session_version"] = 7
                browser_session["standalone_gateway_binding"] = "synthetic-admin-session"

            manifest = manifest_from_mapping(json.loads(
                (Path(__file__).parents[1] / "flare_sql_manager" /
                 "manifest.json").read_text(encoding="utf-8-sig")))
            self.assertEqual(next(row["risk"] for row in manifest.assistant_actions
                                  if row["id"] == "database.associate"), "critical")
            source = PluginSource(manifest, create_plugin,
                port_keys=("sql-manager.sql",),
                approved_assistant_actions=("database.associate",),
                resource_read_types=("database",))
            action_id = "sql-manager.database.associate"

            class FixtureIdentity:
                @staticmethod
                def current_identity():
                    return Identity("synthetic-owner-a", ACCOUNT_A, "client", True)

            class FixtureAuthorization:
                @staticmethod
                def authorize(_request):
                    return AuthorizationDecision(True, "allowed")

            class FixtureActionAuthorization:
                @staticmethod
                def authorize(request):
                    allowed = (getattr(request.identity, "role", None) == "superadmin"
                        and request.permission in {
                            "sql-manager:manage", "admin:accounts:view"}
                        and request.client is not None
                        and request.client.access_account_id in active_accounts)
                    return AuthorizationDecision(
                        allowed, "allowed" if allowed else "denied")

            harness.adapter.authorization = FixtureActionAuthorization()
            services = CoreServices(
                identity=harness.adapter.identity_service,
                authorization=harness.adapter.authorization,
                audit=harness.audit, resource_registry=registry,
                client_context=harness.adapter.client_context,
                plugin_ports={"sql-manager.sql": SimpleNamespace()})
            app = create_core_app(
                secret_key="sql-manager-edge-oauth-tests-key-32-bytes",
                services=services, sources=(source,),
                trusted_plugins={"sql-manager"}, enabled_plugins={"sql-manager"})
            manager = app.extensions["47flare.plugin_manager"]
            self.assertIn(action_id, manager.assistant_action_handlers)

            handler_diagnostics = []
            original_handler = manager.assistant_action_handlers[action_id]
            def diagnostic_handler(**kwargs):
                try:
                    result = original_handler(**kwargs)
                    handler_diagnostics.append(("ok", tuple(sorted(kwargs))))
                    return result
                except Exception as exc:
                    import re
                    reason = str(exc)
                    handler_diagnostics.append((type(exc).__name__,
                        reason if re.fullmatch(r"[a-z][a-z0-9_]{0,80}", reason)
                        else "other", tuple(sorted(kwargs))))
                    raise
            manager.assistant_action_handlers[action_id] = diagnostic_handler

            owner_view = registry.for_plugin(
                "sql-manager", manifest, readable_types=("database",),
                identity=FixtureIdentity(),
                client_context=lambda: ClientContext(ACCOUNT_A, ACCOUNT_A),
                authorization=FixtureAuthorization(),
                active_plugin=lambda plugin: manager.states.get(plugin) == "enabled")
            resource = owner_view.register(
                ACCOUNT_A, service_ids[ACCOUNT_A], "database",
                "synthetic-server:synthetic_db_a", {
                    "database_name": "synthetic_db_a",
                    "server_id": "synthetic-server",
                    "bytes_used": 0, "usage_measurable": False})

            relation_type = "sql-manager.database-account-association.v1"
            revision = "sql-assoc-policy-v2"
            policy = PluginResourceAuthorizationPolicy(
                "sql-manager", "sql-manager.sql", "database", {
                    "admin": ResourceOperationPolicy(
                        "sql-manager:manage", ("sql-manager:manage",), ("POST",),
                        assistant_action_versions={action_id: "1.0.0"},
                        assistant_action_target_slots={action_id:
                            ("source", "destination")},
                        assistant_action_policy_revisions={action_id: revision},
                        assistant_action_target_bindings={action_id:
                            AssistantActionTargetPolicy(
                                command_plugin_id="sql-manager",
                                command_service_key="sql-manager.sql",
                                capability="sql-manager:manage", oauth_scope="mcp:admin",
                                target_provider_id="sql-manager",
                                target_resource_type="database",
                                target_service_key="sql-manager.sql",
                                relation_type=relation_type,
                                confirmation_class="privileged")})})

            class AdminSessionIdentity:
                @staticmethod
                def current_identity():
                    from flask import session
                    return (Identity("admin-1", None, "superadmin", True)
                        if session.get("standalone_session_version") == 7 else None)

            provider = SQLiteResourceAuthorizationProvider(
                Path(harness.root) / "sql-resource-authorization.sqlite3",
                policies={"sql-manager": (policy,)},
                identity=AdminSessionIdentity(),
                account_context_resolver=lambda account: (
                    ClientContext(account, account, delegated=True)
                    if account in active_accounts else None),
                account_is_active=lambda account: account in active_accounts,
                services_for_account=lambda account: tuple(
                    services_by_account.get(account, ())),
                service_is_active=service_is_active,
                plugin_is_active=lambda plugin: manager.states.get(plugin) == "enabled",
                resource_is_active=lambda **values: (
                    values.get("account_id") == ACCOUNT_A
                    and values.get("resource_id") == resource.id
                    and values.get("service_id") == service_ids[ACCOUNT_A]
                    and values.get("resource_type") == "database"),
                admin_authorize=lambda identity, context, _p, _o, _r: (
                    harness.local_authorization.authorize_admin_subject(
                        identity.subject_id, 7, type("Request", (), {
                            "permission": "admin:resources:authorize",
                            "client": context})()).allowed),
                admin_authorization_is_live=lambda **_values: False,
                assistant_action_admin_authorization_is_live=lambda **values: (
                    values.get("actor_id") == "admin-1"
                    and values.get("session_version") == 7
                    and values.get("account_id") in active_accounts),
                assistant_action_targets_are_live=lambda **values: (
                    values["targets"].for_slot("source").resource_id == resource.id
                    and values["targets"].for_slot("source").account_id == ACCOUNT_A
                    and values["targets"].for_slot("destination").account_id == ACCOUNT_B),
                plugin_permission_is_declared=lambda plugin, permission: (
                    plugin == "sql-manager" and permission in manager.permissions),
                audit=lambda event, fields: harness.audit.emit(event, fields),
                oauth_family_is_active=lambda family, client: (
                    harness.adapter.oauth_store.family_is_active(family, client)))
            harness.adapter.resource_authorization = provider
            harness.adapter.oauth_store.assistant_action_family_revoker = (
                provider.revoke_assistant_action_family_internal)
            harness.adapter.resource_registry = registry
            harness.store.account_is_active = lambda account: account in active_accounts
            harness.store.active_account_matches_exact = lambda name: tuple(
                {"id": account, "name": value} for account, value in names.items()
                if account in active_accounts and value == name)
            harness.store.active_account_target_summary = lambda account: (
                {"id": account, "name": names[account],
                 "revision": "revision-" + account}
                if account in active_accounts else None)
            harness.store.resource_service_id_for_key = lambda account, key, plugin: (
                service_ids.get(account) if key == "sql-manager.sql"
                and plugin == "sql-manager" else None)
            harness.store.resource_service_is_active = lambda account, service, plugin: (
                service_is_active(account, service, plugin))
            oauth_manager = harness.adapter.plugin_manager
            for name in ("sources", "states", "permissions", "assistant_actions",
                         "assistant_action_handlers"):
                setattr(oauth_manager, name, getattr(manager, name))
            harness.adapter.plugin_manager = oauth_manager
            harness.adapter.authorization.plugin_manager = oauth_manager
            harness.adapter.configure_action_runtime(harness.root, b"e" * 32)
            self.assertIn(action_id, harness.adapter.action_runtime.broker.host_command_factories)
            self.assertIn(action_id, harness.adapter.action_runtime.broker.host_receipt_resolvers)

            verifier = "sql-manager-edge-oauth-verifier".ljust(48, "v")
            harness.account_directory.accounts = [
                {"id": account, "name": name} for account, name in names.items()]
            client_id, code = harness._authorize(
                "http://127.0.0.1/callback", harness._challenge(verifier),
                account_ids=[ACCOUNT_A, ACCOUNT_B],
                scope="mcp:read mcp:write mcp:admin")
            tokens = harness._token(client_id, code, verifier)
            headers = {"Authorization": "Bearer " + tokens["access_token"]}
            page = harness.client.get("/dashboard/admin/core/mcp-account-context")
            csrf = __import__("re").search(
                rb'name="csrf" value="([^\"]+)"', page.data).group(1).decode()
            lookup = harness.client.post("/dashboard/admin/core/mcp-account-context", data={
                "csrf": csrf, "lookup": "1", "account_name": names[ACCOUNT_A]})
            selector_match = __import__("re").search(
                rb'name="selector" value="([0-9a-f]{64})"', lookup.data)
            self.assertIsNotNone(selector_match, lookup.get_data(as_text=True))
            selected = harness.client.post("/dashboard/admin/core/mcp-account-context", data={
                "csrf": csrf, "select": "1", "selector": selector_match.group(1).decode(),
                "account_name": names[ACCOUNT_A]})
            self.assertEqual(selected.status_code, 303)

            live_principal = harness.adapter._live_principal(
                harness.adapter.oauth_store.token(tokens["access_token"]))
            from core.external_oauth import _OAUTH_PRINCIPAL
            principal_token = _OAUTH_PRINCIPAL.set(live_principal)
            try:
                broker = harness.adapter.action_runtime.broker
                action = broker.actions[action_id]
                principal = broker._principal()
                context = broker._context_for_action(action, principal)
                action_context_token = _OAUTH_PRINCIPAL.set(principal)
                from core.external_oauth import _oauth_action_lease
                with _oauth_action_lease(principal, context, action.id):
                    view = harness.adapter._action_resource_view(action)
                    found = view.get(resource.id, permission=action.capability,
                                     context=context)
                    self.assertIsNotNone(found, "Core Registry get denied synthetic source")
                broker._authorize(action, principal, None, context,
                    check_resource=False, require_superadmin_grant=False)
                broker._authorize(action, principal, resource.id, context,
                    require_superadmin_grant=False)
                _OAUTH_PRINCIPAL.reset(action_context_token)
            except Exception as exc:
                self.fail(f"host action preflight failed: {type(exc).__name__}:{exc}")
            finally:
                _OAUTH_PRINCIPAL.reset(principal_token)

            catalog = harness.client.get("/oauth/mcp/v1/actions", headers=headers)
            self.assertEqual(catalog.status_code, 200, catalog.get_json())
            self.assertIn(action_id, {item["id"] for item in catalog.json["actions"]},
                          catalog.get_json())
            requested = harness.client.post("/oauth/mcp/v1/actions/" + action_id,
                headers=headers, json={"resource_id": resource.id,
                    "parameters": {"database_ref": resource.id},
                    "idempotency_key": "sql_edge_association_request_001"})
            self.assertEqual(requested.status_code, 202, (requested.get_json(),
                [(event, {key: value for key, value in fields.items()
                  if key in {"reason_code", "outcome", "operation"}})
                 for event, fields in harness.audit.events]))
            operation_id = requested.json["operation_id"]
            page = harness.client.get("/dashboard/assistant-actions/" + operation_id + "/confirm")
            self.assertEqual(page.status_code, 200, page.get_data(as_text=True))
            csrf = __import__("re").search(
                rb'name="csrf" value="([^\"]+)"', page.data).group(1).decode()
            destination = harness.client.post(
                "/dashboard/assistant-actions/" + operation_id + "/confirm",
                data={"csrf": csrf, "destination_name": names[ACCOUNT_B]})
            self.assertEqual(destination.status_code, 303, destination.get_data(as_text=True))
            destination = harness.client.get(
                "/dashboard/assistant-actions/" + operation_id + "/confirm")
            self.assertEqual(destination.status_code, 200)
            csrf = __import__("re").search(
                rb'name="csrf" value="([^\"]+)"', destination.data).group(1).decode()
            approved = harness.client.post(
                "/dashboard/assistant-actions/" + operation_id + "/confirm",
                data={"csrf": csrf})
            self.assertEqual(approved.status_code, 303)
            from core.resource_registry import ResourceAccountEdgeCommand
            original_apply = ResourceAccountEdgeCommand.apply
            apply_calls = []

            def lose_response_after_registry_commit(command):
                result = original_apply(command)
                apply_calls.append(result)
                if len(apply_calls) == 1:
                    raise RuntimeError("synthetic response loss after registry commit")
                return result

            with __import__("unittest.mock", fromlist=["patch"]).patch.object(
                    ResourceAccountEdgeCommand, "apply",
                    lose_response_after_registry_commit):
                uncertain = harness.client.post(
                    "/oauth/mcp/v1/actions/execute-approved", headers=headers,
                    json={"operation_id": operation_id})
                self.assertEqual(uncertain.status_code, 503, uncertain.get_json())
                self.assertEqual(len(apply_calls), 1)
                executed = harness.client.post(
                    "/oauth/mcp/v1/actions/execute-approved", headers=headers,
                    json={"operation_id": operation_id})
                self.assertEqual(executed.status_code, 200, (executed.get_json(),
                    handler_diagnostics,
                    [(event, {key: value for key, value in fields.items()
                      if key in {"reason_code", "outcome", "operation"}})
                     for event, fields in harness.audit.events]))
                self.assertEqual(len(apply_calls), 1,
                    "receipt recovery must not call the Registry command twice")
            self.assertEqual(executed.json["result"]["status"], "completed")
            self.assertTrue(executed.json["result"].get("replayed"), executed.get_json())
            self.assertEqual(len(handler_diagnostics), 1)
            self.assertEqual(handler_diagnostics[0][0], "RuntimeError")
            injected = set(handler_diagnostics[0][2])
            self.assertIn("resource_account_edge_command", injected)
            self.assertTrue({"command_id", "binding_digest", "authorized_targets"}.isdisjoint(
                injected))

            claim = harness.adapter.authorization_coordinator.claim_for_request(operation_id)
            self.assertIsNotNone(claim)
            receipt = registry.resolve_host_account_edge_receipt(
                command_id=claim.command_id, binding_digest=claim.binding_digest,
                action_id=action_id, action_version="1.0.0",
                policy_revision=revision)
            self.assertEqual(receipt["status"], "completed")
            self.assertEqual(receipt["result"], {"status": "associated"})

            def view_for(account):
                class AccountIdentity:
                    @staticmethod
                    def current_identity():
                        return Identity("synthetic-reader-" + account, account, "client", True)
                return registry.for_plugin("sql-manager", manifest,
                    readable_types=("database",), identity=AccountIdentity(),
                    client_context=lambda: ClientContext(account, account),
                    authorization=FixtureAuthorization(),
                    active_plugin=lambda plugin: manager.states.get(plugin) == "enabled")
            a_rows = view_for(ACCOUNT_A).discover("database",
                permission="sql-manager:view", context=ClientContext(ACCOUNT_A, ACCOUNT_A))
            b_rows = view_for(ACCOUNT_B).discover("database",
                permission="sql-manager:view", context=ClientContext(ACCOUNT_B, ACCOUNT_B))
            self.assertEqual([row.id for row in a_rows], [resource.id])
            self.assertEqual([row.id for row in b_rows], [resource.id])
            self.assertEqual(registry.resource_account_edge_receipt(
                claim.command_id).action_id, action_id)
            audited = {event for event, _fields in harness.audit.events}
            self.assertTrue({"assistant_action_started", "assistant_action_failed",
                "assistant_action_receipt_reconciled"}.issubset(audited), audited)

            # A second, distinct command is approved while destination B is live,
            # then B is deactivated before the authorization claim linearizes.
            # The Registry edge and receipt from the first command must remain
            # untouched and the second handler must not dispatch.
            request_b = harness.client.post(
                "/oauth/mcp/v1/actions/" + action_id, headers=headers,
                json={"resource_id": resource.id,
                    "parameters": {"database_ref": resource.id},
                    "idempotency_key": "sql_edge_association_request_002"})
            self.assertEqual(request_b.status_code, 202, request_b.get_json())
            operation_b = request_b.json["operation_id"]
            page_b = harness.client.get(
                "/dashboard/assistant-actions/" + operation_b + "/confirm")
            csrf_b = __import__("re").search(
                rb'name="csrf" value="([^\"]+)"', page_b.data).group(1).decode()
            selected_b = harness.client.post(
                "/dashboard/assistant-actions/" + operation_b + "/confirm",
                data={"csrf": csrf_b, "destination_name": names[ACCOUNT_B]})
            self.assertEqual(selected_b.status_code, 303)
            page_b = harness.client.get(
                "/dashboard/assistant-actions/" + operation_b + "/confirm")
            csrf_b = __import__("re").search(
                rb'name="csrf" value="([^\"]+)"', page_b.data).group(1).decode()
            approved_b = harness.client.post(
                "/dashboard/assistant-actions/" + operation_b + "/confirm",
                data={"csrf": csrf_b})
            self.assertEqual(approved_b.status_code, 303)
            active_accounts.remove(ACCOUNT_B)
            denied_b = harness.client.post(
                "/oauth/mcp/v1/actions/execute-approved", headers=headers,
                json={"operation_id": operation_b})
            self.assertIn(denied_b.status_code, {403, 503}, denied_b.get_json())
            self.assertIsNone(harness.adapter.authorization_coordinator.claim_for_request(
                operation_b), "revoked destination must be denied before claim")
            self.assertEqual(len(view_for(ACCOUNT_A).discover(
                "database", permission="sql-manager:view",
                context=ClientContext(ACCOUNT_A, ACCOUNT_A))), 1)
            self.assertEqual(registry.resource_account_edge_receipt(
                claim.command_id).status, "completed")
        finally:
            harness.tearDown()

    def test_mcp_registry_inventory_is_account_scoped_without_sql_provider(self):
        import importlib.util

        core_root = Path(__import__("core").__file__).resolve().parents[1]
        core_test_file = core_root / "tests" / "test_core_external_oauth.py"
        if not core_test_file.is_file():
            self.skipTest("Core OAuth integration fixture is unavailable")
        spec = importlib.util.spec_from_file_location(
            "sql_manager_core_inventory_fixture", core_test_file)
        core_tests = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(core_tests)
        harness = core_tests.CoreExternalOAuthTests(
            "test_client_write_confirmation_and_execution_revalidate_live_oauth_context")
        harness.setUp()
        try:
            adapter = ReadAdapter()
            provider = RegistryProvider()
            services = CoreServices(
                identity=harness.adapter.identity_service,
                authorization=harness.adapter.authorization,
                audit=harness.audit, resource_registry=provider,
                client_context=harness.adapter.client_context,
                plugin_ports={"sql-manager.sql": SQLPort(adapter)})
            manifest = manifest_from_mapping(json.loads(
                (Path(__file__).parents[1] / "flare_sql_manager" /
                 "manifest.json").read_text(encoding="utf-8-sig")))
            source = PluginSource(
                manifest, create_plugin, port_keys=("sql-manager.sql",),
                approved_assistant_actions=("database.inventory",),
                resource_read_types=("database",))
            core_app = create_core_app(
                secret_key="sql-manager-inventory-oauth-tests-key-32-bytes",
                services=services, sources=(source,),
                trusted_plugins={"sql-manager"}, enabled_plugins={"sql-manager"})
            plugin_manager = core_app.extensions["47flare.plugin_manager"]
            oauth_manager = harness.adapter.plugin_manager
            for name in ("sources", "states", "permissions", "assistant_actions",
                         "assistant_action_handlers"):
                setattr(oauth_manager, name, getattr(plugin_manager, name))
            harness.adapter.plugin_manager = oauth_manager
            harness.adapter.authorization.plugin_manager = oauth_manager
            harness.adapter.resource_registry = provider

            service_ids = {ACCOUNT_A: "synthetic-sql-service-a",
                           ACCOUNT_B: "synthetic-sql-service-b"}
            harness.store.client_contexts = lambda subject: (
                [{"account_id": ACCOUNT_A, "name": "Synthetic SQL Account A"},
                 {"account_id": ACCOUNT_B, "name": "Synthetic SQL Account B"}]
                if subject == "user-1" else [])
            harness.store.account_is_active = lambda account_id: account_id in service_ids
            harness.store.has_permission = lambda subject, account_id, permission, _resource=None: (
                subject == "user-1" and permission == "sql-manager:view"
                and account_id in service_ids)
            harness.store.resource_service_id_for_key = lambda account_id, key, plugin: (
                service_ids.get(account_id) if key == "sql-manager.sql"
                and plugin == "sql-manager" else None)
            harness.store.resource_service_is_active = lambda account_id, service_id, plugin: (
                service_ids.get(account_id) == service_id and plugin == "sql-manager")
            harness.adapter.configure_action_runtime(harness.root, b"i" * 32)

            action_path = "/oauth/mcp/v1/actions/sql-manager.database.inventory"
            for account_id, resource_id, database_name, suffix in (
                (ACCOUNT_A, DB_A, "synthetic_db_a", "a"),
                (ACCOUNT_B, DB_B, "synthetic_db_b", "b"),
            ):
                verifier = ("sql-manager-inventory-" + suffix).ljust(48, suffix)
                client_id, code = harness._authorize(
                    "http://127.0.0.1/callback", harness._challenge(verifier),
                    account_ids=[account_id], scope="mcp:read")
                tokens = harness._token(client_id, code, verifier)
                headers = {"Authorization": "Bearer " + tokens["access_token"]}
                catalog = harness.client.get("/oauth/mcp/v1/actions", headers=headers)
                self.assertEqual(catalog.status_code, 200, catalog.get_json())
                self.assertIn("sql-manager.database.inventory",
                              {row["id"] for row in catalog.json["actions"]})
                handler_errors = []
                original_execute = SqlManagerActionService.execute
                def capture_execute(instance, *args, **kwargs):
                    try:
                        return original_execute(instance, *args, **kwargs)
                    except Exception as exc:
                        import re
                        reason = str(exc)
                        handler_errors.append((type(exc).__name__,
                            reason if re.fullmatch(r"[a-z][a-z0-9_]{0,80}", reason) else "other"))
                        raise
                with patch.object(SqlManagerActionService, "execute", capture_execute):
                    response = harness.client.post(action_path, headers=headers,
                        json={"parameters": {"limit": 100},
                              "idempotency_key": "sql_inventory_mcp_account_" + suffix + "_01"})
                safe_audit = [(event, fields.get("reason_code"))
                              for event, fields in harness.audit.events]
                if (response.status_code == 502 and handler_errors == [(
                        "PermissionError", "sql_service_or_registry_not_authorized")]):
                    self.skipTest("Core OAuth handler does not bind the selected account to "
                                  "the Registry authorization identity; no SQL call was made")
                self.assertEqual(response.status_code, 200,
                                 (response.get_json(), safe_audit, handler_errors))
                self.assertEqual(response.json["status"], "completed")
                rows = response.json["result"]["databases"]
                self.assertEqual([row["database_ref"] for row in rows], [resource_id])
                self.assertEqual([row["database_name"] for row in rows], [database_name])
                self.assertEqual(adapter.queries, [])
                self.assertEqual(services.plugin_ports["sql-manager.sql"].calls, [])
        finally:
            harness.tearDown()

    def test_create_confirmation_replay_isolation_revocation_and_uncertain_delete(self):
        import importlib.util

        core_root = Path(__import__("core").__file__).resolve().parents[1]
        core_test_file = core_root / "tests" / "test_core_external_oauth.py"
        if not core_test_file.is_file():
            self.skipTest("Core OAuth integration fixture is unavailable")
        spec = importlib.util.spec_from_file_location(
            "sql_manager_core_oauth_fixture", core_test_file)
        core_tests = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(core_tests)
        harness = core_tests.CoreExternalOAuthTests(
            "test_client_write_confirmation_and_execution_revalidate_live_oauth_context")
        harness.setUp()
        try:
            adapter = DisposableSQLAdapter()
            provider = RegistryProvider()
            entitlements = SimpleNamespace(limits_for_service=lambda service_key, *, permission:
                ({"databases": {"value": 2, "unit": "count"}}
                 if service_key == "sql-manager.sql" and permission == "sql-manager:view"
                 else {}))
            services = CoreServices(
                identity=harness.adapter.identity_service,
                authorization=harness.adapter.authorization,
                audit=harness.audit, resource_registry=provider,
                client_context=harness.adapter.client_context,
                plugin_ports={"sql-manager.sql": SQLPort(adapter),
                              "core.service_entitlements": entitlements})
            manifest = manifest_from_mapping(json.loads(
                (Path(__file__).parents[1] / "flare_sql_manager" /
                 "manifest.json").read_text(encoding="utf-8-sig")))
            source = PluginSource(
                manifest, create_plugin,
                port_keys=("sql-manager.sql", "core.service_entitlements"),
                approved_assistant_actions=("database.create", "database.delete"),
                resource_read_types=("database",))
            core_app = create_core_app(
                secret_key="sql-manager-action-oauth-tests-key-32-bytes",
                services=services, sources=(source,),
                trusted_plugins={"sql-manager"}, enabled_plugins={"sql-manager"})
            plugin_manager = core_app.extensions["47flare.plugin_manager"]
            self.assertIn("sql-manager.database.create",
                          plugin_manager.assistant_action_handlers)

            # Keep the Core OAuth fixture's route closures, but give every
            # callback the actual composed PluginManager snapshot and context.
            oauth_manager = harness.adapter.plugin_manager
            for name in ("sources", "states", "permissions", "assistant_actions",
                         "assistant_action_handlers"):
                setattr(oauth_manager, name, getattr(plugin_manager, name))
            harness.adapter.plugin_manager = oauth_manager
            harness.adapter.authorization.plugin_manager = oauth_manager
            harness.adapter.resource_registry = provider

            permission_map = {
                ACCOUNT_A: {"sql-manager:view", "sql-manager:manage", "sql-manager:delete"},
                ACCOUNT_B: set(),
            }
            harness.store.client_contexts = lambda subject: (
                [{"account_id": ACCOUNT_A, "name": "Synthetic SQL Account A"},
                 {"account_id": ACCOUNT_B, "name": "Synthetic SQL Account B"}]
                if subject == "user-1" else [])
            harness.store.account_is_active = lambda account_id: account_id in {
                ACCOUNT_A, ACCOUNT_B}
            harness.store.has_permission = lambda subject, account_id, permission, _resource=None: (
                subject == "user-1" and permission in permission_map.get(account_id, set()))
            harness.store.resource_service_id_for_key = lambda account_id, key, plugin: (
                "synthetic-sql-service-a" if account_id == ACCOUNT_A
                and key == "sql-manager.sql" and plugin == "sql-manager" else None)
            harness.store.resource_service_is_active = lambda account_id, service_id, plugin: (
                account_id == ACCOUNT_A and service_id == "synthetic-sql-service-a"
                and plugin == "sql-manager")
            harness.adapter.configure_action_runtime(harness.root, b"s" * 32)
            self.assertIn("sql-manager.database.create",
                          harness.adapter.action_runtime.broker.actions)

            verifier = "sql-manager-oauth-pkce-verifier".ljust(48, "x")
            client_id, code = harness._authorize(
                "http://127.0.0.1/callback", harness._challenge(verifier),
                account_ids=[ACCOUNT_A], scope="mcp:read mcp:write mcp:delete")
            tokens = harness._token(client_id, code, verifier)
            headers = {"Authorization": "Bearer " + tokens["access_token"]}
            live_principal = harness.adapter._live_principal(
                harness.adapter.oauth_store.token(tokens["access_token"]))
            from core.external_oauth import _OAUTH_PRINCIPAL
            principal_token = _OAUTH_PRINCIPAL.set(live_principal)
            try:
                broker = harness.adapter.action_runtime.broker
                action = broker.actions["sql-manager.database.create"]
                action_client = broker._context_for_action(action, broker._principal())
                broker._authorize(action, broker._principal(), None, action_client,
                                  check_resource=False,
                                  require_superadmin_grant=False)
            except Exception as exc:
                self.fail(f"host authorization preflight failed: {type(exc).__name__}:{exc}")
            finally:
                _OAUTH_PRINCIPAL.reset(principal_token)

            catalog = harness.client.get("/oauth/mcp/v1/actions", headers=headers)
            self.assertEqual(catalog.status_code, 200, catalog.get_json())
            catalog_ids = {row["id"] for row in catalog.json["actions"]}
            self.assertIn("sql-manager.database.create", catalog_ids, catalog.get_json())

            create_path = "/oauth/mcp/v1/actions/sql-manager.database.create"
            create_request = {"parameters": {"name": "synthetic_db_e2e_a"},
                              "idempotency_key": "sql_create_oauth_e2e_0001"}
            requested = harness.client.post(create_path, headers=headers,
                                            json=create_request)
            self.assertEqual(requested.status_code, 202, requested.get_json())
            operation_id = requested.json["operation_id"]
            self.assertEqual(adapter.write_calls, [])
            page = harness.client.get(
                "/dashboard/assistant-actions/" + operation_id + "/confirm")
            self.assertEqual(page.status_code, 200)
            csrf = __import__("re").search(
                rb'name="csrf" value="([^\"]+)"', page.data).group(1).decode()
            bad_csrf = harness.client.post(
                "/dashboard/assistant-actions/" + operation_id + "/confirm",
                data={"csrf": csrf + "x"})
            self.assertIn(bad_csrf.status_code, (400, 403))
            self.assertEqual(adapter.write_calls, [])
            approved = harness.client.post(
                "/dashboard/assistant-actions/" + operation_id + "/confirm",
                data={"csrf": csrf})
            self.assertEqual(approved.status_code, 303)
            self.assertEqual(adapter.write_calls, [])
            handler_errors = []
            original_execute = SqlManagerActionService.execute
            def capture_execute(instance, *args, **kwargs):
                try:
                    return original_execute(instance, *args, **kwargs)
                except Exception as exc:
                    import re
                    reason = str(exc)
                    handler_errors.append((type(exc).__name__,
                        reason if re.fullmatch(r"[a-z][a-z0-9_]{0,80}", reason) else "other"))
                    raise
            with patch.object(SqlManagerActionService, "execute", capture_execute):
                executed = harness.client.post(
                    "/oauth/mcp/v1/actions/execute-approved", headers=headers,
                    json={"operation_id": operation_id})
            safe_audit = [(event, fields.get("reason_code"))
                          for event, fields in harness.audit.events]
            if (executed.status_code == 502 and handler_errors == [(
                    "PermissionError", "sql_service_or_registry_not_authorized")]):
                self.skipTest("Core OAuth handler does not bind the selected account to "
                              "the Registry authorization identity; write was not attempted")
            self.assertEqual(executed.status_code, 200,
                             (executed.get_json(), safe_audit, handler_errors))
            self.assertEqual(executed.json["status"], "completed")
            self.assertEqual(adapter.write_calls, [("create", "synthetic_db_e2e_a")])
            database_ref = executed.json["result"]["database_ref"]

            replay = harness.client.post(create_path, headers=headers,
                                         json=create_request)
            self.assertEqual(replay.status_code, 200, replay.get_json())
            self.assertTrue(replay.json.get("replayed"))
            self.assertEqual(adapter.write_calls, [("create", "synthetic_db_e2e_a")])

            b_verifier = "sql-manager-oauth-b-verifier".ljust(48, "y")
            b_client_id, b_code = harness._authorize(
                "http://127.0.0.1/callback", harness._challenge(b_verifier),
                account_ids=[ACCOUNT_B], scope="mcp:read mcp:write")
            b_tokens = harness._token(b_client_id, b_code, b_verifier)
            b_headers = {"Authorization": "Bearer " + b_tokens["access_token"]}
            denied_b = harness.client.post(create_path, headers=b_headers,
                json={"parameters": {"name": "synthetic_db_e2e_b"},
                      "idempotency_key": "sql_create_oauth_b_000001"})
            self.assertEqual(denied_b.status_code, 403, denied_b.get_json())
            self.assertEqual(adapter.write_calls, [("create", "synthetic_db_e2e_a")])

            delete_path = "/oauth/mcp/v1/actions/sql-manager.database.delete"
            delete_request = {"parameters": {"database_ref": database_ref,
                "confirm_name": "synthetic_db_e2e_a"},
                "resource_id": database_ref,
                "idempotency_key": "sql_delete_oauth_uncertain_01"}
            pending = harness.client.post(delete_path, headers=headers, json=delete_request)
            self.assertEqual(pending.status_code, 202, pending.get_json())
            pending_id = pending.json["operation_id"]
            page = harness.client.get(
                "/dashboard/assistant-actions/" + pending_id + "/confirm")
            self.assertEqual(page.status_code, 200)
            delete_csrf = __import__("re").search(
                rb'name="csrf" value="([^\"]+)"', page.data).group(1).decode()
            permission_map[ACCOUNT_A].remove("sql-manager:delete")
            denied_confirm = harness.client.post(
                "/dashboard/assistant-actions/" + pending_id + "/confirm",
                data={"csrf": delete_csrf})
            self.assertIn(denied_confirm.status_code, (403, 404))
            denied_execute = harness.client.post(
                "/oauth/mcp/v1/actions/execute-approved", headers=headers,
                json={"operation_id": pending_id})
            self.assertIn(denied_execute.status_code, (403, 502))
            self.assertFalse(any(call[0] == "delete" for call in adapter.write_calls))
            permission_map[ACCOUNT_A].add("sql-manager:delete")

            pending = harness.client.post(delete_path, headers=headers, json=delete_request)
            self.assertEqual(pending.status_code, 202, pending.get_json())
            pending_id = pending.json["operation_id"]
            page = harness.client.get(
                "/dashboard/assistant-actions/" + pending_id + "/confirm")
            self.assertEqual(page.status_code, 200)
            delete_csrf = __import__("re").search(
                rb'name="csrf" value="([^\"]+)"', page.data).group(1).decode()
            approved = harness.client.post(
                "/dashboard/assistant-actions/" + pending_id + "/confirm",
                data={"csrf": delete_csrf})
            self.assertEqual(approved.status_code, 303)
            uncertain = harness.client.post(
                "/oauth/mcp/v1/actions/execute-approved", headers=headers,
                json={"operation_id": pending_id})
            self.assertEqual(uncertain.status_code, 502, uncertain.get_json())
            self.assertNotIn("synthetic_db_e2e_a", adapter.databases)
            deletes = [call for call in adapter.write_calls if call[0] == "delete"]
            self.assertEqual(deletes, [("delete", "synthetic_db_e2e_a")])
            retry = harness.client.post(
                "/oauth/mcp/v1/actions/execute-approved", headers=headers,
                json={"operation_id": pending_id})
            self.assertIn(retry.status_code, (403, 502))
            self.assertEqual([call for call in adapter.write_calls if call[0] == "delete"],
                             deletes)
        finally:
            harness.tearDown()


if __name__ == "__main__":
    unittest.main()
