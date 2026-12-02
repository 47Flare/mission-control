"""Vertical SQL read through the current Core PluginManager, synthetic only."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
import unittest

from core import create_core_app
from core.assistant_actions import AssistantActionBroker
from core.contracts import (AssistantActionPolicy, AuthorizationDecision,
                            AuthorizationRequest, ClientContext, CoreServices, Identity)
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginSource
from flare_sql_manager import create_plugin


ACCOUNT_A = "sql-action-account-a"
ACCOUNT_B = "sql-action-account-b"
DB_A = "sql-action-resource-a"
DB_B = "sql-action-resource-b"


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


class SQLManagerActionContextVerticalTests(unittest.TestCase):
    def setUp(self):
        self.adapter = ReadAdapter()
        self.audit = Audit()
        raw = json.loads((Path(__file__).parents[1] / "flare_sql_manager" /
                          "manifest.json").read_text(encoding="utf-8-sig"))
        self.manifest = manifest_from_mapping(raw)
        source = PluginSource(
            self.manifest, create_plugin, port_keys=("sql-manager.sql",),
            approved_assistant_actions=("database.detail", "database.inventory"),
            assistant_action_confirmation_policies={
                "database.detail": AssistantActionPolicy("none", "a" * 64),
                "database.inventory": AssistantActionPolicy("none", "b" * 64)},
            resource_read_types=("database",))
        services = CoreServices(
            identity=NoBrowserIdentity(), authorization=DenyBrowserAuthorization(),
            audit=self.audit, resource_registry=RegistryProvider(),
            client_context=lambda: None,
            plugin_ports={"sql-manager.sql": SQLPort(self.adapter)})
        self.app = create_core_app(
            secret_key="sql-manager-action-context-tests-key-32-bytes",
            services=services, sources=(source,), trusted_plugins={"sql-manager"},
            enabled_plugins={"sql-manager"})
        self.manager = self.app.extensions["47flare.plugin_manager"]
        self.assertIn("sql-manager.database.detail", self.manager.assistant_action_handlers)
        self.assertNotIn("sql-manager.database.delete", self.manager.assistant_action_handlers)
        self.selected = ACCOUNT_A
        self.policy = CorePolicy()
        self.broker = AssistantActionBroker.from_manager(
            self.manager,
            identity=lambda: Identity("synthetic-actor", None, "client"),
            client_context=lambda: None, authorization=self.policy, audit=self.audit,
            availability_check=lambda _action, _client: True,
            service_id_resolver=lambda _action, context: (
                {ACCOUNT_A: "synthetic-sql-service-a",
                 ACCOUNT_B: "synthetic-sql-service-b"}.get(context.access_account_id)),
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


class SQLAssistantActionOAuthHTTPTests(unittest.TestCase):
    """Use the candidate Core OAuth and session/CSRF routes with only fixtures."""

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
                identity=NoBrowserIdentity(), authorization=DenyBrowserAuthorization(),
                audit=harness.audit, resource_registry=provider,
                client_context=lambda: None,
                plugin_ports={"sql-manager.sql": SQLPort(adapter)})
            manifest = manifest_from_mapping(json.loads(
                (Path(__file__).parents[1] / "flare_sql_manager" /
                 "manifest.json").read_text(encoding="utf-8-sig")))
            source = PluginSource(
                manifest, create_plugin, port_keys=("sql-manager.sql",),
                approved_assistant_actions=("database.inventory",),
                assistant_action_confirmation_policies={
                    "database.inventory": AssistantActionPolicy("none", "4" * 64)},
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
            oauth_manager.assistant_action_context_scope = (
                plugin_manager.assistant_action_context_scope)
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
                response = harness.client.post(action_path, headers=headers,
                    json={"parameters": {"limit": 100},
                          "idempotency_key": "sql_inventory_mcp_account_" + suffix + "_01"})
                self.assertEqual(response.status_code, 200, response.get_json())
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
                identity=NoBrowserIdentity(), authorization=DenyBrowserAuthorization(),
                audit=harness.audit, resource_registry=provider,
                client_context=lambda: None,
                plugin_ports={"sql-manager.sql": SQLPort(adapter),
                              "core.service_entitlements": entitlements})
            manifest = manifest_from_mapping(json.loads(
                (Path(__file__).parents[1] / "flare_sql_manager" /
                 "manifest.json").read_text(encoding="utf-8-sig")))
            policies = {
                "database.create": AssistantActionPolicy("sensitive", "1" * 64),
                "database.delete": AssistantActionPolicy("destructive", "2" * 64),
            }
            source = PluginSource(
                manifest, create_plugin,
                port_keys=("sql-manager.sql", "core.service_entitlements"),
                approved_assistant_actions=("database.create", "database.delete"),
                assistant_action_confirmation_policies=policies,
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
            oauth_manager.assistant_action_context_scope = (
                plugin_manager.assistant_action_context_scope)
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
            executed = harness.client.post(
                "/oauth/mcp/v1/actions/execute-approved", headers=headers,
                json={"operation_id": operation_id})
            self.assertEqual(executed.status_code, 200, executed.get_json())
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
