import json
from copy import deepcopy
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from flare_sql_manager.assistant_actions import (
    _ACTIONS, SqlManagerActionService, register_actions,
)
from flare_sql_manager.service import SqlManagerService


class SyntheticOutcomeUncertain(RuntimeError):
    pass


class AuditSink:
    def __init__(self):
        self.events = []

    def emit(self, event, fields, **kwargs):
        self.events.append((event, fields))


@dataclass(frozen=True)
class AdapterConfig:
    server_id: str
    max_databases: int = 3
    max_sql_users: int = 3


class Adapter:
    def __init__(self, account_id, server_id="srv-a"):
        self.account_id = account_id
        self.server_id = server_id
        self.config = AdapterConfig(server_id)
        self.databases = [{"name": "a_db1", "server_id": server_id,
                           "bytes_used": 128, "usage_measurable": True}]
        self.users = [{"username": "a_user", "host": "10.0.0.1"}]
        self.privileges = ["SELECT"]
        self.calls = []
        self.outbox = []
        self.action_receipts = {}
        self._lock = threading.Lock()

    def execute_assistant_action_once(self, *, idempotency_key, action_id,
                                      resource_id, request_hash, operation):
        with self._lock:
            key = (action_id, idempotency_key)
            if key in self.action_receipts:
                receipt = self.action_receipts[key]
                if receipt["request_hash"] != request_hash:
                    raise ValueError("sql_action_idempotency_conflict")
                if receipt["state"] == "uncertain":
                    raise RuntimeError("sql_action_outcome_uncertain")
                return {"result": receipt["result"], "replayed": True}
            before = deepcopy((self.databases, self.users, self.privileges, self.calls))
            try:
                result = operation()
            except SyntheticOutcomeUncertain:
                self.outbox.append({"action": action_id, "state": "uncertain",
                    "resource_hash": sha256(resource_id.encode()).hexdigest()
                    if resource_id else None})
                self.action_receipts[key] = {"request_hash": request_hash,
                                             "state": "uncertain", "result": None}
                raise
            except Exception:
                self.databases, self.users, self.privileges, self.calls = before
                raise
            self.outbox.append({"action": action_id,
                "resource_hash": sha256(resource_id.encode()).hexdigest()
                if resource_id else None})
            self.action_receipts[key] = {"request_hash": request_hash,
                                         "state": "completed",
                                         "result": deepcopy(result)}
            return {"result": result, "replayed": False}

    def list_databases(self):
        return list(self.databases)

    def create_database(self, name):
        if len(self.databases) >= self.config.max_databases:
            raise RuntimeError("synthetic_quota_exceeded")
        if any(row["name"] == name for row in self.databases):
            raise RuntimeError("synthetic_database_exists")
        self.databases.append({"name": name, "server_id": self.server_id,
                               "bytes_used": 0, "usage_measurable": True})
        self.calls.append(("create_database", name))
        return {"name": name, "server_id": self.server_id,
                "bytes_used": 0, "usage_measurable": True}

    def list_sql_users(self):
        return list(self.users)

    def get_database_metadata(self, name):
        return {"name": name, "table_count": 2, "bytes_used": 128,
                "usage_measurable": True}

    def get_sql_user_privileges(self, username, database):
        return {"username": username, "database": database,
                "privileges": list(self.privileges)}

    def set_database_privileges(self, username, database, privileges):
        self.calls.append(("set_privileges", username, database, tuple(privileges)))
        self.privileges = list(privileges)
        return {"username": username, "database": database, "status": "updated"}

    def revoke_database_access(self, username, database):
        self.calls.append(("revoke", username, database))
        self.privileges = []
        return {"username": username, "database": database, "status": "revoked"}

    def delete_database(self, name, *, confirm_name):
        self.calls.append(("delete_database", name, confirm_name))
        self.databases = []
        return {"name": name, "status": "deleted"}

    def delete_sql_user(self, username):
        self.calls.append(("delete_user", username))
        self.users = []
        return {"username": username, "status": "deleted"}


class SQLPort:
    def __init__(self):
        self.by_account = {"acct-a": Adapter("acct-a"), "acct-b": Adapter("acct-b", "srv-b")}
        self.requests = []

    def server_ids_for_account(self, account_id):
        self.requests.append(("servers", account_id))
        return (self.by_account[account_id].server_id,)

    def for_server(self, account_id, server_id):
        self.requests.append(("for_server", account_id, server_id))
        adapter = self.by_account[account_id]
        if server_id != adapter.server_id:
            raise RuntimeError("unknown server")
        return adapter


class Registry:
    def __init__(self, account_id="acct-a", service_id="sqlsvc-a", record_account=None,
                 record_service=None):
        self._account_id = account_id
        self._service_id = service_id
        self.record = SimpleNamespace(
            id="opaque-a-db1", type="database", account_id=record_account or account_id,
            service_id=record_service or service_id, status="active", revision=3,
            metadata={"database_name": "a_db1", "server_id": "srv-a",
                      "bytes_used": 128, "usage_measurable": True})
        self.invalidated = []
        self.registered = []

    def get(self, resource_id, *, permission):
        if resource_id != self.record.id:
            raise PermissionError("resource not found")
        return self.record

    def reconcile(self, records, *, permission, server_id=None):
        return [{"id": self.record.id, "name": "a_db1", "server_id": "srv-a",
                 "status": "active", "revision": 3, "bytes_used": 128,
                 "usage_measurable": True, "account_id": self._account_id}]

    def discover(self, *, permission):
        return []

    def discover_registered(self, *, permission, limit=100):
        return [{"id": self.record.id, "name": "a_db1", "server_id": "srv-a",
                 "status": "active", "revision": 3, "bytes_used": 128,
                 "usage_measurable": True, "account_id": self._account_id,
                 "service_id": self._service_id}][:limit]

    def invalidate(self, record):
        self.invalidated.append(record.id)

    def register(self, record):
        self.registered.append(record["name"])
        created = SimpleNamespace(
            id=f"opaque-a-{record['name']}", type="database", account_id=self._account_id,
            service_id=self._service_id, status="active", revision=1,
            metadata={"database_name": record["name"], "server_id": record["server_id"],
                      "bytes_used": record["bytes_used"], "usage_measurable": True})
        self.record = created
        return created


class Entitlements:
    def __init__(self, value=2):
        self.value = value
        self.calls = []

    def limits_for_service(self, service_key, *, permission, context=None):
        self.calls.append((service_key, permission))
        return {"databases": {"unit": "count", "value": self.value}}


class SQLAssistantActionTests(unittest.TestCase):
    def setUp(self):
        self.audit = AuditSink()
        self.port = SQLPort()
        self.context = SimpleNamespace(services=SimpleNamespace(
            plugin_ports={"sql-manager.sql": self.port,
                          "core.service_entitlements": Entitlements()}, audit=self.audit))
        self.registry = Registry()
        self.client = SimpleNamespace(access_account_id="acct-a", owner_account_id="acct-a")
        self.principal = SimpleNamespace(identity=SimpleNamespace(
            authenticated=True, account_id="acct-a", role="client"))
        self.service = SqlManagerActionService(self.context)

    def invoke(self, action, parameters, *, resource_id=None, key="request_key_00000001"):
        permission = dict(_ACTIONS)[action]
        refs = {("account", self.client.access_account_id), ("service", "sqlsvc-a")}
        if resource_id is not None:
            refs.add(("database", resource_id))
        calls = {"permissions": [], "authorizations": []}

        def authorize_permission(requested, service_id):
            calls["permissions"].append((requested, service_id))
            return requested == permission and service_id == "sqlsvc-a"

        def authorize(request):
            calls["authorizations"].append(request)
            return SimpleNamespace(allowed=(request.permission == permission
                and request.client == self.client
                and (request.resource_type, request.resource_id) in refs))

        self.context.services.assistant_action_context = SimpleNamespace(
            plugin_id="sql-manager", action_id=f"sql-manager.{action}",
            service_key="sql-manager.sql", capability=permission,
            identity=self.principal.identity, client=self.client,
            resource_refs=tuple(refs), service_id="sqlsvc-a",
            authorize=authorize, authorize_permission=authorize_permission)
        return self.service.execute(action, parameters, principal=self.principal,
                                    client=self.client, resource_id=resource_id,
                                    idempotency_key=key)

    def test_handler_requires_live_host_action_context_and_callbacks(self):
        self.context.services.assistant_action_context = None
        with self.assertRaisesRegex(PermissionError, "assistant_action_context_unavailable"):
            self.service.execute("database.detail", {"database_ref": "opaque-a-db1"},
                principal=self.principal, client=self.client,
                resource_id="opaque-a-db1", idempotency_key="missing_action_ctx_001")

        self.context.services.assistant_action_context = SimpleNamespace(
            plugin_id="sql-manager", action_id="sql-manager.database.detail",
            service_key="sql-manager.sql", capability="sql-manager:view",
            identity=self.principal.identity, client=self.client,
            resource_refs=(("account", "acct-a"), ("database", "opaque-a-db1")),
            service_id="sqlsvc-a", authorize=lambda _request: SimpleNamespace(allowed=False),
            authorize_permission=lambda *_args: True)
        with self.assertRaisesRegex(PermissionError, "assistant_action_revalidation_denied"):
            self.service.execute("database.detail", {"database_ref": "opaque-a-db1"},
                principal=self.principal, client=self.client,
                resource_id="opaque-a-db1", idempotency_key="denied_action_ctx_0001")

    def test_current_core_broker_context_is_account_and_scope_bound(self):
        self.context.services.assistant_action_context = None
        self.principal.oauth_scopes = frozenset({"mcp:read"})
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            result = self.service.execute("database.list",
                {"database_ref": "opaque-a-db1"}, principal=self.principal,
                client=self.client, resource_id="opaque-a-db1",
                idempotency_key="core_broker_read_000001")
        self.assertEqual(result["database_name"], "a_db1")

        self.client.access_account_id = "acct-b"
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            with self.assertRaisesRegex(PermissionError,
                                        "active_account_context_mismatch|database_resource_not_authorized"):
                self.service.execute("database.list",
                    {"database_ref": "opaque-a-db1"}, principal=self.principal,
                    client=self.client, resource_id="opaque-a-db1",
                    idempotency_key="core_broker_read_000002")

    def test_database_inventory_item_is_registry_and_resource_scoped(self):
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            result = self.invoke("database.list", {"database_ref": "opaque-a-db1"},
                                 resource_id="opaque-a-db1")
        self.assertEqual(result["database_name"], "a_db1")
        self.assertNotIn("account_id", result)
        self.assertEqual(self.port.requests, [("servers", "acct-a"),
                                              ("for_server", "acct-a", "srv-a")])

    def test_account_inventory_uses_only_registered_refs_and_never_sql_provider(self):
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            result = self.invoke("database.inventory", {})
        self.assertEqual(result, {"databases": [{
            "database_ref": "opaque-a-db1", "database_name": "a_db1",
            "server_id": "srv-a", "state": "active", "revision": 3,
            "usage_measurable": True, "bytes_used": 128,
        }], "truncated": False})
        self.assertEqual(self.port.requests, [])
        self.assertNotIn("account_id", result["databases"][0])
        self.assertNotIn("service_id", result["databases"][0])

    def test_resource_reference_must_match_broker_resource_id(self):
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            with self.assertRaisesRegex(PermissionError, "reference_mismatch"):
                self.invoke("database.detail", {"database_ref": "opaque-a-db1"},
                            resource_id="opaque-b-db1")

    def test_foreign_account_or_service_record_is_denied(self):
        foreign = Registry(record_account="acct-b")
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=foreign):
            with self.assertRaisesRegex(PermissionError, "not_authorized"):
                self.invoke("database.detail", {"database_ref": "opaque-a-db1"},
                            resource_id="opaque-a-db1")
        wrong_service = Registry(record_service="sqlsvc-b")
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=wrong_service):
            with self.assertRaisesRegex(PermissionError, "not_authorized"):
                self.invoke("database.detail", {"database_ref": "opaque-a-db1"},
                            resource_id="opaque-a-db1")

    def test_detail_and_privilege_reads_use_shared_sql_manager_service(self):
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            detail = self.invoke("database.detail", {"database_ref": "opaque-a-db1"},
                                 resource_id="opaque-a-db1")
            privileges = self.invoke(
                "database.privileges.list",
                {"database_ref": "opaque-a-db1", "username": "a_user"},
                resource_id="opaque-a-db1")
        self.assertEqual(detail["table_count"], 2)
        self.assertEqual(privileges, {"username": "a_user", "privileges": ["SELECT"]})
        self.assertFalse(any("password" in str(value).lower() for value in (detail, privileges)))

    def test_confirmed_privilege_mutation_calls_only_account_a_provider(self):
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            result = self.invoke(
                "database.privileges.set",
                {"database_ref": "opaque-a-db1", "username": "a_user",
                 "privileges": ["SELECT", "INSERT"]},
                resource_id="opaque-a-db1")
        self.assertEqual(result["status"], "updated")
        self.assertEqual(self.port.by_account["acct-a"].calls,
                         [("set_privileges", "a_user", "a_db1", ("INSERT", "SELECT"))])
        self.assertEqual(self.port.by_account["acct-b"].calls, [])
        self.assertEqual(len(self.port.by_account["acct-a"].outbox), 1)
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            replay = self.invoke(
                "database.privileges.set",
                {"database_ref": "opaque-a-db1", "username": "a_user",
                 "privileges": ["SELECT", "INSERT"]},
                resource_id="opaque-a-db1")
        self.assertEqual(replay, result)
        self.assertEqual(len(self.port.by_account["acct-a"].calls), 1)
        self.assertEqual(len(self.port.by_account["acct-a"].outbox), 1)
        self.assertTrue(any(event == "sql_manager.assistant_resource_write"
                            for event, _fields in self.audit.events))

    def test_deletion_requires_name_confirmation_and_invalidates_registry(self):
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            with self.assertRaisesRegex(ValueError, "explicit_name_confirmation_required"):
                self.invoke("database.delete",
                            {"database_ref": "opaque-a-db1", "confirm_name": "wrong"},
                            resource_id="opaque-a-db1")
            result = self.invoke("database.delete",
                                 {"database_ref": "opaque-a-db1", "confirm_name": "a_db1"},
                                 resource_id="opaque-a-db1")
        self.assertEqual(result, {"status": "deleted", "database_name": "a_db1"})
        self.assertEqual(self.registry.invalidated, ["opaque-a-db1"])

    def test_user_delete_uses_explicit_confirmation_and_account_bound_port(self):
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            with self.assertRaisesRegex(ValueError, "explicit_username_confirmation_required"):
                self.invoke("user.delete", {"username": "a_user", "confirm_username": "other"})
            result = self.invoke("user.delete", {"username": "a_user",
                                                  "confirm_username": "a_user"})
        self.assertEqual(result, {"status": "deleted", "username": "a_user"})
        self.assertEqual(self.port.by_account["acct-a"].calls, [("delete_user", "a_user")])
        self.assertEqual(self.port.by_account["acct-b"].calls, [])

    def test_write_fails_closed_before_sql_when_provider_has_no_receipt_protocol(self):
        class NoReceiptAdapter:
            account_id = "acct-a"
            config = AdapterConfig("srv-a")
            calls = []

            def set_database_privileges(self, username, database, privileges):
                self.calls.append((username, database, privileges))

        adapter = NoReceiptAdapter()
        manager = SqlManagerService(adapter, audit=self.audit)
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry), patch.object(
                       self.service, "_manager", return_value=manager):
            with self.assertRaisesRegex(RuntimeError, "sql_action_receipt_unavailable"):
                self.invoke("database.privileges.set",
                    {"database_ref": "opaque-a-db1", "username": "a_user",
                     "privileges": ["SELECT"]}, resource_id="opaque-a-db1")
        self.assertEqual(adapter.calls, [])

    def test_synthetic_failed_mutation_rolls_back_without_receipt_or_outbox(self):
        adapter = self.port.by_account["acct-a"]
        original = adapter.set_database_privileges

        def mutate_then_fail(username, database, privileges):
            original(username, database, privileges)
            raise RuntimeError("synthetic_provider_failure")

        adapter.set_database_privileges = mutate_then_fail
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            with self.assertRaisesRegex(RuntimeError, "synthetic_provider_failure"):
                self.invoke("database.privileges.set",
                    {"database_ref": "opaque-a-db1", "username": "a_user",
                     "privileges": ["INSERT"]}, resource_id="opaque-a-db1")
        self.assertEqual(adapter.privileges, ["SELECT"])
        self.assertEqual(adapter.outbox, [])
        self.assertEqual(adapter.action_receipts, {})

    def test_retry_same_key_after_rolled_back_failure_executes_once(self):
        adapter = self.port.by_account["acct-a"]
        original = adapter.set_database_privileges
        should_fail = [True]

        def fail_once(username, database, privileges):
            if should_fail[0]:
                should_fail[0] = False
                raise RuntimeError("synthetic_pre_effect_failure")
            return original(username, database, privileges)

        adapter.set_database_privileges = fail_once
        params = {"database_ref": "opaque-a-db1", "username": "a_user",
                  "privileges": ["INSERT"]}
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            with self.assertRaisesRegex(RuntimeError, "synthetic_pre_effect_failure"):
                self.invoke("database.privileges.set", params,
                            resource_id="opaque-a-db1", key="retry_after_failure_0001")
            result = self.invoke("database.privileges.set", params,
                                 resource_id="opaque-a-db1", key="retry_after_failure_0001")
        self.assertEqual(result["status"], "updated")
        self.assertEqual(adapter.privileges, ["INSERT"])
        self.assertEqual(len(adapter.calls), 1)
        self.assertEqual(len(adapter.outbox), 1)

    def test_same_idempotency_key_with_different_payload_is_conflict(self):
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            self.invoke("database.privileges.set",
                {"database_ref": "opaque-a-db1", "username": "a_user",
                 "privileges": ["SELECT"]}, resource_id="opaque-a-db1",
                key="payload_conflict_key_00001")
            with self.assertRaisesRegex(ValueError, "sql_action_idempotency_conflict"):
                self.invoke("database.privileges.set",
                    {"database_ref": "opaque-a-db1", "username": "a_user",
                     "privileges": ["INSERT"]}, resource_id="opaque-a-db1",
                    key="payload_conflict_key_00001")
        self.assertEqual(self.port.by_account["acct-a"].calls,
                         [("set_privileges", "a_user", "a_db1", ("SELECT",))])

    def test_concurrent_retry_with_same_key_applies_effect_once(self):
        def invoke():
            return self.invoke("database.privileges.set",
                {"database_ref": "opaque-a-db1", "username": "a_user",
                 "privileges": ["SELECT", "INSERT"]}, resource_id="opaque-a-db1",
                key="concurrent_retry_key_0001")
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _index: invoke(), range(2)))
        self.assertEqual(results[0], results[1])
        self.assertEqual(len(self.port.by_account["acct-a"].calls), 1)
        self.assertEqual(len(self.port.by_account["acct-a"].outbox), 1)

    def test_uncertain_partial_effect_is_quarantined_without_retry(self):
        adapter = self.port.by_account["acct-a"]
        original = adapter.set_database_privileges

        def mutate_then_lose_result(username, database, privileges):
            original(username, database, privileges)
            raise SyntheticOutcomeUncertain("synthetic response lost after side effect")

        adapter.set_database_privileges = mutate_then_lose_result
        params = {"database_ref": "opaque-a-db1", "username": "a_user",
                  "privileges": ["INSERT"]}
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            with self.assertRaises(SyntheticOutcomeUncertain):
                self.invoke("database.privileges.set", params,
                            resource_id="opaque-a-db1", key="uncertain_action_key_0001")
            with self.assertRaisesRegex(RuntimeError, "sql_action_outcome_uncertain"):
                self.invoke("database.privileges.set", params,
                            resource_id="opaque-a-db1", key="uncertain_action_key_0001")
        self.assertEqual(adapter.privileges, ["INSERT"])
        self.assertEqual(len(adapter.calls), 1)
        self.assertEqual(len(adapter.outbox), 1)

    def test_database_create_reads_oauth_bound_entitlement_before_synthetic_write(self):
        entitlements = self.context.services.plugin_ports["core.service_entitlements"]
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            result = self.invoke("database.create", {"name": "a_db2"},
                                 key="create_request_key_00001")
        self.assertEqual(result["database_name"], "a_db2")
        self.assertEqual(result["database_ref"], "opaque-a-a_db2")
        self.assertEqual(entitlements.calls, [("sql-manager.sql", "sql-manager:view")])
        self.assertEqual(self.port.by_account["acct-a"].config.max_databases, 2)
        self.assertEqual(self.registry.registered, ["a_db2"])
        self.assertEqual(len(self.port.by_account["acct-a"].outbox), 1)

    def test_database_create_fails_closed_when_entitlement_unavailable(self):
        self.context.services.plugin_ports["core.service_entitlements"].value = None
        with patch("flare_sql_manager.assistant_actions.DatabaseRegistry.from_context",
                   return_value=self.registry):
            with self.assertRaisesRegex(RuntimeError, "service_entitlement_limit_unavailable"):
                self.invoke("database.create", {"name": "a_db2"},
                            key="create_request_key_00002")
        self.assertEqual(self.port.by_account["acct-a"].calls, [])

    def test_action_metadata_is_secret_free_confirmed_and_quota_safe(self):
        manifest_path = Path(__file__).parents[1] / "flare_sql_manager" / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        actions = manifest["assistant_actions"]
        self.assertEqual(len(actions), 11)
        self.assertTrue(all(action["service"] == "sql-manager.sql" for action in actions))
        writes = [action for action in actions if action["effect"] == "write"]
        self.assertEqual(len(writes), 6)
        self.assertTrue(all(action["confirmation_required"] for action in writes))
        self.assertFalse(any("confirmation_class" in action for action in actions))
        def schema_keys(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    yield key.lower()
                    yield from schema_keys(child)
            elif isinstance(value, list):
                for child in value:
                    yield from schema_keys(child)
        declared_schemas = [schema for action in actions
                            for schema in (action["parameters"], action["result_schema"])]
        keys = set(schema_keys(declared_schemas))
        for forbidden in ("password", "secret", "token", "credential", "account_id"):
            self.assertNotIn(forbidden, keys)
        for not_implemented in ("user.create", "user.password"):
            self.assertNotIn(not_implemented, {action["id"] for action in actions})

    def test_registration_is_limited_to_manifest_action_ids(self):
        handlers = {}
        class Context:
            def register_assistant_action(self, action_id, handler):
                handlers[action_id] = handler
        register_actions(Context())
        self.assertEqual(set(handlers), {
            "database.inventory", "database.associate", "database.list", "database.detail", "database.create", "user.list", "database.privileges.list",
            "database.privileges.set", "database.privileges.revoke", "database.delete",
            "user.delete",
        })
        with self.assertRaisesRegex(ValueError, "idempotency_key_required"):
            handlers["database.list"](parameters={}, principal=self.principal,
                client=self.client, resource_id=None, idempotency_key="")

    def test_database_association_uses_core_owned_no_argument_capability(self):
        handlers = {}
        class Context:
            def register_assistant_action(self, action_id, handler):
                handlers[action_id] = handler
        register_actions(Context())
        calls = []
        class Capability:
            def apply(self, *args, **kwargs):
                calls.append((args, kwargs))
                return {"status": "associated"}
        result = handlers["database.associate"](
            parameters={"database_ref": "opaque-db-a"}, principal=self.principal, client=self.client,
            resource_id="opaque-db-a", idempotency_key="association_request_0001",
            resource_account_edge_command=Capability())
        self.assertEqual(result, {"status": "associated"})
        self.assertEqual(calls, [((), {})])

    def test_database_association_fails_closed_without_core_capability(self):
        handlers = {}
        class Context:
            def register_assistant_action(self, action_id, handler):
                handlers[action_id] = handler
        register_actions(Context())
        with self.assertRaisesRegex(PermissionError, "resource_account_edge_capability_unavailable"):
            handlers["database.associate"](
                parameters={"database_ref": "opaque-db-a"}, principal=self.principal, client=self.client,
                resource_id="opaque-db-a", idempotency_key="association_request_0001",
                resource_account_edge_command=None)


if __name__ == "__main__":
    unittest.main()
