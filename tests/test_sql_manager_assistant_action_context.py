"""Vertical SQL read through the current Core PluginManager, synthetic only."""
from __future__ import annotations

import json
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


class SQLPort:
    def __init__(self, adapter):
        self.adapter = adapter

    def server_ids_for_account(self, account_id):
        return ("synthetic-sql-a",) if account_id == ACCOUNT_A else ("synthetic-sql-b",)

    def for_server(self, account_id, server_id):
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

    def resolve_service_id(self, service_key, *, permission, context=None):
        client = context or self.client_context()
        if service_key != "sql-manager.sql" or client is None:
            return None
        decision = self.authorization.authorize(AuthorizationRequest(
            identity=self.identity.current_identity(), permission=permission,
            client=client, resource_id="synthetic-sql-service-a",
            resource_type="service"))
        return "synthetic-sql-service-a" if decision.allowed else None

    def get(self, resource_id, *, permission, context=None):
        client = context or self.client_context()
        rows = {
            DB_A: (ACCOUNT_A, "synthetic_db_a", "synthetic-sql-a"),
            DB_B: (ACCOUNT_B, "synthetic_db_b", "synthetic-sql-b"),
        }
        row = rows.get(resource_id)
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
            service_id="synthetic-sql-service-a", status="active", revision=2,
            metadata={"database_name": row[1], "server_id": row[2],
                      "bytes_used": 4096, "usage_measurable": True})


class RegistryProvider:
    def synchronize_lifecycle(self, _states):
        return None

    def for_plugin(self, _plugin_id, manifest, *, readable_types=(),
                   identity, client_context, authorization, **_kwargs):
        return RegistryView(manifest=manifest, identity=identity,
                            client_context=client_context, authorization=authorization,
                            readable_types=readable_types)


class CorePolicy:
    def authorize(self, request: AuthorizationRequest):
        if request.client is None or request.client.access_account_id != ACCOUNT_A:
            return AuthorizationDecision(False, "account_mismatch")
        if request.permission != "sql-manager:view":
            return AuthorizationDecision(False, "permission_denied")
        if request.resource_type == "database" and request.resource_id != DB_A:
            return AuthorizationDecision(False, "resource_mismatch")
        if request.resource_type == "service" and request.resource_id != "synthetic-sql-service-a":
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
            approved_assistant_actions=("database.detail",),
            assistant_action_confirmation_policies={
                "database.detail": AssistantActionPolicy("none", "a" * 64)},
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
                "synthetic-sql-service-a" if context.access_account_id == ACCOUNT_A else None),
            resource_check=lambda _action, kind, ref, context: (
                kind == "database" and ref == DB_A
                and context.access_account_id == ACCOUNT_A),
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


if __name__ == "__main__":
    unittest.main()
