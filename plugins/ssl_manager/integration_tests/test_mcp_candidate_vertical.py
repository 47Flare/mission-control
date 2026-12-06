"""Local-only vertical test against the unshipped MCP Core candidate.

Run with the repo's dev venv:
    python -m unittest discover -s plugins/ssl_manager/integration_tests

The test intentionally uses the sibling Core candidate checkout and synthetic
Registry rows. It is not part of the SSL wheel or the default package suite.
"""
from __future__ import annotations

import json
import sqlite3
import sys
import unittest
from contextlib import contextmanager
from functools import wraps
from pathlib import Path

from flask import Flask


SSL_ROOT = Path(__file__).resolve().parents[3]
WORKTREES = SSL_ROOT.parent
CORE_CANDIDATE = __import__("os").environ.get("SSL_MCP_CORE_CANDIDATE")
CORE_ROOT = Path(CORE_CANDIDATE) if CORE_CANDIDATE else None
if CORE_ROOT is not None and CORE_ROOT.exists():
    sys.path.insert(0, str(CORE_ROOT))
    sys.path.insert(1, str(CORE_ROOT / "tests"))
sys.path.insert(0, str(SSL_ROOT / "plugins" / "ssl_manager"))

try:
    from core.assistant_actions import (ActionDenied, ActionUnavailable,
                                        AssistantActionBroker)
    from core.assistant_action_runtime import AssistantActionRuntime
    from core.assistant_action_store import SQLiteActionStateStore
    from core.contracts import ClientContext, CoreServices
    from core.csrf import SessionCSRF
    from core.plugin_registry import manifest_from_mapping
    from core.plugins import PluginManager, PluginSource
    from ssl_manager import create_plugin
except ImportError as exc:  # a normal package run has no sibling Core candidate
    _IMPORT_ERROR = exc
else:
    _IMPORT_ERROR = None


class _Audit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, dict(fields)))


class _RegistryOwnerPlugin:
    def register(self, _context):
        pass

    def initialize(self, _context):
        pass

    def shutdown(self):
        pass


@unittest.skipIf(_IMPORT_ERROR is not None, "Core MCP candidate checkout is unavailable")
class SslManagerMcpCandidateVerticalTests(unittest.TestCase):
    DOMAIN_HOSTED = "domain-watcher.domain.hosted_on"
    SERVER_HOSTS = "servers-manager.server.hosts_hosting"

    def setUp(self):
        # Reuse the Core's real SQLite Registry A/B fixture and its auth model.
        from test_core_resource_registry import ResourceRegistryTests, manifest

        self.fixture = ResourceRegistryTests("runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.fixture.active.update({
            "domain-watcher": True,
            "servers-manager": True,
            "ssl-manager": True,
        })
        self.fixture.registry.synchronize_lifecycle(self.fixture.active)
        for account in ("acct_a", "acct_b"):
            for plugin in ("domain-watcher", "servers-manager", "ssl-manager"):
                service_id = f"{plugin}-{account}"
                self.fixture.service_map[(account, service_id)] = plugin
                self.fixture.services[account].append({
                    "id": service_id,
                    "name": plugin,
                    "service_type": plugin,
                    "status": "active",
                    "catalog_status": "active",
                    "plugin_id": plugin,
                    "catalog_service_id": service_id,
                    "service_key": ("ssl.hosting" if plugin == "ssl-manager"
                                    else plugin + ".inventory"),
                })

        self.domain_manifest = manifest(
            "domain-watcher", permissions=("domain-watcher:view",),
            services=("domain-watcher.inventory",),
            resource_types=({"id": "domain", "version": "1.0.0",
                             "metadata": {"fqdn": "string"}},),
            relations=({"id": self.DOMAIN_HOSTED, "source_type": "domain",
                        "target_type": "hosting"},))
        self.server_manifest = manifest(
            "servers-manager", permissions=("servers-manager:view",),
            services=("servers-manager.inventory",),
            resource_types=(
                {"id": "hosting", "version": "1.0.0", "metadata": {"label": "string"}},
                {"id": "server", "version": "1.0.0", "metadata": {"label": "string"}},
            ),
            relations=({"id": self.SERVER_HOSTS, "source_type": "server",
                        "target_type": "hosting"},))
        self.domain_view = self.fixture.view(
            "domain-watcher", self.domain_manifest,
            readable=("domain", "hosting"), relations=(self.DOMAIN_HOSTED,))
        self.server_view = self.fixture.view(
            "servers-manager", self.server_manifest,
            readable=("hosting", "server"), relations=(self.SERVER_HOSTS,))
        self.domain_refs = {}
        self.hosting_refs = {}
        for account, suffix in (("acct_a", "a"), ("acct_b", "b")):
            self.fixture.identity.account = account
            hosting = self.server_view.register(
                account, f"servers-manager-{account}", "hosting", f"hosting-{suffix}",
                {"label": f"synthetic hosting {suffix}"})
            server = self.server_view.register(
                account, f"servers-manager-{account}", "server", f"server-{suffix}",
                {"label": f"synthetic server {suffix}"})
            domain = self.domain_view.register(
                account, f"domain-watcher-{account}", "domain", f"domain-{suffix}",
                {"fqdn": f"{suffix}.example.invalid"})
            self.server_view.relate(server.id, self.SERVER_HOSTS, hosting.id)
            self.domain_view.relate(domain.id, self.DOMAIN_HOSTED, hosting.id)
            self.domain_refs[account] = domain.id
            self.hosting_refs[account] = hosting.id
            self.fixture.allow(account, "ssl-manager:view", "*")
            self.fixture.allow(account, "ssl-manager:diagnose", "*")
            self.fixture.allow(account, "ssl-manager:view", f"ssl-manager-{account}")
            self.fixture.allow(account, "ssl-manager:diagnose", f"ssl-manager-{account}")
            self.fixture.allow(account, "domain-watcher:view", "*")
            self.fixture.allow(account, "servers-manager:view", "*")
        self.fixture.identity.account = "acct_a"

        raw = json.loads((SSL_ROOT / "plugins/ssl_manager/ssl_manager/manifest.json")
                         .read_text(encoding="utf-8"))
        candidate = json.loads((SSL_ROOT / "docs/SSL_MANAGER_MCP_ACTION_CANDIDATE.json")
                               .read_text(encoding="utf-8"))
        raw["assistant_actions"] = candidate["actions"]
        self.ssl_manifest = manifest_from_mapping(raw)
        self.action_calls = []
        self.action_contexts = []

        def loader():
            plugin = create_plugin()
            original = plugin.assistant_preflight

            @wraps(original)
            def counted(**kwargs):
                self.action_calls.append(kwargs["resource_id"])
                self.action_contexts.append(kwargs.get("assistant_action_context"))
                return original(**kwargs)

            plugin.assistant_preflight = counted
            return plugin

        self.source = PluginSource(
            self.ssl_manifest, loader,
            approved_assistant_actions=("inventory.by_domain", "certificate.validity",
                                        "domain.preflight"),
            resource_read_types=("domain", "hosting", "server"),
            resource_read_relations=(self.DOMAIN_HOSTED, self.SERVER_HOSTS))

        self.audit = _Audit()
        services = CoreServices(
            identity=self.fixture.identity,
            authorization=self.fixture.auth,
            audit=self.audit,
            client_context=self.fixture.client_context,
            resource_registry=self.fixture.registry,
        )
        app = Flask("ssl-manager-mcp-candidate-test")
        app.secret_key = "synthetic-only"
        domain_source = PluginSource(self.domain_manifest, _RegistryOwnerPlugin)
        server_source = PluginSource(self.server_manifest, _RegistryOwnerPlugin)
        self.manager = PluginManager(
            app, services,
            trusted_plugins=("domain-watcher", "servers-manager", "ssl-manager"),
            csrf_protector=SessionCSRF())
        self.manager.discover((domain_source, server_source, self.source))
        state = self.manager.activate(("domain-watcher", "servers-manager", "ssl-manager"))
        self.assertEqual(state["ssl-manager"], "enabled")
        self.plugin_context = self.manager._instances["ssl-manager"][1]
        ledger_path = self.fixture.tmp / "ssl-action-ledger.sqlite3"
        sqlite3.connect(ledger_path).close()
        self.action_store = SQLiteActionStateStore(
            ledger_path, key=b"synthetic-ledger-key-" * 2)
        self.action_store.initialize_schema()
        # Broker callbacks are host-side. Use a separate Registry view so a
        # resource recheck does not recurse through the plugin's action context.
        self.broker_resource_view = self.fixture.view(
            "ssl-manager", self.ssl_manifest,
            readable=("domain", "hosting", "server"),
            relations=(self.DOMAIN_HOSTED, self.SERVER_HOSTS))
        self.family_active = True
        self.inventory_source_available = False

        def resolve_service(action, client):
            if client is None or action.service != "ssl.hosting":
                return None
            try:
                return self.broker_resource_view.resolve_service_id(
                    action.service, permission=action.capability)
            except Exception:
                return None

        def availability(action, client):
            if resolve_service(action, client) is None:
                return False
            # No real certificate source/producer exists: do not advertise
            # inventory or validity actions in this synthetic composition.
            return (action.id.endswith("domain.preflight")
                    or self.inventory_source_available)

        def resource_check(action, resource_type, resource_id, client):
            if client is None or resource_type not in {"domain", "hosting", "server"}:
                return False
            try:
                resource = self.broker_resource_view.get(
                    resource_id, permission=action.capability)
            except Exception:
                return False
            return (resource is not None
                    and resource.account_id == client.access_account_id)

        @contextmanager
        def action_context_scope(_action, _principal, _client):
            lease = type("HostActionLease", (), {"active": True})()
            try:
                yield lease
            finally:
                lease.active = False

        self.broker = AssistantActionBroker.from_manager(
            self.manager,
            identity=self.fixture.identity.current_identity,
            client_context=self.fixture.client_context,
            authorization=self.fixture.auth,
            audit=self.audit,
            confirmation_store=self.action_store,
            oauth_context=lambda: {
                "client_id": "ssl-synthetic-client",
                "scopes": ["mcp:read"],
                "session_version": 1,
                "account_ids": ["acct_a", "acct_b"],
                "family_id": "ssl-synthetic-family",
            },
            oauth_family_is_active=lambda family_id, client_id: (
                self.family_active
                and family_id == "ssl-synthetic-family"
                and client_id == "ssl-synthetic-client"),
            oauth_account_context=lambda _principal, account_id: (
                ClientContext(account_id, account_id)
                if account_id in {"acct_a", "acct_b"} else None),
            oauth_active_account=lambda _principal: self.fixture.identity.account,
            availability_check=availability,
            resource_check=resource_check,
            audit_reference=lambda value: "synthetic-hmac-ref",
            require_durable_ledger=True,
            handler_context_scope=action_context_scope,
        )
        self.runtime = AssistantActionRuntime(self.broker)

    def test_manager_registry_broker_a_b_and_live_revocation(self):
        self.fixture.identity.account = "acct_a"
        account_a_domains = self.plugin_context.resources.discover(
            "domain", permission="ssl-manager:diagnose")
        self.assertEqual([item.id for item in account_a_domains],
                         [self.domain_refs["acct_a"]])
        self.assertIsNotNone(self.plugin_context.resources.get(
            self.domain_refs["acct_a"], permission="ssl-manager:diagnose"))
        discovered = self.broker.discover()
        self.assertEqual([row["id"] for row in discovered],
                         ["ssl-manager.domain.preflight"])
        self.assertFalse(any("inventory.by_domain" in row["id"]
                             or "certificate.validity" in row["id"]
                             for row in discovered))

        # A executes its own Registry resource. DNS is absent, so the handler
        # returns a safe unavailable result while still proving Core context.
        result = self.runtime.call_action(
            "ssl-manager.domain.preflight", {
                "parameters": {"include_records": False},
                "resource_id": self.domain_refs["acct_a"],
                "idempotency_key": "ssl-preflight-acct-a-0001",
            })
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["result"]["status"], "unavailable")
        self.assertFalse(result["result"]["issuance_ready"])
        self.assertEqual(self.action_calls, [self.domain_refs["acct_a"]])
        captured_context = self.action_contexts[-1]
        self.assertIsNotNone(captured_context)
        with self.assertRaises(ActionDenied):
            captured_context.require_current()

        replay = self.runtime.call_action(
            "ssl-manager.domain.preflight", {
                "parameters": {"include_records": False},
                "resource_id": self.domain_refs["acct_a"],
                "idempotency_key": "ssl-preflight-acct-a-0001",
            })
        self.assertEqual(replay["status"], "completed")
        self.assertTrue(replay["replayed"])
        self.assertEqual(self.action_calls, [self.domain_refs["acct_a"]])
        self.assertEqual(sum(event == "assistant_action_started"
                             for event, _fields in self.audit.events), 1)
        self.assertEqual(sum(event == "assistant_action_executed"
                             for event, _fields in self.audit.events), 1)
        self.assertFalse(any(event == "assistant_action_replayed"
                             for event, _fields in self.audit.events))
        self.assertNotIn(self.domain_refs["acct_a"], json.dumps(self.audit.events))

        # OAuth family revocation is candidate-only and independent of the
        # published broker contract; no handler execution occurs after revoke.
        self.family_active = False
        with self.assertRaises(ActionDenied):
            self.broker.discover()
        self.assertEqual(self.action_calls, [self.domain_refs["acct_a"]])
        self.family_active = True

        # B discovers only its own Registry Domain; invocation with A's ref is denied.
        self.fixture.identity.account = "acct_b"
        account_b_domains = self.plugin_context.resources.discover(
            "domain", permission="ssl-manager:diagnose")
        self.assertEqual([item.id for item in account_b_domains],
                         [self.domain_refs["acct_b"]])
        with self.assertRaises(ActionDenied):
            self.broker.invoke(
                "ssl-manager.domain.preflight", {"include_records": False},
                resource_id=self.domain_refs["acct_a"],
                idempotency_key="ssl-preflight-acct-b-0001")
        self.assertEqual(self.action_calls, [self.domain_refs["acct_a"]])
        self.assertEqual([row["id"] for row in self.broker.discover()],
                         ["ssl-manager.domain.preflight"])

        # Discover under A, then revoke the live capability grant before invoke.
        self.fixture.identity.account = "acct_a"
        self.broker.discover()
        self.fixture.auth.grants.discard(("acct_a", "ssl-manager:diagnose", "*"))
        with self.assertRaises((ActionDenied, ActionUnavailable)):
            self.broker.invoke(
                "ssl-manager.domain.preflight", {"include_records": False},
                resource_id=self.domain_refs["acct_a"],
                idempotency_key="ssl-preflight-acct-a-0002")
        self.assertEqual(self.action_calls, [self.domain_refs["acct_a"]])
        self.fixture.allow("acct_a", "ssl-manager:diagnose", "*")

        # Core service association revocation is rechecked by catalog and execution.
        service_id = f"ssl-manager-{self.fixture.identity.account}"
        service_row = next(row for row in self.fixture.services["acct_a"]
                           if row["id"] == service_id)
        service_row["status"] = "suspended"
        self.assertEqual(self.broker.discover(), ())
        with self.assertRaises(ActionUnavailable):
            self.broker.invoke(
                "ssl-manager.domain.preflight", {"include_records": False},
                resource_id=self.domain_refs["acct_a"],
                idempotency_key="ssl-preflight-acct-a-0003")
        self.assertEqual(self.action_calls, [self.domain_refs["acct_a"]])
        service_row["status"] = "active"

        # Revoke the actual Core Registry resource after catalog discovery.
        self.broker.discover()
        domain = self.domain_view.get(
            self.domain_refs["acct_a"], permission="domain-watcher:view")
        self.domain_view.update(domain.id, expected_revision=domain.revision,
                                status="revoked")
        with self.assertRaises(ActionDenied):
            self.broker.invoke(
                "ssl-manager.domain.preflight", {"include_records": False},
                resource_id=domain.id,
                idempotency_key="ssl-preflight-acct-a-0004")
        self.assertEqual(self.action_calls, [self.domain_refs["acct_a"]])


if __name__ == "__main__":
    unittest.main()
