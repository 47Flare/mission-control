"""Compose real plugin factories against synthetic external boundaries.

This verifies registration and authorized discovery in one PluginManager.
It does not claim MCP/HTTP invocation coverage; owner-specific vertical suites
remain the evidence for execution, receipts, and recovery.
"""
from __future__ import annotations

import importlib
import asyncio
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
from contextlib import nullcontext
import unittest
from types import SimpleNamespace

from flask import Flask
from mcp.server.auth.provider import AccessToken
from unittest.mock import patch

from core.assistant_actions import AssistantActionBroker, InMemoryConfirmationStore
from core.contracts import AuthorizationDecision, ClientContext, Identity
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginManager, PluginSource
from mission_control_mcp.action_protocol import action_tool_name
from mission_control_mcp.server import Settings, create_server


_MANIFESTS = {
    "servers-manager": "servers_manager/manifest.json",
    "sql-manager": "flare_sql_manager/manifest.json",
    "domain-watcher": "domain_watcher/manifest.json",
    "ticker": "ticker_gateway/manifest.json",
    "maily": "maily/plugin-manifest.json",
    "ssl-manager": "plugins/ssl_manager/ssl_manager/manifest.json",
    "backuper": "plugins/backup_manager/manifest.json",
    "sftp-manager": "sftp_manager/manifest.json",
    "vhost-manager": "vhost_manager/manifest.json",
    "accounting-manager": "plugins/accounting_manager/manifest.json",
}
_EXPECTED_VERSIONS = {
    "servers-manager": "1.5.17",
    "sql-manager": "0.7.27",
    "domain-watcher": "0.2.8",
    "ticker": "1.4.9",
    "maily": "1.8.3",
    "ssl-manager": "0.1.0",
    "backup-manager": "1.4.0",
    "sftp-manager": "0.3.7",
    "vhost-manager": "0.1.0",
    "accounting-manager": "0.1.15",
}
_EXPECTED_ACTION_COUNT = 52

# Each loader points at the public package factory from the pinned candidate.
# Imports are deliberately delayed until activation, matching PluginManager's
# production lifecycle and preventing the test harness from registering
# substitute callbacks.
_PLUGIN_IMPORT_ROOTS = {
    "servers-manager": ".",
    "sql-manager": ".",
    "domain-watcher": ".",
    "ticker": ".",
    "maily": ".",
    "ssl-manager": "plugins/ssl_manager",
    "backuper": "plugins",
    "sftp-manager": ".",
    "vhost-manager": ".",
    "accounting-manager": "plugins",
}


class _Identity:
    def current_identity(self):
        return SimpleNamespace(authenticated=True, role="superadmin", subject_id="synthetic-admin")


class _Authorization:
    def authorize(self, _request):
        return AuthorizationDecision(True)


class _Audit:
    def __init__(self):
        self.events = []

    def emit(self, *_args, **_kwargs):
        self.events.append((_args[0] if _args else None,
                            dict(_args[1]) if len(_args) > 1 else {}))


class _SyntheticStorage:
    def __init__(self, path):
        self.path = str(path)

    def connect(self):
        connection = sqlite3.connect(self.path, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        return connection

    def migrate(self, _migrations, **_kwargs):
        return 0


class _SyntheticStorageProvider:
    def __init__(self, root):
        self.root = Path(root)

    def for_plugin(self, plugin_id):
        safe = plugin_id.replace("-", "_")
        return _SyntheticStorage(self.root / f"{safe}.sqlite3")


class _SyntheticResourceView:
    def own_services(self, **_kwargs):
        return ()

    def resolve_service_id(self, *_args, **_kwargs):
        return None

    def __getattr__(self, _name):
        # Resource reads remain empty unless a qualified vertical fixture
        # supplies a concrete synthetic implementation.
        raise AttributeError(_name)


class _SyntheticResourceRegistry:
    def for_plugin(self, *_args, **_kwargs):
        return _SyntheticResourceView()


class _SyntheticEntitlements:
    def for_plugin(self, *_args, **_kwargs):
        return self

    def limits_for_service(self, *_args, **_kwargs):
        return {}


class _SyntheticAccountDirectory:
    def for_plugin(self, *_args, **_kwargs):
        return self

    def list_active(self, *_args, **_kwargs):
        return ()

    def exists(self, *_args, **_kwargs):
        return False

    def service_id(self, *_args, **_kwargs):
        return None


class _SyntheticDomainRepository:
    """Minimal domain provider used only to register real Domain handlers."""
    def get_domain(self, *_args, **_kwargs): return None
    def find_domain(self, *_args, **_kwargs): return None
    def save_domain(self, *_args, **_kwargs): return None
    def list_domains(self, *_args, **_kwargs): return ()
    def get_state(self, *_args, **_kwargs): return None
    def set_state(self, *_args, **_kwargs): return None
    def transaction(self, *_args, **_kwargs):
        from contextlib import nullcontext
        return nullcontext(self)


class _SyntheticDomainClock:
    def now(self):
        from datetime import datetime, timezone
        return datetime(2026, 1, 1, tzinfo=timezone.utc)


class _SyntheticTickerAuthorization:
    def authorize_ticket(self, *_args, **_kwargs): return True
    def authorize_email_recipient(self, *_args, **_kwargs): return False


class _SyntheticEvents:
    def emit(self, *_args, **_kwargs): return None


_PLUGIN_PORT_KEYS = {
    "servers-manager": ("core.customer_storage", "core.account_directory", "core.account_context"),
    "sql-manager": ("core.service_entitlements", "core.account_directory", "core.account_context",
                    "core.customer_storage", "core.plugin_storage", "sql-manager.sql"),
    "domain-watcher": ("domain-watcher", "core.account_directory",
                       "core.account_context"),
    "ticker": ("core.plugin_storage", "core.account_context", "core.events"),
    "maily": ("maily", "core.plugin_storage", "core.service_entitlements",
              "core.account_context", "core.account_directory", "core.customer_storage"),
    "ssl-manager": ("core.plugin_storage", "core.service_entitlements",
                    "core.worker_resource_reader", "servers_manager.certificate_inventory.v1",
                    "core.domain_dns_snapshot"),
    "backuper": (),
    "sftp-manager": ("sftp-manager", "core.account_context", "core.account_directory",
                     "core.service_entitlements"),
    "vhost-manager": ("vhost-manager.configuration_snapshot.v1",),
    "accounting-manager": ("core.plugin_storage", "core.service_entitlements",
                            "core.account_context", "core.platform_context",
                            "core.resource_authorization"),
}


class CandidatePluginCompositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root_text = os.environ.get("MCP_CANDIDATE_ROOT")
        candidate_roots_text = os.environ.get("MCP_CANDIDATE_ROOTS_JSON")
        if not root_text and not candidate_roots_text:
            raise unittest.SkipTest("candidate plugin roots are not configured")
        root = Path(root_text).resolve(strict=True) if root_text else None
        candidate_roots = (json.loads(candidate_roots_text)
                           if candidate_roots_text else {})
        if not isinstance(candidate_roots, dict):
            raise AssertionError("MCP_CANDIDATE_ROOTS_JSON must be an object")
        cls.synthetic_root = Path(tempfile.mkdtemp(prefix="mcp-real-composition-"))
        sources = []
        cls.versions = {}
        cls.approved_action_ids = set()
        declared = []
        for candidate, relative_manifest in _MANIFESTS.items():
            candidate_root = (Path(candidate_roots[candidate]).resolve(strict=True)
                              if candidate in candidate_roots else root / candidate)
            path = candidate_root / relative_manifest
            data = json.loads(path.read_text(encoding="utf-8"))
            manifest = manifest_from_mapping(data)
            if not manifest.assistant_actions:
                raise AssertionError(f"pinned manifest has no actions: {candidate}")
            action_ids = tuple(item["id"] for item in manifest.assistant_actions)
            approved_ids = tuple(
                item["id"] for item in manifest.assistant_actions
                if item.get("effect") == "read")
            if manifest.name == "domain-watcher":
                # The candidate only constructs monitor handlers when a real
                # monitor service is injected; this composition intentionally
                # omits that external monitoring provider.
                approved_ids = tuple(item for item in approved_ids
                                     if item != "monitors.list")
            if len(action_ids) != len(set(action_ids)):
                raise AssertionError(f"duplicate local action ID: {candidate}")
            declared.extend(f"{manifest.name}.{item}" for item in action_ids)
            import_root = (candidate_root / _PLUGIN_IMPORT_ROOTS[candidate]).resolve()
            module_name, factory_name = manifest.entrypoint.split(":", 1)

            def loader(module_name=module_name, factory_name=factory_name,
                       import_root=import_root, plugin_name=manifest.name):
                # Candidate checkouts contain copies of legacy packages with
                # identical import names. Load each top-level module from its
                # pinned root, never from whichever checkout was imported first.
                package_root = module_name.split(".", 1)[0]
                for loaded_name in tuple(sys.modules):
                    if loaded_name == package_root or loaded_name.startswith(package_root + "."):
                        del sys.modules[loaded_name]
                previous_path = list(sys.path)
                try:
                    sys.path.insert(0, str(import_root))
                    module = importlib.import_module(module_name)
                    origin = Path(module.__file__).resolve()
                    origin.relative_to(import_root)
                    if plugin_name == "ticker":
                        from ticker_gateway import TickerConfig, TickerCoreV1Adapter, TickerPlugin
                        from ticker_gateway.tickets import SQLiteTicketRepository, TicketService
                        repository = SQLiteTicketRepository(_SyntheticStorage(
                            cls.synthetic_root / "ticker.sqlite3"))
                        repository.initialize()
                        service = TicketService(repository, _SyntheticTickerAuthorization())
                        return TickerCoreV1Adapter(lambda: TickerPlugin(
                            config=TickerConfig(enabled=True), ticket_service=service))
                    return getattr(module, factory_name)()
                finally:
                    sys.path[:] = previous_path

            source_manifest = manifest
            cls.approved_action_ids.update(
                f"{manifest.name}.{action_id}" for action_id in approved_ids)
            sources.append(PluginSource(
                manifest=source_manifest,
                loader=loader,
                # Handler registration is real; schema migrations and external
                # workers remain deferred in this synthetic composition.
                initialize_on_startup=False,
                # This one-composition gate approves read actions only. Writes
                # remain covered by their own vertical policy/receipt suites.
                approved_assistant_actions=approved_ids,
                port_keys=_PLUGIN_PORT_KEYS[candidate],
            ))
            cls.versions[manifest.name] = manifest.version
        if len(declared) != len(set(declared)):
            collisions = sorted({item for item in declared if declared.count(item) > 1})
            raise AssertionError(f"fully-qualified Action ID collision: {collisions}")
        cls.sources = tuple(sources)
        cls.declared_action_ids = tuple(declared)
        if cls.versions != _EXPECTED_VERSIONS:
            raise AssertionError("pinned plugin version set does not match expected composition")
        if len(cls.declared_action_ids) != _EXPECTED_ACTION_COUNT:
            raise AssertionError("pinned action declaration count does not match expected composition")

    @staticmethod
    def _manager(sources):
        app = Flask("candidate-plugin-composition")
        storage = _SyntheticStorageProvider(CandidatePluginCompositionTests.synthetic_root)
        entitlements = _SyntheticEntitlements()
        account_directory = _SyntheticAccountDirectory()
        account_context = lambda *_args, **_kwargs: None
        domain_repository = _SyntheticDomainRepository()
        plugin_ports = {
            "core.plugin_storage": storage,
            "core.service_entitlements": entitlements,
            "core.account_directory": account_directory,
            "core.account_context": account_context,
            "core.customer_storage": object(),
            "core.events": _SyntheticEvents(),
            "core.worker_resource_reader": object(),
            "core.domain_dns_snapshot": object(),
            "core.platform_context": object(),
            "core.resource_authorization": object(),
            "sql-manager.sql": object(),
            "domain-watcher": {
                "domain_repository": domain_repository,
                "monitor_repository": domain_repository,
                "clock": _SyntheticDomainClock(),
            },
            "maily": SimpleNamespace(clients=object(), hosting=object(), repository=object()),
            "sftp-manager": {},
            "vhost-manager.configuration_snapshot.v1": None,
        }
        # A few public service keys are exposed as attributes by the standard
        # PluginServicesView contract (Ticker's action registration checks them).
        service_attributes = {}
        for source in sources:
            for service_key in source.manifest.services:
                service_attributes[service_key] = object()
        services = SimpleNamespace(
            identity=_Identity(), authorization=_Authorization(), audit=_Audit(),
            plugin_ports=plugin_ports, resource_registry=_SyntheticResourceRegistry(),
            client_context=lambda: None, hosting_context=lambda _item: None,
            plugin_configuration=None, secrets=object(), **service_attributes)
        manager = PluginManager(
            app, services, trusted_plugins=tuple(source.manifest.name for source in sources),
            csrf_protector=object())
        manager.discover(sources)
        return manager

    def test_all_pinned_candidates_compose_without_action_collisions(self):
        manager = self._manager(self.sources)
        enabled = tuple(source.manifest.name for source in self.sources)
        states = manager.activate(enabled)
        self.assertEqual(set(states.values()), {"enabled"})
        self.assertEqual(set(manager.assistant_actions), self.approved_action_ids)
        self.assertEqual(set(manager.assistant_action_handlers), self.approved_action_ids)
        self.assertEqual(len(manager.assistant_actions), len(self.approved_action_ids))
        self.assertEqual(len(manager.assistant_action_handlers), len(self.approved_action_ids))
        # A declaration is not counted as executable unless its real factory
        # registered a handler in this exact composed manager.
        self.assertTrue(set(manager.assistant_action_handlers) <= set(self.declared_action_ids))
        self.assertTrue(all(callable(handler)
                            for handler in manager.assistant_action_handlers.values()))
        self.assertTrue(all(
            getattr(handler, "__module__", "")
            and getattr(handler, "__module__", "") != __name__
            for handler in manager.assistant_action_handlers.values()))
        # Report only handlers registered by the real plugin factories.
        print("composition_counts " + json.dumps({
            "plugins": len(enabled),
            "actions_declared": len(self.declared_action_ids),
            "actions_not_approved_for_read_only_composition": (
                len(set(self.declared_action_ids) - self.approved_action_ids)),
            "actions_approved_read_only": len(self.approved_action_ids),
            "actions_real_handlers_registered": len(manager.assistant_action_handlers),
            "actions_real_handlers_discoverable": len(manager.assistant_actions),
            "actions_invoked_over_http": 0,
            "actions_executable_in_DEV": 0,
            "versions": self.versions,
        }, sort_keys=True))

    def test_each_plugin_can_be_disabled_without_hiding_others(self):
        for disabled in self.sources:
            with self.subTest(plugin=disabled.manifest.name):
                sources = self.sources
                manager = self._manager(sources)
                enabled = tuple(source.manifest.name for source in sources
                                if source.manifest.name != disabled.manifest.name)
                states = manager.activate(enabled)
                self.assertEqual(states[disabled.manifest.name], "disabled")
                expected = {action_id for action_id in self.approved_action_ids
                            if not action_id.startswith(disabled.manifest.name + ".")}
                self.assertEqual(set(manager.assistant_actions), expected)
                self.assertFalse(any(
                    action_id.startswith(disabled.manifest.name + ".")
                    for action_id in manager.assistant_actions))
                self.assertGreater(len(manager.assistant_actions), 0)

    def test_real_handler_is_discovered_and_invoked_through_mcp_server(self):
        manager = self._manager(self.sources)
        states = manager.activate(tuple(source.manifest.name for source in self.sources))
        self.assertEqual(set(states.values()), {"enabled"})
        identity = Identity("synthetic-client", "synthetic-account", "client")
        client = ClientContext("synthetic-account", "synthetic-account")
        audit = _Audit()
        broker = AssistantActionBroker.from_manager(
            manager, identity=lambda: identity, client_context=lambda: client,
            authorization=_Authorization(), audit=audit,
            confirmation_store=InMemoryConfirmationStore(),
            availability_check=lambda _action, _client: True,
            resource_check=lambda *_args: True,
            superadmin_action_preflight=lambda *_args: True,
            handler_context_scope=lambda *_args: nullcontext(
                SimpleNamespace(active=True)),
            audit_reference=lambda value: "synthetic-ref-" + str(value))

        class BrokerActionClient:
            async def list_actions(self):
                return list(broker.discover())

            async def call_action(self, action_id, envelope):
                result = broker.invoke(
                    action_id, envelope["parameters"],
                    resource_id=envelope.get("resource_id"),
                    idempotency_key=envelope["idempotency_key"])
                return {"status": "completed", "correlation_id": "a" * 32,
                        "result": result}

            async def execute_approved(self, _operation_id):
                raise AssertionError("read-only composition must not execute confirmation")

        action_id = "ticker.ticket.list"
        self.assertIn(action_id, manager.assistant_action_handlers)
        token = AccessToken(token="synthetic", client_id="synthetic-client",
            scopes=["mcp:read"], expires_at=4102444800,
            resource="https://mcp.example.test/mcp", subject="synthetic-admin", claims={})
        server = create_server(Settings(
            public_url="https://mcp.example.test", core_url="https://core.example.test",
            issuer_url="https://core.example.test", introspection_secret="synthetic-secret-" * 3),
            action_client=BrokerActionClient())
        with patch("mission_control_mcp.server.get_access_token", return_value=token):
            tools = asyncio.run(server.list_tools())
            tool = next(item for item in tools if item.name == action_tool_name(action_id))
            result = asyncio.run(server.call_tool(tool.name, {
                "parameters": {"limit": 1},
                "idempotency_key": "synthetic-mcp-call-0001"}))
        self.assertFalse(result.is_error)
        self.assertEqual(result.structured_content["status"], "completed")
        self.assertEqual(result.structured_content["result"]["tickets"], [])
        self.assertIn(("assistant_action_catalog_discovered"),
                      [event for event, _fields in audit.events])
        self.assertIn(("assistant_action_executed"),
                      [event for event, _fields in audit.events])
        print("mcp_dispatch_counts " + json.dumps({
            "actions_discovered_by_server": 1,
            "real_handlers_invoked_via_mcp_server": 1,
            "http_transport_invocations": 0,
            "dev_executable_actions": 0,
        }, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
