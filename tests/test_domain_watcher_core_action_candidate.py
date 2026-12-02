"""Optional vertical against the current Core actions candidate.

Run with ATLAS_ASSISTANT_ACTIONS_CORE pointing to its worktree. No external
services or customer data are used.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from flask import Flask

from domain_watcher.contracts import Domain
from domain_watcher.plugin import DomainWatcherPlugin
from domain_watcher.sqlite_store import SQLiteDomainWatcherStore


class _ActionAudit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, dict(fields)))

    def emit_log(self, *args, **kwargs):
        return True


class _DNS:
    def txt_records(self, _fqdn):
        return ()

    def resolve(self, _hostname, _port):
        return ("203.0.113.10",)


class _Transport:
    def request(self, *_args, **_kwargs):
        return 200, {}, 0


class _Controls:
    def check_controls(self):
        return {"a": True, "b": True, "c": True}


class _Clock:
    def now(self):
        return datetime.now(timezone.utc)


class _ResourceRegistry:
    def __init__(self, account_service_active, authorization_request):
        self.rows = {}
        self.account_service_active = account_service_active
        self.authorization_request = authorization_request

    def for_plugin(self, plugin_id, manifest, *, readable_types=(), identity,
                   client_context, authorization, **_kwargs):
        parent = self

        class View:
            def register(self, account_id, service_id, resource_type, external_ref, metadata):
                if (resource_type not in {row["id"] for row in manifest.resource_types}
                        or parent.account_service_active(account_id, service_id, plugin_id) is not True):
                    raise ValueError("resource registration denied")
                resource_id = "ref-" + external_ref
                row = SimpleNamespace(id=resource_id, type=resource_type,
                    account_id=account_id, provider_id=plugin_id, service_id=service_id,
                    status="active", metadata=dict(metadata), revision=1,
                    last_validated_at="synthetic", external_ref=external_ref)
                parent.rows[resource_id] = row
                return row

            def get(self, resource_id, *, permission):
                row = parent.rows.get(resource_id)
                client = client_context()
                current_identity = identity.current_identity()
                if (row is None or client is None or current_identity is None
                        or row.account_id != client.access_account_id
                        or row.provider_id != plugin_id or row.type not in readable_types
                        or parent.account_service_active(row.account_id, row.service_id,
                                                         row.provider_id) is not True
                        or not authorization.authorize(parent.authorization_request(
                            identity=current_identity, permission=permission, client=client,
                            resource_id=resource_id, resource_type=row.type)).allowed):
                    return None
                return row

            def discover(self, resource_type, *, permission):
                client = client_context()
                if client is None:
                    return ()
                return tuple(row for row in parent.rows.values()
                    if row.type == resource_type and row.account_id == client.access_account_id
                    and self.get(row.id, permission=permission) is not None)

            def resolve_service_id(self, service_key, *, permission=None):
                client = client_context()
                if client is None:
                    return None
                candidate = "domain-watcher-" + client.access_account_id
                if parent.account_service_active(client.access_account_id, candidate,
                                                 plugin_id) is not True:
                    return None
                if permission and not authorization.authorize(parent.authorization_request(
                        identity=identity.current_identity(), permission=permission,
                        client=client, resource_id=candidate, resource_type="service")).allowed:
                    return None
                return candidate

        return View()


class DomainWatcherCoreActionCandidateTests(unittest.TestCase):
    def setUp(self):
        core_path = os.environ.get("ATLAS_ASSISTANT_ACTIONS_CORE")
        if not core_path:
            self.skipTest("set ATLAS_ASSISTANT_ACTIONS_CORE for candidate integration")
        self._saved_core = {name: module for name, module in sys.modules.items()
                            if name == "core" or name.startswith("core.")}
        for name in tuple(self._saved_core):
            sys.modules.pop(name, None)
        sys.path.insert(0, core_path)
        self.addCleanup(self._restore_core, core_path)

        from core.assistant_actions import AssistantActionBroker, ActionDenied
        from core.contracts import (AssistantActionPolicy, AuthorizationDecision,
                                    AuthorizationRequest, ClientContext, Identity, CoreServices)
        from core.plugin_registry import manifest_from_mapping
        from core.plugins import PluginManager, PluginSource
        from core.csrf import SessionCSRF

        self.AssistantActionBroker = AssistantActionBroker
        self.ActionDenied = ActionDenied
        self.AuthorizationDecision = AuthorizationDecision
        self.ClientContext = ClientContext
        self.Identity = Identity
        self.AuthorizationRequest = AuthorizationRequest
        self.CoreServices = CoreServices
        self.PluginManager = PluginManager
        self.PluginSource = PluginSource
        self.AssistantActionPolicy = AssistantActionPolicy
        self.manifest_from_mapping = manifest_from_mapping
        self.SessionCSRF = SessionCSRF

        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = SQLiteDomainWatcherStore(Path(self.temp.name) / "domains.sqlite3")
        now = datetime.now(timezone.utc)
        for account, local_id, name in (
                ("acct-a", "domain-a", "a.example.test"),
                ("acct-b", "domain-b", "b.example.test")):
            domain = Domain(local_id, name, account, False, True, now, now,
                            "customer_associated")
            self.store.save_domain(domain)

        self.identity = self.Identity("synthetic-actor", None, "client", True)
        self.selected = {"account": "acct-a"}
        self.services_active = {
            ("acct-a", "domain-watcher-acct-a"),
            ("acct-b", "domain-watcher-acct-b"),
        }

        class Policy:
            def authorize(_self, request):
                allowed = (request.client is not None
                    and (request.client.access_account_id,
                         "domain-watcher-" + request.client.access_account_id)
                        in self.services_active
                    and request.permission in {"domain-watcher:view", "domain-watcher:manage"})
                return self.AuthorizationDecision(allowed, "allowed" if allowed else "denied")

        self.authorization = Policy()
        self.registry = _ResourceRegistry(lambda account, service, plugin:
            (account, service) in self.services_active and plugin == "domain-watcher",
            self.AuthorizationRequest)
        self.audit = _ActionAudit()
        raw = json.loads((Path(__file__).parents[1] / "domain_watcher" /
                          "manifest.json").read_text(encoding="utf-8"))
        self.manifest = self.manifest_from_mapping(raw)
        self.plugin = DomainWatcherPlugin()
        accounts = SimpleNamespace(
            exists=lambda account: account in {"acct-a", "acct-b"},
            service_id=lambda account, _provider: "domain-watcher-" + account
                if account in {"acct-a", "acct-b"} else None)
        plugin_ports = {"domain-watcher": {
            "domain_repository": self.store, "monitor_repository": self.store,
            "account_directory": accounts, "dns": _DNS(), "transport": _Transport(),
            "observability": _Controls(), "clock": _Clock(),
        }}
        core_services = self.CoreServices(
            identity=SimpleNamespace(current_identity=lambda: self.identity),
            authorization=self.authorization, audit=self.audit,
            client_context=lambda: None, plugin_ports=plugin_ports,
            resource_registry=self.registry)
        action_ids = tuple(row["id"] for row in raw["assistant_actions"])
        policies = {action_id: self.AssistantActionPolicy(
            "sensitive" if action_id == "monitor.create" else "none", "a" * 64)
            for action_id in action_ids}
        self.manager = self.PluginManager(Flask("domain-watcher-actions"), core_services,
            trusted_plugins={"domain-watcher"}, csrf_protector=self.SessionCSRF())
        self.manager.discover([self.PluginSource(
            self.manifest, lambda: self.plugin, port_keys=("domain-watcher",),
            assistant_action_catalog_enabled=True, resource_read_types=("domain",),
            assistant_action_confirmation_policies=policies)])
        self.assertEqual(self.manager.activate(["domain-watcher"])["domain-watcher"], "enabled")
        for account, local_id, name in (
                ("acct-a", "domain-a", "a.example.test"),
                ("acct-b", "domain-b", "b.example.test")):
            ref = self.plugin._resources.register(account, "domain-watcher-" + account,
                "domain", local_id, {"fqdn": name})
            self.store.set_state("resource-domain:" + local_id, {"resource_id": ref.id})

        def service_id_resolver(action, client):
            expected = "domain-watcher-" + client.access_account_id
            return expected if action.service == "domain-watcher.domains" else None

        def resource_check(_action, resource_type, resource_id, client):
            row = self.registry.rows.get(resource_id)
            return bool(row and row.type == resource_type
                and row.account_id == client.access_account_id
                and (row.account_id, row.service_id) in self.services_active)

        def resources_for_action(action, client):
            return tuple((row.type, row.id) for row in self.registry.rows.values()
                if row.type in action.resource_context_types
                and row.account_id == client.access_account_id
                and resource_check(action, row.type, row.id, client))

        self.broker = self.AssistantActionBroker.from_manager(
            self.manager,
            identity=lambda: self.identity, client_context=lambda: None,
            authorization=self.authorization, audit=self.audit,
            oauth_context=lambda: {"client_id": "synthetic-client",
                "scopes": ["mcp:read"], "session_version": 1,
                "account_ids": ["acct-a", "acct-b"], "family_id": "synthetic-family"},
            oauth_account_context=lambda _principal, account: self.ClientContext(account, account),
            oauth_active_account=lambda _principal: self.selected["account"],
            oauth_family_is_active=lambda _family, _client: True,
            availability_check=lambda action, client: bool(client
                and service_id_resolver(action, client)),
            service_id_resolver=service_id_resolver,
            resource_check=resource_check,
            resources_for_action=resources_for_action,
            audit_reference=lambda value: "synthetic-" + value,
        )

    def _restore_core(self, core_path):
        for name in tuple(sys.modules):
            if name == "core" or name.startswith("core."):
                sys.modules.pop(name, None)
        sys.modules.update(self._saved_core)
        try:
            sys.path.remove(core_path)
        except ValueError:
            pass

    def test_plugin_manager_catalog_and_calls_stay_with_selected_account(self):
        catalog_a = self.broker.discover()
        ids_a = {row["id"] for row in catalog_a}
        self.assertIn("domain-watcher.domains.list", ids_a)
        self.assertIn("domain-watcher.domain.get", ids_a)
        self.assertIn("domain-watcher.monitors.list", ids_a)
        self.assertNotIn("domain-watcher.monitor.create", ids_a)  # mcp:write isn't consented
        domains_a = self.broker.invoke("domain-watcher.domains.list", {},
            idempotency_key="domain_list_account_a_001")
        self.assertEqual([row["name"] for row in domains_a["domains"]],
                         ["a.example.test"])
        detail_a = self.broker.invoke("domain-watcher.domain.get", {
            "domain_ref": "ref-domain-a"}, resource_id="ref-domain-a",
            idempotency_key="domain_get_account_a_001")
        self.assertEqual(detail_a["name"], "a.example.test")
        monitor_rows = self.broker.invoke("domain-watcher.monitors.list", {},
            idempotency_key="monitor_list_account_a_001")
        self.assertEqual(monitor_rows["monitors"], [])

        with self.assertRaises(self.ActionDenied):
            self.broker.invoke("domain-watcher.domain.get", {"domain_ref": "ref-domain-b"},
                resource_id="ref-domain-b",
                idempotency_key="domain_get_cross_tenant_001")

        self.selected["account"] = "acct-b"
        detail_b = self.broker.invoke("domain-watcher.domain.get", {
            "domain_ref": "ref-domain-b"}, resource_id="ref-domain-b",
            idempotency_key="domain_get_account_b_001")
        self.assertEqual(detail_b["name"], "b.example.test")
        domains_b = self.broker.invoke("domain-watcher.domains.list", {},
            idempotency_key="domain_list_account_b_001")
        self.assertEqual([row["name"] for row in domains_b["domains"]],
                         ["b.example.test"])


if __name__ == "__main__":
    unittest.main()
