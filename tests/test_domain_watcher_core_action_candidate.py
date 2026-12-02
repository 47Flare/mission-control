"""Optional vertical against the current Core actions candidate.

Run with ATLAS_ASSISTANT_ACTIONS_CORE pointing to its worktree. No external
services or customer data are used.
"""
from __future__ import annotations

import json
import importlib.util
import os
import re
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
        self.last_error = None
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

            def get(self, resource_id, *, permission, context=None):
                row = parent.rows.get(resource_id)
                client = context if context is not None else client_context()
                current_identity = identity.current_identity()
                if row is None:
                    parent.last_error = "missing"
                    return None
                if client is None or current_identity is None:
                    parent.last_error = "context"
                    return None
                if row.account_id != client.access_account_id:
                    parent.last_error = "account"
                    return None
                if row.provider_id != plugin_id or row.type not in readable_types:
                    parent.last_error = "provider-or-type"
                    return None
                if parent.account_service_active(row.account_id, row.service_id,
                                                 row.provider_id) is not True:
                    parent.last_error = "service"
                    return None
                decision = authorization.authorize(parent.authorization_request(
                        identity=current_identity, permission=permission, client=client,
                        resource_id=resource_id, resource_type=row.type))
                if not decision.allowed:
                    parent.last_error = "permission:" + str(decision.reason)
                    return None
                parent.last_error = None
                return row

            def discover(self, resource_type, *, permission, context=None,
                         limit=100, service_id=None):
                client = context if context is not None else client_context()
                if client is None:
                    return ()
                return tuple(row for row in parent.rows.values()
                    if row.type == resource_type and row.account_id == client.access_account_id
                    and (service_id is None or row.service_id == service_id)
                    and self.get(row.id, permission=permission, context=client) is not None)[:limit]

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

        try:
            from core.contracts import AssistantActionPolicy as _LegacyAssistantActionPolicy
        except ImportError:
            self.skipTest(
                "legacy read/monitor candidate harness predates host-owned target policies; "
                "association vertical is covered by test_domain_watcher_edge_vertical")

        from core.assistant_actions import AssistantActionBroker, ActionDenied
        from core.contracts import (AuthorizationDecision,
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
        self.manager = self.PluginManager(Flask("domain-watcher-actions"), core_services,
            trusted_plugins={"domain-watcher"}, csrf_protector=self.SessionCSRF())
        self.manager.discover([self.PluginSource(
            self.manifest, lambda: self.plugin, port_keys=("domain-watcher",),
            approved_assistant_actions=tuple(row["id"] for row in raw["assistant_actions"]),
            resource_read_types=("domain",))])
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

    def test_monitor_create_requires_core_csrf_confirmation_and_replays_once(self):
        core_path = Path(os.environ["ATLAS_ASSISTANT_ACTIONS_CORE"])
        fixture_path = core_path / "tests" / "test_core_external_oauth.py"
        spec = importlib.util.spec_from_file_location(
            "domain_watcher_core_oauth_fixture", fixture_path)
        fixture_module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = fixture_module
        spec.loader.exec_module(fixture_module)
        oauth_fixture = fixture_module.CoreExternalOAuthTests(
            "test_client_write_confirmation_and_execution_revalidate_live_oauth_context")
        oauth_fixture.setUp()
        self.addCleanup(oauth_fixture.tearDown)
        self.addCleanup(lambda: sys.modules.pop(spec.name, None))

        adapter = oauth_fixture.adapter
        adapter.plugin_manager = self.manager
        adapter.resource_registry = self.registry
        adapter.authorization.plugin_manager = self.manager
        self.assertIn("domain-watcher:view", self.manager.permissions,
                      repr(self.manager.permissions))
        oauth_fixture.store.client_contexts = lambda subject: (
            [{"account_id": "acct-a", "name": "Account A"},
             {"account_id": "acct-b", "name": "Account B"}]
            if subject == "user-1" else [])
        oauth_fixture.store.account_is_active = lambda account_id: (
            account_id in {"acct-a", "acct-b"})
        oauth_fixture.store.resource_service_id_for_key = lambda account_id, _key, _plugin: (
            "domain-watcher-" + account_id if account_id in {"acct-a", "acct-b"} else None)
        oauth_fixture.store.resource_service_is_active = lambda account_id, service_id, plugin_id: (
            plugin_id == "domain-watcher" and
            (account_id, service_id) in self.services_active)
        oauth_fixture.store.has_permission = lambda subject, account_id, permission, _resource=None: (
            subject == "user-1" and account_id == "acct-a"
            and permission in {"domain-watcher:view", "domain-watcher:manage"})
        adapter.configure_action_runtime(oauth_fixture.root, b"w" * 32)

        verifier = "z" * 48
        client_id, code = oauth_fixture._authorize(
            "http://127.0.0.1/callback", oauth_fixture._challenge(verifier),
            account_id="acct-a", scope="mcp:read mcp:write")
        tokens = oauth_fixture._token(client_id, code, verifier)
        headers = {"Authorization": "Bearer " + tokens["access_token"]}
        broker = adapter.action_runtime.broker
        self.assertIn("domain-watcher.monitor.create", broker.actions)
        from core.external_oauth import _OAUTH_PRINCIPAL
        request_principal = adapter._live_principal(
            adapter.oauth_store.token(tokens["access_token"]))
        self.assertIsNotNone(request_principal)
        principal_token = _OAUTH_PRINCIPAL.set(request_principal)
        try:
            principal = broker._principal()
            client_context = broker._context_for_action(
                broker.actions["domain-watcher.monitor.create"], principal)
            resource = broker.resource_check(
                broker.actions["domain-watcher.monitor.create"], "domain",
                "ref-domain-a", client_context)
            self.assertTrue(resource, "host resource check denied the synthetic account A ref: "
                            + str(self.registry.last_error))
            broker._authorize(broker.actions["domain-watcher.monitor.create"], principal,
                              "ref-domain-a", client_context)
        finally:
            _OAUTH_PRINCIPAL.reset(principal_token)
        payload = {"parameters": {"domain_ref": "ref-domain-a",
                                   "interval_seconds": 300},
                   "resource_id": "ref-domain-a",
                   "idempotency_key": "domain_monitor_create_e2e_001"}
        action_url = "/oauth/mcp/v1/actions/domain-watcher.monitor.create"

        catalog = oauth_fixture.client.get(
            "/oauth/mcp/v1/actions", headers=headers)
        self.assertIn("domain-watcher.monitor.create",
                      {row["id"] for row in catalog.json["actions"]}, catalog.get_json())

        pending = oauth_fixture.client.post(action_url, headers=headers, json=payload)
        self.assertEqual(pending.status_code, 202, pending.get_json())
        operation_id = pending.json["operation_id"]
        self.assertEqual(self.store.list_monitors(), ())

        page = oauth_fixture.client.get(
            "/dashboard/assistant-actions/" + operation_id + "/confirm")
        self.assertEqual(page.status_code, 200)
        csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
        approved = oauth_fixture.client.post(
            "/dashboard/assistant-actions/" + operation_id + "/confirm",
            data={"csrf": csrf})
        self.assertEqual(approved.status_code, 303)
        self.assertEqual(self.store.list_monitors(), ())

        completed = oauth_fixture.client.post(
            "/oauth/mcp/v1/actions/execute-approved", headers=headers,
            json={"operation_id": operation_id})
        self.assertEqual(completed.status_code, 200, completed.get_json())
        self.assertEqual(completed.json["status"], "completed")
        monitors = self.store.list_monitors()
        self.assertEqual(len(monitors), 1)
        self.assertEqual(monitors[0].url, "https://a.example.test")

        replay = oauth_fixture.client.post(action_url, headers=headers, json=payload)
        self.assertEqual(replay.status_code, 200, replay.get_json())
        self.assertEqual(replay.json["status"], "completed")
        self.assertTrue(replay.json["replayed"])
        self.assertEqual(len(self.store.list_monitors()), 1)
        audit_text = repr((oauth_fixture.audit.events, self.audit.events))
        self.assertNotIn(tokens["access_token"], audit_text)
        events = [event for event, _fields in (*oauth_fixture.audit.events, *self.audit.events)]
        self.assertTrue(any(event.startswith("assistant_action_") for event in events), events)

        # Simulate the uncertain window after the plugin's durable effect but
        # before Core can persist the successful receipt. A retry must not call
        # MonitorService a second time.
        action_id = "domain-watcher.monitor.create"
        real_handler = broker.handlers[action_id]

        def effect_then_disconnect(**kwargs):
            real_handler(**kwargs)
            raise RuntimeError("synthetic response lost after effect")

        broker.handlers[action_id] = effect_then_disconnect
        uncertain_payload = {"parameters": {"domain_ref": "ref-domain-a"},
                             "resource_id": "ref-domain-a",
                             "idempotency_key": "domain_monitor_uncertain_e2e_01"}
        uncertain_pending = oauth_fixture.client.post(
            action_url, headers=headers, json=uncertain_payload)
        self.assertEqual(uncertain_pending.status_code, 202)
        uncertain_operation = uncertain_pending.json["operation_id"]
        uncertain_page = oauth_fixture.client.get(
            "/dashboard/assistant-actions/" + uncertain_operation + "/confirm")
        uncertain_csrf = re.search(rb'name="csrf" value="([^"]+)"',
                                   uncertain_page.data).group(1).decode()
        uncertain_approval = oauth_fixture.client.post(
            "/dashboard/assistant-actions/" + uncertain_operation + "/confirm",
            data={"csrf": uncertain_csrf})
        self.assertEqual(uncertain_approval.status_code, 303)
        uncertain_result = oauth_fixture.client.post(
            "/oauth/mcp/v1/actions/execute-approved", headers=headers,
            json={"operation_id": uncertain_operation})
        self.assertEqual(uncertain_result.status_code, 502)
        self.assertEqual(len(self.store.list_monitors()), 2)
        uncertain_retry = oauth_fixture.client.post(
            action_url, headers=headers, json=uncertain_payload)
        self.assertNotEqual(uncertain_retry.json.get("status"), "awaiting_confirmation")
        self.assertEqual(len(self.store.list_monitors()), 2)
        uncertainty_principal = adapter._live_principal(
            adapter.oauth_store.token(tokens["access_token"]))
        from core.external_oauth import _OAUTH_PRINCIPAL
        principal_token = _OAUTH_PRINCIPAL.set(uncertainty_principal)
        try:
            action_principal = broker._principal()
            action = broker.actions[action_id]
            action_client = broker._context_for_action(action, action_principal)
            binding = broker._binding(action, action_principal,
                uncertain_payload["parameters"], uncertain_payload["resource_id"],
                uncertain_payload["idempotency_key"], action_client)
            receipt = adapter.action_store.receipt(binding)
        finally:
            _OAUTH_PRINCIPAL.reset(principal_token)
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt.state, "uncertain")
        broker.handlers[action_id] = real_handler

        expired_payload = {"parameters": {"domain_ref": "ref-domain-a"},
                           "resource_id": "ref-domain-a",
                           "idempotency_key": "domain_monitor_expired_e2e_01"}
        expired_pending = oauth_fixture.client.post(
            action_url, headers=headers, json=expired_payload)
        self.assertEqual(expired_pending.status_code, 202)
        expired_operation = expired_pending.json["operation_id"]
        adapter.action_store._clock = lambda: int(__import__("time").time()) + 600
        expired_page = oauth_fixture.client.get(
            "/dashboard/assistant-actions/" + expired_operation + "/confirm")
        self.assertEqual(expired_page.status_code, 404)
        adapter.action_store._clock = __import__("time").time

        revoked_payload = {"parameters": {"domain_ref": "ref-domain-a"},
                           "resource_id": "ref-domain-a",
                           "idempotency_key": "domain_monitor_revoked_e2e_01"}
        revoked_pending = oauth_fixture.client.post(
            action_url, headers=headers, json=revoked_payload)
        self.assertEqual(revoked_pending.status_code, 202)
        revoked_operation = revoked_pending.json["operation_id"]
        revoked_page = oauth_fixture.client.get(
            "/dashboard/assistant-actions/" + revoked_operation + "/confirm")
        self.assertEqual(revoked_page.status_code, 200)
        revoked_csrf = re.search(rb'name="csrf" value="([^"]+)"',
                                 revoked_page.data).group(1).decode()
        revoked_approval = oauth_fixture.client.post(
            "/dashboard/assistant-actions/" + revoked_operation + "/confirm",
            data={"csrf": revoked_csrf})
        self.assertEqual(revoked_approval.status_code, 303)
        revoke_response = oauth_fixture.client.post("/oauth/revoke", data={
            "token": tokens["access_token"], "client_id": client_id})
        self.assertEqual(revoke_response.status_code, 200)
        revoked_execution = oauth_fixture.client.post(
            "/oauth/mcp/v1/actions/execute-approved", headers=headers,
            json={"operation_id": revoked_operation})
        self.assertEqual(revoked_execution.status_code, 401)
        self.assertEqual(len(self.store.list_monitors()), 2)
        core_audit_events = [event for event, _fields in oauth_fixture.audit.events]
        for expected in ("assistant_action_confirmation_requested",
                         "assistant_action_started", "assistant_action_executed",
                         "assistant_action_failed"):
            self.assertIn(expected, core_audit_events)
        plugin_audit_events = [event for event, _fields in self.audit.events]
        self.assertIn("domain-watcher.configuration.changed", plugin_audit_events)


if __name__ == "__main__":
    unittest.main()
