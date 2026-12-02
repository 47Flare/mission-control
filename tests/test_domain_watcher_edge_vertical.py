"""Synthetic Core-to-Domain-Watcher account-edge vertical.

Run with ATLAS_ASSISTANT_ACTIONS_CORE pointing at the isolated Core candidate.
All accounts, domains and services in this test are synthetic.
"""
from __future__ import annotations

import json
import os
import re
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from flask import Flask

from domain_watcher.assistant_actions import build_assistant_action_handlers
from domain_watcher.contracts import Domain
from domain_watcher.sqlite_store import SQLiteDomainWatcherStore


class DomainWatcherEdgeVerticalTests(unittest.TestCase):
    def test_domain_edge_confirmation_receipt_recovery_and_scoped_read(self):
        core_path = Path(os.environ.get("ATLAS_ASSISTANT_ACTIONS_CORE", ""))
        if not str(core_path) or not core_path.is_dir():
            self.skipTest("set ATLAS_ASSISTANT_ACTIONS_CORE to the isolated Core candidate")
        saved = {name: module for name, module in sys.modules.items()
                 if name == "core" or name.startswith("core.")}
        for name in saved:
            sys.modules.pop(name, None)
        sys.path.insert(0, str(core_path))
        sys.path.insert(0, str(core_path / "tests"))
        self.addCleanup(self._restore_core, core_path, saved)

        from test_core_external_oauth import CoreExternalOAuthTests
        from core.contracts import CoreServices, Identity, ClientContext, AuthorizationDecision
        from core.csrf import SessionCSRF
        from core.plugins import PluginManager, PluginSource
        from core.plugin_registry import manifest_from_mapping
        from core.resource_authorization import (
            AssistantActionTargetPolicy, PluginResourceAuthorizationPolicy,
            ResourceOperationPolicy, SQLiteResourceAuthorizationProvider)
        from core.resource_registry import SQLiteResourceRegistry

        host = CoreExternalOAuthTests(
            "test_superadmin_action_preflight_confirmation_and_family_bound_execution")
        host.setUp()
        self.addCleanup(host.tearDown)
        host.identity_service.identity = Identity("admin-1", None, "superadmin", True)
        host.auth_store.admin_version = 7
        host.local_authorization.allow_admin = True
        host.local_authorization.allowed_admin_accounts = {"account-a", "account-b"}
        host.account_directory.accounts = [
            {"id": "account-a", "name": "Patricia Example"},
            {"id": "account-b", "name": "Destination Example"}]
        with host.client.session_transaction() as browser_session:
            browser_session["standalone_session_version"] = 7
            browser_session["standalone_gateway_binding"] = "synthetic-admin-session"

        raw = json.loads((Path(__file__).parents[1] / "domain_watcher" /
                          "manifest.json").read_text(encoding="utf-8"))
        action_id = "domain-watcher.domain.associate_account"
        raw["assistant_actions"] = [row for row in raw["assistant_actions"]
                                    if row["id"] == "domain.associate_account"]
        manifest = manifest_from_mapping(raw)
        domain_store = SQLiteDomainWatcherStore(Path(host.root) / "domain-watcher.sqlite3")
        now = datetime.now(timezone.utc)
        source_domain = Domain("domain-a", "source.example.test", "account-a", False, True,
                               now, now, "customer_associated")
        domain_store.save_domain(source_domain)

        def service_row(account):
            return [{"id": "domain-service-" + account, "plugin_id": "domain-watcher",
                     "name": "Synthetic domains " + account, "service_type": "domains",
                     "service_key": "domain-watcher.domains", "status": "active",
                     "catalog_status": "active"}] if account in {"account-a", "account-b"} else []

        def service_active(account, service, plugin):
            return (account in {"account-a", "account-b"}
                    and service == "domain-service-" + account
                    and plugin == "domain-watcher")

        host.store.resource_service_id_for_key = lambda account, _key, _plugin: (
            "domain-service-" + account if account in {"account-a", "account-b"} else None)
        host.store.resource_service_is_active = lambda account, service, plugin: (
            service_active(account, service, plugin))

        def admin_allowed(identity, version, request):
            return AuthorizationDecision(
                identity == "admin-1" and version == 7
                and request.permission in {"admin:accounts:view", "admin:resources:authorize"}
                and (request.client is None
                     or request.client.access_account_id in {"account-a", "account-b"}),
                "synthetic_admin_permission")


        registry = SQLiteResourceRegistry(
            Path(host.root) / "core-registry.sqlite3", service_is_active=service_active,
            services_for_account=service_row, authorization_coordinator=host.authorization_coordinator,
            account_is_active=lambda account: account in {"account-a", "account-b"},
            account_revision=lambda account: {"account-a": "account-rev-a",
                                              "account-b": "account-rev-b"}.get(account),
            service_revision=lambda account, _service, _plugin: "service-rev-" + account)
        registry.initialize_schema()
        registry.synchronize_lifecycle({"domain-watcher": True})

        class RegistryAuthorization:
            def authorize(_self, request):
                return admin_allowed("admin-1", 7, request)

        identity = SimpleNamespace(current_identity=lambda: Identity(
            "admin-1", None, "superadmin", True))
        seed_view = registry.for_plugin(
            "domain-watcher", manifest, identity=identity,
            client_context=lambda: ClientContext("account-a", "account-a", True),
            authorization=RegistryAuthorization(), readable_types=("domain",),
            active_plugin=lambda plugin: plugin == "domain-watcher",
            account_context_resolver=lambda account: ClientContext(account, account, True)
                if account in {"account-a", "account-b"} else None)
        source = seed_view.register("account-a", "domain-service-account-a", "domain",
            "domain-a", {"fqdn": "source.example.test"})
        domain_store.set_state("resource-domain:domain-a", {"resource_id": source.id})

        permissions = set(raw["permissions"])
        target_policy = AssistantActionTargetPolicy(
            command_plugin_id="domain-watcher", command_service_key="domain-watcher.domains",
            capability="domain-watcher:admin", oauth_scope="mcp:admin",
            target_provider_id="domain-watcher", target_resource_type="domain",
            target_service_key="domain-watcher.domains",
            relation_type="domain-watcher.domain-account-association.v1",
            confirmation_class="privileged")
        operation = ResourceOperationPolicy(
            "domain-watcher:admin", ("domain-watcher:admin",), ("POST",),
            max_ttl_seconds=300,
            assistant_action_versions={action_id: "1.0.0"},
            assistant_action_target_slots={action_id: ("source", "destination")},
            assistant_action_policy_revisions={action_id: "domain-edge-policy-v1"},
            assistant_action_target_bindings={action_id: target_policy})
        auth_policy = PluginResourceAuthorizationPolicy(
            "domain-watcher", "domain-watcher.domains", "domain", {"admin": operation})

        class ProviderIdentity:
            @staticmethod
            def current_identity():
                from flask import session
                return (Identity("admin-1", None, "superadmin", True)
                        if session.get("standalone_session_version") == 7 else None)

        manager_holder = {}
        self.edge_handler_errors = []
        provider = SQLiteResourceAuthorizationProvider(
            Path(host.root) / "resource-auth.sqlite3", policies={"domain-watcher": auth_policy},
            identity=ProviderIdentity(),
            account_context_resolver=lambda account: ClientContext(account, account, True)
                if account in {"account-a", "account-b"} else None,
            account_is_active=lambda account: account in {"account-a", "account-b"},
            services_for_account=service_row, service_is_active=service_active,
            plugin_is_active=lambda plugin: manager_holder.get("manager") is not None
                and manager_holder["manager"].states.get(plugin) == "enabled",
            resource_is_active=lambda **v: (
                v.get("resource_id") == source.id and v.get("resource_type") == "domain"
                and v.get("account_id") == "account-a"),
            admin_authorize=lambda ident, client, _policy, _op, _res: (
                admin_allowed(ident.subject_id, 7,
                    SimpleNamespace(permission="admin:resources:authorize", client=client)).allowed),
            admin_authorization_is_live=lambda **_v: False,
            assistant_action_admin_authorization_is_live=lambda **v: (
                v.get("actor_id") == "admin-1" and v.get("session_version") == 7
                and v.get("account_id") in {"account-a", "account-b"}),
            assistant_action_targets_are_live=lambda **v: (
                v["targets"].for_slot("source").resource_id == source.id
                and v["targets"].for_slot("destination").account_id == "account-b"),
            plugin_permission_is_declared=lambda plugin, permission: (
                plugin == "domain-watcher" and permission in permissions),
            audit=lambda event, fields: host.audit.emit(event, fields),
            oauth_family_is_active=lambda family, client: (
                host.adapter.oauth_store.family_is_active(family, client)))
        host.adapter.resource_registry = registry
        handoff_build_inputs = []
        build_handoff = registry.build_host_account_edge_handoff
        def capture_handoff_build(**values):
            targets = values.get("authorized_targets")
            try:
                result = build_handoff(**values)
                return result
            except Exception as exc:
                handoff_build_inputs.append((type(exc).__name__,
                    targets.for_slot("source").revision if targets else None,
                    targets.for_slot("destination").revision if targets else None,
                    targets.for_slot("destination").account_id if targets else None,
                    values.get("resource_revision")))
                raise
        registry.build_host_account_edge_handoff = capture_handoff_build
        host.adapter.resource_authorization = provider
        host.adapter.oauth_store.assistant_action_family_revoker = (
            provider.revoke_assistant_action_family_internal)
        core_authorization = host.adapter.authorization

        class ActionAuthorization:
            def authorize(_self, request):
                if request.permission in permissions:
                    return admin_allowed("admin-1", 7, SimpleNamespace(
                        permission="admin:resources:authorize", client=request.client))
                return core_authorization.authorize(request)

        host.adapter.authorization = ActionAuthorization()

        class EdgePlugin:
            def register(_self, context):
                context.add_permission("domain-watcher:admin")
                context.register_periodic_task("probe", lambda: None)
                scoped_resources = context.resources
                self.service_resolutions = []
                class ResourceProbe:
                    def resolve_service_id(_probe, *args, **kwargs):
                        try:
                            result = scoped_resources.resolve_service_id(*args, **kwargs)
                            self.service_resolutions.append(("ok", result))
                            return result
                        except Exception as exc:
                            self.service_resolutions.append((type(exc).__name__, str(exc)))
                            raise
                    def __getattr__(_probe, name):
                        return getattr(scoped_resources, name)
                handler = build_assistant_action_handlers(
                    repository=domain_store, monitor_service=None,
                    resources=ResourceProbe(), services=context.services,
                    emit_event=lambda *_args: None)["domain.associate_account"]
                def guarded(**kwargs):
                    try:
                        return handler(**kwargs)
                    except Exception as exc:
                        self.edge_handler_errors.append(type(exc).__name__ + ":" + str(exc))
                        raise
                context.register_assistant_action("domain.associate_account", guarded)
            def initialize(_self, _context): pass
            def shutdown(_self, _context): pass

        manager = PluginManager(host.app, CoreServices(
            identity=host.adapter.identity_service, authorization=host.adapter.authorization,
            audit=host.audit, client_context=host.adapter.client_context,
            resource_registry=registry,
            plugin_ports={"core.account_context": lambda account: ClientContext(
                account, account, True) if account in {"account-a", "account-b"} else None,
                "domain-watcher": {"domain_repository": domain_store,
                    "monitor_repository": domain_store}}),
            trusted_plugins={"domain-watcher"}, csrf_protector=SessionCSRF())
        manager_holder["manager"] = manager
        manager.discover([PluginSource(
            manifest, EdgePlugin, approved_assistant_actions=("domain.associate_account",),
            resource_read_types=("domain",), port_keys=("core.account_context",))])
        self.assertEqual(manager.activate(["domain-watcher"])["domain-watcher"], "enabled")
        host.app.extensions["47flare.plugin_manager"] = manager
        host.adapter.plugin_manager = manager
        host.adapter.authorization.plugin_manager = manager
        host.adapter.configure_action_runtime(host.root, b"d" * 32)
        broker = host.adapter.action_runtime.broker
        self.assertEqual(broker._confirmation_policy(broker.actions[action_id]),
                         ("privileged", "domain-edge-policy-v1"))
        self.assertIs(broker.confirmation_policy.__self__, provider)
        self.assertIn(action_id, broker.actions)
        self.edge_factory_errors = []
        edge_factory = broker.host_command_factories[action_id]
        def guarded_factory(**kwargs):
            try: return edge_factory(**kwargs)
            except Exception as exc:
                self.edge_factory_errors.append(type(exc).__name__ + ":" + str(exc))
                raise
        broker.host_command_factories[action_id] = guarded_factory

        # OAuth consent is an independent Core flow; keep its canonical auth
        # provider until the family/token have been minted.
        host.adapter.authorization = core_authorization
        verifier = "synthetic-domain-edge-verifier-0000000000000000000000"
        redirect_uri = "http://127.0.0.1/callback"
        registration = host.client.post("/oauth/register", json={
            "client_name": "Synthetic Domain Edge", "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]})
        self.assertEqual(registration.status_code, 201, registration.get_json())
        client_id = registration.json["client_id"]
        query = {"response_type": "code", "client_id": client_id,
            "redirect_uri": redirect_uri, "scope": "mcp:read mcp:admin", "state": "state-1",
            "code_challenge": host._challenge(verifier), "code_challenge_method": "S256",
            "resource": "https://core.test/mcp"}
        consent_page = host.client.get("/oauth/authorize", query_string=query)
        self.assertEqual(consent_page.status_code, 200, consent_page.get_data(as_text=True))
        consent_csrf = re.search(rb'name=csrf value="([^"]+)"', consent_page.data).group(1).decode()
        consent = host.client.post("/oauth/authorize", data=dict(query, csrf=consent_csrf,
            decision="allow", account_id=["account-a", "account-b"]))
        self.assertEqual(consent.status_code, 302, consent.get_data(as_text=True))
        from urllib.parse import parse_qs, urlsplit
        code = parse_qs(urlsplit(consent.headers["Location"]).query)["code"][0]
        tokens = host._token(client_id, code, verifier)
        bearer = {"Authorization": "Bearer " + tokens["access_token"]}
        host.adapter.authorization = ActionAuthorization()
        host.local_authorization.authorize_admin_subject = lambda subject, version, request: (
            admin_allowed(subject, version, request))
        account_page = host.client.get("/dashboard/admin/core/mcp-account-context")
        csrf = re.search(rb'name="csrf" value="([^"]+)"', account_page.data).group(1).decode()
        lookup = host.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "lookup": "1", "account_name": "Patricia Example"})
        self.assertEqual(lookup.status_code, 200, lookup.get_data(as_text=True))
        selector_match = re.search(rb'name="selector" value="([0-9a-f]{64})"', lookup.data)
        self.assertIsNotNone(selector_match, lookup.get_data(as_text=True))
        selector = selector_match.group(1).decode()
        self.assertEqual(host.client.post("/dashboard/admin/core/mcp-account-context", data={
            "csrf": csrf, "select": "1", "selector": selector,
            "account_name": "Patricia Example"}).status_code, 303)
        catalog = host.client.get("/oauth/mcp/v1/actions", headers=bearer)
        self.assertEqual(catalog.status_code, 200, catalog.get_json())
        self.assertEqual({row["id"] for row in catalog.json["actions"]}, {action_id},
                         repr(catalog.json))
        requested = host.client.post("/oauth/mcp/v1/actions/" + action_id, headers=bearer,
            json={"resource_id": source.id, "parameters": {"domain_ref": source.id},
                  "idempotency_key": "domain_associate_a_b_synthetic_0001"})
        self.assertEqual(requested.status_code, 202, requested.get_json())
        operation_id = requested.json["operation_id"]
        confirm_path = "/dashboard/assistant-actions/" + operation_id + "/confirm"
        target_page = host.client.get(confirm_path)
        self.assertEqual(target_page.status_code, 200, target_page.get_data(as_text=True))
        self.assertIn("privilegiada".encode(), target_page.data)
        self.assertIn(b"concede", target_page.data.lower())
        self.assertIn(b"acesso", target_page.data.lower())
        token = re.search(rb'name="csrf" value="([^"]+)"', target_page.data).group(1).decode()
        selected = host.client.post(confirm_path, data={
            "csrf": token, "destination_name": "Destination Example"})
        self.assertEqual(selected.status_code, 303)
        confirm_page = host.client.get(confirm_path)
        self.assertEqual(confirm_page.status_code, 200)
        self.assertIn(b"Destination Example", confirm_page.data)
        token = re.search(rb'name="csrf" value="([^"]+)"', confirm_page.data).group(1).decode()
        self.assertEqual(host.client.post(confirm_path, data={"csrf": token}).status_code, 303)

        read_identity = SimpleNamespace(current_identity=lambda: Identity(
            "admin-1", None, "superadmin", True))
        view_a = registry.for_plugin("domain-watcher", manifest,
            identity=read_identity, client_context=lambda: ClientContext("account-a", "account-a", True),
            authorization=RegistryAuthorization(), readable_types=("domain",),
            active_plugin=lambda p: p == "domain-watcher",
            account_context_resolver=lambda a: ClientContext(a, a, True) if a in {"account-a", "account-b"} else None)
        view_b = registry.for_plugin("domain-watcher", manifest,
            identity=read_identity, client_context=lambda: ClientContext("account-b", "account-b", True),
            authorization=RegistryAuthorization(), readable_types=("domain",),
            active_plugin=lambda p: p == "domain-watcher",
            account_context_resolver=lambda a: ClientContext(a, a, True) if a in {"account-a", "account-b"} else None)
        edge_command = registry.host_account_edge_command
        apply_calls = {"count": 0}
        edge_handoffs = []
        def lose_ack(handoff, **kwargs):
            edge_handoffs.append((handoff.source.resource_revision,
                handoff.destination.account_revision,
                registry._account_revision(handoff.destination.account_id)))
            command = edge_command(handoff, **kwargs)
            class Once:
                def apply(_self):
                    result = command.apply()
                    apply_calls["count"] += 1
                    if apply_calls["count"] == 1:
                        raise RuntimeError("synthetic_response_loss_after_edge_commit")
                    return result
                def close(_self): command.close()
            return Once()
        registry.host_account_edge_command = lose_ack
        first = host.client.post("/oauth/mcp/v1/actions/execute-approved", headers=bearer,
            json={"operation_id": operation_id})
        self.assertEqual(first.status_code, 503, first.get_json())
        self.assertEqual(apply_calls["count"], 1, {"response": first.get_json(),
            "handler_errors": self.edge_handler_errors, "factory_errors": self.edge_factory_errors,
            "service_resolutions": self.service_resolutions,
            "handoffs": edge_handoffs, "build_inputs": handoff_build_inputs,
            "audit": host.audit.events})
        discovered_a = view_a.discover("domain", permission="domain-watcher:view",
            context=ClientContext("account-a", "account-a", True), service_id="domain-service-account-a", limit=1)
        discovered_b = view_b.discover("domain", permission="domain-watcher:view",
            context=ClientContext("account-b", "account-b", True), service_id="domain-service-account-b", limit=1)
        self.assertEqual([r.id for r in discovered_a], [source.id])
        self.assertEqual([r.id for r in discovered_b], [source.id])
        recovered = host.client.post("/oauth/mcp/v1/actions/execute-approved", headers=bearer,
            json={"operation_id": operation_id})
        self.assertEqual(recovered.status_code, 200, recovered.get_json())
        self.assertEqual(recovered.json.get("status"), "completed", recovered.get_json())
        self.assertIn("result", recovered.json, recovered.get_json())
        self.assertEqual(recovered.json["result"]["status"], "completed")
        self.assertTrue(recovered.json["result"]["replayed"])
        self.assertEqual(apply_calls["count"], 1)
        recovered_text = json.dumps(recovered.get_json(), sort_keys=True)
        for forbidden in (source.id, "account-b", "command_id", "binding_digest", "edge_id", "resource_id"):
            self.assertNotIn(forbidden, recovered_text)
        self.assertEqual([r.id for r in view_a.discover("domain", permission="domain-watcher:view",
            context=ClientContext("account-a", "account-a", True), service_id="domain-service-account-a", limit=1)], [source.id])
        self.assertEqual([r.id for r in view_b.discover("domain", permission="domain-watcher:view",
            context=ClientContext("account-b", "account-b", True), service_id="domain-service-account-b", limit=1)], [source.id])
        names = [name for name, _fields in host.audit.events]
        self.assertIn("assistant_action_confirmation_requested", names)
        self.assertIn("assistant_action_receipt_reconciled", names)
        audit_text = json.dumps(host.audit.events, sort_keys=True)
        for forbidden in (source.id, "account-a", "account-b", "command_id", "binding_digest"):
            self.assertNotIn(forbidden, audit_text)
        self.assertNotIn("domain_ref", str(recovered.get_json()))
        drift_request = host.client.post("/oauth/mcp/v1/actions/" + action_id, headers=bearer,
            json={"resource_id": source.id, "parameters": {"domain_ref": source.id},
                  "idempotency_key": "domain_associate_policy_drift_0002"})
        self.assertEqual(drift_request.status_code, 202, drift_request.get_json())
        pending = host.adapter.action_store.pending_for_approval(
            drift_request.json["operation_id"], actor_id="admin-1", session_version=7)
        self.assertEqual(pending["confirmation_class"], "privileged")
        self.assertEqual(pending["confirmation_policy_revision"], "domain-edge-policy-v1")
        drift_path = "/dashboard/assistant-actions/" + drift_request.json["operation_id"] + "/confirm"
        old_operation = auth_policy.operations["admin"]
        changed_operation = ResourceOperationPolicy(
            old_operation.permission, old_operation.required_permissions,
            old_operation.methods, max_ttl_seconds=old_operation.max_ttl_seconds,
            assistant_action_versions=old_operation.assistant_action_versions,
            assistant_action_target_slots=old_operation.assistant_action_target_slots,
            assistant_action_policy_revisions={action_id: "domain-edge-policy-v2"},
            assistant_action_target_bindings=old_operation.assistant_action_target_bindings)
        provider.policies[("domain-watcher", "domain-watcher.domains", "domain")] = PluginResourceAuthorizationPolicy(
            "domain-watcher", "domain-watcher.domains", "domain", {"admin": changed_operation})
        # A host policy is an immutable runtime snapshot; reconstruct the
        # broker on the same durable action store to model a policy deploy.
        host.adapter.configure_action_runtime(host.root, b"d" * 32)
        rebuilt_broker = host.adapter.action_runtime.broker
        self.assertIs(rebuilt_broker.confirmation_policy.__self__, provider)
        self.assertEqual(rebuilt_broker._confirmation_policy(rebuilt_broker.actions[action_id]),
                         ("privileged", "domain-edge-policy-v2"))
        drift_get = host.client.get(drift_path)
        self.assertNotEqual(drift_get.status_code, 200, drift_get.get_data(as_text=True))
        self.assertEqual(apply_calls["count"], 1)
        token_row = host.adapter.oauth_store.token(tokens["access_token"], "access")
        host.adapter.oauth_store.revoke_family(token_row.family_id)
        denied = host.client.get("/oauth/mcp/v1/actions", headers=bearer)
        self.assertEqual(denied.status_code, 401)

    @staticmethod
    def _restore_core(core_path, saved):
        for name in tuple(sys.modules):
            if name == "core" or name.startswith("core."):
                sys.modules.pop(name, None)
        sys.modules.update(saved)
        for path in (str(core_path / "tests"), str(core_path)):
            try: sys.path.remove(path)
            except ValueError: pass


