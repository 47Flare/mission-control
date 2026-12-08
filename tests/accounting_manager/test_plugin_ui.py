"""Integration tests using the installed Core DEV contracts and components.

The host fixture uses the official PluginManager, manifest parser, CSRF guard,
SQLite plugin storage, Resource Registry and Core event outbox. Authorization
providers below are strict host fixtures with live revocation switches; they
do not replace those Core components.
"""
from __future__ import annotations

from datetime import date
import json
import re
import sqlite3
import secrets
import tempfile
from pathlib import Path
import unittest
from contextlib import closing, contextmanager
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from flask import Flask, session
from jinja2 import ChoiceLoader, FileSystemLoader

from core.account_context import SuperadminAccountContextResolver
from core.administration import AdministrationStore
from core.contracts import (AuthorizationDecision, AuthorizationRequest,
                            ClientContext, CoreServices, Identity)
from core.csrf import SessionCSRF
from core.local_auth import LocalAuthStore
from core.plugin_events import SQLitePluginEventOutbox
from core.plugin_registry import manifest_from_mapping
from core.plugin_storage import SQLitePluginStorageProvider
from core.plugins import PluginManager
from core.notifications import NotificationDispatcher, NotificationStore
from core.assistant_actions import (AssistantActionBroker, ActionDenied, ActionUnavailable,
                                    ActionPrincipal)
from core.assistant_action_store import SQLiteActionStateStore
from core.authorization_coordinator import CoreAuthorizationCoordinator
from core.resource_registry import SQLiteResourceRegistry
from core.resource_authorization import (PluginResourceAuthorizationPolicy,
    ResourceAuthorizationDenied, ResourceOperationPolicy,
    SQLiteResourceAuthorizationProvider)
from core.platform_context import PlatformContextProvider
from core.service_entitlements import AccountServiceEntitlements

from accounting_manager.core_adapter import create_core_source, load_manifest
from accounting_manager.money import Money
from accounting_manager.scope import FinancialScope, LedgerScope
from accounting_manager.service import AccountingService
from accounting_manager.store import AccountingStore
from accounting_manager.plugin import _ASSISTANT_ACTIONS


class _Identity:
    def __init__(self):
        self.role = "client"
        self.account_id = "acct-a"

    def current_identity(self):
        if self.role == "client":
            return Identity("synthetic-client", self.account_id, "client", True)
        if self.role == "superadmin":
            return Identity("synthetic-admin", None, "superadmin", True)
        return Identity("synthetic-client", "acct-a", "client", False)


class _Authorization:
    def __init__(self):
        self.denied = set()
        self.requests = []

    def authorize(self, request: AuthorizationRequest):
        self.requests.append(request)
        return AuthorizationDecision(request.permission not in self.denied)


class _Audit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields, context=None):
        self.events.append((event, dict(fields)))


@contextmanager
def _synthetic_action_context_scope(_action, _principal, _client):
    """Short-lived test lease; Core creates and invalidates the action context."""
    lease = SimpleNamespace(active=True)
    try:
        yield lease
    finally:
        lease.active = False


class AccountingPluginCoreIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="accounting-core-test-")
        root = Path(self.temp.name)
        self.identity = _Identity()
        self.authorization = _Authorization()
        self.audit = _Audit()
        self.context = ClientContext("acct-a", "acct-a", False)
        self.active = {"acct-a": True, "acct-b": True, "acct-platform": True}
        self.entitlement_active = {"acct-a": True, "acct-b": True, "acct-platform": True}
        self.service_active = {"acct-a": True, "acct-b": True, "acct-platform": True}
        self.event_service_checks = []
        self.allowed_services = {
            "acct-a": [self._service("acct-a", "accounting-manager.tenant-books"),
                       self._service("acct-a", "accounting-manager.platform-billing")],
            "acct-b": [self._service("acct-b", "accounting-manager.tenant-books"),
                       self._service("acct-b", "accounting-manager.platform-billing")],
            "acct-platform": [self._service(
                "acct-platform", "accounting-manager.tenant-books")],
        }
        registry = SQLiteResourceRegistry(
            root / "core-resource-registry.sqlite3",
            service_is_active=lambda account, service, plugin:
                self.service_active.get(account, False)
                and plugin == "accounting-manager"
                and any(row["id"] == service for row in self.allowed_services.get(account, ())),
            services_for_account=lambda account: self.allowed_services.get(account, ()))
        registry.initialize_schema()
        registry.synchronize_lifecycle({"accounting-manager": True})
        self.registry = registry
        self.storage_provider = SQLitePluginStorageProvider(root / "host-plugin-storage")
        self.admin_auth = LocalAuthStore(root / "core-administration.sqlite3",
            rate_limit_key=secrets.token_bytes(32))
        self.admin_auth.initialize_schema()
        self.admin_db_path = root / "core-administration.sqlite3"
        self.administration = AdministrationStore(self.admin_db_path)
        self.administration.initialize_schema()
        actor = self.admin_auth.bootstrap_admin("accounting-test@example.invalid",
            secrets.token_urlsafe(32))
        self.admin_actor = actor
        self.administration.synchronize_local_admins()
        with closing(sqlite3.connect(self.admin_db_path)) as db:
            self.admin_user_id = db.execute(
                "SELECT id FROM core_users WHERE role='superadmin' AND status='active' LIMIT 1"
            ).fetchone()[0]
        now = "2026-11-30T00:00:00+00:00"
        with closing(sqlite3.connect(root / "core-administration.sqlite3")) as db:
            db.execute("BEGIN")
            db.executemany("INSERT INTO core_accounts(id,name,status,created_at,updated_at) "
                "VALUES(?,?,'active',?,?)", [("acct-a", "Synthetic A", now, now),
                                                ("acct-b", "Synthetic B", now, now),
                                                ("acct-platform", "Synthetic Platform Internal", now, now)])
            db.commit()
        package = self.administration.create_package(actor, "Accounting Test Plan", "", [],
            service_limits={
                "accounting-manager.tenant-books": {"max_entries": {"value": 10000, "unit": "count"}},
                "accounting-manager.platform-billing": {"max_entries": {"value": 10000, "unit": "count"}},
            })
        self.assignments = {account: self.administration.assign_package(actor, account, package)
                            for account in ("acct-a", "acct-b", "acct-platform")}
        self.account_context = SuperadminAccountContextResolver(
            self.identity, self.authorization,
            lambda account_id: self.active.get(account_id, False))
        self.entitlements = AccountServiceEntitlements(
            self.administration, self.identity, self.authorization,
            lambda: self.context, self.account_context,
            lambda account, key, plugin: (
                next((row["id"] for row in self.allowed_services.get(account, ())
                      if row["service_key"] == key), None)
                if plugin == "accounting-manager"
                and self.entitlement_active.get(account, False) else None),
            audit=self.audit)
        self.platform_context = PlatformContextProvider(
            bindings={"accounting-manager": {
                "accounting-manager.tenant-books": "acct-platform"}},
            identity=self.identity, authorization=self.authorization,
            account_is_active=lambda account: self.active.get(account, False),
            account_has_memberships=self.administration.account_has_memberships,
            service_id_resolver=lambda account, key, plugin: next((row["id"]
                for row in self.allowed_services.get(account, ())
                if row["service_key"] == key and plugin == "accounting-manager"), None),
            service_is_active=lambda account, service, plugin:
                self.service_active.get(account, False) and plugin == "accounting-manager"
                and any(row["id"] == service for row in self.allowed_services.get(account, ())),
            audit=lambda event, fields: self.audit.emit(event, fields))
        self.resource_auth_audit = []
        action_versions = {f"accounting-manager.{item['id']}": item["version"]
            for item in load_manifest()["assistant_actions"]}
        action_ids_by_operation = {
            "read": ("receivables.list", "receivables.aging", "billing.summary"),
            "create": ("receivables.create",), "update": ("receivables.reverse",),
            "write": (), "admin": (),
        }
        def versions(operation):
            return {f"accounting-manager.{action_id}": action_versions[
                f"accounting-manager.{action_id}"]
                for action_id in action_ids_by_operation.get(operation, ())}
        operations = {
            # Keep the existing Dashboard API operations in the synthetic host
            # policy alongside the Core Assistant Action operation vocabulary.
            "accounting.read": ResourceOperationPolicy("accounting:read",
                ("accounting:read",), ("GET", "HEAD")),
            "accounting.manage": ResourceOperationPolicy("accounting:manage",
                ("accounting:manage",), ("GET", "HEAD", "POST")),
            "accounting.payments_manage": ResourceOperationPolicy("accounting:payments_manage",
                ("accounting:payments_manage",), ("POST",)),
            "accounting.payment_report": ResourceOperationPolicy("accounting:payment_report",
                ("accounting:payment_report",), ("POST",)),
            "accounting.reports_read": ResourceOperationPolicy("accounting:reports_read",
                ("accounting:reports_read",), ("GET", "HEAD")),
            "read": ResourceOperationPolicy("accounting:read",
                ("accounting:read",), ("GET", "HEAD"),
                assistant_action_versions=versions("read")),
            "create": ResourceOperationPolicy("accounting:manage",
                ("accounting:manage",), ("POST",),
                assistant_action_versions=versions("create")),
            "update": ResourceOperationPolicy("accounting:manage",
                ("accounting:manage",), ("POST",),
                assistant_action_versions=versions("update")),
            "write": ResourceOperationPolicy("accounting:payments_manage",
                ("accounting:payments_manage",), ("POST",),
                assistant_action_versions=versions("write")),
            "admin": ResourceOperationPolicy("accounting:payments_manage",
                ("accounting:payments_manage",), ("POST",),
                assistant_action_versions=versions("admin")),
            "accounting.payment_report": ResourceOperationPolicy("accounting:payment_report",
                ("accounting:payment_report",), ("POST",)),
            "accounting.reports_read": ResourceOperationPolicy("accounting:reports_read",
                ("accounting:reports_read",), ("GET", "HEAD")),
        }
        tenant_operations = {key: replace(policy, assistant_action_versions={})
            for key, policy in operations.items()}
        policies = (
            PluginResourceAuthorizationPolicy("accounting-manager",
                "accounting-manager.tenant-books", "financial-ledger", tenant_operations),
            PluginResourceAuthorizationPolicy("accounting-manager",
                "accounting-manager.platform-billing", "financial-ledger", operations),
        )
        manager_ref = {}

        def admin_allowed(identity, context, resource_policy, operation_policy, resource_id):
            decision = self.authorization.authorize(AuthorizationRequest(
                identity=identity, permission="admin:resources:authorize", client=context,
                resource_id=resource_id, resource_type=resource_policy.resource_type))
            return decision.allowed is True

        def admin_live(*, actor_id, session_version, account_id, plugin_policy,
                       operation_policy, resource_id):
            identity = self.identity.current_identity()
            if (identity.role != "superadmin" or identity.subject_id != actor_id
                    or session.get("standalone_session_version") != session_version):
                return False
            return admin_allowed(identity, self.account_context(account_id),
                plugin_policy, operation_policy, resource_id)

        self.resource_authorization = SQLiteResourceAuthorizationProvider(
            root / "core-resource-authorizations.sqlite3",
            policies={"accounting-manager": policies},
            identity=self.identity, account_context_resolver=self.account_context,
            account_is_active=lambda account: self.active.get(account, False),
            services_for_account=lambda account: self.allowed_services.get(account, ()),
            service_is_active=lambda account, service, plugin:
                self.service_active.get(account, False) and plugin == "accounting-manager"
                and any(row["id"] == service for row in self.allowed_services.get(account, ())),
            plugin_is_active=lambda plugin: bool(manager_ref.get("manager")
                and manager_ref["manager"].states.get(plugin) == "enabled"),
            resource_is_active=lambda **values: self.registry.is_active_resource(
                **values, active_plugin=lambda plugin: bool(
                    manager_ref.get("manager")
                    and manager_ref["manager"].states.get(plugin) == "enabled")),
            admin_authorize=admin_allowed,
            admin_authorization_is_live=admin_live,
            assistant_action_admin_authorization_is_live=lambda **kwargs: admin_live(
                actor_id=kwargs["actor_id"],
                session_version=kwargs["session_version"],
                account_id=kwargs["account_id"],
                plugin_policy=kwargs["plugin_policy"],
                operation_policy=kwargs["operation_policy"],
                resource_id=kwargs["resource_id"]),
            plugin_permission_is_declared=lambda plugin, permission: bool(
                manager_ref.get("manager")
                and manager_ref["manager"].states.get(plugin) == "enabled"
                and permission in manager_ref["manager"].sources[plugin].manifest.permissions),
            audit=lambda *args: self.resource_auth_audit.append(args),
            oauth_family_is_active=lambda family, client_id: (
                family == "synthetic-accounting-family"
                and client_id == "synthetic-accounting-mcp"))
        self.action_store = SQLiteActionStateStore(
            root / "core-assistant-action-ledger.sqlite3", key=secrets.token_bytes(32))
        self.action_store.initialize_schema()
        self.authorization_coordinator = CoreAuthorizationCoordinator(
            root / "core-authorization-coordinator.sqlite3")
        self.events = SQLitePluginEventOutbox(
            root / "core-events.sqlite3", identity=self.identity,
            authorization=self.authorization, client_context=lambda: self.context,
            account_is_active=lambda account: self.active.get(account, False),
            service_is_active=lambda account, service, plugin:
                self.event_service_checks.append((account, service, plugin)) is None
                and self.service_active.get(account, False)
                and plugin == "accounting-manager"
                and any(row["id"] == service for row in self.allowed_services.get(account, ())),
            resolve_service_id=lambda account, key, plugin:
                next((row["id"] for row in self.allowed_services.get(account, ())
                      if row["service_key"] == key), None)
                if self.service_active.get(account, False)
                and plugin == "accounting-manager" else None,
            audit=self.audit.emit, worker_mode=True)
        services = CoreServices(identity=self.identity,
            authorization=self.authorization, audit=self.audit,
            client_context=lambda: self.context,
            plugin_ports={
                "core.plugin_storage": self.storage_provider,
                "core.account_context": self.account_context,
                "core.platform_context": self.platform_context,
                "core.service_entitlements": self.entitlements,
                "core.resource_authorization": self.resource_authorization,
                "core.events": self.events,
            }, resource_registry=registry)
        self.core_services = services
        self.app = Flask("accounting-manager-core-integration")
        core_templates = Path(__import__("core").__file__).parent.parent / "templates"
        self.app.jinja_loader = ChoiceLoader([self.app.jinja_loader,
                                               FileSystemLoader(str(core_templates))])
        self.app.secret_key = secrets.token_bytes(32)
        self.app.config.update(TESTING=True)
        self.csrf = SessionCSRF()
        self.manager = PluginManager(self.app, services,
            trusted_plugins={"accounting-manager"}, csrf_protector=self.csrf)
        manager_ref["manager"] = self.manager
        source = create_core_source(module_name="accounting_manager",
            platform_contexts={"accounting-manager.tenant-books": "acct-platform"})
        action_ids = tuple(action["id"] for action in source.manifest.assistant_actions)
        notification_approvals = {
            item["event"]: {
                "delivery_guard": item["delivery_guard"],
                "resource_type": item["resource_type"],
                "admin_recipients": item["admin_recipients"],
            }
            for item in source.manifest.notification_events
        }
        source = replace(source, approved_assistant_actions=action_ids,
                         notification_event_approvals=notification_approvals)
        self.manager.discover((source,))
        self.manager.activate(("accounting-manager",))
        self.app.jinja_env.globals["core_csrf_token"] = self.csrf.token
        self.client = self.app.test_client()

    @staticmethod
    def _service(account, service_key):
        suffix = service_key.rsplit(".", 1)[-1]
        return {"id": f"svc-{account}-{suffix}", "name": "Synthetic Accounting",
                "service_type": "accounting", "status": "active",
                "catalog_status": "active", "plugin_id": "accounting-manager",
                "service_key": service_key}

    def _register_ledger_resource(self, account_id, service_key, ledger_scope):
        plugin_context = self.manager._instances["accounting-manager"][1]
        service = next(row for row in self.allowed_services[account_id]
                       if row["service_key"] == service_key)
        external_ref = f"accounting-manager/financial-ledger/{ledger_scope}"
        old_identity = (self.identity.role, self.identity.account_id)
        old_context = self.context
        self.identity.role = "client"
        self.identity.account_id = account_id
        self.context = ClientContext(account_id, account_id, False)
        try:
            resource = plugin_context.resources.register(account_id, service["id"],
                "financial-ledger", external_ref, {"ledger_scope": ledger_scope})
        finally:
            self.identity.role, self.identity.account_id = old_identity
            self.context = old_context
        self.assertTrue(resource.id.startswith("res_"))
        self.assertEqual(resource.type, "financial-ledger")
        self.assertEqual(resource.account_id, account_id)
        self.assertEqual(resource.provider_id, "accounting-manager")
        self.assertEqual(resource.service_id, service["id"])
        self.assertEqual(resource.status, "active")
        self.assertEqual(resource.metadata["ledger_scope"], ledger_scope)
        return resource

    def _revoke_ledger_resource(self, resource_id):
        connection = self.registry._connect()
        try:
            connection.execute("UPDATE core_resources SET status='revoked' WHERE id=?",
                               (resource_id,))
        finally:
            connection.close()

    def _assistant_broker(self, *, service_id_override=None):
        plugin = self.manager._instances["accounting-manager"][0]
        source = self.manager.sources["accounting-manager"]
        def available(action, client):
            key = "accounting-manager.platform-billing"
            try:
                # Host availability checks only the live association. The
                # handler reads numeric entitlements through the real Core port;
                # doing that here would recursively re-enter the action's own
                # scoped authorize_permission callback during revalidation.
                return bool(service_id_resolver(action, client)
                    and self.entitlement_active.get(client.access_account_id, False)
                    and plugin.assistant_action_availability(action, client))
            except Exception:
                return False
        def resources_for_action(action, client):
            resources = plugin._context.resources.discover(
                action.resource_type, permission=action.capability, context=client)
            return tuple(row.id for row in resources if row.provider_id == "accounting-manager"
                and row.service_id == f"svc-{client.access_account_id}-platform-billing"
                and row.metadata.get("ledger_scope") == "platform_customer"
                and row.account_id == client.access_account_id and row.status == "active")
        def resource_check(_action, resource_type, resource_id, client):
            if service_id_resolver(_action, client) != f"svc-{client.access_account_id}-platform-billing":
                return False
            return self.registry.is_active_resource(plugin_id="accounting-manager",
                account_id=client.access_account_id,
                service_id=f"svc-{client.access_account_id}-platform-billing",
                resource_type=resource_type, resource_id=resource_id,
                active_plugin=lambda plugin_id: self.manager.states.get(plugin_id) == "enabled")
        def grant_preflight(action, principal, client, resource_id):
            return self.resource_authorization.preflight_assistant_action_grant(
                identity=principal.identity, client_context=client, action=action,
                account_id=client.access_account_id, resource_id=resource_id,
                client_id=principal.client_id, family_id=principal.oauth_family_id,
                account_ids=principal.account_ids,
                oauth_scopes=principal.oauth_scopes,
                session_version=principal.session_version)
        def grant_revalidate(action, principal, client, resource_id):
            return self.resource_authorization.revalidate_assistant_action_grant(
                principal=principal, action=action, client_context=client,
                resource_id=resource_id)
        def service_id_resolver(action, client):
            if service_id_override is not None:
                return service_id_override
            rows = [row for row in self.allowed_services.get(client.access_account_id, ())
                    if row["service_key"] == action.service
                    and row["plugin_id"] == "accounting-manager"
                    and row["status"] == "active"
                    and row["catalog_status"] == "active"]
            if len(rows) != 1 or not self.service_active.get(client.access_account_id, False):
                return None
            return rows[0]["id"]
        def resource_revision(action, resource_id, client):
            plugin_context = self.manager._instances["accounting-manager"][1]
            rows = plugin_context.resources.discover(
                action.resource_type, permission=action.capability, context=client)
            matches = [row for row in rows if row.id == resource_id
                and row.provider_id == "accounting-manager"
                and row.service_id == service_id_resolver(action, client)]
            return str(matches[0].revision) if len(matches) == 1 else None
        return AssistantActionBroker.from_manager(self.manager,
            identity=self.identity.current_identity, client_context=lambda: self.context,
            authorization=self.authorization, audit=self.audit,
            resource_check=resource_check, resources_for_action=resources_for_action,
            availability_check=available,
            resource_revision=resource_revision,
            audit_reference=lambda value: __import__("hashlib").sha256(value.encode()).hexdigest(),
            oauth_context=lambda: {
                "client_id": "synthetic-accounting-mcp",
                "scopes": ["mcp:read", "mcp:write", "mcp:admin"],
                "session_version": 7,
                "account_ids": [self.context.access_account_id],
                "family_id": "synthetic-accounting-family",
            },
            oauth_family_is_active=lambda family, client_id: (
                family == "synthetic-accounting-family"
                and client_id == "synthetic-accounting-mcp"),
            oauth_account_context=lambda _principal, account_id: (
                self.account_context(account_id)
                if self.identity.role == "superadmin"
                else ClientContext(account_id, account_id, False)),
            oauth_active_account=lambda principal: (
                principal.account_ids[0] if len(principal.account_ids) == 1 else None),
            confirmation_store=self.action_store, require_durable_ledger=True,
            authorization_coordinator=self.authorization_coordinator,
            superadmin_action_preflight=grant_preflight,
            superadmin_action_authorizer=grant_revalidate,
            handler_context_scope=_synthetic_action_context_scope)

    def _invoke_inside_core_action_context(self, resource, action_id, permission, handler):
        """Dispatch the actual Core broker handler with a synthetic host lease."""
        plugin = self.manager._instances["accounting-manager"][0]
        broker = self._assistant_broker()
        full_action_id = "accounting-manager." + action_id
        original_handler = broker.handlers[full_action_id]
        def action_handler(*, principal, resource_id, assistant_action_context=None, **_kwargs):
            access = plugin._assistant_resolve_scope(principal, resource_id, permission,
                expected_action_id=action_id,
                assistant_action_context=assistant_action_context)
            return handler(plugin, access, principal)
        broker.handlers[full_action_id] = action_handler
        try:
            return broker.invoke(full_action_id, {"status": "all", "limit": 10},
                resource_id=resource.id,
                idempotency_key="ui-assistant-test-" + secrets.token_hex(8))
        finally:
            broker.handlers[full_action_id] = original_handler

    def _bind_assistant_test_ledger(self, resource, scope):
        store = self.manager._instances["accounting-manager"][0]._database.store
        service_key = ("accounting-manager.platform-billing" if
            scope.ledger_scope == LedgerScope.PLATFORM_CUSTOMER else
            "accounting-manager.tenant-books")
        pending = store.begin_ledger_provision(scope, service_key=service_key,
            service_id=resource.service_id, actor_ref="synthetic-test",
            idempotency_key="assistant-test-bind-" + scope.tenant_account_id +
                "-" + scope.ledger_scope.value)
        self.assertTrue(store.mark_registry_provision_attempt(scope, pending["operation_id"]))
        store.complete_ledger_provision(scope, operation_id=pending["operation_id"],
            resource_id=resource.id, actor_ref="synthetic-test")

    def test_route_never_recreates_missing_revoked_or_mismatched_registry_resources(self):
        self.assertEqual(self.client.get("/dashboard/accounting").status_code, 403)
        resource_a = self._register_ledger_resource(
            "acct-a", "accounting-manager.tenant-books", "tenant_books")
        self.assertEqual(self.client.get("/dashboard/accounting").status_code, 200)
        self._revoke_ledger_resource(resource_a.id)
        self.assertEqual(self.client.get("/dashboard/accounting").status_code, 403)
        after = self.registry._connect()
        try:
            self.assertEqual(after.execute("SELECT COUNT(*) FROM core_resources WHERE account_id='acct-a'").fetchone()[0], 1)
            self.assertEqual(after.execute("SELECT COUNT(*) FROM core_resources WHERE account_id='acct-a' AND status='revoked'").fetchone()[0], 1)
        finally:
            after.close()
        service_a = next(row for row in self.allowed_services["acct-a"]
                         if row["service_key"] == "accounting-manager.tenant-books")
        service_b = next(row for row in self.allowed_services["acct-a"]
                         if row["service_key"] == "accounting-manager.platform-billing")
        wrong_service = self.manager._instances["accounting-manager"][1].resources.register(
            "acct-a", service_b["id"], "financial-ledger",
            "accounting-manager/financial-ledger/tenant_books", {"ledger_scope": "tenant_books"})
        self.assertEqual(wrong_service.service_id, service_b["id"])
        self.assertEqual(self.client.get("/dashboard/accounting").status_code, 403)
        valid = self.manager._instances["accounting-manager"][1].resources.register(
            "acct-a", service_a["id"], "financial-ledger",
            "accounting-manager/financial-ledger/tenant_books", {"ledger_scope": "tenant_books"})
        self.assertEqual(self.client.get("/dashboard/accounting").status_code, 200)
        duplicate_id = "res_duplicate-ledger-row"
        connection = self.registry._connect()
        try:
            original = connection.execute("SELECT * FROM core_resources WHERE id=?",
                                          (valid.id,)).fetchone()
            values = tuple(original)
            values = (duplicate_id,) + values[1:]
            values = values[:7] + (2,) + values[8:]
            values = values[:6] + ("accounting-manager/financial-ledger/duplicate",) + values[7:]
            connection.execute("INSERT INTO core_resources VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", values)
        finally:
            connection.close()
        self.assertEqual(self.client.get("/dashboard/accounting").status_code, 403)

    def test_assistant_actions_are_host_approved_read_only_and_resource_scoped(self):
        resource = self._register_ledger_resource(
            "acct-a", "accounting-manager.platform-billing", "platform_customer")
        scope = FinancialScope("acct-a", LedgerScope.PLATFORM_CUSTOMER)
        plugin = self.manager._instances["accounting-manager"][0]
        self._bind_assistant_test_ledger(resource, scope)
        plugin._database.add_party(scope, kind="customer", name="Synthetic customer",
            actor_ref="test:actor", party_id="customer-a")
        entry = plugin._database.post_entry(scope, kind="revenue", amount=Money(12500, "EUR"),
            effective_date=date.today(), due_date=date.today(), description="Synthetic invoice",
            party_id="customer-a", actor_ref="test:actor", idempotency_key="invoice-assistant-a-0001")
        broker = self._assistant_broker()
        action_ids = {row["id"] for row in broker.discover()}
        self.assertEqual(action_ids, {"accounting-manager.receivables.list",
            "accounting-manager.receivables.aging", "accounting-manager.billing.summary"})
        before = len(plugin._database.list_entries(scope))
        output = self._invoke_inside_core_action_context(resource,
            "receivables.list", "accounting:read",
            lambda instance, access, principal: instance._assistant_list_receivables(
                parameters={"status": "all", "limit": 10}, principal=principal,
                resource_id=resource.id,
                assistant_action_context=access["assistant_action_context"]))
        self.assertEqual(output["items"][0]["entry_id"], entry)
        self.assertNotIn("cost", json.dumps(output).lower())
        self.assertNotIn("margin", json.dumps(output).lower())
        self.assertEqual(len(plugin._database.list_entries(scope)), before)
        write_actions = [action for action in
            self.manager.sources["accounting-manager"].manifest.assistant_actions
            if action["effect"] == "write"]
        self.assertTrue(write_actions)
        self.assertTrue(all(action["confirmation_required"] for action in write_actions))

    def test_assistant_handler_fails_closed_outside_core_action_context(self):
        resource = self._register_ledger_resource(
            "acct-a", "accounting-manager.platform-billing", "platform_customer")
        plugin = self.manager._instances["accounting-manager"][0]
        with self.assertRaises(PermissionError):
            plugin._assistant_resolve_scope(None, resource.id, "accounting:read")

    def test_core_action_context_reads_through_accounting_service(self):
        resource = self._register_ledger_resource(
            "acct-a", "accounting-manager.platform-billing", "platform_customer")
        scope = FinancialScope("acct-a", LedgerScope.PLATFORM_CUSTOMER)
        plugin = self.manager._instances["accounting-manager"][0]
        self._bind_assistant_test_ledger(resource, scope)
        plugin._database.add_party(scope, kind="customer", name="Synthetic customer",
            actor_ref="test:actor", party_id="customer-action-context")

        read_result = self._invoke_inside_core_action_context(resource,
            "receivables.list", "accounting:read",
            lambda instance, access, principal: instance._assistant_list_receivables(
                parameters={"status": "all", "limit": 10}, principal=principal,
                resource_id=resource.id,
                assistant_action_context=access["assistant_action_context"]))
        self.assertEqual(read_result["items"], [])
        self.assertFalse(hasattr(
            self.manager._instances["accounting-manager"][1].services,
            "assistant_action_context"))

    def test_assistant_actions_deny_other_account_and_wrong_scope_resources(self):
        resource_a = self._register_ledger_resource(
            "acct-a", "accounting-manager.platform-billing", "platform_customer")
        self._register_ledger_resource(
            "acct-b", "accounting-manager.platform-billing", "platform_customer")
        broker = self._assistant_broker()
        with self.assertRaises((ActionDenied, ActionUnavailable)):
            broker.invoke("accounting-manager.receivables.list",
                {"status": "all", "limit": 10}, resource_id="res_unknown_account_b",
                idempotency_key="assistant-read-b-00000001")
        self.assertEqual(resource_a.account_id, "acct-a")
        self.identity.account_id = "acct-b"
        self.context = ClientContext("acct-b", "acct-b", False)
        with self.assertRaises(ActionDenied):
            broker.invoke("accounting-manager.receivables.list",
                {"status": "all", "limit": 10}, resource_id=resource_a.id,
                idempotency_key="assistant-read-b-00000002")

    def test_assistant_action_denies_service_id_rebinding(self):
        resource = self._register_ledger_resource(
            "acct-a", "accounting-manager.platform-billing", "platform_customer")
        self._bind_assistant_test_ledger(resource,
            FinancialScope("acct-a", LedgerScope.PLATFORM_CUSTOMER))
        foreign_service_id = "svc-acct-b-platform-billing"
        broker = self._assistant_broker(service_id_override=foreign_service_id)
        with self.assertRaises((ActionDenied, ActionUnavailable, PermissionError)):
            broker.invoke("accounting-manager.receivables.list",
                {"status": "all", "limit": 10}, resource_id=resource.id,
                idempotency_key="assistant-service-rebind-0001")
        self.assertEqual(resource.account_id, "acct-a")
        self.assertEqual(resource.service_id, "svc-acct-a-platform-billing")

    def test_assistant_action_policy_is_not_reused_for_tenant_books(self):
        broker = self._assistant_broker()
        action = broker.actions["accounting-manager.receivables.create"]
        tenant_action = replace(action, service="accounting-manager.tenant-books")
        policy, operation = self.resource_authorization._assistant_action_policy(tenant_action)
        self.assertIsNone(policy)
        self.assertIsNone(operation)

    def test_assistant_actions_fail_closed_on_permission_service_and_registry_revocation(self):
        resource = self._register_ledger_resource(
            "acct-a", "accounting-manager.platform-billing", "platform_customer")
        self._bind_assistant_test_ledger(resource,
            FinancialScope("acct-a", LedgerScope.PLATFORM_CUSTOMER))
        broker = self._assistant_broker()
        parameters = {"status": "all", "limit": 10}
        self.authorization.denied.add("accounting:read")
        with self.assertRaises((ActionDenied, ActionUnavailable)):
            broker.invoke("accounting-manager.receivables.list", parameters,
                resource_id=resource.id, idempotency_key="assistant-revoke-perm-0001")
        self.authorization.denied.clear()
        self.service_active["acct-a"] = False
        with self.assertRaises((ActionDenied, ActionUnavailable)):
            broker.invoke("accounting-manager.receivables.list", parameters,
                resource_id=resource.id, idempotency_key="assistant-revoke-service-001")
        self.service_active["acct-a"] = True
        self._revoke_ledger_resource(resource.id)
        with self.assertRaises(ActionDenied):
            broker.invoke("accounting-manager.receivables.list", parameters,
                resource_id=resource.id, idempotency_key="assistant-revoke-registry-001")

    def test_confirmed_assistant_write_uses_real_core_grant_and_durable_receipt(self):
        resource = self._register_ledger_resource(
            "acct-a", "accounting-manager.platform-billing", "platform_customer")
        scope = FinancialScope("acct-a", LedgerScope.PLATFORM_CUSTOMER)
        plugin = self.manager._instances["accounting-manager"][0]
        self._bind_assistant_test_ledger(resource, scope)
        self._superadmin_session()
        self.context = self.account_context("acct-a")
        plugin._database.add_party(scope, kind="customer", name="Synthetic customer",
            actor_ref="test:actor", party_id="customer-write")
        broker = self._assistant_broker()
        action = broker.actions["accounting-manager.receivables.create"]
        parameters = {"customer_id": "customer-write", "amount_minor": 12000,
            "currency": "EUR", "due_date": date.today().isoformat(),
            "description": "Synthetic confirmed write"}
        with self.app.test_request_context("/core/synthetic-action-confirm", method="POST"):
            session["standalone_gateway_binding"] = "synthetic-admin-session"
            session["standalone_session_version"] = 7
            principal = broker._principal()
            client = broker._context_for_action(action, principal)
            self.resource_authorization.issue_assistant_action_grant(
                action=action, account_id="acct-a", resource_id=resource.id,
                client_id=principal.client_id, family_id=principal.oauth_family_id,
                account_ids=principal.account_ids, oauth_scopes=principal.oauth_scopes,
                session_version=principal.session_version)
            ticket = broker.request_confirmation(action.id, parameters,
                resource_id=resource.id, idempotency_key="synthetic-confirmed-write-0001")
            self.assertIsNone(ticket.token)
            self.assertTrue(self.action_store.approve_pending(ticket.operation_id,
                approver_actor_id=principal.identity.subject_id,
                approver_session_version=principal.session_version))
            result = broker.execute_approved(ticket.operation_id)
            self.assertEqual(result["entry_id"], plugin._database.list_entries(scope)[0]["entry_id"])
            replay = broker.invoke(action.id, parameters, resource_id=resource.id,
                idempotency_key="synthetic-confirmed-write-0001")
            self.assertEqual(replay["status"], "completed")
            self.assertEqual(replay["operation_id"], ticket.operation_id)
            self.assertTrue(replay["replayed"])
            self.assertTrue(replay["result_digest"])
        rows = plugin._database.list_entries(scope)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["amount_minor"], 12000)
        self.assertEqual(rows[0]["currency"], "EUR")
        self.assertTrue(any(row["action"] == "entry.posted"
                            for row in plugin._database.audit_history(scope)))
        self.assertTrue(plugin._database.pending_events(scope))
        self.assertTrue(any(event == "assistant_action_executed"
                            for event, _fields in self.audit.events))

    def test_confirmed_assistant_write_is_stopped_by_core_grant_revocation(self):
        resource = self._register_ledger_resource(
            "acct-a", "accounting-manager.platform-billing", "platform_customer")
        scope = FinancialScope("acct-a", LedgerScope.PLATFORM_CUSTOMER)
        plugin = self.manager._instances["accounting-manager"][0]
        self._bind_assistant_test_ledger(resource, scope)
        plugin._database.add_party(scope, kind="customer", name="Synthetic customer",
            actor_ref="test:actor", party_id="customer-revocation")
        self._superadmin_session()
        self.context = self.account_context("acct-a")
        broker = self._assistant_broker()
        action = broker.actions["accounting-manager.receivables.create"]
        parameters = {"customer_id": "customer-revocation", "amount_minor": 12000,
            "currency": "EUR", "due_date": date.today().isoformat(),
            "description": "Synthetic revocation check"}
        with self.app.test_request_context("/core/synthetic-action-confirm", method="POST"):
            session["standalone_gateway_binding"] = "synthetic-admin-session"
            session["standalone_session_version"] = 7
            principal = broker._principal()
            broker._context_for_action(action, principal)
            self.resource_authorization.issue_assistant_action_grant(
                action=action, account_id="acct-a", resource_id=resource.id,
                client_id=principal.client_id, family_id=principal.oauth_family_id,
                account_ids=principal.account_ids, oauth_scopes=principal.oauth_scopes,
                session_version=principal.session_version)
            ticket = broker.request_confirmation(action.id, parameters,
                resource_id=resource.id, idempotency_key="synthetic-grant-revoke-0001")
            self.assertTrue(self.action_store.approve_pending(ticket.operation_id,
                approver_actor_id=principal.identity.subject_id,
                approver_session_version=principal.session_version))
            self.assertGreater(self.resource_authorization.revoke_assistant_action_family(
                actor_id=principal.identity.subject_id,
                session_version=principal.session_version,
                client_id=principal.client_id, family_id=principal.oauth_family_id), 0)
            with self.assertRaises(ActionDenied):
                broker.execute_approved(ticket.operation_id)
        self.assertEqual(plugin._database.list_entries(scope), [])
        self.assertEqual(plugin._database.pending_events(scope), [])
        self.assertFalse(any(row["action"] == "entry.posted"
                             for row in plugin._database.audit_history(scope)))

    def _superadmin_session(self):
        self.identity.role = "superadmin"
        with self.client.session_transaction() as cookie:
            cookie["standalone_gateway_binding"] = "synthetic-admin-session"
            cookie["standalone_session_version"] = 7

    def _provision_page(self, scope="tenant_books"):
        response = self.client.get(
            f"/dashboard/accounting/provision?account_id=acct-a&ledger_scope={scope}")
        self.assertEqual(response.status_code, 200)
        token = re.search(rb'name="csrf_token" value="([^\"]+)"', response.data).group(1).decode()
        key = re.search(rb'name="idempotency_key" value="([^\"]+)"', response.data).group(1).decode()
        return response, token, key

    def _provision_post(self, token, key, *, scope="tenant_books", **extra):
        data = {"csrf_token": token, "account_id": "acct-a", "ledger_scope": scope,
                "idempotency_key": key, "confirm_provision": "yes", **extra}
        return self.client.post("/dashboard/accounting/provision", data=data)

    def test_explicit_superadmin_provisioning_is_post_only_idempotent_and_role_scoped(self):
        self._superadmin_session()
        plugin_context = self.manager._instances["accounting-manager"][1]
        with patch.object(plugin_context.resources, "register",
                          wraps=plugin_context.resources.register) as register:
            page, token, key = self._provision_page()
            self.assertIn(b"unprovisioned", page.data)
            self.assertIn(b"Provisionar livro", page.data)
            self.assertEqual(register.call_count, 0)
            self.assertEqual(self.client.get(
                "/dashboard/accounting/provision?account_id=acct-a&ledger_scope=tenant_books").status_code, 200)
            self.assertEqual(register.call_count, 0)
            self.assertEqual([item["key"] for item in self.manager.menus],
                             ["accounting-manager.home"])
            response = self._provision_post(token, key)
            self.assertEqual(response.status_code, 303)
            self.assertEqual(register.call_count, 1)
            resource_count = self.registry._connect()
            try:
                self.assertEqual(resource_count.execute(
                    "SELECT COUNT(*) FROM core_resources WHERE account_id='acct-a' AND status='active'"
                ).fetchone()[0], 1)
            finally:
                resource_count.close()
            # Exact replay is safe and cannot mint another Registry incarnation.
            replay = self._provision_post(token, key)
            self.assertEqual(replay.status_code, 303)
            self.assertEqual(register.call_count, 1)
        binding = self.manager._instances["accounting-manager"][0]._existing_service().store.ledger_binding(
            FinancialScope("acct-a", LedgerScope.TENANT_BOOKS))
        self.assertEqual(binding["state"], "active")
        self.assertTrue(binding["resource_id"].startswith("res_"))

    def test_provisioning_recovers_core_success_local_commit_failure_with_same_tuple(self):
        self._superadmin_session()
        _page, token, key = self._provision_page()
        plugin, plugin_context = self.manager._instances["accounting-manager"]
        original_complete = plugin._existing_service().store.complete_ledger_provision
        with patch.object(plugin_context.resources, "register",
                          wraps=plugin_context.resources.register) as register:
            complete_attempts = 0
            def fail_first_completion(*args, **kwargs):
                nonlocal complete_attempts
                complete_attempts += 1
                if complete_attempts == 1:
                    raise RuntimeError("local commit interrupted")
                return original_complete(*args, **kwargs)
            with patch.object(plugin._existing_service().store, "complete_ledger_provision",
                               side_effect=fail_first_completion):
                first = self._provision_post(token, key)
                self.assertEqual(first.status_code, 303)
                scope = FinancialScope("acct-a", LedgerScope.TENANT_BOOKS)
                original_operation = plugin._existing_service().store.ledger_binding(scope)["operation_id"]
                pending_page = self.client.get(first.headers["Location"])
                self.assertEqual(pending_page.status_code, 200)
                self.assertIn(b"ready_to_bind", pending_page.data)
                saved_key = re.search(rb'name="idempotency_key" value="([^\"]+)"',
                                      pending_page.data).group(1).decode()
                self.assertEqual(saved_key, key)
                retry_token = re.search(rb'name="csrf_token" value="([^\"]+)"',
                                         pending_page.data).group(1).decode()
                retry = self._provision_post(retry_token, saved_key)
                self.assertEqual(retry.status_code, 303)
                self.assertEqual(register.call_count, 1)
        scope = FinancialScope("acct-a", LedgerScope.TENANT_BOOKS)
        binding = plugin._existing_service().store.ledger_binding(scope)
        self.assertEqual(binding["state"], "active")
        self.assertEqual(binding["operation_id"], original_operation)
        self.assertIsNone(plugin._existing_service().store.pending_ledger_provision(scope))

    def test_failed_or_revoked_registry_provisioning_stays_fail_closed(self):
        self._superadmin_session()
        _page, token, key = self._provision_page()
        plugin_context = self.manager._instances["accounting-manager"][1]
        with patch.object(plugin_context.resources, "register",
                          side_effect=RuntimeError("synthetic registry unavailable")) as register:
            failed = self._provision_post(token, key)
            self.assertEqual(failed.status_code, 303)
            page = self.client.get(failed.headers["Location"])
            self.assertIn(b"pending", page.data)
            self.assertNotIn(b'class="provision-form"', page.data)
            retry = self._provision_post(token, key)
            self.assertEqual(retry.status_code, 303)
            self.assertEqual(register.call_count, 1)
        self.assertEqual(self.client.get("/dashboard/accounting?account_id=acct-a").status_code, 403)

    def test_revoked_binding_cannot_be_reincarnated_by_setup_or_crafted_post(self):
        # A successfully bound resource that is later revoked cannot be
        # implicitly reincarnated by setup GET or a crafted POST.
        self._superadmin_session()
        _page, token, key = self._provision_page()
        successful = self._provision_post(token, key)
        self.assertEqual(successful.status_code, 303)
        scope = FinancialScope("acct-a", LedgerScope.TENANT_BOOKS)
        binding = self.manager._instances["accounting-manager"][0]._existing_service().store.ledger_binding(scope)
        self._revoke_ledger_resource(binding["resource_id"])
        page = self.client.get("/dashboard/accounting/provision?account_id=acct-a&ledger_scope=tenant_books")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"unavailable", page.data)
        self.assertNotIn(b'class="provision-form"', page.data)
        count = self.registry._connect()
        try:
            before = count.execute("SELECT COUNT(*) FROM core_resources WHERE account_id='acct-a'").fetchone()[0]
        finally:
            count.close()
        blocked = self._provision_post(token, key,
                                       confirm_new_incarnation="yes")
        self.assertEqual(blocked.status_code, 303)
        count = self.registry._connect()
        try:
            after = count.execute("SELECT COUNT(*) FROM core_resources WHERE account_id='acct-a'").fetchone()[0]
            self.assertEqual(after, before)
            self.assertEqual(count.execute(
                "SELECT COUNT(*) FROM core_resources WHERE account_id='acct-a' AND status='revoked'"
            ).fetchone()[0], 1)
        finally:
            count.close()

    def test_provision_idempotency_tuple_and_concurrent_operation_id(self):
        from concurrent.futures import ThreadPoolExecutor
        store = AccountingStore(self.storage_provider.for_plugin("accounting-manager"))
        scope = FinancialScope("acct-a", LedgerScope.TENANT_BOOKS)
        arguments = {"service_key": "accounting-manager.tenant-books",
                     "service_id": "svc-acct-a-tenant-books", "actor_ref": "principal:admin-a",
                     "idempotency_key": "ledger-concurrent-key-001"}
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _n: store.begin_ledger_provision(scope, **arguments), range(8)))
        operation_ids = {row["operation_id"] for row in results}
        self.assertEqual(len(operation_ids), 1)
        operation = next(iter(operation_ids))
        with ThreadPoolExecutor(max_workers=2) as pool:
            claims = list(pool.map(lambda _n: store.mark_registry_provision_attempt(scope, operation), range(2)))
        self.assertEqual(sorted(claims), [False, True])
        for changed in (
            {**arguments, "actor_ref": "principal:admin-b"},
            {**arguments, "service_key": "accounting-manager.platform-billing",
             "service_id": "svc-acct-a-platform-billing"},
            {**arguments, "new_incarnation": True},
        ):
            with self.subTest(changed=changed):
                with self.assertRaisesRegex(ValueError, "ledger_provision_idempotency_conflict"):
                    store.begin_ledger_provision(scope, **changed)
        with self.assertRaisesRegex(ValueError, "ledger_provision_idempotency_conflict"):
            store.begin_ledger_provision(FinancialScope("acct-b", LedgerScope.TENANT_BOOKS),
                **{**arguments, "service_id": "svc-acct-b-tenant-books"})
        concurrent_scope = FinancialScope("acct-b", LedgerScope.TENANT_BOOKS)
        def begin_with_key(key):
            try:
                result = store.begin_ledger_provision(concurrent_scope,
                    **{**arguments, "idempotency_key": key,
                       "service_id": "svc-acct-b-tenant-books"})
                return ("ok", result["operation_id"])
            except ValueError as exc:
                return ("error", str(exc))
        with ThreadPoolExecutor(max_workers=2) as pool:
            race = list(pool.map(begin_with_key,
                ("ledger-independent-key-002", "ledger-independent-key-003")))
        self.assertEqual(sum(result[0] == "ok" for result in race), 1)
        self.assertEqual(sum(result == ("error", "ledger_provision_in_progress")
                             for result in race), 1)
        self.assertEqual(len({result[1] for result in race if result[0] == "ok"}), 1)

    def tearDown(self):
        self.manager.shutdown()
        self.temp.cleanup()

    def _page_token(self, url="/dashboard/accounting"):
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        if match is None:
            response = self.client.get("/dashboard/accounting/revenue")
            match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode()

    def _initialize(self):
        token = self._page_token()
        return self.client.post("/dashboard/accounting/initialize",
                                data={"csrf_token": token})

    def _provision_client_ledgers(self, account_id="acct-a"):
        self._register_ledger_resource(account_id,
            "accounting-manager.tenant-books", "tenant_books")
        self._register_ledger_resource(account_id,
            "accounting-manager.platform-billing", "platform_customer")

    def _active_core_service_and_ledger(self, account_id="acct-a"):
        key = "accounting-manager.platform-billing"
        catalog = self.administration.create_service_catalog_entry(
            self.admin_actor, "Synthetic platform billing", "accounting",
            plugin_id="accounting-manager", service_key=key)
        service_id = self.administration.associate_catalog_service(
            self.admin_actor, account_id, catalog)
        self.administration.update_account_service(self.admin_actor, service_id,
            {"status": "active", "reference": "synthetic-test"})
        self.allowed_services[account_id] = [
            ({**row, "id": service_id} if row["service_key"] == key else row)
            for row in self.allowed_services[account_id]]
        resource = self._register_ledger_resource(account_id, key, "platform_customer")
        scope = FinancialScope(account_id, LedgerScope.PLATFORM_CUSTOMER)
        store = self.manager._instances["accounting-manager"][0]._existing_service().store
        binding = store.begin_ledger_provision(scope, service_key=key,
            service_id=service_id, actor_ref="synthetic-admin",
            idempotency_key="notification-ledger-" + account_id)
        store.complete_ledger_provision(scope, operation_id=binding["operation_id"],
            resource_id=resource.id, actor_ref="synthetic-admin")
        return scope, resource, service_id

    def _add_synthetic_billing_member(self, account_id="acct-a"):
        user_id = "synthetic-billing-recipient-" + account_id
        now = "2026-12-01T00:00:00+00:00"
        with closing(sqlite3.connect(self.admin_db_path)) as db:
            db.execute("INSERT INTO core_users(id,display_name,email,role,status,created_at,updated_at) "
                "VALUES(?,?,?,'client','active',?,?)",
                (user_id, "Synthetic Billing Contact", user_id + "@example.invalid", now, now))
            db.execute("INSERT INTO core_memberships(user_id,account_id,role,created_at) "
                "VALUES(?,?, 'member',?)", (user_id, account_id, now))
            package_id = db.execute("""SELECT package_id FROM core_account_packages
                WHERE account_id=? AND status='active' ORDER BY package_id LIMIT 1""",
                (account_id,)).fetchone()[0]
            db.execute("INSERT OR IGNORE INTO core_package_entitlements "
                "(package_id,package_version,capability,resource_type,created_at) "
                "VALUES(?,1,'accounting:read','*',?)", (package_id, now))
            db.commit()
        self.administration.grant_permission(self.admin_actor, user_id, account_id,
                                             "accounting:read")
        return user_id

    def _notification_dispatcher(self, mailer):
        notifications = NotificationStore(self.events)
        dispatcher = NotificationDispatcher(self.events, notifications,
            self.administration, mailer,
            policies={"accounting-manager":
                self.manager.sources["accounting-manager"].manifest.notification_events},
            active_plugins={"accounting-manager"},
            delivery_guards=self.manager.notification_delivery_guards,
            resource_registry=self.registry,
            active_plugin=lambda plugin: self.manager.states.get(plugin) == "enabled")
        return notifications, dispatcher

    def test_official_manifest_parser_and_source_lifecycle(self):
        parsed = manifest_from_mapping(load_manifest())
        self.assertEqual(parsed.version, "0.1.15")
        declared_operations = {item["id"]: (item.get("service"), item.get("operation"))
                               for item in load_manifest()["assistant_actions"]}
        handler_operations = {item["id"]: (item.get("service"), item.get("operation"))
                              for item in _ASSISTANT_ACTIONS}
        self.assertEqual(handler_operations, declared_operations)
        self.assertEqual({action["id"] for action in parsed.assistant_actions}, {
            "receivables.list", "receivables.aging", "billing.summary",
            "receivables.create", "receivables.reverse"})
        self.assertNotIn("payments.record", declared_operations)
        self.assertNotIn("payments.confirm_report", declared_operations)
        self.assertNotIn("payments.reject_report", declared_operations)
        plugin = self.manager._instances["accounting-manager"][0]
        for action_id in ("payments.record", "payments.confirm_report",
                          "payments.reject_report"):
            with self.assertRaises(KeyError):
                plugin._assistant_action_handler(action_id)
        self.assertEqual(parsed.services, ("accounting-manager.tenant-books",
                                           "accounting-manager.platform-billing"))
        self.assertEqual(parsed.resource_types[0]["id"], "financial-ledger")
        self.assertTrue(all(key.startswith("accounting-manager.")
                            for key in parsed.events))
        self.assertEqual(set(parsed.events), {
            "accounting-manager.revenue.recorded",
            "accounting-manager.expense.recorded",
            "accounting-manager.payment.received",
            "accounting-manager.billing.customer-notice"})
        self.assertEqual(len(parsed.notification_events), 1)
        self.assertEqual(parsed.notification_events[0]["channels"], ("in_app",))
        source = create_core_source(module_name="accounting_manager")
        self.assertEqual(source.resource_read_types, ("financial-ledger",))
        self.assertIn("core.platform_context", source.port_keys)
        self.assertEqual(source.platform_contexts, {})
        self.assertEqual(source.approved_assistant_actions, ())
        self.assertEqual(self.manager.states["accounting-manager"], "enabled")
        self.assertEqual(self.manager.menus[0]["key"], "accounting-manager.home")
        connection = self.storage_provider.for_plugin("accounting-manager").connect()
        try:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 13)
        finally:
            connection.close()

    def test_host_storage_is_used_without_path_configuration(self):
        handle = self.storage_provider.for_plugin("accounting-manager")
        connection = handle.connect()
        try:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 13)
            self.assertIsNotNone(connection.execute(
                "SELECT 1 FROM sqlite_master WHERE name='accounting_entries'").fetchone())
        finally:
            connection.close()
        self.assertFalse(hasattr(self.manager._instances["accounting-manager"][1],
                                 "database_path"))

    def test_ui_uses_real_core_csrf_and_records_entries_in_host_storage(self):
        self._provision_client_ledgers()
        self.assertEqual(self._initialize().status_code, 303)
        token = self._page_token()
        response = self.client.post("/dashboard/accounting/entries", data={
            "csrf_token": token, "kind": "revenue", "amount": "125,50",
            "currency": "EUR", "effective_date": "2026-12-01",
            "description": "Synthetic recurring revenue", "idempotency_key": "core-ui-entry-01",
        })
        self.assertEqual(response.status_code, 303)
        page = self.client.get("/dashboard/accounting/revenue?lang=en&start=2026-12-01&end=2026-12-31")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Synthetic recurring revenue", page.data)
        self.assertIn(b"125.50", page.data)
        self.assertTrue(any(event[0].startswith("accounting-manager.")
                            for event in self.audit.events))
        pending = self.events.pending()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["event_type"], "accounting-manager.revenue.recorded")
        self.assertNotIn("Synthetic recurring revenue", pending[0]["payload_json"])
        plugin_context = self.manager._instances["accounting-manager"][1]
        core_publisher = plugin_context.events
        event_payload = json.loads(pending[0]["payload_json"])
        with self.app.test_request_context("/dashboard/accounting"):
            first_id = core_publisher.publish(pending[0]["event_type"],
                idempotency_key=pending[0]["idempotency_key"],
                permission="accounting:manage", payload=event_payload)
            second_id = core_publisher.publish(pending[0]["event_type"],
                idempotency_key=pending[0]["idempotency_key"],
                permission="accounting:manage", payload=event_payload)
        self.assertEqual(first_id, second_id)
        self.assertEqual(self.events.pending(), pending)
        reopened_store = AccountingStore(self.storage_provider.for_plugin("accounting-manager"))
        self.assertEqual(reopened_store.migrate(), 13)
        durable = AccountingService(reopened_store).list_entries(
            FinancialScope("acct-a", LedgerScope.TENANT_BOOKS))
        self.assertEqual(len(durable), 1)

    def test_client_cannot_select_another_account_or_platform_internal_scope(self):
        self.assertEqual(self.client.get(
            "/dashboard/accounting?account_id=acct-b").status_code, 403)
        self.assertEqual(self.client.get(
            "/dashboard/accounting?ledger_scope=platform_internal").status_code, 403)
        self.assertEqual(self.client.get(
            "/dashboard/accounting/provision?account_id=acct-a").status_code, 403)

    def test_host_selected_account_b_books_do_not_show_account_a_entries(self):
        self._provision_client_ledgers()
        self._provision_client_ledgers("acct-b")
        self.assertEqual(self._initialize().status_code, 303)
        token = self._page_token("/dashboard/accounting/revenue")
        self.assertEqual(self.client.post("/dashboard/accounting/entries", data={
            "csrf_token": token, "kind": "revenue", "amount": "11,00",
            "currency": "EUR", "effective_date": "2026-11-30",
            "description": "Synthetic account A record", "idempotency_key": "account-a-ui-01",
        }).status_code, 303)
        self.identity.account_id = "acct-b"
        self.context = ClientContext("acct-b", "acct-b", False)
        page = self.client.get("/dashboard/accounting/revenue")
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(b"Synthetic account A record", page.data)
        self.assertEqual(self.client.get(
            "/dashboard/accounting/revenue?account_id=acct-a").status_code, 403)

    def test_superadmin_requires_core_account_context_and_resource_grant(self):
        self.identity.role = "superadmin"
        with self.client.session_transaction() as cookie:
            cookie["standalone_gateway_binding"] = "synthetic-admin-session"
            cookie["standalone_session_version"] = 7
        self._register_ledger_resource("acct-platform",
            "accounting-manager.tenant-books", "platform_internal")
        response = self.client.get(
            "/dashboard/accounting?ledger_scope=platform_internal")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b'value="acct-platform"', response.data)
        self.assertNotIn(b'value="acct-a"', response.data)
        self.assertIn(b'id="command-input"', response.data)
        self.assertIn(b'preferences.js', response.data)
        self.assertIn(b'name="ledger_scope" value="platform_internal"', response.data)
        self.assertIn(b'id="command-input"', response.data)
        self.assertTrue(any(event.endswith("financial_operation")
                            for event, _fields in self.audit.events))
        page = self.client.get(
            "/dashboard/accounting/revenue?ledger_scope=platform_internal")
        self._register_ledger_resource("acct-a",
            "accounting-manager.tenant-books", "tenant_books")
        self._register_ledger_resource("acct-a",
            "accounting-manager.platform-billing", "platform_customer")
        page = self.client.get(
            "/dashboard/accounting/revenue?ledger_scope=platform_internal")
        token = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
        initialized = self.client.post("/dashboard/accounting/initialize", data={
            "csrf_token": token, "ledger_scope": "platform_internal"})
        self.assertEqual(initialized.status_code, 303)
        self.assertNotIn("account_id=", initialized.headers["Location"])
        self.assertIn("ledger_scope=platform_internal", initialized.headers["Location"])
        self.identity.role = "client"

    def test_internal_scope_is_host_bound_and_rejects_browser_account_ids(self):
        self._superadmin_session()
        self._register_ledger_resource("acct-platform",
            "accounting-manager.tenant-books", "platform_internal")
        clean = self.client.get("/dashboard/accounting")
        self.assertEqual(clean.status_code, 200)
        self.assertIn(b"Finan\xc3\xa7as internas 47Flare", clean.data)
        self.assertEqual(self.client.get(
            "/dashboard/accounting?account_id=acct-a").status_code, 403)
        self.assertEqual(self.client.get(
            "/dashboard/accounting?account_id=acct-platform&ledger_scope=platform_internal").status_code, 403)
        self.identity.role = "client"
        self.identity.account_id = "acct-a"
        self.assertEqual(self.client.get(
            "/dashboard/accounting?ledger_scope=platform_internal").status_code, 403)
        self.assertEqual(self.client.get(
            "/dashboard/accounting?account_id=acct-platform&ledger_scope=platform_internal").status_code, 403)

    def test_superadmin_resource_grant_revocation_is_revalidated_by_core(self):
        self.identity.role = "superadmin"
        plugin_context = self.manager._instances["accounting-manager"][1]
        resource_auth = plugin_context.services.plugin_ports["core.resource_authorization"]
        with self.app.test_request_context("/dashboard/accounting", method="GET"):
            session["standalone_gateway_binding"] = "synthetic-admin-session"
            session["standalone_session_version"] = 7
            resource = self._register_ledger_resource(
                "acct-platform", "accounting-manager.tenant-books", "platform_internal")
            grant = resource_auth.authorize(account_id="acct-platform",
                resource_type="financial-ledger", resource_id=resource.id,
                operation="accounting.read",
                service_key="accounting-manager.tenant-books")
            self.assertTrue(resource_auth.revalidate(grant.authorization_ref,
                operation="accounting.read", resource_id=resource.id,
                service_key="accounting-manager.tenant-books",
                resource_type="financial-ledger"))
            self.assertTrue(resource_auth.revoke(grant.authorization_ref))
            self.assertFalse(resource_auth.revalidate(grant.authorization_ref,
                operation="accounting.read", resource_id=resource.id,
                service_key="accounting-manager.tenant-books",
                resource_type="financial-ledger"))
        self.identity.role = "client"

    def test_superadmin_resource_grant_revoked_before_finalizer_returns_deny(self):
        self.identity.role = "superadmin"
        with self.client.session_transaction() as cookie:
            cookie["standalone_gateway_binding"] = "synthetic-admin-session"
            cookie["standalone_session_version"] = 7
        plugin_context = self.manager._instances["accounting-manager"][1]
        resource_auth = plugin_context.services.plugin_ports["core.resource_authorization"]
        original_revalidate = resource_auth.revalidate

        def revoke_then_revalidate(authorization_ref, **scope):
            self.assertTrue(resource_auth.revoke(authorization_ref))
            return original_revalidate(authorization_ref, **scope)

        with patch.object(resource_auth, "revalidate", side_effect=revoke_then_revalidate):
            response = self.client.get(
                "/dashboard/accounting?account_id=acct-a&ledger_scope=platform_customer")
        self.assertEqual(response.status_code, 403)
        self.identity.role = "client"

    def test_resource_authorization_rejects_unknown_service_and_resource_type(self):
        self.identity.role = "superadmin"
        plugin_context = self.manager._instances["accounting-manager"][1]
        resource_auth = plugin_context.services.plugin_ports["core.resource_authorization"]
        with self.app.test_request_context("/dashboard/accounting", method="GET"):
            session["standalone_gateway_binding"] = "synthetic-admin-session"
            session["standalone_session_version"] = 7
            resource = self._register_ledger_resource(
                "acct-a", "accounting-manager.tenant-books", "tenant_books")
            with self.assertRaises(ResourceAuthorizationDenied):
                resource_auth.authorize(account_id="acct-a",
                    resource_type="financial-ledger", resource_id=resource.id,
                    operation="accounting.read",
                    service_key="accounting-manager.unknown")
            with self.assertRaises(ResourceAuthorizationDenied):
                resource_auth.authorize(account_id="acct-a",
                    resource_type="financial-ledger-unknown", resource_id=resource.id,
                    operation="accounting.read",
                    service_key="accounting-manager.tenant-books")
            grant = resource_auth.authorize(account_id="acct-a",
                resource_type="financial-ledger", resource_id=resource.id,
                operation="accounting.read",
                service_key="accounting-manager.tenant-books")
            self.assertFalse(resource_auth.revalidate(grant.authorization_ref,
                operation="accounting.read", resource_id=resource.id,
                service_key="accounting-manager.unknown",
                resource_type="financial-ledger"))
            self.assertFalse(resource_auth.revalidate(grant.authorization_ref,
                operation="accounting.read", resource_id=resource.id,
                service_key="accounting-manager.tenant-books",
                resource_type="financial-ledger-unknown"))
            resource_auth.revoke(grant.authorization_ref)
        self.identity.role = "client"

    def test_superadmin_resource_grant_cannot_be_reused_across_services(self):
        self.identity.role = "superadmin"
        plugin_context = self.manager._instances["accounting-manager"][1]
        resource_auth = plugin_context.services.plugin_ports["core.resource_authorization"]
        with self.app.test_request_context("/dashboard/accounting", method="GET"):
            session["standalone_gateway_binding"] = "synthetic-admin-session"
            session["standalone_session_version"] = 7
            resource = self._register_ledger_resource(
                "acct-a", "accounting-manager.tenant-books", "tenant_books")
            grant = resource_auth.authorize(account_id="acct-a",
                resource_type="financial-ledger", resource_id=resource.id,
                operation="accounting.read",
                service_key="accounting-manager.tenant-books")
            self.assertFalse(resource_auth.revalidate(grant.authorization_ref,
                operation="accounting.read", resource_id=resource.id,
                service_key="accounting-manager.platform-billing",
                resource_type="financial-ledger"))
            self.assertTrue(resource_auth.revalidate(grant.authorization_ref,
                operation="accounting.read", resource_id=resource.id,
                service_key="accounting-manager.tenant-books",
                resource_type="financial-ledger"))
            with self.assertRaises(ResourceAuthorizationDenied):
                resource_auth.authorize(account_id="acct-b",
                    resource_type="financial-ledger", resource_id=resource.id,
                    operation="accounting.read",
                    service_key="accounting-manager.tenant-books")
            resource_auth.revoke(grant.authorization_ref)
        self.identity.role = "client"

    def test_superadmin_can_use_both_host_approved_service_policies(self):
        self.identity.role = "superadmin"
        with self.client.session_transaction() as cookie:
            cookie["standalone_gateway_binding"] = "synthetic-admin-session"
            cookie["standalone_session_version"] = 7
        plugin_context = self.manager._instances["accounting-manager"][1]
        resource_auth = plugin_context.services.plugin_ports["core.resource_authorization"]
        with patch.object(resource_auth, "revalidate", wraps=resource_auth.revalidate) as revalidate:
            self._register_ledger_resource(
                "acct-a", "accounting-manager.tenant-books", "tenant_books")
            self._register_ledger_resource(
                "acct-a", "accounting-manager.platform-billing", "platform_customer")
            tenant_page = self.client.get(
                "/dashboard/accounting?account_id=acct-a&ledger_scope=tenant_books")
            self.assertEqual(tenant_page.status_code, 200)
            billing_page = self.client.get(
                "/dashboard/accounting?account_id=acct-a&ledger_scope=platform_customer")
            self.assertEqual(billing_page.status_code, 200)
        self.assertEqual([call.kwargs["service_key"] for call in revalidate.call_args_list], [
            "accounting-manager.tenant-books", "accounting-manager.platform-billing"])
        self.assertEqual([call.kwargs["resource_type"] for call in revalidate.call_args_list], [
            "financial-ledger", "financial-ledger"])
        self.assertIn(b'name="ledger_scope" value="platform_customer"', billing_page.data)
        self.identity.role = "client"

    def test_superadmin_account_context_permission_deny_fails_closed(self):
        self.identity.role = "superadmin"
        self.authorization.denied.add("admin:accounts:view")
        with self.client.session_transaction() as cookie:
            cookie["standalone_gateway_binding"] = "synthetic-admin-session"
            cookie["standalone_session_version"] = 7
        response = self.client.get(
            "/dashboard/accounting?ledger_scope=platform_internal")
        self.assertEqual(response.status_code, 403)
        self.assertIn(b"Acesso n\xc3\xa3o autorizado", response.data)
        self.assertIn(b'id="command-input"', response.data)
        self.identity.role = "client"

    def test_superadmin_event_is_delivered_by_declared_core_worker_task(self):
        from core.plugin_worker import _periodic_tasks
        from core.plugin_scheduler import PeriodicTask

        self.identity.role = "superadmin"
        with self.client.session_transaction() as cookie:
            cookie["standalone_gateway_binding"] = "synthetic-admin-session"
            cookie["standalone_session_version"] = 7
        self._register_ledger_resource(
            "acct-platform", "accounting-manager.tenant-books", "platform_internal")
        page = self.client.get(
            "/dashboard/accounting?ledger_scope=platform_internal")
        page = self.client.get(
            "/dashboard/accounting/revenue?ledger_scope=platform_internal")
        token = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
        response = self.client.post("/dashboard/accounting/entries", data={
            "csrf_token": token, "ledger_scope": "platform_internal", "kind": "expense",
            "amount": "45,00", "currency": "EUR", "effective_date": "2026-11-30",
            "description": "Synthetic worker expense", "idempotency_key": "worker-event-0001"})
        self.assertEqual(response.status_code, 303)
        plugin = self.manager._instances["accounting-manager"][0]
        self.assertEqual(len(plugin._existing_service().pending_events_all()), 1)
        self.assertEqual(self.events.pending(), ())
        worker_tasks = _periodic_tasks(self.manager)
        self.assertEqual(worker_tasks, (PeriodicTask(
            "accounting-manager", "deliver-domain-events", 60, 30),))
        self.assertEqual(self.manager.periodic_tasks[
            "accounting-manager:deliver-domain-events"](), 1)
        self.assertEqual(plugin._existing_service().pending_events_all(), [])
        core_events = self.events.pending()
        self.assertEqual(len(core_events), 1)
        self.assertEqual(core_events[0]["event_type"], "accounting-manager.expense.recorded")
        self.assertNotIn("45.00", core_events[0]["payload_json"])
        self.assertEqual(self.manager.periodic_tasks[
            "accounting-manager:deliver-domain-events"](), 0)
        self.assertEqual(self.events.pending(), core_events)
        self.identity.role = "client"

    def test_platform_customer_worker_event_revalidates_platform_billing_service(self):
        from core.plugin_worker import _periodic_tasks

        self._register_ledger_resource(
            "acct-a", "accounting-manager.tenant-books", "tenant_books")
        self._register_ledger_resource(
            "acct-a", "accounting-manager.platform-billing", "platform_customer")
        self.identity.role = "superadmin"
        with self.client.session_transaction() as cookie:
            cookie["standalone_gateway_binding"] = "synthetic-admin-session"
            cookie["standalone_session_version"] = 7
        token = self._page_token("/dashboard/accounting/revenue?account_id=acct-a&ledger_scope=platform_customer")
        response = self.client.post("/dashboard/accounting/entries", data={
            "csrf_token": token, "account_id": "acct-a", "ledger_scope": "platform_customer", "kind": "revenue",
            "amount": "25,00", "currency": "EUR", "effective_date": "2026-11-30",
            "description": "Synthetic billing event", "idempotency_key": "billing-event-01"})
        self.assertEqual(response.status_code, 303)
        plugin, _context = self.manager._instances["accounting-manager"]
        pending = plugin._existing_service().pending_events_all()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["service_id"], "svc-acct-a-platform-billing")
        task = self.manager.periodic_tasks["accounting-manager:deliver-domain-events"]
        self.assertEqual(task(), 1)
        self.assertIn(("acct-a", "svc-acct-a-platform-billing", "accounting-manager"),
                      self.event_service_checks)
        self.assertEqual(self.events.pending()[0]["event_type"],
                         "accounting-manager.revenue.recorded")
        self.assertEqual(task(), 0)
        token = self._page_token("/dashboard/accounting/revenue?account_id=acct-a&ledger_scope=platform_customer")
        response = self.client.post("/dashboard/accounting/entries", data={
            "csrf_token": token, "account_id": "acct-a", "ledger_scope": "platform_customer", "kind": "revenue",
            "amount": "30,00", "currency": "EUR", "effective_date": "2026-11-30",
            "description": "Synthetic revoked billing event", "idempotency_key": "billing-event-02"})
        self.assertEqual(response.status_code, 303)
        self.events.pending()
        self.service_active["acct-a"] = False
        self.assertEqual(task(), 0)
        retry_rows = plugin._existing_service().pending_events_all()
        self.assertEqual(len(retry_rows), 1)
        self.assertEqual(retry_rows[0]["attempt_count"], 1)

    def test_core_manager_rejects_csrf_and_permission_denies(self):
        self.assertEqual(self.client.post("/dashboard/accounting/initialize").status_code, 400)
        self.authorization.denied.add("accounting:read")
        self.assertEqual(self.client.get("/dashboard/accounting").status_code, 403)

    def test_reminder_settings_use_mc_shell_and_core_csrf(self):
        self._register_ledger_resource("acct-a", "accounting-manager.tenant-books", "tenant_books")
        page = self.client.get("/dashboard/accounting/settings?lang=en")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'class="dock"', page.data)
        self.assertIn(b'class="shell"', page.data)
        self.assertIn(b"Reminder policies", page.data)
        self.assertIn(b"awaiting Atlas approval", page.data)
        token = re.search(rb'name="csrf_token" value="([^\"]+)', page.data).group(1).decode()
        response = self.client.post("/dashboard/accounting/reminders", data={
            "csrf_token": token, "account_id": "acct-a", "ledger_scope": "tenant_books",
            "selector_type": "global", "selector_ref": "", "recipient_type": "admin",
            "days_offset": "5", "message": "Synthetic admin reminder",
        })
        self.assertEqual(response.status_code, 303)
        plugin = self.manager._instances["accounting-manager"][0]
        scope = FinancialScope("acct-a", LedgerScope.TENANT_BOOKS)
        policies = plugin._existing_service().reminder_policies(scope)
        self.assertEqual(len(policies), 1)
        self.assertEqual(policies[0]["days_offset"], 5)
        self.assertEqual(policies[0]["recipient_type"], "admin")
        self.assertFalse(policies[0]["enabled"])
        self.assertTrue(policies[0]["host_approval_pending"])
        denied_enable = self.client.post("/dashboard/accounting/reminders", data={
            "csrf_token": token, "account_id": "acct-a", "ledger_scope": "tenant_books",
            "selector_type": "global", "selector_ref": "", "recipient_type": "admin",
            "policy_id": policies[0]["policy_id"], "days_offset": "5", "enabled": "yes",
        })
        self.assertEqual(denied_enable.status_code, 400)
        no_csrf = self.client.post("/dashboard/accounting/reminders", data={
            "account_id": "acct-a", "ledger_scope": "tenant_books",
            "selector_type": "global", "recipient_type": "admin", "days_offset": "1",
        })
        self.assertIn(no_csrf.status_code, (400, 403))

    def test_accounting_stylesheet_uses_plugin_scoped_static_route(self):
        self._register_ledger_resource("acct-a", "accounting-manager.tenant-books", "tenant_books")
        page = self.client.get("/dashboard/accounting?lang=en")
        self.assertEqual(page.status_code, 200)
        match = re.search(rb'href="([^"]*accounting\.css[^"]*)"', page.data)
        self.assertIsNotNone(match)
        stylesheet_url = match.group(1).decode()
        self.assertEqual(stylesheet_url, "/dashboard/accounting/assets/accounting.css")
        stylesheet = self.client.get(stylesheet_url)
        try:
            self.assertEqual(stylesheet.status_code, 200)
            self.assertTrue(stylesheet.mimetype.startswith("text/css"))
            self.assertIn(b".am-tabs{display:flex", stylesheet.get_data())
            self.assertNotEqual(stylesheet_url, "/dashboard/static/accounting.css")
        finally:
            stylesheet.close()

    def test_manual_notice_publishes_to_core_and_guard_rechecks_payment_state(self):
        self._superadmin_session()
        resource = self._register_ledger_resource(
            "acct-a", "accounting-manager.platform-billing", "platform_customer")
        service_id = resource.service_id
        plugin, _plugin_context = self.manager._instances["accounting-manager"]
        scope = FinancialScope("acct-a", LedgerScope.PLATFORM_CUSTOMER)
        store = plugin._existing_service().store
        binding = store.begin_ledger_provision(scope,
            service_key="accounting-manager.platform-billing", service_id=service_id,
            actor_ref="synthetic-admin", idempotency_key="notice-bind-key-01")
        store.complete_ledger_provision(scope, operation_id=binding["operation_id"],
            resource_id=resource.id, actor_ref="synthetic-admin")
        service = plugin._existing_service()
        party = service.add_party(scope, kind="customer", name="Synthetic billed party",
                                  actor_ref="synthetic-admin")
        entry = service.post_entry(scope, kind="revenue", amount=Money(7000),
            effective_date=date(2026, 12, 1), due_date=date(2026, 12, 15),
            description="Synthetic manual notice invoice", actor_ref="synthetic-admin",
            idempotency_key="manual-notice-integration-entry", party_id=party,
            event_service_id=service_id)
        page = self.client.get("/dashboard/accounting?account_id=acct-a&ledger_scope=platform_customer")
        self.assertEqual(page.status_code, 200)
        token = re.search(rb'name="csrf_token" value="([^\"]+)', page.data).group(1).decode()
        response = self.client.post(f"/dashboard/accounting/notices/{entry}", data={
            "csrf_token": token, "account_id": "acct-a", "ledger_scope": "platform_customer",
            "recipient_type": "customer", "message": "Synthetic edited notice preview",
            "idempotency_key": "manual-notice-ui-key-01",
        })
        self.assertEqual(response.status_code, 303)
        self.assertIn("status=notice_prepared", response.headers["Location"])
        prepared_page = self.client.get(response.headers["Location"])
        self.assertEqual(prepared_page.status_code, 200)
        self.assertIn("Aviso preparado localmente".encode(), prepared_page.data)
        self.assertIn("aguarda processamento pelo worker".encode(), prepared_page.data)
        self.assertNotIn("Aviso colocado na fila do Core".encode(), prepared_page.data)
        self.assertNotIn("Notice queued in Core".encode(), prepared_page.data)
        local_notice = service.notice_history(scope, entry_id=entry)[0]
        self.assertEqual(local_notice["state"], "pending")
        service.mark_notice_attempt(scope, local_notice["notice_id"],
                                    error_code="service_inactive")
        diagnostic_page = self.client.get(
            "/dashboard/accounting/audit?account_id=acct-a&ledger_scope=platform_customer")
        self.assertIn("Tentativas".encode(), diagnostic_page.data)
        self.assertIn("service_inactive".encode(), diagnostic_page.data)
        self.assertRegex(diagnostic_page.data.decode(),
                         r"<td>1</td><td>service_inactive</td>")
        safe_diagnostics = plugin._notice_history_for_view([{
            "attempt_count": 2, "last_error_code": "unexpected_sensitive_text"}],
            is_superadmin=True)
        self.assertEqual(safe_diagnostics[0]["attempt_count"], 2)
        self.assertIsNone(safe_diagnostics[0]["last_error_code"])
        hidden_diagnostics = plugin._notice_history_for_view([{
            "attempt_count": 2, "last_error_code": "service_inactive"}],
            is_superadmin=False)
        self.assertIsNone(hidden_diagnostics[0]["attempt_count"])
        self.assertIsNone(hidden_diagnostics[0]["last_error_code"])
        admin_response = self.client.post(f"/dashboard/accounting/notices/{entry}", data={
            "csrf_token": token, "account_id": "acct-a", "ledger_scope": "platform_customer",
            "recipient_type": "admin", "message": "Synthetic admin reminder",
            "idempotency_key": "manual-admin-notice-forbidden",
        })
        self.assertEqual(admin_response.status_code, 400)
        self.identity.role = "client"
        self.identity.account_id = "acct-a"
        client_view = self.client.get(
            "/dashboard/accounting?account_id=acct-a&ledger_scope=platform_customer")
        self.assertEqual(client_view.status_code, 200)
        self.assertNotIn("Tentativas".encode(), client_view.data)
        self.assertNotIn("service_inactive".encode(), client_view.data)
        self.identity.role = "superadmin"
        self.identity.account_id = None
        self.assertEqual(service.outstanding(scope, as_of=date(2026, 12, 1))[0]["outstanding_minor"], 7000)
        # The client-view request above may publish the independent revenue
        # domain event; the worker's remaining unit here is the notice itself.
        self.assertEqual(plugin.flush_domain_events(), 1)
        pending = self.events.pending(event_types=(
            "accounting-manager.billing.customer-notice",
            "accounting-manager.billing.admin-alert",
            "accounting-manager.books.admin-alert"))
        self.assertEqual(len(pending), 1)
        history = service.notice_history(scope, entry_id=entry)
        self.assertEqual(history[0]["state"], "enqueued")
        self.assertEqual(history[0]["message"], "Synthetic edited notice preview")
        self.assertEqual(history[0]["core_event_id"], pending[0]["event_id"])
        self.assertEqual(history[0]["registry_resource_id"], resource.id)
        admin_history = self.client.get(
            "/dashboard/accounting/audit?account_id=acct-a&ledger_scope=platform_customer")
        self.assertRegex(admin_history.data.decode(), r"<td>2</td><td>—</td>")
        accepted_view = self.client.get(
            "/dashboard/accounting?account_id=acct-a&ledger_scope=platform_customer")
        self.assertIn("Na fila do Core".encode(), accepted_view.data)
        self.assertNotIn("service_inactive".encode(), accepted_view.data)
        policy = next(dict(item) for item in self.manager.sources["accounting-manager"].manifest.notification_events
                      if item["event"] == pending[0]["event_type"])
        plugin_context = self.manager._instances["accounting-manager"][1]
        dispatcher = NotificationDispatcher(self.events, NotificationStore(self.events),
            self.administration, None, policies={"accounting-manager":
                self.manager.sources["accounting-manager"].manifest.notification_events},
            active_plugins={"accounting-manager"},
            delivery_guards=self.manager.notification_delivery_guards,
            resource_registry=self.registry,
            active_plugin=lambda plugin: self.manager.states.get(plugin) == "enabled")
        core_event = dict(pending[0])
        self.assertEqual(dispatcher._check_eligibility(policy, core_event,
            plugin_id="accounting-manager"), (True, "eligible"))
        service.record_payment(scope, party_id=party, amount=Money(3500),
            effective_date=date(2026, 12, 1), actor_ref="synthetic-admin",
            idempotency_key="notice-partial-payment-1", allocations={entry: 3500})
        self.assertEqual(dispatcher._check_eligibility(policy, core_event,
            plugin_id="accounting-manager"), (True, "eligible"))
        service.record_payment(scope, party_id=party, amount=Money(3500),
            effective_date=date(2026, 12, 1), actor_ref="synthetic-admin",
            idempotency_key="notice-final-payment-1", allocations={entry: 3500})
        self.assertEqual(dispatcher._check_eligibility(policy, core_event,
            plugin_id="accounting-manager"), (False, "resource_closed"))
        self.identity.role = "client"
        self.identity.account_id = "acct-a"
        with self.app.test_request_context("/dashboard/accounting"):
            status = plugin_context.events.notification_status(pending[0]["event_id"])
        self.assertEqual(status["state"], "pending")
        self.assertTrue(service.record_notice_core_status(scope, history[0]["notice_id"], status))
        self.assertEqual(service.notice_history(scope, entry_id=entry)[0]["core_status"], "pending")
        localized = self.client.get(
            "/dashboard/accounting?ledger_scope=platform_customer&lang=pt")
        self.assertEqual(localized.status_code, 200)
        self.assertIn("Pendente".encode(), localized.data)

    def test_synthetic_validation_is_customer_in_app_only_and_admin_rules_stay_disabled(self):
        self._superadmin_session()
        scope, _resource, service_id = self._active_core_service_and_ledger()
        customer_user = self._add_synthetic_billing_member()
        plugin = self.manager._instances["accounting-manager"][0]
        service = plugin._existing_service()
        today = date.today()
        self.assertEqual(service.seed_default_reminder_policies(
            scope, actor_ref="synthetic-admin"), 2)
        self.assertEqual(service.queue_due_reminders(scope, service_id=service_id,
            as_of=today), 0, "suggested reminder rules start disabled")
        for policy in service.reminder_policies(scope):
            if policy["recipient_type"] == "admin":
                self.assertTrue(policy["host_approval_pending"])
                with self.assertRaisesRegex(ValueError, "awaits host approval"):
                    service.save_reminder_policy(scope, selector_type="global", selector_ref=None,
                        recipient_type="admin", days_offset=policy["days_offset"],
                        enabled=True, actor_ref="synthetic-admin", policy_id=policy["policy_id"])
                continue
            service.save_reminder_policy(scope, selector_type="global", selector_ref=None,
                recipient_type="customer", days_offset=policy["days_offset"],
                enabled=True, actor_ref="synthetic-admin", policy_id=policy["policy_id"])
        customer = service.add_party(scope, kind="customer", name="Synthetic customer",
                                     actor_ref="synthetic-admin")
        customer_entry = service.post_entry(scope, kind="revenue", amount=Money(10000),
            effective_date=today, due_date=today.fromordinal(today.toordinal() + 10),
            description="Synthetic D-10 renewal", actor_ref="synthetic-admin",
            idempotency_key="notice-d10-entry-001", party_id=customer,
            event_service_id=service_id)
        admin_entry = service.post_entry(scope, kind="revenue", amount=Money(8000),
            effective_date=today, due_date=today.fromordinal(today.toordinal() + 3),
            description="Synthetic D-3 renewal", actor_ref="synthetic-admin",
            idempotency_key="notice-d3-entry-001", party_id=customer,
            event_service_id=service_id)
        service.record_payment(scope, party_id=customer, amount=Money(2500),
            effective_date=today, actor_ref="synthetic-admin",
            idempotency_key="notice-partial-before-delivery", allocations={customer_entry: 2500})
        self.assertEqual(service.queue_due_reminders(scope, service_id=service_id,
            as_of=today), 1)
        notices = service.notice_history(scope)
        customer_notice = next(row for row in notices if row["entry_id"] == customer_entry)
        self.assertFalse(any(row["entry_id"] == admin_entry for row in notices),
                         "D-3 admin reminder must not be queued before host approval")
        self.assertEqual((customer_notice["recipient_type"], customer_notice["days_delta"]),
                         ("customer", 10))
        self.assertIn("10 dias", customer_notice["message"])
        self.assertEqual(plugin.flush_domain_events(), 3)
        self.assertEqual(plugin.flush_domain_events(), 0)

        class CaptureMailer:
            def __init__(self): self.calls = []
            def send_notification(self, **kwargs):
                self.calls.append(kwargs)
                return SimpleNamespace(state="accepted", error_code=None)

        mailer = CaptureMailer()
        notifications, dispatcher = self._notification_dispatcher(mailer)
        notifications.set_preference(customer_user, "acct-a", "accounting-manager",
            "accounting-manager.billing.customer-notice", "in_app", True)
        result = dispatcher.run_once(now=__import__("time").time() + 60)
        self.assertEqual(result.events_processed, 1)
        self.assertEqual(mailer.calls, [], "candidate declares no email channel")
        self.assertEqual(len(notifications.list_for_user(customer_user, "acct-a")), 1)
        self.assertEqual(len(notifications.list_for_admin(self.admin_user_id)), 0)
        self.assertEqual(plugin.flush_domain_events(), 0)
        again = dispatcher.run_once(now=__import__("time").time() + 120)
        self.assertEqual((again.events_processed, again.deliveries_attempted), (0, 0))
        self.assertEqual(len(mailer.calls), 0)

    def test_notice_suppressed_by_core_after_due_date_change_or_registry_revocation(self):
        self._superadmin_session()
        scope, resource, service_id = self._active_core_service_and_ledger()
        plugin = self.manager._instances["accounting-manager"][0]
        service = plugin._existing_service()
        today = date.today()
        party = service.add_party(scope, kind="customer", name="Synthetic suppressed customer",
                                  actor_ref="synthetic-admin")

        class CaptureMailer:
            def __init__(self): self.calls = []
            def send_notification(self, **kwargs):
                self.calls.append(kwargs)
                return SimpleNamespace(state="accepted", error_code=None)

        mailer = CaptureMailer()
        notifications, dispatcher = self._notification_dispatcher(mailer)
        errors = []
        for suffix in ("date", "registry"):
            entry = service.post_entry(scope, kind="revenue", amount=Money(5000),
                effective_date=today, due_date=today.fromordinal(today.toordinal() + 3),
                description="Synthetic suppression test", actor_ref="synthetic-admin",
                idempotency_key="notice-suppress-" + suffix, party_id=party,
                event_service_id=service_id)
            service.queue_manual_notice(scope, entry_id=entry, recipient_type="customer",
                message="Synthetic reminder", as_of=today, service_id=service_id,
                idempotency_key="manual-suppress-" + suffix, actor_ref="synthetic-admin")
            self.assertEqual(plugin.flush_domain_events(), 2)
            if suffix == "date":
                with service.store.transaction() as db:
                    db.execute("UPDATE accounting_entries SET due_date=? WHERE tenant_account_id=? "
                        "AND ledger_scope=? AND entry_id=?",
                        (today.fromordinal(today.toordinal() + 4).isoformat(),
                         scope.tenant_account_id, scope.ledger_scope.value, entry))
                dispatcher.run_once()
                with self.events._db() as db:
                    row = db.execute("SELECT last_error FROM plugin_event_outbox "
                        "WHERE event_type='accounting-manager.billing.customer-notice' "
                        "ORDER BY created_at LIMIT 1").fetchone()
                errors.append(row["last_error"])
            else:
                self._revoke_ledger_resource(resource.id)
                dispatcher.run_once()
                with self.events._db() as db:
                    row = db.execute("SELECT last_error FROM plugin_event_outbox "
                        "WHERE event_type='accounting-manager.billing.customer-notice' "
                        "ORDER BY created_at DESC LIMIT 1").fetchone()
                errors.append(row["last_error"])
        self.assertEqual(errors, ["notification_suppressed_resource_changed",
                                  "notification_suppressed_resource_unavailable"])
        self.assertEqual(notifications.list_for_admin(self.admin_user_id), ())
        self.assertEqual(mailer.calls, [])

    def test_settlement_before_core_delivery_and_email_channel_is_absent(self):
        self._superadmin_session()
        scope, _resource, service_id = self._active_core_service_and_ledger()
        customer_user = self._add_synthetic_billing_member()
        plugin = self.manager._instances["accounting-manager"][0]
        service = plugin._existing_service()
        today = date.today()
        party = service.add_party(scope, kind="customer", name="Synthetic delivery customer",
                                  actor_ref="synthetic-admin")
        settled_entry = service.post_entry(scope, kind="revenue", amount=Money(4000),
            effective_date=today, due_date=today, description="Synthetic settled before dispatch",
            actor_ref="synthetic-admin", idempotency_key="notice-settled-before-dispatch",
            party_id=party, event_service_id=service_id)
        failed_entry = service.post_entry(scope, kind="revenue", amount=Money(6000),
            effective_date=today, due_date=today.fromordinal(today.toordinal() + 2),
            description="Synthetic email failure", actor_ref="synthetic-admin",
            idempotency_key="notice-email-failure-entry", party_id=party,
            event_service_id=service_id)
        settled_notice = service.queue_manual_notice(scope, entry_id=settled_entry,
            recipient_type="customer", message="Synthetic settled reminder", as_of=today,
            service_id=service_id, idempotency_key="manual-settled-before-dispatch",
            actor_ref="synthetic-admin")
        failed_notice = service.queue_manual_notice(scope, entry_id=failed_entry,
            recipient_type="customer", message="Synthetic captured delivery failure", as_of=today,
            service_id=service_id, idempotency_key="manual-email-failure",
            actor_ref="synthetic-admin")
        self.assertEqual(plugin.flush_domain_events(), 4)
        service.record_payment(scope, party_id=party, amount=Money(4000),
            effective_date=today, actor_ref="synthetic-admin",
            idempotency_key="settle-before-core-dispatch", allocations={settled_entry: 4000})

        class RejectingCaptureMailer:
            def __init__(self): self.calls = []
            def send_notification(self, **kwargs):
                self.calls.append(kwargs)
                return SimpleNamespace(state="permanent", error_code="synthetic_reject")

        mailer = RejectingCaptureMailer()
        notifications, dispatcher = self._notification_dispatcher(mailer)
        notifications.set_preference(customer_user, "acct-a", "accounting-manager",
            "accounting-manager.billing.customer-notice", "in_app", True)
        dispatcher.run_once(now=__import__("time").time() + 60)
        self.assertEqual(mailer.calls, [], "email is not a declared channel in this candidate")
        self.assertEqual(len(notifications.list_for_user(customer_user, "acct-a")), 1)
        with self.events._db() as db:
            event_rows = [dict(row) for row in db.execute(
                "SELECT event_id,status,last_error,payload_json FROM plugin_event_outbox "
                "WHERE event_type='accounting-manager.billing.customer-notice'").fetchall()]
        by_ref = {json.loads(row["payload_json"])["notification_ref"]: row
                  for row in event_rows}
        self.assertEqual(by_ref[settled_notice]["last_error"],
                         "notification_suppressed_resource_closed")
        self.assertIn(by_ref[failed_notice]["status"], ("accepted", "delivered"))
        self.identity.role = "client"
        self.identity.account_id = "acct-a"
        self.context = ClientContext("acct-a", "acct-a")
        plugin_context = self.manager._instances["accounting-manager"][1]
        with self.app.test_request_context("/dashboard/accounting"):
            status = plugin_context.events.notification_status(by_ref[failed_notice]["event_id"])
        self.assertIn(status["state"], ("accepted", "delivered"))
        self.assertTrue(service.record_notice_core_status(scope, failed_notice, status))
        latest = next(row for row in service.notice_history(scope)
                      if row["notice_id"] == failed_notice)
        self.assertEqual(latest["core_status"], "accepted")
        self.assertEqual(json.loads(latest["core_channels_json"]), {"in_app": "accepted"})

    def test_service_and_entitlement_revocations_fail_closed(self):
        self.allowed_services["acct-a"] = []
        self.assertIn(self.client.get("/dashboard/accounting").status_code, (403, 503))
        self.allowed_services["acct-a"] = [
            self._service("acct-a", "accounting-manager.tenant-books"),
            self._service("acct-a", "accounting-manager.platform-billing")]
        self.entitlement_active["acct-a"] = False
        self.assertEqual(self.client.get("/dashboard/accounting").status_code, 403)

    def test_customer_billing_projection_and_csv_exclude_internal_costs(self):
        self._provision_client_ledgers()
        self.assertEqual(self._initialize().status_code, 303)
        plugin = self.manager._instances["accounting-manager"][0]
        scope = FinancialScope("acct-a", LedgerScope.PLATFORM_CUSTOMER)
        service = plugin._existing_service()
        service.post_entry(scope, kind="revenue", amount=Money(12000),
            effective_date=date.today(), due_date=date.today(),
            description="Synthetic customer invoice", actor_ref="synthetic",
            idempotency_key="synthetic-billing-01")
        internal_scope = FinancialScope("acct-a", LedgerScope.PLATFORM_INTERNAL)
        service.post_entry(internal_scope, kind="expense", amount=Money(7000),
            effective_date=date.today(), description="Internal supplier cost canary",
            actor_ref="synthetic", idempotency_key="synthetic-cost-01")
        page = self.client.get("/dashboard/accounting?ledger_scope=platform_customer")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Synthetic customer invoice", page.data)
        self.assertNotIn(b"Internal supplier cost canary", page.data)
        self.assertNotIn(b"rentabilidade", page.data.lower())
        self.assertNotIn(b"profitability", page.data.lower())
        self.assertNotIn(b"margem operacional", page.data.lower())
        csv_response = self.client.get("/dashboard/accounting/export.csv?ledger_scope=platform_customer")
        self.assertEqual(csv_response.status_code, 200)
        self.assertNotIn(b"expense_minor", csv_response.data)
        self.assertNotIn(b"Internal supplier cost canary", csv_response.data)
        self.assertIn(b"outstanding_minor", csv_response.data)
        self.assertEqual(self.client.get("/dashboard/accounting/expenses?ledger_scope=platform_customer").status_code,
                         404)

    def test_customer_payment_report_waits_for_superadmin_confirmation(self):
        self._provision_client_ledgers()
        plugin = self.manager._instances["accounting-manager"][0]
        scope = FinancialScope("acct-a", LedgerScope.PLATFORM_CUSTOMER)
        service = plugin._existing_service()
        party_id = service.add_party(scope, kind="customer", name="Synthetic customer",
                                     actor_ref="synthetic-admin")
        invoice_id = service.post_entry(scope, kind="revenue", amount=Money(9200),
            effective_date=date.today(), description="Synthetic platform invoice",
            actor_ref="synthetic-admin", idempotency_key="report-ui-invoice-01",
            party_id=party_id, due_date=date.today())
        token = self._page_token(
            "/dashboard/accounting?account_id=acct-a&ledger_scope=platform_customer")
        client_response = self.client.post("/dashboard/accounting/payment-reports", data={
            "csrf_token": token, "account_id": "acct-a", "ledger_scope": "platform_customer",
            "invoice_entry_id": invoice_id, "amount": "42,00", "currency": "EUR",
            "reported_date": date.today().isoformat(), "payment_method": "bank_transfer",
            "payment_reference": "SYNTH-CLIENT-REF", "idempotency_key": "payment-report-ui-01",
        })
        self.assertEqual(client_response.status_code, 303)
        self.assertEqual(len(service.payment_reports(scope)), 1)
        self.assertEqual(service.outstanding(scope, as_of=date.today())[0]["outstanding_minor"], 9200)
        self.assertEqual(len([row for row in service.list_entries(scope) if row["kind"] == "payment"]), 0)
        client_page = self.client.get("/dashboard/accounting?ledger_scope=platform_customer")
        self.assertEqual(client_page.status_code, 200)
        self.assertIn(b"SYNTH-CLIENT-REF", client_page.data)
        self.assertIn(b"n\xc3\xa3o liquida a cobran\xc3\xa7a", client_page.data)
        self.assertNotIn(b"platform_internal", client_page.data)

        self._superadmin_session()
        admin_page = self.client.get(
            "/dashboard/accounting/payments?account_id=acct-a&ledger_scope=platform_customer")
        self.assertEqual(admin_page.status_code, 200)
        self.assertIn(b"SYNTH-CLIENT-REF", admin_page.data)
        token = re.search(rb'name="csrf_token" value="([^\"]+)"', admin_page.data).group(1).decode()
        confirmed = self.client.post(
            f"/dashboard/accounting/payment-reports/{service.payment_reports(scope)[0]['report_id']}/confirm",
            data={"csrf_token": token, "account_id": "acct-a", "ledger_scope": "platform_customer"})
        self.assertEqual(confirmed.status_code, 303)
        remaining = service.outstanding(scope, as_of=date.today())
        self.assertEqual(remaining[0]["outstanding_minor"], 5000)
        payments = [row for row in service.list_entries(scope) if row["kind"] == "payment"]
        self.assertEqual(len(payments), 1)
        self.assertEqual(payments[0]["amount_minor"], 4200)

    def test_activation_fails_without_host_owned_storage_and_never_falls_back(self):
        from core.contracts import CoreServices
        from core.plugins import PluginFatalError, PluginManager

        app = Flask("accounting-missing-host-storage")
        app.secret_key = secrets.token_bytes(32)
        audit = _Audit()
        services = CoreServices(identity=self.identity,
            authorization=self.authorization, audit=audit)
        manager = PluginManager(app, services,
            trusted_plugins={"accounting-manager"}, csrf_protector=SessionCSRF())
        manager.discover((create_core_source(module_name="accounting_manager"),))
        with self.assertRaises(PluginFatalError):
            manager.activate(("accounting-manager",))
        self.assertFalse(list(Path(self.temp.name).rglob("accounting.sqlite3")))

    def test_each_required_host_port_is_mandatory_at_activation(self):
        from core.contracts import CoreServices
        from core.plugins import PluginFatalError, PluginManager

        for missing in ("core.plugin_storage", "core.account_context",
                        "core.service_entitlements", "core.resource_authorization",
                        "core.events"):
            with self.subTest(missing=missing):
                ports = dict(self.core_services.plugin_ports)
                ports.pop(missing)
                services = CoreServices(identity=self.identity,
                    authorization=self.authorization, audit=self.audit,
                    client_context=lambda: self.context, plugin_ports=ports,
                    resource_registry=self.registry)
                app = Flask("missing-port-test")
                app.secret_key = secrets.token_bytes(32)
                manager = PluginManager(app, services,
                    trusted_plugins={"accounting-manager"}, csrf_protector=SessionCSRF())
                manager.discover((create_core_source(module_name="accounting_manager",
                    platform_contexts={"accounting-manager.tenant-books": "acct-platform"}),))
                with self.assertRaises(PluginFatalError):
                    manager.activate(("accounting-manager",))


if __name__ == "__main__":
    unittest.main()
