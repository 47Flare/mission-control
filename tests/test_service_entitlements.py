from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.account_context import SuperadminAccountContextResolver
from core.administration import AdministrationStore
from core.contracts import (AuthorizationDecision, ClientContext, CoreServices,
                            Identity, PluginManifest)
from core.local_auth import LocalAuthStore
from core.plugins import PluginManager, PluginSource
from core.csrf import SessionCSRF
from core.service_entitlements import (AccountServiceEntitlements,
                                      ServiceEntitlementsDenied,
                                      _AssistantActionEntitlementContext,
                                      _assistant_action_entitlement_scope,
                                      normalize_service_limits)


class _Identity:
    def current_identity(self):
        return Identity("admin", None, "superadmin")


class _Authorization:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.requests = []

    def authorize(self, request):
        self.requests.append(request)
        return AuthorizationDecision(self.allowed)


class _Audit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields):
        self.events.append((event, fields))


class _ScopedProvider:
    def __init__(self):
        self.scopes = []

    def for_plugin(self, plugin_id, permissions):
        self.scopes.append((plugin_id, tuple(permissions)))
        return object()


class ServiceEntitlementsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="service-limits-")
        self.db = Path(self.temp.name) / "core.sqlite3"
        auth = LocalAuthStore(self.db, rate_limit_key=b"service-limits-test-key-32-bytes!!")
        auth.initialize_schema()
        self.store = AdministrationStore(self.db)
        self.store.initialize_schema()
        self.actor = auth.bootstrap_admin("owner@example.test", "Synthetic-Owner-Passphrase-2030!")
        self.store.synchronize_local_admins()
        self.account = self.store.mutate(self.actor, "account_create", {"name": "Limits Test"})

    def tearDown(self):
        self.temp.cleanup()

    def test_package_limits_are_validated_versioned_and_read_conservatively(self):
        limits = {"maily.email": {
            "mailboxes": {"value": 25, "unit": "count"},
            "storage": {"value": 1073741824, "unit": "bytes"},
        }}
        package = self.store.create_package(self.actor, "Limits", "", [],
                                             service_limits=limits)
        self.store.assign_package(self.actor, self.account, package)
        self.assertEqual(self.store.service_limits_for_account(
            self.account, "maily.email"), limits["maily.email"])
        self.store.create_package_version(self.actor, package, [], service_limits={
            "maily.email": {"mailboxes": {"value": 20, "unit": "count"}}})
        # Account assignments remain pinned to the original immutable version.
        self.assertEqual(self.store.service_limits_for_account(
            self.account, "maily.email")["mailboxes"]["value"], 25)
        self.assertEqual(self.store.snapshot()["packages"][0]["latest_service_limits"], {
            "maily.email": {"mailboxes": {"value": 20, "unit": "count"}}})
        extra = self.store.create_package(self.actor, "Lower Limits", "", [],
            service_limits={"maily.email": {
                "mailboxes": {"value": 10, "unit": "count"}}})
        assignment = self.store.assign_package(self.actor, self.account, extra)
        self.assertEqual(self.store.service_limits_for_account(
            self.account, "maily.email")["mailboxes"]["value"], 10)
        self.store.update_package_assignment_status(self.actor, assignment, "suspended")
        self.assertEqual(self.store.service_limits_for_account(
            self.account, "maily.email")["mailboxes"]["value"], 25)

    def test_invalid_or_conflicting_package_limits_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "service_limits_invalid"):
            normalize_service_limits({"maily.email": {"storage": {"value": True, "unit": "bytes"}}})
        with self.assertRaisesRegex(ValueError, "service_limits_invalid"):
            normalize_service_limits({"maily.email": {"storage": {"value": -1, "unit": "bytes"}}})

    def test_scoped_reader_revalidates_account_service_and_permission(self):
        identity, authorization, audit = _Identity(), _Authorization(), _Audit()
        account_context = lambda account_id: ClientContext(account_id, account_id, True)
        host = AccountServiceEntitlements(
            self.store, identity, authorization, lambda: None, account_context,
            lambda account_id, service_key, plugin_id: "svc_test",
            audit=audit)
        view = host.for_plugin("maily", ("maily:read",))
        context = account_context(self.account)
        self.assertEqual(view.limits_for_service(
            "maily.email", permission="maily:read", context=context), {})
        self.assertEqual(authorization.requests[-1].resource_id, "svc_test")
        self.assertEqual(audit.events[-1][0], "plugin.service_entitlements.read")
        with self.assertRaises(ServiceEntitlementsDenied):
            view.limits_for_service("maily.email", permission="admin:accounts:view", context=context)

        authorization.allowed = False
        with self.assertRaisesRegex(ServiceEntitlementsDenied, "permission_denied"):
            view.limits_for_service("maily.email", permission="maily:read", context=context)

        no_service = AccountServiceEntitlements(
            self.store, identity, _Authorization(), lambda: None, account_context,
            lambda account_id, service_key, plugin_id: None)
        with self.assertRaisesRegex(ServiceEntitlementsDenied, "service_not_active"):
            no_service.for_plugin("maily", ("maily:read",)).limits_for_service(
                "maily.email", permission="maily:read", context=context)

    def test_oauth_action_context_reads_limits_without_browser_session(self):
        account = self.account
        service_key = "maily.email"
        package = self.store.create_package(self.actor, "OAuth limits", "", [],
            service_limits={service_key: {
                "mailboxes": {"value": 4, "unit": "count"},
                "storage": {"value": 2048, "unit": "bytes"},
            }})
        self.store.assign_package(self.actor, account, package)
        audit = _Audit()
        checks = []
        host = AccountServiceEntitlements(
            self.store, identity=type("NoBrowserIdentity", (), {
                "current_identity": lambda _self: None})(),
            authorization=_Authorization(False), client_context=lambda: None,
            account_context_resolver=lambda _account: None,
            service_id_resolver=lambda account_id, key, plugin_id: (
                "svc-oauth-test" if account_id == account and key == service_key
                and plugin_id == "maily" else None), audit=audit)
        view = host.for_plugin("maily", ("maily:read", "maily:write"))
        context = ClientContext(account, account, True)
        action_context = _AssistantActionEntitlementContext(
            plugin_id="maily", action_id="maily.mailboxes.list",
            service_key=service_key, permission="maily:read", client=context,
            authorize_permission=lambda permission, service_id: (
                checks.append((permission, service_id)) or permission == "maily:read"
                and service_id == "svc-oauth-test"))

        with _assistant_action_entitlement_scope(action_context):
            limits = view.limits_for_service(
                service_key, permission="maily:read", context=context)
        self.assertEqual(limits["mailboxes"]["value"], 4)
        self.assertEqual(limits["storage"]["value"], 2048)
        self.assertEqual(checks, [("maily:read", "svc-oauth-test")])
        self.assertEqual(audit.events[-1][1]["source"], "oauth_assistant_action")

        with _assistant_action_entitlement_scope(action_context):
            with self.assertRaisesRegex(ServiceEntitlementsDenied, "action_context_mismatch"):
                view.limits_for_service(
                    "other-service.mailbox", permission="maily:read", context=context)
            with self.assertRaisesRegex(ServiceEntitlementsDenied, "authorization_unavailable"):
                view.limits_for_service(
                    service_key, permission="maily:write", context=context)
            other_account = ClientContext("synthetic-account-b", "synthetic-account-b", True)
            with self.assertRaisesRegex(ServiceEntitlementsDenied, "action_context_mismatch"):
                view.limits_for_service(
                    service_key, permission="maily:read", context=other_account)

    def test_oauth_action_entitlement_rejects_revoked_or_unavailable_authority(self):
        context = ClientContext(self.account, self.account, True)
        host = AccountServiceEntitlements(
            self.store, identity=type("NoBrowserIdentity", (), {
                "current_identity": lambda _self: None})(),
            authorization=_Authorization(False), client_context=lambda: None,
            account_context_resolver=lambda _account: None,
            service_id_resolver=lambda *_args: "svc-oauth-test")
        view = host.for_plugin("maily", ("maily:read",))
        action_context = _AssistantActionEntitlementContext(
            plugin_id="maily", action_id="maily.mailboxes.list",
            service_key="maily.email", permission="maily:read", client=context,
            authorize_permission=lambda _permission, _service_id: False)
        with _assistant_action_entitlement_scope(action_context):
            with self.assertRaisesRegex(ServiceEntitlementsDenied, "authorization_unavailable"):
                view.limits_for_service(
                    "maily.email", permission="maily:read", context=context)

    def test_plugin_manager_scopes_port_to_manifest_permissions(self):
        from flask import Flask

        provider = _ScopedProvider()
        captured = []

        class Consumer:
            def register(self, plugin_context):
                captured.append(plugin_context.services.plugin_ports["core.service_entitlements"])

            def initialize(self, _plugin_context):
                return None

            def shutdown(self, _plugin_context):
                return None

        manifest = PluginManifest("maily", "1.0.0", "maily:create_plugin",
                                  permissions=("maily:read",))
        services = CoreServices(
            identity=_Identity(), authorization=_Authorization(), audit=_Audit(),
            plugin_ports={"core.service_entitlements": provider})
        manager = PluginManager(Flask("service-entitlements-scope"), services,
                                trusted_plugins=("maily",), csrf_protector=SessionCSRF())
        manager.discover((PluginSource(manifest, Consumer,
                                       port_keys=("core.service_entitlements",)),))
        manager.activate(("maily",))
        self.assertEqual(provider.scopes, [("maily", ("maily:read",))])
        self.assertEqual(len(captured), 1)


if __name__ == "__main__":
    unittest.main()
