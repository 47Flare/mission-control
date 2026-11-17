import unittest
from flask import Flask

from core.account_directory import SuperadminAccountDirectory
from core.contracts import (AuthorizationDecision, AuthorizationRequest,
                            ClientContext, CoreServices, Identity, PluginManifest)
from core.csrf import SessionCSRF
from core.local_auth import _LocalAuthorization
from core.plugins import PluginManager, PluginSource


class Host:
    def __init__(self):
        self.role = "superadmin"
        self.allowed = True
        self.account = "acct-a"
        self.accounts = {"acct-a": {"id": "acct-a", "name": "A"},
                         "acct-b": {"id": "acct-b", "name": "B"}}
        self.events = []

    def current_identity(self):
        return Identity("admin-1" if self.role == "superadmin" else "client-1",
                        None if self.role == "superadmin" else self.account,
                        self.role)

    def authorize(self, request):
        return AuthorizationDecision(self.allowed)

    def current_context(self):
        if self.role != "client" or self.account not in self.accounts:
            return None
        return ClientContext(self.account, self.account)

    def admin_context(self, account_id):
        if self.role != "superadmin" or not self.allowed or account_id not in self.accounts:
            return None
        return ClientContext(account_id, account_id, delegated=True)

    def list_active(self):
        return tuple(self.accounts.values())

    def active(self, account_id):
        return account_id in self.accounts

    def emit(self, event, fields):
        self.events.append((event, fields))

    def directory(self):
        return SuperadminAccountDirectory(
            self, self, self.list_active, resolve_admin_context=self.admin_context,
            client_context=self.current_context, account_is_active=self.active,
            audit=self)


class AccountDirectoryTests(unittest.TestCase):
    def test_standalone_superadmin_authorization_accepts_scoped_admin_permissions(self):
        identity = Identity("admin-1", None, "superadmin", True)

        class IdentityService:
            def current_identity(self):
                return identity

        authorization = _LocalAuthorization(IdentityService())
        decision = authorization.authorize(AuthorizationRequest(
            identity=identity, permission="admin:accounts:view"))
        self.assertTrue(decision.allowed)
        denied = authorization.authorize(AuthorizationRequest(
            identity=identity, permission="admin:accounts:unknown:bad!"))
        self.assertFalse(denied.allowed)

    def test_standalone_superadmin_authorization_accepts_canonical_plugin_permissions(self):
        identity = Identity("admin-1", None, "superadmin", True)

        class IdentityService:
            def current_identity(self):
                return identity

        authorization = _LocalAuthorization(IdentityService())
        self.assertFalse(authorization.authorize(AuthorizationRequest(
            identity=identity, permission="ticker:manage")).allowed)
        permissions = {"ticker:manage", "servers-manager:inventory:view"}
        authorization._set_plugin_permission_provider(lambda: permissions)
        self.assertTrue(authorization.authorize(AuthorizationRequest(
            identity=identity, permission="ticker:manage")).allowed)
        self.assertTrue(authorization.authorize(AuthorizationRequest(
            identity=identity, permission="servers-manager:inventory:view")).allowed)
        permissions.remove("ticker:manage")
        self.assertFalse(authorization.authorize(AuthorizationRequest(
            identity=identity, permission="ticker:manage")).allowed)
        self.assertFalse(authorization.authorize(AuthorizationRequest(
            identity=identity, permission="ticker:invalid permission")).allowed)

    def test_superadmin_lists_minimal_active_projection_and_resolves(self):
        host = Host()
        listing = host.directory().for_plugin("sample", ("sample:manage",))
        self.assertEqual(listing.list_active(), (
            {"id": "acct-a", "name": "A"}, {"id": "acct-b", "name": "B"}))
        self.assertEqual(listing.resolve("acct-b"),
                         ClientContext("acct-b", "acct-b", delegated=True))
        self.assertTrue(host.events)
        self.assertFalse(listing.exists("missing"))

    def test_client_can_only_resolve_selected_authorized_account(self):
        host = Host()
        host.role = "client"
        listing = host.directory().for_plugin("sample", ("sample:view",))
        self.assertEqual(listing.selected(permission="sample:view"),
                         ClientContext("acct-a", "acct-a"))
        self.assertTrue(listing.exists("acct-a", permission="sample:view"))
        self.assertFalse(listing.exists("acct-b", permission="sample:view"))
        with self.assertRaises(PermissionError):
            listing.selected(permission="other:view")
        host.allowed = False
        self.assertIsNone(listing.selected(permission="sample:view"))
        with self.assertRaises(PermissionError):
            listing.list_active()

    def test_manager_injects_directory_only_for_host_allowlisted_plugin(self):
        host = Host()
        host.role = "client"
        capability = host.directory()
        services = CoreServices(identity=host, authorization=host, audit=host,
                                client_context=host.current_context,
                                plugin_ports={"core.account_directory": capability})

        class Reader:
            def __init__(self): self.value = None
            def register(self, context):
                port = context.services.plugin_ports.get("core.account_directory")
                self.value = port.selected(permission="sample:view") if port else None
            def initialize(self, _context): pass
            def shutdown(self, _context): pass

        manifest = PluginManifest("sample", "1.0.0", "sample:create_plugin",
                                  permissions=("sample:view",))
        reader = Reader()
        source = PluginSource(manifest, lambda: reader,
                              port_keys=("core.account_directory",))
        manager = PluginManager(Flask("account-directory"), services,
                                trusted_plugins=("sample",), csrf_protector=SessionCSRF())
        manager.discover((source,))
        manager.activate(("sample",))
        self.assertEqual(reader.value, ClientContext("acct-a", "acct-a"))

        denied_reader = Reader()
        denied = PluginManager(Flask("account-directory-denied"), services,
                               trusted_plugins=("sample",), csrf_protector=SessionCSRF())
        denied.discover((PluginSource(manifest, lambda: denied_reader),))
        denied.activate(("sample",))
        self.assertIsNone(denied_reader.value)


if __name__ == "__main__":
    unittest.main()
