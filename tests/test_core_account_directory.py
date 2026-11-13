import unittest
from flask import Flask

from core.account_directory import SuperadminAccountDirectory
from core.contracts import (AuthorizationDecision, CoreServices, Identity,
                            PluginManifest)
from core.csrf import SessionCSRF
from core.plugins import PluginManager, PluginSource


class Host:
    def __init__(self):
        self.role = "superadmin"
        self.allowed = True

    def current_identity(self):
        return Identity("admin-1", None, self.role)

    def authorize(self, request):
        return AuthorizationDecision(self.allowed)


class AccountDirectoryTests(unittest.TestCase):
    def test_lists_only_minimal_active_projection_for_superadmin(self):
        host = Host()
        directory = SuperadminAccountDirectory(
            host, host, lambda: ({"id": "acct-a", "name": "A", "status": "active"},))
        rows = directory.for_plugin("sample").list_active()
        self.assertEqual(rows, ({"id": "acct-a", "name": "A"},))

    def test_client_and_unauthorized_superadmin_are_denied(self):
        host = Host()
        listing = SuperadminAccountDirectory(host, host, lambda: ()).for_plugin("sample")
        host.role = "client"
        with self.assertRaises(PermissionError):
            listing.list_active()
        host.role = "superadmin"
        host.allowed = False
        with self.assertRaises(PermissionError):
            listing.list_active()

    def test_plugin_manager_injects_account_directory_only_when_allowlisted(self):
        host = Host()
        capability = SuperadminAccountDirectory(host, host,
            lambda: ({"id": "acct-a", "name": "A"},))
        services = CoreServices(identity=host, authorization=host, audit=host,
                                plugin_ports={"core.account_directory": capability})

        class Reader:
            def __init__(self): self.value = None
            def register(self, context):
                port = context.services.plugin_ports.get("core.account_directory")
                self.value = port.list_active() if port else None
            def initialize(self, _context): pass
            def shutdown(self, _context): pass

        reader = Reader()
        source = PluginSource(PluginManifest("sample", "1.0.0", "sample:create_plugin"),
                              lambda: reader, port_keys=("core.account_directory",))
        manager = PluginManager(Flask("account-directory"), services,
                                trusted_plugins=("sample",), csrf_protector=SessionCSRF())
        manager.discover((source,))
        manager.activate(("sample",))
        self.assertEqual(reader.value, ({"id": "acct-a", "name": "A"},))

        denied_reader = Reader()
        denied = PluginManager(Flask("account-directory-denied"), services,
                               trusted_plugins=("sample",), csrf_protector=SessionCSRF())
        denied.discover((PluginSource(source.manifest, lambda: denied_reader),))
        denied.activate(("sample",))
        self.assertIsNone(denied_reader.value)


if __name__ == "__main__":
    unittest.main()
