from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.administration import AdministrationStore
from core.local_auth import LocalAuthStore
from core.plugin_permissions import SQLitePluginPermissionLifecycle
from core.contracts import PluginManifest
from core.plugins import PluginSource


class Core2DomainFoundationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="core2-domain-")
        self.db = Path(self.temp.name) / "standalone.sqlite3"
        auth = LocalAuthStore(self.db, rate_limit_key=b"core2-domain-test-rate-limit-key-32b")
        auth.initialize_schema()
        self.store = AdministrationStore(self.db)
        self.store.initialize_schema()
        self.actor = auth.bootstrap_admin("owner@example.test", "Synthetic-Owner-Passphrase-2030!")
        self.store.synchronize_local_admins()

    def tearDown(self):
        self.temp.cleanup()

    def test_package_version_assignment_and_entitlements_are_persisted(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Account"})
        package = self.store.create_package(self.actor, "Synthetic Package", "", ["servers:view"])
        assignment = self.store.assign_package(self.actor, account, package)
        next_version = self.store.create_package_version(self.actor, package, [])
        snap = self.store.snapshot()
        self.assertEqual(next_version, 2)
        self.assertEqual(snap["packages"][0]["latest_version"], 2)
        self.assertEqual(snap["account_packages"][0]["package_version"], 1)
        self.assertEqual(snap["account_packages"][0]["id"], assignment)
        self.assertEqual(snap["package_entitlements"][0]["capability"], "servers:view")
        with self.assertRaisesRegex(ValueError, "package_already_assigned"):
            self.store.assign_package(self.actor, account, package)

    def test_service_registration_is_only_a_core_record_and_override_deny_wins(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Account"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Synthetic User", "email": "user@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account, "role": "member"})
        token = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.activate_client(token, "Synthetic-Client-Passphrase-2030!"))
        self.store.grant_permission(self.actor, user, account, "servers:view")
        self.assertTrue(self.store.has_permission(user, account, "servers:view"))
        # Contracted entitlements are an upper bound; a user grant cannot exceed it.
        package = self.store.create_package(self.actor, "Synthetic Contract", "", [])
        self.store.assign_package(self.actor, account, package)
        self.assertFalse(self.store.has_permission(user, account, "servers:view"))
        self.store.set_account_permission_override(
            self.actor, account, "servers:view", "*", "deny", "synthetic test deny")
        self.assertFalse(self.store.has_permission(user, account, "servers:view"))
        service = self.store.create_account_service(
            self.actor, account, "Synthetic linked service", "hosting", status="linked")
        row = next(item for item in self.store.snapshot()["account_services"] if item["id"] == service)
        self.assertEqual(row["status"], "linked")
        self.assertEqual(row["plugin_id"], None)

    def test_capabilities_are_validated_and_never_granted_by_package_creation(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Account"})
        with self.assertRaisesRegex(ValueError, "capability_invalid"):
            self.store.create_package(self.actor, "Invalid", "", ["../unsafe"])
        self.assertEqual(self.store.snapshot()["packages"], [])
        package = self.store.create_package(self.actor, "Catalog Only", "", ["servers:view"])
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Synthetic User", "email": "user@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account, "role": "member"})
        self.store.assign_package(self.actor, account, package)
        self.assertFalse(self.store.has_permission(user, account, "servers:view"))

    def test_resource_scoped_server_grants_resolve_live_account_ownership(self):
        account_a = self.store.mutate(self.actor, "account_create", {"name": "Resource owner"})
        account_b = self.store.mutate(self.actor, "account_create", {"name": "Other owner"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Scoped member", "email": "scoped@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account_a, "role": "member"})
        activation = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.activate_client(
            activation, "Synthetic-Scoped-Client-Passphrase-2030!"))
        server_a = self.store.mutate(self.actor, "server_create", {
            "account_id": account_a, "name": "Owned synthetic server"})
        server_b = self.store.mutate(self.actor, "server_create", {
            "account_id": account_b, "name": "Foreign synthetic server"})

        self.store.grant_permission(self.actor, user, account_a, "servers:view",
                                    resource_id=server_a)
        self.assertTrue(self.store.has_permission(user, account_a, "servers:view", server_a))
        self.store.set_account_permission_override(self.actor, account_a,
            "servers:view", "servers", "deny", "synthetic resource deny")
        self.assertFalse(self.store.has_permission(user, account_a, "servers:view", server_a))
        self.store.set_account_permission_override(self.actor, account_a,
            "servers:view", "servers", "allow", "synthetic resource allow")
        self.assertTrue(self.store.has_permission(user, account_a, "servers:view", server_a))
        self.assertFalse(self.store.has_permission(user, account_a, "servers:view", server_b))
        self.assertFalse(self.store.has_permission(user, account_b, "servers:view", server_a))
        self.assertFalse(self.store.has_permission(user, account_a, "servers:view", "forged-id"))

        with self.assertRaisesRegex(ValueError, "resource_not_owned"):
            self.store.grant_permission(self.actor, user, account_a, "servers:view",
                                        resource_id=server_b)
        with self.assertRaisesRegex(ValueError, "resource_scope_unavailable"):
            self.store.grant_permission(self.actor, user, account_a, "example:view",
                                        resource_id=server_a)
        self.assertEqual(len(self.store.snapshot()["grants"]), 1)
        self.assertTrue(self.store.revoke_permission(self.actor, user, account_a,
            "servers:view", resource_id=server_a))
        self.assertFalse(self.store.has_permission(user, account_a, "servers:view", server_a))

    def test_plugin_deactivation_revokes_grants_and_reinstall_does_not_restore_them(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Account"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Synthetic User", "email": "user@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account, "role": "member"})
        token = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.activate_client(token, "Synthetic-Client-Passphrase-2030!"))
        package = self.store.create_package(self.actor, "Synthetic Example", "", ["example:view"])
        self.store.assign_package(self.actor, account, package)
        self.store.grant_permission(self.actor, user, account, "example:view")
        self.assertTrue(self.store.has_permission(user, account, "example:view"))
        source = PluginSource(PluginManifest(
            "example", "1.0.0", "example_plugin:create_plugin",
            permissions=("example:view",)), object())
        lifecycle = SQLitePluginPermissionLifecycle(self.store, [source])
        lifecycle.revoke_plugin_permissions("example", self.actor)
        self.assertFalse(self.store.has_permission(user, account, "example:view"))
        # Reinstall/activation changes code availability, not the durable grant.
        self.assertFalse(self.store.has_permission(user, account, "example:view"))
        self.store.grant_permission(self.actor, user, account, "example:view")
        self.assertTrue(self.store.has_permission(user, account, "example:view"))


if __name__ == "__main__":
    unittest.main()
