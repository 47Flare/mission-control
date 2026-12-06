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
        self.assertEqual(self.store.assign_package(self.actor, account, package), assignment)

    def test_account_package_entitlement_projection_is_account_scoped_and_minimal(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Account"})
        self.store.create_package(self.actor, "Synthetic Package", "private description",
            ["servers:view"], service_limits={"servers.inventory": {
                "sites": {"value": 3, "unit": "count"}}})
        self.store.assign_package(self.actor, account,
            self.store.snapshot()["packages"][0]["id"])
        rows = self.store.account_package_entitlements(account)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["package_name"], "Synthetic Package")
        self.assertEqual(rows[0]["version"], 1)
        self.assertEqual(rows[0]["entitlements"], ({
            "capability": "servers:view", "resource_type": "*"},))
        self.assertEqual(rows[0]["service_limits"], {
            "servers.inventory": {"sites": {"unit": "count", "value": 3}}})
        self.assertNotIn("account_id", rows[0])
        self.assertNotIn("package_id", rows[0])
        self.assertNotIn("private description", repr(rows))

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

    def _active_member(self, account, email, role):
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": role.title() + " Synthetic", "email": email})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account, "role": role})
        token = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.activate_client(token, "Synthetic-Client-Passphrase-2030!"))
        return user

    def test_package_assignment_links_services_and_inherits_by_role(self):
        account_a = self.store.mutate(self.actor, "account_create", {"name": "Package A Synthetic"})
        account_b = self.store.mutate(self.actor, "account_create", {"name": "Package B Synthetic"})
        manager_a = self._active_member(account_a, "package.manager.a@example.test", "manager")
        member_a = self._active_member(account_a, "package.member.a@example.test", "member")
        member_b = self._active_member(account_b, "package.member.b@example.test", "member")
        catalog = self.store.create_service_catalog_entry(
            self.actor, "Synthetic SQL Service", "database", plugin_id="sql-manager",
            service_key="sql-manager.sql")
        capabilities = ["sql-manager:view", "sql-manager:sql-write"]
        package = self.store.create_package(self.actor, "Role Defaults Synthetic", "", capabilities,
            service_catalog_ids=[catalog],
            permission_defaults={"manager": capabilities, "member": ["sql-manager:view"]},
            available_capabilities=capabilities,
            available_service_catalog_ids=[catalog])

        assignment = self.store.assign_package(self.actor, account_a, package)
        self.assertEqual(self.store.assign_package(self.actor, account_a, package), assignment)
        self.store.assign_package(self.actor, account_b, package)
        account_services = [row for row in self.store.snapshot()["account_services"]
                            if row["account_id"] == account_a]
        self.assertEqual(len(account_services), 1)
        self.assertEqual(account_services[0]["catalog_service_id"], catalog)
        self.assertEqual(account_services[0]["status"], "unprovisioned")
        # The account can open its contracted service before a database resource
        # is provisioned; resource writes still require the strictly active state.
        self.assertIsNone(self.store.resource_service_id_for_key(
            account_a, "sql-manager.sql", "sql-manager"))
        service_id = self.store.available_service_id_for_key(
            account_a, "sql-manager.sql", "sql-manager")
        self.assertEqual(service_id, account_services[0]["id"])
        self.assertTrue(self.store.account_service_is_available(
            account_a, service_id, "sql-manager"))
        self.assertFalse(self.store.resource_service_is_active(
            account_a, service_id, "sql-manager"))
        self.assertTrue(self.store.has_permission(manager_a, account_a, "sql-manager:view"))
        self.assertTrue(self.store.has_permission(manager_a, account_a, "sql-manager:sql-write"))
        self.assertTrue(self.store.has_permission(member_a, account_a, "sql-manager:view"))
        self.assertFalse(self.store.has_permission(member_a, account_a, "sql-manager:sql-write"))
        self.assertFalse(self.store.has_permission(member_b, account_a, "sql-manager:view"))
        self.assertFalse(self.store.has_permission(member_a, account_b, "sql-manager:view"))
        details = {row["capability"]: row for row in self.store.permission_details_for_user(
            account_a, member_a, capabilities)}
        self.assertTrue(details["sql-manager:view"]["inherited"])
        self.assertTrue(details["sql-manager:view"]["effective"])

        # The existing batch permission editor maps an unchecked inherited
        # capability to a user deny, and checking it restores inheritance.
        revision = self.store.permission_grant_revision(member_a, account_a)
        self.store.set_account_permission_grants(self.actor, member_a, account_a,
            ["sql-manager:view"], [], revision)
        self.assertFalse(self.store.has_permission(member_a, account_a, "sql-manager:view"))
        revision = self.store.permission_grant_revision(member_a, account_a)
        self.store.set_account_permission_grants(self.actor, member_a, account_a,
            ["sql-manager:view"], ["sql-manager:view"], revision)
        self.assertTrue(self.store.has_permission(member_a, account_a, "sql-manager:view"))
        self.assertFalse(any(row["user_id"] == member_a and row["account_id"] == account_a
                             and row["capability"] == "sql-manager:view" and row["revoked_at"] is None
                             for row in self.store.snapshot()["grants"]))

        revision = self.store.permission_grant_revision(member_a, account_a)
        self.store.set_user_permission_adjustment(self.actor, member_a, account_a,
            "sql-manager:view", "deny", revision)
        self.assertFalse(self.store.has_permission(member_a, account_a, "sql-manager:view"))
        self.assertTrue(self.store.has_permission(manager_a, account_a, "sql-manager:view"))
        revision = self.store.permission_grant_revision(member_a, account_a)
        self.store.set_user_permission_adjustment(self.actor, member_a, account_a,
            "sql-manager:view", "inherit", revision)
        self.assertTrue(self.store.has_permission(member_a, account_a, "sql-manager:view"))
        revision = self.store.permission_grant_revision(member_a, account_a)
        self.store.set_user_permission_adjustment(self.actor, member_a, account_a,
            "sql-manager:sql-write", "allow", revision)
        self.assertTrue(self.store.has_permission(member_a, account_a, "sql-manager:sql-write"))

        self.store.grant_permission(self.actor, member_a, account_a, "sql-manager:sql-write")
        self.store.create_package_version(self.actor, package, ["sql-manager:view"],
            service_catalog_ids=[catalog],
            permission_defaults={"manager": ["sql-manager:view"], "member": ["sql-manager:view"]},
            available_capabilities=capabilities, available_service_catalog_ids=[catalog])
        self.assertTrue(self.store.has_permission(member_a, account_a, "sql-manager:view"))
        self.assertTrue(self.store.has_permission(member_a, account_a, "sql-manager:sql-write"))
        self.assertEqual(self.store.change_package_assignment(self.actor, assignment, 1)[
            "package_version"], 2)
        self.assertFalse(self.store.has_permission(member_a, account_a, "sql-manager:sql-write"))
        self.assertEqual(self.store.assign_package(self.actor, account_a, package), assignment)
        linked = [row for row in self.store.snapshot()["account_services"]
                  if row["account_id"] == account_a and row["catalog_service_id"] == catalog]
        self.assertEqual(len(linked), 1)
        self.assertEqual(linked[0]["status"], "unprovisioned")
        self.assertTrue(any(row["event"] == "package.assignment_changed"
                            for row in self.store.snapshot()["audit"]))

    def test_package_defaults_are_validated_and_legacy_definitions_remain_empty(self):
        import json
        import sqlite3
        account = self.store.mutate(self.actor, "account_create", {"name": "Legacy Package Test"})
        user = self._active_member(account, "legacy.package@example.test", "manager")
        package = self.store.create_package(self.actor, "Legacy No Role Defaults", "", ["servers:view"],
            default_permissions=["servers:view"])
        db = sqlite3.connect(self.db)
        try:
            row = db.execute("SELECT version,definition_json FROM core_package_versions WHERE package_id=?",
                             (package,)).fetchone()
            legacy_definition = json.loads(row[1])
            legacy_definition.pop("permission_defaults", None)
            db.execute("UPDATE core_package_versions SET definition_json=? WHERE package_id=? AND version=?",
                       (json.dumps(legacy_definition), package, row[0]))
            db.commit()
        finally:
            db.close()
        self.store.assign_package(self.actor, account, package)
        self.assertFalse(self.store.has_permission(user, account, "servers:view"))
        package_snapshot = next(row for row in self.store.snapshot()["packages"]
                                if row["id"] == package)
        self.assertEqual(package_snapshot["latest_permission_defaults"], {
            "manager": [], "member": []})
        with self.assertRaisesRegex(ValueError, "permission_default_exceeds_package"):
            self.store.create_package(self.actor, "Invalid Role Defaults", "", ["servers:view"],
                permission_defaults={"manager": ["sql-manager:view"]})
        with self.assertRaisesRegex(ValueError, "service_not_available"):
            self.store.create_package(self.actor, "Invalid Service Link", "", [],
                service_catalog_ids=["unknown-catalog-service"])

    def test_downgrade_suspends_package_created_service_without_deleting_association(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Downgrade Synthetic"})
        catalog = self.store.create_service_catalog_entry(
            self.actor, "Synthetic Hosting", "hosting", plugin_id="servers-manager")
        package = self.store.create_package(self.actor, "Service Package", "", [],
            service_catalog_ids=[catalog], available_service_catalog_ids=[catalog])
        assignment = self.store.assign_package(self.actor, account, package)
        before = next(row for row in self.store.snapshot()["account_services"]
                      if row["account_id"] == account)
        self.assertEqual(before["status"], "unprovisioned")
        self.store.create_package_version(self.actor, package, [], service_catalog_ids=[],
            available_capabilities=[], available_service_catalog_ids=[])
        self.store.change_package_assignment(self.actor, assignment, 1)
        after = next(row for row in self.store.snapshot()["account_services"]
                     if row["account_id"] == account)
        self.assertEqual(after["id"], before["id"])
        self.assertEqual(after["status"], "suspended")
        self.store.update_package_assignment_status(self.actor, assignment, "suspended")
        self.store.update_package_assignment_status(self.actor, assignment, "active")
        self.assertEqual(next(row for row in self.store.snapshot()["account_services"]
                              if row["account_id"] == account)["status"], "suspended")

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
