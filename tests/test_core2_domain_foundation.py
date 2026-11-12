from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.administration import AdministrationStore
from core.local_auth import LocalAuthStore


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
        snap = self.store.snapshot()
        self.assertEqual(snap["packages"][0]["latest_version"], 1)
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


if __name__ == "__main__":
    unittest.main()
