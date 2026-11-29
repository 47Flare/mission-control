from __future__ import annotations

import re
import unittest

from tests.test_core2_phase_b import Core2PhaseBTests


class CorePermissionsUxTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Core2PhaseBTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)

    def active_client(self, account, email, name):
        return Core2PhaseBTests._active_synthetic_client(
            self.fixture, account, email, name)

    def test_shared_shell_and_live_service_summary(self):
        c = self.fixture
        account = c.store.mutate(c.actor, "account_create", {"name": "Permissions UX Synthetic"})
        user = self.active_client(account, "permissions.ux@example.test", "UX Member")
        service = c.store.create_service_catalog_entry(c.actor, "Synthetic Mailbox", "maily")
        association = c.store.associate_catalog_service(c.actor, account, service)
        c.store.update_account_service(c.actor, association, {"status": "active"})

        listing = c.admin.get("/dashboard/admin/core/permissions")
        self.assertEqual(listing.status_code, 200)
        self.assertIn(b"Synthetic Mailbox", listing.data)
        self.assertIn(b".dock{position:fixed", listing.data)
        self.assertIn(b"bottom:calc(90px + env(safe-area-inset-bottom))", listing.data)
        editor = c.admin.get(f"/dashboard/admin/core/permissions?account_id={account}&user_id={user}")
        self.assertIn(b".form-actions{position:sticky", editor.data)
        self.assertIn(b"Guardar altera", editor.data)

    def test_permission_batch_is_atomic_audited_and_rejects_stale_state(self):
        c = self.fixture
        account = c.store.mutate(c.actor, "account_create", {"name": "Permissions Batch Synthetic"})
        user = self.active_client(account, "permissions.batch@example.test", "Batch Synthetic")
        path = f"/dashboard/admin/core/permissions?account_id={account}&user_id={user}"
        page = c.admin.get(path)
        match = re.search(rb'name="expected_revision" value="([a-f0-9]{64})"', page.data)
        self.assertIsNotNone(match)
        revision = match.group(1).decode("ascii")
        saved = c.admin.post("/dashboard/admin/core", data={
            "csrf": c.csrf(c.admin, path), "action": "permission_set",
            "account_id": account, "user_id": user, "expected_revision": revision,
            "managed_capabilities": ["servers:view"], "capabilities": ["servers:view"]})
        self.assertEqual(saved.status_code, 303)
        self.assertTrue(c.store.has_permission(user, account, "servers:view"))
        self.assertEqual(c.store.snapshot()["audit"][0]["event"], "permission.granted")
        stale = c.admin.post("/dashboard/admin/core", data={
            "csrf": c.csrf(c.admin, path), "action": "permission_set",
            "account_id": account, "user_id": user, "expected_revision": revision,
            "managed_capabilities": ["servers:view"], "capabilities": []})
        self.assertEqual(stale.status_code, 303)
        self.assertIn(b"permission_state_changed", stale.headers["Location"].encode())
        self.assertTrue(c.store.has_permission(user, account, "servers:view"))

    def test_permission_batch_preserves_resource_grants_and_account_isolation(self):
        c = self.fixture
        account_a = c.store.mutate(c.actor, "account_create", {"name": "Permissions Scope A"})
        account_b = c.store.mutate(c.actor, "account_create", {"name": "Permissions Scope B"})
        user_a = self.active_client(account_a, "permissions.scope.a@example.test", "Scope A")
        user_b = self.active_client(account_b, "permissions.scope.b@example.test", "Scope B")
        c.store.grant_permission(c.actor, user_a, account_a, "servers:view", resource_id="server-synthetic-a")
        revision = c.store.permission_grant_revision(user_a, account_a)
        self.assertEqual(c.store.set_account_permission_grants(
            c.actor, user_a, account_a, ["servers:view"], [], revision), 0)
        grants = [row for row in c.store.snapshot()["grants"]
                  if row["user_id"] == user_a and row["account_id"] == account_a]
        self.assertEqual([(row["resource_id"], row["revoked_at"]) for row in grants],
                         [("server-synthetic-a", None)])
        with self.assertRaisesRegex(ValueError, "membership_required"):
            c.store.set_account_permission_grants(
                c.actor, user_b, account_a, ["servers:view"], [],
                c.store.permission_grant_revision(user_b, account_a))
        self.assertEqual(c.admin.get(
            f"/dashboard/admin/core/permissions?account_id={account_a}&user_id={user_b}").status_code, 404)

    def test_permission_batch_rolls_back_when_a_service_is_missing(self):
        c = self.fixture
        account = c.store.mutate(c.actor, "account_create", {"name": "Permissions Atomic Synthetic"})
        user = self.active_client(account, "permissions.atomic@example.test", "Atomic Synthetic")
        revision = c.store.permission_grant_revision(user, account)
        with self.assertRaisesRegex(ValueError, "service_unavailable"):
            c.store.set_account_permission_grants(
                c.actor, user, account, ["servers:view", "sql-manager:view"],
                ["servers:view", "sql-manager:view"], revision)
        self.assertFalse(c.store.has_permission(user, account, "servers:view"))
        self.assertFalse(c.store.has_permission(user, account, "sql-manager:view"))

    def test_permission_batch_respects_package_resource_entitlement(self):
        c = self.fixture
        account = c.store.mutate(c.actor, "account_create", {"name": "Permissions Entitlement Type"})
        user = self.active_client(account, "permissions.entitlement@example.test", "Entitlement Type")
        package = c.store.create_package(c.actor, "Permissions Typed Synthetic Plan", "", ["servers:view"])
        c.store.assign_package(c.actor, account, package)
        db = __import__("sqlite3").connect(c.db)
        try:
            db.execute("UPDATE core_package_entitlements SET resource_type='database' WHERE package_id=? AND capability='servers:view'", (package,))
            db.commit()
        finally:
            db.close()
        revision = c.store.permission_grant_revision(user, account)
        with self.assertRaisesRegex(ValueError, "capability_not_in_package"):
            c.store.set_account_permission_grants(
                c.actor, user, account, ["servers:view"], ["servers:view"], revision)
        self.assertFalse(c.store.has_permission(user, account, "servers:view"))


if __name__ == "__main__":
    unittest.main()
