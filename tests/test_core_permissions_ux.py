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
        self.assertIn(b".form-actions{position:static", editor.data)
        self.assertNotIn(b".form-actions{position:sticky", editor.data)
        self.assertIn(b"Guardar altera", editor.data)
        self.assertNotIn(b"<ol class=\"steps\"", editor.data)

    def test_pending_identity_permissions_are_read_only_and_inactive(self):
        c = self.fixture
        account = c.store.mutate(c.actor, "account_create", {"name": "Pending Permissions Synthetic"})
        user = self.active_client(account, "permissions.pending@example.test", "Pending Synthetic")
        db = __import__("sqlite3").connect(c.db)
        try:
            db.execute("UPDATE core_users SET status='pending' WHERE id=?", (user,))
            db.commit()
        finally:
            db.close()

        path = f"/dashboard/admin/core/permissions?account_id={account}&user_id={user}"
        page = c.admin.get(path)
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Esta identidade aguarda ativacao", page.data)
        self.assertIn("Pendente".encode(), page.data)
        for action in (b' name="action" value="permission_set"',
                       b' name="action" value="permission_adjustment"',
                       b' name="action" value="permission_grant"',
                       b' name="action" value="permission_revoke"'):
            self.assertNotIn(action, page.data)
        self.assertFalse(c.store.has_permission(user, account, "servers:view"))
        details = c.store.permission_details_for_user(account, user, ["servers:view"])
        self.assertEqual(len(details), 1)
        with self.assertRaisesRegex(ValueError, "membership_required"):
            c.store.set_user_permission_adjustment(
                c.actor, user, account, "servers:view", "allow",
                c.store.permission_grant_revision(user, account))

    def test_active_member_can_adjust_access_and_restore_role_default(self):
        c = self.fixture
        account = c.store.mutate(c.actor, "account_create", {"name": "Permission Adjustment Synthetic"})
        user = self.active_client(account, "permissions.adjustment@example.test", "Adjustment Synthetic")
        package = c.store.create_package(
            c.actor, "Permission Adjustment Synthetic Plan", "", ["servers:view"],
            permission_defaults={"manager": ["servers:view"], "member": ["servers:view"]})
        c.store.assign_package(c.actor, account, package)
        self.assertTrue(c.store.has_permission(user, account, "servers:view"))

        c.store.set_user_permission_adjustment(
            c.actor, user, account, "servers:view", "deny",
            c.store.permission_grant_revision(user, account))
        self.assertFalse(c.store.has_permission(user, account, "servers:view"))
        self.assertEqual(c.store.permission_details_for_user(
            account, user, ["servers:view"])[0]["user_adjustment"], "deny")

        c.store.set_user_permission_adjustment(
            c.actor, user, account, "servers:view", "inherit",
            c.store.permission_grant_revision(user, account))
        self.assertTrue(c.store.has_permission(user, account, "servers:view"))
        self.assertEqual(c.store.permission_details_for_user(
            account, user, ["servers:view"])[0]["user_adjustment"], "inherit")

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

    def test_customer_user_breadcrumbs_tabs_and_account_scoped_history(self):
        c = self.fixture
        account_a = c.store.mutate(c.actor, "account_create", {"name": "History UX A"})
        account_b = c.store.mutate(c.actor, "account_create", {"name": "History UX B"})
        user = self.active_client(account_a, "permissions.history@example.test", "History UX Member")
        c.store.mutate(c.actor, "membership_add", {
            "account_id": account_b, "user_id": user, "role": "member"})
        c.store.mutate(c.actor, "permission_grant", {
            "account_id": account_a, "user_id": user,
            "capability": "servers:view", "resource_id": "synthetic-a"})
        c.store.mutate(c.actor, "permission_revoke", {
            "account_id": account_a, "user_id": user,
            "capability": "servers:view", "resource_id": "synthetic-a"})
        c.store.mutate(c.actor, "permission_grant", {
            "account_id": account_b, "user_id": user,
            "capability": "servers:view", "resource_id": "synthetic-b"})

        base = f"/dashboard/admin/core/permissions?account_id={account_a}&user_id={user}"
        permissions = c.admin.get(base)
        self.assertEqual(permissions.status_code, 200)
        self.assertIn(b"History UX A", permissions.data)
        self.assertIn(b"History UX Member", permissions.data)
        self.assertIn("aria-current=\"page\">Permissões</a>".encode(), permissions.data)
        self.assertIn(f"account_id={account_a}&amp;user_id={user}&amp;tab=history".encode(), permissions.data)
        self.assertNotIn(b"1. Customer", permissions.data)

        history_a = c.admin.get(base + "&tab=history")
        self.assertEqual(history_a.status_code, 200)
        self.assertIn("Permissão revogada".encode(), history_a.data)
        self.assertIn("aria-current=\"page\">Histórico</a>".encode(), history_a.data)
        self.assertNotIn(b"data-permission-editor", history_a.data)
        self.assertNotIn(b"server-b", history_a.data)

        history_b = c.admin.get(
            f"/dashboard/admin/core/permissions?account_id={account_b}&user_id={user}&tab=history")
        self.assertEqual(history_b.status_code, 200)
        self.assertNotIn(b"Permission revoked", history_b.data)

    def test_empty_service_copy_and_english_role_translation(self):
        c = self.fixture
        account = c.store.mutate(c.actor, "account_create", {"name": "Empty Service UX"})
        user = self.active_client(account, "permissions.empty@example.test", "Empty Service Member")
        path = f"/dashboard/admin/core/permissions?account_id={account}&user_id={user}"
        portuguese = c.admin.get(path)
        self.assertIn("Este cliente ainda não tem serviços disponíveis para gerir permissões.".encode(),
                      portuguese.data)
        english = c.admin.get(path + "&lang=en")
        self.assertIn(b"Member", english.data)
        self.assertNotIn("Colaborador".encode(), english.data)
        self.assertIn(b"Available through Core", english.data)


if __name__ == "__main__":
    unittest.main()
