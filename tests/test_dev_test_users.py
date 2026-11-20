"""DEV-only test identity provisioning over the ordinary Atlas auth flow."""
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.administration import AdministrationStore
from core.local_auth import LocalAuthStore
from core.standalone import create_standalone_app, initialize_standalone_instance


class DevTestUsersTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="dev-test-users-",
            dir=Path(__file__).resolve().parents[1])
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "instance"
        initialize_standalone_instance(self.root)
        self.path = self.root / "standalone.sqlite3"
        self.auth = LocalAuthStore(self.path, rate_limit_key=b"synthetic-test-user-key-for-auth-rate-limits")
        self.auth.bootstrap_admin("owner@example.test", "Synthetic-Superadmin-Passphrase-2030!")
        self.env = patch.dict(os.environ, {"CORE_ENVIRONMENT": "development",
                                          "CORE_COMMERCIAL_PRODUCTION": "0"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.app = create_standalone_app(self.root)
        self.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=True)
        self.admin = self.app.test_client()
        self.client_a = self.app.test_client()
        self.client_b = self.app.test_client()
        self.store = self.app.extensions["47flare.client_access"].store
        self.login_admin()

    def csrf(self, browser, path):
        browser.get(path)
        with browser.session_transaction() as session:
            return session["csrf"]

    def login_admin(self):
        token = self.csrf(self.admin, "/dashboard/login")
        response = self.admin.post("/dashboard/login", data={
            "username": "owner@example.test",
            "password": "Synthetic-Superadmin-Passphrase-2030!", "csrf": token})
        self.assertEqual(response.status_code, 303)

    def prepare_pending(self, suffix):
        account = self.store.mutate("owner@example.test", "account_create", {
            "name": "SQL-LAB-" + suffix})
        user = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Pending SQL " + suffix,
            "email": "sql-validation-" + suffix.lower() + "@example.test"})
        self.store.mutate("owner@example.test", "membership_add", {
            "account_id": account, "user_id": user, "role": "member"})
        mark = self.admin.post("/dashboard/admin/core/test-users", data={
            "csrf": self.csrf(self.admin, "/dashboard/admin/core/test-users"),
            "action": "mark_account", "account_id": account})
        self.assertEqual(mark.status_code, 303)
        return account, user

    def enable_feature(self):
        response = self.admin.post("/dashboard/admin/core/test-users", data={
            "csrf": self.csrf(self.admin, "/dashboard/admin/core/test-users"),
            "action": "enable"})
        self.assertEqual(response.status_code, 303)

    def provision(self, account, user, display, password):
        row = next(u for u in self.store.snapshot()["users"] if u["id"] == user)
        return self.admin.post("/dashboard/admin/core/test-users", data={
            "csrf": self.csrf(self.admin, "/dashboard/admin/core/test-users"),
            "action": "provision", "user_id": user, "account_id": account,
            "display_name": display, "password": password,
            "password_confirm": password})

    def client_login(self, browser, email, password):
        response = browser.post("/dashboard/login", data={
            "csrf": self.csrf(browser, "/dashboard/login?as=client"),
            "login_as": "client", "username": email, "password": password})
        return response

    def test_real_login_forces_rotation_and_accounts_are_isolated(self):
        self.enable_feature()
        account_a, user_a = self.prepare_pending("A")
        account_b, user_b = self.prepare_pending("B")
        temp_a, temp_b = "A-test-temporary-passphrase-2030!", "B-test-temporary-passphrase-2030!"
        self.assertIn("success=provisioned", self.provision(account_a, user_a, "SQL-LAB-A", temp_a).location)
        self.assertIn("success=provisioned", self.provision(account_b, user_b, "SQL-LAB-B", temp_b).location)
        self.assertEqual(next(u for u in self.store.snapshot()["users"] if u["id"] == user_a)["status"], "active")

        login_a = self.client_login(self.client_a, "sql-validation-a@example.test", temp_a)
        self.assertEqual(login_a.status_code, 303)
        self.assertEqual(login_a.location, "/dashboard/client/password")
        self.assertEqual(self.client_a.get("/dashboard/client/resources").status_code, 303)
        self.assertEqual(self.client_a.get("/dashboard/client/password").status_code, 200)
        with self.client_a.session_transaction() as session:
            csrf_token = session["csrf"]
        rotated_a = "A-test-final-passphrase-2030!"
        changed = self.client_a.post("/dashboard/client/password", data={
            "csrf": csrf_token, "current_password": temp_a,
            "password": rotated_a, "password_confirm": rotated_a})
        self.assertEqual(changed.status_code, 303)
        login_a = self.client_login(self.client_a, "sql-validation-a@example.test", rotated_a)
        self.assertEqual(login_a.status_code, 303)
        self.assertEqual(login_a.location, "/dashboard/client/")
        # Client A is authenticated in its own browser and has only account A.
        with self.client_a.session_transaction() as session:
            user_a_id = session["standalone_client_id"]
            selected_a = session["standalone_client_account_id"]
        self.assertEqual(user_a_id, user_a)
        self.assertEqual(selected_a, account_a)
        self.assertEqual(self.store.client_contexts(user_a), [{
            "account_id": account_a, "name": "SQL-LAB-A"}])
        denied_account = self.client_a.post("/dashboard/select-account", data={
            "csrf": self.csrf(self.client_a, "/dashboard/select-account"),
            "context_client_id": account_b})
        self.assertEqual(denied_account.status_code, 403)
        self.assertEqual(self.store.client_contexts(user_b), [{
            "account_id": account_b, "name": "SQL-LAB-B"}])
        login_b = self.client_login(self.client_b, "sql-validation-b@example.test", temp_b)
        self.assertEqual(login_b.location, "/dashboard/client/password")
        csrf_b = self.csrf(self.client_b, "/dashboard/client/password")
        rotated_b = "B-test-final-passphrase-2030!"
        self.assertEqual(self.client_b.post("/dashboard/client/password", data={
            "csrf": csrf_b, "current_password": temp_b,
            "password": rotated_b, "password_confirm": rotated_b}).status_code, 303)
        login_b = self.client_login(self.client_b, "sql-validation-b@example.test", rotated_b)
        self.assertEqual(login_b.location, "/dashboard/client/")
        with self.client_b.session_transaction() as session:
            self.assertEqual(session["standalone_client_id"], user_b)
            self.assertEqual(session["standalone_client_account_id"], account_b)
        self.assertEqual(self.client_b.post("/dashboard/select-account", data={
            "csrf": self.csrf(self.client_b, "/dashboard/select-account"),
            "context_client_id": account_a}).status_code, 403)
        real_account = self.store.mutate("owner@example.test", "account_create", {
            "name": "Unrelated ordinary account"})
        with self.assertRaisesRegex(ValueError, "test_identity_account_restricted"):
            self.store.mutate("owner@example.test", "membership_add", {
                "account_id": real_account, "user_id": user_a, "role": "member"})
        ordinary_user = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Ordinary pending user", "email": "ordinary@example.test"})
        with self.assertRaisesRegex(ValueError, "test_account_identity_restricted"):
            self.store.mutate("owner@example.test", "membership_add", {
                "account_id": account_a, "user_id": ordinary_user, "role": "member"})
        with self.assertRaisesRegex(ValueError, "test_user_manager_role_forbidden"):
            self.store.mutate("owner@example.test", "membership_role_update", {
                "account_id": account_a, "user_id": user_a, "role": "manager"})
        # No implicit SQL permission; a minimal explicit grant is honored and can be revoked.
        self.store.mutate("owner@example.test", "server_create", {
            "account_id": account_a, "name": "Synthetic server A"})
        self.assertEqual(self.client_a.get("/dashboard/client/resources").status_code, 403)
        self.store.mutate("owner@example.test", "permission_grant", {
            "user_id": user_a, "account_id": account_a, "capability": "servers:view"})
        self.assertEqual(self.client_a.get("/dashboard/client/resources").status_code, 200)
        self.store.mutate("owner@example.test", "permission_revoke", {
            "user_id": user_a, "account_id": account_a, "capability": "servers:view"})
        self.assertEqual(self.client_a.get("/dashboard/client/resources").status_code, 403)

    def test_csrf_superadmin_and_production_gate(self):
        denied = self.client_a.post("/dashboard/admin/core/test-users", data={"action": "enable"})
        self.assertEqual(denied.status_code, 401)
        no_csrf = self.admin.post("/dashboard/admin/core/test-users", data={"action": "enable"})
        self.assertEqual(no_csrf.status_code, 400)
        self.enable_feature()
        account, user = self.prepare_pending("A")
        password = "Synthetic-temporary-password-2030!"
        self.assertIn("success=provisioned", self.provision(account, user, "SQL-LAB-A", password).location)
        with patch.dict(os.environ, {"CORE_ENVIRONMENT": "production",
                                     "CORE_COMMERCIAL_PRODUCTION": "1"}):
            production_store = AdministrationStore(self.path)
            self.assertFalse(production_store.dev_test_users_enabled())
            with self.assertRaisesRegex(ValueError, "dev_test_users_unavailable"):
                production_store.set_dev_test_users_enabled("owner@example.test", True)
            self.assertEqual(production_store.client_contexts(user), [])
        with patch.dict(os.environ, {"CORE_ENVIRONMENT": "development"}, clear=True):
            no_marker_store = AdministrationStore(self.path)
            self.assertFalse(no_marker_store.dev_test_users_enabled())

    def test_disable_revokes_grants_sessions_and_never_audits_password(self):
        self.enable_feature()
        account, user = self.prepare_pending("A")
        temporary = "Synthetic-temporary-password-2030!"
        self.assertIn("success=provisioned", self.provision(account, user, "SQL-LAB-A", temporary).location)
        self.store.mutate("owner@example.test", "permission_grant", {
            "user_id": user, "account_id": account, "capability": "servers:view"})
        login = self.client_login(self.client_a, "sql-validation-a@example.test", temporary)
        self.assertEqual(login.location, "/dashboard/client/password")
        response = self.admin.post("/dashboard/admin/core/test-users", data={
            "csrf": self.csrf(self.admin, "/dashboard/admin/core/test-users"),
            "action": "user_disable", "user_id": user})
        self.assertEqual(response.status_code, 303)
        self.assertIsNone(self.store.client_identity(user, 1, account))
        db = sqlite3.connect(self.path)
        try:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM core_user_permission_grants WHERE user_id=? AND revoked_at IS NULL", (user,)).fetchone()[0], 0)
            audit = " ".join(str(row[0]) for row in db.execute("SELECT event,entity_type,entity_id FROM core_admin_audit"))
            self.assertNotIn(temporary, audit)
        finally:
            db.close()

    def test_admin_password_reset_allows_normal_login_invalidates_sessions_and_preserves_access_state(self):
        self.enable_feature()
        account, user = self.prepare_pending("A")
        old_password = "Synthetic-old-temporary-password-2030!"
        new_password = "Synthetic-reset-password-2030!"
        self.assertIn("success=provisioned", self.provision(
            account, user, "SQL-LAB-A", old_password).location)
        package = self.store.create_package(
            "owner@example.test", "Synthetic SQL limits package", "",
            ["sql-manager:view"],
            service_limits={"sql-manager.sql": {
                "databases": {"value": 3, "unit": "count"},
                "sql_users": {"value": 3, "unit": "count"},
            }},
            available_capabilities=["sql-manager:view"],
        )
        self.store.assign_package("owner@example.test", account, package)
        self.store.mutate("owner@example.test", "permission_grant", {
            "user_id": user, "account_id": account, "capability": "sql-manager:view"})
        self.assertEqual(self.client_login(
            self.client_a, "sql-validation-a@example.test", old_password).location,
            "/dashboard/client/password")
        with self.client_a.session_transaction() as session:
            old_session_version = session["standalone_client_version"]

        page = self.admin.get("/dashboard/admin/core/test-users")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'value="password_reset"', page.data)
        self.assertNotIn(new_password.encode(), page.data)

        no_csrf = self.admin.post("/dashboard/admin/core/test-users", data={
            "action": "password_reset", "user_id": user,
            "password": new_password, "password_confirm": new_password})
        self.assertEqual(no_csrf.status_code, 400)
        before = self.store.snapshot()
        before_grants = [row for row in before["grants"] if row["user_id"] == user]
        before_assignments = [row for row in before["account_packages"]
                              if row["account_id"] == account]
        before_limits = [row for row in before["packages"] if row["id"] == package]
        response = self.admin.post("/dashboard/admin/core/test-users", data={
            "csrf": self.csrf(self.admin, "/dashboard/admin/core/test-users"),
            "action": "password_reset", "user_id": user,
            "password": new_password, "password_confirm": new_password})
        self.assertIn("success=password_reset", response.location)
        self.assertEqual(self.store.client_identity(user, old_session_version, account), None)
        self.assertEqual(self.client_a.get("/dashboard/client/password").status_code, 303)

        self.assertEqual(self.client_login(
            self.client_b, "sql-validation-a@example.test", old_password).status_code, 401)
        login = self.client_login(self.client_b,
            "sql-validation-a@example.test", new_password)
        self.assertEqual(login.status_code, 303)
        self.assertEqual(login.location, "/dashboard/client/")
        with self.client_b.session_transaction() as session:
            self.assertEqual(session["standalone_client_id"], user)
            self.assertEqual(session["standalone_client_account_id"], account)
        denied = self.client_b.post("/dashboard/admin/core/test-users", data={
            "action": "password_reset", "user_id": user,
            "password": new_password, "password_confirm": new_password})
        self.assertEqual(denied.status_code, 403)

        after = self.store.snapshot()
        self.assertEqual([row for row in after["grants"] if row["user_id"] == user],
                         before_grants)
        self.assertEqual([row for row in after["account_packages"]
                          if row["account_id"] == account], before_assignments)
        self.assertEqual([row for row in after["packages"] if row["id"] == package],
                         before_limits)
        audit = " ".join(str(row["event"]) + " " + str(row["entity_id"])
                         for row in after["audit"])
        self.assertIn("dev_test_user.password_reset " + user, audit)
        self.assertNotIn(new_password, audit)

    def test_password_reset_refuses_real_users_real_accounts_multiple_memberships_and_non_dev(self):
        self.enable_feature()
        account_a, user_a = self.prepare_pending("A")
        account_b, _ = self.prepare_pending("B")
        password = "Synthetic-initial-password-2030!"
        self.assertIn("success=provisioned", self.provision(
            account_a, user_a, "SQL-LAB-A", password).location)
        account_real = self.store.mutate("owner@example.test", "account_create", {
            "name": "Ordinary account"})
        user_real = self.store.mutate("owner@example.test", "user_create", {
            "display_name": "Ordinary user", "email": "ordinary@example.test"})
        self.store.mutate("owner@example.test", "membership_add", {
            "account_id": account_real, "user_id": user_real, "role": "member"})
        raw_token = self.store.issue_activation(user_real, "owner@example.test")
        self.assertTrue(self.store.activate_client(
            raw_token, "Ordinary-client-password-2030!"))

        with self.assertRaisesRegex(ValueError, "test_user_not_active"):
            self.store.reset_dev_test_user_password(
                "owner@example.test", user_real, "Synthetic-reset-password-2030!")

        db = sqlite3.connect(self.path)
        try:
            db.execute("UPDATE core_accounts SET is_test=0 WHERE id=?", (account_a,))
            db.commit()
        finally:
            db.close()
        with self.assertRaisesRegex(ValueError, "test_user_membership_invalid"):
            self.store.reset_dev_test_user_password(
                "owner@example.test", user_a, "Synthetic-reset-password-2030!")
        db = sqlite3.connect(self.path)
        try:
            db.execute("UPDATE core_accounts SET is_test=1 WHERE id=?", (account_a,))
            db.execute("INSERT INTO core_memberships(user_id,account_id,role,created_at) "
                       "VALUES(?,?, 'member','synthetic-test')", (user_a, account_b))
            db.commit()
        finally:
            db.close()
        with self.assertRaisesRegex(ValueError, "test_user_membership_invalid"):
            self.store.reset_dev_test_user_password(
                "owner@example.test", user_a, "Synthetic-reset-password-2030!")
        db = sqlite3.connect(self.path)
        try:
            db.execute("DELETE FROM core_memberships WHERE user_id=? AND account_id=?",
                       (user_a, account_b))
            db.commit()
        finally:
            db.close()

        no_host_gate = AdministrationStore(self.path)
        with self.assertRaisesRegex(ValueError, "dev_test_users_unavailable"):
            no_host_gate.reset_dev_test_user_password(
                "owner@example.test", user_a, "Synthetic-reset-password-2030!")
        with patch.dict(os.environ, {"CORE_ENVIRONMENT": "production",
                                    "CORE_COMMERCIAL_PRODUCTION": "1"}):
            production_app = create_standalone_app(self.root)
            production_store = production_app.extensions["47flare.client_access"].store
            with self.assertRaisesRegex(ValueError, "dev_test_users_unavailable"):
                production_store.reset_dev_test_user_password(
                    "owner@example.test", user_a, "Synthetic-reset-password-2030!")

    def test_password_reset_rejects_inactive_synthetic_and_invalid_password(self):
        self.enable_feature()
        account, user = self.prepare_pending("A")
        password = "Synthetic-initial-password-2030!"
        self.assertIn("success=provisioned", self.provision(
            account, user, "SQL-LAB-A", password).location)
        with self.assertRaisesRegex(ValueError, "password_invalid"):
            self.store.reset_dev_test_user_password("owner@example.test", user, "short")
        self.store.disable_dev_test_user("owner@example.test", user)
        with self.assertRaisesRegex(ValueError, "test_user_not_active"):
            self.store.reset_dev_test_user_password(
                "owner@example.test", user, "Synthetic-reset-password-2030!")

    def test_switch_off_disables_all_test_clients_and_invalidates_sessions(self):
        self.enable_feature()
        account, user = self.prepare_pending("A")
        temporary = "Synthetic-temporary-password-2030!"
        self.assertIn("success=provisioned", self.provision(account, user, "SQL-LAB-A", temporary).location)
        self.store.mutate("owner@example.test", "permission_grant", {
            "user_id": user, "account_id": account, "capability": "servers:view"})
        self.assertEqual(self.client_login(self.client_a,
            "sql-validation-a@example.test", temporary).location, "/dashboard/client/password")
        response = self.admin.post("/dashboard/admin/core/test-users", data={
            "csrf": self.csrf(self.admin, "/dashboard/admin/core/test-users"),
            "action": "disable"})
        self.assertIn("success=disabled", response.location)
        self.assertFalse(self.store.dev_test_users_enabled())
        self.assertEqual(self.store.client_contexts(user), [])
        self.assertEqual(self.client_a.get("/dashboard/client/resources").status_code, 303)
        db = sqlite3.connect(self.path)
        try:
            self.assertEqual(db.execute("SELECT status FROM core_users WHERE id=?", (user,)).fetchone()[0], "disabled")
            self.assertEqual(db.execute("SELECT COUNT(*) FROM core_user_permission_grants WHERE user_id=? AND revoked_at IS NULL", (user,)).fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM core_plugin_permission_grants WHERE user_id=? AND revoked_at IS NULL", (user,)).fetchone()[0], 0)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
