import tempfile
import unittest
from pathlib import Path
import sqlite3

from core.administration import AdministrationStore
from core.contracts import DashboardPreferenceScope, Identity
from core.local_auth import LocalAuthStore
from core.standalone import create_standalone_app, initialize_standalone_instance


class CoreAdministrationStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="core-admin-", dir=Path(__file__).resolve().parents[1])
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "standalone.sqlite3"
        LocalAuthStore(self.path).initialize_schema()
        self.store = AdministrationStore(self.path)
        self.store.initialize_schema()
        self.actor = "synthetic-superadmin-id"

    def add_account(self, name="Example account"):
        return self.store.mutate(self.actor, "account_create", {"name": name})

    def test_account_user_membership_grant_and_audit_persist(self):
        account = self.add_account()
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Demo User", "email": "demo.user@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "account_id": account, "user_id": user, "role": "manager"})
        snapshot = self.store.snapshot()
        self.assertEqual(snapshot["accounts"][0]["id"], account)
        self.assertEqual(snapshot["users"][0]["status"], "pending")
        self.assertEqual(snapshot["users"][0]["email"], "demo.user@example.test")
        self.assertTrue(snapshot["users"][0]["id"].startswith("usr_"))
        self.assertEqual(snapshot["memberships"][0]["role"], "manager")
        self.assertEqual(len(snapshot["audit"]), 3)
        self.assertEqual(snapshot["audit"][0]["event"], "membership.created")

    def test_disable_is_soft_and_logged(self):
        account = self.add_account()
        self.store.mutate(self.actor, "account_disable", {"id": account})
        snapshot = self.store.snapshot()
        self.assertEqual(snapshot["accounts"][0]["status"], "disabled")
        self.assertEqual(snapshot["audit"][0]["event"], "account.disabled")
        with self.assertRaisesRegex(ValueError, "record_not_available"):
            self.store.mutate(self.actor, "server_create", {
                "account_id": account, "name": "Must not attach"})

    def test_invalid_email_and_unknown_record_do_not_change_state(self):
        with self.assertRaisesRegex(ValueError, "email_required"):
            self.store.mutate(self.actor, "user_create", {
                "display_name": "No email", "email": ""})
        with self.assertRaisesRegex(ValueError, "email_invalid"):
            self.store.mutate(self.actor, "user_create", {
                "display_name": "Bad", "email": "not-an-email"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Unique", "email": "unique@example.test"})
        with self.assertRaisesRegex(ValueError, "email_already_registered"):
            self.store.mutate(self.actor, "user_create", {
                "display_name": "Duplicate", "email": "UNIQUE@EXAMPLE.TEST"})
        self.assertEqual(self.store.snapshot()["users"][0]["id"], user)
        with self.assertRaisesRegex(ValueError, "record_not_found"):
            self.store.mutate(self.actor, "user_disable", {"id": "missing"})
        self.assertEqual([row["event"] for row in self.store.snapshot()["audit"]], ["user.created"])

    def test_membership_duplicate_is_reported_without_duplicate_row(self):
        account = self.add_account()
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Demo", "email": "demo@example.test"})
        values = {"account_id": account, "user_id": user, "role": "member"}
        self.store.mutate(self.actor, "membership_add", values)
        with self.assertRaisesRegex(ValueError, "membership_already_exists"):
            self.store.mutate(self.actor, "membership_add", values)
        self.assertEqual(len(self.store.snapshot()["memberships"]), 1)

    def test_client_ids_are_stable_when_email_changes(self):
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Demo User", "email": "first@example.test"})
        self.store.mutate(self.actor, "user_update", {
            "id": user, "display_name": "Demo User", "email": "second@example.test"})
        saved = self.store.snapshot()["users"][0]
        self.assertEqual(saved["id"], user)
        self.assertEqual(saved["email"], "second@example.test")

    def test_client_mutations_cannot_target_linked_superadmin(self):
        auth = LocalAuthStore(self.path, rate_limit_key=b"synthetic-rate-limit-key-32-bytes-long")
        admin_id = auth.bootstrap_admin("owner@example.test", "Synthetic-Long-Test-Passphrase-2030!")
        self.store.synchronize_local_admins()
        db = sqlite3.connect(self.path)
        try:
            before = db.execute(
                "SELECT id,display_name,email,role,status FROM core_users WHERE id=?",
                (admin_id,)).fetchone()
        finally:
            db.close()
        for action, values in (
                ("user_update", {"id": admin_id, "display_name": "Changed", "email": "x@y.test"}),
                ("user_disable", {"id": admin_id})):
            with self.subTest(action=action):
                with self.assertRaisesRegex(ValueError, "record_not_found"):
                    self.store.mutate(self.actor, action, values)
        db = sqlite3.connect(self.path)
        try:
            after = db.execute(
                "SELECT id,display_name,email,role,status FROM core_users WHERE id=?",
                (admin_id,)).fetchone()
        finally:
            db.close()
        self.assertEqual(after, before)

    def test_server_registration_is_inventory_only_and_needs_account(self):
        with self.assertRaisesRegex(ValueError, "record_not_available"):
            self.store.mutate(self.actor, "server_create", {
                "account_id": "missing", "name": "Unowned"})
        account = self.add_account()
        server = self.store.mutate(self.actor, "server_create", {
            "account_id": account, "name": "Demo node", "endpoint": "host.invalid"})
        self.assertEqual(self.store.snapshot()["servers"][0]["id"], server)

    def test_dashboard_pins_are_persisted_and_resettable(self):
        scope = DashboardPreferenceScope("admin:stable-id", "admin", "admin")
        paths = ("/dashboard/admin/plugins", "/dashboard/admin/core/accounts",
                 "/dashboard/admin/core/users", "/dashboard/admin/core/servers",
                 "/dashboard/admin/core/permissions")
        configured, pins = self.store.read_dashboard_pins(scope)
        self.assertFalse(configured)
        self.assertEqual(pins, ())
        self.store.update_dashboard_pin(scope, paths[2], "unpin", paths, paths[:4])
        configured, pins = self.store.read_dashboard_pins(scope)
        self.assertTrue(configured)
        self.assertNotIn(paths[2], pins)
        self.store.update_dashboard_pin(scope, "*", "reset", paths, paths[:4])
        self.assertEqual(self.store.read_dashboard_pins(scope), (True, paths[:4]))

    def test_dashboard_pins_survive_store_reopen_and_are_principal_scoped(self):
        first = DashboardPreferenceScope("admin:one", "admin", "admin")
        second = DashboardPreferenceScope("admin:two", "admin", "admin")
        paths = ("/dashboard/a", "/dashboard/b", "/dashboard/c")
        self.store.update_dashboard_pin(first, paths[1], "unpin", paths, paths)
        reopened = AdministrationStore(self.path)
        self.assertEqual(reopened.read_dashboard_pins(first), (True, (paths[0], paths[2])))
        self.assertEqual(reopened.read_dashboard_pins(second), (False, ()))

    def test_standalone_preferences_support_client_identity_and_account_isolation(self):
        from core.standalone import _StandalonePreferences
        prefs = _StandalonePreferences(self.store)
        first = Identity("usr_one", "acc_one", "client")
        other_account = Identity("usr_one", "acc_two", "client")
        other_user = Identity("usr_two", "acc_one", "client")
        tools = ({"path": "/dashboard/client/"}, {"path": "/dashboard/client/servers"})
        prefs.update(first, tools[1]["path"], "unpin", tools)
        self.assertEqual(prefs.read(first, tools).pinned_paths, (tools[0]["path"],))
        self.assertEqual(prefs.read(other_account, tools).pinned_paths,
                         (tools[0]["path"], tools[1]["path"]))
        self.assertEqual(prefs.read(other_user, tools).pinned_paths,
                         (tools[0]["path"], tools[1]["path"]))

    def test_existing_local_admin_identity_is_linked_without_password_change(self):
        auth = LocalAuthStore(self.path, rate_limit_key=b"synthetic-rate-limit-key-32-bytes-long")
        admin_id = auth.bootstrap_admin("owner@example.test", "Synthetic-Long-Test-Passphrase-2030!")
        db = sqlite3.connect(self.path)
        try:
            before = db.execute("SELECT username,password_hash FROM standalone_admins WHERE admin_id=?",
                                (admin_id,)).fetchone()
        finally:
            db.close()
        self.store.synchronize_local_admins()
        db = sqlite3.connect(self.path)
        try:
            after = db.execute("SELECT username,password_hash FROM standalone_admins WHERE admin_id=?",
                               (admin_id,)).fetchone()
            linked = db.execute("SELECT id,username,local_admin_id,role FROM core_users WHERE id=?",
                                (admin_id,)).fetchone()
            method = db.execute("SELECT provider,provider_subject FROM core_authentication_methods WHERE user_id=?",
                                (admin_id,)).fetchone()
        finally:
            db.close()
        self.assertEqual(before, after)
        self.assertEqual(linked, (admin_id, "owner@example.test", admin_id, "superadmin"))
        self.assertEqual(method, ("local_password", admin_id))

    def test_standalone_dashboard_exposes_superadmin_route_with_csrf(self):
        root = Path(self.temp.name) / "instance"
        initialize_standalone_instance(root)
        auth = LocalAuthStore(root / "standalone.sqlite3",
                              rate_limit_key=b"synthetic-admin-test-rate-limit-key-32")
        auth.bootstrap_admin("owner-admin@example.test", "Synthetic-Long-Test-Passphrase-2030!")
        app = create_standalone_app(root)
        client = app.test_client()
        self.assertEqual(client.get("/dashboard/admin/core").status_code, 401)
        client.get("/dashboard/login")
        with client.session_transaction() as session:
            token = session["csrf"]
        response = client.post("/dashboard/login", data={
            "username": "owner-admin@example.test",
            "password": "Synthetic-Long-Test-Passphrase-2030!",
            "csrf": token,
        })
        self.assertEqual(response.status_code, 303)
        page = client.get("/dashboard/admin/core")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Administra\xc3\xa7\xc3\xa3o do Core", page.data)
        accounts_page = client.get("/dashboard/admin/core/accounts")
        self.assertEqual(accounts_page.status_code, 200)
        self.assertRegex(accounts_page.data,
                         rb'<form class="form" method="post" action="/dashboard/admin/core">')
        self.assertNotIn(b'action="/dashboard/admin/core/accounts"', accounts_page.data)
        dashboard = client.get("/dashboard/")
        self.assertIn(b"Clients and accounts", dashboard.data)
        denied = client.post("/dashboard/admin/core", data={
            "action": "account_create", "name": "No CSRF"})
        self.assertEqual(denied.status_code, 400)
        with client.session_transaction() as session:
            token = session["csrf"]
        saved = client.post("/dashboard/admin/core", data={
            "csrf": token, "action": "account_create", "name": "Synthetic account route check"})
        self.assertEqual(saved.status_code, 303)
        self.assertEqual(saved.headers["Location"], "/dashboard/admin/core")
        refreshed = client.get("/dashboard/admin/core/accounts")
        self.assertEqual(refreshed.status_code, 200)
        self.assertIn(b"Synthetic account route check", refreshed.data)
        self.assertEqual(len(AdministrationStore(root / "standalone.sqlite3").snapshot()["accounts"]), 1)
        invalid = client.post("/dashboard/admin/core", data={
            "csrf": token, "action": "account_create", "name": ""})
        self.assertEqual(invalid.status_code, 303)
        self.assertIn("error=invalid_input", invalid.headers["Location"])
        error_page = client.get(invalid.headers["Location"])
        self.assertEqual(error_page.status_code, 200)
        self.assertIn(b'class="error"', error_page.data)
        self.assertNotIn(b"Method Not Allowed", error_page.data)


if __name__ == "__main__":
    unittest.main()
