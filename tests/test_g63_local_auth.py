from __future__ import annotations

from datetime import timedelta
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from flask import Flask, jsonify, redirect

from core.contracts import AuthorizationRequest, Identity
from core.administration import AdministrationStore
from core.local_auth import LocalAuthStore, create_local_auth_components
from core.local_auth_admin import bootstrap


RATE_KEY = b"synthetic-g63-rate-limit-key-32-bytes-minimum"
PASSWORD = "".join(("Synthetic-Long-Test-", "Passphrase-2030!"))
BAD_PASSWORD = "".join(("Wrong-Synthetic", "-Test-Value"))
STALE_CSRF = "".join(("synthetic-stale-csrf-", "value-for-test-only-32"))


class LocalAuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="g63-local-auth-")
        self.root = Path(self.temp.name).resolve()
        self.db = self.root / "standalone.sqlite3"
        self.store = LocalAuthStore(self.db, rate_limit_key=RATE_KEY)
        self.store.initialize_schema()
        self.components = create_local_auth_components(
            self.db, rate_limit_key=RATE_KEY)
        # Login checks both the local Superadmin and client identity stores,
        # even when this fixture only creates an administrator. Initialize the
        # synthetic client schema so the no-client path can be evaluated.
        self.components.client_access.store.initialize_schema()
        self.app = Flask(__name__, template_folder=str(Path(__file__).resolve().parents[1] / "templates"))
        self.app.secret_key = "synthetic-g63-session-secret-at-least-32-bytes"
        self.app.config.update(TESTING=True, PERMANENT_SESSION_LIFETIME=timedelta(hours=4),
                               SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
        self.app.extensions["47flare.csrf"] = self.components.csrf
        self.app.register_blueprint(self.components.login_blueprint)

        @self.app.get("/dashboard/")
        def dashboard():
            identity = self.components.services.identity.current_identity()
            if identity is None:
                return redirect("/dashboard/login")
            decision = self.components.services.authorization.authorize(
                type("Request", (), {"identity": identity, "permission": "admin:plugins"})())
            if not decision.allowed:
                return "Forbidden", 403
            return jsonify({"role": identity.role, "subject": identity.subject_id})

        self.client = self.app.test_client()

    def tearDown(self):
        self.temp.cleanup()

    def bootstrap_admin(self):
        return self.store.bootstrap_admin("owner-admin@example.test", PASSWORD)

    def csrf(self):
        self.client.get("/dashboard/login")
        with self.client.session_transaction() as sess:
            return sess["csrf"]

    def login(self, username="owner-admin@example.test", password=PASSWORD, headers=None):
        token = self.csrf()
        return self.client.post("/dashboard/login", data={
            "username": username, "password": password, "csrf_token": token},
            headers=headers)

    def test_schema_is_explicit_versioned_and_bootstrap_is_one_time(self):
        connection = sqlite3.connect(self.db)
        try:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 2)
        finally:
            connection.close()
        self.assertFalse(self.store.admin_exists())
        admin_id = self.bootstrap_admin()
        self.assertTrue(self.store.admin_exists())
        with self.assertRaisesRegex(RuntimeError, "standalone_admin_already_bootstrapped"):
            self.store.bootstrap_admin("replacement-admin@example.test", PASSWORD)
        self.assertEqual(self.store.get_active_admin(admin_id)["role"], "superadmin")

    def test_password_rotation_preserves_admin_id_and_invalidates_sessions(self):
        admin_id = self.bootstrap_admin()
        with sqlite3.connect(self.db) as db:
            before = db.execute(
                "SELECT username,password_hash,session_version FROM standalone_admins "
                "WHERE admin_id=?", (admin_id,)).fetchone()
        db.close()
        changed = self.store.change_admin_password(
            "owner-admin@example.test", PASSWORD, "Replacement-Synthetic-Passphrase-2031!")
        self.assertTrue(changed)
        with sqlite3.connect(self.db) as db:
            after = db.execute(
                "SELECT username,password_hash,session_version FROM standalone_admins "
                "WHERE admin_id=?", (admin_id,)).fetchone()
            audit = db.execute(
                "SELECT event,result FROM standalone_auth_audit ORDER BY audit_id DESC LIMIT 1"
            ).fetchone()
        db.close()
        self.assertEqual(after[0], before[0])
        self.assertNotEqual(after[1], before[1])
        self.assertEqual(after[2], before[2] + 1)
        self.assertEqual(audit, ("auth.password_changed", "rotated"))
        self.assertIsNone(self.store.authenticate("owner-admin@example.test", PASSWORD, "127.0.0.1"))
        new_identity = self.store.authenticate(
            "owner-admin@example.test", "Replacement-Synthetic-Passphrase-2031!", "127.0.0.1")
        self.assertEqual(new_identity.subject_id, admin_id)

    def test_password_rotation_rejects_wrong_current_password_without_changes(self):
        admin_id = self.bootstrap_admin()
        with sqlite3.connect(self.db) as db:
            before = db.execute(
                "SELECT password_hash,session_version FROM standalone_admins WHERE admin_id=?",
                (admin_id,)).fetchone()
        db.close()
        self.assertFalse(self.store.change_admin_password(
            "owner-admin@example.test", "Wrong-Synthetic-Password", "Replacement-Synthetic-Passphrase-2031!"))
        with sqlite3.connect(self.db) as db:
            after = db.execute(
                "SELECT password_hash,session_version FROM standalone_admins WHERE admin_id=?",
                (admin_id,)).fetchone()
        db.close()
        self.assertEqual(after, before)

    def test_dashboard_password_change_requires_csrf_and_new_login(self):
        self.bootstrap_admin()
        self.assertEqual(self.login().status_code, 303)
        page = self.client.get("/dashboard/account/password")
        self.assertEqual(page.status_code, 200)
        with self.client.session_transaction() as sess:
            token = sess["csrf"]
        changed_password = "Replacement-Synthetic-Passphrase-2032!"
        denied = self.client.post("/dashboard/account/password", data={
            "current_password": PASSWORD, "new_password": changed_password,
            "password_confirm": changed_password})
        self.assertEqual(denied.status_code, 400)
        changed = self.client.post("/dashboard/account/password", data={
            "csrf_token": token, "current_password": PASSWORD,
            "new_password": changed_password, "password_confirm": changed_password})
        self.assertEqual(changed.status_code, 303)
        self.assertIn("password_changed=1", changed.location)
        self.assertEqual(self.client.get("/dashboard/login").status_code, 200)
        with self.client.session_transaction() as sess:
            self.assertNotIn("standalone_admin_id", sess)
        self.assertEqual(self.login(password=PASSWORD).status_code, 401)
        self.assertEqual(self.login(password=changed_password).status_code, 303)

    def test_admin_unlock_clears_only_target_identity_and_audits(self):
        admin_id = self.bootstrap_admin()
        administration = AdministrationStore(self.db)
        administration.initialize_schema()
        administration.synchronize_local_admins()
        now = [1000.0]
        store = LocalAuthStore(self.db, rate_limit_key=RATE_KEY, clock=lambda: now[0])
        for _ in range(3):
            self.assertIsNone(store.verify_login("owner-admin@example.test", BAD_PASSWORD, "127.0.0.1"))
        self.assertIsNone(store.verify_login("owner-admin@example.test", PASSWORD, "127.0.0.1"))
        self.assertTrue(store.unlock_identity(admin_id, "synthetic-admin-actor"))
        self.assertEqual(store.verify_login("owner-admin@example.test", PASSWORD, "127.0.0.1").subject_id,
                         admin_id)
        db = sqlite3.connect(self.db)
        try:
            event = db.execute(
                "SELECT event,entity_id FROM core_admin_audit ORDER BY id DESC LIMIT 1").fetchone()
        finally:
            db.close()
        self.assertEqual(event, ("auth.login_unlocked", admin_id))

    def test_os_recovery_changes_password_preserves_identity_and_revokes_sessions(self):
        admin_id = self.bootstrap_admin()
        recovered = "OS-Recovered-Synthetic-Passphrase-2032!"
        self.assertTrue(self.store.recover_admin_password("owner-admin@example.test", recovered))
        self.assertEqual(self.store.get_active_admin(admin_id)["session_version"], 2)
        self.assertIsNone(self.store.authenticate("owner-admin@example.test", PASSWORD, "127.0.0.1"))
        self.assertEqual(self.store.authenticate("owner-admin@example.test", recovered, "127.0.0.1").subject_id,
                         admin_id)
        db = sqlite3.connect(self.db)
        try:
            event = db.execute(
                "SELECT event,result FROM standalone_auth_audit ORDER BY audit_id DESC LIMIT 1").fetchone()
        finally:
            db.close()
        self.assertEqual(event, ("auth.password_recovered", "local-os-recovery"))

    def test_password_is_scrypt_hashed_salted_and_not_stored_in_plaintext(self):
        self.bootstrap_admin()
        connection = sqlite3.connect(self.db)
        try:
            row = connection.execute(
                "SELECT password_hash FROM standalone_admins").fetchone()
        finally:
            connection.close()
        self.assertTrue(row[0].startswith("scrypt$n=32768$r=8$p=1$"))
        self.assertNotIn(PASSWORD, row[0])
        from core.local_auth import _hash_password
        self.assertNotEqual(_hash_password(PASSWORD), _hash_password(PASSWORD))

    def test_login_requires_csrf_and_success_rotates_session_then_dashboard_authorizes(self):
        admin_id = self.bootstrap_admin()
        page = self.client.get("/dashboard/login")
        self.assertEqual(page.status_code, 200)
        with self.client.session_transaction() as sess:
            old_csrf = sess["csrf"]
            self.assertEqual(sess["_core_csrf_token"], old_csrf)
            sess["untrusted-before-login"] = "must-clear"
        denied = self.client.post("/dashboard/login", data={
            "username": "owner-admin@example.test", "password": PASSWORD})
        self.assertEqual(denied.status_code, 400)
        response = self.login()
        self.assertEqual(response.status_code, 303)
        with self.client.session_transaction() as sess:
            self.assertNotIn("untrusted-before-login", sess)
            self.assertNotEqual(sess["csrf"], old_csrf)
            self.assertEqual(sess["_core_csrf_token"], sess["csrf"])
            self.assertEqual(sess["standalone_admin_id"], admin_id)
        dashboard = self.client.get("/dashboard/")
        self.assertEqual(dashboard.status_code, 200)
        self.assertEqual(dashboard.get_json()["role"], "superadmin")

    def test_invalid_credentials_do_not_enumerate_account(self):
        self.bootstrap_admin()
        known = self.login(password=BAD_PASSWORD)
        unknown = self.login(username="missing-admin@example.test", password=BAD_PASSWORD)
        self.assertEqual(known.status_code, unknown.status_code)
        self.assertEqual(known.get_data(), unknown.get_data())
        self.assertIn(b"Credenciais inv\xc3\xa1lidas", known.get_data())

    def test_invalid_credentials_follow_the_browser_language(self):
        self.bootstrap_admin()
        english = self.login(password=BAD_PASSWORD, headers={"Accept-Language": "en"})
        portuguese = self.login(password=BAD_PASSWORD, headers={"Accept-Language": "pt-PT"})
        self.assertEqual(english.status_code, 401)
        self.assertIn(b"Invalid credentials or account unavailable.", english.data)
        self.assertNotIn("Credenciais", english.get_data(as_text=True))
        self.assertEqual(portuguese.status_code, 401)
        self.assertIn("Credenciais inválidas".encode("utf-8"), portuguese.data)
        self.assertNotIn(b"Invalid credentials", portuguese.data)

    def test_invalid_login_csrf_has_a_localized_safe_400_page(self):
        self.bootstrap_admin()
        self.client.get("/dashboard/login")
        english = self.client.post("/dashboard/login", data={
            "username": "owner-admin@example.test", "password": BAD_PASSWORD},
            headers={"Accept-Language": "en"})
        portuguese = self.client.post("/dashboard/login", data={
            "username": "owner-admin@example.test", "password": BAD_PASSWORD},
            headers={"Accept-Language": "pt-PT"})
        self.assertEqual(english.status_code, 400)
        self.assertIn(b"This request is invalid or has expired", english.data)
        self.assertNotIn(b"The browser (or proxy)", english.data)
        self.assertEqual(portuguese.status_code, 400)
        self.assertIn("O pedido é inválido ou expirou".encode("utf-8"), portuguese.data)
        self.assertEqual(english.headers["Cache-Control"], "no-store")

    def test_progressive_identity_lock_is_persistent_and_success_resets_failures(self):
        now = [1000.0]
        store = LocalAuthStore(self.db, rate_limit_key=RATE_KEY, clock=lambda: now[0])
        store.initialize_schema()
        store.bootstrap_admin("owner-admin@example.test", PASSWORD)
        for _ in range(2):
            self.assertIsNone(store.verify_login("owner-admin@example.test", BAD_PASSWORD, "127.0.0.1"))
        self.assertIsNotNone(store.verify_login("owner-admin@example.test", PASSWORD, "127.0.0.1"))
        self.assertIsNone(store.verify_login("owner-admin@example.test", BAD_PASSWORD, "127.0.0.1"))
        for _ in range(2):
            self.assertIsNone(store.verify_login("owner-admin@example.test", BAD_PASSWORD, "127.0.0.1"))
        reopened = LocalAuthStore(self.db, rate_limit_key=RATE_KEY, clock=lambda: now[0])
        self.assertIsNone(reopened.verify_login("owner-admin@example.test", PASSWORD, "127.0.0.1"))
        now[0] += 300
        self.assertIsNone(reopened.verify_login("owner-admin@example.test", BAD_PASSWORD, "127.0.0.1"))
        self.assertIsNone(reopened.verify_login("owner-admin@example.test", PASSWORD, "127.0.0.1"))
        now[0] += 600
        self.assertIsNotNone(reopened.verify_login("owner-admin@example.test", PASSWORD, "127.0.0.1"))

    def test_authentication_flood_limits_source_and_global_buckets(self):
        now = [1000.0]
        store = LocalAuthStore(self.db, rate_limit_key=RATE_KEY, clock=lambda: now[0])
        store.initialize_schema()
        for n in range(30):
            admitted, _ = store._reserve_auth_attempt(f"unknown-{n}", "198.51.100.4")
            self.assertTrue(admitted)
        admitted, _ = store._reserve_auth_attempt("different-user", "198.51.100.4")
        self.assertFalse(admitted)
        now[0] += 300
        # Global volume is independent from source buckets; distribute attempts across IPs.
        for n in range(120):
            admitted, _ = store._reserve_auth_attempt(f"global-{n}", f"198.51.100.{n + 1}")
            self.assertTrue(admitted)
        admitted, _ = store._reserve_auth_attempt("global-overflow", "203.0.113.2")
        self.assertFalse(admitted)

    def test_global_limit_is_atomic_under_concurrent_sources(self):
        store = LocalAuthStore(self.db, rate_limit_key=RATE_KEY)
        store.initialize_schema()
        def submit(n):
            return store._reserve_auth_attempt(f"parallel-{n}", f"198.51.100.{n + 1}")[0]
        with ThreadPoolExecutor(max_workers=12) as pool:
            admitted = list(pool.map(submit, range(130)))
        self.assertEqual(sum(admitted), 120)

    def test_logout_requires_csrf_and_revocation_is_read_from_database(self):
        admin_id = self.bootstrap_admin()
        self.assertEqual(self.login().status_code, 303)
        missing = self.client.post("/dashboard/logout")
        self.assertEqual(missing.status_code, 400)
        token = self.csrf()
        # `_nav.html` submits the token using form field `csrf`.
        logout = self.client.post("/dashboard/logout", data={"csrf": token})
        self.assertEqual(logout.status_code, 303)
        self.assertEqual(self.client.get("/dashboard/").status_code, 302)
        self.login()
        session_version = self.store.get_active_admin(admin_id)["session_version"]
        self.assertTrue(self.store.revoke_admin_sessions(
            admin_id, expected_session_version=session_version))
        self.assertEqual(self.client.get("/dashboard/").status_code, 302)

    def test_logout_revokes_other_authenticated_sessions_for_same_admin(self):
        self.bootstrap_admin()
        self.assertEqual(self.login().status_code, 303)
        other = self.app.test_client()
        other.get("/dashboard/login")
        with other.session_transaction() as browser_session:
            other_csrf = browser_session["csrf"]
        self.assertEqual(other.post("/dashboard/login", data={
            "username": "owner-admin@example.test", "password": PASSWORD,
            "csrf_token": other_csrf}).status_code, 303)
        self.assertEqual(other.get("/dashboard/").status_code, 200)

        token = self.csrf()
        logout = self.client.post("/dashboard/logout", data={"csrf": token})
        self.assertEqual(logout.status_code, 303)
        self.assertEqual(self.client.get("/dashboard/").status_code, 302)
        self.assertEqual(other.get("/dashboard/").status_code, 302)

    def test_stale_signed_session_cannot_revoke_a_newer_login(self):
        admin_id = self.bootstrap_admin()
        self.assertEqual(self.login().status_code, 303)
        original_token = self.csrf()
        with self.client.session_transaction() as current_session:
            old_epoch = current_session["standalone_session_version"]
        self.assertEqual(self.client.post("/dashboard/logout", data={
            "csrf": original_token}).status_code, 303)

        fresh = self.app.test_client()
        fresh.get("/dashboard/login")
        with fresh.session_transaction() as fresh_session:
            fresh_token = fresh_session["csrf"]
        self.assertEqual(fresh.post("/dashboard/login", data={
            "username": "owner-admin@example.test", "password": PASSWORD,
            "csrf_token": fresh_token}).status_code, 303)

        stale = self.app.test_client()
        with stale.session_transaction() as stale_session:
            stale_token = STALE_CSRF
            stale_session["csrf"] = stale_token
            stale_session["standalone_admin_id"] = admin_id
            stale_session["standalone_session_version"] = old_epoch
        stale_logout = stale.post("/dashboard/logout", data={
            "csrf": stale_token})
        self.assertEqual(stale_logout.status_code, 303)
        self.assertEqual(fresh.get("/dashboard/").status_code, 200)

    def test_logout_reports_unavailable_when_session_epoch_cannot_be_revoked(self):
        self.bootstrap_admin()
        self.assertEqual(self.login().status_code, 303)
        token = self.csrf()
        with patch.object(self.components.store, "revoke_admin_sessions",
                          side_effect=OSError("db unavailable")):
            response = self.client.post("/dashboard/logout", data={"csrf": token})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(self.client.get("/dashboard/").status_code, 302)

    def test_authorization_requires_live_superadmin_and_core_admin_permission(self):
        self.bootstrap_admin()
        forged = Identity("invented-admin", None, "superadmin", True)
        with self.app.test_request_context("/"):
            decision = self.components.services.authorization.authorize(
                AuthorizationRequest(forged, "admin:plugins"))
        self.assertFalse(decision.allowed)
        self.assertEqual(self.login().status_code, 303)
        with self.client:
            self.client.get("/dashboard/")
            current = self.components.services.identity.current_identity()
            allowed = self.components.services.authorization.authorize(
                AuthorizationRequest(current, "admin:plugins"))
            denied = self.components.services.authorization.authorize(
                AuthorizationRequest(current, "hosting:view"))
        self.assertTrue(allowed.allowed)
        self.assertFalse(denied.allowed)

    def test_signed_session_and_identity_survive_app_recreation(self):
        self.bootstrap_admin()
        self.assertEqual(self.login().status_code, 303)
        cookie = self.client.get_cookie(self.app.config["SESSION_COOKIE_NAME"])
        self.assertIsNotNone(cookie)

        app2 = Flask(__name__, template_folder=str(
            Path(__file__).resolve().parents[1] / "templates"))
        app2.secret_key = self.app.secret_key
        app2.config.update(TESTING=True, PERMANENT_SESSION_LIFETIME=timedelta(hours=4))
        components2 = create_local_auth_components(
            self.db, rate_limit_key=RATE_KEY)
        app2.extensions["47flare.csrf"] = components2.csrf
        app2.register_blueprint(components2.login_blueprint)

        @app2.get("/dashboard/")
        def dashboard_after_restart():
            identity = components2.services.identity.current_identity()
            if identity is None:
                return redirect("/dashboard/login")
            return jsonify({"role": identity.role, "subject": identity.subject_id})

        restarted = app2.test_client()
        restarted.set_cookie(self.app.config["SESSION_COOKIE_NAME"], cookie.value)
        response = restarted.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["role"], "superadmin")

    def test_bootstrap_cli_requires_marker_private_root_and_refuses_second_admin(self):
        instance = self.root / "instance"
        instance.mkdir(mode=0o700)
        marker = instance / "standalone.json"
        marker.write_text('{"format":"47flare-standalone-v1"}', encoding="utf-8")
        db = instance / "standalone.sqlite3"
        with patch("core.local_auth_admin.sys.stdin.isatty", return_value=True), \
                patch("core.local_auth_admin.sys.stdout.isatty", return_value=True), \
                patch("builtins.input", return_value="owner-admin@example.test"), \
                patch("core.local_auth_admin.getpass.getpass", side_effect=[PASSWORD, PASSWORD]):
            self.assertEqual(bootstrap(db), 0)
        with patch("core.local_auth_admin.sys.stdin.isatty", return_value=True), \
                patch("core.local_auth_admin.sys.stdout.isatty", return_value=True), \
                patch("builtins.input", side_effect=AssertionError("must not prompt")):
            self.assertEqual(bootstrap(db), 3)
        self.assertTrue(LocalAuthStore(db).has_admin())


if __name__ == "__main__":
    unittest.main(verbosity=2)
