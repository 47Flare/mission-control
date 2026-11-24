import hashlib
import re
import secrets
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from flask import Flask

from core.administration import AdministrationStore
from core.csrf import SessionCSRF
from core.local_auth import LocalAuthStore, _hash_password, _verify_password
from core.password_recovery import (PasswordRecoveryStore, configured_public_origin,
                                    register_password_recovery)


class Clock:
    def __init__(self, value=2_000_000_000.0):
        self.value = value

    def __call__(self):
        return self.value


class FakeMailer:
    configured = True

    def __init__(self, state="sent"):
        self.state = state
        self.submissions = []

    def send_password_reset(self, *, recipient, reset_url):
        self.submissions.append((recipient, reset_url))
        return type("Submission", (), {"state": self.state})()


class PasswordRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Path(self.temp.name) / "standalone.sqlite3"
        self.key = b"k" * 32
        self.clock = Clock()
        self.local = LocalAuthStore(self.database, rate_limit_key=self.key, clock=self.clock)
        self.local.initialize_schema()
        self.admin = AdministrationStore(self.database, dev_test_users_host_enabled=True)
        self.admin.initialize_schema()
        self.admin.set_dev_test_users_enabled("test-suite", True)
        self.local.bootstrap_admin("admin@example.invalid", "admin-initial-password-0001")
        self.client_id = "client_synthetic_1"
        self._insert_client()
        self.store = PasswordRecoveryStore(self.database, key=self.key, clock=self.clock)
        self.store.initialize_schema()

    def tearDown(self):
        self.temp.cleanup()

    def _connect(self):
        db = sqlite3.connect(self.database)
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def _insert_client(self, *, email="client@example.invalid", status="active",
                       local_password=True, session_version=7, client_id=None):
        now = "2033-05-18T00:00:00+00:00"
        client_id = client_id or self.client_id
        db = self._connect()
        try:
            db.execute("INSERT OR IGNORE INTO core_accounts(id,name,status,created_at,updated_at,is_test) "
                       "VALUES('acct_synthetic','Synthetic','active',?,?,1)", (now, now))
            db.execute("INSERT INTO core_users(id,username,display_name,email,role,local_admin_id,status,"
                       "created_at,updated_at,is_test) VALUES(?,?,?,?,'client',NULL,?,?,?,1)",
                       (client_id, email, "Synthetic Client", email, status, now, now))
            db.execute("INSERT INTO core_memberships(user_id,account_id,role,created_at) "
                       "VALUES(?,?, 'member',?)", (client_id, "acct_synthetic", now))
            db.execute("INSERT INTO core_client_credentials(user_id,password_hash,session_version,updated_at,"
                       "must_change_password) VALUES(?,?,?,?,1)",
                       (client_id, _hash_password("client-initial-password-0001"), session_version, now))
            if local_password:
                db.execute("INSERT INTO core_authentication_methods(id,user_id,provider,provider_subject,created_at) "
                           "VALUES(?,?,'local_password',?,?)",
                           ("auth_" + client_id, client_id, client_id, now))
            db.commit()
        finally:
            db.close()

    def _token(self, email="client@example.invalid"):
        issued = self.store.begin(email, "192.0.2.10")
        self.assertIsNotNone(issued)
        return issued

    def test_client_reset_hashes_password_invalidates_epoch_and_preserves_google(self):
        issued = self._token()
        db = self._connect()
        try:
            db.execute("INSERT INTO core_authentication_methods(id,user_id,provider,provider_subject,created_at) "
                       "VALUES('google_client','client_synthetic_1','google','google-subject-stable','now')")
            db.commit()
        finally:
            db.close()
        self.assertTrue(self.store.consume(issued.token, "new-synthetic-password-0001"))
        self.assertFalse(self.store.consume(issued.token, "another-synthetic-password-0002"))
        db = self._connect()
        try:
            credential = db.execute("SELECT password_hash,session_version,must_change_password "
                                    "FROM core_client_credentials WHERE user_id=?",
                                    (self.client_id,)).fetchone()
            providers = db.execute("SELECT provider,provider_subject FROM core_authentication_methods "
                                   "WHERE user_id=? ORDER BY provider", (self.client_id,)).fetchall()
            raw_tokens = db.execute("SELECT token_hash FROM core_password_recovery_tokens").fetchall()
        finally:
            db.close()
        self.assertTrue(_verify_password("new-synthetic-password-0001", credential[0]))
        self.assertEqual((credential[1], credential[2]), (8, 0))
        self.assertIsNone(self.local.authenticate_identity(
            "client@example.invalid", "client-initial-password-0001", "192.0.2.20",
            client_store=self.admin, allow_test_users=True))
        login = self.local.authenticate_identity(
            "client@example.invalid", "new-synthetic-password-0001", "192.0.2.20",
            client_store=self.admin, allow_test_users=True)
        self.assertIsNotNone(login)
        self.assertEqual(login.client_session_version, 8)
        self.assertEqual([tuple(row) for row in providers], [
            ("google", "google-subject-stable"), ("local_password", "client_synthetic_1")])
        self.assertEqual(raw_tokens[0][0], hashlib.sha256(issued.token.encode()).hexdigest())
        self.assertNotEqual(raw_tokens[0][0], issued.token)

    def test_admin_reset_increments_epoch_without_touching_google_association(self):
        admin = self.local._find_admin("admin@example.invalid")
        db = self._connect()
        try:
            db.execute("INSERT INTO core_users(id,username,display_name,email,role,local_admin_id,status,"
                       "created_at,updated_at) VALUES(?,?,?,?, 'superadmin',?,'active','now','now')",
                       (admin["admin_id"], "admin@example.invalid", "Synthetic Admin",
                        "admin@example.invalid", admin["admin_id"]))
            db.execute("INSERT INTO core_authentication_methods(id,user_id,provider,provider_subject,created_at) "
                       "VALUES('google_admin',?,'google','stable-admin-subject','now')",
                       (admin["admin_id"],))
            db.commit()
        finally:
            db.close()
        issued = self._token("admin@example.invalid")
        self.assertEqual(issued.principal_kind, "admin")
        self.assertTrue(self.store.consume(issued.token, "admin-new-synthetic-password-0001"))
        current = self.local._find_admin("admin@example.invalid")
        self.assertEqual(current["session_version"], 2)
        self.assertTrue(_verify_password("admin-new-synthetic-password-0001", current["password_hash"]))
        self.assertIsNone(self.local.authenticate(
            "admin@example.invalid", "admin-initial-password-0001", "192.0.2.21"))
        self.assertIsNotNone(self.local.authenticate(
            "admin@example.invalid", "admin-new-synthetic-password-0001", "192.0.2.21"))
        db = self._connect()
        try:
            subject = db.execute("SELECT provider_subject FROM core_authentication_methods "
                                 "WHERE id='google_admin'").fetchone()[0]
        finally:
            db.close()
        self.assertEqual(subject, "stable-admin-subject")

    def test_expiry_single_use_reissue_and_concurrent_consumption(self):
        first = self._token()
        second = self._token()
        self.assertFalse(self.store.consume(first.token, "first-synthetic-password-0001"))
        outcomes = []
        barrier = threading.Barrier(2)

        def consume():
            barrier.wait()
            outcomes.append(self.store.consume(second.token, "second-synthetic-password-0001"))

        workers = [threading.Thread(target=consume) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        self.assertEqual(sorted(outcomes), [False, True])
        third = self._token()
        self.clock.value += 31 * 60
        self.assertFalse(self.store.consume(third.token, "expired-synthetic-password-0001"))

    def test_disabled_or_google_only_client_cannot_receive_reset(self):
        issued = self._token()
        self.assertIsNotNone(issued)
        db = self._connect()
        try:
            db.execute("UPDATE core_users SET status='disabled' WHERE id=?", (self.client_id,))
            db.commit()
        finally:
            db.close()
        self.assertFalse(self.store.consume(issued.token, "disabled-synthetic-password-0001"))
        self._insert_client(email="google-only@example.invalid", local_password=False,
                            client_id="client_synthetic_google_only")
        self.assertIsNone(self.store.begin("google-only@example.invalid", "192.0.2.11"))

    def test_route_requires_csrf_and_returns_generic_response(self):
        csrf = SessionCSRF(session_token_key="csrf", form_token_fields=("csrf",))
        mailer = FakeMailer()
        app = Flask(__name__)
        app.secret_key = "test-only-secret-key"
        register_password_recovery(app, store=self.store, csrf=csrf, mailer=mailer,
                                   public_origin="https://mc.47flare.com")
        client = app.test_client()
        denied = client.post("/auth/password-recovery", json={"email": "client@example.invalid"})
        self.assertEqual(denied.status_code, 400)
        with client.session_transaction() as session:
            token = secrets.token_urlsafe(32)
            session["csrf"] = token
        headers = {"X-CSRF-Token": token}
        known = client.post("/auth/password-recovery", json={"email": "client@example.invalid"},
                            headers=headers)
        unknown = client.post("/auth/password-recovery", json={"email": "unknown@example.invalid"},
                              headers=headers)
        self.assertEqual((known.status_code, unknown.status_code), (202, 202))
        self.assertEqual(known.json, unknown.json)
        self.assertEqual(known.headers["Cache-Control"], "no-store")
        self.assertEqual(len(mailer.submissions), 1)
        self.assertIn("#token=", mailer.submissions[0][1])
        reset_token = mailer.submissions[0][1].split("#token=", 1)[1]
        reset = client.post("/auth/password-reset", json={
            "token": reset_token, "new_password": "route-reset-password-0001"}, headers=headers)
        replay = client.post("/auth/password-reset", json={
            "token": reset_token, "new_password": "route-reset-password-0002"}, headers=headers)
        self.assertEqual(reset.status_code, 200)
        self.assertEqual(replay.status_code, 400)
        self.assertEqual(self.local._find_admin("client@example.invalid"), None)
        with client.session_transaction() as session:
            token = session["csrf"]
        malformed = client.post("/auth/password-reset", json=["not", "an", "object"],
                                headers={"X-CSRF-Token": token})
        self.assertEqual(malformed.status_code, 400)

    def test_recovery_pages_are_localized_private_and_use_external_csp_safe_script(self):
        csrf = SessionCSRF(session_token_key="csrf", form_token_fields=("csrf",))
        mailer = FakeMailer()
        app = Flask(__name__, template_folder=str(Path(__file__).parents[1] / "templates"))
        app.secret_key = "test-only-secret-key"
        register_password_recovery(app, store=self.store, csrf=csrf, mailer=mailer,
                                   public_origin="https://mc.47flare.com")
        client = app.test_client()

        recovery = client.get("/dashboard/password-recovery")
        reset = client.get("/dashboard/reset-password", headers={"Accept-Language": "en"})
        self.assertEqual(recovery.status_code, 200)
        self.assertEqual(recovery.headers["Cache-Control"], "no-store")
        self.assertEqual(recovery.headers["Referrer-Policy"], "no-referrer")
        self.assertIn('action="/auth/password-recovery"', recovery.get_data(as_text=True))
        self.assertIn('href="/dashboard/password-recovery"',
                      Path(__file__).parents[1].joinpath("templates", "standalone_login.html")
                      .read_text(encoding="utf-8"))
        recovery_html = recovery.get_data(as_text=True)
        self.assertIn("/static/password-recovery.js", recovery_html)
        self.assertNotIn("<script>", recovery_html)
        self.assertIn("Set a new password", reset.get_data(as_text=True))
        self.assertEqual(reset.status_code, 200)
        self.assertEqual(reset.headers["Cache-Control"], "no-store")
        self.assertEqual(reset.headers["Referrer-Policy"], "no-referrer")
        self.assertIn('lang="en"', reset.get_data(as_text=True))
        self.assertIn('action="/auth/password-reset"', reset.get_data(as_text=True))
        self.assertIn('minlength="14"', reset.get_data(as_text=True))
        reset_html = reset.get_data(as_text=True)
        self.assertIn("/static/password-recovery.js", reset_html)
        self.assertNotIn("<script>", reset_html)
        self.assertIn('id="reset-login-link"', reset_html)
        self.assertIn('href="/dashboard/password-recovery"', reset_html)
        script = Path(__file__).parents[1].joinpath(
            "core", "static", "password-recovery.js").read_text(encoding="utf-8")
        self.assertIn("let token = ''", script)
        self.assertIn("response.status === 200", script)
        self.assertIn("response.status === 400", script)
        self.assertIn("copy.invalidLink", script)
        self.assertIn("copy.requestError", script)
        self.assertIn("copy.resetError", script)
        self.assertIn("window.history.replaceState", script)
        csrf_match = re.search(r'name="csrf_token" value="([^"]+)"', recovery_html)
        self.assertIsNotNone(csrf_match)
        submitted = client.post("/auth/password-recovery",
            json={"email": "client@example.invalid"},
            headers={"X-CSRF-Token": csrf_match.group(1)})
        self.assertEqual(submitted.status_code, 202)
        self.assertEqual(submitted.json.get("status"), "accepted")
        self.assertEqual(len(mailer.submissions), 1)

    def test_failed_email_cancels_token_and_origin_is_configured_not_host_derived(self):
        mailer = FakeMailer(state="failed")
        csrf = SessionCSRF(session_token_key="csrf", form_token_fields=("csrf",))
        app = Flask(__name__)
        app.secret_key = "test-only-secret-key"
        register_password_recovery(app, store=self.store, csrf=csrf, mailer=mailer,
                                   public_origin="https://mc.47flare.com")
        client = app.test_client()
        with client.session_transaction() as session:
            token = secrets.token_urlsafe(32)
            session["csrf"] = token
        response = client.post("/auth/password-recovery", json={"email": "client@example.invalid"},
                               headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 202)
        sent_token = mailer.submissions[0][1].split("#token=", 1)[1]
        self.assertFalse(self.store.consume(sent_token, "new-synthetic-password-0001"))
        self.assertEqual(configured_public_origin({"FLAREBO_PASSWORD_RESET_BASE_URL":
            "https://mc.47flare.com", "HTTP_HOST": "evil.invalid"}), "https://mc.47flare.com")
        for bad in ("http://mc.47flare.com", "https://user@mc.47flare.com",
                    "https://mc.47flare.com/path", "//mc.47flare.com"):
            self.assertIsNone(configured_public_origin({"FLAREBO_PASSWORD_RESET_BASE_URL": bad}))

    def test_rate_limits_are_pseudonymous_and_enforced(self):
        for _ in range(5):
            self.store.begin("unknown@example.invalid", "192.0.2.12")
        denied = self.store.begin("unknown@example.invalid", "192.0.2.12")
        self.assertIsNone(denied)
        db = self._connect()
        try:
            bucket_values = [row[0] for row in db.execute(
                "SELECT bucket_hash FROM core_password_recovery_limits")]
        finally:
            db.close()
        self.assertTrue(bucket_values)
        self.assertTrue(all(len(value) == 64 for value in bucket_values))
        self.assertTrue(all("unknown@example.invalid" not in value for value in bucket_values))


if __name__ == "__main__":
    unittest.main()
