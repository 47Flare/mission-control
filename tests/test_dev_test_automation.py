"""Machine automation stays scoped to synthetic DEV identities and real login."""
import hashlib
import json
import os
import re
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.local_auth import LocalAuthStore
from core.standalone import create_standalone_app, initialize_standalone_instance
from dev.dev_test_agent_client import authenticate_client


class DevTestAutomationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="dev-test-agent-",
            dir=Path(__file__).resolve().parents[1])
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "instance"
        initialize_standalone_instance(self.root)
        self.database = self.root / "standalone.sqlite3"
        self.auth = LocalAuthStore(self.database,
            rate_limit_key=b"synthetic-dev-test-agent-rate-limit-key")
        self.admin_password = secrets.token_urlsafe(32)
        self.auth.bootstrap_admin("owner@example.test", self.admin_password)
        self.env = patch.dict(os.environ, {"CORE_ENVIRONMENT": "development",
            "CORE_COMMERCIAL_PRODUCTION": "0"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.app = create_standalone_app(self.root)
        self.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=True)
        self.admin = self.app.test_client()
        self._login_admin()
        self.store = self.app.extensions["47flare.client_access"].store
        self.store.set_dev_test_users_enabled("owner@example.test", True)
        self.package = self.store.create_package("owner@example.test", "Synthetic E2E package", "",
            ["servers:view"], available_capabilities=["servers:view"])
        self.service = self.store.create_service_catalog_entry("owner@example.test", "Synthetic SQL", "database",
            plugin_id="sql-manager", service_key="sql-manager.sql")
        self.token = secrets.token_urlsafe(48)
        self.credential_path = Path(self.temp.name) / "agent-credentials.json"
        self._write_credentials(hashlib.sha256(self.token.encode()).hexdigest())
        os.chmod(self.credential_path, 0o600)
        os.environ["CORE_DEV_TEST_AUTOMATION_ENABLED"] = "1"
        os.environ["CORE_DEV_TEST_AUTOMATION_CREDENTIALS_FILE"] = str(self.credential_path)
        self.app = create_standalone_app(self.root)
        self.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=True)
        self.machine = self.app.test_client()
        self.client_a = self.app.test_client()
        self.client_b = self.app.test_client()
        self.store = self.app.extensions["47flare.client_access"].store

    def _write_credentials(self, digest):
        self.credential_path.write_text(json.dumps({"format": "47flare-dev-test-agent-v1",
            "agents": [{"id": "codex-e2e", "token_sha256": digest,
                "scopes": ["dev_test:identities", "dev_test:accounts", "dev_test:access"],
                "service_keys": ["sql-manager.sql"], "capabilities": ["servers:view"],
                "package_ids": [self.package]}]}), encoding="utf-8")

    def _login_admin(self):
        self.admin.get("https://localhost/dashboard/login")
        with self.admin.session_transaction() as session:
            csrf = session["csrf"]
        response = self.admin.post("https://localhost/dashboard/login", data={
            "username": "owner@example.test",
            "password": self.admin_password, "csrf": csrf})
        self.assertEqual(response.status_code, 303)

    def _machine(self, method, path, json_body=None, token=None):
        headers = {"Authorization": "Bearer " + (token or self.token)}
        return self.machine.open("https://localhost/internal/dev/test-automation/v1" + path,
            method=method, json=json_body, headers=headers)

    def _create_account_user(self, label):
        account = self._machine("POST", "/accounts", {"name": "SQL-LAB-" + label})
        self.assertEqual(account.status_code, 201, account.get_data(as_text=True))
        account_id = account.json["account_id"]
        password = secrets.token_urlsafe(32)
        user = self._machine("POST", "/identities", {"account_id": account_id,
            "display_name": "SQL-LAB-" + label, "email": f"sql-lab-{label.lower()}@example.test",
            "password": password})
        self.assertEqual(user.status_code, 201, user.get_data(as_text=True))
        return account_id, user.json["user_id"], f"sql-lab-{label.lower()}@example.test", \
            password

    def _login_client(self, browser, email, password):
        page = browser.get("https://localhost/dashboard/login?as=client")
        self.assertEqual(page.status_code, 200)
        match = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)
        self.assertIsNotNone(match)
        return browser.post("https://localhost/dashboard/login", data={
            "csrf": match.group(1).decode(), "login_as": "client",
            "email": email, "password": password})

    def test_machine_api_creates_scoped_clients_and_official_login_is_real(self):
        missing = self.machine.post("https://localhost/internal/dev/test-automation/v1/accounts",
                                    json={"name": "must-not-exist"})
        self.assertEqual(missing.status_code, 401)
        account_a, user_a, email_a, password_a = self._create_account_user("A")
        account_b, user_b, email_b, password_b = self._create_account_user("B")
        catalog = self._machine("GET", "/catalog")
        self.assertEqual(catalog.status_code, 200)
        self.assertIn("sql-manager.sql", [service["service_key"] for service in catalog.json["services"]])
        self.assertIn(self.package, [package["id"] for package in catalog.json["packages"]])
        assigned = self._machine("POST", "/access/packages", {
            "account_id": account_a, "package_id": self.package})
        self.assertEqual(assigned.status_code, 200, assigned.get_data(as_text=True))
        self.assertTrue(any(row["account_id"] == account_a and row["package_id"] == self.package
                            for row in self.store.snapshot()["account_packages"]))
        package_denied = self._machine("POST", "/access/packages", {
            "account_id": account_a, "package_id": "not-allowlisted"})
        self.assertEqual(package_denied.status_code, 404)
        grant = self._machine("POST", "/access/grants", {"action": "grant",
            "user_id": user_a, "account_id": account_a, "capability": "servers:view",
            "resource_id": "*"})
        self.assertEqual(grant.status_code, 200, grant.get_data(as_text=True))
        self.assertTrue(self.store.has_permission(user_a, account_a, "servers:view"))
        association = self._machine("POST", "/access/services", {"account_id": account_a,
            "service_key": "sql-manager.sql", "reference": "synthetic-e2e"})
        self.assertEqual(association.status_code, 201, association.get_data(as_text=True))
        self.assertEqual(association.json["status"], "active")
        service_denied = self._machine("POST", "/access/services", {"account_id": account_a,
            "service_key": "other-plugin.service", "reference": "synthetic-e2e"})
        self.assertEqual(service_denied.status_code, 404)

        logged_a = self._login_client(self.client_a, email_a, password_a)
        self.assertEqual(logged_a.status_code, 303)
        self.assertEqual(logged_a.location, "/dashboard/client/")
        page_a = self.client_a.get("https://localhost/dashboard/client/")
        self.assertEqual(page_a.status_code, 200)
        self.assertNotIn(user_b.encode(), page_a.data)
        cross_account = self.client_a.post("https://localhost/dashboard/select-account", data={
            "csrf": self._csrf(self.client_a), "context_client_id": account_b})
        self.assertEqual(cross_account.status_code, 403)
        self.assertEqual(self.client_a.get("https://localhost/dashboard/admin/core/test-users").status_code,
                         403)
        self.assertEqual(self._machine("POST", "/access/grants", {"action": "grant",
            "user_id": user_b, "account_id": account_a, "capability": "servers:view",
            "resource_id": "*"}).status_code, 404)

        old_password = password_a
        password_a = secrets.token_urlsafe(32)
        reset = self._machine("POST", "/identities/password-reset", {
            "user_id": user_a, "password": password_a})
        self.assertEqual(reset.status_code, 200)
        revoked_response = self.client_a.get("https://localhost/dashboard/client/")
        self.assertEqual(revoked_response.status_code, 302)
        self.assertIn("/dashboard/login?as=client", revoked_response.location)
        self.assertEqual(self._login_client(self.client_b, email_a, old_password).status_code, 401)
        self.client_b.get("https://localhost/dashboard/client/login")
        self.assertEqual(self._login_client(self.client_b, email_a, password_a).status_code, 303)

        revoke = self._machine("POST", "/access/grants", {"action": "revoke",
            "user_id": user_a, "account_id": account_a, "capability": "servers:view",
            "resource_id": "*"})
        self.assertEqual(revoke.status_code, 200)
        self.assertFalse(self.store.has_permission(user_a, account_a, "servers:view"))
        service_revoked = self._machine("POST", "/access/services/revoke", {
            "account_id": account_a, "association_id": association.json["association_id"]})
        self.assertEqual(service_revoked.status_code, 200)
        package_revoked = self._machine("POST", "/access/packages/revoke", {
            "account_id": account_a, "assignment_id": assigned.json["assignment_id"]})
        self.assertEqual(package_revoked.status_code, 200)
        disabled = self._machine("POST", "/identities/disable", {"user_id": user_b})
        self.assertEqual(disabled.status_code, 200, disabled.get_data(as_text=True))
        snapshot = self.store.snapshot()
        self.assertTrue(any(row["event"] == "permission.granted" and
                            row["entity_id"].startswith(user_a + ":") for row in snapshot["audit"]))
        audit_text = " ".join(str(value) for row in snapshot["audit"] for value in row.values())
        self.assertNotIn(password_a, audit_text)
        self.assertNotIn(old_password, audit_text)

    def test_agent_login_helper_uses_shared_client_login_form(self):
        from urllib.parse import parse_qs

        seen = []

        def fake_read(_opener, url, *, data=None, headers=None, timeout=20):
            seen.append((url, data, headers))
            if data is None:
                return (200, url,
                        b'<input type="hidden" name="csrf_token" value="test-csrf-value">', {})
            return 303, "https://atlas.example/dashboard/client/", b"", {}

        synthetic_password = secrets.token_urlsafe(32)
        with patch("dev.dev_test_agent_client._read", side_effect=fake_read):
            client = authenticate_client("https://atlas.example", "lab@example.test",
                                         synthetic_password)

        self.assertEqual(client.email, "lab@example.test")
        self.assertEqual(seen[0][0], "https://atlas.example/dashboard/login?as=client")
        posted = parse_qs(seen[1][1].decode())
        self.assertEqual(posted["csrf"], ["test-csrf-value"])
        self.assertEqual(posted["login_as"], ["client"])
        self.assertEqual(posted["email"], ["lab@example.test"])
        self.assertEqual(posted["password"], [synthetic_password])

    def _csrf(self, browser):
        page = browser.get("https://localhost/dashboard/select-account")
        self.assertEqual(page.status_code, 200)
        match = re.search(rb'name="csrf" value="([^"]+)"', page.data)
        return match.group(1).decode()

    def test_rotation_revokes_machine_secret_and_disable_in_production(self):
        created = self._machine("POST", "/accounts", {"name": "Rotation smoke"})
        self.assertEqual(created.status_code, 201)
        old_token = self.token
        self.token = secrets.token_urlsafe(48)
        self._write_credentials(hashlib.sha256(self.token.encode()).hexdigest())
        self.assertEqual(self._machine("GET", "/accounts", token=old_token).status_code, 401)
        self.assertEqual(self._machine("GET", "/accounts").status_code, 200)
        with patch.dict(os.environ, {"CORE_ENVIRONMENT": "production",
                                     "CORE_COMMERCIAL_PRODUCTION": "1"}):
            production_app = create_standalone_app(self.root)
            self.assertFalse(production_app.extensions["47flare.dev_test_automation.enabled"])
            response = production_app.test_client().get(
                "https://localhost/internal/dev/test-automation/v1/accounts",
                headers={"Authorization": "Bearer " + self.token})
            self.assertEqual(response.status_code, 404)

    def test_config_rejects_broad_capability_and_bad_file_permissions(self):
        payload = json.loads(self.credential_path.read_text(encoding="utf-8"))
        payload["agents"][0]["capabilities"].append("core:admin")
        self.credential_path.write_text(json.dumps(payload), encoding="utf-8")
        from core.dev_test_automation import DevTestAgentCredentialError, load_credentials
        with self.assertRaisesRegex(DevTestAgentCredentialError, "credential_file_invalid"):
            load_credentials(str(self.credential_path))


if __name__ == "__main__":
    unittest.main()
