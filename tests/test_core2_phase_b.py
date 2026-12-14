from __future__ import annotations

import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import patch
from flask import Blueprint, Flask
from werkzeug.routing import Rule

from core.administration import AdministrationStore
from core.local_auth import LocalAuthStore
from core.contracts import AuthorizationDecision, Identity, PluginManifest
from core.plugins import PluginSource
from core.phase_b_routes import (_RESOURCE_AREAS_BY_TYPE, _client_service_cards,
                                 _customer_operation_failure_diagnostic, _safe_service_label,
                                 _storage_resource_presentation)
from core.dashboard_shell import _plugin_menu_allowed_for_dashboard
from core.standalone import create_standalone_app, initialize_standalone_instance


class FakeMailer:
    configured = True

    def __init__(self):
        self.calls=[]

    def send_activation_invite(self, **values):
        from core.transactional_mail import MailSubmission
        self.calls.append(values)
        return MailSubmission("sent")


class Core2PhaseBTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="core2-phase-b-")
        self.root = Path(self.temp.name) / "instance"
        initialize_standalone_instance(self.root)
        self.db = self.root / "standalone.sqlite3"
        self.auth = LocalAuthStore(self.db, rate_limit_key=b"synthetic-phase-b-rate-limit-key-32")
        self.actor = self.auth.bootstrap_admin(
            "owner@example.test", "Synthetic-Phase-B-Superadmin-Passphrase-2032!")
        self.store = AdministrationStore(self.db)
        self.app = create_standalone_app(self.root)
        self.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=True)
        self.admin = self.app.test_client()
        self.login_admin()

    def tearDown(self):
        self.temp.cleanup()

    def csrf(self, client, path):
        client.get(path)
        with client.session_transaction() as session:
            return session["csrf"]

    def login_admin(self):
        token = self.csrf(self.admin, "/dashboard/login") if hasattr(self, "admin") else None
        # During setUp the client is assigned after the app is composed.
        if token is None:
            return
        result = self.admin.post("/dashboard/login", data={
            "username": "owner@example.test",
            "password": "Synthetic-Phase-B-Superadmin-Passphrase-2032!",
            "csrf": token,
        })
        self.assertEqual(result.status_code, 303)

    def test_permissions_workspace_is_account_first_and_rejects_cross_account_user(self):
        account_a = self.store.mutate(self.actor, "account_create", {"name": "Permissions UX Synthetic A"})
        account_b = self.store.mutate(self.actor, "account_create", {"name": "Permissions UX Synthetic B"})
        user_a = self._active_synthetic_client(account_a, "permissions.a@example.test", "Permissions A")
        user_b = self._active_synthetic_client(account_b, "permissions.b@example.test", "Permissions B")

        listing = self.admin.get("/dashboard/admin/core/permissions")
        self.assertEqual(listing.status_code, 200)
        self.assertIn(b"Permissions UX Synthetic A", listing.data)
        self.assertIn(b"data-classification-filter", listing.data)
        self.assertIn(b"core_permissions.js", listing.data)
        self.assertIn(b"command-search", listing.data)
        self.assertIn(b'class="dock"', listing.data)
        self.assertNotIn(b"permission_grant", listing.data)
        english = self.admin.get("/dashboard/admin/core/permissions?lang=en")
        self.assertEqual(english.status_code, 200)
        self.assertIn(b"Customers and laboratory", english.data)

        account_page = self.admin.get(f"/dashboard/admin/core/permissions?account_id={account_a}")
        self.assertEqual(account_page.status_code, 200)
        self.assertIn(b"Permissions A", account_page.data)
        self.assertNotIn(b"Permissions B", account_page.data)
        self.assertNotIn("Histórico e segurança".encode(), account_page.data)

        user_page = self.admin.get(
            f"/dashboard/admin/core/permissions?account_id={account_a}&user_id={user_a}")
        self.assertEqual(user_page.status_code, 200)
        self.assertIn("Papel:".encode(), user_page.data)
        self.assertIn(b"servers:view", user_page.data)
        self.assertEqual(self.admin.get(
            f"/dashboard/admin/core/permissions?account_id={account_a}&user_id={user_b}").status_code,
            404)
        self.assertEqual(self.admin.get(
            "/dashboard/admin/core/permissions?account_id=unknown").status_code, 404)

        client = self.app.test_client()
        login_token = self.csrf(client, "/dashboard/login")
        login = client.post("/dashboard/login", data={
            "username": "permissions.a@example.test",
            "password": "Synthetic-Identity-Access-Test-Passphrase-2032!",
            "csrf": login_token})
        self.assertEqual(login.status_code, 303)
        self.assertEqual(client.get("/dashboard/admin/core/permissions").status_code, 403)

    def test_permissions_workspace_uses_real_grant_flow_and_classification_audit(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Permissions UX Lab"})
        user = self._active_synthetic_client(account, "permissions.grant@example.test", "Grant Synthetic")
        rejected = self.admin.post("/dashboard/admin/core", data={
            "action": "account_classify", "account_id": account,
            "classification": "laboratory", "csrf": "invalid"})
        self.assertEqual(rejected.status_code, 400)
        self.assertIsNone(next(row for row in self.store.snapshot()["accounts"]
                               if row["id"] == account)["admin_classification"])
        classification = self.admin.post("/dashboard/admin/core", data={
            "csrf": self.csrf(self.admin, "/dashboard/admin/core/permissions"),
            "action": "account_classify", "account_id": account,
            "classification": "laboratory"})
        self.assertEqual(classification.status_code, 303)
        row = next(item for item in self.store.snapshot()["accounts"] if item["id"] == account)
        self.assertEqual(row["admin_classification"], "laboratory")
        self.assertEqual(self.store.has_permission(user, account, "servers:view"), False)

        grant = self.admin.post("/dashboard/admin/core", data={
            "csrf": self.csrf(self.admin, "/dashboard/admin/core/permissions"),
            "action": "permission_grant", "account_id": account,
            "user_id": user, "capability": "servers:view"})
        self.assertEqual(grant.status_code, 303)
        self.assertTrue(self.store.has_permission(user, account, "servers:view"))
        audit_events = {item["event"] for item in self.store.snapshot()["audit"]}
        self.assertIn("account.classification_changed", audit_events)
        self.assertIn("permission.granted", audit_events)

    def test_permission_grant_cannot_exceed_assigned_package_entitlements(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Permissions Package Ceiling"})
        user = self._active_synthetic_client(account, "permission.ceiling@example.test", "Ceiling Synthetic")
        package = self.store.create_package(self.actor, "Permissions Empty Synthetic Plan", "", [])
        self.store.assign_package(self.actor, account, package)
        with self.assertRaisesRegex(ValueError, "capability_not_in_package"):
            self.store.mutate(self.actor, "permission_grant", {
                "account_id": account, "user_id": user, "capability": "servers:view"})
        self.assertFalse(self.store.has_permission(user, account, "servers:view"))
        self.assertEqual(self.store.snapshot()["grants"], [])

    def _active_synthetic_client(self, account, email, name):
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": name, "email": email})
        self.store.mutate(self.actor, "membership_add_by_email", {
            "account_id": account, "email": email, "role": "member"})
        token = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.activate_client(
            token, "Synthetic-Identity-Access-Test-Passphrase-2032!"))
        return user

    def test_admin_manual_activation_requires_verified_existing_identity_and_scope(self):
        account = self.store.mutate(self.actor, "account_create", {
            "name": "Identity Access Activation Synthetic"})
        user = self._active_synthetic_client(account, "identity.access@example.test",
                                             "Identity Access Contact")
        db = sqlite3.connect(self.db)
        try:
            db.execute("UPDATE core_users SET status='pending' WHERE id=?", (user,))
            before = db.execute("SELECT session_version FROM core_client_credentials WHERE user_id=?",
                                (user,)).fetchone()[0]
            db.commit()
        finally:
            db.close()
        account_path = f"/dashboard/admin/core/accounts/{account}/infrastructure"
        access_page = self.admin.get(account_path)
        self.assertEqual(access_page.status_code, 200)
        self.assertIn(b"user_activate", access_page.data)
        response = self.admin.post("/dashboard/admin/core", data={
            "csrf": self.csrf(self.admin, account_path), "action": "user_activate",
            "user_id": user, "account_id": account})
        self.assertEqual(response.status_code, 303)
        self.assertIn("identity_activated", response.headers["Location"])
        db = sqlite3.connect(self.db)
        try:
            self.assertEqual(db.execute("SELECT status FROM core_users WHERE id=?",
                                        (user,)).fetchone()[0], "active")
            self.assertEqual(db.execute("SELECT session_version FROM core_client_credentials WHERE user_id=?",
                                        (user,)).fetchone()[0], before + 1)
        finally:
            db.close()
        events = {row["event"] for row in self.store.authentication_history(user, account)}
        self.assertIn("user.activated_by_admin", events)

        unverified = self.store.mutate(self.actor, "user_create", {
            "display_name": "Unverified Synthetic Contact", "email": "unverified@example.test"})
        self.store.mutate(self.actor, "membership_add_by_email", {
            "account_id": account, "email": "unverified@example.test", "role": "member"})
        with self.assertRaisesRegex(ValueError, "identity_activation_not_ready"):
            self.store.mutate(self.actor, "user_activate", {
                "user_id": unverified, "account_id": account})

    def test_admin_password_change_requirement_revokes_sessions_and_is_audited(self):
        account = self.store.mutate(self.actor, "account_create", {
            "name": "Identity Access Password Synthetic"})
        user = self._active_synthetic_client(account, "password.change@example.test",
                                             "Password Change Contact")
        db = sqlite3.connect(self.db)
        try:
            before = db.execute("SELECT session_version FROM core_client_credentials WHERE user_id=?",
                                (user,)).fetchone()[0]
            db.commit()
        finally:
            db.close()
        self.store.mutate(self.actor, "user_password_change_require", {
            "user_id": user, "account_id": account})
        db = sqlite3.connect(self.db)
        try:
            version, required = db.execute("SELECT session_version,must_change_password "
                "FROM core_client_credentials WHERE user_id=?", (user,)).fetchone()
            self.assertEqual(version, before + 1)
            self.assertEqual(required, 1)
        finally:
            db.close()
        self.assertTrue(self.store.client_password_change_required(user))
        self.assertIn("auth.password_change_required", {
            row["event"] for row in self.store.authentication_history(user, account)})

    def test_account_access_history_and_permission_effectiveness_are_scoped(self):
        account_a = self.store.mutate(self.actor, "account_create", {
            "name": "Identity Access History A"})
        account_b = self.store.mutate(self.actor, "account_create", {
            "name": "Identity Access History B"})
        user = self._active_synthetic_client(account_a, "history.scoped@example.test",
                                             "History Scoped Contact")
        self.store.mutate(self.actor, "membership_add", {
            "account_id": account_b, "user_id": user, "role": "member"})
        self.store.mutate(self.actor, "permission_grant", {
            "account_id": account_a, "user_id": user,
            "capability": "servers:view", "resource_id": "server-a"})
        self.store.mutate(self.actor, "permission_grant", {
            "account_id": account_b, "user_id": user,
            "capability": "servers:view", "resource_id": "server-b"})
        self.store.mutate(self.actor, "permission_revoke", {
            "account_id": account_a, "user_id": user,
            "capability": "servers:view", "resource_id": "server-a"})
        events_a = self.store.authentication_history(user, account_a)
        self.assertIn("permission.revoked", {row["event"] for row in events_a})
        self.assertEqual(sum(row["event"] == "permission.granted" for row in events_a), 1)
        details = self.store.permission_details_for_user(
            account_b, user, ["servers:view"])[0]
        self.assertEqual(details["scope_results"], [
            {"resource_id": "server-b", "effective": True}])

    def make_operation(self, *, email="new.customer@example.test", package_id="",
                       service_ids=(), features=("core.client_services",),
                       capabilities=("servers:view",), new_service=None):
        return {
            "account_name": "Synthetic Customer LLC",
            "display_name": "Synthetic Responsible",
            "email": email,
            "package_id": package_id,
            "custom_package_name": "Synthetic Custom Package" if not package_id else "",
            "features": list(features), "capabilities": list(capabilities),
            "service_ids": list(service_ids), "new_service": new_service,
        }

    def test_atomic_customer_operation_is_idempotent_and_reuses_existing_package_and_service(self):
        package = self.store.create_package(
            self.actor, "Synthetic Existing Package", "", ["servers:view"],
            features=["core.client_services"])
        catalog_service = self.store.create_service_catalog_entry(
            self.actor, "Synthetic Email Service", "email")
        values = self.make_operation(package_id=package, service_ids=[catalog_service],
                                     features=(), capabilities=())
        key = secrets.token_urlsafe(32)
        result = self.store.create_customer_operation(
            self.actor, key, values, available_capabilities=("servers:view",),
            available_features=("core.client_services",))
        replay = self.store.create_customer_operation(
            self.actor, key, values, available_capabilities=("servers:view",),
            available_features=("core.client_services",))
        self.assertFalse(result["replayed"])
        self.assertTrue(replay["replayed"])
        self.assertEqual(result["account_id"], replay["account_id"])
        self.assertEqual(result["user_id"], replay["user_id"])
        snapshot = self.store.snapshot()
        self.assertEqual(len(snapshot["accounts"]), 1)
        self.assertEqual(len(snapshot["users"]), 1)
        self.assertEqual(snapshot["memberships"][0]["role"], "manager")
        self.assertEqual(snapshot["grants"], [])
        self.assertEqual(snapshot["account_packages"][0]["package_id"], package)
        self.assertEqual(snapshot["account_services"][0]["catalog_service_id"], catalog_service)
        self.assertTrue({"account.created", "membership.created", "package.assigned"}.issubset(
            {row["event"] for row in snapshot["audit"]}))
        modified = dict(values, email="different@example.test")
        with self.assertRaisesRegex(ValueError, "operation_key_conflict"):
            self.store.create_customer_operation(self.actor, key, modified,
                available_capabilities=("servers:view",), available_features=("core.client_services",))

    def test_package_defaults_grant_only_within_ceiling_and_associate_declared_service(self):
        available = ("sql-manager:view", "sql-manager:sql-write")
        service_id = self.store.create_service_catalog_entry(
            self.actor, "Synthetic SQL Service", "database", plugin_id="sql-manager",
            service_key="sql-manager.sql")
        with self.assertRaisesRegex(ValueError, "service_not_available"):
            self.store.create_package(
                self.actor, "Synthetic Wrong Service Owner", "", [],
                default_service_keys=["sql-manager.sql"],
                available_service_keys={"sql-manager.sql": "domain-watcher"})
        package_id = self.store.create_package(
            self.actor, "Synthetic Defaults A", "", list(available),
            default_permissions=["sql-manager:view"],
            default_service_keys=["sql-manager.sql"],
            contract_terms={"storage_quota": {
                "mode": "monitoring_only", "bytes": 50_000_000_000,
                "display_unit": "GB", "include_backups": False}},
            available_capabilities=available,
            available_service_keys=("sql-manager.sql",))
        values = self.make_operation(email="defaults.a@example.test", package_id=package_id,
                                     features=(), capabilities=())
        values.pop("service_ids")  # Omitted associations resolve from this package version.
        first = self.store.create_customer_operation(
            self.actor, secrets.token_urlsafe(32), values,
            available_capabilities=available, available_service_keys=("sql-manager.sql",))
        self.assertEqual(first["contract_terms"]["storage_quota"]["bytes"], 50_000_000_000)
        first_grants = {(row["account_id"], row["capability"]) for row in self.store.snapshot()["grants"]}
        self.assertIn((first["account_id"], "sql-manager:view"), first_grants)
        self.assertNotIn((first["account_id"], "sql-manager:sql-write"), first_grants)
        association = next(row for row in self.store.snapshot()["account_services"]
                           if row["account_id"] == first["account_id"])
        self.assertEqual(association["catalog_service_id"], service_id)
        self.assertEqual(association["status"], "unprovisioned")

        version = self.store.update_package(
            self.actor, package_id, "Synthetic Defaults A", "",
            list(available), default_permissions=list(available),
            default_service_keys=["sql-manager.sql"],
            contract_terms={"storage_quota": {
                "mode": "monitoring_only", "bytes": 50_000_000_000,
                "display_unit": "GB", "include_backups": False}},
            available_capabilities=available,
            available_service_keys=("sql-manager.sql",))
        self.assertEqual(version, 2)
        second_values = self.make_operation(email="defaults.b@example.test", package_id=package_id,
                                            features=(), capabilities=())
        second_values.pop("service_ids")
        second = self.store.create_customer_operation(
            self.actor, secrets.token_urlsafe(32), second_values,
            available_capabilities=available, available_service_keys=("sql-manager.sql",))
        grants = {(row["account_id"], row["capability"]) for row in self.store.snapshot()["grants"]}
        self.assertNotIn((first["account_id"], "sql-manager:sql-write"), grants)
        self.assertIn((second["account_id"], "sql-manager:sql-write"), grants)
        assignments = {row["account_id"]: row for row in self.store.snapshot()["account_packages"]}
        self.assertEqual(assignments[first["account_id"]]["package_version"], 1)
        self.assertEqual(assignments[second["account_id"]]["package_version"], 2)

    def test_package_defaults_reject_grants_outside_ceiling_and_host_administration(self):
        with self.assertRaisesRegex(ValueError, "customer_default_exceeds_package_ceiling"):
            self.store.create_package(
                self.actor, "Synthetic Invalid Defaults", "", ["sql-manager:view"],
                default_permissions=["sql-manager:sql-write"],
                available_capabilities=("sql-manager:view", "sql-manager:sql-write"))
        with self.assertRaisesRegex(ValueError, "customer_default_permission_forbidden"):
            self.store.create_package(
                self.actor, "Synthetic Admin Defaults", "", ["admin:core"],
                default_permissions=["admin:core"],
                available_capabilities=("admin:core",))

    def test_customer_creation_uses_package_defaults_and_sets_monitoring_quota(self):
        package = self.store.create_package(
            self.actor, "Synthetic Route Defaults", "", ["servers:view"],
            default_permissions=["servers:view"],
            contract_terms={"storage_quota": {
                "mode": "monitoring_only", "bytes": 50_000_000_000,
                "display_unit": "GB", "include_backups": False}},
            available_capabilities=("servers:view",))
        token = self.csrf(self.admin, "/dashboard/admin/core/customers")
        response = self.admin.post("/dashboard/admin/core/customers", data={
            "csrf": token, "operation_key": secrets.token_urlsafe(32),
            "account_name": "Synthetic Route Defaults Account",
            "display_name": "Synthetic Route Defaults Owner",
            "email": "route-defaults@example.test", "package_id": package,
            # Empty JS fields must not erase server-side version defaults.
            "default_permissions_json": "[]", "default_permissions_explicit": "0",
            "contract_terms_json": "{}", "contract_terms_explicit": "0",
            "service_selection_explicit": "0",
        })
        self.assertEqual(response.status_code, 303, response.get_data(as_text=True))
        result = next(row for row in self.store.snapshot()["accounts"]
                      if row["name"] == "Synthetic Route Defaults Account")
        account_id = result["id"]
        owner = next(row for row in self.store.snapshot()["memberships"]
                     if row["account_id"] == account_id)
        activation = self.store.issue_activation(owner["user_id"], self.actor)
        self.assertTrue(self.store.activate_client(
            activation, "Synthetic-Route-Defaults-Passphrase-2032!"))
        self.assertTrue(self.store.has_permission(owner["user_id"], account_id, "servers:view"))
        summary = self.app.extensions["47flare.customer_storage"].account_summary(account_id)
        self.assertEqual(summary["quota_bytes"], 50_000_000_000)
        self.assertEqual(summary["quota_enforcement"], "monitoring_only")

    def test_customer_create_failure_logs_only_sanitized_sqlite_diagnostic(self):
        token = self.csrf(self.admin, "/dashboard/admin/core/customers")
        failure = sqlite3.OperationalError("no such table: core_user_permission_grants")
        with patch.object(AdministrationStore, "create_customer_operation", side_effect=failure):
            with self.assertLogs(self.app.logger.name, level="ERROR") as captured:
                response = self.admin.post("/dashboard/admin/core/customers", data={
                    "csrf": token, "operation_key": secrets.token_urlsafe(32),
                    "account_name": "Synthetic Diagnostic Account",
                    "display_name": "Synthetic Diagnostic Manager",
                    "email": "diagnostic@example.test", "package_id": "",
                    "custom_package_name": "Synthetic Diagnostic Package",
                })
        self.assertEqual(response.status_code, 503)
        logs = "\n".join(captured.output)
        self.assertIn("category=sqlite_schema_missing_table", logs)
        self.assertIn("schema_object=core_user_permission_grants", logs)
        self.assertNotIn("submitted-value-must-not-log", logs)
        self.assertNotIn("no such table", logs)
        self.assertEqual(_customer_operation_failure_diagnostic(
            TypeError("sensitive submitted value")), ("type_error", None))

    def test_customer_creation_requires_personal_quota_for_custom_per_account_package(self):
        package = self.store.create_package(
            self.actor, "Synthetic Per Account Quota", "", ["servers:view"],
            contract_terms={"storage_quota": {
                "mode": "custom_per_account", "bytes": None,
                "display_unit": "GB", "include_backups": False}},
            available_capabilities=("servers:view",))
        values = self.make_operation(email="per-quota@example.test", package_id=package,
                                     features=(), capabilities=())
        with self.assertRaisesRegex(ValueError, "account_quota_required"):
            self.store.create_customer_operation(
                self.actor, secrets.token_urlsafe(32), values,
                available_capabilities=("servers:view",))
        values["contract_terms"] = {"storage_quota": {
            "mode": "monitoring_only", "bytes": 25_000_000_000,
            "display_unit": "GB", "include_backups": False}}
        created = self.store.create_customer_operation(
            self.actor, secrets.token_urlsafe(32), values,
            available_capabilities=("servers:view",))
        self.assertEqual(created["contract_terms"]["storage_quota"]["bytes"], 25_000_000_000)

    def test_customer_form_disables_custom_package_validation_for_existing_package(self):
        package = self.store.create_package(
            self.actor, "Synthetic Existing Package", "", ["servers:view"],
            features=["core.client_services"])
        response = self.admin.get("/dashboard/admin/core/customers")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('/dashboard/core-customers.js?', html)
        script = self.admin.get('/dashboard/core-customers.js')
        self.assertEqual(script.status_code, 200)
        javascript = script.get_data(as_text=True)
        self.assertIn('input.required = isCustom && input.name === "custom_package_name"', javascript)
        self.assertIn('input.disabled = !isCustom', javascript)
        self.assertLess(javascript.index('const choice ='), javascript.index('const savedLanguage ='))
        self.assertEqual(self.app.test_client().get('/dashboard/core-customers.js').status_code, 401)
        package_script = self.admin.get('/dashboard/core-packages.js')
        self.assertEqual(package_script.status_code, 200)
        self.assertIn(b"data-default-permission", package_script.data)
        self.assertEqual(self.app.test_client().get('/dashboard/core-packages.js').status_code, 401)
        self.assertIn(f'value="{package}"', html)

    def test_core_admin_interactions_use_csp_allowed_authenticated_asset(self):
        anonymous = self.app.test_client()
        self.assertEqual(anonymous.get('/dashboard/core-admin-ui.js').status_code, 401)
        asset = self.admin.get('/dashboard/core-admin-ui.js')
        self.assertEqual(asset.status_code, 200)
        self.assertIn(b'window.confirm', asset.data)
        for path in ('/dashboard/admin/core/accounts', '/dashboard/admin/core/packages',
                     '/dashboard/admin/core/services'):
            with self.subTest(path=path):
                response = self.admin.get(path)
                self.assertEqual(response.status_code, 200)
                html = response.get_data(as_text=True)
                self.assertIn('/dashboard/core-admin-ui.js?', html)
                self.assertNotIn('<script>', html)

    def test_customer_infrastructure_view_is_superadmin_only_and_has_useful_empty_state(self):
        account_id = self.store.mutate(self.actor, "account_create",
                                       {"name": "Synthetic Infrastructure Account"})
        path = f"/dashboard/admin/core/accounts/{account_id}/infrastructure"
        self.assertEqual(self.app.test_client().get(path).status_code, 401)
        response = self.admin.get(path)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn(b"Synthetic Infrastructure Account", response.data)
        self.assertIn("Não há recursos desta área registados para esta conta".encode(), response.data)
        self.assertEqual(self.admin.get(
            "/dashboard/admin/core/accounts/unknown-account/infrastructure").status_code, 404)

    def test_customer_storage_quota_is_csrf_protected_audited_and_uses_bytes(self):
        account_id = self.store.mutate(self.actor, "account_create",
                                       {"name": "Synthetic Storage Account"})
        path = f"/dashboard/admin/core/accounts/{account_id}/infrastructure"
        response = self.admin.get(path)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Armazenamento e quota global", response.data)
        self.assertIn(b"monitorizado, n\xc3\xa3o imposto globalmente", response.data)
        post_path = f"/dashboard/admin/core/accounts/{account_id}/storage/quota"
        self.assertEqual(self.admin.post(post_path, data={
            "quota": "50", "unit": "GB"}).status_code, 400)
        csrf = self.csrf(self.admin, path)
        saved = self.admin.post(post_path, data={
            "csrf": csrf, "quota": "50", "unit": "GB"})
        self.assertEqual(saved.status_code, 303)
        summary = self.app.extensions["47flare.customer_storage"].account_summary(account_id)
        self.assertEqual(summary["quota_bytes"], 50_000_000_000)
        self.assertIsNone(summary["available_bytes"])
        self.assertTrue(any(row["event"] == "customer_storage.quota_updated"
                            for row in self.store.snapshot()["audit"]))
        logged = self.app.extensions["47flare.audit_center"].query(
            {"category": "administration"})
        self.assertTrue(any(row["event"] == "customer_storage.quota_updated"
                            for row in logged["events"]))

    def test_standalone_startup_applies_only_supported_admin_schema_upgrade(self):
        db = sqlite3.connect(self.db)
        try:
            db.execute("DROP TABLE core_client_sessions")
            db.execute("DROP TABLE core_membership_access")
            db.execute("UPDATE core_admin_schema SET version=7")
            db.commit()
        finally:
            db.close()
        upgraded_app = create_standalone_app(self.root)
        upgraded_app.extensions["47flare.administration.store"].require_schema()
        db = sqlite3.connect(self.db)
        try:
            version = db.execute("SELECT version FROM core_admin_schema").fetchone()[0]
            tables = {row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            columns = {row[1] for row in db.execute("PRAGMA table_info(core_users)")}
        finally:
            db.close()
        self.assertEqual(version, 10)
        self.assertTrue({"core_client_sessions", "core_membership_access",
                         "core_account_classifications"}.issubset(tables))
        self.assertTrue({"last_login_at", "last_login_method"}.issubset(columns))

    def test_standalone_startup_migrates_existing_v8_classification_table(self):
        db = sqlite3.connect(self.db)
        try:
            db.execute("DROP TABLE core_account_classifications")
            db.execute("UPDATE core_admin_schema SET version=8")
            db.commit()
        finally:
            db.close()
        upgraded_app = create_standalone_app(self.root)
        upgraded_store = upgraded_app.extensions["47flare.administration.store"]
        upgraded_store.require_schema()
        snapshot = upgraded_store.snapshot()
        self.assertIn("accounts", snapshot)
        db = sqlite3.connect(self.db)
        try:
            version = db.execute("SELECT version FROM core_admin_schema").fetchone()[0]
            tables = {row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
        finally:
            db.close()
        self.assertEqual(version, 10)
        self.assertIn("core_account_classifications", tables)

    def test_standalone_startup_migrates_v9_package_service_bindings(self):
        db = sqlite3.connect(self.db)
        try:
            db.execute("DROP TABLE core_package_service_bindings")
            db.execute("UPDATE core_admin_schema SET version=9")
            db.commit()
        finally:
            db.close()

        upgraded_app = create_standalone_app(self.root)
        upgraded_store = upgraded_app.extensions["47flare.administration.store"]
        upgraded_store.require_schema()
        snapshot = upgraded_store.snapshot()
        self.assertIn("accounts", snapshot)

        db = sqlite3.connect(self.db)
        try:
            version = db.execute("SELECT version FROM core_admin_schema").fetchone()[0]
            tables = {row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
        finally:
            db.close()
        self.assertEqual(version, 10)
        self.assertIn("core_package_service_bindings", tables)

    def test_storage_resource_types_render_under_the_centralized_category(self):
        self.assertEqual(_storage_resource_presentation("maily.mailbox"),
                         ("email", "Caixa de email", "Email mailbox"))
        self.assertEqual(_storage_resource_presentation("backup_archive"),
                         ("backups", "Arquivo de cópias", "Backup archive"))
        self.assertEqual(_RESOURCE_AREAS_BY_TYPE["maily.mailbox"], "email")
        self.assertEqual(_RESOURCE_AREAS_BY_TYPE["backup_archive"], "backups")
        account_id = self.store.mutate(self.actor, "account_create",
                                       {"name": "Synthetic Storage Presentation"})
        response = self.admin.get(
            f"/dashboard/admin/core/accounts/{account_id}/infrastructure")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Estimativas lógicas (separadas)".encode(), response.data)
        self.assertIn("Email — caixas".encode(), response.data)

    def test_account_access_management_invite_recovery_and_session_revocation_are_scoped(self):
        from core.password_recovery import PasswordRecoveryStore
        from core.transactional_mail import MailSubmission

        class Mailer(FakeMailer):
            def send_password_reset(inner, **values):
                inner.calls.append(values)
                return MailSubmission("sent")

        account = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Access A"})
        other = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Access B"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Synthetic Access User", "email": "access@example.test"})
        self.store.mutate(self.actor, "membership_add_by_email", {
            "account_id": account, "email": "ACCESS@example.test", "role": "member"})
        self.assertEqual(len(self.store.snapshot()["users"]), 1)
        mailer = Mailer()
        self.app.extensions["47flare.core_transactional_mailer"] = mailer
        self.app.extensions["47flare.password_recovery.enabled"] = True
        self.app.extensions["47flare.password_recovery.public_origin"] = "https://mc.47flare.com"
        page_path = f"/dashboard/admin/core/accounts/{account}/infrastructure"
        page = self.admin.get(page_path)
        self.assertIn(b"Utilizadores e acessos", page.data)
        self.assertIn(b"Enviar convite", page.data)
        self.assertNotIn(b"password provis\xc3\xb3ria", page.data.lower())
        csrf = self.csrf(self.admin, page_path)
        sent = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "user_activation_send", "user_id": user,
            "account_id": account, "return_to": page_path})
        self.assertEqual(sent.status_code, 303)
        self.assertEqual(sent.location, page_path + "?success=activation_sent")
        self.assertEqual(len(mailer.calls), 1)
        raw_token = mailer.calls[0]["token"]
        db = sqlite3.connect(self.db)
        try:
            stored_hash = db.execute(
                "SELECT token_hash FROM core_activation_tokens WHERE user_id=?", (user,)
            ).fetchone()[0]
        finally:
            db.close()
        import hashlib
        self.assertEqual(stored_hash, hashlib.sha256(raw_token.encode()).hexdigest())
        self.assertTrue(self.store.activate_client(raw_token,
            "Synthetic-Access-Passphrase-2032!"))
        self.assertFalse(self.store.activate_client(raw_token,
            "Synthetic-Access-Passphrase-2033!"))
        self.assertEqual(self.store.account_access_contacts(account)[0]["has_local_password"], 1)
        active_page = self.admin.get(page_path)
        self.assertIn(b"Enviar liga\xc3\xa7\xc3\xa3o para repor password", active_page.data)
        self.assertIn(b"Revogar sess\xc3\xb5es", active_page.data)
        csrf = self.csrf(self.admin, page_path)
        reset_sent = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "user_password_recovery_send", "user_id": user,
            "account_id": account, "return_to": page_path})
        self.assertEqual(reset_sent.location, page_path + "?success=password_recovery_sent")
        self.assertEqual(mailer.calls[-1]["recipient"], "access@example.test")
        reset_token = mailer.calls[-1]["reset_url"].split("#token=", 1)[1]
        recovery = self.app.extensions["47flare.password_recovery.store"]
        self.assertTrue(recovery.consume(reset_token, "Synthetic-Recovered-Passphrase-2032!"))
        self.assertFalse(recovery.consume(reset_token, "Synthetic-Replayed-Passphrase-2032!"))
        reset_audit = [row for row in self.store.snapshot()["audit"]
                       if row["event"] == "auth.password_recovery_requested.issued"]
        self.assertEqual(reset_audit[-1]["actor_id"], self.actor)
        client_browser = self.app.test_client()
        csrf = self.csrf(client_browser, "/dashboard/login")
        login = client_browser.post("/dashboard/client/login", data={
            "csrf": csrf, "email": "access@example.test",
            "password": "Synthetic-Recovered-Passphrase-2032!"})
        self.assertEqual(login.status_code, 303)
        self.assertEqual(client_browser.get("/dashboard/client/").status_code, 200)

        # Revoke is scoped to this account and invalidates the prior credential epoch.
        db = sqlite3.connect(self.db)
        try:
            old_version = db.execute(
                "SELECT session_version FROM core_client_credentials WHERE user_id=?", (user,)
            ).fetchone()[0]
        finally:
            db.close()
        csrf = self.csrf(self.admin, page_path)
        revoked = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "client_sessions_revoke", "user_id": user,
            "account_id": account, "return_to": page_path})
        self.assertIn("success=sessions_revoked", revoked.location)
        self.assertIsNone(self.store.client_identity(user, old_version, account))
        self.assertNotEqual(client_browser.get("/dashboard/client/").status_code, 200)
        with self.assertRaises(ValueError):
            self.store.revoke_client_sessions(self.actor, other, user)
        self.assertEqual(sum(row["event"] == "auth.client_sessions_revoked"
                             for row in self.store.snapshot()["audit"]), 1)

    def test_client_session_ledger_records_login_revokes_device_and_enforces_absolute_expiry(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Session Account"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Synthetic Session User", "email": "session@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "account_id": account, "user_id": user, "role": "member"})
        token = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.activate_client(token, "Synthetic-Session-Passphrase-2032!"))

        browser = self.app.test_client()
        csrf = self.csrf(browser, "/dashboard/login")
        response = browser.post("/dashboard/client/login", data={
            "csrf": csrf, "email": "session@example.test",
            "password": "Synthetic-Session-Passphrase-2032!"})
        self.assertEqual(response.status_code, 303)
        sessions = self.store.list_client_sessions(account, user)
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["auth_method"], "password")
        self.assertTrue(sessions[0]["created_at"].endswith("+00:00"))

        page = f"/dashboard/admin/core/accounts/{account}/infrastructure"
        csrf = self.csrf(self.admin, page)
        revoked = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "client_session_revoke", "account_id": account,
            "user_id": user, "session_hash": sessions[0]["session_hash"]})
        self.assertEqual(revoked.status_code, 303)
        self.assertEqual(browser.get("/dashboard/client/").status_code, 302)
        self.assertEqual(self.store.list_client_sessions(account, user), [])

        second = self.app.test_client()
        csrf = self.csrf(second, "/dashboard/login")
        response = second.post("/dashboard/client/login", data={
            "csrf": csrf, "email": "session@example.test",
            "password": "Synthetic-Session-Passphrase-2032!"})
        self.assertEqual(response.status_code, 303)
        session_hash = self.store.list_client_sessions(account, user)[0]["session_hash"]
        db = sqlite3.connect(self.db)
        try:
            db.execute("UPDATE core_client_sessions SET created_at='2000-01-01T00:00:00+00:00' WHERE session_hash=?",
                       (session_hash,))
            db.commit()
        finally:
            db.close()
        self.assertEqual(second.get("/dashboard/client/").status_code, 302)
        self.assertEqual(self.store.list_client_sessions(account, user), [])

    def test_membership_suspension_is_account_scoped_and_audited(self):
        account_a = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Membership A"})
        account_b = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Membership B"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Synthetic Membership User", "email": "membership@example.test"})
        for account in (account_a, account_b):
            self.store.mutate(self.actor, "membership_add", {
                "account_id": account, "user_id": user, "role": "member"})
        token = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.activate_client(token, "Synthetic-Membership-Passphrase-2032!"))
        self.assertEqual({row["account_id"] for row in self.store.client_contexts(user)},
                         {account_a, account_b})
        self.store.set_membership_status(self.actor, account_a, user, "suspended")
        self.assertEqual({row["account_id"] for row in self.store.client_contexts(user)},
                         {account_b})
        with self.assertRaises(ValueError):
            self.store.set_membership_status(self.actor, account_a, user, "unknown")
        self.store.set_membership_status(self.actor, account_a, user, "active")
        self.assertEqual({row["account_id"] for row in self.store.client_contexts(user)},
                         {account_a, account_b})
        events = [row["event"] for row in self.store.snapshot()["audit"]]
        self.assertIn("membership.suspended", events)
        self.assertIn("membership.reactivated", events)

    def test_customer_ficha_uses_shell_and_existing_core_operations(self):
        account_id = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Managed Account"})
        package_id = self.store.create_package(self.actor, "Synthetic Plan", "", ["servers:view"])
        service_id = self.store.create_service_catalog_entry(self.actor, "Synthetic Hosting", "hosting")
        index = self.admin.get("/dashboard/admin/core/customers")
        self.assertEqual(index.status_code, 200)
        self.assertIn(b"Synthetic Managed Account", index.data)
        self.assertIn(b"command-search", index.data)
        path = f"/dashboard/admin/core/accounts/{account_id}/infrastructure"
        page = self.admin.get(path)
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Utilizadores e acessos", page.data)
        self.assertIn("Plano e serviços".encode(), page.data)
        self.assertIn(b"Ativo", page.data)
        csrf = self.csrf(self.admin, path)
        response = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "account_update", "id": account_id,
            "name": "Synthetic Managed Account Updated"})
        self.assertEqual(response.status_code, 303)
        self.assertIn(path, response.headers["Location"])
        csrf = self.csrf(self.admin, path)
        response = self.admin.post("/dashboard/admin/core/packages", data={
            "csrf": csrf, "action": "assign", "account_id": account_id,
            "package_id": package_id})
        self.assertEqual(response.status_code, 303)
        self.assertIn(path, response.headers["Location"])
        csrf = self.csrf(self.admin, path)
        response = self.admin.post("/dashboard/admin/core/services", data={
            "csrf": csrf, "action": "associate", "account_id": account_id,
            "service_id": service_id})
        self.assertEqual(response.status_code, 303)
        self.assertIn(path, response.headers["Location"])
        snapshot = self.store.snapshot()
        self.assertEqual(snapshot["accounts"][0]["name"], "Synthetic Managed Account Updated")
        self.assertEqual(snapshot["account_packages"][0]["package_id"], package_id)
        self.assertEqual(snapshot["account_services"][0]["catalog_service_id"], service_id)
        csrf = self.csrf(self.admin, path)
        response = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "membership_add_by_email", "account_id": account_id,
            "display_name": "Synthetic Contact", "email": "contact@example.test",
            "role": "manager"})
        self.assertEqual(response.status_code, 303)
        self.assertIn(path, response.headers["Location"])
        user_id = next(row["id"] for row in self.store.snapshot()["users"]
                       if row["email"] == "contact@example.test")
        activation = self.store.issue_activation(user_id, self.actor)
        self.assertTrue(self.store.activate_client(activation, "Synthetic-Contact-Passphrase-2032!"))
        csrf = self.csrf(self.admin, path)
        response = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "permission_grant", "account_id": account_id,
            "user_id": user_id, "capability": "servers:view", "resource_id": "*"})
        self.assertEqual(response.status_code, 303)
        self.assertIn(path, response.headers["Location"])
        self.assertTrue(any(row["account_id"] == account_id and row["user_id"] == user_id
                            and row["capability"] == "servers:view"
                            for row in self.store.snapshot()["grants"]))
        details = self.store.permission_details_for_user(account_id, user_id, ["servers:view"])
        self.assertEqual(details[0]["explicit_scopes"], ["*"])
        self.assertTrue(details[0]["effective"])
        csrf = self.csrf(self.admin, path)
        response = self.admin.post("/dashboard/admin/core", data={
            "csrf": csrf, "action": "permission_revoke", "account_id": account_id,
            "user_id": user_id, "capability": "servers:view", "resource_id": "*"})
        self.assertEqual(response.status_code, 303)
        details = self.store.permission_details_for_user(account_id, user_id, ["servers:view"])
        self.assertEqual(details[0]["explicit_scopes"], [])
        self.assertFalse(details[0]["effective"])
        self.assertEqual(self.app.test_client().post("/dashboard/admin/core", data={
            "action": "membership_status_update", "account_id": account_id,
            "user_id": user_id, "status": "suspended"}).status_code, 401)

    def test_customer_infrastructure_view_renders_registry_relations_without_private_metadata(self):
        account_id = self.store.mutate(self.actor, "account_create",
                                       {"name": "Synthetic Graph Account"})
        other_id = self.store.mutate(self.actor, "account_create",
                                     {"name": "Synthetic Other Graph Account"})
        registry = self.app.extensions["47flare.resource_registry"]
        registry.synchronize_lifecycle({"synthetic-provider": True})
        manager = self.app.extensions["47flare.plugin_manager"]
        manager.states["synthetic-provider"] = "enabled"
        db = registry._connect()
        try:
            now = "2032-01-01T00:00:00+00:00"
            resources = (
                ("res_synthetic_domain", "domain", account_id, "synthetic-provider",
                 "synthetic.inventory", 1, "private-domain-reference", 1, "active",
                 '{"name":"Synthetic Domain","endpoint":"https://private.invalid",'
                 '"path":"/private/root","password":"never-render"}', now, now, now),
                ("res_synthetic_hosting_a", "hosting", account_id, "synthetic-provider",
                 "synthetic.inventory", 1, "private-hosting-reference-a", 1, "active",
                 '{"name":"Synthetic Hosting A"}', now, now, now),
                ("res_synthetic_hosting_b", "hosting", account_id, "synthetic-provider",
                 "synthetic.inventory", 1, "private-hosting-reference-b", 1, "active",
                 '{"name":"Synthetic Hosting B"}', now, now, now),
                ("res_other_tenant", "domain", other_id, "synthetic-provider",
                 "synthetic.inventory", 1, "private-other-reference", 1, "active",
                 '{"name":"DO NOT SHOW OTHER TENANT"}', now, now, now),
            )
            db.executemany("""INSERT INTO core_resources
                (id,resource_type,account_id,provider_id,service_id,provider_epoch,
                 external_ref,incarnation,status,metadata_json,revision,last_validated_at,
                 created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?, ?,1,?,?,?)""", resources)
            db.executemany("""INSERT INTO core_resource_relations
                (id,account_id,source_id,target_id,relation_type,provider_id,
                 provider_epoch,status,revision,created_at,updated_at)
                VALUES(?,?,?,?,?,?,1,'active',1,?,?)""", (
                    ("rel_synthetic_a", account_id, "res_synthetic_domain",
                     "res_synthetic_hosting_a", "synthetic.domain.hosted_on",
                     "synthetic-provider", now, now),
                    ("rel_synthetic_b", account_id, "res_synthetic_domain",
                     "res_synthetic_hosting_b", "synthetic.domain.hosted_on",
                     "synthetic-provider", now, now),
                ))
            db.commit()
        finally:
            db.close()

        response = self.admin.get(
            f"/dashboard/admin/core/accounts/{account_id}/infrastructure")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn("Synthetic Domain", html)
        self.assertIn("Synthetic Hosting A", html)
        self.assertIn("Synthetic Hosting B", html)
        self.assertIn('data-pt="Indisponível"', html)
        self.assertIn('data-en="Unavailable"', html)
        self.assertEqual(html.count("está associado a"), 2)
        for private_value in ("https://private.invalid", "/private/root", "never-render",
                              "private-domain-reference", "DO NOT SHOW OTHER TENANT"):
            self.assertNotIn(private_value, html)

    def test_authenticated_client_cannot_open_account_infrastructure_admin_page(self):
        result = self.store.create_customer_operation(self.actor, secrets.token_urlsafe(32),
            self.make_operation(email="infrastructure.client@example.test"),
            available_capabilities=("servers:view",),
            available_features=("core.client_services",))
        token = self.store.issue_activation(result["user_id"], self.actor)
        self.assertTrue(self.store.activate_client(
            token, "Synthetic-Infrastructure-Client-Passphrase-2032!"))
        client = self.app.test_client()
        client.get("/dashboard/login", follow_redirects=True)
        with client.session_transaction() as session:
            csrf = session["csrf"]
        login = client.post("/dashboard/client/login", data={
            "email": "infrastructure.client@example.test",
            "password": "Synthetic-Infrastructure-Client-Passphrase-2032!",
            "csrf": csrf,
        })
        self.assertEqual(login.status_code, 303)
        self.assertEqual(client.get(
            f"/dashboard/admin/core/accounts/{result['account_id']}/infrastructure").status_code,
            403)
        self.assertEqual(client.get(
            "/dashboard/admin/core/accounts/another-account/infrastructure").status_code,
            403)

    def test_account_manager_user_admin_is_scoped_to_selected_account(self):
        result_a = self.store.create_customer_operation(
            self.actor, secrets.token_urlsafe(32),
            self.make_operation(email="manager.a@example.test"),
            available_capabilities=("servers:view",),
            available_features=("core.client_services",))
        result_b = self.store.create_customer_operation(
            self.actor, secrets.token_urlsafe(32),
            self.make_operation(email="manager.b@example.test"),
            available_capabilities=("servers:view",),
            available_features=("core.client_services",))
        for result, email, password in (
                (result_a, "manager.a@example.test", "Synthetic-Manager-A-Passphrase-2032!"),
                (result_b, "manager.b@example.test", "Synthetic-Manager-B-Passphrase-2032!")):
            token = self.store.issue_activation(result["user_id"], self.actor)
            self.assertTrue(self.store.activate_client(token, password))
        self.store.mutate(self.actor, "permission_grant", {
            "account_id": result_a["account_id"], "user_id": result_a["user_id"],
            "capability": "servers:view", "resource_id": "*"})
        client = self.app.test_client()
        csrf = self.csrf(client, "/dashboard/login")
        login = client.post("/dashboard/client/login", data={
            "email": "manager.a@example.test",
            "password": "Synthetic-Manager-A-Passphrase-2032!", "csrf": csrf})
        self.assertEqual(login.status_code, 303)
        client.get("/dashboard/select-account")
        csrf = self.csrf(client, "/dashboard/select-account")
        selected = client.post("/dashboard/select-account", data={
            "csrf": csrf, "context_client_id": result_a["account_id"]})
        self.assertEqual(selected.status_code, 303)
        page = client.get("/dashboard/client/account/users")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"manager.a@example.test", page.data)
        self.assertNotIn(b"manager.b@example.test", page.data)
        self.assertIn(b"command-search", page.data)
        self.assertIn(b'class="dock"', page.data)
        self.assertIn(b"@media(max-width:600px)", page.data)
        self.assertIn("Consultar inventário de servidores".encode(), page.data)
        # An account ID in the query does not switch the trusted session context.
        self.assertNotIn(b"manager.b@example.test",
                         client.get("/dashboard/client/account/users?account_id=" +
                                    result_b["account_id"]).data)
        # A forged user ID from another account cannot be removed from this scope.
        csrf = self.csrf(client, "/dashboard/client/account/users")
        rejected = client.post("/dashboard/client/account/users", data={
            "csrf": csrf, "action": "remove", "user_id": result_b["user_id"]})
        self.assertEqual(rejected.status_code, 404)
        self.assertEqual(self.store.account_membership_role(
            result_b["user_id"], result_b["account_id"]), "manager")

    def test_admin_google_unlink_preserves_identity_and_requires_recovery_method(self):
        import hashlib
        account = self.store.mutate(self.actor, "account_create", {"name": "Google Link Account"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Google Link User", "email": "google.link@example.test"})
        self.store.mutate(self.actor, "membership_add_by_email", {
            "account_id": account, "email": "google.link@example.test", "role": "member"})
        token = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.activate_client(token, "Synthetic-Google-Link-Passphrase-2032!"))
        self.assertTrue(self.store.link_google_identity(
            user, "synthetic-google-subject", "google.link@example.test"))
        db = sqlite3.connect(self.db)
        try:
            before = db.execute("SELECT session_version FROM core_client_credentials WHERE user_id=?",
                                (user,)).fetchone()[0]
        finally:
            db.close()
        self.assertTrue(self.store.unlink_google_identity(self.actor, account, user))
        self.assertIsNone(self.store.resolve_google_subject("synthetic-google-subject"))
        self.assertEqual(self.store.account_membership_role(user, account), "member")
        self.assertIn(user, {row["id"] for row in self.store.snapshot()["users"]})
        db = sqlite3.connect(self.db)
        try:
            after = db.execute("SELECT session_version FROM core_client_credentials WHERE user_id=?",
                               (user,)).fetchone()[0]
        finally:
            db.close()
        self.assertEqual(after, before + 1)
        self.assertIn("auth.google_unlinked", {
            row["event"] for row in self.store.snapshot()["audit"]})
        self.assertEqual(self.store.authentication_history(user)[0]["event"],
                         "auth.google_unlinked")
        google_only = self.store.mutate(self.actor, "user_create", {
            "display_name": "Google Only User", "email": "google.only@example.test"})
        self.store.mutate(self.actor, "membership_add_by_email", {
            "account_id": account, "email": "google.only@example.test", "role": "member"})
        invite = self.store.issue_activation(google_only, self.actor)
        self.assertEqual(self.store.activate_client_google(
            hashlib.sha256(invite.encode("ascii")).hexdigest(),
            "synthetic-google-only-subject", "google.only@example.test"), google_only)
        with self.assertRaisesRegex(ValueError, "auth_recovery_method_required"):
            self.store.unlink_google_identity(self.actor, account, google_only)
        self.assertEqual(self.store.resolve_google_subject("synthetic-google-only-subject")["user_id"],
                         google_only)

    def test_superadmin_google_link_requires_reauthentication_and_verified_target_email(self):
        import json
        from urllib.parse import urlencode
        from unittest.mock import patch
        from core.oauth import VerifiedOAuthIdentity

        (self.root / "google-oauth.json").write_text(json.dumps({
            "client_id": "synthetic-client-id.apps.googleusercontent.com",
            "client_secret": "Synthetic-OAuth-Client-Secret-Not-Real-2032!",
            "redirect_uri": "https://mc.47flare.com/auth/google/callback",
        }), encoding="utf-8")
        account = self.store.mutate(self.actor, "account_create", {
            "name": "Google Admin Link Synthetic Account"})

        def make_active_user(email, name):
            user_id = self.store.mutate(self.actor, "user_create", {
                "display_name": name, "email": email})
            self.store.mutate(self.actor, "membership_add_by_email", {
                "account_id": account, "email": email, "role": "member"})
            invite = self.store.issue_activation(user_id, self.actor)
            self.assertTrue(self.store.activate_client(
                invite, "Synthetic-Client-Activation-Passphrase-2032!"))
            return user_id

        target = make_active_user("google.target@example.test", "Google Target")
        mismatch_target = make_active_user(
            "google.other-target@example.test", "Google Other Target")
        app = create_standalone_app(self.root)
        app.config.update(TESTING=True, SESSION_COOKIE_SECURE=True)
        browser = app.test_client()
        csrf = self.csrf(browser, "/dashboard/login")
        login = browser.post("/dashboard/login", data={
            "username": "owner@example.test",
            "password": "Synthetic-Phase-B-Superadmin-Passphrase-2032!",
            "csrf": csrf,
        })
        self.assertEqual(login.status_code, 303)
        flow = app.extensions["47flare.identity.google_oidc"]
        start_state = "a" * 43
        verified = VerifiedOAuthIdentity(
            "https://accounts.google.com", "synthetic-target-google-subject",
            "n" * 43, True, ("synthetic-client-id.apps.googleusercontent.com",),
            "google.target@example.test")
        start_path = "/dashboard/admin/core/accounts/google/link"

        with patch.object(flow, "start", return_value=(
                "https://accounts.google.com/auth?state=" + start_state)):
            rejected = browser.post(start_path, data={
                "csrf": self.csrf(browser, "/dashboard/"),
                "account_id": account, "user_id": target,
                "current_password": "incorrect",
            })
        self.assertEqual(rejected.status_code, 303)
        self.assertIn("error=reauth_failed", rejected.location)
        self.assertIsNone(self.store.resolve_google_subject(
            "synthetic-target-google-subject"))

        csrf = self.csrf(browser, "/dashboard/")
        with patch.object(flow, "start", return_value=(
                "https://accounts.google.com/auth?state=" + start_state)), \
                patch.object(flow, "verify_callback", return_value=verified):
            start = browser.post(start_path, data={
                "csrf": csrf, "account_id": account, "user_id": target,
                "current_password": "Synthetic-Phase-B-Superadmin-Passphrase-2032!",
            })
            self.assertEqual(start.status_code, 302)
            self.assertEqual(start.headers.get("Cache-Control"), "no-store")
            callback = browser.get("/auth/google/callback?" + urlencode({
                "state": start_state, "code": "synthetic-admin-link-code"}))
        self.assertEqual(callback.status_code, 303)
        self.assertIn("success=google_linked", callback.location)
        self.assertEqual(self.store.resolve_google_subject(
            "synthetic-target-google-subject"), {"user_id": target, "role": "client"})
        db = sqlite3.connect(self.db)
        try:
            audit = db.execute("SELECT actor_id,event,entity_id FROM core_admin_audit "
                               "WHERE event='auth.google_linked' AND entity_id=?",
                               (target,)).fetchone()
        finally:
            db.close()
        self.assertEqual(audit, (self.actor, "auth.google_linked", target))

        mismatch_state = "b" * 43
        wrong_email = VerifiedOAuthIdentity(
            "https://accounts.google.com", "synthetic-wrong-email-subject", "m" * 43,
            True, ("synthetic-client-id.apps.googleusercontent.com",),
            "wrong@example.test")
        csrf = self.csrf(browser, "/dashboard/")
        with patch.object(flow, "start", return_value=(
                "https://accounts.google.com/auth?state=" + mismatch_state)), \
                patch.object(flow, "verify_callback", return_value=wrong_email):
            start = browser.post(start_path, data={
                "csrf": csrf, "account_id": account, "user_id": mismatch_target,
                "current_password": "Synthetic-Phase-B-Superadmin-Passphrase-2032!",
            })
            self.assertEqual(start.status_code, 302)
            callback = browser.get("/auth/google/callback?" + urlencode({
                "state": mismatch_state, "code": "synthetic-wrong-email-code"}))
        self.assertEqual(callback.status_code, 303)
        self.assertIn("google_email_must_match_authenticated_user", callback.location)
        self.assertIsNone(self.store.resolve_google_subject(
            "synthetic-wrong-email-subject"))

    def test_sftp_parent_registry_id_is_resolved_through_scoped_resource_view(self):
        account_a = self.store.create_customer_operation(
            self.actor, secrets.token_urlsafe(32),
            self.make_operation(email="sftp.registry.a@example.test"),
            available_capabilities=("servers:view",),
            available_features=("core.client_services",))["account_id"]
        account_b = self.store.create_customer_operation(
            self.actor, secrets.token_urlsafe(32),
            self.make_operation(email="sftp.registry.b@example.test"),
            available_capabilities=("servers:view",),
            available_features=("core.client_services",))["account_id"]
        hosting_a = SimpleNamespace(id="res_hosting_a", type="hosting",
                                    account_id=account_a, metadata={})
        hosting_b = SimpleNamespace(id="res_hosting_b", type="hosting",
                                    account_id=account_b, metadata={})
        server_a = SimpleNamespace(id="res_server_parent_a", type="server",
                                   account_id=account_a, metadata={})
        server_b = SimpleNamespace(id="res_server_parent_b", type="server",
                                   account_id=account_b, metadata={})

        class ScopedResources:
            def __init__(self):
                self.calls = []

            def get(self, resource_id, *, permission, context):
                self.calls.append(("get", permission, context.access_account_id,
                                   resource_id))
                return {hosting_a.id: hosting_a, hosting_b.id: hosting_b}.get(resource_id)

            def discover(self, resource_type, *, permission, context):
                self.calls.append(("discover", permission, context.access_account_id,
                                   resource_type))
                return (server_a, server_b)

            def related(self, resource_id, relation_type, *, permission, context):
                self.calls.append(("related", permission, context.access_account_id,
                                   resource_id, relation_type))
                if resource_id == server_a.id:
                    return (hosting_a,)
                return (hosting_b,)

        resources = ScopedResources()
        manager = self.app.extensions["47flare.plugin_manager"]
        manager.resource_view_for = lambda plugin_id: resources if plugin_id == "sftp-manager" else None

        response = self.admin.get(
            f"/dashboard/admin/core/accounts/{account_a}/infrastructure/sftp-parent/{hosting_a.id}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {
            "parent_server_registry_id": "res_server_parent_a"})
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        self.assertEqual(resources.calls[0], ("get", "sftp-manager:view", account_a,
                                              hosting_a.id))
        self.assertIn(("discover", "sftp-manager:view", account_a, "server"),
                      resources.calls)
        self.assertIn(("related", "sftp-manager:view", account_a, server_a.id,
                       "servers-manager.server.hosts_hosting"), resources.calls)
        self.assertNotIn(("related", "sftp-manager:view", account_a, server_b.id,
                          "servers-manager.server.hosts_hosting"), resources.calls)

        foreign = self.admin.get(
            f"/dashboard/admin/core/accounts/{account_a}/infrastructure/sftp-parent/{hosting_b.id}")
        self.assertEqual(foreign.status_code, 404)

        anonymous = self.app.test_client().get(
            f"/dashboard/admin/core/accounts/{account_a}/infrastructure/sftp-parent/{hosting_a.id}")
        self.assertEqual(anonymous.status_code, 401)

    def test_infrastructure_service_label_does_not_render_endpoints_or_secrets(self):
        self.assertEqual(_safe_service_label({"name": "Inventory"}), "Inventory")
        self.assertEqual(_safe_service_label({"name": "https://private.example"}),
                         "Serviço associado")
        self.assertEqual(_safe_service_label({"name": "SMTP password=hidden"}),
                         "Serviço associado")

    def test_admin_can_register_only_a_manifest_declared_plugin_service_key(self):
        manager = self.app.extensions["47flare.plugin_manager"]
        manifest = PluginManifest(
            "synthetic-plugin", "1.0.0", "synthetic:create_plugin",
            services=("synthetic-plugin.inventory",))
        manager.sources["synthetic-plugin"] = PluginSource(manifest, object())
        manager.states["synthetic-plugin"] = "enabled"
        token = self.csrf(self.admin, "/dashboard/admin/core/services")
        response = self.admin.post("/dashboard/admin/core/services", data={
            "csrf": token, "action": "create_catalog", "name": "Synthetic Inventory",
            "service_type": "other", "plugin_id": "synthetic-plugin",
            "service_key": "synthetic-plugin.inventory", "description": "Synthetic only",
        })
        self.assertEqual(response.status_code, 303)
        service = self.store.snapshot()["service_catalog"][0]
        self.assertEqual(service["service_key"], "synthetic-plugin.inventory")
        self.assertEqual(service["plugin_id"], "synthetic-plugin")

        token = self.csrf(self.admin, "/dashboard/admin/core/services")
        response = self.admin.post("/dashboard/admin/core/services", data={
            "csrf": token, "action": "create_catalog", "name": "Forged Service",
            "service_type": "other", "plugin_id": "synthetic-plugin",
            "service_key": "other-plugin.inventory", "description": "",
        })
        self.assertEqual(response.status_code, 303)
        self.assertIn(b"service_declaration_unavailable", response.data)
        self.assertEqual(len(self.store.snapshot()["service_catalog"]), 1)

    def test_admin_service_api_registers_maily_key_and_associates_through_entitlements(self):
        manager = self.app.extensions["47flare.plugin_manager"]
        manager.sources["maily"] = PluginSource(PluginManifest(
            "maily", "1.6.0", "maily.plugin:create_plugin",
            services=("maily.email",)), object())
        manager.states["maily"] = "enabled"
        token = self.csrf(self.admin, "/api/v1/core/services")

        response = self.admin.post("/api/v1/core/services", json={
            "name": "Synthetic Email Service", "service_type": "email",
            "plugin_id": "maily", "service_key": "maily.email",
        }, headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        service_id = response.get_json()["id"]
        service = next(row for row in self.store.snapshot()["service_catalog"]
                       if row["id"] == service_id)
        self.assertEqual(service["service_key"], "maily.email")
        self.assertEqual(service["plugin_id"], "maily")

        token = self.csrf(self.admin, f"/api/v1/core/services/{service_id}")
        response = self.admin.patch(
            f"/api/v1/core/services/{service_id}",
            json={"name": "Renamed Synthetic Email Service"},
            headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        renamed = next(row for row in self.store.snapshot()["service_catalog"]
                       if row["id"] == service_id)
        self.assertEqual(renamed["name"], "Renamed Synthetic Email Service")
        self.assertEqual(renamed["service_key"], "maily.email")
        self.assertEqual(renamed["plugin_id"], "maily")

        token = self.csrf(self.admin, f"/api/v1/core/services/{service_id}")
        immutable = self.admin.patch(
            f"/api/v1/core/services/{service_id}",
            json={"service_key": None}, headers={"X-CSRF-Token": token})
        self.assertEqual(immutable.status_code, 400)
        self.assertEqual(immutable.get_json()["error"], "service_key_immutable")

        token = self.csrf(self.admin, "/api/v1/core/services")
        duplicate = self.admin.post("/api/v1/core/services", json={
            "name": "Duplicate Email Service", "service_type": "email",
            "plugin_id": "maily", "service_key": "maily.email",
        }, headers={"X-CSRF-Token": token})
        self.assertEqual(duplicate.status_code, 400)
        self.assertEqual(duplicate.get_json()["error"], "service_catalog_conflict")

        account_id = self.store.mutate(
            self.actor, "account_create", {"name": "Synthetic Email Account"})
        token = self.csrf(self.admin, f"/api/v1/core/accounts/{account_id}/services")
        response = self.admin.post(
            f"/api/v1/core/accounts/{account_id}/services",
            json={"service_id": service_id}, headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        association_id = response.get_json()["id"]

        token = self.csrf(self.admin, f"/api/v1/core/account-services/{association_id}")
        response = self.admin.patch(
            f"/api/v1/core/account-services/{association_id}",
            json={"status": "active"}, headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(self.store.resource_service_id_for_key(
            account_id, "maily.email", "maily"), association_id)

        token = self.csrf(self.admin, "/api/v1/core/services")
        response = self.admin.post("/api/v1/core/services", json={
            "name": "Forged Email Service", "service_type": "email",
            "plugin_id": "maily", "service_key": "other-plugin.inventory",
        }, headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "service_declaration_unavailable")
        self.assertEqual(len(self.store.snapshot()["service_catalog"]), 1)

        manager.sources["other-plugin"] = PluginSource(PluginManifest(
            "other-plugin", "1.0.0", "other:create_plugin",
            services=("other-plugin.inventory",)), object())
        manager.states["other-plugin"] = "enabled"
        token = self.csrf(self.admin, f"/api/v1/core/services/{service_id}")
        response = self.admin.patch(
            f"/api/v1/core/services/{service_id}",
            json={"name": "Claimed by Other Plugin", "service_type": "email",
                  "plugin_id": "other-plugin"},
            headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "service_declaration_unavailable")

    def test_new_client_identity_can_join_multiple_accounts_and_custom_service_is_not_provisioned(self):
        first = self.store.create_customer_operation(self.actor, secrets.token_urlsafe(32),
            self.make_operation(email="shared@example.test", new_service={
                "name":"Synthetic Hosting","service_type":"hosting","plugin_id":None,
                "reference":"ref-test"}),
            available_capabilities=("servers:view",), available_features=("core.client_services",))
        second_values = self.make_operation(email="shared@example.test")
        second_values["account_name"] = "Synthetic Second Account"
        second = self.store.create_customer_operation(self.actor,secrets.token_urlsafe(32),
            second_values,available_capabilities=("servers:view",),
            available_features=("core.client_services",))
        self.assertEqual(first["user_id"], second["user_id"])
        snapshot = self.store.snapshot()
        self.assertEqual(len(snapshot["users"]), 1)
        self.assertEqual(len([m for m in snapshot["memberships"] if m["user_id"] == first["user_id"]]), 2)
        self.assertEqual(len(snapshot["account_services"]), 1)
        self.assertEqual(snapshot["account_services"][0]["status"], "unprovisioned")
        self.assertEqual(snapshot["grants"], [])

    def test_unavailable_feature_rolls_back_customer_operation(self):
        values = self.make_operation(features=("plugin.fake.feature",))
        with self.assertRaisesRegex(ValueError, "feature_unavailable"):
            self.store.create_customer_operation(self.actor,secrets.token_urlsafe(32),values,
                available_capabilities=("servers:view",),available_features=("core.client_services",))
        snapshot = self.store.snapshot()
        self.assertEqual(snapshot["accounts"], [])
        self.assertEqual(snapshot["users"], [])
        self.assertEqual(snapshot["packages"], [])

    def test_unavailable_plugin_is_rejected_for_new_service_on_form_and_api(self):
        manager = self.app.extensions["47flare.plugin_manager"]
        manager.states["synthetic-disabled"] = "disabled"
        catalog_id = self.store.create_service_catalog_entry(self.actor,
            "Synthetic Unavailable Catalog Service", "other", plugin_id="synthetic-disabled")
        values = self.make_operation(email="disabled-plugin@example.test", new_service={
            "name": "Synthetic Disabled Service", "service_type": "other",
            "plugin_id": "synthetic-disabled", "reference": ""})
        token = self.csrf(self.admin, "/dashboard/admin/core/customers")
        form = {"csrf": token, "operation_key": secrets.token_urlsafe(32), **values}
        form["capabilities"] = values["capabilities"]
        form["features"] = values["features"]
        form["new_service_name"] = values["new_service"]["name"]
        form["new_service_type"] = values["new_service"]["service_type"]
        form["new_service_plugin"] = values["new_service"]["plugin_id"]
        response = self.admin.post("/dashboard/admin/core/customers", data=form)
        self.assertIn("error=plugin_unavailable", response.location)
        self.assertEqual(self.store.snapshot()["accounts"], [])
        api = self.admin.post("/api/v1/core/customers", json=values,
            headers={"X-CSRF-Token": token, "Idempotency-Key": secrets.token_urlsafe(32)})
        self.assertEqual(api.status_code, 400)
        self.assertEqual(api.json["error"], "plugin_unavailable")
        self.assertEqual(self.store.snapshot()["accounts"], [])
        self.assertEqual(self.store.snapshot()["account_services"], [])
        linked_values = self.make_operation(email="disabled-linked-service@example.test",
            service_ids=[catalog_id], new_service=None)
        linked_api = self.admin.post("/api/v1/core/customers", json=linked_values,
            headers={"X-CSRF-Token":token, "Idempotency-Key":secrets.token_urlsafe(32)})
        self.assertEqual(linked_api.status_code,400)
        self.assertEqual(linked_api.json["error"],"plugin_unavailable")
        service_api = self.admin.post("/api/v1/core/accounts/synthetic-account/services",
            json={"service_id":catalog_id},headers={"X-CSRF-Token":token})
        self.assertEqual(service_api.status_code,400)
        self.assertEqual(service_api.json["error"],"plugin_unavailable")

    def test_concurrent_retry_with_same_idempotency_key_creates_only_one_customer(self):
        values=self.make_operation(email="concurrent@example.test")
        key=secrets.token_urlsafe(32)
        def submit(_):
            return self.store.create_customer_operation(self.actor,key,values,
                available_capabilities=("servers:view",),
                available_features=("core.client_services",))
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(submit,(1,2)))
        self.assertEqual(results[0]["account_id"],results[1]["account_id"])
        self.assertEqual(sorted(item["replayed"] for item in results),[False,True])
        snapshot=self.store.snapshot()
        self.assertEqual(len(snapshot["accounts"]),1)
        self.assertEqual(len(snapshot["users"]),1)
        self.assertEqual(len(snapshot["account_packages"]),1)

    def test_last_active_account_manager_cannot_be_removed_or_demoted(self):
        account = self.store.mutate(self.actor,"account_create",{"name":"Synthetic Managed Account"})
        users=[]
        for index in range(2):
            user=self.store.mutate(self.actor,"user_create",{
                "display_name":f"Synthetic Manager {index}","email":f"manager{index}@example.test"})
            self.store.mutate(self.actor,"membership_add",{
                "user_id":user,"account_id":account,"role":"manager"})
            token=self.store.issue_activation(user,self.actor)
            self.assertTrue(self.store.activate_client(token,f"Synthetic-Client-Passphrase-{index}-2032!"))
            users.append(user)
        self.store.mutate(self.actor,"membership_remove",{"user_id":users[0],"account_id":account})
        with self.assertRaisesRegex(ValueError,"last_account_manager"):
            self.store.mutate(self.actor,"membership_role_update",{
                "user_id":users[1],"account_id":account,"role":"member"})
        with self.assertRaisesRegex(ValueError,"last_account_manager"):
            self.store.mutate(self.actor,"user_disable",{"id":users[1]})

    def test_html_and_versioned_api_are_authenticated_csrf_protected_and_render(self):
        for path in ("/dashboard/admin/core/customers", "/dashboard/admin/core/packages",
                     "/dashboard/admin/core/services"):
            response=self.admin.get(path)
            self.assertEqual(response.status_code,200,path)
            self.assertIn(b"<!doctype html>",response.data.lower())
        self.assertEqual(self.admin.get("/dashboard/core-packages.js").status_code, 200)
        client=self.app.test_client()
        self.assertEqual(client.get("/api/v1/core/packages").status_code,401)
        self.assertEqual(self.admin.get("/api/v1/core/packages").status_code,200)
        denied=self.admin.post("/api/v1/core/packages",json={"name":"No CSRF"})
        self.assertEqual(denied.status_code,400)
        token=self.csrf(self.admin,"/dashboard/admin/core/packages")
        created=self.admin.post("/api/v1/core/packages",json={
            "name":"API Synthetic Package","description":"","features":["core.client_services"],
            "capabilities":["servers:view"]},headers={"X-CSRF-Token":token})
        self.assertEqual(created.status_code,201,created.get_data(as_text=True))

    def test_package_api_persists_role_defaults_and_assignment_idempotently(self):
        account = self.store.mutate(self.actor, "account_create", {
            "name": "Package API Defaults Synthetic"})
        csrf = self.csrf(self.admin, "/dashboard/admin/core/packages")
        headers = {"X-CSRF-Token": csrf}
        created = self.admin.post("/api/v1/core/packages", json={
            "name": "Package API Defaults Synthetic", "description": "",
            "capabilities": ["servers:view"],
            "permission_defaults": {"manager": ["servers:view"], "member": []},
        }, headers=headers)
        self.assertEqual(created.status_code, 201, created.get_data(as_text=True))
        package_id = created.get_json()["id"]
        package = next(row for row in self.store.snapshot()["packages"]
                       if row["id"] == package_id)
        self.assertEqual(package["latest_permission_defaults"], {
            "manager": ["servers:view"], "member": []})

        path = f"/api/v1/core/accounts/{account}/packages"
        assignment = self.admin.post(path, json={"package_id": package_id}, headers=headers)
        self.assertEqual(assignment.status_code, 201, assignment.get_data(as_text=True))
        assignment_id = assignment.get_json()["assignment_id"]
        repeated = self.admin.post(path, json={"package_id": package_id}, headers=headers)
        self.assertEqual(repeated.status_code, 201, repeated.get_data(as_text=True))
        self.assertEqual(repeated.get_json()["assignment_id"], assignment_id)
        state = self.store.snapshot()
        self.assertEqual(sum(row["account_id"] == account for row in state["account_packages"]), 1)

    def test_package_limit_controls_survive_language_script(self):
        self.store.create_package(
            self.actor, "Synthetic SQL limits package", "", ["sql-manager:view"],
            service_limits={"sql-manager.sql": {
                "databases": {"value": 3, "unit": "count"},
                "sql_users": {"value": 3, "unit": "count"},
            }},
            available_capabilities=["sql-manager:view"],
        )
        response = self.admin.get("/dashboard/admin/core/packages")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertEqual(html.count('data-pt="Limites quantitativos por service_key (JSON)"'), 2)
        self.assertEqual(html.count('name="service_limits"'), 2)
        self.assertEqual(html.count('<span data-pt="Limites quantitativos por service_key (JSON)"'), 2)
        self.assertNotIn('<label data-pt="Limites quantitativos por service_key (JSON)"', html)
        self.assertIn('name="manager_defaults"', html)
        self.assertIn('name="member_defaults"', html)
        self.assertIn("[data-default-permission], [data-role-default-permission]", self.admin.get(
            "/dashboard/core-packages.js").get_data(as_text=True))

    def test_customer_form_can_send_one_activation_invite_after_commit(self):
        mailer=FakeMailer()
        self.app.extensions["47flare.core_transactional_mailer"]=mailer
        token=self.csrf(self.admin,"/dashboard/admin/core/customers")
        payload={"csrf":token,"operation_key":secrets.token_urlsafe(32),
            "account_name":"Synthetic Invited Account","display_name":"Synthetic Invitee",
            "email":"invitee@example.test","package_id":"__custom__",
            "custom_package_name":"Synthetic Invitation Package",
            "features":"core.client_services","capabilities":"servers:view",
            "send_invite":"1"}
        first=self.admin.post("/dashboard/admin/core/customers",data=payload)
        self.assertEqual(first.status_code,303)
        self.assertIn("customer_created_invite_sent",first.location)
        self.assertEqual(len(mailer.calls),1)
        user=self.store.snapshot()["users"][0]
        self.assertEqual(user["status"],"pending")
        self.assertFalse(user["has_client_credentials"])
        self.assertEqual(len(self.store.snapshot()["memberships"]),1)
        again=self.admin.post("/dashboard/admin/core/customers",data=payload)
        self.assertEqual(again.status_code,303)
        self.assertEqual(len(mailer.calls),1)
        self.assertEqual(len(self.store.snapshot()["accounts"]),1)

    def test_client_service_dashboard_is_limited_to_selected_account(self):
        result=self.store.create_customer_operation(self.actor,secrets.token_urlsafe(32),
            self.make_operation(email="service.user@example.test"),
            available_capabilities=("servers:view",),available_features=("core.client_services",))
        service=self.store.create_service_catalog_entry(self.actor,"Synthetic Service A","support")
        self.store.associate_catalog_service(self.actor,result["account_id"],service)
        other=self.store.mutate(self.actor,"account_create",{"name":"Synthetic Other Account"})
        other_service=self.store.create_service_catalog_entry(self.actor,"Synthetic Service B","hosting")
        self.store.associate_catalog_service(self.actor,other,other_service)
        self.assertIsNone(self.store.client_services(result["user_id"],other))

        token=self.store.issue_activation(result["user_id"],self.actor)
        self.assertTrue(self.store.activate_client(token,"Synthetic-Client-Passphrase-2032-Unique!"))
        client=self.app.test_client()
        # Client login is unified at /dashboard/login; the legacy URL redirects.
        client.get("/dashboard/login")
        with client.session_transaction() as session:
            csrf=session["csrf"]
        logged=client.post("/dashboard/client/login",data={
            "email":"service.user@example.test","password":"Synthetic-Client-Passphrase-2032-Unique!",
            "csrf":csrf})
        self.assertEqual(logged.status_code,303)
        page=client.get("/dashboard/client/services")
        self.assertEqual(page.status_code,200)
        self.assertNotIn(b"Synthetic Service A",page.data)
        self.assertNotIn(b"Synthetic Service B",page.data)
        self.assertIn(b"Os meus servi\xc3\xa7os", page.data)
        self.assertIn(b'class="dock"', page.data)
        dashboard=client.get("/dashboard/")
        self.assertIn(b"/dashboard/client/services",dashboard.data)

    def test_client_services_use_authorized_plugin_navigation_and_friendly_labels(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Mail Account"})
        user = self._active_synthetic_client(account, "mail.card@example.test", "Mail Card Synthetic")
        catalog = self.store.create_service_catalog_entry(
            self.actor, "Maily Email Service Synthetic", "email", plugin_id="maily",
            service_key="maily.email", description="Synthetic laboratory service")
        association = self.store.associate_catalog_service(self.actor, account, catalog)
        self.store.update_account_service(self.actor, association, {"status": "active"})

        blueprint = Blueprint("maily", __name__)
        @blueprint.get("/dashboard/synthetic-mail")
        def synthetic_mail_home():
            return "synthetic mail tool"
        manager = self.app.extensions["47flare.plugin_manager"]
        navigation = [{"key": "maily.client-email", "endpoint": "maily.synthetic_mail_home",
                       "path": "/dashboard/synthetic-mail", "permission": "core:authenticated",
                       "roles": ["client"], "label": {"pt": "Email", "en": "Email"}}]
        manager.sources["maily"] = SimpleNamespace(manifest=SimpleNamespace(navigation=navigation))
        manager.states["maily"] = "enabled"
        # Blueprint endpoint names are independent of the manifest/plugin ID.
        registered_menu = {**navigation[0], "plugin_id": "maily"}
        manager.menus.append(registered_menu)

        route_app = Flask("service-navigation-test")
        route_app.register_blueprint(blueprint)
        route_app.extensions["47flare.administration.store"] = self.store
        identity = Identity(user, account, "client", True)
        fake_manager = SimpleNamespace(
            menus=manager.menus, states={"maily": "enabled"},
            sources={"maily": SimpleNamespace(manifest=SimpleNamespace(navigation=navigation))},
            services=SimpleNamespace(authorization=SimpleNamespace(
                authorize=lambda request: AuthorizationDecision(
                    allowed=request.permission == "core:authenticated"))))
        with route_app.test_request_context():
            cards = _client_service_cards(fake_manager, identity,
                self.store.client_services(user, account), route_app)
        self.assertEqual(cards[0]["path"], "/dashboard/synthetic-mail")
        self.assertEqual(cards[0]["state"], "available")
        with route_app.test_request_context():
            self.assertTrue(_plugin_menu_allowed_for_dashboard(
                route_app, fake_manager, identity, registered_menu))
        self.store.update_account_service(self.actor, association, {"status": "unprovisioned"})
        with route_app.test_request_context():
            self.assertTrue(_plugin_menu_allowed_for_dashboard(
                route_app, fake_manager, identity, registered_menu))
        with route_app.test_request_context():
            pending_cards = _client_service_cards(fake_manager, identity,
                self.store.client_services(user, account), route_app)
        self.assertEqual(pending_cards[0]["state"], "available")
        self.assertEqual(pending_cards[0]["path"], "/dashboard/synthetic-mail")
        self.store.update_account_service(self.actor, association, {"status": "active"})

        client = self.app.test_client()
        csrf = self.csrf(client, "/dashboard/login")
        self.assertEqual(client.post("/dashboard/login", data={
            "username": "mail.card@example.test",
            "password": "Synthetic-Identity-Access-Test-Passphrase-2032!",
            "csrf": csrf}).status_code, 303)
        page = client.get("/dashboard/client/services")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Email", page.data)
        self.assertIn(b"Indispon\xc3\xadvel", page.data)
        self.assertIn(b"Gerir dom\xc3\xadnios e caixas de correio.", page.data)
        self.assertNotIn(b"Maily Email Service Synthetic", page.data)
        self.assertNotIn(b"Synthetic laboratory service", page.data)
        english = client.get("/dashboard/client/services?lang=en")
        self.assertIn(b"My services", english.data)
        self.assertIn(b"Back to Dashboard", english.data)
        self.assertIn(b"@media(max-width:700px)", english.data)
        second_account = self.store.mutate(
            self.actor, "account_create", {"name": "Synthetic Mail Account B"})
        self.store.mutate(self.actor, "membership_add_by_email", {
            "account_id": second_account, "email": "mail.card@example.test", "role": "member"})
        multiple = client.get("/dashboard/client/services")
        self.assertIn(b"/dashboard/select-account", multiple.data)
        self.assertIn(b"Mudar de conta", multiple.data)
        self.assertNotIn(b"Synthetic Mail Account B", multiple.data)

        navigation[0]["permission"] = "maily:view"
        fake_manager.menus[-1]["permission"] = "maily:view"
        fake_manager.sources["maily"].manifest.navigation = navigation
        with route_app.test_request_context():
            denied_cards = _client_service_cards(fake_manager, identity,
                self.store.client_services(user, account), route_app)
        self.assertEqual(denied_cards[0]["path"], None)
        self.assertEqual(denied_cards[0]["state"], "denied")
        navigation[0]["permission"] = "core:authenticated"
        navigation[0]["path"] = "/dashboard/manifest-path-mismatch"
        fake_manager.menus[-1]["permission"] = "core:authenticated"
        with route_app.test_request_context():
            mismatched_cards = _client_service_cards(fake_manager, identity,
                self.store.client_services(user, account), route_app)
            self.assertFalse(_plugin_menu_allowed_for_dashboard(
                route_app, fake_manager, identity, registered_menu))
        self.assertEqual(mismatched_cards[0]["path"], None)
        self.assertEqual(mismatched_cards[0]["state"], "unavailable")

    def test_customer_infrastructure_hides_global_mail_settings_link(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Mail Admin Account"})
        catalog = self.store.create_service_catalog_entry(
            self.actor, "Maily Email Service Synthetic", "email", plugin_id="maily",
            service_key="maily.email")
        association = self.store.associate_catalog_service(self.actor, account, catalog)
        self.store.update_account_service(self.actor, association, {"status": "active"})
        manager = self.app.extensions["47flare.plugin_manager"]
        manager.states["maily"] = "enabled"
        manager.sources["maily"] = PluginSource(PluginManifest(
            "maily", "1.8.1", "maily:create_plugin", services=("maily.email",), navigation=(
            {"key": "maily.email", "path": "/dashboard/email", "permission": "core:authenticated",
             "roles": ["superadmin"], "label": {"pt": "Email", "en": "Email"}},
            {"key": "maily.settings.mail", "path": "/dashboard/settings/infrastructure/mail",
             "permission": "settings:infrastructure-view", "roles": ["superadmin"],
             "label": {"pt": "Servidor de email", "en": "Mail server"}},
        )), object())
        self.app.url_map.add(Rule("/dashboard/email", endpoint="maily.email"))
        page = self.admin.get(f"/dashboard/admin/core/accounts/{account}/infrastructure")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"/dashboard/email?account_id=", page.data)
        self.assertNotIn(b"/dashboard/settings/infrastructure/mail", page.data)


if __name__ == "__main__":
    unittest.main()
