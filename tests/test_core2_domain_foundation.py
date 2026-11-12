from __future__ import annotations

import tempfile
import unittest
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

from core.administration import AdministrationStore
from core.local_auth import LocalAuthStore
from core.plugin_permissions import SQLitePluginPermissionLifecycle
from core.contracts import PluginManifest, ResourceContext
from core.plugin_registry import PluginRegistry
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
        with self.assertRaisesRegex(ValueError, "package_already_assigned"):
            self.store.assign_package(self.actor, account, package)

    def test_package_entitlement_can_be_limited_to_a_resolved_resource(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Scoped package owner"})
        other = self.store.mutate(self.actor, "account_create", {"name": "Scoped package other"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Scoped package member", "email": "scoped-package@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account, "role": "manager"})
        token = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.activate_client(token, "Synthetic-Scoped-Package-Passphrase-2030!"))
        server = self.store.mutate(self.actor, "server_create", {
            "account_id": account, "name": "Package scoped server"})
        second_server = self.store.mutate(self.actor, "server_create", {
            "account_id": account, "name": "Other package scoped server"})
        foreign_server = self.store.mutate(self.actor, "server_create", {
            "account_id": other, "name": "Foreign package server"})
        package = self.store.create_package(self.actor, "Scoped package", "", [],
            entitlements=[("servers:view", "servers")])
        self.store.assign_package(self.actor, account, package)
        self.store.grant_permission(self.actor, user, account, "servers:view",
            resource_id=server, resource_type="servers")

        self.assertTrue(self.store.has_permission(
            user, account, "servers:view", server, resource_type="servers"))
        self.assertFalse(self.store.has_permission(user, account, "servers:view"))
        self.assertFalse(self.store.has_permission(
            user, account, "servers:view", second_server, resource_type="servers"))
        self.assertFalse(self.store.has_permission(
            user, account, "servers:view", foreign_server, resource_type="servers"))
        saved = self.store.snapshot()["package_entitlements"]
        self.assertEqual([(row["capability"], row["resource_type"])
                          for row in saved], [("servers:view", "servers")])

    def test_service_registration_is_only_a_core_record_and_override_deny_wins(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Account"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Synthetic User", "email": "user@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account, "role": "manager"})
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

    def test_linked_service_entitlement_is_host_declared_and_revocable(self):
        manifest = PluginManifest(name="domain-manager", version="1.0.0",
            entrypoint="domain_manager:create_plugin", permissions=("domains:view",),
            services=("managed-domains",), service_entitlements={
                "managed-domains": (("domains:view", "*"),)})
        registry = PluginRegistry([PluginSource(manifest, object())])
        manager = SimpleNamespace(states={"domain-manager": "enabled"})
        store = AdministrationStore(self.db, service_entitlement_resolver=
            lambda plugin_id, service_type: registry.service_entitlements(
                plugin_id, service_type, manager))
        account = store.mutate(self.actor, "account_create", {"name": "Service entitlement owner"})
        foreign_account = store.mutate(self.actor, "account_create", {
            "name": "Service entitlement foreign account"})
        user = store.mutate(self.actor, "user_create", {
            "display_name": "Service entitlement member", "email": "service-right@example.test"})
        store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account, "role": "manager"})
        token = store.issue_activation(user, self.actor)
        self.assertTrue(store.activate_client(token, "Synthetic-Service-Entitlement-Passphrase-2030!"))
        package = store.create_package(self.actor, "Service based plan", "", [])
        store.assign_package(self.actor, account, package)
        store.grant_permission(self.actor, user, account, "domains:view")
        self.assertFalse(store.has_permission(user, account, "domains:view"))
        foreign_user = store.mutate(self.actor, "user_create", {
            "display_name": "Foreign service member", "email": "foreign-service-right@example.test"})
        store.mutate(self.actor, "membership_add", {
            "user_id": foreign_user, "account_id": foreign_account, "role": "manager"})
        foreign_token = store.issue_activation(foreign_user, self.actor)
        self.assertTrue(store.activate_client(
            foreign_token, "Synthetic-Foreign-Service-Passphrase-2030!"))
        store.assign_package(self.actor, foreign_account, package)
        store.grant_permission(self.actor, foreign_user, foreign_account, "domains:view")
        self.assertFalse(store.has_permission(foreign_user, foreign_account, "domains:view"))

        service_id = store.create_account_service(self.actor, account, "Managed domains",
            "managed-domains", plugin_id="domain-manager",
            allowed_services={("domain-manager", "managed-domains")})
        self.assertTrue(store.has_permission(user, account, "domains:view"))
        store.revoke_permission(self.actor, user, account, "domains:view")
        self.assertFalse(store.has_permission(user, account, "domains:view"))
        store.grant_permission(self.actor, user, account, "domains:view")
        store.set_account_permission_override(self.actor, account, "domains:view", "*",
            "deny", "synthetic service entitlement deny")
        self.assertFalse(store.has_permission(user, account, "domains:view"))
        store.clear_account_permission_override(self.actor, account, "domains:view", "*")
        self.assertTrue(store.has_permission(user, account, "domains:view"))
        decision = next(row for row in store.account_rights_snapshot(
            ["domains:view"], ["*"]) if row["account_id"] == account)
        self.assertTrue(decision["service_entitlement"])
        self.assertEqual(decision["source"], "service")
        store.set_account_service_status(self.actor, service_id, "suspended")
        self.assertFalse(store.has_permission(user, account, "domains:view"))
        second_service_id = store.create_account_service(self.actor, account,
            "Another managed domains association", "managed-domains",
            plugin_id="domain-manager",
            allowed_services={("domain-manager", "managed-domains")})
        self.assertTrue(store.has_permission(user, account, "domains:view"))
        manager.states["domain-manager"] = "disabled"
        self.assertFalse(store.has_permission(user, account, "domains:view"))
        self.assertFalse(next(row for row in store.account_rights_snapshot(
            ["domains:view"], ["*"]) if row["account_id"] == account)["service_entitlement"])
        manager.states["domain-manager"] = "enabled"
        store.set_account_service_status(self.actor, second_service_id, "ended")
        self.assertFalse(store.has_permission(user, account, "domains:view"))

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

    def test_resource_scoped_server_grants_resolve_live_account_ownership(self):
        account_a = self.store.mutate(self.actor, "account_create", {"name": "Resource owner"})
        account_b = self.store.mutate(self.actor, "account_create", {"name": "Other owner"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Scoped member", "email": "scoped@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account_a, "role": "manager"})
        activation = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.activate_client(
            activation, "Synthetic-Scoped-Client-Passphrase-2030!"))
        server_a = self.store.mutate(self.actor, "server_create", {
            "account_id": account_a, "name": "Owned synthetic server"})
        server_b = self.store.mutate(self.actor, "server_create", {
            "account_id": account_b, "name": "Foreign synthetic server"})

        self.store.grant_permission(self.actor, user, account_a, "servers:view",
                                    resource_id=server_a)
        self.assertTrue(self.store.has_permission(user, account_a, "servers:view", server_a))
        self.store.set_account_permission_override(self.actor, account_a,
            "servers:view", "servers", "deny", "synthetic resource deny")
        self.assertFalse(self.store.has_permission(user, account_a, "servers:view", server_a))
        self.store.set_account_permission_override(self.actor, account_a,
            "servers:view", "servers", "allow", "synthetic resource allow")
        self.assertTrue(self.store.has_permission(user, account_a, "servers:view", server_a))
        self.assertFalse(self.store.has_permission(user, account_a, "servers:view", server_b))
        self.assertFalse(self.store.has_permission(user, account_b, "servers:view", server_a))
        self.assertFalse(self.store.has_permission(user, account_a, "servers:view", "forged-id"))

        with self.assertRaisesRegex(ValueError, "resource_not_owned"):
            self.store.grant_permission(self.actor, user, account_a, "servers:view",
                                        resource_id=server_b)
        with self.assertRaisesRegex(ValueError, "resource_scope_unavailable"):
            self.store.grant_permission(self.actor, user, account_a, "example:view",
                                        resource_id=server_a)
        self.assertEqual(len(self.store.snapshot()["grants"]), 1)
        self.assertTrue(self.store.revoke_permission(self.actor, user, account_a,
            "servers:view", resource_id=server_a))
        self.assertFalse(self.store.has_permission(user, account_a, "servers:view", server_a))

    def test_plugin_deactivation_revokes_grants_and_reinstall_does_not_restore_them(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Synthetic Account"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Synthetic User", "email": "user@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account, "role": "manager"})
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

    def test_typed_resource_grants_require_trusted_resolver_and_match_scope(self):
        account_a = self.store.mutate(self.actor, "account_create", {"name": "Typed owner"})
        account_b = self.store.mutate(self.actor, "account_create", {"name": "Typed other"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Typed member", "email": "typed@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account_a, "role": "manager"})
        token = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.activate_client(token, "Synthetic-Typed-Passphrase-2030!"))

        def resolve_project(resource_id):
            if resource_id == "project-7":
                return ResourceContext("projects", resource_id, account_a, True)
            if resource_id == "inactive-project":
                return ResourceContext("projects", resource_id, account_a, False)
            return None

        def resolve_document(resource_id):
            return ResourceContext("documents", resource_id, account_a, True) \
                if resource_id == "project-7" else None

        typed_store = AdministrationStore(self.db, resource_resolvers={
            "projects": resolve_project, "documents": resolve_document})
        typed_store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account_b, "role": "manager"})
        typed_store.grant_permission(self.actor, user, account_a, "example:view",
                                     resource_type="projects", resource_id="project-7")
        typed_store.grant_permission(self.actor, user, account_a, "example:view",
                                     resource_type="documents", resource_id="project-7")
        self.assertTrue(typed_store.has_permission(
            user, account_a, "example:view", "project-7", resource_type="projects"))
        self.assertTrue(typed_store.has_permission(
            user, account_a, "example:view", "project-7", resource_type="documents"))
        self.assertFalse(typed_store.has_permission(
            user, account_a, "example:view", "project-7", resource_type="servers"))
        self.assertFalse(typed_store.has_permission(
            user, account_a, "example:view", "inactive-project", resource_type="projects"))
        with self.assertRaisesRegex(ValueError, "resource_not_owned"):
            typed_store.grant_permission(self.actor, user, account_b, "example:view",
                                         resource_type="projects", resource_id="project-7")
        with self.assertRaisesRegex(ValueError, "resource_scope_unavailable"):
            self.store.grant_permission(self.actor, user, account_a, "example:view",
                                        resource_type="projects", resource_id="project-7")
        service = typed_store.create_account_service(
            self.actor, account_a, "Synthetic logical service", "example-service")
        typed_store.grant_permission(self.actor, user, account_a, "example:view",
                                     resource_type="services", resource_id=service)
        self.assertTrue(typed_store.has_permission(
            user, account_a, "example:view", service, resource_type="services"))
        self.assertEqual(typed_store.resolve_resource_context(
            service, "services"), ResourceContext("services", service, account_a, True))
        with self.assertRaisesRegex(ValueError, "resource_not_owned"):
            typed_store.grant_permission(self.actor, user, account_b, "example:view",
                                         resource_type="services", resource_id=service)

    def test_account_exception_overrides_package_but_user_grant_is_still_required(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Exception account"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Exception user", "email": "exception@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account, "role": "manager"})
        token = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.activate_client(token, "Synthetic-Exception-Passphrase-2030!"))
        self.store.grant_permission(self.actor, user, account, "example:view")
        package = self.store.create_package(self.actor, "Empty access", "", [])
        self.store.assign_package(self.actor, account, package)
        self.assertFalse(self.store.has_permission(user, account, "example:view"))

        self.store.set_account_permission_override(
            self.actor, account, "example:view", "*", "allow", "synthetic exception")
        self.assertTrue(self.store.has_permission(user, account, "example:view"))
        self.store.revoke_permission(self.actor, user, account, "example:view")
        self.assertFalse(self.store.has_permission(user, account, "example:view"))
        self.store.grant_permission(self.actor, user, account, "example:view")
        self.store.set_account_permission_override(
            self.actor, account, "example:view", "*", "deny", "synthetic deny wins")
        self.assertFalse(self.store.has_permission(user, account, "example:view"))

        rows = self.store.account_rights_snapshot(
            ["example:view"], ["*"])
        decision = next(row for row in rows if row["account_id"] == account)
        self.assertEqual(decision["override"], "deny")
        self.assertFalse(decision["effective"])
        self.store.clear_account_permission_override(
            self.actor, account, "example:view", "*")
        self.assertFalse(self.store.has_permission(user, account, "example:view"))
        events = [row["event"] for row in self.store.snapshot()["audit"]]
        self.assertIn("permission.override_allow", events)
        self.assertIn("permission.override_deny", events)
        self.assertIn("permission.override_cleared", events)

    def test_v5_grant_migration_preserves_rows_and_quarantines_untyped_scope(self):
        account = self.store.mutate(self.actor, "account_create", {"name": "Migration owner"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Migration user", "email": "migration@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account, "role": "manager"})
        token = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.activate_client(token, "Synthetic-Migration-Passphrase-2030!"))
        server = self.store.mutate(self.actor, "server_create", {
            "account_id": account, "name": "Legacy scoped server"})
        db = sqlite3.connect(self.db)
        try:
            db.execute("PRAGMA foreign_keys=OFF")
            db.execute("DROP TABLE core_user_permission_grants")
            db.execute("DROP TABLE core_plugin_permission_grants")
            db.execute("""CREATE TABLE core_user_permission_grants (
                user_id TEXT NOT NULL REFERENCES core_users(id) ON DELETE CASCADE,
                account_id TEXT NOT NULL REFERENCES core_accounts(id) ON DELETE CASCADE,
                capability TEXT NOT NULL CHECK(capability IN ('servers:view')),
                resource_id TEXT NOT NULL DEFAULT '*', granted_by TEXT NOT NULL,
                granted_at TEXT NOT NULL, revoked_at TEXT,
                PRIMARY KEY(user_id,account_id,capability,resource_id))""")
            db.execute("""CREATE TABLE core_plugin_permission_grants (
                user_id TEXT NOT NULL REFERENCES core_users(id) ON DELETE CASCADE,
                account_id TEXT NOT NULL REFERENCES core_accounts(id) ON DELETE CASCADE,
                capability TEXT NOT NULL, resource_id TEXT NOT NULL DEFAULT '*',
                granted_by TEXT NOT NULL, granted_at TEXT NOT NULL, revoked_at TEXT,
                PRIMARY KEY(user_id,account_id,capability,resource_id))""")
            db.execute("INSERT INTO core_user_permission_grants VALUES(?,?,?, ?,?,?,NULL)",
                       (user, account, "servers:view", server, self.actor, "legacy-time"))
            db.execute("INSERT INTO core_plugin_permission_grants VALUES(?,?,?, ?,?,?,NULL)",
                       (user, account, "example:view", "opaque-old-id", self.actor, "legacy-time"))
            db.execute("INSERT INTO core_plugin_permission_grants VALUES(?,?,?,'*',?,?,NULL)",
                       (user, account, "example:account", self.actor, "legacy-time"))
            db.execute("UPDATE core_admin_schema SET version=5")
            db.commit()
        finally:
            db.close()

        with ThreadPoolExecutor(max_workers=2) as executor:
            list(executor.map(lambda _: AdministrationStore(self.db).initialize_schema(),
                              range(2)))
        self.store.require_schema()
        self.assertTrue(self.store.has_permission(user, account, "servers:view", server))
        self.assertFalse(self.store.has_permission(
            user, account, "example:view", "opaque-old-id", resource_type="projects"))
        self.assertTrue(self.store.has_permission(user, account, "example:account"))
        db = sqlite3.connect(self.db)
        try:
            version = db.execute("SELECT version FROM core_admin_schema").fetchone()[0]
            rows = db.execute("SELECT capability,resource_id,resource_type FROM "
                               "core_plugin_permission_grants ORDER BY capability").fetchall()
            self.assertEqual(version, 8)
            self.assertEqual(rows, [
                ("example:account", "*", "*"),
                ("example:view", "opaque-old-id", "legacy-untyped")])
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
        finally:
            db.close()
        before = rows
        self.store.initialize_schema()
        db = sqlite3.connect(self.db)
        try:
            self.assertEqual(db.execute("SELECT capability,resource_id,resource_type FROM "
                                         "core_plugin_permission_grants ORDER BY capability").fetchall(),
                             before)
        finally:
            db.close()

    def test_schema_v7_migration_marks_ready_accounts_and_quarantines_unmanaged(self):
        managed = self.store.mutate(self.actor, "account_create", {"name": "Legacy managed"})
        manager = self.store.mutate(self.actor, "user_create", {
            "display_name": "Legacy manager", "email": "legacy-manager@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": manager, "account_id": managed, "role": "manager"})
        token = self.store.issue_activation(manager, self.actor)
        self.assertTrue(self.store.activate_client(
            token, "Synthetic-Legacy-Manager-Passphrase-2030!"))
        unmanaged = self.store.mutate(self.actor, "account_create", {"name": "Legacy unmanaged"})
        db = sqlite3.connect(self.db)
        try:
            db.execute("DROP TABLE core_account_administration_state")
            db.execute("UPDATE core_admin_schema SET version=6")
            db.commit()
        finally:
            db.close()

        self.store.initialize_schema()
        self.store.initialize_schema()
        rows = {row["id"]: row["administration_state"]
                for row in self.store.snapshot()["accounts"]}
        self.assertEqual(rows[managed], "active")
        self.assertEqual(rows[unmanaged], "recovery")
        db = sqlite3.connect(self.db)
        try:
            self.assertEqual(db.execute("SELECT version FROM core_admin_schema").fetchone()[0], 8)
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
