import tempfile
import unittest
from pathlib import Path
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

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

    def test_assistant_package_search_and_customer_creation_receipt_are_bounded(self):
        from types import SimpleNamespace
        from core.assistant_core_actions import (
            CUSTOMER_CREATE_ID, PACKAGE_SEARCH_ID, build_core_customer_actions,
        )
        from core.contracts import Identity

        package_id = self.store.create_package(
            self.actor, "Assistant Synthetic Package", "", [])
        principal = SimpleNamespace(identity=Identity(
            self.actor, None, "superadmin", True))
        identity_service = SimpleNamespace(current_identity=lambda: principal.identity)
        manager = SimpleNamespace(
            permissions=set(), states={}, sources={},
            services=SimpleNamespace(identity=identity_service))
        self.assertEqual(set(build_core_customer_actions(self.store, manager)),
                         {PACKAGE_SEARCH_ID})
        actions = build_core_customer_actions(self.store, manager, create_policy={
            "action_id": CUSTOMER_CREATE_ID, "version": "1.0.0",
            "confirmation_class": "privileged", "revision": "synthetic-policy-v1",
        })

        search = actions[PACKAGE_SEARCH_ID].handler
        found = search(parameters={"query": "Assistant", "limit": 10, "offset": 0},
                       principal=principal, client=None)
        self.assertEqual(found["items"], [{
            "package_name": "Assistant Synthetic Package", "package_version": 1,
        }])
        self.assertNotIn("next_offset", found)
        self.assertNotIn("package_id", str(found))

        command_id, binding = "a" * 32, "b" * 64
        create = actions[CUSTOMER_CREATE_ID].handler
        result = create(parameters={
            "account_name": "Assistant Synthetic Account",
            "display_name": "Synthetic Contact",
            "email": "assistant-contact@example.test",
            "package_name": "Assistant Synthetic Package",
            "package_version": 1,
        }, principal=principal, client=None, idempotency_key="assistant-create-key-001",
            command_id=command_id, binding_digest=binding)
        self.assertEqual(result["status"], "created")
        self.assertEqual(result["package_version"], 1)
        self.assertNotIn("email", result)
        self.assertNotIn("user_id", result)

        receipt = actions[CUSTOMER_CREATE_ID].receipt_resolver
        self.assertEqual(receipt(command_id=command_id, binding_digest=binding), {
            "status": "completed", "binding_digest": binding, "result": result,
        })
        self.assertEqual(receipt(command_id=command_id, binding_digest="c" * 64), {
            "status": "conflict", "binding_digest": "c" * 64,
        })
        self.assertEqual(self.store.customer_creation_receipt(
            command_id, self.actor, "c" * 64), {"status": "conflict"})
        replay = create(parameters={
            "account_name": "Assistant Synthetic Account",
            "display_name": "Synthetic Contact",
            "email": "assistant-contact@example.test",
            "package_name": "Assistant Synthetic Package",
            "package_version": 1,
        }, principal=principal, client=None, idempotency_key="assistant-create-key-001",
            command_id=command_id, binding_digest=binding)
        self.assertEqual(replay["status"], "already_created")
        self.assertEqual(replay["account_name"], result["account_name"])
        self.assertNotIn("account_id", result)

    def test_assistant_customer_creation_rejects_stale_package_version(self):
        from types import SimpleNamespace
        from core.assistant_core_actions import CUSTOMER_CREATE_ID, build_core_customer_actions
        from core.contracts import Identity

        package_id = self.store.create_package(self.actor, "Versioned Assistant Package", "", [])
        self.store.create_package_version(self.actor, package_id, [])
        principal = SimpleNamespace(identity=Identity(
            self.actor, None, "superadmin", True))
        manager = SimpleNamespace(permissions=set(), states={}, sources={},
            services=SimpleNamespace(identity=SimpleNamespace(
                current_identity=lambda: principal.identity)))
        action = build_core_customer_actions(self.store, manager, create_policy={
            "action_id": CUSTOMER_CREATE_ID, "version": "1.0.0",
            "confirmation_class": "privileged", "revision": "synthetic-policy-v1",
        })[CUSTOMER_CREATE_ID]
        with self.assertRaisesRegex(ValueError, "package_version_changed"):
            action.handler(parameters={
                "account_name": "Stale Package Account",
                "display_name": "Synthetic Contact",
                "email": "stale-contact@example.test",
                "package_name": "Versioned Assistant Package",
                "package_version": 1,
            }, principal=principal, client=None, idempotency_key="assistant-create-key-002",
                command_id="d" * 32, binding_digest="e" * 64)
        self.assertEqual(len(self.store.snapshot()["accounts"]), 0)

    def test_active_account_summary_resolves_only_one_active_account(self):
        active_id = self.add_account("Synthetic active account")
        disabled_id = self.add_account("Synthetic disabled account")
        self.store.mutate(self.actor, "account_disable", {"id": disabled_id})

        self.assertEqual(self.store.active_account_summary(active_id), {
            "id": active_id, "name": "Synthetic active account"})
        self.assertIsNone(self.store.active_account_summary(disabled_id))
        self.assertIsNone(self.store.active_account_summary("missing-account"))
        with self.assertRaisesRegex(ValueError, "invalid_input"):
            self.store.active_account_summary(" " * 65)

    def test_exact_active_account_lookup_is_bounded_and_does_not_search(self):
        account = self.add_account("Patrícia Example")
        self.add_account("Patricia Example")
        self.add_account("Patrícia Example")

        matches = self.store.active_account_matches_exact("Patrícia Example")
        self.assertEqual(len(matches), 2)
        self.assertEqual({row["id"] for row in matches}, {account,
            next(row["id"] for row in self.store.snapshot()["accounts"]
                 if row["name"] == "Patrícia Example" and row["id"] != account)})
        self.assertEqual(self.store.active_account_matches_exact("Patrícia"), ())
        patricia = next(row for row in self.store.snapshot()["accounts"]
                        if row["name"] == "Patricia Example")
        self.assertEqual(self.store.active_account_matches_exact("Patricia Example"),
                         ({"id": patricia["id"], "name": patricia["name"]},))
        self.assertEqual(self.store.active_account_matches_exact(" Patrícia Example"), ())
        self.assertEqual(self.store.active_account_matches_exact(""), ())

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

    def test_account_classification_is_explicit_audited_and_does_not_change_access(self):
        account = self.add_account("Synthetic account; classification is not inferred")
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Synthetic member", "email": "classification@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "account_id": account, "user_id": user, "role": "member"})
        before = self.store.snapshot()
        account_before = next(row for row in before["accounts"] if row["id"] == account)
        self.assertIsNone(account_before["admin_classification"])
        self.assertEqual(account_before["is_test"], 0)

        changed = self.store.set_account_classification(self.actor, account, "laboratory")
        self.assertIsNone(changed["previous"])
        snapshot = self.store.snapshot()
        account_after = next(row for row in snapshot["accounts"] if row["id"] == account)
        self.assertEqual(account_after["admin_classification"], "laboratory")
        self.assertEqual(account_after["is_test"], account_before["is_test"])
        self.assertEqual(snapshot["memberships"], before["memberships"])
        self.assertEqual(snapshot["grants"], before["grants"])
        self.assertEqual(snapshot["audit"][0]["event"], "account.classification_changed")
        self.assertEqual(snapshot["audit"][0]["actor_id"], self.actor)

        self.store.set_account_classification(self.actor, account, "client")
        final = next(row for row in self.store.snapshot()["accounts"] if row["id"] == account)
        self.assertEqual(final["admin_classification"], "client")
        with self.assertRaisesRegex(ValueError, "account_classification_invalid"):
            self.store.set_account_classification(self.actor, account, "customer")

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

    def test_worker_event_service_resolution_uses_active_declared_service_key(self):
        account = self.add_account("Synthetic event account")
        catalog = self.store.create_service_catalog_entry(
            self.actor, "Synthetic Domain Watcher", "domain_monitoring",
            plugin_id="domainer", service_key="domainer.domains")
        association = self.store.associate_catalog_service(self.actor, account, catalog)
        self.assertIsNone(self.store.resource_service_id_for_key(
            account, "domainer.domains", "domainer"))
        self.assertFalse(self.store.notification_service_active(
            account, "domainer", "domainer.domains"))
        self.store.update_account_service(self.actor, association, {"status": "active"})
        self.assertEqual(self.store.resource_service_id_for_key(
            account, "domainer.domains", "domainer"), association)
        self.assertTrue(self.store.notification_service_active(
            account, "domainer", "domainer.domains"))
        self.assertFalse(self.store.notification_service_active(
            account, "domainer", "domainer.other"))
        self.store.update_account_service(self.actor, association, {"status": "suspended"})
        self.assertIsNone(self.store.resource_service_id_for_key(
            account, "domainer.domains", "domainer"))
        self.assertFalse(self.store.notification_service_active(
            account, "domainer", "domainer.domains"))
        self.assertIsNone(self.store.resource_service_id_for_key(
            "other-account", "domainer.domains", "domainer"))

    def test_notification_superadmin_audience_is_explicit_and_host_selected(self):
        account = self.add_account("Synthetic notification account")
        db = sqlite3.connect(self.path)
        try:
            db.execute("""INSERT INTO core_users(id,username,display_name,email,role,
                local_admin_id,status,created_at,updated_at)
                VALUES('synthetic-superadmin','synthetic-admin','Synthetic admin',
                       'admin@example.test','superadmin','synthetic-admin','active','now','now')""")
            db.commit()
        finally:
            db.close()
        legacy = self.store.notification_recipients(account, "accounting:payments_manage")
        explicit = self.store.notification_recipients(
            account, "accounting:payments_manage", admin_recipients="active_superadmins")
        excluded = self.store.notification_recipients(
            account, "accounting:payments_manage", admin_recipients="none")
        self.assertIn("synthetic-superadmin", {item["id"] for item in legacy})
        self.assertIn("synthetic-superadmin", {item["id"] for item in explicit})
        self.assertNotIn("synthetic-superadmin", {item["id"] for item in excluded})
        self.assertTrue(all(item["role"] == "superadmin" for item in explicit))
        self.assertTrue(all(item["role"] == "client" for item in excluded))
        with self.assertRaisesRegex(ValueError, "notification_admin_audience_invalid"):
            self.store.notification_recipients(account, "accounting:payments_manage",
                                               admin_recipients="all_users")

    def test_email_association_reuses_global_identity_and_adds_no_permissions(self):
        account_a, account_b = self.add_account("Synthetic A"), self.add_account("Synthetic B")
        first = self.store.mutate(self.actor, "membership_add_by_email", {
            "account_id": account_a, "email": "  CLIENT@Example.Test ",
            "display_name": "Synthetic Client", "role": "member"})
        self.store.mutate(self.actor, "membership_add_by_email", {
            "account_id": account_b, "email": "client@example.test",
            "display_name": "Must not replace name", "role": "member"})
        snapshot = self.store.snapshot()
        self.assertEqual(len(snapshot["users"]), 1)
        self.assertEqual(snapshot["users"][0]["id"], first)
        self.assertEqual(snapshot["users"][0]["display_name"], "Synthetic Client")
        self.assertEqual(snapshot["users"][0]["email"], "client@example.test")
        self.assertEqual(snapshot["users"][0]["status"], "pending")
        self.assertEqual(len(snapshot["memberships"]), 2)
        self.assertEqual(snapshot["grants"], [])
        with self.assertRaisesRegex(ValueError, "membership_already_exists"):
            self.store.mutate(self.actor, "membership_add_by_email", {
                "account_id": account_a, "email": "client@example.test",
                "display_name": "Ignored", "role": "member"})

    def test_email_association_requires_a_name_only_for_new_identity(self):
        account = self.add_account()
        with self.assertRaisesRegex(ValueError, "display_name_required"):
            self.store.mutate(self.actor, "membership_add_by_email", {
                "account_id": account, "email": "new@example.test", "role": "member"})
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Existing", "email": "existing@example.test"})
        self.store.mutate(self.actor, "membership_add_by_email", {
            "account_id": account, "email": "EXISTING@example.test", "role": "member"})
        self.assertEqual(self.store.snapshot()["memberships"][0]["user_id"], user)

    def test_disabled_orphan_requires_explicit_recovery_before_association(self):
        account = self.add_account()
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Synthetic Client", "email": "recover@example.test"})
        self.store.mutate(self.actor, "user_disable", {"id": user})
        with self.assertRaisesRegex(ValueError, "user_recovery_required"):
            self.store.mutate(self.actor, "membership_add_by_email", {
                "account_id": account, "email": "recover@example.test", "role": "member"})
        self.assertEqual(self.store.snapshot()["users"][0]["status"], "disabled")
        self.store.mutate(self.actor, "user_recover_pending", {"id": user})
        self.store.mutate(self.actor, "membership_add_by_email", {
            "account_id": account, "email": "recover@example.test", "role": "member"})
        snapshot = self.store.snapshot()
        self.assertEqual(snapshot["users"][0]["id"], user)
        self.assertEqual(snapshot["users"][0]["status"], "pending")
        self.assertEqual(len(snapshot["memberships"]), 1)
        self.assertEqual(snapshot["grants"], [])
        self.assertEqual(snapshot["audit"][0]["event"], "membership.created")
        self.assertIn("user.recovered_pending", [row["event"] for row in snapshot["audit"]])

    def test_recovery_refuses_authentication_credentials_memberships_or_grants(self):
        account = self.add_account()
        with_auth = self.store.mutate(self.actor, "user_create", {
            "display_name": "Auth client", "email": "auth@example.test"})
        db = sqlite3.connect(self.path)
        try:
            db.execute("INSERT INTO core_authentication_methods VALUES(?,?,?,?,?)",
                       ("auth_synthetic", with_auth, "local_password", "synthetic", "now"))
            db.commit()
        finally:
            db.close()
        self.store.mutate(self.actor, "user_disable", {"id": with_auth})
        with self.assertRaisesRegex(ValueError, "user_recovery_requires_review"):
            self.store.mutate(self.actor, "user_recover_pending", {"id": with_auth})

        with_membership = self.store.mutate(self.actor, "user_create", {
            "display_name": "Member client", "email": "member@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": with_membership, "account_id": account, "role": "member"})
        self.store.mutate(self.actor, "user_disable", {"id": with_membership})
        with self.assertRaisesRegex(ValueError, "user_recovery_requires_review"):
            self.store.mutate(self.actor, "user_recover_pending", {"id": with_membership})

        with_credentials = self.store.mutate(self.actor, "user_create", {
            "display_name": "Credential client", "email": "credential@example.test"})
        db = sqlite3.connect(self.path)
        try:
            db.execute("INSERT INTO core_client_credentials(user_id,password_hash,session_version,updated_at) VALUES(?,?,?,?)",
                       (with_credentials, "synthetic-hash", 1, "now"))
            db.commit()
        finally:
            db.close()
        self.store.mutate(self.actor, "user_disable", {"id": with_credentials})
        with self.assertRaisesRegex(ValueError, "user_recovery_requires_review"):
            self.store.mutate(self.actor, "user_recover_pending", {"id": with_credentials})

        with_grant = self.store.mutate(self.actor, "user_create", {
            "display_name": "Grant client", "email": "grant@example.test"})
        db = sqlite3.connect(self.path)
        try:
            db.execute("INSERT INTO core_user_permission_grants "
                       "(user_id,account_id,capability,resource_id,granted_by,granted_at,revoked_at) "
                       "VALUES(?,?,?,'*',?,?,NULL)",
                       (with_grant, account, "servers:view", self.actor, "now"))
            db.commit()
        finally:
            db.close()
        self.store.mutate(self.actor, "user_disable", {"id": with_grant})
        with self.assertRaisesRegex(ValueError, "user_recovery_requires_review"):
            self.store.mutate(self.actor, "user_recover_pending", {"id": with_grant})
        self.assertTrue(next(x for x in self.store.snapshot()["users"]
                             if x["id"] == with_grant)["has_active_grants"])

    def test_recovery_revokes_old_tokens_and_does_not_activate_login(self):
        import hashlib
        accountless = self.store.mutate(self.actor, "user_create", {
            "display_name": "Synthetic Orphan", "email": "orphan@example.test"})
        raw_token = "synthetic-old-activation-token"
        now = "2099-01-01T00:00:00+00:00"
        db = sqlite3.connect(self.path)
        try:
            db.execute("INSERT INTO core_activation_tokens VALUES(?,?,?,NULL,?)",
                       (hashlib.sha256(raw_token.encode()).hexdigest(), accountless, now, now))
            db.commit()
        finally:
            db.close()
        self.store.mutate(self.actor, "user_disable", {"id": accountless})
        self.store.mutate(self.actor, "user_recover_pending", {"id": accountless})
        db = sqlite3.connect(self.path)
        try:
            consumed = db.execute("SELECT consumed_at FROM core_activation_tokens WHERE user_id=?",
                                  (accountless,)).fetchone()[0]
        finally:
            db.close()
        self.assertIsNotNone(consumed)
        self.assertEqual(self.store.snapshot()["users"][0]["status"], "pending")
        self.assertFalse(self.store.snapshot()["users"][0]["has_client_credentials"])

    def test_invitation_revocation_invalidates_one_use_token_without_changing_user_state(self):
        account = self.add_account()
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Synthetic Client", "email": "invite@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account, "role": "member"})
        token = self.store.issue_activation(user, self.actor)
        self.assertTrue(self.store.revoke_activation_invite(user, self.actor))
        self.assertFalse(self.store.activate_client(token, "Synthetic-Passphrase-2030!"))
        snapshot = self.store.snapshot()
        self.assertEqual(snapshot["users"][0]["status"], "pending")
        self.assertEqual(snapshot["activation_delivery_by_user"].get(user), None)
        self.assertIn("user.activation_email_revoked", [row["event"] for row in snapshot["audit"]])

    def test_activation_revocation_refuses_in_flight_or_missing_invite(self):
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Synthetic Client", "email": "invite@example.test"})
        with self.assertRaisesRegex(ValueError, "activation_not_revocable"):
            self.store.revoke_activation_invite(user, self.actor)

        account = self.add_account()
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account, "role": "member"})
        reserved = self.store.prepare_activation_email(user, self.actor)
        with self.assertRaisesRegex(ValueError, "activation_in_progress"):
            self.store.revoke_activation_invite(user, self.actor)
        self.store.finish_activation_email(reserved["delivery_id"], "failed",
                                           "smtp_rejected", actor=self.actor)

    def test_concurrent_email_association_creates_one_identity_and_membership(self):
        account = self.add_account()
        barrier = Barrier(2)

        def associate(email):
            barrier.wait(timeout=5)
            try:
                return self.store.mutate(self.actor, "membership_add_by_email", {
                    "account_id": account, "email": email,
                    "display_name": "Synthetic Concurrent Client", "role": "member"})
            except ValueError as exc:
                return str(exc)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(associate, ("client@example.test", "CLIENT@example.test")))
        snapshot = self.store.snapshot()
        self.assertEqual(len(snapshot["users"]), 1)
        self.assertEqual(len(snapshot["memberships"]), 1)
        self.assertEqual(snapshot["grants"], [])
        self.assertIn("membership_already_exists", results)

    def test_concurrent_activation_and_revocation_cannot_both_succeed(self):
        account = self.add_account()
        user = self.store.mutate(self.actor, "user_create", {
            "display_name": "Synthetic Client", "email": "race@example.test"})
        self.store.mutate(self.actor, "membership_add", {
            "user_id": user, "account_id": account, "role": "member"})
        token = self.store.issue_activation(user, self.actor)
        barrier = Barrier(2)

        def activate():
            barrier.wait(timeout=5)
            return self.store.activate_client(token, "Synthetic-Race-Passphrase-2030!")

        def revoke():
            barrier.wait(timeout=5)
            try:
                return self.store.revoke_activation_invite(user, self.actor)
            except ValueError:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            activation = pool.submit(activate)
            revocation = pool.submit(revoke)
            activated, revoked = activation.result(timeout=10), revocation.result(timeout=10)
        self.assertFalse(activated and revoked)
        status = self.store.snapshot()["users"][0]["status"]
        self.assertEqual(status, "active" if activated else "pending")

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
